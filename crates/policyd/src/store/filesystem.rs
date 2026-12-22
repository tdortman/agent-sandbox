//! Policy store: filesystem (fanotify monitor spawn and declarative checks).

use std::{
    io::BufRead,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

use agent_sandbox_core::{
    FileAccess, FilesystemCheckReply, FilesystemMonitorReply, FilesystemRule,
    ResolvedRequestContext, VerdictSource, expand_policy_path, home_from_uid,
    normalize_directory_traverse_access,
};

use super::{
    pending::PromptOutcome,
    state::VerdictKey,
    types::{MAX_STATIC_ALLOW_RULES, PendingKind, PolicyStore},
};
use crate::error::PolicydError;

/// Timeout for waiting for the fsmon `ready` line.
const FSMON_READY_TIMEOUT: Duration = Duration::from_secs(10);

fn wait_fsmon_ready(stdout: std::process::ChildStdout) -> Result<(), String> {
    let mut reader = std::io::BufReader::new(stdout);
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
            return Err("fsmon closed stdout before ready".to_string());
        }
        if line.trim() == "ready" {
            return Ok(());
        }
    }
}

/// Kill `child` and wait for it on its own thread so a monitor that never
/// became ready does not linger as a zombie.
fn reap_in_background(mut child: Child) {
    std::thread::spawn(move || {
        if let Err(error) = child.kill() {
            tracing::debug!(%error, "fsmon already exited before kill");
        }
        if let Err(error) = child.wait() {
            tracing::warn!(%error, "failed to reap fsmon");
        }
    });
}

fn expand_static_allow_rules(
    rules: Vec<FilesystemRule>,
    home: Option<&Path>,
    project_root: Option<&Path>,
) -> Vec<FilesystemRule> {
    rules
        .into_iter()
        .map(|rule| {
            let path = expand_policy_path(&rule.path, home, project_root);
            FilesystemRule {
                path: std::fs::canonicalize(&path).unwrap_or(path),
                ..rule
            }
        })
        .collect()
}

impl PolicyStore {
    /// Record the static allows the launcher of `session_id` grants it.
    ///
    /// # Errors
    /// Returns an error when `rules` holds more than [`MAX_STATIC_ALLOW_RULES`]
    /// rules or the expansion task fails.
    pub(crate) async fn register_static_allow(
        &self,
        session_id: &str,
        owner_uid: u32,
        project_root: Option<PathBuf>,
        rules: Vec<FilesystemRule>,
    ) -> Result<(), PolicydError> {
        if rules.len() > MAX_STATIC_ALLOW_RULES {
            return Err(PolicydError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "too many filesystem static allow rules",
            )));
        }
        let home = home_from_uid(Some(owner_uid)).map(PathBuf::from);
        let rules = tokio::task::spawn_blocking(move || {
            expand_static_allow_rules(rules, home.as_deref(), project_root.as_deref())
        })
        .await
        .map_err(std::io::Error::other)?;
        self.store_sandbox_static_allow(session_id, rules).await;
        Ok(())
    }

    /// Spawn the filesystem monitor for a sandbox, wait for it to signal
    /// readiness, and return a reply.
    pub async fn start_filesystem_monitor(
        &self,
        peer_pid: u32,
        ctx: ResolvedRequestContext,
    ) -> FilesystemMonitorReply {
        let Some(cmd) = self.args.fs_monitor_cmd.as_deref() else {
            return FilesystemMonitorReply::failed("fs_monitor_cmd not configured");
        };
        if peer_pid == 0 {
            return FilesystemMonitorReply::failed("cannot determine monitor target pid");
        }
        let Ok(mount_namespace) = std::fs::read_link(format!("/proc/{peer_pid}/ns/mnt")) else {
            return FilesystemMonitorReply::failed(
                "cannot read the monitor target's mount namespace",
            );
        };
        let mount_namespace = mount_namespace.to_string_lossy().into_owned();
        if !self.lifecycle.claim_monitor(&mount_namespace) {
            return FilesystemMonitorReply::failed(
                "a filesystem monitor already runs for this sandbox",
            );
        }
        let reply = self
            .spawn_filesystem_monitor(cmd, peer_pid, &ctx, &mount_namespace)
            .await;
        if !reply.active {
            self.lifecycle.release_monitor(&mount_namespace);
        }
        reply
    }

    async fn spawn_filesystem_monitor(
        &self,
        cmd: &Path,
        peer_pid: u32,
        ctx: &ResolvedRequestContext,
        mount_namespace: &str,
    ) -> FilesystemMonitorReply {
        let session_id = ctx.sandbox_session_id.as_deref();
        let socket_str = self.args.sandbox_socket.to_string_lossy();
        let mut command = Command::new(cmd);
        command
            .arg("--pid")
            .arg(peer_pid.to_string())
            .arg("--socket")
            .arg(socket_str.as_ref())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());

        for (flag, path) in [
            ("--cwd", ctx.paths.cwd()),
            ("--home", ctx.paths.home()),
            ("--project-root", ctx.paths.project_root()),
        ] {
            if let Some(path) = path {
                command.arg(flag).arg(path);
            }
        }

        // Ignore marks are grants the monitor can only revoke by stopping the
        // sandbox, which it does by killing the launcher.
        let ignore_static_allows = self.args.fs_ignore_static_allows
            && self.launcher_scope_stops_sandbox(session_id, peer_pid);
        command
            .arg("--fs-ignore-static-allows")
            .arg(if ignore_static_allows {
                "true"
            } else {
                "false"
            });
        if let Some(session_id) = session_id {
            command.env("AGENT_SANDBOX_SESSION_ID", session_id);
        }

        let mut child = match command.spawn() {
            Ok(c) => c,
            Err(err) => {
                tracing::error!(error = %err, "failed to spawn fsmon");
                return FilesystemMonitorReply::failed(format!("spawn failed: {err}"));
            }
        };
        let Some(stdout) = child.stdout.take() else {
            tracing::error!("fsmon stdout not captured");
            reap_in_background(child);
            return FilesystemMonitorReply::failed("stdout not captured");
        };

        tracing::info!(peer_pid, "spawning fsmon");
        let result = tokio::time::timeout(
            FSMON_READY_TIMEOUT,
            tokio::task::spawn_blocking(move || wait_fsmon_ready(stdout)),
        )
        .await;

        match result {
            Ok(Ok(Ok(()))) => {
                tracing::info!(peer_pid, "fsmon ready");
                self.lifecycle.watch_monitor(
                    child,
                    mount_namespace.to_owned(),
                    session_id.map(str::to_owned),
                    peer_pid,
                );
                // Before the reply lets the sandbox run its command.
                self.commit_registry();
                if let Some(session_id) = session_id {
                    self.record_export_reader(session_id, peer_pid);
                }
                FilesystemMonitorReply::active()
            }
            Ok(Ok(Err(err))) => {
                reap_in_background(child);
                FilesystemMonitorReply::failed(format!("ready wait failed: {err}"))
            }
            Ok(Err(err)) => {
                tracing::error!(error = %err, "fsmon ready wait panicked");
                reap_in_background(child);
                FilesystemMonitorReply::failed("internal error waiting for fsmon")
            }
            Err(_) => {
                reap_in_background(child);
                FilesystemMonitorReply::failed("fsmon ready timeout")
            }
        }
    }

    /// Check a filesystem access request against static allow sources and,
    /// if not already allowed, route it to an interactive approval.
    pub async fn check_filesystem(
        &self,
        path: PathBuf,
        access: FileAccess,
        ctx: ResolvedRequestContext,
    ) -> FilesystemCheckReply {
        let access = normalize_directory_traverse_access(&path, access);
        if let Some(verdict) = self.filesystem_allow_source(&path, access, &ctx).await {
            return FilesystemCheckReply::from_verdict(verdict, path, access);
        }
        if self.filesystem_policy_denied(&path, access, &ctx).await {
            return FilesystemCheckReply::denied(VerdictSource::policy(), path, access);
        }
        if !self.args.interactive_approval {
            return FilesystemCheckReply::denied(VerdictSource::Blocked, path, access);
        }
        let cached = self
            .cached_verdict_for(&VerdictKey::filesystem(&ctx, &path, access))
            .await;
        if let Some(verdict) = cached {
            return FilesystemCheckReply::from_verdict(verdict, path, access);
        }
        // The queued prompt and this reply each own the path.
        let prompt = PendingKind::Filesystem {
            path: path.clone(),
            access,
        };
        match self.prompt_verdict(prompt, ctx).await {
            PromptOutcome::Verdict(s) => {
                FilesystemCheckReply::from_verdict(s.verdict, s.target_path.unwrap_or(path), access)
            }
            PromptOutcome::Blocked(msg) => FilesystemCheckReply::blocked(msg, path, access),
        }
    }
}
