//! Policy store: elevation.

use std::{
    borrow::Cow,
    fs::{File, OpenOptions},
    os::{
        fd::AsRawFd as _,
        unix::fs::{MetadataExt as _, OpenOptionsExt as _},
    },
    path::{Component, Path, PathBuf},
    sync::Arc,
};

use agent_sandbox_core::{
    ApprovalScope, ApprovalTarget, ElevateReply, MAX_REVIEWED_COMMAND_BYTES,
    ResolvedRequestContext, RpcReply, ScopeActionReply, SudoRule, render_argv,
};
use tokio::sync::oneshot;

use super::{
    Asks,
    decisions::DecisionAction,
    pending::{Decided, Decision, TOO_MANY_PENDING, VerdictExit},
    state::{ElevationVerdict, PendingWaiter},
    types::{PendingRequest, PolicyStore},
};
use crate::error::PolicydError;

struct ResolvedElevationArgv {
    prog: PathBuf,
    /// The path the program was requested by, passed as `argv[0]`.
    arg0: PathBuf,
}

const ELEVATION_PATH: &str = "/run/current-system/sw/bin";

/// The host directory an elevated command runs in, held open from the request
/// on, so renaming or replacing it cannot move the command elsewhere.
pub struct ElevationDir {
    dir: File,
    path: PathBuf,
}

impl ElevationDir {
    fn open_dir(path: &Path) -> std::io::Result<File> {
        OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_PATH | nix::libc::O_DIRECTORY)
            .open(path)
    }

    /// Pin the current directory of the caller `pid`, or say why no command
    /// can run there.
    fn of_caller(pid: Option<u32>) -> Result<Self, String> {
        let unreadable = |error: std::io::Error| {
            format!("agent-sandbox: cannot read the current directory of the caller: {error}")
        };
        let pid = pid.ok_or_else(|| "agent-sandbox: the caller of sudo is unknown".to_owned())?;
        // The caller's directory, possibly on a mount only its sandbox has.
        let caller = Self::open_dir(Path::new(&format!("/proc/{pid}/cwd"))).map_err(unreadable)?;
        let named = std::fs::read_link(format!("/proc/self/fd/{}", caller.as_raw_fd()))
            .map_err(unreadable)?;
        let caller = caller.metadata().map_err(unreadable)?;
        if caller.nlink() == 0 {
            return Err("agent-sandbox: the current directory has been deleted".to_owned());
        }
        // The command gets the host's own directory, never the sandbox's
        // mounts, and only if the path names the same one there.
        let elsewhere = || {
            format!(
                "agent-sandbox: {} exists only inside the sandbox; run sudo from a directory the \
                 host shares",
                named.display()
            )
        };
        let dir = Self::open_dir(&named).map_err(|_| elsewhere())?;
        let host = dir.metadata().map_err(unreadable)?;
        if (host.dev(), host.ino()) != (caller.dev(), caller.ino()) {
            return Err(elsewhere());
        }
        let path =
            std::fs::read_link(format!("/proc/self/fd/{}", dir.as_raw_fd())).map_err(unreadable)?;
        Ok(Self { dir, path })
    }
}

impl PolicyStore {
    pub(crate) fn user_for_home(home: Option<&Path>) -> String {
        let Some(home) = home else {
            return "root".into();
        };
        if let Ok(passwd) = std::fs::read_to_string("/etc/passwd") {
            let home_str = home.to_string_lossy();
            for line in passwd.lines() {
                if let Some(user) = line
                    .split(':')
                    .nth(5)
                    .filter(|&dir| dir == home_str.as_ref())
                    .and_then(|_| line.split(':').next())
                    .filter(|u| !u.is_empty())
                {
                    return user.to_string();
                }
            }
        }
        home.file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("nobody")
            .to_string()
    }

    /// Run `argv` with a cleared environment naming the user of `home`.
    fn elevation_command(prog: &Path, home: Option<&Path>) -> tokio::process::Command {
        let mut cmd = tokio::process::Command::new(prog);
        cmd.env_clear()
            .env("AGENT_SANDBOX_ELEVATE_USER", Self::user_for_home(home))
            .env("PATH", ELEVATION_PATH);
        cmd
    }

    fn resolve_elevation_argv(argv: &[String]) -> Result<ResolvedElevationArgv, PolicydError> {
        let Some(program) = argv.first() else {
            return Err(PolicydError::ArgvRequired);
        };
        let path = Path::new(program);
        let candidate = if path.is_absolute() {
            let Some(relative) = program.strip_prefix("/run/current-system/") else {
                return Err(PolicydError::ElevationArgvNotAbsolute);
            };
            if relative.is_empty()
                || relative.split('/').any(|c| matches!(c, "." | ".."))
                || !Path::new(relative)
                    .components()
                    .all(|c| matches!(c, Component::Normal(_)))
            {
                return Err(PolicydError::ElevationArgvNotAbsolute);
            }
            path.to_path_buf()
        } else {
            let mut components = path.components();
            if !matches!(
                (components.next(), components.next()),
                (Some(Component::Normal(_)), None)
            ) {
                return Err(PolicydError::ElevationArgvNotAbsolute);
            }
            Path::new(ELEVATION_PATH).join(program)
        };
        let canonical = candidate
            .canonicalize()
            .map_err(|_| PolicydError::ElevationArgvNotAbsolute)?;
        if !canonical.is_file() || !canonical.starts_with("/nix/store/") {
            return Err(PolicydError::ElevationArgvNotAbsolute);
        }
        Ok(ResolvedElevationArgv {
            prog: canonical,
            arg0: candidate,
        })
    }

    pub(crate) async fn exec_elevation(
        &self,
        argv: &[String],
        dir: &ElevationDir,
        home: Option<&Path>,
    ) -> Result<ElevateReply, PolicydError> {
        let ResolvedElevationArgv { prog, arg0 } = Self::resolve_elevation_argv(argv)?;
        let mut cmd = Self::elevation_command(&prog, home);
        cmd.arg0(&arg0)
            .args(&argv[1..])
            // The child changes directory before its descriptors close.
            .current_dir(format!("/proc/self/fd/{}", dir.dir.as_raw_fd()))
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        match cmd.output().await {
            Ok(out) => {
                let exit_code = out.status.code().unwrap_or(1);
                let detail = format!(
                    "argv={argv:?} resolved={} exit_code={exit_code}",
                    prog.display()
                );
                Self::audit("exec", None, None, &detail);
                Ok(ElevateReply::executed(
                    exit_code,
                    lossy_string(out.stdout),
                    lossy_string(out.stderr),
                ))
            }
            Err(err) => Ok(ElevateReply::exec_failed(err)),
        }
    }

    pub(crate) fn unrunnable_elevation(err: &PolicydError) -> ElevateReply {
        let stderr = match err {
            PolicydError::ElevationArgvNotAbsolute => {
                "agent-sandbox: elevation argv[0] must be a bare command resolved via \
                 /run/current-system/sw/bin or an absolute path under /run/current-system, with a \
                 regular canonical target under /nix/store"
                    .into()
            }
            other => format!("agent-sandbox: {other}"),
        };
        blocked_elevation(&stderr)
    }

    /// Hand `verdict` to the request waiting on `pending_id`. Returns `false`
    /// when it no longer waits.
    pub(super) async fn finish_elevation(
        &self,
        pending_id: &str,
        verdict: ElevationVerdict,
    ) -> bool {
        let waiters = self.inner.lock().await.pending.waiters.remove(pending_id);
        waiters
            .into_iter()
            .flatten()
            .find_map(|waiter| match waiter {
                PendingWaiter::Elevation(tx) => Some(tx),
                _ => None,
            })
            .is_some_and(|tx| tx.send(verdict).is_ok())
    }

    async fn thaw_elevation(&self, pending_id: &str) {
        let hold = self
            .inner
            .lock()
            .await
            .pending
            .elevation_freezes
            .remove(pending_id);
        if let Some(hold) = hold {
            hold.release().await;
        }
    }

    /// Handles an elevation request: applies the sudo policy, otherwise
    /// registers it as pending and awaits the UI verdict.
    pub async fn request_elevation(
        &self,
        argv: Vec<String>,
        mut ctx: ResolvedRequestContext,
    ) -> ElevateReply {
        let dir = match ElevationDir::of_caller(ctx.ids.pid()) {
            Ok(dir) => dir,
            Err(message) => return blocked_elevation(&message),
        };
        ctx.paths = ctx.paths.merged_with(Some(dir.path.clone()), None, None);
        let mut verdict = self.sudo_decided_verdict(&argv, &ctx).await;
        if verdict.is_none() {
            self.ask_project_files(&ctx, Asks::Any).await;
            verdict = self.sudo_decided_verdict(&argv, &ctx).await;
        }
        match verdict {
            Some(verdict) if verdict.allowed => {
                return self
                    .exec_elevation(&argv, &dir, ctx.paths.home())
                    .await
                    .unwrap_or_else(|err| Self::unrunnable_elevation(&err));
            }
            Some(_) => {
                tracing::info!(argv = %argv.join(" "), "sudo deny (policy)");
                return ElevateReply::denied();
            }
            None => {}
        }
        let command_bytes =
            serde_json::to_string(&render_argv(&argv)).map_or(usize::MAX, |s| s.len());
        if command_bytes > MAX_REVIEWED_COMMAND_BYTES {
            return blocked_elevation(&format!(
                "agent-sandbox: command is too long to review ({command_bytes} bytes, limit \
                 {MAX_REVIEWED_COMMAND_BYTES}); put it in a script and run that with sudo"
            ));
        }
        if let Err(err) = Self::resolve_elevation_argv(&argv) {
            return Self::unrunnable_elevation(&err);
        }
        let guard = match self.acquire_prompt_guard(&ctx, "sudo").await {
            Ok(guard) => guard,
            Err(message) => return blocked_elevation(&message),
        };
        let (tx, rx) = oneshot::channel();
        let ctx = Arc::new(ctx);
        let argv: Arc<[String]> = argv.into();
        let mut inner = self.inner.lock().await;
        let Some(pending) =
            inner
                .pending
                .create(&guard.slot, "elev", || PendingRequest::Elevation {
                    ctx: Arc::clone(&ctx),
                    argv: Arc::clone(&argv),
                })
        else {
            tracing::warn!(
                pending_count = inner.pending.pending.len(),
                "elevation approval blocked (too many pending approvals)"
            );
            return blocked_elevation(TOO_MANY_PENDING);
        };
        inner
            .pending
            .waiters
            .insert(pending.id.clone(), vec![PendingWaiter::Elevation(tx)]);
        if let Some(hold) = guard.freeze {
            inner
                .pending
                .elevation_freezes
                .insert(pending.id.clone(), hold);
        }
        drop(inner);

        let pending_id = pending.id.as_str();
        Self::audit(
            "pending",
            None,
            None,
            &format!("id={pending_id} argv={argv:?}"),
        );
        self.announce(&pending, &ctx).await;

        let reply = match self.wait_for_verdict(&ctx, pending_id, rx).await {
            // Outside the approval window, which covers the decision only.
            Ok(ElevationVerdict::Run) => self
                .exec_elevation(&argv, &dir, ctx.paths.home())
                .await
                .unwrap_or_else(|err| Self::unrunnable_elevation(&err)),
            Ok(ElevationVerdict::Refused(reply)) => reply,
            Err(VerdictExit::ChannelClosed) => ElevateReply::denied(),
            Err(VerdictExit::NoUi) => {
                self.abandon_pending(pending_id).await;
                blocked_elevation(
                    "agent-sandbox: no policy UI registered (agent-sandbox-ui or auto-spawn)",
                )
            }
            Err(VerdictExit::Timeout) => {
                self.abandon_pending(pending_id).await;
                Self::audit("timeout", None, None, pending_id);
                blocked_elevation("agent-sandbox: elevation timed out (no response from policy UI)")
            }
        };
        self.thaw_elevation(pending_id).await;
        reply
    }

    /// Apply a decision to a taken elevation pending.
    pub(super) async fn decide_elevation(
        &self,
        pending_id: &str,
        ctx: &ResolvedRequestContext,
        requested_argv: &[String],
        decision: Decision,
        named: Option<ApprovalTarget>,
    ) -> Decided {
        let Decision {
            wire,
            scope,
            action,
        } = decision;
        let argv = match elevation_target(requested_argv, action, scope, named) {
            Ok(argv) => argv,
            Err(err) => return Decided::PutBack(err.into()),
        };
        let scope_wire = Self::scope_wire_for_context(wire, ctx);
        // Written before the rule argv moves into the scope.
        let approval_detail = (action == DecisionAction::Approve)
            .then(|| format!("id={pending_id} argv={requested_argv:?} rule_argv={argv:?}"));

        let saved_path = if scope == ApprovalScope::Once {
            if action == DecisionAction::Deny {
                Self::audit(
                    action.audit_verb(),
                    None,
                    None,
                    &format!("id={pending_id} argv={argv:?}"),
                );
                self.finish_elevation(
                    pending_id,
                    ElevationVerdict::Refused(ElevateReply::denied()),
                )
                .await;
                return Decided::Done(RpcReply::ScopeAction(ScopeActionReply::ok_sudo(
                    argv.into_owned(),
                    scope,
                    None,
                )));
            }
            None
        } else {
            let reply = self
                .apply_sudo_scope(argv.into_owned(), ctx.ids.uid(), scope, &scope_wire, action)
                .await;
            if !reply.scope_succeeded() {
                return Decided::PutBack(reply);
            }
            if action == DecisionAction::Deny {
                self.finish_elevation(
                    pending_id,
                    ElevationVerdict::Refused(ElevateReply::denied()),
                )
                .await;
                return Decided::Done(reply);
            }
            reply.scope_path()
        };

        if let Some(detail) = approval_detail {
            Self::audit(action.audit_verb(), None, None, &detail);
        }
        self.thaw_elevation(pending_id).await;
        if !self
            .finish_elevation(pending_id, ElevationVerdict::Run)
            .await
        {
            return Decided::Done(RpcReply::from(PolicydError::ElevationAbandoned));
        }
        Decided::Done(RpcReply::ScopeAction(
            ScopeActionReply::ok_elevation_approve(scope, saved_path.map(PathBuf::from)),
        ))
    }
}

fn blocked_elevation(stderr: &str) -> ElevateReply {
    ElevateReply {
        stderr: stderr.into(),
        ..ElevateReply::denied()
    }
}

/// `bytes` as text, replacing invalid UTF-8.
fn lossy_string(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes)
        .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned())
}

/// The rule argv a decision on `requested_argv` applies: the one it names, or
/// the requested command itself.
fn elevation_target(
    requested_argv: &[String],
    action: DecisionAction,
    scope: ApprovalScope,
    named: Option<ApprovalTarget>,
) -> Result<Cow<'_, [String]>, PolicydError> {
    let argv = match named {
        None => Cow::Borrowed(requested_argv),
        Some(ApprovalTarget::SudoCommand { argv }) => Cow::Owned(argv),
        Some(_) => return Err(PolicydError::InvalidDecisionTarget),
    };
    let covered = match action {
        DecisionAction::Approve => SudoRule::argv_allows(&argv, requested_argv),
        DecisionAction::Deny => SudoRule::argv_denies(&argv, requested_argv),
    };
    if !covered || (scope == ApprovalScope::Once && *argv != *requested_argv) {
        return Err(PolicydError::InvalidDecisionTarget);
    }
    Ok(argv)
}
