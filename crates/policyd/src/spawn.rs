//! Auto-spawn agent-sandbox-ui via runuser when no policy UI is connected.

use std::{
    collections::HashMap,
    future::Future,
    hash::BuildHasher,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use agent_sandbox_core::graphical_env::{graphical_session_env, tool_path};
use nix::unistd::User;

use crate::{
    store::{PolicyStore, PolicydArgs, evict_oldest},
    wire::UiSpawnContext,
};

const MAX_UI_SPAWN_THROTTLES: usize = 1024;

/// Launch times of recent policy UI spawns by throttle key, shared with the
/// tasks that clear a key when its UI exits at once.
pub(crate) type SpawnThrottle = Arc<Mutex<HashMap<String, Instant>>>;

/// Build the environment for a spawned policy UI: base HOME/USER vars plus the
/// sandbox policy socket and any session/project context, forwarding UI
/// backend configuration and graphical-session variables.
#[must_use]
pub fn ui_spawn_env(
    args: &PolicydArgs,
    user: &User,
    uid: u32,
    home: Option<&Path>,
    cwd: Option<&Path>,
    project_root: Option<&Path>,
    sandbox_session_id: Option<&str>,
) -> HashMap<String, String> {
    let home_dir = home.map_or_else(
        || user.dir.to_string_lossy().into_owned(),
        |h| h.to_string_lossy().into_owned(),
    );

    let mut env = HashMap::from([
        ("HOME".into(), home_dir.clone()),
        ("USER".into(), user.name.clone()),
        ("LOGNAME".into(), user.name.clone()),
        (
            "AGENT_SANDBOX_POLICY_SOCKET".into(),
            args.host_socket.display().to_string(),
        ),
    ]);

    for (key, path) in [
        ("AGENT_SANDBOX_HOME", home),
        ("AGENT_SANDBOX_CWD", cwd),
        ("AGENT_SANDBOX_PROJECT_ROOT", project_root),
    ] {
        if let Some(path) = path {
            env.insert(key.into(), path.to_string_lossy().into_owned());
        }
    }

    if let Some(sandbox_session_id) = sandbox_session_id {
        env.insert(
            "AGENT_SANDBOX_SESSION_ID".into(),
            sandbox_session_id.to_string(),
        );
    }

    // Forward UI backend configuration from the policyd environment.
    // This lets the system administrator control which dialog backend
    // the auto-spawned UI uses via the Nix module option.
    for key in &[
        "AGENT_SANDBOX_UI_BACKEND",
        "AGENT_SANDBOX_QT_DIALOG",
        "AGENT_SANDBOX_ZENITY",
    ] {
        if let Ok(val) = std::env::var(key) {
            env.insert(key.to_string(), val);
        }
    }

    env.extend(graphical_session_env(uid, Some(Path::new(&home_dir))));
    env.insert("AGENT_SANDBOX_UI_PREFER_GRAPHICAL".into(), "1".into());
    let profile_bin = format!("/etc/profiles/per-user/{}/bin", user.name);

    if Path::new(&profile_bin).is_dir() {
        let path = env.get("PATH").cloned().unwrap_or_default();
        env.insert("PATH".into(), format!("{profile_bin}:{path}"));
    }

    env
}

/// Convert an `Option<&Path>` to a lossy String, returning an empty String for
/// None.
fn opt_path_str(path: Option<&Path>) -> String {
    path.map_or_else(String::new, |p| p.to_string_lossy().into_owned())
}

impl PolicyStore {
    /// Spawn the policy UI without holding the store mutex across blocking I/O.
    pub(crate) async fn spawn_policy_ui(&self, spawn: UiSpawnContext<'_>) {
        if spawn.has_matching_ui {
            return;
        }

        let _ui_spawn_guard = self.ui_spawn_lock.lock().await;
        let args = self.args.clone();
        let sandbox_session_id = spawn.sandbox_session_id.map(str::to_owned);
        let home = spawn.home.map(PathBuf::from);
        let cwd = spawn.cwd.map(PathBuf::from);
        let project_root = spawn.project_root.map(PathBuf::from);
        let uid = spawn.uid;
        let throttle = Arc::clone(&self.ui_spawn_last);

        let launched = match tokio::task::spawn_blocking(move || {
            let spawn = UiSpawnContext {
                has_matching_ui: false,
                sandbox_session_id: sandbox_session_id.as_deref(),
                uid,
                home: home.as_deref(),
                cwd: cwd.as_deref(),
                project_root: project_root.as_deref(),
            };

            let mut throttle = throttle.lock().unwrap_or_else(PoisonError::into_inner);
            maybe_spawn_ui(&args, &mut throttle, &spawn)
        })
        .await
        {
            Ok(launched) => launched,
            Err(err) => {
                tracing::warn!(error = %err, "policy UI spawn worker panicked");
                return;
            }
        };

        if let Some(launched) = launched {
            tokio::spawn(report_launch(Arc::clone(&self.ui_spawn_last), launched));
        }
    }

    /// Resolve the uid to run the policy UI as and spawn it when `ui_ready`
    /// reports no registered UI. `base_uid` is the requesting process uid;
    /// when it is missing or 0, fall back to the home directory owner, then
    /// to the sandbox session owner.
    pub(crate) async fn maybe_spawn_ui<U, F>(
        &self,
        ui_ready: U,
        base_uid: Option<u32>,
        home: Option<&Path>,
        cwd: Option<&Path>,
        project_root: Option<&Path>,
        sandbox_session_id: Option<&str>,
    ) where
        U: FnMut() -> F,
        F: Future<Output = bool>,
    {
        let mut ui_ready = ui_ready;

        if ui_ready().await {
            return;
        }

        // Unattributed pendings have no sandbox session, and UI
        // registration requires one: a spawned UI could never serve the
        // pending and would only retry its rejected registration forever.
        // Skip the spawn and let the pending fail closed on timeout.
        if sandbox_session_id.is_none() {
            return;
        }

        let mut spawn_uid = base_uid;

        if spawn_uid.is_none_or(|u| u == 0)
            && let Some(h) = home
        {
            spawn_uid = nix::unistd::User::from_name(&Self::user_for_home(Some(h)))
                .ok()
                .flatten()
                .map(|u| u.uid.as_raw());
        }

        if spawn_uid.is_none_or(|u| u == 0)
            && let Some(session_id) = sandbox_session_id
        {
            spawn_uid = self.session_owner_uid(session_id).filter(|uid| *uid > 0);
        }

        let spawn = UiSpawnContext {
            has_matching_ui: false,
            uid: spawn_uid,
            home,
            cwd,
            project_root,
            sandbox_session_id,
        };

        self.spawn_policy_ui(spawn).await;
    }
}

/// A policy UI that was just launched, waiting for [`report_launch`] to
/// tell an immediate exit from a start.
pub struct LaunchedUi {
    child: tokio::process::Child,
    spawn_key: String,
    uid: u32,
    user: String,
    notify: Option<Command>,
}

/// Launch the policy UI when no matching UI is connected, throttled to the
/// key built from uid, session and paths.
///
/// The launch is not waited on: the returned [`LaunchedUi`] is reported on off
/// the caller's path. Spawn errors are logged and yield `None`.
///
/// Must run inside a tokio runtime.
pub fn maybe_spawn_ui<S: BuildHasher>(
    args: &PolicydArgs,
    ui_spawn_last: &mut HashMap<String, Instant, S>,
    spawn: &UiSpawnContext<'_>,
) -> Option<LaunchedUi> {
    let cmd = args
        .ui_spawn_cmd
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())?;

    if spawn.has_matching_ui {
        return None;
    }

    let Some(uid) = spawn.uid.filter(|u| *u > 0) else {
        tracing::warn!(
            cwd = opt_path_str(spawn.cwd),
            project_root = opt_path_str(spawn.project_root),
            "cannot spawn policy UI (missing uid)"
        );

        return None;
    };

    let spawn_key = format!(
        "{}:{}:{}:{}",
        uid,
        spawn.sandbox_session_id.unwrap_or(""),
        opt_path_str(spawn.cwd),
        opt_path_str(spawn.project_root)
    );

    let now = Instant::now();

    if ui_spawn_last
        .get(&spawn_key)
        .is_some_and(|t| now.duration_since(*t) < Duration::from_secs(10))
    {
        return None;
    }

    ui_spawn_last.insert(spawn_key.clone(), now);
    evict_oldest(ui_spawn_last, MAX_UI_SPAWN_THROTTLES, |instant| *instant);

    let Ok(Some(user)) = User::from_uid(nix::unistd::Uid::from_raw(uid)) else {
        return None;
    };

    let Some(runuser) = tool_path("AGENT_SANDBOX_RUNUSER", "runuser") else {
        tracing::warn!("cannot spawn policy UI (runuser not found)");
        return None;
    };

    let command = build_ui_spawn_command(&runuser, args, &cmd, &user, uid, spawn);

    // Reaped by tokio's orphan queue when dropped, however long it lives.
    let child = match tokio::process::Command::from(command).spawn() {
        Ok(child) => child,
        Err(err) => {
            tracing::warn!(uid, error = %err, "policy UI spawn failed");
            return None;
        }
    };

    let notify = tool_path("AGENT_SANDBOX_NOTIFY_SEND", "notify-send").map(|notify| {
        let env = ui_spawn_env(
            args,
            &user,
            uid,
            spawn.home,
            spawn.cwd,
            spawn.project_root,
            spawn.sandbox_session_id,
        );

        let mut command = Command::new(&runuser);

        command
            .args([
                "-p",
                "-u",
                &user.name,
                "--",
                &notify,
                "agent-sandbox",
                "Approval needed. Respond to the policy prompt.",
            ])
            .envs(env)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        command
    });

    Some(LaunchedUi {
        child,
        spawn_key,
        uid,
        user: user.name,
        notify,
    })
}

/// How long a launched UI may take to exit for the launch to count as
/// failed.
const UI_EARLY_EXIT_WINDOW: Duration = Duration::from_millis(100);

/// Wait up to [`UI_EARLY_EXIT_WINDOW`] for the launched UI to exit. An early
/// exit clears its spawn throttle entry, so the next request launches
/// another; a UI still running is announced with a desktop notification.
async fn report_launch(throttle: SpawnThrottle, mut launched: LaunchedUi) {
    let uid = launched.uid;

    match tokio::time::timeout(UI_EARLY_EXIT_WINDOW, launched.child.wait()).await {
        Ok(Ok(status)) => {
            throttle
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&launched.spawn_key);

            tracing::warn!(
                uid,
                exit_code = ?status.code(),
                "policy UI spawn exited early"
            );
        }

        Ok(Err(err)) => {
            tracing::warn!(uid, error = %err, "policy UI spawn wait failed");
        }

        Err(_) => {
            tracing::info!(uid, user = %launched.user, "spawned policy UI");

            if let Some(notify) = launched.notify.take() {
                let _ = tokio::process::Command::from(notify).spawn();
            }
        }
    }
}

fn build_ui_spawn_command(
    runuser: &str,
    args: &PolicydArgs,
    cmd: &str,
    user: &User,
    uid: u32,
    spawn: &UiSpawnContext<'_>,
) -> std::process::Command {
    let env = ui_spawn_env(
        args,
        user,
        uid,
        spawn.home,
        spawn.cwd,
        spawn.project_root,
        spawn.sandbox_session_id,
    );

    let mut command = std::process::Command::new(runuser);

    command
        .arg("-p")
        .arg("-u")
        .arg(&user.name)
        .arg("--")
        .arg(cmd);

    for (flag, path) in [
        ("--cwd", spawn.cwd),
        ("--home", spawn.home),
        ("--project-root", spawn.project_root),
    ] {
        if let Some(path) = path {
            command.arg(flag).arg(path);
        }
    }

    command
        .env_clear()
        .envs(env)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }

    command
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_command_clears_environment_and_discards_stderr() {
        let args = PolicydArgs {
            host_socket: "/run/agent-sandbox/policy.sock".into(),
            sandbox_socket: "/run/agent-sandbox/shared/sandbox-policy.sock".into(),
            proxy_socket: None,
            proxy_gid: None,
            declarative: "/etc/agent-sandbox/policy.json".into(),
            export_json: "/run/agent-sandbox/policy-state.json".into(),
            export_nix: None,
            approval_timeout: Duration::from_secs(30),
            interactive_approval: true,
            ui_spawn_cmd: Some("/bin/agent-sandbox-ui".into()),
            package_declarative: Vec::new(),
            fs_monitor_cmd: None,
            fs_ignore_static_allows: true,
            syscall_broker_cmd: None,
            fuse_mount_cmd: None,
        };

        let user = User::from_uid(nix::unistd::Uid::current())
            .expect("uid lookup")
            .expect("current user");

        let spawn = UiSpawnContext {
            has_matching_ui: false,
            uid: Some(user.uid.as_raw()),
            home: Some(Path::new("/tmp")),
            cwd: None,
            project_root: None,
            sandbox_session_id: None,
        };

        let command = build_ui_spawn_command(
            "/run/current-system/sw/bin/runuser",
            &args,
            "/bin/agent-sandbox-ui",
            &user,
            user.uid.as_raw(),
            &spawn,
        );

        let debug = format!("{command:?}");
        assert!(!debug.contains("agent-sandbox-ui.log"));
        assert!(debug.contains("runuser"));
    }

    fn launched(script: &str, key: &str) -> LaunchedUi {
        let child = tokio::process::Command::new("/bin/sh")
            .args(["-c", script])
            .kill_on_drop(true)
            .spawn()
            .expect("spawn the stand-in UI");

        LaunchedUi {
            child,
            spawn_key: key.into(),
            uid: 1000,
            user: "user".into(),
            notify: None,
        }
    }

    fn throttled(key: &str) -> SpawnThrottle {
        Arc::new(Mutex::new(HashMap::from([(
            key.to_owned(),
            Instant::now(),
        )])))
    }

    #[tokio::test]
    async fn a_ui_that_exits_at_once_lets_the_next_request_launch_another() {
        let throttle = throttled("early");
        let started = Instant::now();

        report_launch(Arc::clone(&throttle), launched("exit 3", "early")).await;

        assert!(throttle.lock().expect("throttle").is_empty());
        assert!(
            started.elapsed() < UI_EARLY_EXIT_WINDOW,
            "waited out the window"
        );
    }

    #[tokio::test]
    async fn a_ui_that_keeps_running_stays_throttled() {
        let throttle = throttled("running");

        report_launch(Arc::clone(&throttle), launched("exec sleep 30", "running")).await;

        assert!(throttle.lock().expect("throttle").contains_key("running"));
    }
}
