//! What a policyd restart keeps of the running sandboxes.
//!
//! Two files carry state across a restart, split by one rule:
//!
//! - The *state file* holds what must survive a crash: [`survives_crash`]
//!   registrations (those bound to a launcher), their static filesystem allows
//!   and the running filesystem monitors. [`PolicyStore::commit_registry`] and
//!   [`PolicyStore::persist_static_allow`] rewrite it after every change.
//! - The *handoff* (see `handoff.rs`) holds what only an orderly stop can save:
//!   the proxy's session and flows, and the UI sessions' decisions. It is
//!   written on `SIGTERM`; a daemon that crashes writes none and its successor
//!   starts without them. Verdict caches and network grants are persisted in
//!   neither.
//!
//! [`PolicyStore::restore`] is the one restore entry point. It reads the state
//! file, then the handoff (flows derive their context from the restored
//! registrations), then arms the lifecycle watches. A sandbox whose launcher
//! or filesystem monitor exited while the daemon was down has its scope
//! killed; with the launcher gone it loses its registration too.

use std::{
    collections::{BTreeMap, HashMap},
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
};

use agent_sandbox_core::{FilesystemRule, is_descendant_of};
use serde::{Deserialize, Serialize};
use tracing::warn;

use super::{
    lifecycle::{MonitorRecord, Monitors, ProcessIdentity},
    lock_unpoisoned,
    types::{PolicyStore, SandboxSessionRegistration},
    write_atomic_file,
};

const DEFAULT_STATE_PATH: &str = "/run/agent-sandbox/sandbox-state.json";
const STATE_PATH_ENV: &str = "AGENT_SANDBOX_SANDBOX_STATE";
const DEFAULT_HANDOFF_PATH: &str = "/run/agent-sandbox/policyd-handoff.json";
const HANDOFF_PATH_ENV: &str = "AGENT_SANDBOX_POLICYD_HANDOFF";

/// Whether a registration is kept in the state file, and so survives a crash.
///
/// A registration bound to a launcher can be checked against that process
/// after a restart. One without a launcher has nothing to be checked against
/// and is rebuilt from the next descendant that claims the session.
pub(super) const fn survives_crash(registration: &SandboxSessionRegistration) -> bool {
    ProcessIdentity::launcher_of(registration).is_some()
}

/// Where the restart files live.
#[derive(Clone, Debug)]
pub struct RestartPaths {
    pub state: PathBuf,
    pub handoff: PathBuf,
}

impl RestartPaths {
    /// The paths named by `AGENT_SANDBOX_SANDBOX_STATE` and
    /// `AGENT_SANDBOX_POLICYD_HANDOFF`, else the defaults under
    /// `/run/agent-sandbox`.
    fn from_env() -> Self {
        let path = |variable, default: &str| {
            std::env::var_os(variable).map_or_else(|| PathBuf::from(default), PathBuf::from)
        };

        Self {
            state: path(STATE_PATH_ENV, DEFAULT_STATE_PATH),
            handoff: path(HANDOFF_PATH_ENV, DEFAULT_HANDOFF_PATH),
        }
    }
}

/// The restart files in use, and the static allows to write into the state
/// file.
///
/// The static allows mirror `sandbox_filesystem_static_allow` entries of
/// sandbox sessions, keyed by session id, because the decision state sits
/// behind an async lock that the synchronous registration paths cannot take.
pub(super) struct RestartState {
    paths: RestartPaths,
    static_allow: HashMap<String, Arc<[FilesystemRule]>>,
    /// The state file content last written, so an unchanged state is not
    /// written again.
    written: Vec<u8>,
}

/// State file contents as written.
#[derive(Serialize)]
struct StateView<'a> {
    sessions: BTreeMap<&'a str, &'a SandboxSessionRegistration>,
    static_allow: BTreeMap<&'a str, &'a [FilesystemRule]>,
    monitors: Vec<&'a MonitorRecord>,
}

/// State file contents as read.
#[derive(Deserialize)]
struct LoadedState {
    sessions: BTreeMap<String, SandboxSessionRegistration>,
    static_allow: BTreeMap<String, Vec<FilesystemRule>>,
    /// A state file written without monitors holds none.
    #[serde(default)]
    monitors: Vec<MonitorRecord>,
}

impl RestartState {
    /// Write the state file for `sessions` and `monitors`. A failure is
    /// logged and otherwise ignored: the request that changed the state must
    /// still succeed.
    fn persist(
        &mut self,
        sessions: &HashMap<String, SandboxSessionRegistration>,
        monitors: &Monitors,
    ) {
        let mut view = StateView {
            sessions: BTreeMap::new(),
            static_allow: BTreeMap::new(),
            monitors: monitors.values().flatten().collect(),
        };

        for (id, registration) in sessions {
            if survives_crash(registration) {
                view.sessions.insert(id, registration);

                if let Some(rules) = self.static_allow.get(id) {
                    view.static_allow.insert(id, rules);
                }
            }
        }

        let bytes = match serde_json::to_vec(&view) {
            Ok(bytes) => bytes,
            Err(error) => {
                warn!(%error, "cannot serialize sandbox state");
                return;
            }
        };

        if bytes == self.written {
            return;
        }

        match write_atomic(&self.paths.state, &bytes) {
            Ok(()) => self.written = bytes,
            Err(error) => {
                warn!(%error, path = %self.paths.state.display(), "failed to persist sandbox state");
            }
        }
    }
}

impl PolicyStore {
    /// Restore what the previous daemon left, from the paths named by
    /// `AGENT_SANDBOX_SANDBOX_STATE` and `AGENT_SANDBOX_POLICYD_HANDOFF`,
    /// and keep the state file current from here on.
    pub fn restore(&mut self) {
        self.restore_from(RestartPaths::from_env());
    }

    pub(crate) fn restore_from(&mut self, paths: RestartPaths) {
        let mut state = RestartState {
            paths,
            static_allow: HashMap::new(),
            written: Vec::new(),
        };

        if let Some(loaded) = read_state(&state.paths.state) {
            self.restore_registry(loaded, &mut state);
        }

        // Restored flows derive their context without the restart state.
        self.restore_handoff_from(&state.paths.handoff);
        *lock_unpoisoned(&self.restart) = Some(state);
        self.commit_registry();
    }

    /// The path the handoff is written to.
    pub(super) fn handoff_path(&self) -> io::Result<PathBuf> {
        lock_unpoisoned(&self.restart)
            .as_ref()
            .map(|state| state.paths.handoff.clone())
            .ok_or_else(|| io::Error::other("restart state is not configured"))
    }

    /// The one write path for registry changes: apply `change` to the
    /// registrations, then write the state file and bring the lifecycle
    /// watches in line with the result.
    pub(super) fn update_registry<T>(
        &self,
        change: impl FnOnce(&mut HashMap<String, SandboxSessionRegistration>) -> T,
    ) -> T {
        let result = self.sandbox_sessions.update(change);

        self.commit_registry();
        result
    }

    /// Record the static allows of a sandbox session and write the state file.
    pub(super) fn persist_static_allow(&self, session_id: &str, rules: Arc<[FilesystemRule]>) {
        let mut restart = lock_unpoisoned(&self.restart);

        if let Some(state) = restart.as_mut() {
            state.static_allow.insert(session_id.to_owned(), rules);
            state.persist(
                &self.sandbox_sessions.snapshot(),
                &self.lifecycle.monitors(),
            );
        }
    }

    /// Forget the static allows recorded for sandbox sessions that ended.
    pub(super) fn forget_static_allow(&self, session_ids: &[String]) {
        if let Some(state) = lock_unpoisoned(&self.restart).as_mut() {
            for session_id in session_ids {
                state.static_allow.remove(session_id);
            }
        }
    }

    /// Persist the registrations and monitors and arm a lifecycle watch for
    /// each launcher.
    // The restart lock is taken before the registrations are read, as in
    // `persist_static_allow`, so the two paths cannot deadlock.
    pub(super) fn commit_registry(&self) {
        let mut restart = lock_unpoisoned(&self.restart);
        let sessions = self.sandbox_sessions.snapshot();

        self.lifecycle.sync(&sessions);

        if let Some(state) = restart.as_mut() {
            state.persist(&sessions, &self.lifecycle.monitors());
        }
    }

    /// Reinstate the registrations whose launcher is still the process that
    /// registered them, with their static allows. The scope of a launcher
    /// that exited while the daemon was down is killed.
    fn restore_registry(&mut self, loaded: LoadedState, state: &mut RestartState) {
        let LoadedState {
            sessions: loaded_sessions,
            static_allow,
            monitors,
        } = loaded;
        let lifecycle = &self.lifecycle;

        self.sandbox_sessions.update(|sessions| {
            for (id, registration) in loaded_sessions {
                if !survives_crash(&registration) {
                    continue;
                }

                if ProcessIdentity::launcher_of(&registration)
                    .is_some_and(ProcessIdentity::is_running)
                {
                    sessions.insert(id, adopt_orphaned_root(registration));
                } else {
                    super::lifecycle::report_kill(&id, lifecycle.kill_scope(&registration));
                }
            }
        });

        for monitor in monitors {
            self.lifecycle.adopt_monitor(monitor);
        }

        let registrations = self.sandbox_sessions.snapshot();
        let inner = self.inner.get_mut();

        for (id, rules) in static_allow {
            if registrations.contains_key(&id) {
                let rules: Arc<[FilesystemRule]> = rules.into();
                inner
                    .sandbox_filesystem_static_allow
                    .insert(id.clone(), Arc::clone(&rules));
                state.static_allow.insert(id, rules);
            }
        }
    }
}

/// The registration with a root pid that is no longer inside the launcher's
/// tree cleared, so the next descendant adopts the session.
fn adopt_orphaned_root(mut registration: SandboxSessionRegistration) -> SandboxSessionRegistration {
    if registration.launcher_pid != 0
        && registration.root_pid != 0
        && !is_descendant_of(registration.launcher_pid, registration.root_pid)
    {
        registration.root_pid = 0;
    }

    registration
}

// The file is trusted because it lives in a root-owned directory and is
// written only by root; sandboxes cannot modify it.
fn read_state(path: &Path) -> Option<LoadedState> {
    let content = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
        Err(error) => {
            warn!(%error, path = %path.display(), "ignoring unreadable sandbox state");
            return None;
        }
    };

    match serde_json::from_str(&content) {
        Ok(state) => Some(state),
        Err(error) => {
            warn!(%error, path = %path.display(), "ignoring corrupt sandbox state");
            None
        }
    }
}

/// Replace `path` with `content`, readable by root only.
pub(super) fn write_atomic(path: &Path, content: &[u8]) -> io::Result<()> {
    write_atomic_file(
        path,
        content,
        0o600,
        &path.with_extension("json.tmp"),
        false,
    )
}
