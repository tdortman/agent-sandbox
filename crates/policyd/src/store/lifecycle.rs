//! Host-side lifecycle of a sandbox instance's agent scope.
//!
//! The launcher runs inside a transient user scope named
//! `agent-sandbox-<launcher pid>_<nonce>.scope` and registers the same pid
//! with policyd. This module is the only place that parses that name. It
//! finds the scope of a process, freezes and thaws it around interactive
//! approvals, and kills it when the registered launcher exits, so a sandbox
//! never outlives its launcher whether or not any other gate is running. Once
//! the kill succeeds the registration is dropped as well.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::{self, Write as _},
    path::{Path, PathBuf},
    process::Child,
    sync::{Arc, Mutex, PoisonError},
};

use agent_sandbox_core::socket_owner::process_start_time_ticks;
use tokio::{
    io::{Interest, unix::AsyncFd},
    sync::watch,
    task::AbortHandle,
};
use tracing::{error, info, warn};

use super::{
    access::sandbox_session_static_allow_key,
    clock::{ClockPause, FrozenSince},
    types::{PolicyStore, SandboxSessionRegistration, SessionRegistrations},
};

const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const USER_RUNTIME_ROOT: &str = "/run/user";
const DEFAULT_REGISTRY: &str = "/run/agent-sandbox/cgroup-freeze";

#[derive(Debug, thiserror::Error)]
pub enum CgroupFreezeError {
    #[error("cannot read cgroup for pid {pid}: {source}")]
    ProcessCgroup { pid: u32, source: io::Error },

    #[error("pid {pid} is not in a cgroup v2 hierarchy")]
    NotCgroupV2 { pid: u32 },

    #[error("pid {pid} is not owned by uid {expected_uid} (actual uid {actual_uid})")]
    WrongOwner {
        pid: u32,
        expected_uid: u32,
        actual_uid: u32,
    },

    #[error("pid {pid} is not in an agent-sandbox systemd scope: {path}")]
    UnmanagedScope { pid: u32, path: PathBuf },

    #[error("cgroup freezer path is invalid: {0}")]
    InvalidPath(PathBuf),

    #[error("cannot freeze cgroup {path}: {source}")]
    Freeze { path: PathBuf, source: io::Error },

    #[error("cannot persist cgroup freeze state: {0}")]
    Registry(#[source] io::Error),
}

#[derive(Clone)]
pub struct CgroupFreezeManager {
    state: Arc<Mutex<FreezeState>>,
    clock_pause: Option<Arc<ClockPause>>,
}

/// `holds` tracks the live holds per scope. A count of 0 is a scope whose
/// thaw failed: it stays registered until a later release thaws it.
/// `frozen` carries the keys of `holds` as of the last `cgroup.freeze` write.
struct FreezeState {
    holds: HashMap<PathBuf, ScopeHolds>,
    registry: PathBuf,
    frozen: watch::Sender<BTreeSet<PathBuf>>,
}

impl FreezeState {
    /// Publish the held scopes when they differ from the last publication.
    fn publish_frozen(&self) {
        self.frozen.send_if_modified(|frozen| {
            let changed = frozen.len() != self.holds.len()
                || !frozen.iter().all(|path| self.holds.contains_key(path));

            if changed {
                *frozen = self.holds.keys().cloned().collect();
            }

            changed
        });
    }
}

/// How many approvals keep a scope frozen, and where the frozen time that
/// has not been rewound yet starts (when the clock pause is on).
#[derive(Clone)]
struct ScopeHolds {
    count: usize,
    frozen_since: Option<FrozenSince>,
}

pub struct CgroupFreezeHold {
    manager: CgroupFreezeManager,
    path: Option<PathBuf>,
}

impl CgroupFreezeManager {
    #[must_use]
    pub fn new() -> Self {
        Self::new_with_recovery(true)
    }

    #[must_use]
    pub fn new_without_recovery() -> Self {
        Self::new_with_recovery(false)
    }

    fn new_with_recovery(recover: bool) -> Self {
        let registry = std::env::var_os("AGENT_SANDBOX_CGROUP_FREEZE_STATE")
            .map_or_else(|| PathBuf::from(DEFAULT_REGISTRY), PathBuf::from);

        if recover && let Err(error) = thaw_stale_registry(&registry) {
            warn!(%error, "failed to recover stale cgroup freeze registry");
        }

        Self::with_registry(registry)
    }

    /// A manager with no holds that records them in `registry`.
    fn with_registry(registry: PathBuf) -> Self {
        Self {
            state: Arc::new(Mutex::new(FreezeState {
                holds: HashMap::new(),
                registry,
                frozen: watch::Sender::default(),
            })),
            clock_pause: None,
        }
    }

    /// Watch the scopes held frozen: every scope with a hold, and every scope
    /// whose failed thaw is retained. The value changes after the
    /// `cgroup.freeze` write that freezes or thaws a scope.
    pub(crate) fn watch_frozen(&self) -> watch::Receiver<BTreeSet<PathBuf>> {
        self.locked().frozen.subscribe()
    }

    /// Rewind the sandbox clocks over every freeze, so they do not run ahead
    /// while the scope is frozen.
    #[must_use]
    pub fn with_clock_pause(mut self) -> Self {
        self.clock_pause = Some(Arc::new(ClockPause::open()));
        self
    }

    /// Freeze the agent-sandbox scope containing `pid` and share a hold with
    /// other approvals for the same scope. The scope lookup, the registry
    /// write and the `cgroup.freeze` write run on a blocking thread.
    pub async fn acquire(
        &self,
        pid: Option<u32>,
        expected_uid: Option<u32>,
    ) -> Result<Option<CgroupFreezeHold>, CgroupFreezeError> {
        let Some(pid) = pid else {
            return Ok(None);
        };

        let manager = self.clone();

        tokio::task::spawn_blocking(move || {
            let path = cgroup_for_pid(pid, expected_uid)?;
            manager.hold(path).map(Some)
        })
        .await
        .expect("cgroup freeze task does not panic")
    }

    /// Count one more hold on `path`, freezing it when it has none.
    pub(crate) fn hold(&self, path: PathBuf) -> Result<CgroupFreezeHold, CgroupFreezeError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let previous = state.holds.get(&path).cloned();
        let count = previous.as_ref().map_or(0, |scope| scope.count);

        state.holds.insert(path.clone(), ScopeHolds {
            count: count + 1,
            frozen_since: previous
                .as_ref()
                .and_then(|scope| scope.frozen_since.clone()),
        });

        let frozen = persist_registry(&state.registry, state.holds.keys()).and_then(|()| {
            if count == 0 {
                set_frozen(&path, true)
            } else {
                Ok(())
            }
        });

        if let Err(error) = frozen {
            match previous {
                Some(scope) => state.holds.insert(path, scope),
                None => state.holds.remove(&path),
            };
            let _ = persist_registry(&state.registry, state.holds.keys());

            return Err(error);
        }

        // A scope whose failed thaw is retained stays frozen from its last
        // rewind; only a thawed scope starts a new freeze.
        if previous.is_none()
            && self.clock_pause.is_some()
            && let Some(scope) = state.holds.get_mut(&path)
        {
            scope.frozen_since = Some(FrozenSince::requested(&path));
        }

        state.publish_frozen();
        drop(state);

        Ok(CgroupFreezeHold {
            manager: self.clone(),
            path: Some(path),
        })
    }

    /// Drop one hold on `path`, thawing the scope with the last one after
    /// rewinding its clocks. A scope whose cgroup is gone has nothing left to
    /// thaw. A thaw that still fails after one retry leaves the scope in the
    /// registry with no holds, so the next acquire and release, or a restart,
    /// thaws it.
    ///
    /// The rewind scans the scope's processes and calls into the kernel, so
    /// it runs without the state lock. The last hold stays counted meanwhile:
    /// an approval that holds the scope again in that window keeps it frozen,
    /// and the rewind's end is recorded so the next one starts there.
    fn release(&self, path: &Path) {
        let since = {
            let mut state = self.locked();

            match state.holds.get_mut(path) {
                Some(scope) if scope.count > 1 => {
                    scope.count -= 1;
                    persist_after_release(&state);

                    return;
                }

                Some(scope) if scope.count == 1 => scope.frozen_since.clone(),

                _ => {
                    persist_after_release(&state);

                    return;
                }
            }
        };

        let rewound = self
            .clock_pause
            .as_ref()
            .zip(since.as_ref())
            .and_then(|(clock_pause, since)| clock_pause.rewind_frozen_time(path, since));

        let mut state = self.locked();

        if let Some(scope) = state.holds.get_mut(path) {
            if let Some((end, since)) = rewound.zip(scope.frozen_since.as_mut()) {
                since.rewound_to(end);
            }

            if scope.count > 1 {
                scope.count -= 1;
            } else if let Err(error) = thaw(path) {
                if cgroup_is_gone(&error) {
                    // A cgroup that no longer exists has nothing left to thaw.
                    state.holds.remove(path);
                } else {
                    error!(
                        %error,
                        path = %path.display(),
                        "failed to thaw cgroup after approval; retaining recovery state"
                    );
                    scope.count = 0;
                }
            } else {
                state.holds.remove(path);
            }
        }

        state.publish_frozen();
        persist_after_release(&state);
        drop(state);
    }

    fn locked(&self) -> std::sync::MutexGuard<'_, FreezeState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn persist_after_release(state: &FreezeState) {
    if let Err(error) = persist_registry(&state.registry, state.holds.keys()) {
        warn!(%error, "failed to persist cgroup freeze state after release");
    }
}

impl Default for CgroupFreezeManager {
    fn default() -> Self {
        Self::new()
    }
}

/// Thaw the stale cgroup freeze registry, if any.
///
/// The registry path honours `AGENT_SANDBOX_CGROUP_FREEZE_STATE`.
///
/// # Errors
///
/// Returns an error when the registry cannot be read or thawed.
pub fn cleanup_cgroup_freeze() -> Result<(), CgroupFreezeError> {
    let registry = std::env::var_os("AGENT_SANDBOX_CGROUP_FREEZE_STATE")
        .map_or_else(|| PathBuf::from(DEFAULT_REGISTRY), PathBuf::from);

    thaw_stale_registry(&registry)
}

impl CgroupFreezeHold {
    /// Drop the hold and wait until the thaw it may trigger has run.
    pub async fn release(mut self) {
        let Some(path) = self.path.take() else {
            return;
        };

        let manager = self.manager.clone();

        tokio::task::spawn_blocking(move || manager.release(&path))
            .await
            .expect("cgroup thaw task does not panic");
    }
}

impl Drop for CgroupFreezeHold {
    fn drop(&mut self) {
        let Some(path) = self.path.take() else {
            return;
        };

        let manager = self.manager.clone();

        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn_blocking(move || manager.release(&path));
        } else {
            manager.release(&path);
        }
    }
}

fn cgroup_for_pid(pid: u32, expected_uid: Option<u32>) -> Result<PathBuf, CgroupFreezeError> {
    if let Some(expected_uid) = expected_uid {
        let actual_uid = process_uid(pid)?;

        if actual_uid != expected_uid {
            return Err(CgroupFreezeError::WrongOwner {
                pid,
                expected_uid,
                actual_uid,
            });
        }
    }

    let path = process_cgroup(pid)?;

    if !is_agent_scope(&path) {
        return Err(CgroupFreezeError::UnmanagedScope { pid, path });
    }

    if !path.join("cgroup.freeze").is_file() {
        return Err(CgroupFreezeError::InvalidPath(path));
    }

    Ok(path)
}

/// The cgroup v2 directory `pid` belongs to.
pub(super) fn process_cgroup(pid: u32) -> Result<PathBuf, CgroupFreezeError> {
    let contents = fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .map_err(|source| CgroupFreezeError::ProcessCgroup { pid, source })?;

    let Some(relative) = contents.lines().find_map(|line| {
        let (hierarchy, path) = line.split_once("::")?;
        (hierarchy == "0").then_some(path)
    }) else {
        return Err(CgroupFreezeError::NotCgroupV2 { pid });
    };

    Ok(Path::new(CGROUP_ROOT).join(relative.trim_start_matches('/')))
}

/// The cgroup of `pid` when it is an agent sandbox scope.
pub(super) fn agent_scope_cgroup(pid: u32) -> Option<PathBuf> {
    process_cgroup(pid).ok().filter(|path| is_agent_scope(path))
}

/// The real uid `pid` runs as.
pub(super) fn process_uid(pid: u32) -> Result<u32, CgroupFreezeError> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|source| CgroupFreezeError::ProcessCgroup { pid, source })?;

    let uid = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|line| line.split_whitespace().next())
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| CgroupFreezeError::ProcessCgroup {
            pid,
            source: io::Error::new(io::ErrorKind::InvalidData, "missing process uid"),
        })?;

    Ok(uid)
}

/// The launcher pid in an `agent-sandbox-<pid>_<nonce>.scope` unit name.
fn scope_name_owner_pid(name: &str) -> Option<u32> {
    let (pid, nonce) = name
        .strip_prefix("agent-sandbox-")?
        .strip_suffix(".scope")?
        .split_once('_')?;

    if nonce.is_empty() || !nonce.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }

    pid.parse().ok()
}

/// Whether `path` is an agent scope or lies inside one.
fn is_agent_scope(path: &Path) -> bool {
    path.components()
        .any(|component| scope_name_owner_pid(&component.as_os_str().to_string_lossy()).is_some())
}

/// The launcher pid of the agent scope `path` names, when its leaf is one.
pub(super) fn scope_owner_pid(path: &Path) -> Option<u32> {
    scope_name_owner_pid(&path.file_name()?.to_string_lossy())
}

fn set_frozen(path: &Path, frozen: bool) -> Result<(), CgroupFreezeError> {
    let freeze_path = path.join("cgroup.freeze");

    fs::write(&freeze_path, if frozen { "1" } else { "0" }).map_err(|source| {
        CgroupFreezeError::Freeze {
            path: path.to_path_buf(),
            source,
        }
    })
}

/// Thaw `path`, trying the write a second time when the first failed for a
/// reason other than the cgroup being gone.
fn thaw(path: &Path) -> Result<(), CgroupFreezeError> {
    match set_frozen(path, false) {
        Err(error) if !cgroup_is_gone(&error) => set_frozen(path, false),
        result => result,
    }
}

/// Whether the freeze write failed because the cgroup no longer exists.
fn cgroup_is_gone(error: &CgroupFreezeError) -> bool {
    matches!(error, CgroupFreezeError::Freeze { source, .. } if source.kind() == io::ErrorKind::NotFound)
}

fn persist_registry<'a>(
    registry: &Path,
    paths: impl Iterator<Item = &'a PathBuf>,
) -> Result<(), CgroupFreezeError> {
    let Some(parent) = registry.parent() else {
        return Err(CgroupFreezeError::Registry(io::Error::new(
            io::ErrorKind::InvalidInput,
            "registry has no parent",
        )));
    };

    fs::create_dir_all(parent).map_err(CgroupFreezeError::Registry)?;
    let mut contents = String::new();

    for path in paths {
        writeln!(&mut contents, "{}", path.display()).expect("writing to String cannot fail");
    }

    let tmp = registry.with_extension("tmp");
    fs::write(&tmp, contents).map_err(CgroupFreezeError::Registry)?;
    fs::rename(tmp, registry).map_err(CgroupFreezeError::Registry)
}

fn thaw_stale_registry(registry: &Path) -> Result<(), CgroupFreezeError> {
    let contents = match fs::read_to_string(registry) {
        Ok(contents) => contents,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(CgroupFreezeError::Registry(error)),
    };

    let mut first_error = None;

    for path in contents.lines().map(Path::new) {
        if !path.starts_with(CGROUP_ROOT) {
            continue;
        }

        if let Err(error) = set_frozen(path, false)
            && !cgroup_is_gone(&error)
            && first_error.is_none()
        {
            first_error = Some(error);
        }
    }

    if let Some(error) = first_error {
        return Err(error);
    }

    match fs::remove_file(registry) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(CgroupFreezeError::Registry(error)),
    }
}

/// A registered launcher: its pid and the kernel start time that tells it
/// apart from a later process that reuses the pid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Launcher {
    pid: u32,
    start_ticks: u64,
}

impl Launcher {
    /// The launcher a registration is bound to, if it has one.
    pub(super) const fn of(registration: &SandboxSessionRegistration) -> Option<Self> {
        match registration.launcher {
            crate::store::types::LauncherBinding::Unbound => None,
            crate::store::types::LauncherBinding::Bound { pid, start_ticks } => {
                Some(Self { pid, start_ticks })
            }
        }
    }

    /// Whether the registered process is still running.
    pub(super) fn is_running(self) -> bool {
        process_start_time_ticks(self.pid)
            .is_some_and(|ticks| ticks > 0 && ticks == self.start_ticks)
    }
}

/// Whether `scope` is the agent scope launcher `launcher_pid` created for
/// `owner_uid` under the cgroup tree at `root`: the leaf is named for the
/// launcher and the scope sits under the owner's user manager. This is what
/// keeps a kill away from the user's session scope and from other users'
/// sandboxes.
fn is_launcher_scope(root: &Path, scope: &Path, launcher_pid: u32, owner_uid: u32) -> bool {
    let user_manager = format!("user@{owner_uid}.service");

    scope.starts_with(root)
        && scope_owner_pid(scope) == Some(launcher_pid)
        && scope
            .components()
            .any(|component| component.as_os_str() == user_manager.as_str())
}

/// Kills a sandbox's scope once its registered launcher exits.
///
/// One pidfd watch per registered launcher runs on the tokio runtime. The
/// watches are reconciled against the registry by [`Self::sync`], so a
/// registration armed before a restart is armed again after it.
pub(super) struct ScopeLifecycle {
    sessions: Arc<SessionRegistrations>,
    cgroup_root: PathBuf,
    /// Where per-user runtime directories live; a sandbox is scoped only when
    /// its owner's user manager answers there.
    runtime_root: PathBuf,
    watches: Mutex<HashMap<String, LauncherWatch>>,
    /// Sandboxes whose scope was killed, waiting for the store to drop their
    /// registrations; see [`Self::take_ended`].
    ended: Arc<Mutex<Vec<EndedSession>>>,
    /// Sessions with a filesystem monitor policyd runs, at most one each.
    monitors: Arc<Mutex<HashSet<String>>>,
    /// Where the processes' user namespaces are read.
    proc_root: PathBuf,
}

struct LauncherWatch {
    launcher: Launcher,
    task: AbortHandle,
}

/// A registration whose launcher exited and whose scope was killed.
struct EndedSession {
    id: String,
    launcher: Launcher,
}

impl ScopeLifecycle {
    pub(super) fn new(
        sessions: Arc<SessionRegistrations>,
        cgroup_root: PathBuf,
        runtime_root: PathBuf,
    ) -> Self {
        Self {
            sessions,
            cgroup_root,
            runtime_root,
            watches: Mutex::new(HashMap::new()),
            ended: Arc::new(Mutex::new(Vec::new())),
            monitors: Arc::new(Mutex::new(HashSet::new())),
            proc_root: PathBuf::from("/proc"),
        }
    }

    /// The sandboxes that ended since the last call.
    fn take_ended(&self) -> Vec<EndedSession> {
        std::mem::take(&mut *self.ended.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Whether the watch of `session_id` has handled its launcher's exit.
    #[cfg(test)]
    pub(super) fn watch_finished(&self, session_id: &str) -> bool {
        self.watches
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(session_id)
            .is_some_and(|watch| watch.task.is_finished())
    }

    pub(super) fn host(sessions: Arc<SessionRegistrations>) -> Self {
        Self::new(
            sessions,
            PathBuf::from(CGROUP_ROOT),
            PathBuf::from(USER_RUNTIME_ROOT),
        )
    }

    /// Make the watches match `registrations`: one per launcher-bound
    /// registration, none for removed or re-bound ones.
    pub(super) fn sync(&self, registrations: &HashMap<String, SandboxSessionRegistration>) {
        let mut watches = self.watches.lock().unwrap_or_else(PoisonError::into_inner);

        watches.retain(|id, watch| {
            let current = registrations.get(id).and_then(Launcher::of);

            if current != Some(watch.launcher) {
                watch.task.abort();
            }

            current == Some(watch.launcher)
        });

        for (id, registration) in registrations {
            let Some(launcher) = Launcher::of(registration) else {
                continue;
            };

            if watches.contains_key(id) {
                continue;
            }

            let Ok(runtime) = tokio::runtime::Handle::try_current() else {
                warn!(session = %id, "no async runtime; sandbox scope is not watched");
                continue;
            };

            if !self
                .runtime_root
                .join(format!("{}/systemd/private", registration.owner_uid))
                .exists()
            {
                warn!(
                    session = %id,
                    uid = registration.owner_uid,
                    "no user manager for the sandbox owner; the sandbox runs unscoped and cannot \
                     be killed when its launcher exits"
                );
            }

            let task = runtime
                .spawn(kill_scope_after_exit(
                    Arc::clone(&self.sessions),
                    Arc::clone(&self.ended),
                    self.cgroup_root.clone(),
                    id.clone(),
                    launcher,
                ))
                .abort_handle();

            watches.insert(id.clone(), LauncherWatch { launcher, task });
        }
    }

    /// Whether the scope `pid` runs in is the launcher scope of
    /// `registration`, and therefore dies with its launcher.
    pub(super) fn dies_with_launcher(
        &self,
        registration: &SandboxSessionRegistration,
        pid: u32,
    ) -> bool {
        let Some(launcher_pid) = registration.launcher.pid() else {
            return false;
        };
        process_cgroup(pid).is_ok_and(|scope| {
            is_launcher_scope(
                &self.cgroup_root,
                &scope,
                launcher_pid,
                registration.owner_uid,
            )
        })
    }

    /// Kill the scope of `registration`'s launcher; see [`kill_scope`].
    pub(super) fn kill_scope(&self, registration: &SandboxSessionRegistration) -> io::Result<bool> {
        kill_scope(&self.cgroup_root, registration)
    }

    /// Whether a host-socket peer may be a sandboxed process. Every sandbox
    /// runs in a user namespace of its own, so a peer outside policyd's is
    /// one; a peer whose namespace cannot be read is treated the same.
    pub(super) fn peer_may_be_sandboxed(&self, pid: u32) -> bool {
        let user_namespace =
            |process: &str| fs::read_link(self.proc_root.join(process).join("ns/user"));

        match (user_namespace("self"), user_namespace(&pid.to_string())) {
            (Ok(own), Ok(peer)) => own != peer,
            _ => true,
        }
    }

    /// Record a filesystem monitor for `mount_namespace`. False when the
    /// namespace already has one.
    pub(super) fn claim_monitor(&self, mount_namespace: &str) -> bool {
        self.monitors
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(mount_namespace.to_owned())
    }

    pub(super) fn release_monitor(&self, mount_namespace: &str) {
        self.monitors
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(mount_namespace);
    }

    /// Reap `monitor`, the filesystem monitor of the sandbox in
    /// `mount_namespace`, whose agent is `agent`. A sandbox runs ungated
    /// without its monitor, so when the monitor exits while the agent still
    /// runs the scope of the sandbox's session is killed. The namespace's
    /// claim is released when the monitor exits.
    pub(super) fn watch_monitor(
        &self,
        monitor: Child,
        mount_namespace: String,
        session_id: Option<String>,
        agent: u32,
    ) {
        let watch = MonitorWatch {
            sessions: Arc::clone(&self.sessions),
            monitors: Arc::clone(&self.monitors),
            cgroup_root: self.cgroup_root.clone(),
            launcher: session_id.as_ref().and_then(|session_id| {
                self.sessions
                    .snapshot()
                    .get(session_id)
                    .and_then(Launcher::of)
            }),
            agent,
            agent_start_ticks: process_start_time_ticks(agent).filter(|ticks| *ticks > 0),
            mount_namespace,
            session_id,
        };

        std::thread::spawn(move || watch.run(monitor));
    }
}

/// What the thread reaping a filesystem monitor needs once the monitor exits.
struct MonitorWatch {
    sessions: Arc<SessionRegistrations>,
    monitors: Arc<Mutex<HashSet<String>>>,
    cgroup_root: PathBuf,
    mount_namespace: String,
    session_id: Option<String>,
    /// The launcher the session was bound to when the monitor started; a
    /// session re-registered by another launcher is another sandbox.
    launcher: Option<Launcher>,
    agent: u32,
    agent_start_ticks: Option<u64>,
}

impl MonitorWatch {
    fn run(self, mut monitor: Child) {
        let status = monitor.wait();
        let session = self.session_id.as_deref().unwrap_or("none");

        self.monitors
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.mount_namespace);

        if !self.agent_running() {
            info!(session, "filesystem monitor exited with its sandbox");
            return;
        }

        error!(
            session,
            ?status,
            "filesystem monitor exited while its sandbox was running; killing the sandbox"
        );

        let registration = self.session_id.as_ref().and_then(|session_id| {
            self.sessions
                .snapshot()
                .get(session_id)
                .filter(|registration| Launcher::of(registration) == self.launcher)
                .cloned()
        });

        match registration.map_or(Ok(false), |registration| {
            kill_scope(&self.cgroup_root, &registration)
        }) {
            Ok(true) => info!(session, "killed the sandbox scope"),
            Ok(false) => error!(
                session,
                "the sandbox has no scope to kill and keeps running without its monitor"
            ),
            Err(error) => error!(
                %error,
                session,
                "cannot kill the sandbox scope; it keeps running without its monitor"
            ),
        }
    }

    fn agent_running(&self) -> bool {
        self.agent_start_ticks
            .is_some_and(|ticks| process_start_time_ticks(self.agent) == Some(ticks))
    }
}

/// How deep below the user manager the launcher's scope is searched for.
const SCOPE_SEARCH_DEPTH: usize = 3;

/// The scope launcher `launcher_pid` created for `owner_uid`, found by name
/// in the owner's user manager.
fn find_launcher_scope(root: &Path, owner_uid: u32, launcher_pid: u32) -> Option<PathBuf> {
    let mut level = vec![root.join(format!(
        "user.slice/user-{owner_uid}.slice/user@{owner_uid}.service"
    ))];

    for _ in 0..SCOPE_SEARCH_DEPTH {
        let mut next = Vec::new();

        for entries in level.iter().filter_map(|dir| fs::read_dir(dir).ok()) {
            for entry in entries.flatten() {
                let path = entry.path();

                if scope_owner_pid(&path) == Some(launcher_pid) {
                    return Some(path);
                }

                if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                    next.push(path);
                }
            }
        }

        level = next;
    }

    None
}

/// Kill the agent scope the registration's launcher created: the scope
/// recorded in the registration when it is the launcher's own, else the one
/// found by the launcher's name. `Ok(false)` means there is no such scope and
/// nothing was touched; a scope that is already gone counts as killed.
fn kill_scope(root: &Path, registration: &SandboxSessionRegistration) -> io::Result<bool> {
    let Some(launcher_pid) = registration.launcher.pid() else {
        return Ok(false);
    };
    let recorded = registration
        .cgroup
        .as_deref()
        .filter(|scope| is_launcher_scope(root, scope, launcher_pid, registration.owner_uid));

    let Some(scope) = recorded
        .map(Path::to_path_buf)
        .or_else(|| find_launcher_scope(root, registration.owner_uid, launcher_pid))
    else {
        return Ok(false);
    };

    match OpenOptions::new()
        .write(true)
        .open(scope.join("cgroup.kill"))
        .and_then(|mut kill| kill.write_all(b"1"))
    {
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                || error.raw_os_error() == Some(nix::libc::ENODEV) =>
        {
            Ok(true)
        }
        result => result.map(|()| true),
    }
}

impl Drop for ScopeLifecycle {
    fn drop(&mut self) {
        for watch in self
            .watches
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
        {
            watch.task.abort();
        }
    }
}

/// Wait for `launcher` to exit, then kill the scope its registration still
/// names. The registration is read after the exit, so a scope recorded after
/// arming is covered; a registration re-bound to another launcher is left to
/// that launcher's own watch. A session whose scope was killed is queued as
/// ended; one with no scope, or whose kill failed, stays registered so its
/// surviving processes keep their attribution.
async fn kill_scope_after_exit(
    sessions: Arc<SessionRegistrations>,
    ended: Arc<Mutex<Vec<EndedSession>>>,
    cgroup_root: PathBuf,
    session_id: String,
    launcher: Launcher,
) {
    if let Err(error) = wait_for_exit(launcher).await {
        warn!(%error, session = %session_id, "cannot watch the sandbox launcher");
        return;
    }

    let registration = sessions
        .snapshot()
        .get(&session_id)
        .filter(|registration| Launcher::of(registration) == Some(launcher))
        .cloned();

    if let Some(registration) = registration {
        let outcome = kill_scope(&cgroup_root, &registration);
        let killed = matches!(outcome, Ok(true));

        report_kill(&session_id, outcome);

        if killed {
            ended
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(EndedSession {
                    id: session_id,
                    launcher,
                });
        }
    }
}

/// Log the outcome of killing the scope of an exited launcher.
pub(super) fn report_kill(session_id: &str, outcome: io::Result<bool>) {
    match outcome {
        Ok(true) => info!(session = %session_id, "sandbox launcher exited; killed its scope"),
        Ok(false) => {
            info!(session = %session_id, "sandbox launcher exited; it has no scope to kill");
        }
        Err(error) => {
            warn!(%error, session = %session_id, "cannot kill the scope of an exited launcher");
        }
    }
}

/// Resolve once `launcher` has exited. A launcher that is already gone, or
/// whose pid now belongs to another process, counts as exited.
async fn wait_for_exit(launcher: Launcher) -> io::Result<()> {
    let pidfd = match agent_sandbox_sysutil::pidfd_open(launcher.pid) {
        Ok(pidfd) => pidfd,
        Err(error) if error.raw_os_error() == Some(nix::libc::ESRCH) => return Ok(()),
        Err(error) => return Err(error),
    };

    // The pidfd pins the pid only from the open on, so the process must
    // still be the registered one afterwards.
    if !launcher.is_running() {
        return Ok(());
    }

    // SAFETY: `pidfd` is an `OwnedFd`, open until the `AsyncFd` owning it is
    // dropped.
    #[allow(unsafe_code, reason = "AsyncFd registration is unsafe")]
    let pidfd = unsafe { AsyncFd::register_with_interest(pidfd, Interest::READABLE) }?;
    pidfd.readable().await.map(drop)
}

impl PolicyStore {
    /// Whether the sandbox of `session_id`, whose process is `pid`, stops
    /// entirely when its launcher exits: the registration is bound to a
    /// launcher whose own scope `pid` runs in.
    pub(super) fn launcher_scope_stops_sandbox(&self, session_id: Option<&str>, pid: u32) -> bool {
        let sessions = self.sandbox_sessions.snapshot();

        session_id
            .and_then(|id| sessions.get(id))
            .is_some_and(|registration| {
                Launcher::of(registration).is_some()
                    && self.lifecycle.dies_with_launcher(registration, pid)
            })
    }

    /// Whether a host-socket peer may be a sandboxed process; see
    /// [`ScopeLifecycle::peer_may_be_sandboxed`].
    pub(crate) fn peer_may_be_sandboxed(&self, pid: u32) -> bool {
        self.lifecycle.peer_may_be_sandboxed(pid)
    }

    /// Read process user namespaces from `proc_root` instead of `/proc`.
    #[cfg(test)]
    pub(crate) fn with_proc_root(mut self, proc_root: PathBuf) -> Self {
        self.lifecycle.proc_root = proc_root;
        self
    }

    /// Record cgroup freezes in `registry` instead of the host's registry.
    #[cfg(test)]
    pub(crate) fn with_freeze_registry(mut self, registry: PathBuf) -> Self {
        self.cgroup_freeze = CgroupFreezeManager::with_registry(registry);
        self
    }

    /// Drop the registrations of sandboxes whose scope was killed after their
    /// launcher exited, with their filesystem exports and static allows. A
    /// registration that a new launcher has re-bound since is kept.
    pub(crate) async fn reap_ended_sessions(&self) {
        let ended = self.lifecycle.take_ended();

        if ended.is_empty() {
            return;
        }

        let removed = self.update_registry(|sessions| {
            let mut removed = Vec::new();

            for session in ended {
                if sessions.get(&session.id).and_then(Launcher::of) == Some(session.launcher) {
                    sessions.remove(&session.id);
                    removed.push(session.id);
                }
            }

            removed
        });

        Self::blocking(|| {
            for session_id in &removed {
                self.remove_session_filesystem_export(session_id);
            }
        });
        self.forget_static_allow(&removed);

        let mut inner = self.inner.lock().await;

        for session_id in &removed {
            inner
                .sandbox_filesystem_static_allow
                .remove(&sandbox_session_static_allow_key(session_id));
        }
    }
}

/// A launcher process with one child standing in for the sandbox's peer,
/// and a fake cgroup tree holding the launcher's agent scope.
#[cfg(test)]
pub(super) mod fixture {
    use std::{
        io::{BufRead, BufReader},
        process::{Child, Command, Stdio},
        time::Duration,
    };

    use tempfile::TempDir;

    use super::{PolicyStore, ScopeLifecycle, fs};
    use crate::store::test_args;

    pub(in crate::store) struct FakeSandbox {
        launcher: Child,
        pub(in crate::store) peer: u32,
        root: TempDir,
        scope: std::path::PathBuf,
    }

    impl FakeSandbox {
        pub(in crate::store) fn start() -> Self {
            let uid = nix::unistd::getuid().as_raw();
            let mut launcher = Command::new("sh")
                .args(["-c", "sleep 60 & echo $!; wait"])
                .stdout(Stdio::piped())
                .spawn()
                .expect("spawn launcher");
            let mut line = String::new();

            BufReader::new(launcher.stdout.take().expect("launcher stdout"))
                .read_line(&mut line)
                .expect("peer pid line");

            let peer = line.trim().parse().expect("peer pid");
            let root = tempfile::tempdir().expect("cgroup root");
            let scope = root.path().join(format!(
                "user.slice/user-{uid}.slice/user@{uid}.service/app.slice/agent-sandbox-{}_7.scope",
                launcher.id()
            ));

            fs::create_dir_all(&scope).expect("scope directory");
            fs::write(scope.join("cgroup.kill"), "").expect("kill file");

            Self {
                launcher,
                peer,
                root,
                scope,
            }
        }

        pub(in crate::store) fn launcher_pid(&self) -> u32 {
            self.launcher.id()
        }

        pub(in crate::store) fn root(&self) -> &std::path::Path {
            self.root.path()
        }

        /// Record the fake scope as the cgroup of `session_id`'s registration.
        pub(in crate::store) fn record_scope(&self, store: &PolicyStore, session_id: &str) {
            store.update_registry(|sessions| {
                sessions
                    .get_mut(session_id)
                    .expect("registered session")
                    .cgroup = Some(self.scope.clone());
            });
        }

        /// What the scope's `cgroup.kill` file received.
        pub(in crate::store) fn kill_file(&self) -> String {
            fs::read_to_string(self.scope.join("cgroup.kill")).expect("read kill file")
        }

        pub(in crate::store) fn end_launcher(&mut self) {
            self.launcher.kill().expect("kill launcher");
            self.launcher.wait().expect("reap launcher");
        }
    }

    impl Drop for FakeSandbox {
        fn drop(&mut self) {
            let _ = self.launcher.kill();
            let _ = self.launcher.wait();
            let _ = Command::new("kill").arg(self.peer.to_string()).status();
        }
    }

    /// A store whose scopes live under the fake cgroup tree at `root`, with
    /// its sockets and export directory there too.
    pub(in crate::store) fn store_over(root: &std::path::Path) -> PolicyStore {
        let mut store = PolicyStore::new(test_args(
            root.join("host.sock"),
            root.join("shared/sandbox.sock"),
            root.join("declarative.json"),
            root.join("export.json"),
            Duration::from_secs(30),
            true,
        ));

        store.lifecycle = ScopeLifecycle::new(
            store.sandbox_sessions.clone(),
            root.to_path_buf(),
            root.join("run-user"),
        );
        store
    }

    /// Poll `condition` for up to five seconds.
    pub(in crate::store) async fn eventually(condition: impl Fn() -> bool) {
        for _ in 0..100 {
            if condition() {
                return;
            }

            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        panic!("condition not reached within five seconds");
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs::File,
        sync::{
            atomic::{AtomicBool, Ordering},
            mpsc,
        },
        thread,
        time::Duration,
    };

    use agent_sandbox_core::{
        FileAccess, FilesystemRule, ProcessIds, ResolvedRequestContext, SandboxPaths,
    };
    use tempfile::tempdir;

    use super::*;
    use crate::store::{
        clock::{
            NamespaceId, TimeRewinder,
            tests::{RecordingRewinder, is_about, own_namespace, stopped_for, write_procs},
        },
        restart::RestartPaths,
        types::ExportReader,
    };

    fn manager_for(path: &Path, registry: &Path, count: usize) -> CgroupFreezeManager {
        CgroupFreezeManager {
            state: Arc::new(Mutex::new(FreezeState {
                holds: HashMap::from([(path.to_path_buf(), ScopeHolds {
                    count,
                    frozen_since: None,
                })]),
                registry: registry.to_path_buf(),
                frozen: watch::Sender::new(BTreeSet::from([path.to_path_buf()])),
            })),
            clock_pause: None,
        }
    }

    /// A manager holding `path` once, whose tasks stopped `frozen_secs` ago
    /// and whose rewinds go to `pause`.
    fn paused_manager_with(
        path: &Path,
        registry: &Path,
        frozen_secs: u64,
        pause: ClockPause,
    ) -> CgroupFreezeManager {
        let mut manager = manager_for(path, registry, 1);
        manager.clock_pause = Some(Arc::new(pause));

        manager
            .state
            .lock()
            .expect("freeze state")
            .holds
            .get_mut(path)
            .expect("held scope")
            .frozen_since = Some(stopped_for(frozen_secs));

        manager
    }

    /// As [`paused_manager_with`], with `own` as the namespace to leave alone.
    fn paused_manager(
        path: &Path,
        registry: &Path,
        frozen_secs: u64,
        rewinder: &RecordingRewinder,
        own: Option<NamespaceId>,
    ) -> CgroupFreezeManager {
        paused_manager_with(
            path,
            registry,
            frozen_secs,
            ClockPause::new(Box::new(rewinder.clone()), own),
        )
    }

    /// Holds its first rewind until released, so a test can act while a
    /// release is between its scan and its thaw.
    struct BlockingRewinder {
        inner: RecordingRewinder,
        started: Mutex<mpsc::Sender<()>>,
        proceed: Mutex<mpsc::Receiver<()>>,
        first: AtomicBool,
    }

    impl TimeRewinder for Arc<BlockingRewinder> {
        fn rewind(&self, namespace: &File, cgroup: &File, nanoseconds: u64) -> io::Result<()> {
            if self.first.swap(false, Ordering::SeqCst) {
                self.started
                    .lock()
                    .expect("started sender")
                    .send(())
                    .expect("test is waiting");
                self.proceed
                    .lock()
                    .expect("proceed receiver")
                    .recv_timeout(Duration::from_secs(10))
                    .expect("test lets the rewind go on");
            }

            self.inner.rewind(namespace, cgroup, nanoseconds)
        }
    }

    /// A blocking rewinder with the sender that lets it go on and the
    /// receiver that reports it has started.
    struct BlockingRewind {
        rewinder: Arc<BlockingRewinder>,
        proceed: mpsc::Sender<()>,
        started: mpsc::Receiver<()>,
    }

    fn blocking_rewinder() -> BlockingRewind {
        let (started, wait_started) = mpsc::channel();
        let (proceed_sender, proceed) = mpsc::channel();
        let rewinder = Arc::new(BlockingRewinder {
            inner: RecordingRewinder::default(),
            started: Mutex::new(started),
            proceed: Mutex::new(proceed),
            first: AtomicBool::new(true),
        });

        BlockingRewind {
            rewinder,
            proceed: proceed_sender,
            started: wait_started,
        }
    }

    /// A frozen fake cgroup whose only process is the test itself.
    fn frozen_cgroup(dir: &Path) -> PathBuf {
        let cgroup = dir.join("sandbox");

        fs::create_dir(&cgroup).expect("cgroup directory");
        fs::write(cgroup.join("cgroup.freeze"), "1").expect("freeze file");
        write_procs(&cgroup, &[std::process::id()]);

        cgroup
    }

    fn freeze_file(cgroup: &Path) -> String {
        fs::read_to_string(cgroup.join("cgroup.freeze")).expect("freeze file")
    }

    #[test]
    fn held_scopes_are_published_until_their_thaw_succeeds() {
        let dir = tempdir().expect("temporary directory");
        let cgroup = dir.path().join("sandbox");
        let freeze = cgroup.join("cgroup.freeze");

        fs::create_dir(&cgroup).expect("cgroup directory");
        fs::write(&freeze, "0").expect("freeze file");
        let manager = CgroupFreezeManager::with_registry(dir.path().join("state"));
        let mut frozen = manager.watch_frozen();

        let first = manager.hold(cgroup.clone()).expect("freeze the scope");

        assert_eq!(
            *frozen.borrow_and_update(),
            BTreeSet::from([cgroup.clone()])
        );

        // A shared hold and its release leave the scope frozen.
        drop(manager.hold(cgroup.clone()).expect("share the hold"));

        assert!(!frozen.has_changed().expect("manager is alive"));

        // A directory in place of `cgroup.freeze` makes the thaw fail, which
        // retains the scope.
        fs::remove_file(&freeze).expect("remove freeze file");
        fs::create_dir(&freeze).expect("freeze directory");
        drop(first);

        assert!(!frozen.has_changed().expect("manager is alive"));

        fs::remove_dir(&freeze).expect("remove freeze directory");
        fs::write(&freeze, "1").expect("freeze file");
        drop(manager.hold(cgroup).expect("hold the stuck scope"));

        assert_eq!(*frozen.borrow_and_update(), BTreeSet::new());
        assert_eq!(fs::read_to_string(&freeze).expect("freeze file"), "0");
    }

    #[test]
    fn release_rewinds_the_time_since_the_stop_then_thaws() {
        let dir = tempdir().expect("temporary directory");
        let cgroup = frozen_cgroup(dir.path());
        let rewinder = RecordingRewinder::default();

        paused_manager(&cgroup, &dir.path().join("state"), 5, &rewinder, None).release(&cgroup);

        let recorded = rewinder.recorded();

        assert_eq!(recorded.len(), 1);
        assert!(
            is_about(recorded[0], Duration::from_secs(5)),
            "{recorded:?}"
        );
        assert_eq!(freeze_file(&cgroup), "0");
    }

    #[test]
    fn release_without_a_recorded_freeze_thaws_without_rewinding() {
        let dir = tempdir().expect("temporary directory");
        let cgroup = frozen_cgroup(dir.path());
        let rewinder = RecordingRewinder::default();
        let manager = paused_manager(&cgroup, &dir.path().join("state"), 5, &rewinder, None);

        manager
            .state
            .lock()
            .expect("freeze state")
            .holds
            .get_mut(&cgroup)
            .expect("held scope")
            .frozen_since = None;
        manager.release(&cgroup);

        assert_eq!(rewinder.recorded(), Vec::<Duration>::new());
        assert_eq!(freeze_file(&cgroup), "0");
    }

    #[test]
    fn shared_holds_rewind_only_with_the_last_release() {
        let dir = tempdir().expect("temporary directory");
        let cgroup = frozen_cgroup(dir.path());
        let rewinder = RecordingRewinder::default();
        let manager = paused_manager(&cgroup, &dir.path().join("state"), 5, &rewinder, None);

        manager
            .state
            .lock()
            .expect("freeze state")
            .holds
            .get_mut(&cgroup)
            .expect("held scope")
            .count = 2;
        manager.release(&cgroup);

        assert_eq!(rewinder.recorded(), Vec::<Duration>::new());
        assert_eq!(freeze_file(&cgroup), "1");

        manager.release(&cgroup);

        let recorded = rewinder.recorded();

        assert_eq!(recorded.len(), 1);
        assert!(
            is_about(recorded[0], Duration::from_secs(5)),
            "{recorded:?}"
        );
        assert_eq!(freeze_file(&cgroup), "0");
    }

    #[test]
    fn release_thaws_even_when_the_rewind_fails() {
        let dir = tempdir().expect("temporary directory");
        let cgroup = frozen_cgroup(dir.path());

        let rewinder = RecordingRewinder {
            fail: true,
            ..RecordingRewinder::default()
        };

        paused_manager(&cgroup, &dir.path().join("state"), 5, &rewinder, None).release(&cgroup);

        assert_eq!(rewinder.recorded().len(), 1);
        assert_eq!(freeze_file(&cgroup), "0");
    }

    #[test]
    fn release_leaves_policyds_own_time_namespace_alone() {
        let dir = tempdir().expect("temporary directory");
        let cgroup = frozen_cgroup(dir.path());
        let rewinder = RecordingRewinder::default();
        let own = Some(own_namespace());

        paused_manager(&cgroup, &dir.path().join("state"), 5, &rewinder, own).release(&cgroup);

        assert_eq!(rewinder.recorded(), Vec::<Duration>::new());
        assert_eq!(freeze_file(&cgroup), "0");
    }

    #[test]
    fn a_retried_thaw_rewinds_only_the_time_since_the_first_rewind() {
        let dir = tempdir().expect("temporary directory");
        let cgroup = dir.path().join("stuck");
        let rewinder = RecordingRewinder::default();

        // A directory in place of `cgroup.freeze` makes the thaw fail.
        fs::create_dir_all(cgroup.join("cgroup.freeze")).expect("freeze directory");
        write_procs(&cgroup, &[std::process::id()]);
        let manager = paused_manager(&cgroup, &dir.path().join("state"), 10, &rewinder, None);
        manager.release(&cgroup);

        let first = rewinder.recorded();

        assert_eq!(first.len(), 1);
        assert!(is_about(first[0], Duration::from_secs(10)), "{first:?}");

        fs::remove_dir(cgroup.join("cgroup.freeze")).expect("remove freeze directory");
        fs::write(cgroup.join("cgroup.freeze"), "1").expect("freeze file");
        let hold = manager.hold(cgroup.clone()).expect("hold the stuck scope");
        manager.release(&cgroup);
        drop(hold);

        // The scope stayed frozen through the failed thaw, so the time since
        // the first rewind is rewound, and only that.
        let recorded = rewinder.recorded();

        assert_eq!(recorded.len(), 2);
        assert!(recorded[1] < Duration::from_secs(1), "{recorded:?}");
        assert_eq!(freeze_file(&cgroup), "0");
    }

    #[test]
    fn a_rewind_does_not_hold_the_lock_other_scopes_freeze_under() {
        let dir = tempdir().expect("temporary directory");
        let cgroup = frozen_cgroup(dir.path());
        let other = dir.path().join("other");
        fs::create_dir(&other).expect("other cgroup");
        fs::write(other.join("cgroup.freeze"), "0").expect("other freeze file");
        let BlockingRewind {
            rewinder,
            proceed,
            started,
        } = blocking_rewinder();
        let manager = paused_manager_with(
            &cgroup,
            &dir.path().join("state"),
            5,
            ClockPause::new(Box::new(Arc::clone(&rewinder)), None),
        );

        let releasing = {
            let manager = manager.clone();
            let cgroup = cgroup.clone();

            thread::spawn(move || manager.release(&cgroup))
        };
        started
            .recv_timeout(Duration::from_secs(10))
            .expect("the rewind started");

        // With the rewind in progress another scope still freezes and thaws.
        let (done, finished) = mpsc::channel();
        let other_scope = thread::spawn(move || {
            let hold = manager.hold(other.clone()).expect("freeze the other scope");
            manager.release(&other);
            drop(hold);
            done.send(freeze_file(&other)).expect("test is waiting");
        });

        assert_eq!(
            finished
                .recv_timeout(Duration::from_secs(5))
                .expect("the other scope is not blocked by the rewind"),
            "0"
        );
        assert_eq!(freeze_file(&cgroup), "1", "no thaw before the rewind ends");

        proceed.send(()).expect("rewind is waiting");
        releasing.join().expect("release thread");
        other_scope.join().expect("other scope thread");

        assert_eq!(freeze_file(&cgroup), "0");
    }

    #[test]
    fn a_hold_taken_during_a_rewind_keeps_the_scope_frozen_without_a_double_rewind() {
        let dir = tempdir().expect("temporary directory");
        let cgroup = frozen_cgroup(dir.path());
        let BlockingRewind {
            rewinder,
            proceed,
            started,
        } = blocking_rewinder();
        let manager = paused_manager_with(
            &cgroup,
            &dir.path().join("state"),
            5,
            ClockPause::new(Box::new(Arc::clone(&rewinder)), None),
        );

        let releasing = {
            let manager = manager.clone();
            let cgroup = cgroup.clone();

            thread::spawn(move || manager.release(&cgroup))
        };
        started
            .recv_timeout(Duration::from_secs(10))
            .expect("the rewind started");

        let mut second = manager
            .hold(cgroup.clone())
            .expect("hold during the rewind");

        proceed.send(()).expect("rewind is waiting");
        releasing.join().expect("release thread");

        assert_eq!(freeze_file(&cgroup), "1", "the second hold keeps it frozen");

        second.path = None;
        manager.release(&cgroup);

        let recorded = rewinder.inner.recorded();

        assert_eq!(recorded.len(), 2);
        assert!(
            is_about(recorded[0], Duration::from_secs(5)),
            "{recorded:?}"
        );
        assert!(recorded[1] < Duration::from_secs(1), "{recorded:?}");
        assert_eq!(freeze_file(&cgroup), "0");
    }

    #[test]
    fn last_release_thaws_after_shared_holds() {
        let dir = tempdir().expect("temporary directory");
        let cgroup = dir.path().join("sandbox");
        fs::create_dir(&cgroup).expect("cgroup directory");
        fs::write(cgroup.join("cgroup.freeze"), "1").expect("freeze file");
        let manager = manager_for(&cgroup, &dir.path().join("state"), 2);
        manager.release(&cgroup);

        assert_eq!(
            fs::read_to_string(cgroup.join("cgroup.freeze")).unwrap(),
            "1"
        );

        manager.release(&cgroup);

        assert_eq!(
            fs::read_to_string(cgroup.join("cgroup.freeze")).unwrap(),
            "0"
        );
    }

    #[test]
    fn failed_thaw_retains_recovery_registry() {
        let dir = tempdir().expect("temporary directory");
        let cgroup = dir.path().join("stuck");
        let registry = dir.path().join("state");

        // A directory in place of `cgroup.freeze` fails the write with a
        // reason other than the cgroup being gone.
        fs::create_dir_all(cgroup.join("cgroup.freeze")).expect("freeze directory");
        let manager = manager_for(&cgroup, &registry, 1);
        manager.release(&cgroup);

        assert_eq!(
            fs::read_to_string(registry).expect("registry").trim(),
            cgroup.display().to_string()
        );
    }

    #[test]
    fn release_of_a_vanished_cgroup_drops_the_hold() {
        let dir = tempdir().expect("temporary directory");
        let cgroup = dir.path().join("missing");
        let registry = dir.path().join("state");
        let manager = manager_for(&cgroup, &registry, 1);
        manager.release(&cgroup);

        assert_eq!(fs::read_to_string(registry).expect("registry").trim(), "");
    }

    #[test]
    fn stale_registry_cleanup_removes_missing_cgroup_entries() {
        let dir = tempdir().expect("temporary directory");
        let registry = dir.path().join("state");

        fs::write(
            &registry,
            "/sys/fs/cgroup/agent-sandbox-freeze-test-missing.scope\n",
        )
        .expect("registry");

        thaw_stale_registry(&registry).expect("missing cgroup is already thawed");
        assert!(!registry.exists());
    }

    #[tokio::test]
    async fn registered_launcher_exit_kills_its_scope() {
        use fixture::{FakeSandbox, eventually, store_over};

        let mut sandbox = FakeSandbox::start();
        let store = store_over(sandbox.root());
        let uid = nix::unistd::getuid().as_raw();

        store
            .register_sandbox("s", "omp", uid, sandbox.launcher_pid(), sandbox.peer)
            .expect("register sandbox");
        sandbox.record_scope(&store, "s");
        assert_eq!(sandbox.kill_file(), "");

        sandbox.end_launcher();
        eventually(|| sandbox.kill_file() == "1").await;
    }

    /// The dynamic filesystem launcher registers before it enters its scope,
    /// so the registration records none.
    #[tokio::test]
    async fn launcher_exit_finds_an_unrecorded_scope_by_name() {
        use fixture::{FakeSandbox, eventually, store_over};

        let mut sandbox = FakeSandbox::start();
        let store = store_over(sandbox.root());
        let uid = nix::unistd::getuid().as_raw();

        store
            .register_sandbox("s", "omp", uid, sandbox.launcher_pid(), sandbox.peer)
            .expect("register sandbox");

        sandbox.end_launcher();
        eventually(|| sandbox.kill_file() == "1").await;
    }

    /// A sandbox runs ungated without its filesystem monitor, so a monitor
    /// that exits while the agent still runs takes the scope with it.
    #[tokio::test]
    async fn a_monitor_that_dies_under_a_running_sandbox_kills_its_scope() {
        use std::os::unix::fs::PermissionsExt;

        use fixture::{FakeSandbox, eventually, store_over};

        let sandbox = FakeSandbox::start();
        let mut store = store_over(sandbox.root());
        let uid = nix::unistd::getuid().as_raw();
        let monitor = sandbox.root().join("fsmon");

        fs::write(&monitor, "#!/bin/sh\necho ready\nsleep 2\n").expect("write monitor stand-in");
        fs::set_permissions(&monitor, fs::Permissions::from_mode(0o755))
            .expect("make monitor stand-in executable");
        store.args.fs_monitor_cmd = Some(monitor);

        store
            .register_sandbox("s", "omp", uid, sandbox.launcher_pid(), sandbox.peer)
            .expect("register sandbox");
        sandbox.record_scope(&store, "s");

        let context = ResolvedRequestContext::new(
            SandboxPaths::default(),
            ProcessIds::default(),
            Some("s".into()),
        );
        let started = store
            .start_filesystem_monitor(sandbox.peer, context.clone())
            .await;

        assert!(started.active, "{started:?}");
        assert_eq!(sandbox.kill_file(), "", "the sandbox runs with its monitor");

        let second = store
            .start_filesystem_monitor(sandbox.peer, context.clone())
            .await;

        assert!(!second.active, "a session has one monitor at a time");

        eventually(|| sandbox.kill_file() == "1").await;

        let restarted = store.start_filesystem_monitor(sandbox.peer, context).await;

        assert!(restarted.active, "the claim ends with the monitor");
    }

    fn is_registered(store: &PolicyStore, id: &str) -> bool {
        store.sandbox_sessions.snapshot().contains_key(id)
    }

    /// Reap until `id` is no longer registered, for up to five seconds.
    async fn reap_until_gone(store: &PolicyStore, id: &str) {
        for _ in 0..100 {
            store.reap_ended_sessions().await;

            if !is_registered(store, id) {
                return;
            }

            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        panic!("{id} was not reaped within five seconds");
    }

    #[tokio::test]
    async fn killed_sandbox_loses_its_registration_export_and_static_allow() {
        use fixture::{FakeSandbox, store_over};

        let mut sandbox = FakeSandbox::start();
        let mut store = store_over(sandbox.root());
        let uid = nix::unistd::getuid().as_raw();

        store.restore_from(RestartPaths {
            state: sandbox.root().join("sandbox-state.json"),
            handoff: sandbox.root().join("policyd-handoff.json"),
        });
        store
            .register_sandbox("s", "omp", uid, sandbox.launcher_pid(), sandbox.peer)
            .expect("register sandbox");
        store.set_export_reader("s", ExportReader::of(sandbox.launcher_pid()));
        store
            .store_sandbox_static_allow(
                &ResolvedRequestContext::new(
                    SandboxPaths::default(),
                    ProcessIds::default(),
                    Some("s".into()),
                ),
                vec![FilesystemRule::new("/allowed/**", FileAccess::All, "test")],
            )
            .await;

        let export = store
            .session_export_dir()
            .expect("export directory")
            .join("s");

        assert!(export.exists(), "a monitored session is exported");
        assert!(store.tracks_static_allow("s"));
        assert!(
            store
                .inner
                .lock()
                .await
                .sandbox_filesystem_static_allow
                .contains_key("sandbox:s")
        );

        sandbox.end_launcher();
        reap_until_gone(&store, "s").await;

        assert!(!export.exists(), "the export goes with the registration");
        assert!(!store.tracks_static_allow("s"));
        assert!(
            !store
                .inner
                .lock()
                .await
                .sandbox_filesystem_static_allow
                .contains_key("sandbox:s")
        );
    }

    #[tokio::test]
    async fn sandbox_whose_scope_was_not_killed_keeps_its_registration() {
        use fixture::{FakeSandbox, eventually, store_over};

        let mut killed = FakeSandbox::start();
        let mut unscoped = FakeSandbox::start();
        let store = store_over(killed.root());
        let uid = nix::unistd::getuid().as_raw();

        // The second sandbox's scope is not under the store's cgroup tree, so
        // the kill finds no scope to act on.
        store
            .register_sandbox("killed", "omp", uid, killed.launcher_pid(), killed.peer)
            .expect("register sandbox");
        store
            .register_sandbox(
                "unscoped",
                "omp",
                uid,
                unscoped.launcher_pid(),
                unscoped.peer,
            )
            .expect("register sandbox");

        unscoped.end_launcher();
        killed.end_launcher();
        reap_until_gone(&store, "killed").await;
        eventually(|| store.lifecycle.watch_finished("unscoped")).await;
        store.reap_ended_sessions().await;

        assert!(is_registered(&store, "unscoped"));
        assert_eq!(unscoped.kill_file(), "");
    }

    #[tokio::test]
    async fn rebound_registration_is_not_reaped() {
        use fixture::{FakeSandbox, eventually, store_over};

        let mut sandbox = FakeSandbox::start();
        let store = store_over(sandbox.root());
        let uid = nix::unistd::getuid().as_raw();

        store
            .register_sandbox("s", "omp", uid, sandbox.launcher_pid(), sandbox.peer)
            .expect("register sandbox");
        sandbox.end_launcher();
        eventually(|| sandbox.kill_file() == "1").await;

        // A new launcher took the id over before the store reaped the old one.
        store.update_registry(|sessions| {
            let reg = sessions.get_mut("s").expect("registered session");
            if let crate::store::types::LauncherBinding::Bound { start_ticks, .. } =
                &mut reg.launcher
            {
                *start_ticks += 1;
            }
        });
        store.reap_ended_sessions().await;

        assert!(is_registered(&store, "s"));
    }

    #[test]
    fn only_the_launchers_own_scope_is_killed() {
        let root = tempdir().expect("cgroup root");
        let uid = nix::unistd::getuid().as_raw();
        let launcher = 4242;
        let manager = format!("user.slice/user-{uid}.slice/user@{uid}.service/app.slice");
        let other_manager = format!(
            "user.slice/user-{0}.slice/user@{0}.service/app.slice",
            uid + 1
        );

        let scopes = [
            format!("{manager}/session-3.scope"),
            format!("{manager}/agent-sandbox-{}_7.scope", launcher + 1),
            format!("{manager}/agent-sandbox-{launcher}.scope"),
            format!("{other_manager}/agent-sandbox-{launcher}_7.scope"),
            format!("system.slice/agent-sandbox-{launcher}_7.scope"),
        ];

        let lifecycle = ScopeLifecycle::new(
            Arc::new(SessionRegistrations::default()),
            root.path().join("user.slice"),
            root.path().join("run-user"),
        );

        for scope in scopes {
            let dir = root.path().join(&scope);

            fs::create_dir_all(&dir).expect("scope directory");
            fs::write(dir.join("cgroup.kill"), "").expect("kill file");

            let registration = SandboxSessionRegistration {
                root: crate::store::types::RootAdoption::Unadopted,
                owner_uid: uid,
                project_root: PathBuf::new(),
                package: None,
                launcher: crate::store::types::LauncherBinding::Bound {
                    pid: launcher,
                    start_ticks: 1,
                },
                cgroup: Some(dir.clone()),
                export_reader: None,
            };

            assert!(
                !lifecycle
                    .kill_scope(&registration)
                    .expect("refusal is not an error"),
                "{scope} must not be killed"
            );
            assert_eq!(
                fs::read_to_string(dir.join("cgroup.kill")).expect("read kill file"),
                "",
                "{scope} received a kill"
            );
        }
    }
}
