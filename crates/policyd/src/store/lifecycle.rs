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
    collections::{BTreeMap, BTreeSet, HashMap, btree_map},
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::{self, Write as _},
    path::{Path, PathBuf},
    process::{Child, ExitStatus},
    sync::{Arc, Mutex, MutexGuard},
};

use agent_sandbox_core::socket_owner::process_start_time_ticks;
use serde::{Deserialize, Serialize};
use tokio::{
    io::{Interest, unix::AsyncFd},
    sync::watch,
    task::AbortHandle,
};
use tracing::{error, info, warn};

use super::{
    clock::{ClockPause, FrozenSince},
    lock_unpoisoned,
    types::{PolicyStore, SandboxSessionRegistration, SessionRegistrations},
    write_atomic_file,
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
    frozen: watch::Sender<Arc<BTreeSet<PathBuf>>>,
}

impl FreezeState {
    /// Publish the held scopes when they differ from the last publication.
    fn publish_frozen(&self) {
        self.frozen.send_if_modified(|frozen| {
            let changed = frozen.len() != self.holds.len()
                || !frozen.iter().all(|path| self.holds.contains_key(path));

            if changed {
                *frozen = Arc::new(self.holds.keys().cloned().collect());
            }

            changed
        });
    }
}

/// How many approvals keep a scope frozen, and where the frozen time that
/// has not been rewound yet starts (when the clock pause is on).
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
    pub(crate) fn watch_frozen(&self) -> watch::Receiver<Arc<BTreeSet<PathBuf>>> {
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
        let mut state = self.locked();

        // The count the scope had; `None` for a scope not yet registered.
        let previous = if let Some(scope) = state.holds.get_mut(&path) {
            scope.count += 1;
            Some(scope.count - 1)
        } else {
            state.holds.insert(path.clone(), ScopeHolds {
                count: 1,
                frozen_since: None,
            });
            None
        };

        let frozen = persist_registry(&state.registry, state.holds.keys()).and_then(|()| {
            if previous.unwrap_or(0) == 0 {
                set_frozen(&path, true)
            } else {
                Ok(())
            }
        });

        if let Err(error) = frozen {
            match previous {
                Some(count) => {
                    if let Some(scope) = state.holds.get_mut(&path) {
                        scope.count = count;
                    }
                }
                None => {
                    state.holds.remove(&path);
                }
            }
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
        lock_unpoisoned(&self.state)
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
    let proc_path = agent_sandbox_core::StackBuf::<32>::try_fmt(format_args!("/proc/{pid}/cgroup"))
        .ok_or_else(|| CgroupFreezeError::ProcessCgroup {
            pid,
            source: io::Error::new(io::ErrorKind::InvalidInput, "proc cgroup path overflow"),
        })?;
    let mut raw = [0_u8; 512];
    let owned;
    let contents = if let Some(len) =
        agent_sandbox_core::read_small_file_into(proc_path.as_path(), &mut raw)
            .map_err(|source| CgroupFreezeError::ProcessCgroup { pid, source })?
    {
        std::str::from_utf8(&raw[..len]).map_err(|error| CgroupFreezeError::ProcessCgroup {
            pid,
            source: io::Error::new(io::ErrorKind::InvalidData, error),
        })?
    } else {
        owned = fs::read_to_string(proc_path.as_path())
            .map_err(|source| CgroupFreezeError::ProcessCgroup { pid, source })?;
        owned.as_str()
    };

    let Some(relative) = contents.lines().find_map(|line| {
        let (hierarchy, path) = line.split_once("::")?;
        (hierarchy == "0").then_some(path)
    }) else {
        return Err(CgroupFreezeError::NotCgroupV2 { pid });
    };

    Ok(Path::new(CGROUP_ROOT).join(relative.trim_start_matches('/')))
}

/// The cgroup of `pid` when it is a sandbox scope.
pub(super) fn agent_scope_cgroup(pid: u32) -> Option<PathBuf> {
    process_cgroup(pid).ok().filter(|path| is_agent_scope(path))
}

/// The real uid `pid` runs as.
pub(super) fn process_uid(pid: u32) -> Result<u32, CgroupFreezeError> {
    let proc_path = agent_sandbox_core::StackBuf::<32>::try_fmt(format_args!("/proc/{pid}/status"))
        .ok_or_else(|| CgroupFreezeError::ProcessCgroup {
            pid,
            source: io::Error::new(io::ErrorKind::InvalidInput, "proc status path overflow"),
        })?;
    let mut raw = [0_u8; 2048];
    let owned;
    let status = if let Some(len) =
        agent_sandbox_core::read_small_file_into(proc_path.as_path(), &mut raw)
            .map_err(|source| CgroupFreezeError::ProcessCgroup { pid, source })?
    {
        std::str::from_utf8(&raw[..len]).map_err(|error| CgroupFreezeError::ProcessCgroup {
            pid,
            source: io::Error::new(io::ErrorKind::InvalidData, error),
        })?
    } else {
        owned = fs::read_to_string(proc_path.as_path())
            .map_err(|source| CgroupFreezeError::ProcessCgroup { pid, source })?;
        owned.as_str()
    };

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
    write_atomic_file(registry, contents.as_bytes(), 0o600, &tmp, false)
        .map_err(CgroupFreezeError::Registry)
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

/// A process: its pid and the kernel start time that tells it apart from a
/// later process that reuses the pid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct ProcessIdentity {
    pid: u32,
    start_ticks: u64,
}

impl ProcessIdentity {
    /// The launcher a registration is bound to, if it has one.
    pub(super) const fn launcher_of(registration: &SandboxSessionRegistration) -> Option<Self> {
        if registration.launcher_pid == 0 {
            None
        } else {
            Some(Self {
                pid: registration.launcher_pid,
                start_ticks: registration.launcher_start_ticks,
            })
        }
    }

    /// The process that has `pid` now.
    fn of(pid: u32) -> Option<Self> {
        process_start_time_ticks(pid)
            .filter(|ticks| *ticks > 0)
            .map(|start_ticks| Self { pid, start_ticks })
    }

    /// Whether this process is still running.
    pub(super) fn is_running(self) -> bool {
        Self::of(self.pid) == Some(self)
    }
}

/// The sandbox a filesystem monitor gates.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct MonitoredSandbox {
    mount_namespace: String,
    session_id: Option<String>,
    /// The launcher the session was bound to when the monitor started; a
    /// session re-registered by another launcher is another sandbox.
    launcher: Option<ProcessIdentity>,
    /// The process that armed the monitor. The sandbox is over once it exits.
    agent: Option<ProcessIdentity>,
}

/// A running filesystem monitor, kept in the state file so that a later
/// daemon watches it too.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct MonitorRecord {
    monitor: ProcessIdentity,
    sandbox: MonitoredSandbox,
}

/// The mount namespaces with a filesystem monitor, at most one each; `None`
/// while the monitor starts.
pub(super) type Monitors = BTreeMap<String, Option<MonitorRecord>>;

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
    /// Shared with the launcher and monitor watches, which outlive the call
    /// that starts them.
    cgroup_root: Arc<Path>,
    /// Where per-user runtime directories live; a sandbox is scoped only when
    /// its owner's user manager answers there.
    runtime_root: PathBuf,
    watches: Mutex<HashMap<String, LauncherWatch>>,
    /// Sandboxes whose scope was killed, waiting for the store to drop their
    /// registrations; see [`Self::take_ended`].
    ended: Arc<Mutex<Vec<EndedSession>>>,
    /// The filesystem monitors policyd started, this daemon or an earlier one.
    monitors: Arc<Mutex<Monitors>>,
    /// Where the processes' user namespaces are read.
    proc_root: PathBuf,
    /// Cached link target of `<proc_root>/self/ns/user`.
    own_user_ns: std::sync::OnceLock<Option<PathBuf>>,
}

struct LauncherWatch {
    launcher: ProcessIdentity,
    task: AbortHandle,
}

/// A registration whose launcher exited and whose scope was killed.
struct EndedSession {
    id: String,
    launcher: ProcessIdentity,
}

impl ScopeLifecycle {
    pub(super) fn new(
        sessions: Arc<SessionRegistrations>,
        cgroup_root: PathBuf,
        runtime_root: PathBuf,
    ) -> Self {
        Self {
            sessions,
            cgroup_root: cgroup_root.into(),
            runtime_root,
            watches: Mutex::new(HashMap::new()),
            ended: Arc::new(Mutex::new(Vec::new())),
            monitors: Arc::default(),
            proc_root: PathBuf::from("/proc"),
            own_user_ns: std::sync::OnceLock::new(),
        }
    }

    /// The sandboxes that ended since the last call.
    fn take_ended(&self) -> Vec<EndedSession> {
        std::mem::take(&mut *lock_unpoisoned(&self.ended))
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
        let mut watches = lock_unpoisoned(&self.watches);

        watches.retain(|id, watch| {
            let current = registrations.get(id).and_then(ProcessIdentity::launcher_of);

            if current != Some(watch.launcher) {
                watch.task.abort();
            }

            current == Some(watch.launcher)
        });

        for (id, registration) in registrations {
            let Some(launcher) = ProcessIdentity::launcher_of(registration) else {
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
                    Arc::clone(&self.cgroup_root),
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
        let Some(launcher_pid) = registration.launcher_pid() else {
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
        let own = self
            .own_user_ns
            .get_or_init(|| fs::read_link(self.proc_root.join("self/ns/user")).ok());
        let Some(own) = own.as_ref() else {
            return true;
        };

        let peer = if self.proc_root == Path::new("/proc") {
            let Some(buf) =
                agent_sandbox_core::StackBuf::<64>::try_fmt(format_args!("/proc/{pid}/ns/user"))
            else {
                return true;
            };
            fs::read_link(buf.as_path()).ok()
        } else {
            let Some(buf) = agent_sandbox_core::StackBuf::<128>::try_fmt(format_args!(
                "{}/{pid}/ns/user",
                self.proc_root.display()
            )) else {
                return fs::read_link(self.proc_root.join(pid.to_string()).join("ns/user"))
                    .ok()
                    .is_none_or(|peer| own != &peer);
            };
            fs::read_link(buf.as_path()).ok()
        };

        peer.is_none_or(|peer| own != &peer)
    }

    /// Record a filesystem monitor for `mount_namespace`. False when the
    /// namespace already has one.
    pub(super) fn claim_monitor(&self, mount_namespace: &str) -> bool {
        match lock_unpoisoned(&self.monitors).entry(mount_namespace.to_owned()) {
            btree_map::Entry::Vacant(claim) => {
                claim.insert(None);
                true
            }
            btree_map::Entry::Occupied(_) => false,
        }
    }

    pub(super) fn release_monitor(&self, mount_namespace: &str) {
        lock_unpoisoned(&self.monitors).remove(mount_namespace);
    }

    /// The claimed and running monitors, for the state file.
    pub(super) fn monitors(&self) -> MutexGuard<'_, Monitors> {
        lock_unpoisoned(&self.monitors)
    }

    /// Reap `monitor`, the filesystem monitor of the sandbox in
    /// `mount_namespace`, whose agent is `agent`. A sandbox runs ungated
    /// without its monitor, so when the monitor exits while the agent still
    /// runs the scope of the sandbox's session is killed. The namespace's
    /// claim is released when the monitor exits.
    pub(super) fn watch_monitor(
        &self,
        mut monitor: Child,
        mount_namespace: String,
        session_id: Option<String>,
        agent: u32,
    ) {
        let launcher = session_id.as_ref().and_then(|session_id| {
            self.sessions
                .snapshot()
                .get(session_id)
                .and_then(ProcessIdentity::launcher_of)
        });
        let watch = self.monitor_watch(MonitoredSandbox {
            mount_namespace,
            session_id,
            launcher,
            agent: ProcessIdentity::of(agent),
        });

        // An unreaped child always has a start time to identify it by.
        if let Some(identity) = ProcessIdentity::of(monitor.id()) {
            lock_unpoisoned(&self.monitors).insert(
                watch.sandbox.mount_namespace.clone(),
                Some(MonitorRecord {
                    monitor: identity,
                    sandbox: watch.sandbox.clone(),
                }),
            );
        } else {
            warn!("cannot identify the filesystem monitor; a restarted policyd will not watch it");
        }

        std::thread::spawn(move || match monitor.wait() {
            Ok(status) => watch.monitor_exited(Some(status)),
            Err(error) => {
                error!(%error, "cannot wait for the filesystem monitor");
                watch.monitor_exited(None);
            }
        });
    }

    /// Watch a monitor an earlier daemon started. One that has exited since is
    /// handled as if it exited now.
    pub(super) fn adopt_monitor(&self, record: MonitorRecord) {
        // A launcher that exited has taken its sandbox with it.
        if record
            .sandbox
            .launcher
            .is_some_and(|launcher| !launcher.is_running())
        {
            return;
        }

        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            warn!("no async runtime; the filesystem monitor is not watched");
            return;
        };

        let monitor = record.monitor;
        let watch = self.monitor_watch(record.sandbox.clone());

        lock_unpoisoned(&self.monitors)
            .insert(record.sandbox.mount_namespace.clone(), Some(record));
        runtime.spawn(async move {
            match wait_for_exit(monitor).await {
                Ok(()) => watch.monitor_exited(None),
                Err(error) => error!(%error, "cannot watch the filesystem monitor"),
            }
        });
    }

    fn monitor_watch(&self, sandbox: MonitoredSandbox) -> MonitorWatch {
        MonitorWatch {
            sessions: Arc::clone(&self.sessions),
            monitors: Arc::clone(&self.monitors),
            cgroup_root: Arc::clone(&self.cgroup_root),
            sandbox,
        }
    }
}

/// What the watch of a filesystem monitor needs once the monitor exits.
struct MonitorWatch {
    sessions: Arc<SessionRegistrations>,
    monitors: Arc<Mutex<Monitors>>,
    cgroup_root: Arc<Path>,
    sandbox: MonitoredSandbox,
}

impl MonitorWatch {
    /// `status` is known only for a monitor this daemon started.
    fn monitor_exited(&self, status: Option<ExitStatus>) {
        let session = self.sandbox.session_id.as_deref().unwrap_or("none");

        lock_unpoisoned(&self.monitors).remove(&self.sandbox.mount_namespace);

        if !self.sandbox.agent.is_some_and(ProcessIdentity::is_running) {
            info!(session, "filesystem monitor exited with its sandbox");
            return;
        }

        error!(
            session,
            ?status,
            "filesystem monitor exited while its sandbox was running; killing the sandbox"
        );

        let sessions = self.sessions.snapshot();
        let registration = self.sandbox.session_id.as_ref().and_then(|session_id| {
            sessions.get(session_id).filter(|registration| {
                ProcessIdentity::launcher_of(registration) == self.sandbox.launcher
            })
        });

        match registration.map_or(Ok(false), |registration| {
            kill_scope(&self.cgroup_root, registration)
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
    let Some(launcher_pid) = registration.launcher_pid() else {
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
        for watch in lock_unpoisoned(&self.watches).values() {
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
    cgroup_root: Arc<Path>,
    session_id: String,
    launcher: ProcessIdentity,
) {
    if let Err(error) = wait_for_exit(launcher).await {
        warn!(%error, session = %session_id, "cannot watch the sandbox launcher");
        return;
    }

    let sessions = sessions.snapshot();
    let registration = sessions
        .get(&session_id)
        .filter(|registration| ProcessIdentity::launcher_of(registration) == Some(launcher));

    if let Some(registration) = registration {
        let outcome = kill_scope(&cgroup_root, registration);
        let killed = matches!(outcome, Ok(true));

        report_kill(&session_id, outcome);

        if killed {
            lock_unpoisoned(&ended).push(EndedSession {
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

/// Resolve once `process` has exited. A process that is already gone, or
/// whose pid now belongs to another one, counts as exited.
async fn wait_for_exit(process: ProcessIdentity) -> io::Result<()> {
    let pidfd = match agent_sandbox_sysutil::pidfd_open(process.pid) {
        Ok(pidfd) => pidfd,
        Err(error) if error.raw_os_error() == Some(nix::libc::ESRCH) => return Ok(()),
        Err(error) => return Err(error),
    };

    // The pidfd pins the pid only from the open on, so the process must
    // still be the recorded one afterwards.
    if !process.is_running() {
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
                ProcessIdentity::launcher_of(registration).is_some()
                    && self.lifecycle.dies_with_launcher(registration, pid)
            })
    }

    /// Whether a host-socket peer may be a sandboxed process; see
    /// [`ScopeLifecycle::peer_may_be_sandboxed`].
    pub(crate) fn peer_may_be_sandboxed(&self, pid: u32) -> bool {
        self.lifecycle.peer_may_be_sandboxed(pid)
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
                if sessions
                    .get(&session.id)
                    .and_then(ProcessIdentity::launcher_of)
                    == Some(session.launcher)
                {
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
            inner.sandbox_filesystem_static_allow.remove(session_id);
        }
    }
}
