//! Sandbox context resolution with three trust levels.
//!
//! One module, three entry points. Each entry point encodes its trust level
//! internally:
//!
//! - [`wire_context`]: peer env. Assembles the `RequestContext` a client sends
//!   to policyd from the caller's own paths, falling back to the process
//!   environment.
//! - [`process_cwd`]: `/proc`. The directory the process is in, as the kernel
//!   reports it.
//! - [`daemon_context`]: `/proc`. The pid and uid of a process a daemon relays
//!   a request about. Paths and session are left for policyd to attribute from
//!   the process itself; nothing is read from its environment.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use serde::Serialize;

use crate::{merge_policy::ProjectPolicyContext, rpc::RequestContext};

fn non_empty_shared_path(path: Option<&Arc<Path>>) -> Option<&Path> {
    path.map(Arc::as_ref)
        .filter(|path| !path.as_os_str().is_empty())
}

fn shared_path_from_buf(path: PathBuf) -> Option<Arc<Path>> {
    (!path.as_os_str().is_empty()).then(|| Arc::from(path.into_boxed_path()))
}

fn shared_non_empty(path: Option<Arc<Path>>) -> Option<Arc<Path>> {
    path.filter(|path| !path.as_os_str().is_empty())
}

/// `path` as an owned [`PathBuf`], or `None` when it is absent or empty.
pub(crate) fn owned_non_empty(path: Option<Arc<Path>>) -> Option<PathBuf> {
    path.filter(|path| !path.as_os_str().is_empty())
        .map(|path| path.to_path_buf())
}

/// Cwd / home / `project_root` after merging peer and env sources.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SandboxPaths {
    pub(crate) cwd: Option<Arc<Path>>,
    pub(crate) home: Option<Arc<Path>>,
    pub(crate) project_root: Option<Arc<Path>>,
}

macro_rules! path_getters {
    ($( $(#[$ref_meta:meta])* $field:ident / $(#[$owned_meta:meta])* $owned:ident ),* $(,)?) => {
        $(
            $(#[$ref_meta])*
            #[must_use]
            pub fn $field(&self) -> Option<&Path> {
                non_empty_shared_path(self.$field.as_ref())
            }

            $(#[$owned_meta])*
            #[must_use]
            pub fn $owned(&self) -> Option<PathBuf> {
                self.$field().map(Path::to_path_buf)
            }
        )*
    };
}

impl SandboxPaths {
    path_getters! {
        /// Cwd, or `None` if the stored path is empty.
        cwd /
        /// Owned copy of the cwd, or `None` if empty.
        cwd_path,
        /// Home directory, or `None` if the stored path is empty.
        home /
        /// Owned copy of the home directory, or `None` if empty.
        home_path,
        /// `project_root`, or `None` if the stored path is empty.
        project_root /
        /// Owned copy of the `project_root`, or `None` if empty.
        project_root_path,
    }

    /// Construct [`SandboxPaths`] from all three paths directly.
    #[must_use]
    pub fn new(
        cwd: impl Into<PathBuf>,
        home: impl Into<PathBuf>,
        project_root: impl Into<PathBuf>,
    ) -> Self {
        Self {
            cwd: shared_path_from_buf(cwd.into()),
            home: shared_path_from_buf(home.into()),
            project_root: shared_path_from_buf(project_root.into()),
        }
    }

    /// Construct [`SandboxPaths`] from optional values, defaulting to empty
    /// paths where a value is absent.
    #[must_use]
    pub fn from_wire(
        cwd: Option<PathBuf>,
        home: Option<PathBuf>,
        project_root: Option<PathBuf>,
    ) -> Self {
        Self {
            cwd: cwd.and_then(shared_path_from_buf),
            home: home.and_then(shared_path_from_buf),
            project_root: project_root.and_then(shared_path_from_buf),
        }
    }

    /// Construct [`SandboxPaths`] directly from shared [`Arc<Path>`] values
    /// without copying path bytes.
    #[must_use]
    pub fn from_shared(
        cwd: Option<Arc<Path>>,
        home: Option<Arc<Path>>,
        project_root: Option<Arc<Path>>,
    ) -> Self {
        Self {
            cwd: shared_non_empty(cwd),
            home: shared_non_empty(home),
            project_root: shared_non_empty(project_root),
        }
    }

    /// Merge in optional values, keeping this instance's values where an input
    /// is `None`. Used to layer peer, file, and env sources.
    #[must_use]
    pub fn merged_with(
        self,
        cwd: Option<PathBuf>,
        home: Option<PathBuf>,
        project_root: Option<PathBuf>,
    ) -> Self {
        Self {
            cwd: cwd.and_then(shared_path_from_buf).or(self.cwd),
            home: home.and_then(shared_path_from_buf).or(self.home),
            project_root: project_root
                .and_then(shared_path_from_buf)
                .or(self.project_root),
        }
    }
}

/// `pid` / `uid` from the wire or peer cred. `0` means unknown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcessIds {
    /// Process id, or `0` when unknown.
    pub pid: u32,

    /// User id, or `0` when unknown.
    pub uid: u32,
}

impl ProcessIds {
    /// Construct from a pid and uid directly.
    #[must_use]
    pub const fn new(pid: u32, uid: u32) -> Self {
        Self { pid, uid }
    }

    /// Construct from optional pid and uid, treating `None` as `0`.
    #[must_use]
    pub const fn from_options(pid: Option<u32>, uid: Option<u32>) -> Self {
        Self {
            pid: match pid {
                Some(pid) => pid,
                None => 0,
            },
            uid: match uid {
                Some(uid) => uid,
                None => 0,
            },
        }
    }

    /// Pid as `Some` when known (`> 0`), else `None`.
    #[must_use]
    pub fn pid(&self) -> Option<u32> {
        (self.pid > 0).then_some(self.pid)
    }

    /// Uid as `Some` when known (`> 0`), else `None`.
    #[must_use]
    pub fn uid(&self) -> Option<u32> {
        (self.uid > 0).then_some(self.uid)
    }
}

/// Canonical daemon-side sandbox context after applying trust and enrichment.
///
/// `package` is server-derived attribution from a validated sandbox
/// registration. It is never read from wire input: policyd fills it from the
/// session registration only after verifying the requesting peer owns the
/// session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedRequestContext {
    /// Resolved cwd, home, and project root.
    pub paths: SandboxPaths,

    /// Process id and user id from wire or peer cred.
    pub ids: ProcessIds,

    /// Sandbox session this request belongs to, if any.
    pub sandbox_session_id: Option<Arc<str>>,

    /// Server-derived package attribution, if validated against the session.
    pub package: Option<Arc<str>>,
}

impl ResolvedRequestContext {
    /// Build a resolved context without package attribution.
    #[must_use]
    pub const fn new(
        paths: SandboxPaths,
        ids: ProcessIds,
        sandbox_session_id: Option<Arc<str>>,
    ) -> Self {
        Self {
            paths,
            ids,
            sandbox_session_id,
            package: None,
        }
    }
}

/// Read the environment of a process from `/proc/<pid>/environ` as a map.
///
/// Returns an empty map if the file cannot be read. Malformed (non-null
/// separated) entries and entries without `=` are skipped.
/// Values and keys are decoded lossily as UTF-8.
#[must_use]
pub fn read_proc_environ(pid: u32) -> std::collections::HashMap<String, String> {
    read_proc_environ_where(pid, |_| true)
}

/// Whether `key` is an environment variable the sandbox context is read from.
pub(crate) const fn is_context_env_key(key: &[u8]) -> bool {
    matches!(
        key,
        b"AGENT_SANDBOX_CWD"
            | b"AGENT_SANDBOX_HOME"
            | b"AGENT_SANDBOX_PROJECT_ROOT"
            | b"AGENT_SANDBOX_SESSION_ID"
            | b"HOME"
    )
}

fn read_proc_environ_where(
    pid: u32,
    include: impl Fn(&[u8]) -> bool,
) -> std::collections::HashMap<String, String> {
    let Some(path) =
        agent_sandbox_sysutil::StackBuf::<32>::try_fmt(format_args!("/proc/{pid}/environ"))
    else {
        return std::collections::HashMap::new();
    };

    let Ok(raw) = std::fs::read(path.as_path()) else {
        return std::collections::HashMap::new();
    };

    parse_environ_where(&raw, include)
}

pub(crate) fn parse_environ_where(
    raw: &[u8],
    include: impl Fn(&[u8]) -> bool,
) -> std::collections::HashMap<String, String> {
    let mut env = std::collections::HashMap::new();

    for item in raw.split(|&b| b == 0) {
        if let Some(eq) = item.iter().position(|&b| b == b'=') {
            let (key, value) = item.split_at(eq);

            if !include(key) {
                continue;
            }

            let value = &value[1..];

            env.insert(
                String::from_utf8_lossy(key).into_owned(),
                String::from_utf8_lossy(value).into_owned(),
            );
        }
    }

    env
}

/// The current directory of `pid`, from the `/proc/<pid>/cwd` link.
///
/// The path is as the process sees it, so it may name nothing, or something
/// else, outside its mount namespace. A removed directory ends in
/// ` (deleted)`. `None` when the pid is `0` or the link cannot be read.
#[must_use]
pub fn process_cwd(pid: u32) -> Option<PathBuf> {
    if pid == 0 {
        return None;
    }

    let path = agent_sandbox_sysutil::StackBuf::<32>::try_fmt(format_args!("/proc/{pid}/cwd"))?;
    let mut buf = [0_u8; 4096];
    match agent_sandbox_sysutil::readlink_into(path.as_path(), &mut buf) {
        Ok(Some(len)) => {
            use std::os::unix::ffi::OsStrExt;
            Some(PathBuf::from(std::ffi::OsStr::from_bytes(&buf[..len])))
        }
        Ok(None) => std::fs::read_link(path.as_path()).ok(),
        Err(_) => None,
    }
}

/// Read the UID of a process from `/proc/<pid>/status`.
fn proc_uid(pid: u32) -> Option<u32> {
    if pid == 0 {
        return None;
    }
    let path = agent_sandbox_sysutil::StackBuf::<32>::try_fmt(format_args!("/proc/{pid}"))?;
    crate::internal::with_proc_status_field(path.as_path(), "Uid:", |values| {
        values.split_whitespace().next()?.parse().ok()
    })?
}

/// Look up the home directory for a user id from the system passwd database.
///
/// Returns `None` when `uid` is `None` or no matching user is found.
#[must_use]
pub fn home_from_uid(uid: Option<u32>) -> Option<String> {
    let uid = uid?;

    nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
        .ok()
        .flatten()
        .map(|u| u.dir.to_string_lossy().into_owned())
}

/// Process credentials for an RPC peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCredentials {
    /// Process id of the peer, when the platform reports one.
    pub pid: u32,

    /// Real user id of the peer.
    pub uid: u32,

    /// Real group id of the peer, or `-1` when it does not fit in an `i32`.
    pub gid: i32,
}

/// Cwd / home / `project_root` claimed by a process's environment.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ProcContext {
    /// Current working directory claim from the process environment.
    pub cwd: Option<PathBuf>,

    /// Home directory claim.
    pub home: Option<PathBuf>,

    /// Discovered repository root, when inside a git work tree.
    pub project_root: Option<PathBuf>,
}

/// Assemble the `RequestContext` a client sends to policyd.
///
/// Trust level: peer env. The caller's own `cwd`, `home`, and `project_root`
/// claims are primary. Missing values fall back to the persisted session file
/// and then the process environment.
#[must_use]
pub fn wire_context(
    cwd: Option<PathBuf>,
    home: Option<PathBuf>,
    project_root: Option<PathBuf>,
    ids: ProcessIds,
    sandbox_session_id: Option<String>,
) -> RequestContext<'static> {
    let paths = resolve_sandbox_paths(cwd, home, project_root, ids);
    RequestContext::from_owned_paths(paths, ids, sandbox_session_id)
}

/// Move the path claims out of `env`; an empty value claims nothing.
pub(crate) fn context_path_claims(
    env: &mut std::collections::HashMap<String, String>,
) -> ProcContext {
    let mut path = |name: &str| {
        env.remove(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    ProcContext {
        cwd: path("AGENT_SANDBOX_CWD"),
        home: path("AGENT_SANDBOX_HOME"),
        project_root: path("AGENT_SANDBOX_PROJECT_ROOT"),
    }
}

/// Context for a request a daemon relays about the process `pid`.
///
/// Trust level: `/proc`. Only the pid and its uid are filled in. The
/// environment of the process is attacker-controlled, so no path or session
/// claim is taken from it: policyd attributes the session by process
/// ancestry and takes the project root from that session's registration.
#[must_use]
pub fn daemon_context(pid: Option<u32>) -> ResolvedRequestContext {
    let pid = pid.unwrap_or(0);
    let ids = ProcessIds::new(pid, proc_uid(pid).unwrap_or(0));

    ResolvedRequestContext::new(SandboxPaths::default(), ids, None)
}

/// Resolve sandbox paths from the caller's own values, the uid's passwd
/// home and the caller's environment (never the process cwd).
fn resolve_sandbox_paths(
    peer_cwd: Option<PathBuf>,
    peer_home: Option<PathBuf>,
    peer_project: Option<PathBuf>,
    ids: ProcessIds,
) -> SandboxPaths {
    let env_path = |key: &str| std::env::var(key).ok().map(PathBuf::from);
    let cwd = peer_cwd.or_else(|| env_path("AGENT_SANDBOX_CWD"));
    let project_root = peer_project.or_else(|| env_path("AGENT_SANDBOX_PROJECT_ROOT"));
    let home = peer_home
        .or_else(|| {
            ids.uid()
                .and_then(|u| home_from_uid(Some(u)))
                .map(PathBuf::from)
        })
        .or_else(|| env_path("AGENT_SANDBOX_HOME"))
        .or_else(|| env_path("HOME"))
        .or_else(|| {
            ProjectPolicyContext::new(None, cwd.as_deref(), project_root.as_deref())
                .home_hint()
                .map(PathBuf::from)
        });

    SandboxPaths::from_wire(cwd, home, project_root)
}

/// If `path` lies inside a Git work tree, return that tree's root directory.
///
/// Walks upward from `path` looking for a `.git` directory or gitfile. Used
/// when matching project-relative allow rules (e.g. `./.git`) so Git metadata
/// under `.git/objects` is allowed even if the sandbox launcher froze a stale
/// `AGENT_SANDBOX_PROJECT_ROOT` or the tracee changed directory into another
/// repository.
#[must_use]
pub fn discover_git_project_root(path: &Path) -> Option<PathBuf> {
    let mut current = path.to_path_buf();

    loop {
        current.push(".git");
        let found = current.is_dir() || current.is_file();
        current.pop();

        if found {
            return Some(current);
        }

        if !current.pop() {
            return None;
        }
    }
}

/// Whether `child` is the same as or under `ancestor` after canonicalization.
#[must_use]
pub fn is_path_descendant(child: &Path, ancestor: &Path) -> bool {
    let (Ok(child), Ok(ancestor)) = (child.canonicalize(), ancestor.canonicalize()) else {
        return false;
    };
    child == ancestor || child.starts_with(&ancestor)
}

/// Read the `AGENT_SANDBOX_SESSION_ID` from a process's `/proc/<pid>/environ`.
///
/// Returns `None` when the pid is `0`, the variable is absent, or its value
/// is empty.
#[must_use]
pub fn sandbox_session_id_from_pid(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }

    let path = agent_sandbox_sysutil::StackBuf::<32>::try_fmt(format_args!("/proc/{pid}/environ"))?;
    let mut stack = [0_u8; 4096];
    let heap;
    let raw: &[u8] = if let Some(len) =
        agent_sandbox_sysutil::read_small_file_into(path.as_path(), &mut stack).ok()?
    {
        &stack[..len]
    } else {
        heap = std::fs::read(path.as_path()).ok()?;
        &heap
    };

    raw.rsplit(|&byte| byte == 0)
        .find_map(|entry| entry.strip_prefix(b"AGENT_SANDBOX_SESSION_ID="))
        .filter(|value| !value.is_empty())
        .map(|value| String::from_utf8_lossy(value).into_owned())
}

/// Call `f` with the cgroup v2 path `pid` belongs to, from
/// `/proc/<pid>/cgroup`, avoiding heap allocation when the path fits on the
/// stack.
#[must_use]
pub fn with_process_cgroup_path<R>(pid: u32, f: impl FnOnce(&Path) -> R) -> Option<R> {
    if pid == 0 {
        return None;
    }

    let proc_path =
        agent_sandbox_sysutil::StackBuf::<32>::try_fmt(format_args!("/proc/{pid}/cgroup"))?;
    let mut raw = [0_u8; 512];
    let owned;
    let contents = if let Some(len) =
        agent_sandbox_sysutil::read_small_file_into(proc_path.as_path(), &mut raw).ok()?
    {
        std::str::from_utf8(&raw[..len]).ok()?
    } else {
        owned = std::fs::read_to_string(proc_path.as_path()).ok()?;
        owned.as_str()
    };

    let relative = contents.lines().find_map(|line| {
        let (hierarchy, path) = line.split_once("::")?;
        (hierarchy == "0").then_some(path.trim_start_matches('/'))
    })?;

    if let Some(cgroup_buf) =
        agent_sandbox_sysutil::StackBuf::<512>::try_fmt(format_args!("/sys/fs/cgroup/{relative}"))
    {
        Some(f(cgroup_buf.as_path()))
    } else {
        let owned_path = Path::new("/sys/fs/cgroup").join(relative);
        Some(f(&owned_path))
    }
}

/// The cgroup v2 path `pid` belongs to, from `/proc/<pid>/cgroup`.
///
/// The kernel reports it, so unlike the process environment a sandboxed
/// process cannot choose it: it cannot move itself or another process into
/// a different sandbox's cgroup.
#[must_use]
pub fn process_cgroup_path(pid: u32) -> Option<PathBuf> {
    with_process_cgroup_path(pid, Path::to_path_buf)
}

/// Return process credentials for the peer of a connected Unix domain socket.
pub fn peer_cred_unix(stream: &tokio::net::UnixStream) -> Option<PeerCredentials> {
    let cred = stream.peer_cred().ok()?;
    let pid = u32::try_from(cred.pid()?).ok()?;
    let uid = cred.uid();
    let gid = i32::try_from(cred.gid()).unwrap_or(-1);
    Some(PeerCredentials { pid, uid, gid })
}

/// Whether the process that connected `stream` has exited, or cannot be
/// pinned.
///
/// `SO_PEERPIDFD` names the original peer even after its numeric pid has been
/// recycled, so a check that reads `/proc/<pid>` and then finds the peer still
/// running knows the pid was never reused in between. Errors, including
/// kernels without the option, read as exited.
#[must_use]
pub fn peer_exited(stream: &tokio::net::UnixStream) -> bool {
    use nix::sys::socket::{getsockopt, sockopt};

    getsockopt(stream, sockopt::PeerPidfd)
        .ok()
        .and_then(|pidfd| crate::internal::peer_pidfd_exited(pidfd).ok())
        .unwrap_or(true)
}

/// Parent pid from `/proc/<pid>/status` (`PPid` field).
#[must_use]
fn read_proc_ppid(pid: u32) -> Option<u32> {
    if pid == 0 {
        return None;
    }
    let path = agent_sandbox_sysutil::StackBuf::<32>::try_fmt(format_args!("/proc/{pid}"))?;
    crate::internal::with_proc_status_field(path.as_path(), "PPid:", |value| value.parse().ok())?
}

/// Whether `pid` is `ancestor` or one of its descendants in the host pid
/// namespace.
#[must_use]
pub fn is_descendant_of(ancestor: u32, pid: u32) -> bool {
    if ancestor == 0 || pid == 0 {
        return false;
    }

    if ancestor == pid {
        return true;
    }

    let mut current = pid;

    for _ in 0..256 {
        let Some(parent_pid) = read_proc_ppid(current) else {
            break;
        };

        if parent_pid == ancestor {
            return true;
        }

        if parent_pid <= 1 {
            break;
        }

        current = parent_pid;
    }

    false
}
