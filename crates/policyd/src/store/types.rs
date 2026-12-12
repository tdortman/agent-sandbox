//! Policy store types and shared state.

use std::{
    collections::HashMap,
    net::SocketAddrV4,
    path::{Path, PathBuf},
    sync::{Arc, Mutex as StdMutex, atomic::AtomicU64},
    time::{Duration, Instant},
};

use agent_sandbox_core::{
    AttributionToken, DbusTarget, FileAccess, FlowRegistration, HttpContextKey, HttpRequest,
    HttpRuleTarget, PendingHttpId, PendingSummary, ProxyConnectionId, ProxySessionToken,
    ResolvedRequestContext, ResourceAccess, ResourceKind, SecretRequest, SocketIdentity,
    VerdictSource, network_snapshot::ObservedNetworkSources,
};
use serde::{Deserialize, Serialize};
use tokio::{
    net::unix::OwnedWriteHalf,
    sync::{Mutex, oneshot, watch},
};
use uuid::Uuid;

/// Hard cap on the number of pending approval requests held in memory.
/// Beyond this cap new prompts are blocked instead of being added.
pub const MAX_PENDING_APPROVALS: usize = 512;

/// Hard cap on the number of waiters that may join a single pending request.
/// Beyond this cap extra waiters are blocked instead of being queued.
pub const MAX_WAITERS_PER_PENDING: usize = 64;

/// Hard cap on the size of the verdict caches. Older entries are evicted
/// (by `time` for the verdict cache, by `Instant` for the spawn throttle
/// map) when the cap is exceeded.
pub const MAX_VERDICT_CACHE_ENTRIES: usize = 1024;

/// Cap on the number of static filesystem allow rules retained per sandbox
/// session.
pub const MAX_STATIC_ALLOW_RULES: usize = 4096;

/// Cap on concurrent RPC connections per local uid on the host socket, and
/// per uid for sandbox-socket peers outside every agent scope.
pub const MAX_CONNECTIONS_PER_UID: usize = 64;

/// Cap on concurrent sandbox-socket connections per agent scope, so one
/// sandbox cannot use up the connections the others' gates need.
pub const MAX_CONNECTIONS_PER_SCOPE: usize = 64;

/// What a connection is counted against.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ConnectionBucket {
    /// Root peers (host helpers) are not counted.
    Exempt,

    /// A uid's connections on the host socket.
    Uid(u32),

    /// A uid's sandbox-socket connections from processes in no agent scope
    /// (a peer that already exited lands here).
    SandboxUid(u32),

    /// One agent scope's sandbox-socket connections.
    Scope(PathBuf),
}

impl ConnectionBucket {
    /// The bucket of a peer connecting to the sandbox socket (`sandbox`) or
    /// the host socket.
    #[must_use]
    pub fn for_peer(pid: u32, uid: u32, sandbox: bool) -> Self {
        if uid == 0 {
            Self::Exempt
        } else if !sandbox {
            Self::Uid(uid)
        } else {
            super::prompt_queue::scope_root(pid).map_or(Self::SandboxUid(uid), Self::Scope)
        }
    }

    pub(super) const fn limit(&self) -> usize {
        match self {
            Self::Scope(_) => MAX_CONNECTIONS_PER_SCOPE,
            Self::Exempt | Self::Uid(_) | Self::SandboxUid(_) => MAX_CONNECTIONS_PER_UID,
        }
    }
}

/// Maximum JSON-line RPC payload size.
pub const MAX_RPC_LINE_BYTES: usize = 1 << 20;

/// Hard cap on registered proxy flow identities.
pub const MAX_PROXY_FLOWS: usize = 65_536;

/// A process trusted as a policy connection peer, identified by pid and uid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedPeer {
    /// Pid of the trusted peer process.
    pub pid: u32,

    /// Uid of the trusted peer.
    pub uid: u32,
}

/// Whether a sandbox session has a root process yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootAdoption {
    /// No descendant of the launcher has claimed the session yet.
    Unadopted,

    /// The session's root process.
    Adopted {
        /// Pid of the root process.
        pid: u32,
    },
}

impl RootAdoption {
    /// The root pid, once adopted.
    #[must_use]
    pub const fn pid(self) -> Option<u32> {
        match self {
            Self::Unadopted => None,
            Self::Adopted { pid } => Some(pid),
        }
    }
}

/// Whether a sandbox session was pre-registered by a launcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LauncherBinding {
    /// No launcher registered the session. Nothing ties it to a process
    /// tree, so no later peer can adopt it as its root.
    Unbound,

    /// The launcher (wrapper) process that pre-registered the session.
    Bound {
        /// Pid of the launcher.
        pid: u32,

        /// Launcher's kernel start time in clock ticks, captured at
        /// registration; tells it apart from a later process reusing the pid.
        start_ticks: u64,
    },
}

impl LauncherBinding {
    /// The launcher pid, once bound.
    #[must_use]
    pub const fn pid(self) -> Option<u32> {
        match self {
            Self::Unbound => None,
            Self::Bound { pid, .. } => Some(pid),
        }
    }
}

/// Registration of a sandbox session against the policy store.
///
/// Serialized as the flat state-file record of [`RegistrationRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "RegistrationRecord", into = "RegistrationRecord")]
pub struct SandboxSessionRegistration {
    /// Root process of the sandbox session, once adopted.
    pub root: RootAdoption,

    /// Uid that owns the sandbox session.
    pub owner_uid: u32,

    /// Project root directory of the session.
    pub project_root: PathBuf,

    /// Optional package the session is attributed to.
    pub package: Option<String>,

    /// Launcher that pre-registered the session. A session without one keeps
    /// the first-peer-claims-root model and is never adopted afterwards.
    pub launcher: LauncherBinding,

    /// Agent systemd scope of the session anchor, captured when the anchor
    /// is recorded. Daemons that double-fork out of the sandbox process tree
    /// keep this cgroup after reparenting to a host subreaper.
    pub cgroup: Option<PathBuf>,

    /// The process allowed to read the session's filesystem export, recorded
    /// when policyd starts the session's filesystem monitor. The export is
    /// written only while this is set, because only a monitored sandbox has
    /// its reads of the export directory checked.
    pub export_reader: Option<ExportReader>,
}

/// State-file shape of [`SandboxSessionRegistration`]: pids and start ticks
/// as plain numbers, zero meaning absent. Keeps files written before the
/// enums existed readable.
#[derive(Serialize, Deserialize)]
struct RegistrationRecord {
    root_pid: u32,
    owner_uid: u32,
    project_root: PathBuf,
    package: Option<String>,
    launcher_pid: u32,
    launcher_start_ticks: u64,
    cgroup: Option<PathBuf>,
    #[serde(default)]
    export_reader: Option<ExportReader>,
}

impl From<RegistrationRecord> for SandboxSessionRegistration {
    fn from(record: RegistrationRecord) -> Self {
        Self {
            root: match record.root_pid {
                0 => RootAdoption::Unadopted,
                pid => RootAdoption::Adopted { pid },
            },
            owner_uid: record.owner_uid,
            project_root: record.project_root,
            package: record.package,
            launcher: match record.launcher_pid {
                0 => LauncherBinding::Unbound,
                pid => LauncherBinding::Bound {
                    pid,
                    start_ticks: record.launcher_start_ticks,
                },
            },
            cgroup: record.cgroup,
            export_reader: record.export_reader,
        }
    }
}

impl From<SandboxSessionRegistration> for RegistrationRecord {
    fn from(registration: SandboxSessionRegistration) -> Self {
        Self {
            root_pid: registration.root.pid().unwrap_or(0),
            owner_uid: registration.owner_uid,
            project_root: registration.project_root,
            package: registration.package,
            launcher_pid: registration.launcher.pid().unwrap_or(0),
            launcher_start_ticks: match registration.launcher {
                LauncherBinding::Unbound => 0,
                LauncherBinding::Bound { start_ticks, .. } => start_ticks,
            },
            cgroup: registration.cgroup,
            export_reader: registration.export_reader,
        }
    }
}

/// The process that reads a session's filesystem export: the parent of the
/// process that armed the filesystem monitor, which is the syscall broker
/// when that gate is on and bwrap otherwise. The start time tells it apart
/// from a later process that reuses the pid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportReader {
    /// Pid of the reader's thread group leader.
    pub pid: u32,

    /// Kernel start time of the reader in clock ticks.
    pub start_ticks: u64,
}

impl ExportReader {
    /// The reader identity of the running process `pid`.
    #[must_use]
    pub fn of(pid: u32) -> Option<Self> {
        agent_sandbox_core::socket_owner::process_start_time_ticks(pid)
            .filter(|ticks| *ticks > 0)
            .map(|start_ticks| Self { pid, start_ticks })
    }

    /// Whether `pid`, a process or thread id, belongs to the reader process
    /// that is still the one recorded.
    #[must_use]
    pub fn is_thread_of_reader(self, pid: u32) -> bool {
        thread_group_leader(pid) == Some(self.pid) && Self::of(self.pid) == Some(self)
    }
}

/// The thread group leader of `pid`, which may be a thread id.
fn thread_group_leader(pid: u32) -> Option<u32> {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("Tgid:"))?
        .trim()
        .parse()
        .ok()
}

/// Exact HTTP request, context and attributed package used for verdict and
/// pending approval deduplication.
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct HttpPendingKey {
    /// HTTP request captured for deduplication.
    pub request: HttpRequest,

    /// Context key identifying the request origin.
    pub context: HttpContextKey,

    /// Package attributed to the request after policyd verified it against
    /// the session. Unverified claims leave it empty.
    pub package: Option<String>,
}

/// HTTP scope rule and context used for session/project/global state.
#[derive(Debug, Clone, Hash, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpScopeKey {
    /// HTTP rule target for the scope.
    pub target: HttpRuleTarget,

    /// Context key identifying the request origin.
    pub context: HttpContextKey,
}

/// A cached verdict: whether it was allowed, from which source, and when.
#[derive(Debug, Clone)]
pub struct VerdictEntry {
    /// Whether the verdict allowed the request.
    pub allowed: bool,

    /// Source the verdict derived from.
    pub source: VerdictSource,

    /// When the verdict was recorded.
    pub time: Instant,
}

/// Evict oldest map entries (by the caller-supplied timestamp) until the map
/// fits within `max_entries`.
pub fn evict_oldest<K, V, S>(
    map: &mut HashMap<K, V, S>,
    max_entries: usize,
    timestamp: impl Fn(&V) -> Instant,
) where
    K: Clone + Eq + std::hash::Hash,
    S: std::hash::BuildHasher,
{
    while map.len() > max_entries {
        let Some(oldest_key) = map
            .iter()
            .min_by_key(|(_, value)| timestamp(value))
            .map(|(key, _)| key.clone())
        else {
            break;
        };

        map.remove(&oldest_key);
    }
}

/// Enforce the verdict-cache entry cap, evicting oldest verdict entries.
pub fn enforce_verdict_cache_limit<K: Clone + Eq + std::hash::Hash>(
    map: &mut HashMap<K, VerdictEntry>,
) {
    evict_oldest(map, MAX_VERDICT_CACHE_ENTRIES, |entry| entry.time);
}

/// Monotonic source of client ids across the store.
pub static CLIENT_ID: AtomicU64 = AtomicU64::new(1);
/// Per-package declarative base policy file, keyed by package name.
/// Loaded as the package layer (between the global declarative policy
/// and the user policy) for sessions attributed to that package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageDeclarative {
    /// Package the base policy file applies to.
    pub name: String,
    /// Base policy file for the package.
    pub path: PathBuf,
}

/// Process startup and policy arguments for the policy daemon.
#[derive(Debug, Clone)]
pub struct PolicydArgs {
    /// Path of the host policy RPC socket.
    pub host_socket: PathBuf,

    /// Path of the sandbox policy RPC socket.
    pub sandbox_socket: PathBuf,

    /// Optional proxy RPC socket path.
    pub proxy_socket: Option<PathBuf>,

    /// Optional gid authorized to use the proxy socket.
    pub proxy_gid: Option<u32>,

    /// Path of the declarative base policy file.
    pub declarative: PathBuf,

    /// Path to write exported JSON policy state.
    pub export_json: PathBuf,

    /// Optional path to write exported Nix policy state.
    pub export_nix: Option<PathBuf>,

    /// Timeout applied to untrusted approval requests.
    pub approval_timeout: Duration,

    /// Whether approvals may prompt interactively.
    pub interactive_approval: bool,

    /// Optional command used to spawn the approval UI.
    pub ui_spawn_cmd: Option<PathBuf>,

    /// Per-package declarative base policy files, keyed by package name.
    /// Loaded as the package layer (between the global declarative policy
    /// and the user policy) for sessions attributed to that package.
    pub package_declarative: Vec<PackageDeclarative>,

    /// Path to the agent-sandbox-fsmon binary.
    pub fs_monitor_cmd: Option<PathBuf>,

    /// Whether the spawned filesystem monitor installs fanotify ignore marks
    /// for statically allowed files. Passed through as
    /// `--fs-ignore-static-allows` on the fsmon command line.
    pub fs_ignore_static_allows: bool,

    /// Path to the agent-sandbox-syscall-broker binary.
    pub syscall_broker_cmd: Option<PathBuf>,

    /// Path to the agent-sandbox-fuse-mount helper. FUSE mounts for sandboxes
    /// are refused when unset.
    pub fuse_mount_cmd: Option<PathBuf>,
}

/// File layers observed for one network grant compilation: the captured
/// source documents plus the compiled endpoint grants.
pub struct ObservedNetworkGrants {
    /// Captured source documents in the caller's source order.
    pub observed: ObservedNetworkSources,
    /// Endpoints the observed layers grant.
    pub grants: Vec<SocketAddrV4>,
}

pub(super) struct PendingResult<I, T> {
    pub(super) id: I,
    pub(super) is_new: bool,
    pub(super) rx: oneshot::Receiver<T>,
}

/// A pending elevation approval request.
#[derive(Debug, Clone)]
pub struct PendingElevation {
    /// Stable id identifying this pending request.
    pub id: String,

    /// Creation timestamp (epoch seconds, fractional).
    pub created_at: f64,

    /// Commandline arguments to elevate.
    pub argv: Vec<String>,

    /// Resolved request context for attribution.
    pub ctx: ResolvedRequestContext,
}

/// A pending network approval request.
#[derive(Debug, Clone)]
pub struct PendingNetwork {
    /// Stable id identifying this pending request.
    pub id: String,

    /// Creation timestamp (epoch seconds, fractional).
    pub created_at: f64,

    /// Target host.
    pub host: String,

    /// Target port.
    pub port: u16,

    /// URL scheme.
    pub scheme: String,

    /// Full request URL.
    pub url: String,

    /// Host aliases supplied for attribution.
    pub aliases: Vec<String>,

    /// Resolved request context for attribution.
    pub ctx: ResolvedRequestContext,
}

/// A pending HTTP approval request.
#[derive(Debug, Clone)]
pub struct PendingHttp {
    /// Wire/display identifier. The typed ID is retained in `pending_id`.
    pub id: String,

    /// Typed id retained for matching against the wire.
    pub pending_id: PendingHttpId,

    /// Creation timestamp (epoch seconds, fractional).
    pub created_at: f64,

    /// HTTP request awaiting approval.
    pub request: HttpRequest,

    /// Context key identifying the request origin.
    pub context: HttpContextKey,

    /// Optional package attribution.
    pub package: Option<String>,
}

/// A pending filesystem approval request.
#[derive(Debug, Clone)]
pub struct PendingFilesystem {
    /// Stable id identifying this pending request.
    pub id: String,

    /// Creation timestamp (epoch seconds, fractional).
    pub created_at: f64,

    /// Filesystem path being accessed.
    pub path: PathBuf,

    /// Access mode requested.
    pub access: FileAccess,

    /// Resolved request context for attribution.
    pub ctx: ResolvedRequestContext,
}

/// A pending resource approval request.
#[derive(Debug, Clone)]
pub struct PendingResource {
    /// Stable id identifying this pending request.
    pub id: String,

    /// Creation timestamp (epoch seconds, fractional).
    pub created_at: f64,

    /// Resource kind being requested.
    pub kind: ResourceKind,

    /// Resource path being accessed.
    pub path: PathBuf,

    /// Access mode requested.
    pub access: ResourceAccess,

    /// Resolved request context for attribution.
    pub ctx: ResolvedRequestContext,
}

/// A pending D-Bus approval request.
#[derive(Debug, Clone)]
pub struct PendingDbus {
    /// Stable id identifying this pending request.
    pub id: String,

    /// Creation timestamp (epoch seconds, fractional).
    pub created_at: f64,

    /// D-Bus target being addressed.
    pub target: DbusTarget,

    /// Resolved request context for attribution.
    pub ctx: ResolvedRequestContext,
}

/// A pending Secret Service approval request.
#[derive(Debug, Clone)]
pub struct PendingSecret {
    /// Stable id identifying this pending request.
    pub id: String,

    /// Creation timestamp (epoch seconds, fractional).
    pub created_at: f64,

    /// Runtime secret request awaiting approval.
    pub request: SecretRequest,

    /// Resolved request context for attribution.
    pub ctx: ResolvedRequestContext,
}

/// Kind of a pending approval request, mirroring the [`Pending`] variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingKind {
    /// Remote host or SSH agent filter.
    Remote,
    /// Elevation approval request.
    Elevation,

    /// Network approval request.
    Network,

    /// HTTP approval request.
    Http,

    /// Filesystem approval request.
    Filesystem,

    /// Resource approval request.
    Resource,

    /// D-Bus approval request.
    Dbus,

    /// Secret Service approval request.
    Secret,
}

/// Pending approval awaiting a policy decision.
#[derive(Clone)]
pub enum Pending {
    /// Remote host or SSH agent filter.
    Remote(super::remote::PendingRemote),
    /// Privileged command request.
    Elevation(PendingElevation),

    /// Network connection request.
    Network(PendingNetwork),

    /// HTTP request.
    Http(PendingHttp),

    /// Filesystem access request.
    Filesystem(PendingFilesystem),

    /// Named resource request.
    Resource(PendingResource),

    /// Session-bus request.
    Dbus(PendingDbus),

    /// Secret Service request.
    Secret(PendingSecret),
}

impl Pending {
    /// Return the kind of this pending request.
    #[must_use]
    pub const fn kind(&self) -> PendingKind {
        match self {
            Self::Elevation(_) => PendingKind::Elevation,
            Self::Network(_) => PendingKind::Network,
            Self::Http(_) => PendingKind::Http,
            Self::Filesystem(_) => PendingKind::Filesystem,
            Self::Resource(_) => PendingKind::Resource,
            Self::Dbus(_) => PendingKind::Dbus,
            Self::Secret(_) => PendingKind::Secret,
            Self::Remote(_) => PendingKind::Remote,
        }
    }

    /// Return the stable id identifying this pending request.
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::Elevation(p) => &p.id,
            Self::Network(p) => &p.id,
            Self::Http(p) => &p.id,
            Self::Filesystem(p) => &p.id,
            Self::Resource(p) => &p.id,
            Self::Dbus(p) => &p.id,
            Self::Secret(p) => &p.id,
            Self::Remote(p) => &p.id,
        }
    }

    /// Return the creation timestamp (epoch seconds, fractional).
    #[must_use]
    pub const fn created_at(&self) -> f64 {
        match self {
            Self::Elevation(p) => p.created_at,
            Self::Network(p) => p.created_at,
            Self::Http(p) => p.created_at,
            Self::Filesystem(p) => p.created_at,
            Self::Resource(p) => p.created_at,
            Self::Dbus(p) => p.created_at,
            Self::Secret(p) => p.created_at,
            Self::Remote(p) => p.created_at,
        }
    }

    /// Return the optional current working directory.
    #[must_use]
    pub fn cwd(&self) -> Option<&Path> {
        match self {
            Self::Elevation(p) => p.ctx.paths.cwd(),
            Self::Network(p) => p.ctx.paths.cwd(),
            Self::Http(p) => p.context.cwd.as_deref(),
            Self::Filesystem(p) => p.ctx.paths.cwd(),
            Self::Resource(p) => p.ctx.paths.cwd(),
            Self::Dbus(p) => p.ctx.paths.cwd(),
            Self::Secret(p) => p.ctx.paths.cwd(),
            Self::Remote(p) => p.ctx.paths.cwd(),
        }
    }

    /// Return the optional home directory.
    #[must_use]
    pub fn home(&self) -> Option<&Path> {
        match self {
            Self::Elevation(p) => p.ctx.paths.home(),
            Self::Network(p) => p.ctx.paths.home(),
            Self::Http(p) => p.context.home.as_deref(),
            Self::Filesystem(p) => p.ctx.paths.home(),
            Self::Resource(p) => p.ctx.paths.home(),
            Self::Dbus(p) => p.ctx.paths.home(),
            Self::Secret(p) => p.ctx.paths.home(),
            Self::Remote(p) => p.ctx.paths.home(),
        }
    }

    /// Return the optional project root directory.
    #[must_use]
    pub fn project_root(&self) -> Option<&Path> {
        match self {
            Self::Elevation(p) => p.ctx.paths.project_root(),
            Self::Network(p) => p.ctx.paths.project_root(),
            Self::Http(p) => p.context.project_root.as_deref(),
            Self::Filesystem(p) => p.ctx.paths.project_root(),
            Self::Resource(p) => p.ctx.paths.project_root(),
            Self::Dbus(p) => p.ctx.paths.project_root(),
            Self::Secret(p) => p.ctx.paths.project_root(),
            Self::Remote(p) => p.ctx.paths.project_root(),
        }
    }

    /// Return the optional sandbox session id.
    #[must_use]
    pub fn sandbox_session_id(&self) -> Option<&str> {
        match self {
            Self::Elevation(p) => p.ctx.sandbox_session_id.as_deref(),
            Self::Network(p) => p.ctx.sandbox_session_id.as_deref(),
            Self::Http(p) => p.context.sandbox_session_id.as_deref(),
            Self::Filesystem(p) => p.ctx.sandbox_session_id.as_deref(),
            Self::Resource(p) => p.ctx.sandbox_session_id.as_deref(),
            Self::Dbus(p) => p.ctx.sandbox_session_id.as_deref(),
            Self::Secret(p) => p.ctx.sandbox_session_id.as_deref(),
            Self::Remote(p) => p.ctx.sandbox_session_id.as_deref(),
        }
    }

    /// The resolved context the request was made in. HTTP pendings keep a
    /// narrower context key instead and have none.
    #[must_use]
    pub const fn resolved_context(&self) -> Option<&ResolvedRequestContext> {
        match self {
            Self::Elevation(p) => Some(&p.ctx),
            Self::Network(p) => Some(&p.ctx),
            Self::Http(_) => None,
            Self::Filesystem(p) => Some(&p.ctx),
            Self::Resource(p) => Some(&p.ctx),
            Self::Dbus(p) => Some(&p.ctx),
            Self::Secret(p) => Some(&p.ctx),
            Self::Remote(p) => Some(&p.ctx),
        }
    }
}

/// The single `Pending` → `PendingSummary` conversion: the status RPC and the
/// tests both render through this impl so the mapping lives once.
impl From<&Pending> for PendingSummary {
    fn from(pending: &Pending) -> Self {
        match pending {
            Pending::Network(net) => Self::Network {
                id: net.id.clone(),
                host: Some(net.host.clone()),
                port: Some(net.port),
                scheme: Some(net.scheme.clone()),
                url: Some(net.url.clone()),
                cwd: net.ctx.paths.cwd_path(),
                home: net.ctx.paths.home_path(),
                package: net.ctx.package.clone(),
            },

            Pending::Http(http) => Self::Http {
                id: http.pending_id,
                request: http.request.clone(),
                cwd: http.context.cwd.clone(),
                home: http.context.home.clone(),
                project_root: http.context.project_root.clone(),
                sandbox_session_id: http.context.sandbox_session_id.clone(),
                package: http.package.clone(),
            },

            Pending::Elevation(elev) => Self::Elevation {
                id: elev.id.clone(),
                argv: Some(elev.argv.clone()),
                cwd: elev.ctx.paths.cwd_path(),
                home: elev.ctx.paths.home_path(),
                package: elev.ctx.package.clone(),
            },

            Pending::Filesystem(fs) => Self::Filesystem {
                id: fs.id.clone(),
                path: Some(fs.path.clone()),
                access: Some(fs.access),
                cwd: fs.ctx.paths.cwd_path(),
                home: fs.ctx.paths.home_path(),
                package: fs.ctx.package.clone(),
            },

            Pending::Resource(res) => Self::Resource {
                id: res.id.clone(),
                resource_kind: res.kind,
                path: Some(res.path.clone()),
                access: Some(res.access),
                cwd: res.ctx.paths.cwd_path(),
                home: res.ctx.paths.home_path(),
                package: res.ctx.package.clone(),
            },

            Pending::Dbus(dbus) => Self::Dbus {
                id: dbus.id.clone(),
                target: dbus.target.clone(),
                cwd: dbus.ctx.paths.cwd_path(),
                home: dbus.ctx.paths.home_path(),
                project_root: dbus.ctx.paths.project_root_path(),
                sandbox_session_id: dbus.ctx.sandbox_session_id.clone(),
                package: dbus.ctx.package.clone(),
            },

            Pending::Remote(p) => Self::Remote {
                id: p.id.clone(),
                request: p.key.request.clone(),
                package: p.ctx.package.clone(),
            },
            Pending::Secret(secret) => Self::Secret {
                id: secret.id.clone(),
                request: secret.request.clone(),
                cwd: secret.ctx.paths.cwd_path(),
                home: secret.ctx.paths.home_path(),
                project_root: secret.ctx.paths.project_root_path(),
                sandbox_session_id: secret.ctx.sandbox_session_id.clone(),
                package: secret.ctx.package.clone(),
            },
        }
    }
}

/// Display context describing a connected UI approval session.
#[derive(Debug, Clone, Default)]
pub struct UiSessionContext {
    /// Optional current working directory.
    pub cwd: Option<PathBuf>,

    /// Optional home directory.
    pub home: Option<PathBuf>,

    /// Optional project root directory.
    pub project_root: Option<PathBuf>,

    /// Optional sandbox session id.
    pub sandbox_session_id: Option<String>,

    /// Optional uid owning the UI session.
    pub owner_uid: Option<u32>,

    /// Client id of the connected UI.
    pub client_id: u64,
}

/// How long a UI session handed over from the previous daemon waits for its
/// UI to reconnect before its context and decisions are dropped.
pub const HANDED_OVER_UI_SESSION_TTL: Duration = Duration::from_secs(600);

/// A UI session inherited from the previous daemon that no UI has resumed
/// yet. Its decisions wait in the session buckets under the same id until a
/// matching UI resumes it or [`HANDED_OVER_UI_SESSION_TTL`] expires.
#[derive(Debug, Clone)]
pub struct HandedOverUiSession {
    /// When the session was restored from the handoff file.
    pub handed_over_at: Instant,

    /// Context the previous UI registered the session with.
    pub context: UiSessionContext,
}

/// Handle to a connected UI approval client.
#[derive(Clone)]
pub struct UiClientHandle {
    /// Client id of the UI.
    pub id: u64,

    pub(crate) writer: std::sync::Arc<Mutex<OwnedWriteHalf>>,
}

/// A live UI approval client connection.
pub struct UiClient {
    /// Session id the UI is bound to.
    pub session_id: String,

    /// Writer half to push messages to the client.
    pub writer: std::sync::Arc<Mutex<OwnedWriteHalf>>,
}

/// The decision generation: an opaque value that changes after anything that
/// could make an earlier answer to a check come out differently. Subscribers
/// compare it for equality only. It starts from a random value, so a
/// restarted policyd never repeats one its predecessor published.
///
/// A change is bumped after it is applied: a check that runs between the
/// change and the bump already sees the change, and a check that decided
/// before it is followed by the bump's publication.
pub struct DecisionGeneration {
    sender: watch::Sender<u64>,
}

impl Default for DecisionGeneration {
    fn default() -> Self {
        Self {
            sender: watch::Sender::new(Uuid::new_v4().as_u64_pair().0),
        }
    }
}

impl DecisionGeneration {
    /// Move to a new generation and publish it to every subscriber.
    pub(crate) fn bump(&self) {
        self.sender
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }

    /// The current generation.
    pub(crate) fn current(&self) -> u64 {
        *self.sender.borrow()
    }

    /// A receiver that reports every change after the current generation.
    pub(crate) fn subscribe(&self) -> watch::Receiver<u64> {
        self.sender.subscribe()
    }
}

/// Sandbox session registrations, read as an immutable snapshot.
///
/// A reader clones an `Arc` under a mutex held only for that clone, so no
/// request ever waits behind a writer. A writer builds the replacement map
/// outside the lock and swaps it in, serialized among writers so two
/// registrations cannot lose each other.
#[derive(Default)]
pub struct SessionRegistrations {
    current: StdMutex<Arc<HashMap<String, SandboxSessionRegistration>>>,
    writes: StdMutex<()>,

    /// Sent after every published update.
    pub(super) changed: watch::Sender<()>,

    /// Bumped when an update changes a registration.
    generation: Arc<DecisionGeneration>,
}

impl SessionRegistrations {
    pub(crate) fn new(generation: Arc<DecisionGeneration>) -> Self {
        Self {
            generation,
            ..Self::default()
        }
    }

    /// The current registrations. The returned map never changes, so it can be
    /// walked without holding a lock.
    pub(crate) fn snapshot(&self) -> Arc<HashMap<String, SandboxSessionRegistration>> {
        let current = self
            .current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        Arc::clone(&current)
    }

    /// Apply `change` to a copy of the registrations and publish the copy.
    pub(crate) fn update<T>(
        &self,
        change: impl FnOnce(&mut HashMap<String, SandboxSessionRegistration>) -> T,
    ) -> T {
        let _serialized = self
            .writes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let before = self.snapshot();
        let mut next = (*before).clone();
        let result = change(&mut next);
        let changed = next != *before;

        *self
            .current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(next);

        self.changed.send_replace(());

        if changed {
            self.generation.bump();
        }

        result
    }
}

/// The policy daemon's central state and decision engine.
pub struct PolicyStore {
    pub(crate) args: PolicydArgs,
    pub(crate) inner: Mutex<PolicyDecisionState>,
    pub(super) network_observation:
        std::sync::Mutex<super::network_snapshot::NetworkObservationState>,
    pub(crate) network_revocation:
        std::sync::Mutex<Option<agent_sandbox_core::network_revocation::NetworkPolicyRevocation>>,

    /// Single-flight guard for deny inode cache rebuilds: concurrent
    /// filesystem checks must wait for one rebuild instead of each starting
    /// their own recursive directory walk.
    pub(crate) deny_inode_rebuild: Mutex<()>,

    /// Serializes UI spawn decisions so concurrent requests cannot launch
    /// duplicate clients from the same throttle snapshot.
    pub(crate) ui_spawn_lock: Mutex<()>,

    /// When each UI spawn key last launched a UI. A UI that exits at once
    /// clears its key, from the task that saw it exit.
    pub(crate) ui_spawn_last: crate::spawn::SpawnThrottle,

    /// Sent whenever a policy UI client is bound to a session.
    pub(super) ui_registered: watch::Sender<()>,

    pub(crate) sandbox_sessions: Arc<SessionRegistrations>,

    /// Changes after anything that could make an earlier check answer come
    /// out differently; see [`DecisionGeneration`].
    pub(crate) decision_generation: Arc<DecisionGeneration>,

    /// [`agent_sandbox_core::merge_policy::policy_changes`] as of the last
    /// merged-policy load, to tell whether a load saw a policy file change.
    pub(super) policy_changes_seen: AtomicU64,

    /// Passwd homes by uid; see [`super::context::HomeCache`].
    pub(super) home_cache: super::context::HomeCache,

    /// Open connections per bucket, counted apart from the decision state so
    /// accepting a connection never waits for a check.
    pub(super) connections: StdMutex<HashMap<ConnectionBucket, usize>>,

    /// Merged policies by context; see [`super::context::MergedPolicyCache`].
    pub(super) merged_cache: super::context::MergedPolicyCache,
    pub(super) lifecycle: super::lifecycle::ScopeLifecycle,
    pub(super) restart: std::sync::Mutex<Option<super::restart::RestartState>>,
    pub(crate) cgroup_freeze: super::lifecycle::CgroupFreezeManager,
    pub(super) warned_legacy_secrets_dbus_paths: StdMutex<std::collections::HashSet<PathBuf>>,
}

/// State for an established proxy session.
#[derive(Debug)]
pub struct ProxySessionState {
    /// Session token authorizing proxy use.
    pub token: ProxySessionToken,

    /// Identifier of the connection mapped to this session; `None` for a
    /// session handed over from the previous daemon until the proxy resumes
    /// it.
    pub connection_id: Option<u64>,

    /// When the session was opened.
    pub opened_at: Instant,
}

/// State tracking a registered proxy flow.
#[derive(Debug)]
pub struct ProxyFlowState {
    /// Flow registration credentials.
    pub registration: FlowRegistration,

    /// Socket identity of the flow owner.
    pub owner: SocketIdentity,

    /// Descriptor observed during NFQ owner resolution; advisory only.
    pub owner_fd_hint: Option<u32>,

    /// Resolved request context for attribution.
    pub context: ResolvedRequestContext,

    /// Optional attribution token.
    pub attribution_token: Option<AttributionToken>,

    /// Optional mapped connection id.
    pub connection_id: Option<ProxyConnectionId>,

    /// When the flow was claimed.
    pub claimed_at: Option<Instant>,

    /// Time of the last check against the flow.
    pub last_check: Instant,
}

/// Outstanding proxy cancellation signal.
pub enum ProxyCancellation {
    /// Cancellation is still pending; sender fires on completion.
    Active(oneshot::Sender<()>),

    /// The proxy was canceled.
    Canceled,
}

// The decision state lives in `state`, where the deny-wins session
// buckets and the pending board concentrate their invariants.
pub use super::state::{HttpWaiter, NetworkWaiter, PolicyDecisionState, ProxyCheckId};

/// Fingerprint entry for one concrete deny rule path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenyFingerprint {
    /// Canonical denied path.
    pub path: PathBuf,

    /// Access level the deny rule covers.
    pub access: FileAccess,

    /// Optional mtime of the denied path.
    pub mtime: Option<std::time::SystemTime>,
}

/// Inode→entries cache for hardlink defense against deny rule bypass.
///
/// When a request path's `InodeIdentity` is found in this cache, the
/// request is for a file that lives under (or is) a denied path.
/// The canonical paths and access levels are stored for matching.
#[derive(Debug, Clone, Default)]
pub struct DenyInodeCache {
    /// Inode→denied-entry map for hardlink defense.
    pub inodes: HashMap<agent_sandbox_core::InodeIdentity, Vec<DenyCacheEntry>>,

    /// Fingerprints of the deny rules backing the cache.
    pub fingerprint: Vec<DenyFingerprint>,
}

/// A single entry in the deny inode cache: the canonical path of the
/// denied file and the access level the deny rule covers.
#[derive(Debug, Clone)]
pub struct DenyCacheEntry {
    /// Canonical path of the denied file.
    pub path: PathBuf,

    /// Access level the deny rule covers.
    pub access: FileAccess,
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{Arc, mpsc},
        thread,
    };

    use super::{
        DecisionGeneration, LauncherBinding, RootAdoption, SandboxSessionRegistration,
        SessionRegistrations,
    };

    fn registration() -> SandboxSessionRegistration {
        SandboxSessionRegistration {
            root: RootAdoption::Unadopted,
            owner_uid: 1000,
            project_root: std::path::PathBuf::new(),
            package: None,
            launcher: LauncherBinding::Unbound,
            cgroup: None,
            export_reader: None,
        }
    }

    /// A request walking the registrations must never wait behind a writer: a
    /// writer blocked on anything (a BPF revocation, a state-file write) used
    /// to park runtime workers and freeze the daemon.
    #[test]
    fn a_reader_is_answered_while_a_writer_is_inside_its_change() {
        let registrations = SessionRegistrations::default();
        registrations.update(|sessions| sessions.insert("before".into(), registration()));

        let (inside, entered) = mpsc::channel();
        let (release, released) = mpsc::channel();

        thread::scope(|scope| {
            let registrations = &registrations;

            scope.spawn(move || {
                registrations.update(|sessions| {
                    inside.send(()).expect("reader reached the writer");
                    released.recv().expect("reader released the writer");
                    sessions.insert("during".into(), registration());
                });
            });

            entered.recv().expect("writer entered its change");

            let published = registrations.snapshot();
            assert_eq!(published.len(), 1, "readers see the published map");
            assert!(!published.contains_key("during"));
            release.send(()).expect("writer is still changing");
        });

        let after = registrations.snapshot();
        assert_eq!(after.len(), 2);
        assert!(after.contains_key("during"));
    }

    /// Every request of a sandbox peer runs an update, most of them changing
    /// nothing: only a changed registration may move the generation, or no
    /// cached answer would outlive the next request.
    #[test]
    fn an_update_moves_the_decision_generation_only_when_it_changes_a_registration() {
        let generation = Arc::new(DecisionGeneration::default());
        let registrations = SessionRegistrations::new(Arc::clone(&generation));
        let start = generation.current();

        registrations.update(|sessions| sessions.insert("one".into(), registration()));
        let inserted = generation.current();
        assert_ne!(inserted, start);

        registrations.update(|sessions| {
            sessions.insert("one".into(), registration());
        });
        assert_eq!(generation.current(), inserted);

        registrations.update(|sessions| sessions.remove("one"));
        assert_ne!(generation.current(), inserted);
    }

    /// Two registrations racing must not lose each other: writers are
    /// serialized even though readers are not.
    #[test]
    fn concurrent_updates_do_not_lose_each_other() {
        let registrations = SessionRegistrations::default();

        thread::scope(|scope| {
            for index in 0..8 {
                let registrations = &registrations;

                scope.spawn(move || {
                    registrations.update(|sessions| {
                        sessions.insert(format!("session-{index}"), registration());
                    });
                });
            }
        });

        assert_eq!(registrations.snapshot().len(), 8);
    }
}
