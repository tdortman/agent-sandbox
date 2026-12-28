//! Policy store types and shared state.

use std::{
    borrow::Cow,
    collections::HashMap,
    net::SocketAddrV4,
    path::{Path, PathBuf},
    sync::{Arc, Mutex as StdMutex, atomic::AtomicU64},
    time::{Duration, Instant},
};

use agent_sandbox_core::{
    AttributionToken, DbusTarget, FileAccess, FlowRegistration, HttpContextKey, HttpRequest,
    HttpRuleTarget, PendingHttpId, PendingSummary, ProxyConnectionId, ProxySessionToken,
    ResolvedRequestContext, ResourceAccess, ResourceKind, SecretRequest, VerdictSource,
    network_snapshot::ObservedNetworkSources,
};
use serde::{Deserialize, Serialize};
use tokio::{
    net::unix::OwnedWriteHalf,
    sync::{Mutex, oneshot, watch},
};
use uuid::Uuid;

use super::lock_unpoisoned;

/// Hard cap on the number of pending approval requests held in memory.
pub const MAX_PENDING_APPROVALS: usize = 512;
/// Hard cap on the number of waiters that may join a single pending request.
pub const MAX_WAITERS_PER_PENDING: usize = 64;
/// Hard cap on the size of the verdict caches.
pub const MAX_VERDICT_CACHE_ENTRIES: usize = 1024;
/// Cap on the number of static filesystem allow rules retained per sandbox
/// session.
pub const MAX_STATIC_ALLOW_RULES: usize = 4096;
/// Cap on concurrent RPC connections per local uid.
pub const MAX_CONNECTIONS_PER_UID: usize = 64;
/// Cap on concurrent sandbox-socket connections per agent scope.
pub const MAX_CONNECTIONS_PER_SCOPE: usize = 64;
/// Maximum JSON-line RPC payload size.
pub const MAX_RPC_LINE_BYTES: usize = 1 << 20;
/// Hard cap on registered proxy flow identities.
pub const MAX_PROXY_FLOWS: usize = 65_536;
/// How long a handed-over UI session waits for its UI to reconnect.
pub const HANDED_OVER_UI_SESSION_TTL: Duration = Duration::from_secs(600);
/// Monotonic source of client ids across the store.
pub static CLIENT_ID: AtomicU64 = AtomicU64::new(1);

/// What a connection is counted against.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ConnectionBucket {
    /// Root peers (host helpers) are not counted.
    Exempt,
    /// A uid's connections on the host socket.
    Uid(u32),
    /// A uid's sandbox-socket connections outside every agent scope.
    SandboxUid(u32),
    /// One agent scope's sandbox-socket connections.
    Scope(PathBuf),
}

impl ConnectionBucket {
    /// The bucket of a peer connecting to the sandbox or host socket.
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

/// A process trusted as a policy connection peer, identified by pid and uid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedPeer {
    /// Pid of the trusted peer process.
    pub pid: u32,
    /// Uid of the trusted peer.
    pub uid: u32,
}

/// Registration of a sandbox session against the policy store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxSessionRegistration {
    /// Root process pid of the sandbox session, or `0` while unadopted.
    pub root_pid: u32,
    /// Uid that owns the sandbox session.
    pub owner_uid: u32,
    /// Project root directory of the session.
    pub project_root: PathBuf,
    /// Optional package the session is attributed to.
    pub package: Option<String>,
    /// Launcher pid that pre-registered the session, or `0` when unbound.
    pub launcher_pid: u32,
    /// Launcher's kernel start time in clock ticks, captured at registration.
    pub launcher_start_ticks: u64,
    /// Agent systemd scope of the session anchor.
    pub cgroup: Option<PathBuf>,
    /// The process allowed to read the session's filesystem export.
    #[serde(default)]
    pub export_reader: Option<ExportReader>,
}

impl SandboxSessionRegistration {
    /// The root pid, once adopted.
    #[must_use]
    pub const fn root_pid(&self) -> Option<u32> {
        if self.root_pid == 0 {
            None
        } else {
            Some(self.root_pid)
        }
    }

    /// The launcher pid, once bound.
    #[must_use]
    pub const fn launcher_pid(&self) -> Option<u32> {
        if self.launcher_pid == 0 {
            None
        } else {
            Some(self.launcher_pid)
        }
    }
}

/// The process that reads a session's filesystem export.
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

    /// Whether `pid` (process or thread id) belongs to this recorded reader.
    #[must_use]
    pub fn is_thread_of_reader(self, pid: u32) -> bool {
        let Some(path_buf) =
            agent_sandbox_core::StackBuf::<32>::try_fmt(format_args!("/proc/{pid}/status"))
        else {
            return false;
        };
        let mut raw = [0_u8; 2048];
        let owned;
        let status = match agent_sandbox_core::read_small_file_into(path_buf.as_path(), &mut raw) {
            Ok(Some(len)) => std::str::from_utf8(&raw[..len]).ok(),
            Ok(None) => {
                owned = std::fs::read_to_string(path_buf.as_path()).ok();
                owned.as_deref()
            }
            Err(_) => None,
        };
        let tgid = status.and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("Tgid:"))?
                .trim()
                .parse::<u32>()
                .ok()
        });
        tgid == Some(self.pid) && Self::of(self.pid) == Some(self)
    }
}

/// Exact HTTP request, origin and attributed package of one verdict: borrowed
/// for a lookup, owned once stored.
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct HttpPendingKey<'a> {
    /// HTTP request the verdict is for.
    pub request: Cow<'a, HttpRequest>,
    /// Working directory of the request.
    pub cwd: Option<Cow<'a, Path>>,
    /// Home directory of the request.
    pub home: Option<Cow<'a, Path>>,
    /// Project root of the request.
    pub project_root: Option<Cow<'a, Path>>,
    /// Sandbox session of the request.
    pub sandbox_session_id: Option<Cow<'a, str>>,
    /// Package attributed to the request.
    pub package: Option<Cow<'a, str>>,
}

impl<'a> HttpPendingKey<'a> {
    /// The key of `request` made in `ctx`, borrowing both.
    #[must_use]
    pub fn new(request: &'a HttpRequest, ctx: &'a ResolvedRequestContext) -> Self {
        Self {
            request: Cow::Borrowed(request),
            cwd: ctx.paths.cwd().map(Cow::Borrowed),
            home: ctx.paths.home().map(Cow::Borrowed),
            project_root: ctx.paths.project_root().map(Cow::Borrowed),
            sandbox_session_id: ctx.sandbox_session_id.as_deref().map(Cow::Borrowed),
            package: ctx.package.as_deref().map(Cow::Borrowed),
        }
    }

    /// This key owning everything it holds.
    #[must_use]
    pub fn into_owned(self) -> HttpPendingKey<'static> {
        HttpPendingKey {
            request: Cow::Owned(self.request.into_owned()),
            cwd: self.cwd.map(|path| Cow::Owned(path.into_owned())),
            home: self.home.map(|path| Cow::Owned(path.into_owned())),
            project_root: self.project_root.map(|path| Cow::Owned(path.into_owned())),
            sandbox_session_id: self
                .sandbox_session_id
                .map(|id| Cow::Owned(id.into_owned())),
            package: self.package.map(|name| Cow::Owned(name.into_owned())),
        }
    }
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

/// Evict oldest map entries (by timestamp) until the map fits within
/// `max_entries`.
pub fn evict_oldest<K, V, S>(
    map: &mut HashMap<K, V, S>,
    max_entries: usize,
    timestamp: impl Fn(&V) -> Instant,
) where
    K: Eq + std::hash::Hash,
    S: std::hash::BuildHasher,
{
    while map.len() > max_entries {
        let Some(oldest) = map.values().map(&timestamp).min() else {
            break;
        };
        // The iterator is lazy, so taking one item removes exactly one entry.
        map.extract_if(|_, value| timestamp(value) == oldest).next();
    }
}

/// Enforce the verdict-cache entry cap, evicting oldest verdict entries.
pub fn enforce_verdict_cache_limit<K: Eq + std::hash::Hash>(map: &mut HashMap<K, VerdictEntry>) {
    evict_oldest(map, MAX_VERDICT_CACHE_ENTRIES, |entry| entry.time);
}

/// Per-package declarative base policy file, keyed by package name.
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
    /// Timeout applied to untrusted approval requests.
    pub approval_timeout: Duration,
    /// Whether approvals may prompt interactively.
    pub interactive_approval: bool,
    /// Optional command used to spawn the approval UI.
    pub ui_spawn_cmd: Option<PathBuf>,
    /// Per-package declarative base policy files, keyed by package name.
    pub package_declarative: Vec<PackageDeclarative>,
    /// Path to the agent-sandbox-fsmon binary.
    pub fs_monitor_cmd: Option<PathBuf>,
    /// Whether the spawned fsmon installs fanotify ignore marks for static
    /// allows.
    pub fs_ignore_static_allows: bool,
    /// Path to the agent-sandbox-syscall-broker binary.
    pub syscall_broker_cmd: Option<PathBuf>,
    /// Path to the agent-sandbox-fuse-mount helper.
    pub fuse_mount_cmd: Option<PathBuf>,
}

/// File layers observed for one network grant compilation.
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

/// Network-specific fields of a pending direct-connection approval.
#[derive(Debug, Clone)]
pub struct NetworkPending {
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
}

/// HTTP-specific fields of a pending HTTP approval.
#[derive(Debug, Clone)]
pub struct HttpPending {
    /// Typed id retained for matching against the wire.
    pub pending_id: PendingHttpId,
    /// HTTP request awaiting approval.
    pub request: HttpRequest,
    /// Context key identifying the request origin.
    pub context: HttpContextKey,
    /// Optional package attribution.
    pub package: Option<String>,
}

/// Capability a rule-decided approval prompt asks for.
#[derive(Clone)]
pub enum PendingKind {
    /// Remote host or SSH agent filter.
    Remote {
        /// Prompt key identifying the remote request.
        key: super::remote::PromptKey,
    },
    /// Filesystem access request.
    Filesystem {
        /// Filesystem path being accessed.
        path: PathBuf,
        /// Access mode requested.
        access: FileAccess,
    },
    /// Named resource request.
    Resource {
        /// Resource kind being requested.
        kind: ResourceKind,
        /// Resource path being accessed.
        path: PathBuf,
        /// Access mode requested.
        access: ResourceAccess,
    },
    /// Session-bus request.
    Dbus {
        /// D-Bus target being addressed.
        target: DbusTarget,
    },
    /// Secret Service request.
    Secret {
        /// Runtime secret request awaiting approval.
        request: SecretRequest,
    },
}

/// A request policy rules can decide and the UI answers with a rule.
#[derive(Clone)]
pub enum RuleAsk {
    /// Network connection request.
    Network(NetworkPending),
    /// Capability request.
    Capability(PendingKind),
}

/// What a pending approval asks for, with the origin facts of that request.
///
/// The request that queued a prompt keeps a handle on the parts it still reads
/// while the board holds the pending.
pub enum PendingRequest {
    /// HTTP request, whose origin is its context key.
    Http(HttpPending),
    /// Privileged command request.
    Elevation {
        /// Resolved context the request was made in.
        ctx: Arc<ResolvedRequestContext>,
        /// Commandline arguments to elevate.
        argv: Arc<[String]>,
    },
    /// Whether to use a project policy file.
    ProjectFile {
        /// Resolved context of the request that raised the question.
        ctx: Arc<ResolvedRequestContext>,
        /// The file as it was read for the question.
        file: Arc<super::ProjectFile>,
    },
    /// Request a policy rule can decide.
    Rule {
        /// Resolved context the request was made in.
        ctx: Arc<ResolvedRequestContext>,
        /// What is requested.
        ask: RuleAsk,
    },
}

/// Pending approval awaiting a policy decision. Immutable once on the board,
/// which shares it with whoever reads it after releasing the state lock.
pub struct Pending {
    /// Stable id identifying this pending request.
    pub id: Arc<str>,
    /// Creation timestamp (epoch seconds, fractional).
    pub created_at: f64,
    /// Kind-specific request.
    pub request: PendingRequest,
}

impl Pending {
    /// Construct an HTTP pending approval.
    #[must_use]
    pub fn new_http(created_at: f64, http: HttpPending) -> Self {
        Self {
            id: Arc::from(http.pending_id.to_string()),
            created_at,
            request: PendingRequest::Http(http),
        }
    }

    /// Return the stable id identifying this pending request.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Return the creation timestamp (epoch seconds, fractional).
    #[must_use]
    pub const fn created_at(&self) -> f64 {
        self.created_at
    }

    fn path_field(
        &self,
        from_http: impl FnOnce(&HttpPending) -> Option<&Path>,
        from_ctx: impl FnOnce(&ResolvedRequestContext) -> Option<&Path>,
    ) -> Option<&Path> {
        match &self.request {
            PendingRequest::Http(http) => from_http(http),
            PendingRequest::Elevation { ctx, .. }
            | PendingRequest::ProjectFile { ctx, .. }
            | PendingRequest::Rule { ctx, .. } => from_ctx(ctx),
        }
    }

    /// Return the optional current working directory.
    #[must_use]
    pub fn cwd(&self) -> Option<&Path> {
        self.path_field(|h| h.context.cwd.as_deref(), |c| c.paths.cwd())
    }

    /// Return the optional home directory.
    #[must_use]
    pub fn home(&self) -> Option<&Path> {
        self.path_field(|h| h.context.home.as_deref(), |c| c.paths.home())
    }

    /// Return the optional project root directory.
    #[must_use]
    pub fn project_root(&self) -> Option<&Path> {
        self.path_field(
            |h| h.context.project_root.as_deref(),
            |c| c.paths.project_root(),
        )
    }

    /// Return the optional sandbox session id.
    #[must_use]
    pub fn sandbox_session_id(&self) -> Option<&str> {
        match &self.request {
            PendingRequest::Http(h) => h.context.sandbox_session_id.as_deref(),
            PendingRequest::Elevation { ctx, .. }
            | PendingRequest::ProjectFile { ctx, .. }
            | PendingRequest::Rule { ctx, .. } => ctx.sandbox_session_id.as_deref(),
        }
    }

    /// Return the optional package name attributed to this pending request.
    #[must_use]
    pub fn package(&self) -> Option<&str> {
        match &self.request {
            PendingRequest::Http(h) => h.package.as_deref(),
            PendingRequest::Elevation { ctx, .. }
            | PendingRequest::ProjectFile { ctx, .. }
            | PendingRequest::Rule { ctx, .. } => ctx.package.as_deref(),
        }
    }
}

impl From<&Pending> for PendingSummary {
    fn from(pending: &Pending) -> Self {
        let id = || pending.id.as_ref().to_owned();
        let cwd = pending.cwd().map(Path::to_path_buf);
        let home = pending.home().map(Path::to_path_buf);
        let project_root = || pending.project_root().map(Path::to_path_buf);
        let sandbox_session_id = || pending.sandbox_session_id().map(str::to_owned);
        let package = pending.package().map(str::to_owned);
        let ask = match &pending.request {
            PendingRequest::Http(http) => {
                return Self::Http {
                    id: http.pending_id,
                    request: http.request.clone(),
                    cwd,
                    home,
                    project_root: project_root(),
                    sandbox_session_id: sandbox_session_id(),
                    package,
                };
            }
            PendingRequest::Elevation { argv, .. } => {
                return Self::Elevation {
                    id: id(),
                    argv: Some(argv.to_vec()),
                    cwd,
                    home,
                    package,
                };
            }
            PendingRequest::ProjectFile { file, .. } => {
                return Self::ProjectPolicy {
                    id: id(),
                    path: file.path.clone(),
                    listing: file.listing.clone(),
                    cwd,
                    home,
                    project_root: project_root(),
                    sandbox_session_id: sandbox_session_id(),
                    package,
                };
            }
            PendingRequest::Rule { ask, .. } => ask,
        };
        let kind = match ask {
            RuleAsk::Network(net) => {
                return Self::Network {
                    id: id(),
                    host: Some(net.host.clone()),
                    port: Some(net.port),
                    scheme: Some(net.scheme.clone()),
                    url: Some(net.url.clone()),
                    cwd,
                    home,
                    package,
                };
            }
            RuleAsk::Capability(kind) => kind,
        };
        match kind {
            PendingKind::Filesystem { path, access } => Self::Filesystem {
                id: id(),
                path: Some(path.clone()),
                access: Some(*access),
                cwd,
                home,
                package,
            },
            PendingKind::Resource { kind, path, access } => Self::Resource {
                id: id(),
                resource_kind: *kind,
                path: Some(path.clone()),
                access: Some(*access),
                cwd,
                home,
                package,
            },
            PendingKind::Dbus { target } => Self::Dbus {
                id: id(),
                target: target.clone(),
                cwd,
                home,
                project_root: project_root(),
                sandbox_session_id: sandbox_session_id(),
                package,
            },
            PendingKind::Remote { key } => Self::Remote {
                id: id(),
                request: key.request.clone(),
                cwd,
                home,
                project_root: project_root(),
                sandbox_session_id: sandbox_session_id(),
                package,
            },
            PendingKind::Secret { request } => Self::Secret {
                id: id(),
                request: request.clone(),
                cwd,
                home,
                project_root: project_root(),
                sandbox_session_id: sandbox_session_id(),
                package,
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

/// A UI session inherited from the previous daemon awaiting resume.
#[derive(Debug, Clone)]
pub struct HandedOverUiSession {
    /// When the session was restored from the handoff file.
    pub handed_over_at: Instant,
    /// Context the previous UI registered the session with.
    pub context: UiSessionContext,
}

/// Buffered Unix socket writer reusing one buffer across replies, heartbeats,
/// and UI pushes.
pub struct BufferedWriter {
    pub(crate) half: OwnedWriteHalf,
    pub(crate) buf: Vec<u8>,
}

impl BufferedWriter {
    pub(crate) const fn new(half: OwnedWriteHalf) -> Self {
        Self {
            half,
            buf: Vec::new(),
        }
    }
}

impl AsRef<tokio::net::UnixStream> for BufferedWriter {
    fn as_ref(&self) -> &tokio::net::UnixStream {
        self.half.as_ref()
    }
}

/// Handle to a connected UI approval client.
#[derive(Clone)]
pub struct UiClientHandle {
    /// Client id of the UI.
    pub id: u64,
    pub(crate) writer: Arc<Mutex<BufferedWriter>>,
}

/// A live UI approval client connection.
pub struct UiClient {
    /// Session id the UI is bound to.
    pub session_id: String,
    /// Writer half to push messages to the client.
    pub writer: Arc<Mutex<BufferedWriter>>,
}

/// Opaque generation counter bumped after anything that may change a check
/// answer.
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
        self.sender.send_modify(|g| *g = g.wrapping_add(1));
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
#[derive(Default)]
pub struct SessionRegistrations {
    current: StdMutex<Arc<HashMap<String, SandboxSessionRegistration>>>,
    writes: StdMutex<()>,
    pub(super) changed: watch::Sender<()>,
    generation: Arc<DecisionGeneration>,
}

impl SessionRegistrations {
    pub(crate) fn new(generation: Arc<DecisionGeneration>) -> Self {
        Self {
            generation,
            ..Self::default()
        }
    }

    pub(crate) fn snapshot(&self) -> Arc<HashMap<String, SandboxSessionRegistration>> {
        Arc::clone(&lock_unpoisoned(&self.current))
    }

    pub(crate) fn update<T>(
        &self,
        change: impl FnOnce(&mut HashMap<String, SandboxSessionRegistration>) -> T,
    ) -> T {
        let _serialized = lock_unpoisoned(&self.writes);
        let before = self.snapshot();
        let mut next = (*before).clone();
        let result = change(&mut next);
        let changed = next != *before;
        *lock_unpoisoned(&self.current) = Arc::new(next);
        self.changed.send_replace(());
        if changed {
            self.generation.bump();
        }
        result
    }
}

/// The policy daemon's central state and decision engine.
pub struct PolicyStore {
    pub(crate) args: Arc<PolicydArgs>,
    pub(crate) session_export_dir: Option<PathBuf>,
    pub(crate) inner: Mutex<PolicyDecisionState>,
    pub(super) network_observation: StdMutex<super::network_snapshot::NetworkObservationState>,
    pub(crate) network_revocation:
        StdMutex<Option<agent_sandbox_core::network_revocation::NetworkPolicyRevocation>>,
    pub(crate) deny_inode_rebuild: Mutex<()>,
    pub(crate) ui_spawn_lock: Mutex<()>,
    pub(crate) ui_spawn_last: crate::spawn::SpawnThrottle,
    pub(super) ui_registered: watch::Sender<()>,
    pub(crate) sandbox_sessions: Arc<SessionRegistrations>,
    pub(crate) decision_generation: Arc<DecisionGeneration>,
    pub(super) policy_changes_seen: AtomicU64,
    pub(super) home_cache: super::context::HomeCache,
    pub(super) connections: StdMutex<HashMap<ConnectionBucket, usize>>,
    pub(super) merged_cache: super::context::MergedPolicyCache,
    pub(super) project_trust: super::project_trust::ProjectTrust,
    pub(super) lifecycle: super::lifecycle::ScopeLifecycle,
    pub(super) restart: StdMutex<Option<super::restart::RestartState>>,
    pub(crate) cgroup_freeze: super::lifecycle::CgroupFreezeManager,
    pub(super) warned_legacy_secrets_dbus_paths: StdMutex<std::collections::HashSet<PathBuf>>,
}

/// State for an established proxy session.
#[derive(Debug)]
pub struct ProxySessionState {
    /// Session token authorizing proxy use.
    pub token: ProxySessionToken,
    /// Identifier of the connection mapped to this session.
    pub connection_id: Option<u64>,
}

/// The proxy connection a flow is pinned to and the token naming it.
#[derive(Debug)]
pub struct FlowClaim {
    /// Attribution token issued to the claiming connection.
    pub token: AttributionToken,
    /// Identifier of the claiming proxy connection.
    pub connection_id: ProxyConnectionId,
}

/// State tracking a registered proxy flow.
#[derive(Debug)]
pub struct ProxyFlowState {
    /// Flow registration credentials.
    pub registration: Arc<FlowRegistration>,
    /// Descriptor observed during NFQ owner resolution; advisory only.
    pub owner_fd_hint: Option<u32>,
    /// Resolved request context for attribution.
    pub context: Arc<ResolvedRequestContext>,
    /// `None` until a proxy connection claims the flow.
    pub claim: Option<FlowClaim>,
    /// Time of the last check against the flow.
    pub last_check: Instant,
}

/// Outstanding proxy cancellation signal.
pub enum ProxyCancellation {
    /// Check is still running inline on the server task; no oneshot allocated.
    Inline,
    /// Cancellation is still pending; sender fires on completion.
    Active(oneshot::Sender<()>),
    /// The proxy was canceled.
    Canceled,
}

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

/// Bitmask of [`FileAccess`] levels covered by deny rules targeting an inode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FileAccessMask(u8);

impl FileAccessMask {
    const ALL_RULE: u8 = 1 << 4;
    const EXECUTE: u8 = 1 << 3;
    const READ: u8 = 1 << 0;
    const READ_WRITE: u8 = 1 << 2;
    const WRITE: u8 = 1 << 1;

    const fn bit(access: FileAccess) -> u8 {
        match access {
            FileAccess::Read => Self::READ,
            FileAccess::Write => Self::WRITE,
            FileAccess::ReadWrite => Self::READ_WRITE,
            FileAccess::Execute => Self::EXECUTE,
            FileAccess::All => Self::ALL_RULE,
        }
    }

    const fn covered_bits(access: FileAccess) -> u8 {
        match access {
            FileAccess::All => {
                Self::READ | Self::WRITE | Self::READ_WRITE | Self::EXECUTE | Self::ALL_RULE
            }
            FileAccess::ReadWrite => Self::READ | Self::WRITE | Self::READ_WRITE,
            FileAccess::Write => Self::WRITE | Self::READ_WRITE,
            FileAccess::Read => Self::READ,
            FileAccess::Execute => Self::EXECUTE,
        }
    }

    /// Record every access level covered by `access`.
    pub const fn insert(&mut self, access: FileAccess) {
        self.0 |= Self::covered_bits(access);
    }

    /// Whether any recorded deny rule covers `requested`.
    #[must_use]
    pub const fn covers(self, requested: FileAccess) -> bool {
        (self.0 & Self::bit(requested)) != 0
    }
}

/// Inode→access-mask cache for hardlink defense against deny rule bypass.
#[derive(Debug, Clone, Default)]
pub struct DenyInodeCache {
    /// Inode→covered-access mask map for hardlink defense.
    pub inodes: HashMap<agent_sandbox_core::InodeIdentity, FileAccessMask>,
    /// Fingerprints of the deny rules backing the cache.
    pub fingerprint: Vec<DenyFingerprint>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_access_mask_matches_covers_for_all_singles_and_pairs() {
        let all = [
            FileAccess::Read,
            FileAccess::Write,
            FileAccess::ReadWrite,
            FileAccess::Execute,
            FileAccess::All,
        ];
        for r1 in all {
            let mut single = FileAccessMask::default();
            single.insert(r1);
            for req in all {
                assert_eq!(
                    single.covers(req),
                    r1.covers(req),
                    "single rule={r1:?} req={req:?}"
                );
            }
            for r2 in all {
                let mut pair = FileAccessMask::default();
                pair.insert(r1);
                pair.insert(r2);
                for req in all {
                    assert_eq!(
                        pair.covers(req),
                        r1.covers(req) || r2.covers(req),
                        "pair=({r1:?}, {r2:?}) req={req:?}"
                    );
                }
            }
        }
        // Explicitly verify ReadWrite + Execute does not cover All.
        let mut rw_exec = FileAccessMask::default();
        rw_exec.insert(FileAccess::ReadWrite);
        rw_exec.insert(FileAccess::Execute);
        assert!(!rw_exec.covers(FileAccess::All));
    }
}
