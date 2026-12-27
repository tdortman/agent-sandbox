//! Incoming RPC request types (`op` tag).

use std::{
    borrow::Cow,
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use super::{
    ApprovalScope, borrow,
    proxy::{
        AttributionToken, FlowRegistration, NetworkFlowKey, NetworkFlowSelector, ProxyConnectionId,
        ProxyRequestId, ProxySessionToken,
    },
};
use crate::{
    ProcessIds, ResolvedRequestContext, SandboxPaths,
    context::owned_non_empty,
    http::{HttpRequest, HttpRuleTarget},
    policy::{
        DbusTarget, FileAccess, FilesystemRule, ResourceAccess, ResourceKind, SecretRequest,
        SecretTarget,
    },
};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
/// Contextual metadata that accompanies a request.
///
/// Carries the invoking process's runtime environment (working directory,
/// home, project root, PID, UID) and, when present, the sandbox session it
/// belongs to. All fields are optional: requests without a full context set
/// them to `None`, and callers resolve them via [`SandboxPaths`] /
/// [`ProcessIds`] as needed.
///
/// Text and paths are borrowed: from the sender's own values when sending,
/// from the request line when receiving.
pub struct RequestContext<'a> {
    /// The invoking process's working directory.
    #[serde(
        borrow,
        default,
        deserialize_with = "borrow::optional_path",
        skip_serializing_if = "Option::is_none"
    )]
    pub cwd: Option<Cow<'a, Path>>,

    /// The invoking process's home directory.
    #[serde(
        borrow,
        default,
        deserialize_with = "borrow::optional_path",
        skip_serializing_if = "Option::is_none"
    )]
    pub home: Option<Cow<'a, Path>>,

    /// The project root directory the process is operating in.
    #[serde(
        borrow,
        default,
        deserialize_with = "borrow::optional_path",
        skip_serializing_if = "Option::is_none"
    )]
    pub project_root: Option<Cow<'a, Path>>,

    /// PID of the invoking process, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,

    /// UID of the invoking process, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,

    /// Identifier of the sandbox session the request belongs to, if any.
    #[serde(
        borrow,
        default,
        deserialize_with = "borrow::optional_text",
        skip_serializing_if = "Option::is_none"
    )]
    pub sandbox_session_id: Option<Cow<'a, str>>,
}

impl<'a> RequestContext<'a> {
    /// Resolve the `pid` and `uid` into [`ProcessIds`], treating zero
    /// values as absent.
    #[must_use]
    pub const fn ids(&self) -> ProcessIds {
        ProcessIds::from_options(self.pid, self.uid)
    }

    /// Build a context from sandbox `paths` and process `ids`, leaving the
    /// session id unset.
    #[must_use]
    pub fn from_paths_and_ids(paths: &'a SandboxPaths, ids: ProcessIds) -> Self {
        Self {
            cwd: paths.cwd().map(Cow::Borrowed),
            home: paths.home().map(Cow::Borrowed),
            project_root: paths.project_root().map(Cow::Borrowed),
            pid: ids.pid(),
            uid: ids.uid(),
            sandbox_session_id: None,
        }
    }

    /// The same context, borrowed from this one.
    #[must_use]
    pub fn borrowed(&self) -> RequestContext<'_> {
        RequestContext {
            cwd: self.cwd.as_deref().map(Cow::Borrowed),
            home: self.home.as_deref().map(Cow::Borrowed),
            project_root: self.project_root.as_deref().map(Cow::Borrowed),
            pid: self.pid,
            uid: self.uid,
            sandbox_session_id: self.sandbox_session_id.as_deref().map(Cow::Borrowed),
        }
    }

    /// The same context, copying only what is still borrowed.
    #[must_use]
    pub fn into_owned(self) -> RequestContext<'static> {
        let owned = |path: Cow<'_, Path>| Cow::Owned(path.into_owned());
        RequestContext {
            cwd: self.cwd.map(owned),
            home: self.home.map(owned),
            project_root: self.project_root.map(owned),
            pid: self.pid,
            uid: self.uid,
            sandbox_session_id: self
                .sandbox_session_id
                .map(|id| Cow::Owned(id.into_owned())),
        }
    }
}

impl RequestContext<'static> {
    pub(crate) fn from_owned_paths(
        paths: SandboxPaths,
        ids: ProcessIds,
        sandbox_session_id: Option<String>,
    ) -> Self {
        Self {
            cwd: owned_non_empty(paths.cwd).map(Cow::Owned),
            home: owned_non_empty(paths.home).map(Cow::Owned),
            project_root: owned_non_empty(paths.project_root).map(Cow::Owned),
            pid: ids.pid(),
            uid: ids.uid(),
            sandbox_session_id: sandbox_session_id.map(Cow::Owned),
        }
    }
}

impl<'a> From<&'a SandboxPaths> for RequestContext<'a> {
    fn from(paths: &'a SandboxPaths) -> Self {
        Self::from_paths_and_ids(paths, ProcessIds::default())
    }
}

impl From<SandboxPaths> for RequestContext<'static> {
    fn from(paths: SandboxPaths) -> Self {
        Self::from_owned_paths(paths, ProcessIds::default(), None)
    }
}

impl From<ResolvedRequestContext> for RequestContext<'static> {
    fn from(ctx: ResolvedRequestContext) -> Self {
        Self::from_owned_paths(ctx.paths, ctx.ids, ctx.sandbox_session_id)
    }
}

impl<'a> From<&'a ResolvedRequestContext> for RequestContext<'a> {
    fn from(ctx: &'a ResolvedRequestContext) -> Self {
        Self {
            sandbox_session_id: ctx.sandbox_session_id.as_deref().map(Cow::Borrowed),
            ..Self::from_paths_and_ids(&ctx.paths, ctx.ids)
        }
    }
}

/// The resource an approval (`Approve`/`Deny`) decision applies to, used
/// to narrow a decision to a specific host, command, path, or D-Bus target.
///
/// Serialized with a `kind` tag naming the target class, so a UI can
/// present the exact subject being approved or denied.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApprovalTarget {
    /// An egress rule for one SSH alias or matching alias selector.
    RemoteNetwork {
        /// Destination selector, distinct from the egress host.
        entry: String,
        /// The edited endpoint or HTTP request matcher.
        rule: crate::remote::EgressRule,
    },
    /// Entry selected for a remote rule. No entry for local key uses.
    Remote {
        /// A concrete destination, an existing group, or a matching alias glob.
        entry: Option<String>,
        /// Explicit remote path or pattern; omission saves the exact requested
        /// name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<PathBuf>,
    },
    /// A network connection to a bare host.
    NetworkHost {
        /// The hostname or IP address being connected to.
        host: String,
    },

    /// An HTTP request matched by an [`HttpRuleTarget`].
    Http {
        /// The HTTP rule that describes the approved/denied request.
        target: HttpRuleTarget,
    },

    /// A command run through `sudo` inside the sandbox.
    SudoCommand {
        /// The command and its arguments as an argument vector.
        argv: Vec<String>,
    },

    /// Access to a bare filesystem path.
    FilesystemPath {
        /// The path being accessed.
        path: PathBuf,
    },

    /// Access to a resource at a path within a resource root.
    ResourcePath {
        /// The kind of resource (e.g. token, credential) being accessed.
        resource_kind: ResourceKind,

        /// The path within the resource root.
        path: PathBuf,
    },

    /// A D-Bus connection or message targeted by a rule.
    Dbus {
        /// The D-Bus target the decision applies to.
        target: DbusTarget,
    },

    /// A freedesktop Secret Service capability targeted by a rule.
    Secret {
        /// The durable secret target the decision applies to.
        target: SecretTarget,
    },
}

/// Incoming RPC request (`op` tag).
///
/// Requests sent for every checked operation borrow their text and paths, on
/// both ends: a client serializes what it already holds, and policyd parses
/// into the request line.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RpcRequest<'a> {
    /// Look up the SSH policy of a verified front on the host socket.
    RemotePolicy {
        /// Sender PID from `SCM_CREDENTIALS`.
        pid: u32,
        /// Optional `/proc/<pid>/stat` start time ticks verifying the PID was
        /// not recycled.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pid_start_time: Option<u64>,
        /// Optional pinned sandbox session ID established on connection accept.
        #[serde(
            borrow,
            default,
            deserialize_with = "borrow::optional_text",
            skip_serializing_if = "Option::is_none"
        )]
        sandbox_session_id: Option<Cow<'a, str>>,
    },
    /// Decode an observed remote resolver response without populating local DNS
    /// state.
    RemoteDns {
        /// Sender PID from `SCM_CREDENTIALS`.
        pid: u32,
        /// Optional `/proc/<pid>/stat` start time ticks verifying the PID was
        /// not recycled.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pid_start_time: Option<u64>,
        /// Optional pinned sandbox session ID established on connection accept.
        #[serde(
            borrow,
            default,
            deserialize_with = "borrow::optional_text",
            skip_serializing_if = "Option::is_none"
        )]
        sandbox_session_id: Option<Cow<'a, str>>,
        /// Wire-format answer from the remote supervisor.
        packet: Cow<'a, [u8]>,
    },
    /// Check the resolved remote operation or an access inside one.
    RemoteCheck {
        /// Sender PID from `SCM_CREDENTIALS`.
        pid: u32,
        /// Optional `/proc/<pid>/stat` start time ticks verifying the PID was
        /// not recycled.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pid_start_time: Option<u64>,
        /// Optional pinned sandbox session ID established on connection accept.
        #[serde(
            borrow,
            default,
            deserialize_with = "borrow::optional_text",
            skip_serializing_if = "Option::is_none"
        )]
        sandbox_session_id: Option<Cow<'a, str>>,
        /// Trusted aliases for a resolved SSH identity, empty for key use.
        destinations: Cow<'a, [String]>,
        /// Operation to admit, absent for SSH key use.
        operation: Option<crate::remote::Operation>,
        /// Absent for operation admission.
        access: Option<crate::remote::Access>,
        /// Additional deny patterns from the broker, never grants.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        deny_paths: Vec<Cow<'a, Path>>,
        /// Return a policy miss before queuing a prompt so the supervisor can
        /// freeze.
        #[serde(default)]
        probe: bool,
    },
    /// Register a UI client so it can send approval requests and receive
    /// decision notifications.
    RegisterUi {
        /// Optional name identifying the UI client.
        #[serde(borrow, default, deserialize_with = "borrow::optional_text")]
        ui_client: Option<Cow<'a, str>>,

        /// Session id this UI held before policyd restarted. Resuming it
        /// keeps the session's approvals; an unknown id starts a new session.
        #[serde(
            borrow,
            default,
            deserialize_with = "borrow::optional_text",
            skip_serializing_if = "Option::is_none"
        )]
        resume_session: Option<Cow<'a, str>>,

        /// Whether the client understands `pending_withdrawn` pushes. A
        /// client that does not say so never receives one.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        pending_withdrawals: bool,

        /// Context of the registering process.
        #[serde(borrow, default)]
        ctx: RequestContext<'a>,
    },

    /// Unregister the UI client that sent the request.
    UnregisterUi,

    /// Register a sandbox session and the package that will run inside it.
    RegisterSandbox {
        /// Identifier of the sandbox session being registered.
        session_id: String,

        /// Name of the package running in the sandbox.
        package: String,

        /// PID of the launcher process that will spawn the sandbox (the
        /// wrapper script's `$$`). policyd verifies it against the RPC
        /// peer's real parent so a sandboxed attacker cannot adopt another
        /// session's pre-registered package. 0 on legacy wires means no
        /// binding and is rejected by the store.
        #[serde(default)]
        launcher_pid: u32,

        /// Project root the launcher computed for the sandbox. The launcher
        /// is host-side and verified against the peer, so this is the only
        /// source of the session's project root. Empty means no project
        /// root.
        #[serde(default)]
        project_root: PathBuf,

        /// Static filesystem allows the launcher grants the session. They
        /// come from the launcher's trusted configuration, never from a
        /// sandbox process, so this is the only way to set them.
        #[serde(default)]
        static_allow: Vec<FilesystemRule>,
    },

    /// Attach a trusted publisher's revocation map before capturing a new
    /// snapshot. Only root on the host control socket may issue this
    /// operation.
    BindNetworkRevocation {
        /// Pinned runtime guard; binding never resets or rearms it.
        path: PathBuf,
    },

    /// Capture a task and compile its file grants in the trusted daemon.
    ObserveNetworkGrants {
        /// Trusted kernel context-capture program.
        program: PathBuf,
        /// Trusted source-observation programs.
        pins: PathBuf,
        /// Target process and enforcement cgroup.
        pid: u32,
        /// Enforcement cgroup id.
        cgroup: u64,
        /// Candidate literal TCP endpoints.
        endpoints: Vec<std::net::SocketAddrV4>,
        /// DNS attribution file guarded by the same publisher.
        dns: PathBuf,
    },

    /// Publish the daemon's retained observation after installing its grants.
    PublishNetworkGrants,

    /// Open a new proxy session for outbound network flows.
    OpenProxySession,

    /// Bind an existing proxy session to this connection after policyd
    /// restarted, keeping the session's claimed flows.
    ResumeProxySession {
        /// The session token the proxy received when it opened the session.
        proxy_session: ProxySessionToken,
    },

    /// Register a network flow so its connections can be attributed back to
    /// a sandboxed process.
    RegisterNetworkFlow {
        /// The flow registration describing the new network flow.
        registration: FlowRegistration,

        /// Descriptor observed during NFQ owner resolution; advisory only.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner_fd_hint: Option<u32>,
    },

    /// Claim an existing network flow for a sandbox session.
    ClaimNetworkFlow {
        /// Token identifying the proxy session.
        proxy_session: ProxySessionToken,

        /// The flow to claim.
        flow: NetworkFlowKey,

        /// The connection to bind to the claimed flow.
        connection_id: ProxyConnectionId,
    },

    /// Claim a network flow by a source selector rather than by key.
    ClaimNetworkFlowBySource {
        /// Token identifying the proxy session.
        proxy_session: ProxySessionToken,

        /// Selector describing the flow's origin.
        selector: NetworkFlowSelector,

        /// The connection to bind to the claimed flow.
        connection_id: ProxyConnectionId,
    },

    /// Rebind a connection from one attributed flow to another.
    RebindNetworkFlow {
        /// Token identifying the proxy session.
        proxy_session: ProxySessionToken,

        /// Token proving the prior attribution.
        attribution_token: AttributionToken,

        /// The connection being rebound.
        connection_id: ProxyConnectionId,

        /// The flow to bind the connection to.
        flow: NetworkFlowKey,
    },

    /// Check whether an HTTP request is allowed to proceed.
    CheckHttp {
        /// Token identifying the proxy session.
        proxy_session: ProxySessionToken,

        /// Identifier used to correlate the check with a response.
        request_id: ProxyRequestId,

        /// Token proving attribution of the flow.
        attribution_token: AttributionToken,

        /// The HTTP request being checked against policy.
        request: Cow<'a, HttpRequest>,
    },

    /// Check whether a network flow is allowed to proceed.
    CheckNetworkFlow {
        /// Token identifying the proxy session.
        proxy_session: ProxySessionToken,

        /// Identifier used to correlate the check with a response.
        request_id: ProxyRequestId,

        /// Token proving attribution of the flow.
        attribution_token: AttributionToken,

        /// Other names the flow's destination address is known by, shown in
        /// the prompt.
        #[serde(default, skip_serializing_if = "<[String]>::is_empty")]
        aliases: Cow<'a, [String]>,
    },

    /// Cancel a previously issued check so its result is ignored.
    CancelCheck {
        /// Token identifying the proxy session.
        proxy_session: ProxySessionToken,

        /// Identifier of the check to cancel.
        request_id: ProxyRequestId,
    },

    /// Release a network flow's binding so its connection.id is freed.
    ReleaseNetworkFlow {
        /// Token identifying the proxy session.
        proxy_session: ProxySessionToken,

        /// Token proving attribution of the flow being released.
        attribution_token: AttributionToken,

        /// The connection being released.
        connection_id: ProxyConnectionId,
    },

    /// Subscribe this connection to the cgroups policyd holds frozen. The
    /// reply carries the current set; policyd then writes the full set again
    /// on every change until the connection closes.
    SubscribeFrozenCgroups {
        /// Token identifying the proxy session.
        proxy_session: ProxySessionToken,
    },

    /// Subscribe this connection to policyd's decision generation: a value
    /// that changes whenever an answer policyd gave earlier could come out
    /// differently. The reply carries the current generation; policyd then
    /// writes it again after every change until the connection closes.
    SubscribeDecisionGeneration {
        /// Token identifying the proxy session. Absent for a root peer.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        proxy_session: Option<ProxySessionToken>,
    },

    /// Check whether a network connection to a host is allowed.
    Check {
        /// The hostname or IP the check applies to, if any.
        #[serde(borrow, default, deserialize_with = "borrow::optional_text")]
        host: Option<Cow<'a, str>>,

        /// The host actually being connected to when `host` is an alias,
        /// if any.
        #[serde(borrow, default, deserialize_with = "borrow::optional_text")]
        connect_host: Option<Cow<'a, str>>,

        /// The remote port, if any.
        #[serde(default)]
        port: Option<u16>,

        /// The URL scheme (defaults to `https`).
        #[serde(borrow, default = "default_https")]
        scheme: Cow<'a, str>,

        /// The full URL being checked.
        #[serde(borrow, default, deserialize_with = "borrow::optional_text")]
        url: Option<Cow<'a, str>>,

        /// Other names the destination address is known by, shown in the
        /// prompt.
        #[serde(default, skip_serializing_if = "<[String]>::is_empty")]
        aliases: Cow<'a, [String]>,

        /// Context of the checking process.
        #[serde(borrow, default)]
        ctx: RequestContext<'a>,

        /// Whether policyd may raise an approval prompt when no rule decides.
        /// A check made for a flow with no process behind it sets this to
        /// `false`: nobody could answer such a prompt, so rules alone decide
        /// and anything else is denied.
        #[serde(default = "default_true")]
        may_prompt: bool,
    },

    /// Check whether a filesystem access is allowed.
    CheckFilesystem {
        /// The path being accessed.
        #[serde(borrow, deserialize_with = "borrow::path")]
        path: Cow<'a, Path>,

        /// The kind of access (read/write/execute) being requested.
        #[serde(default)]
        access: FileAccess,

        /// Context of the checking process.
        #[serde(borrow, default)]
        ctx: RequestContext<'a>,
    },

    /// Check whether access to a resource at a path is allowed.
    CheckResource {
        /// The kind of resource being accessed.
        kind: ResourceKind,

        /// The path within the resource root.
        #[serde(borrow, deserialize_with = "borrow::path")]
        path: Cow<'a, Path>,

        /// The kind of resource access being requested.
        #[serde(default)]
        access: ResourceAccess,

        /// Context of the checking process.
        #[serde(borrow, default)]
        ctx: RequestContext<'a>,
    },

    /// Check whether a D-Bus connection or message is allowed.
    CheckDbus {
        /// The D-Bus target being checked.
        target: DbusTarget,

        /// Context of the checking process.
        #[serde(borrow, default)]
        ctx: RequestContext<'a>,
    },

    /// Resolve the authoritative package registered for a sandbox instance.
    ResolveSandboxPackage {
        /// Context of the sandbox instance to resolve.
        #[serde(borrow, default)]
        ctx: RequestContext<'a>,
    },

    /// Check whether a freedesktop Secret Service operation is allowed.
    CheckSecret {
        /// The normalized runtime secret request being checked.
        request: SecretRequest,

        /// Context of the checking process.
        #[serde(borrow, default)]
        ctx: RequestContext<'a>,
    },

    /// Relay a host loopback port into the caller's network namespace so a
    /// host browser reaches the OAuth redirect listener of a sandboxed client.
    BridgeLoopback {
        /// Port bound on host `127.0.0.1` and `[::1]` and dialed at the same
        /// address inside the caller's network namespace.
        port: u16,
    },

    /// Mount a FUSE filesystem inside the caller's sandbox mount namespace.
    /// policyd answers with the `/dev/fuse` descriptor as `SCM_RIGHTS` on a
    /// lone newline written ahead of the reply line.
    FuseMount {
        /// Absolute, lexically clean mountpoint as the caller sees it.
        #[serde(borrow, deserialize_with = "borrow::path")]
        mountpoint: Cow<'a, Path>,

        /// The fusermount `-o` option string, with commas escaped by a
        /// backslash only inside `fsname` and `subtype` values.
        #[serde(borrow, default)]
        options: Cow<'a, str>,

        /// Context of the mounting process.
        #[serde(borrow, default)]
        ctx: RequestContext<'a>,
    },

    /// Unmount a FUSE filesystem the caller mounted in its sandbox.
    FuseUnmount {
        /// Absolute, lexically clean mountpoint as the caller sees it.
        #[serde(borrow, deserialize_with = "borrow::path")]
        mountpoint: Cow<'a, Path>,

        /// Detach lazily instead of failing while the mount is busy.
        #[serde(default)]
        lazy: bool,

        /// Context of the unmounting process.
        #[serde(borrow, default)]
        ctx: RequestContext<'a>,
    },

    /// Fetch current filesystem rules for a privileged monitor.
    FilesystemSnapshot {
        /// Sandbox context whose policy layers are merged.
        #[serde(borrow)]
        ctx: RequestContext<'a>,
    },

    /// Start the filesystem monitor of the caller's sandbox session. The
    /// request carries no policy: static allows come from the launcher's
    /// [`Self::RegisterSandbox`].
    StartFilesystemMonitor {
        /// Context of the monitoring process.
        #[serde(borrow, default)]
        ctx: RequestContext<'a>,
    },

    /// Elevate privileges to a given command.
    Elevate {
        /// The command and its arguments to run with elevated privileges.
        argv: Vec<String>,

        /// Context of the elevating process.
        #[serde(borrow, default)]
        ctx: RequestContext<'a>,
    },

    /// Approve a previously issued check.
    Approve {
        /// Identifier of the check being approved.
        id: String,

        /// How long the approval remains in effect.
        scope: ApprovalScope,

        /// Sandbox session the approval applies to, if any.
        #[serde(default)]
        session_id: Option<String>,

        /// Specific target the approval is narrowed to, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<ApprovalTarget>,

        /// Human-readable note attached to the approval, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        comment: Option<String>,

        /// Context of the approving process.
        #[serde(borrow, default)]
        ctx: RequestContext<'a>,
    },

    /// Approve a check for a host, without referencing a check id.
    ApproveHost {
        /// The host being approved.
        host: String,

        /// The port being approved.
        port: u16,

        /// How long the approval remains in effect.
        scope: ApprovalScope,

        /// Sandbox session the approval applies to, if any.
        #[serde(default)]
        session_id: Option<String>,

        /// Context of the approving process.
        #[serde(borrow, default)]
        ctx: RequestContext<'a>,
    },

    /// Approve a check for HTTP traffic, without referencing a check id.
    ApproveHttp {
        /// The HTTP rule being approved.
        target: HttpRuleTarget,

        /// How long the approval remains in effect.
        scope: ApprovalScope,

        /// Sandbox session the approval applies to, if any.
        #[serde(default)]
        session_id: Option<String>,

        /// Context of the approving process.
        #[serde(borrow, default)]
        ctx: RequestContext<'a>,
    },

    /// Deny a previously issued check.
    Deny {
        /// Identifier of the check being denied.
        id: String,

        /// How long the denial remains in effect (defaults to a one-off).
        #[serde(default = "default_once_scope")]
        scope: ApprovalScope,

        /// Sandbox session the denial applies to, if any.
        #[serde(default)]
        session_id: Option<String>,

        /// Specific target the denial is narrowed to, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<ApprovalTarget>,

        /// Human-readable note attached to the denial, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        comment: Option<String>,

        /// Context of the denying process.
        #[serde(borrow, default)]
        ctx: RequestContext<'a>,
    },

    /// Request the current status of a process.
    Status {
        /// Context of the requesting process.
        #[serde(borrow, default)]
        ctx: RequestContext<'a>,
    },

    /// Request a reload of policy and configuration.
    Reload {
        /// Context of the requesting process.
        #[serde(borrow, default)]
        ctx: RequestContext<'a>,
    },
}

/// The longest sudo command that is put to the user, as the JSON string of its
/// [`crate::render_argv`] with glob characters escaped.
///
/// An approval dialog carries the whole command, so a longer one is refused
/// before anyone is asked.
pub const MAX_REVIEWED_COMMAND_BYTES: usize = 24 * 1024;

/// Top-level request field a client sets to `true` to ask policyd for
/// heartbeat lines while the request is in flight.
///
/// It sits beside `op` rather than inside a variant, so it works for every
/// op and a policyd that predates it ignores it on non-proxy ops. A client
/// that does not set it never receives a heartbeat line.
pub const HEARTBEAT_FIELD: &str = "heartbeat";

/// A parsed request line and the options that ride beside the request.
#[derive(Debug, Clone)]
pub struct RpcEnvelope<'a> {
    /// The request itself.
    pub request: RpcRequest<'a>,

    /// Whether the client asked for heartbeat lines while it waits.
    pub heartbeat: bool,
}

/// Parse a JSON-line RPC request, rejecting unknown fields on proxy ops, and
/// report the [`HEARTBEAT_FIELD`] opt-in beside it.
///
/// The derived [`Deserialize`] for [`RpcRequest`] is intentionally lenient
/// about unknown fields so UI clients can send extra metadata. Proxy
/// attribution requests are strict: a mistyped field would otherwise be
/// silently dropped and a flow attributed without its session token.
///
/// # Errors
///
/// Returns a JSON error when the line is not a valid request or carries an
/// unknown field on a proxy op.
pub fn parse_rpc_envelope(line: &str) -> Result<RpcEnvelope<'_>, serde_json::Error> {
    let fields: LineFields<'_> = serde_json::from_str(line)?;
    validate_proxy_fields(&fields).map_err(<serde_json::Error as serde::de::Error>::custom)?;
    let heartbeat = field(&fields, HEARTBEAT_FIELD).is_some_and(|value| value == "true");

    Ok(RpcEnvelope {
        request: serde_json::from_str(line)?,
        heartbeat,
    })
}

/// The top-level fields of a request line, as written.
type LineFields<'a> = BTreeMap<borrow::Text<'a>, &'a RawValue>;

fn field<'a>(fields: &LineFields<'a>, name: &'a str) -> Option<&'a str> {
    fields
        .get(&borrow::Text(Cow::Borrowed(name)))
        .map(|value| value.get())
}

fn validate_proxy_fields(fields: &LineFields<'_>) -> Result<(), String> {
    let Some(op) =
        field(fields, "op").and_then(|op| serde_json::from_str::<borrow::Text<'_>>(op).ok())
    else {
        return Ok(());
    };

    let allowed: &[&str] = match &*op.0 {
        "open_proxy_session" => &["op"],
        "register_network_flow" => &["op", "registration", "owner_fd_hint"],
        "claim_network_flow" => &["op", "proxy_session", "flow", "connection_id"],
        "claim_network_flow_by_source" => &["op", "proxy_session", "selector", "connection_id"],
        "rebind_network_flow" => &[
            "op",
            "proxy_session",
            "attribution_token",
            "connection_id",
            "flow",
        ],
        "check_http" => &[
            "op",
            "proxy_session",
            "request_id",
            "attribution_token",
            "request",
        ],
        "check_network_flow" => &[
            "op",
            "proxy_session",
            "request_id",
            "attribution_token",
            "aliases",
        ],
        "cancel_check" => &["op", "proxy_session", "request_id"],
        "release_network_flow" => &["op", "proxy_session", "attribution_token", "connection_id"],
        "subscribe_frozen_cgroups" | "subscribe_decision_generation" => &["op", "proxy_session"],
        "remote_policy" => &["op", "pid", "pid_start_time", "sandbox_session_id"],
        "remote_dns" => &[
            "op",
            "pid",
            "pid_start_time",
            "sandbox_session_id",
            "packet",
        ],
        "remote_check" => &[
            "op",
            "pid",
            "pid_start_time",
            "sandbox_session_id",
            "destinations",
            "operation",
            "access",
            "deny_paths",
            "probe",
        ],
        _ => return Ok(()),
    };

    if let Some(field) = fields
        .keys()
        .map(|field| &*field.0)
        .find(|field| *field != HEARTBEAT_FIELD && !allowed.contains(field))
    {
        return Err(format!("unknown field `{field}`"));
    }

    Ok(())
}

impl<'a> RpcRequest<'a> {
    #[must_use]
    /// Return the [`RequestContext`] carried by variants that embed one, or
    /// `None` for variants that do not carry a context.
    pub const fn context(&self) -> Option<&RequestContext<'a>> {
        match self {
            Self::RegisterUi { ctx, .. }
            | Self::Check { ctx, .. }
            | Self::CheckFilesystem { ctx, .. }
            | Self::CheckResource { ctx, .. }
            | Self::CheckDbus { ctx, .. }
            | Self::ResolveSandboxPackage { ctx }
            | Self::CheckSecret { ctx, .. }
            | Self::StartFilesystemMonitor { ctx }
            | Self::FilesystemSnapshot { ctx }
            | Self::Elevate { ctx, .. }
            | Self::FuseMount { ctx, .. }
            | Self::FuseUnmount { ctx, .. }
            | Self::Approve { ctx, .. }
            | Self::ApproveHost { ctx, .. }
            | Self::ApproveHttp { ctx, .. }
            | Self::Deny { ctx, .. }
            | Self::Status { ctx }
            | Self::Reload { ctx } => Some(ctx),

            Self::UnregisterUi
            | Self::RemotePolicy { .. }
            | Self::RemoteDns { .. }
            | Self::RemoteCheck { .. }
            | Self::BindNetworkRevocation { .. }
            | Self::ObserveNetworkGrants { .. }
            | Self::PublishNetworkGrants
            | Self::OpenProxySession
            | Self::ResumeProxySession { .. }
            | Self::RegisterNetworkFlow { .. }
            | Self::ClaimNetworkFlow { .. }
            | Self::ClaimNetworkFlowBySource { .. }
            | Self::RebindNetworkFlow { .. }
            | Self::CheckHttp { .. }
            | Self::CheckNetworkFlow { .. }
            | Self::CancelCheck { .. }
            | Self::ReleaseNetworkFlow { .. }
            | Self::SubscribeFrozenCgroups { .. }
            | Self::SubscribeDecisionGeneration { .. }
            | Self::BridgeLoopback { .. }
            | Self::RegisterSandbox { .. } => None,
        }
    }

    /// Whether resending the request after policyd closed the connection
    /// mid-request cannot duplicate an effect: it only asks for a verdict or
    /// refreshes state idempotently. A policyd restart closes connections
    /// with requests in flight, and the new daemon answers the resent one.
    #[must_use]
    pub const fn is_replayable(&self) -> bool {
        match self {
            Self::Check { .. }
            | Self::RemotePolicy { .. }
            | Self::RemoteDns { .. }
            | Self::RemoteCheck { .. }
            | Self::CheckFilesystem { .. }
            | Self::CheckResource { .. }
            | Self::CheckDbus { .. }
            | Self::ResolveSandboxPackage { .. }
            | Self::CheckSecret { .. }
            | Self::FilesystemSnapshot { .. }
            | Self::Status { .. }
            | Self::RegisterNetworkFlow { .. }
            | Self::CheckHttp { .. }
            | Self::CheckNetworkFlow { .. } => true,

            Self::RegisterUi { .. }
            | Self::UnregisterUi
            | Self::RegisterSandbox { .. }
            | Self::StartFilesystemMonitor { .. }
            | Self::Elevate { .. }
            | Self::Approve { .. }
            | Self::FuseMount { .. }
            | Self::FuseUnmount { .. }
            | Self::ApproveHost { .. }
            | Self::ApproveHttp { .. }
            | Self::Deny { .. }
            | Self::Reload { .. }
            | Self::BindNetworkRevocation { .. }
            | Self::ObserveNetworkGrants { .. }
            | Self::PublishNetworkGrants
            | Self::OpenProxySession
            | Self::ResumeProxySession { .. }
            | Self::ClaimNetworkFlow { .. }
            | Self::ClaimNetworkFlowBySource { .. }
            | Self::RebindNetworkFlow { .. }
            | Self::CancelCheck { .. }
            | Self::ReleaseNetworkFlow { .. }
            | Self::SubscribeFrozenCgroups { .. }
            | Self::SubscribeDecisionGeneration { .. }
            | Self::BridgeLoopback { .. } => false,
        }
    }
}

const fn default_https() -> Cow<'static, str> {
    Cow::Borrowed("https")
}

const fn default_true() -> bool {
    true
}

const fn default_once_scope() -> ApprovalScope {
    ApprovalScope::Once
}
