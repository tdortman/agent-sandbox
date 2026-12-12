//! Incoming RPC request types (`op` tag).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::{
    proxy::{
        AttributionToken, FlowRegistration, NetworkFlowKey, NetworkFlowSelector, ProxyConnectionId,
        ProxyRequestId, ProxySessionToken,
    },
    scope::ApprovalScope,
};
use crate::{
    ProcessIds, ResolvedRequestContext, SandboxPaths,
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
pub struct RequestContext {
    /// The invoking process's working directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<PathBuf>,

    /// The invoking process's home directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home: Option<PathBuf>,

    /// The project root directory the process is operating in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_root: Option<PathBuf>,

    /// PID of the invoking process, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,

    /// UID of the invoking process, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,

    /// Identifier of the sandbox session the request belongs to, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_session_id: Option<String>,
}

impl RequestContext {
    /// Resolve the `cwd`, `home`, and `project_root` fields into a
    /// [`SandboxPaths`], applying the sandbox defaults for paths that are
    /// unset.
    #[must_use]
    pub fn sandbox_paths(&self) -> SandboxPaths {
        SandboxPaths::from_wire(
            self.cwd.clone(),
            self.home.clone(),
            self.project_root.clone(),
        )
    }

    /// Resolve the `pid` and `uid` into [`ProcessIds`], treating zero
    /// values as absent.
    #[must_use]
    pub const fn ids(&self) -> ProcessIds {
        ProcessIds::from_options(self.pid, self.uid)
    }

    /// Build a context from sandbox `paths` and process `ids`, leaving the
    /// session id unset.
    #[must_use]
    pub fn from_paths_and_ids(paths: &SandboxPaths, ids: ProcessIds) -> Self {
        Self {
            cwd: paths.cwd_path(),
            home: paths.home_path(),
            project_root: paths.project_root_path(),
            pid: ids.pid(),
            uid: ids.uid(),
            sandbox_session_id: None,
        }
    }

    /// Build a context from a fully resolved [`ResolvedRequestContext`],
    /// carrying over its paths, ids, and session id.
    #[must_use]
    pub fn from_resolved(ctx: &ResolvedRequestContext) -> Self {
        Self {
            cwd: ctx.paths.cwd_path(),
            home: ctx.paths.home_path(),
            project_root: ctx.paths.project_root_path(),
            pid: ctx.ids.pid(),
            uid: ctx.ids.uid(),
            sandbox_session_id: ctx.sandbox_session_id.clone(),
        }
    }
}

impl From<&SandboxPaths> for RequestContext {
    fn from(paths: &SandboxPaths) -> Self {
        Self {
            cwd: paths.cwd_path(),
            home: paths.home_path(),
            project_root: paths.project_root_path(),
            pid: None,
            uid: None,
            sandbox_session_id: None,
        }
    }
}

impl From<ResolvedRequestContext> for RequestContext {
    fn from(ctx: ResolvedRequestContext) -> Self {
        Self::from_resolved(&ctx)
    }
}

impl From<&ResolvedRequestContext> for RequestContext {
    fn from(ctx: &ResolvedRequestContext) -> Self {
        Self::from_resolved(ctx)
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
/// `Check` attribution hints are embedded in `url` via
/// [`attach_check_aliases`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RpcRequest {
    /// Look up the SSH policy of a verified front on the host socket.
    RemotePolicy {
        /// Sender PID from `SCM_CREDENTIALS`.
        pid: u32,
    },
    /// Decode an observed remote resolver response without populating local DNS
    /// state.
    RemoteDns {
        /// Sender PID from `SCM_CREDENTIALS`.
        pid: u32,
        /// Wire-format answer from the remote supervisor.
        packet: Vec<u8>,
    },
    /// Check the resolved remote operation or an access inside one.
    RemoteCheck {
        /// Sender PID from `SCM_CREDENTIALS`.
        pid: u32,
        /// Trusted aliases for a resolved SSH identity, empty for key use.
        destinations: Vec<String>,
        /// Operation to admit, absent for SSH key use.
        operation: Option<crate::remote::Operation>,
        /// Absent for operation admission.
        access: Option<crate::remote::Access>,
        /// Additional deny patterns from the broker, never grants.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        deny_paths: Vec<PathBuf>,
        /// Return a policy miss before queuing a prompt so the supervisor can
        /// freeze.
        #[serde(default)]
        probe: bool,
    },
    /// Register a UI client so it can send approval requests and receive
    /// decision notifications.
    RegisterUi {
        /// Optional name identifying the UI client.
        #[serde(default)]
        ui_client: Option<String>,

        /// Session id this UI held before policyd restarted. Resuming it
        /// keeps the session's approvals; an unknown id starts a new session.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resume_session: Option<String>,

        /// Whether the client understands `pending_withdrawn` pushes. A
        /// client that does not say so never receives one.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        pending_withdrawals: bool,

        /// Context of the registering process.
        #[serde(default)]
        ctx: RequestContext,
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
        request: HttpRequest,
    },

    /// Check whether a network flow is allowed to proceed.
    CheckNetworkFlow {
        /// Token identifying the proxy session.
        proxy_session: ProxySessionToken,

        /// Identifier used to correlate the check with a response.
        request_id: ProxyRequestId,

        /// Token proving attribution of the flow.
        attribution_token: AttributionToken,

        /// Attribution hints for the prompt, attached with
        /// [`attach_check_aliases`]: other names the flow's destination
        /// address is known by. The proxy sends no URL of its own, so the
        /// value is `None` or an empty base followed by the hints.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        url: Option<String>,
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
        #[serde(default)]
        host: Option<String>,

        /// The host actually being connected to when `host` is an alias,
        /// if any.
        #[serde(default)]
        connect_host: Option<String>,

        /// The remote port, if any.
        #[serde(default)]
        port: Option<u16>,

        /// The URL scheme (defaults to `https`).
        #[serde(default = "default_https")]
        scheme: String,

        /// The full URL being checked, including attribution hints.
        url: Option<String>,

        /// Context of the checking process.
        #[serde(default)]
        ctx: RequestContext,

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
        path: PathBuf,

        /// The kind of access (read/write/execute) being requested.
        #[serde(default)]
        access: FileAccess,

        /// Context of the checking process.
        #[serde(default)]
        ctx: RequestContext,
    },

    /// Check whether access to a resource at a path is allowed.
    CheckResource {
        /// The kind of resource being accessed.
        kind: ResourceKind,

        /// The path within the resource root.
        path: PathBuf,

        /// The kind of resource access being requested.
        #[serde(default)]
        access: ResourceAccess,

        /// Context of the checking process.
        #[serde(default)]
        ctx: RequestContext,
    },

    /// Check whether a D-Bus connection or message is allowed.
    CheckDbus {
        /// The D-Bus target being checked.
        target: DbusTarget,

        /// Context of the checking process.
        #[serde(default)]
        ctx: RequestContext,
    },

    /// Resolve the authoritative package registered for a sandbox instance.
    ResolveSandboxPackage {
        /// Context of the sandbox instance to resolve.
        #[serde(default)]
        ctx: RequestContext,
    },

    /// Check whether a freedesktop Secret Service operation is allowed.
    CheckSecret {
        /// The normalized runtime secret request being checked.
        request: SecretRequest,

        /// Context of the checking process.
        #[serde(default)]
        ctx: RequestContext,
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
        mountpoint: PathBuf,

        /// The fusermount `-o` option string, with commas escaped by a
        /// backslash only inside `fsname` and `subtype` values.
        #[serde(default)]
        options: String,

        /// Context of the mounting process.
        #[serde(default)]
        ctx: RequestContext,
    },

    /// Unmount a FUSE filesystem the caller mounted in its sandbox.
    FuseUnmount {
        /// Absolute, lexically clean mountpoint as the caller sees it.
        mountpoint: PathBuf,

        /// Detach lazily instead of failing while the mount is busy.
        #[serde(default)]
        lazy: bool,

        /// Context of the unmounting process.
        #[serde(default)]
        ctx: RequestContext,
    },

    /// Fetch current filesystem rules for a privileged monitor.
    FilesystemSnapshot {
        /// Sandbox context whose policy layers are merged.
        ctx: RequestContext,
    },

    /// Start the filesystem monitor of the caller's sandbox session. The
    /// request carries no policy: static allows come from the launcher's
    /// [`Self::RegisterSandbox`].
    StartFilesystemMonitor {
        /// Context of the monitoring process.
        #[serde(default)]
        ctx: RequestContext,
    },

    /// Elevate privileges to a given command.
    Elevate {
        /// The command and its arguments to run with elevated privileges.
        argv: Vec<String>,

        /// Context of the elevating process.
        #[serde(default)]
        ctx: RequestContext,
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
        #[serde(default)]
        ctx: RequestContext,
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
        #[serde(default)]
        ctx: RequestContext,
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
        #[serde(default)]
        ctx: RequestContext,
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
        #[serde(default)]
        ctx: RequestContext,
    },

    /// Request the current status of a process.
    Status {
        /// Context of the requesting process.
        #[serde(default)]
        ctx: RequestContext,
    },

    /// Request a reload of policy and configuration.
    Reload {
        /// Context of the requesting process.
        #[serde(default)]
        ctx: RequestContext,
    },
}

/// Top-level request field a client sets to `true` to ask policyd for
/// heartbeat lines while the request is in flight.
///
/// It sits beside `op` rather than inside a variant, so it works for every
/// op and a policyd that predates it ignores it on non-proxy ops. A client
/// that does not set it never receives a heartbeat line.
pub const HEARTBEAT_FIELD: &str = "heartbeat";

/// A parsed request line and the options that ride beside the request.
#[derive(Debug, Clone)]
pub struct RpcEnvelope {
    /// The request itself.
    pub request: RpcRequest,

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
pub fn parse_rpc_envelope(line: &str) -> Result<RpcEnvelope, serde_json::Error> {
    let value: serde_json::Value = serde_json::from_str(line)?;
    validate_proxy_fields(&value).map_err(<serde_json::Error as serde::de::Error>::custom)?;
    let heartbeat = value.get(HEARTBEAT_FIELD) == Some(&serde_json::Value::Bool(true));

    Ok(RpcEnvelope {
        request: serde_json::from_value(value)?,
        heartbeat,
    })
}

fn validate_proxy_fields(value: &serde_json::Value) -> Result<(), String> {
    let Some(object) = value.as_object() else {
        return Ok(());
    };

    let Some(op) = object.get("op").and_then(serde_json::Value::as_str) else {
        return Ok(());
    };

    let allowed = match op {
        "open_proxy_session" => &["op"][..],
        "register_network_flow" => &["op", "registration", "owner_fd_hint"][..],
        "claim_network_flow" => &["op", "proxy_session", "flow", "connection_id"][..],
        "claim_network_flow_by_source" => &["op", "proxy_session", "selector", "connection_id"][..],
        "rebind_network_flow" => &[
            "op",
            "proxy_session",
            "attribution_token",
            "connection_id",
            "flow",
        ][..],
        "check_http" => &[
            "op",
            "proxy_session",
            "request_id",
            "attribution_token",
            "request",
        ][..],
        "check_network_flow" => &[
            "op",
            "proxy_session",
            "request_id",
            "attribution_token",
            "url",
        ][..],
        "cancel_check" => &["op", "proxy_session", "request_id"][..],
        "release_network_flow" => {
            &["op", "proxy_session", "attribution_token", "connection_id"][..]
        }
        "subscribe_frozen_cgroups" => &["op", "proxy_session"][..],
        "subscribe_decision_generation" => &["op", "proxy_session"][..],
        _ => return Ok(()),
    };

    if let Some(field) = object
        .keys()
        .find(|field| field.as_str() != HEARTBEAT_FIELD && !allowed.contains(&field.as_str()))
    {
        return Err(format!("unknown field `{field}`"));
    }

    Ok(())
}

impl RpcRequest {
    #[must_use]
    /// Return the [`RequestContext`] carried by variants that embed one, or
    /// `None` for variants that do not carry a context.
    pub const fn context(&self) -> Option<&RequestContext> {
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

const CHECK_ALIASES_MARKER: &str = "#agent-sandbox-aliases=";

/// Attach attribution hints to a check URL for UI display only.
#[must_use]
pub fn attach_check_aliases(url: Option<String>, aliases: &[String]) -> Option<String> {
    if aliases.is_empty() {
        return url;
    }

    let base = url.unwrap_or_default();
    let payload = serde_json::to_string(aliases).ok()?;
    Some(format!("{base}{CHECK_ALIASES_MARKER}{payload}"))
}

/// Result of splitting attribution aliases from a check/UI URL.
pub struct AliasSplit {
    /// The URL with any attribution hints stripped, or `None` if the input
    /// URL was `None`.
    pub url: Option<String>,

    /// Attribution aliases parsed from the URL (empty when none present).
    pub aliases: Vec<String>,
}

/// Split attribution hints from a check URL.
#[must_use]
pub fn split_check_aliases(url: Option<String>) -> AliasSplit {
    let Some(url) = url else {
        return AliasSplit {
            url: None,
            aliases: Vec::new(),
        };
    };

    let Some((base, raw)) = url.split_once(CHECK_ALIASES_MARKER) else {
        return AliasSplit {
            url: Some(url),
            aliases: Vec::new(),
        };
    };

    let aliases = serde_json::from_str(raw).unwrap_or_default();

    AliasSplit {
        url: Some(base.to_string()),
        aliases,
    }
}

fn default_https() -> String {
    "https".into()
}

const fn default_true() -> bool {
    true
}

const fn default_once_scope() -> ApprovalScope {
    ApprovalScope::Once
}

#[cfg(test)]
mod tests {
    use super::{ApprovalTarget, RequestContext, RpcRequest};
    use crate::{
        FileAccess, FilesystemRule, FlowContext, FlowProtocol, FlowRegistration, NetworkFlowKey,
        NormalizedPolicyHost, ProcessIdentity, ProcessIds, ResolvedRequestContext, SandboxPaths,
        SocketIdentity, SocketInode,
    };

    #[test]
    fn attach_check_aliases_roundtrip() {
        let result = super::split_check_aliases(super::attach_check_aliases(
            Some("tcp://104.18.32.47:443".into()),
            &["chatgpt.com".into()],
        ));

        assert_eq!(result.url.as_deref(), Some("tcp://104.18.32.47:443"));
        assert_eq!(result.aliases, vec!["chatgpt.com".to_string()]);
    }

    #[test]
    fn check_network_flow_url_carries_aliases_and_is_optional() {
        use crate::{AttributionToken, ProxyRequestId, ProxySessionToken};

        let with_hint = RpcRequest::CheckNetworkFlow {
            proxy_session: ProxySessionToken::new(),
            request_id: ProxyRequestId::new(),
            attribution_token: AttributionToken::new(),
            url: super::attach_check_aliases(None, &["other.example".to_owned()]),
        };

        let wire = serde_json::to_string(&with_hint).expect("serialize check");
        let parsed = super::parse_rpc_envelope(&wire)
            .expect("parse check with url")
            .request;

        let RpcRequest::CheckNetworkFlow { url, .. } = parsed else {
            panic!("expected a network flow check");
        };

        let split = super::split_check_aliases(url);
        assert_eq!(split.aliases, vec!["other.example".to_string()]);

        let without_hint = RpcRequest::CheckNetworkFlow {
            proxy_session: ProxySessionToken::new(),
            request_id: ProxyRequestId::new(),
            attribution_token: AttributionToken::new(),
            url: None,
        };

        let wire = serde_json::to_string(&without_hint).expect("serialize check");
        assert!(!wire.contains("url"), "an absent hint is not sent: {wire}");
        assert!(super::parse_rpc_envelope(&wire).is_ok());
    }

    #[test]
    fn check_request_deserializes() {
        let req: RpcRequest = serde_json::from_str(
            r#"{"op":"check","host":"example.com","port":443,"scheme":"https","ctx":{"cwd":"/tmp"}}"#,
        )
        .unwrap();

        assert!(matches!(req, RpcRequest::Check { .. }));
    }

    #[test]
    fn register_network_flow_owner_fd_hint_roundtrips_defaults_and_rejects_unknown_fields() {
        let flow = NetworkFlowKey::try_new(
            FlowProtocol::Tcp,
            "127.0.0.1".parse().expect("valid source"),
            4242,
            "93.184.216.34".parse().expect("valid destination"),
            443,
        )
        .expect("valid flow");

        let process = ProcessIdentity::new(123, 1000, 456).expect("valid process identity");

        let registration = FlowRegistration::new(
            flow,
            SocketIdentity::new(process, SocketInode::new(789).expect("valid inode")),
            NormalizedPolicyHost::parse("example.com").expect("valid host"),
            FlowContext::default(),
        );

        let request = RpcRequest::RegisterNetworkFlow {
            registration,
            owner_fd_hint: Some(17),
        };

        let wire = serde_json::to_value(&request).expect("serialize registration");
        assert_eq!(wire["owner_fd_hint"], 17);

        let decoded = serde_json::from_value::<RpcRequest>(wire.clone())
            .expect("deserialize registration with hint");

        assert!(matches!(decoded, RpcRequest::RegisterNetworkFlow {
            owner_fd_hint: Some(17),
            ..
        }));

        let mut without_hint = wire.clone();

        without_hint
            .as_object_mut()
            .expect("registration is an object")
            .remove("owner_fd_hint");

        let decoded = serde_json::from_value::<RpcRequest>(without_hint)
            .expect("deserialize registration without hint");

        assert!(matches!(decoded, RpcRequest::RegisterNetworkFlow {
            owner_fd_hint: None,
            ..
        }));

        let reserialized = serde_json::to_value(&decoded).expect("serialize omitted hint");
        assert!(reserialized.get("owner_fd_hint").is_none());
        let mut unknown = wire;
        unknown["unexpected"] = serde_json::json!(true);
        let line = serde_json::to_string(&unknown).expect("serialize unknown field");

        let error = super::parse_rpc_envelope(&line)
            .expect_err("registration wire must reject unknown fields");

        assert!(error.to_string().contains("unknown field"));
    }

    #[test]
    fn proxy_request_rejects_unknown_fields() {
        let error = super::parse_rpc_envelope(r#"{"op":"open_proxy_session","unexpected":true}"#)
            .expect_err("proxy wire must reject unknown fields");

        assert!(error.to_string().contains("unknown field"));
    }

    #[test]
    fn heartbeat_opt_in_is_read_on_every_op_and_absent_means_off() {
        let on = super::parse_rpc_envelope(r#"{"op":"open_proxy_session","heartbeat":true}"#)
            .expect("strict proxy op accepts the heartbeat field");
        assert!(on.heartbeat);

        let on = super::parse_rpc_envelope(r#"{"op":"unregister_ui","heartbeat":true}"#)
            .expect("lenient op accepts the heartbeat field");
        assert!(on.heartbeat);

        for line in [
            r#"{"op":"open_proxy_session"}"#,
            r#"{"op":"unregister_ui","heartbeat":false}"#,
            r#"{"op":"unregister_ui","heartbeat":"yes"}"#,
        ] {
            let off = super::parse_rpc_envelope(line).expect("parses");
            assert!(!off.heartbeat, "{line}");
        }
    }

    #[test]
    fn rebind_network_flow_round_trips_and_rejects_unknown_fields() {
        use crate::{
            AttributionToken, FlowProtocol, NetworkFlowKey, ProxyConnectionId, ProxySessionToken,
        };

        let flow = NetworkFlowKey::try_new(
            FlowProtocol::Udp,
            "127.0.0.1".parse().expect("valid source"),
            4242,
            "1.1.1.1".parse().expect("valid destination"),
            443,
        )
        .expect("valid flow");

        let request = RpcRequest::RebindNetworkFlow {
            proxy_session: ProxySessionToken::from_bytes([1; 32]),
            attribution_token: AttributionToken::from_bytes([2; 32]),
            connection_id: ProxyConnectionId::new(),
            flow,
        };

        let wire = serde_json::to_value(&request).expect("serialize rebind");
        assert_eq!(wire["op"], "rebind_network_flow");

        let decoded =
            serde_json::from_value::<RpcRequest>(wire.clone()).expect("deserialize rebind");

        assert_eq!(
            serde_json::to_value(&decoded).expect("reserialize rebind"),
            wire
        );

        let mut unknown = wire;
        unknown["unexpected"] = serde_json::json!(true);
        let line = serde_json::to_string(&unknown).expect("serialize rebind with unknown field");

        let error =
            super::parse_rpc_envelope(&line).expect_err("rebind wire must reject unknown fields");

        assert!(error.to_string().contains("unknown field"));
    }

    #[test]
    fn release_network_flow_requires_connection_identifier() {
        use crate::{AttributionToken, ProxyConnectionId, ProxySessionToken};

        let request = RpcRequest::ReleaseNetworkFlow {
            proxy_session: ProxySessionToken::from_bytes([1; 32]),
            attribution_token: AttributionToken::from_bytes([2; 32]),
            connection_id: ProxyConnectionId::new(),
        };

        let wire = serde_json::to_value(&request).expect("serialize release");
        assert_eq!(wire["op"], "release_network_flow");

        let decoded =
            serde_json::from_value::<RpcRequest>(wire.clone()).expect("deserialize release");

        assert_eq!(
            serde_json::to_value(&decoded).expect("reserialize release"),
            wire
        );

        let mut unknown = wire;
        unknown["unexpected"] = serde_json::json!(true);
        let line = serde_json::to_string(&unknown).expect("serialize release with unknown field");

        let error =
            super::parse_rpc_envelope(&line).expect_err("release wire must reject unknown fields");

        assert!(error.to_string().contains("unknown field"));
    }

    #[test]
    fn register_sandbox_round_trips() {
        let request = RpcRequest::RegisterSandbox {
            session_id: "sandbox-1".into(),
            package: "omp".into(),
            launcher_pid: 42,
            project_root: "/work/project".into(),
            static_allow: vec![FilesystemRule::new(
                "/nix/store",
                FileAccess::All,
                "launcher",
            )],
        };

        let wire = serde_json::to_value(&request).expect("serialize register sandbox");
        assert_eq!(wire["op"], "register_sandbox");
        assert_eq!(wire["session_id"], "sandbox-1");
        assert_eq!(wire["package"], "omp");
        assert_eq!(wire["launcher_pid"], 42);
        assert_eq!(wire["project_root"], "/work/project");

        let decoded = serde_json::from_value::<RpcRequest>(wire.clone())
            .expect("deserialize register sandbox");

        assert_eq!(
            serde_json::to_value(&decoded).expect("reserialize register sandbox"),
            wire
        );
    }

    #[test]
    fn register_sandbox_defaults_missing_launcher_pid_to_zero() {
        let req: RpcRequest = serde_json::from_str(
            r#"{"op":"register_sandbox","session_id":"sandbox-1","package":"omp"}"#,
        )
        .expect("legacy wire without launcher_pid must still deserialize");

        match req {
            RpcRequest::RegisterSandbox {
                launcher_pid,
                project_root,
                ..
            } => {
                assert_eq!(launcher_pid, 0, "missing launcher_pid must default to 0");
                assert!(
                    project_root.as_os_str().is_empty(),
                    "missing project_root must mean no project root"
                );
            }

            _ => panic!("expected RegisterSandbox request"),
        }
    }

    #[test]
    fn approve_request_deserializes_with_target_override() {
        let req: RpcRequest = serde_json::from_str(
            r#"{"op":"approve","id":"p1","scope":"project","target":{"kind":"network_host","host":"*.baz.com"},"ctx":{"cwd":"/tmp"}}"#,
        )
        .unwrap();

        assert!(matches!(req, RpcRequest::Approve {
            target: Some(ApprovalTarget::NetworkHost { .. }),
            ..
        }));
    }

    #[test]
    fn request_context_preserves_resolved_context_fields() {
        let resolved = ResolvedRequestContext::new(
            SandboxPaths::new("/cwd", "/home/user", "/repo"),
            ProcessIds::new(42, 1000),
            Some("sandbox-a".into()),
        );

        let bridged = RequestContext::from(&resolved);
        assert_eq!(bridged.cwd.as_deref(), Some(std::path::Path::new("/cwd")));

        assert_eq!(
            bridged.home.as_deref(),
            Some(std::path::Path::new("/home/user"))
        );

        assert_eq!(
            bridged.project_root.as_deref(),
            Some(std::path::Path::new("/repo"))
        );

        assert_eq!(bridged.pid, Some(42));
        assert_eq!(bridged.uid, Some(1000));
        assert_eq!(bridged.sandbox_session_id.as_deref(), Some("sandbox-a"));
    }

    #[test]
    fn start_filesystem_monitor_carries_no_rules() {
        let req: RpcRequest = serde_json::from_str(
            r#"{"op":"start_filesystem_monitor","ctx":{"cwd":"/home/user"},"static_allow":[{"path":"/","access":"all"}]}"#,
        )
        .expect("a request with a stray static_allow field still parses");

        assert!(matches!(req, RpcRequest::StartFilesystemMonitor { .. }));

        let wire = serde_json::to_value(&req).expect("serialize monitor start");
        assert!(wire.get("static_allow").is_none(), "{wire}");
    }
}
