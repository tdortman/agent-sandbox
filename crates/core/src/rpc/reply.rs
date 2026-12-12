use std::{
    borrow::Cow,
    collections::BTreeSet,
    fmt,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Deserializer, Serialize, Serializer, ser::SerializeStruct};

use super::{
    message::RpcMessage,
    proxy::{
        AttributionToken, NetworkFlowKey, NormalizedPolicyHost, ProxyRequestId, ProxySessionToken,
    },
    scope::ApprovalScope,
};
use crate::{
    error::{InvalidScopeError, ScopeResolveError},
    http::{HttpRequest, HttpRuleTarget},
    policy::{
        DbusTarget, FileAccess, Policy, ResourceAccess, ResourceKind, SecretRequest, SecretTarget,
    },
};

/// Response envelope for pipelined proxy checks and cancellations.
///
/// The request identifier is part of the response rather than relying on
/// response ordering, because proxy checks may complete out of order.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyReply {
    /// Identifier of the request this reply answers.
    pub request_id: ProxyRequestId,

    /// The body of the reply for the pipelined request.
    pub reply: ProxyReplyBody,
}

/// Body of a [`ProxyReply`], tagged by the kind of request it answers.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "reply", rename_all = "snake_case")]
pub enum ProxyReplyBody {
    /// Reply to an HTTP check request.
    HttpCheck(HttpCheckReply),

    /// Reply to a network-flow check request.
    NetworkFlow(CheckReply),

    /// Reply acknowledging a canceled request.
    Canceled(SimpleOkReply),

    /// Failure reply.
    Error(ErrorReply),
}

impl ProxyReply {
    /// Builds a proxy reply carrying `reply`, mapping unsupported reply
    /// kinds to an error body.
    #[must_use]
    pub fn from_reply(request_id: ProxyRequestId, reply: RpcReply) -> Self {
        let reply = match reply {
            RpcReply::HttpCheck(reply) => ProxyReplyBody::HttpCheck(reply),
            RpcReply::Check(reply) => ProxyReplyBody::NetworkFlow(reply),
            RpcReply::Simple(reply) => ProxyReplyBody::Canceled(reply),
            RpcReply::Error(reply) => ProxyReplyBody::Error(reply),
            _ => ProxyReplyBody::Error(ErrorReply::new(
                "invalid reply for a pipelined proxy request",
            )),
        };

        Self { request_id, reply }
    }
}

/// policyd → client response line.
///
/// Tagged by `result`, so a client selects the variant by name. Reply
/// structs accept fields they do not know: a sandbox launched before a
/// policyd upgrade keeps decoding replies that gained fields since.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum RpcReply {
    /// Configuration used by the user broker to resolve SSH identities.
    RemotePolicy {
        /// Only remote entries, never local policy or credentials.
        remote_hosts: crate::remote::RemoteHosts,
    },
    /// DNS hints scoped to one remote invocation, never the local DNS cache.
    RemoteDns {
        /// Validated names and their lifetimes.
        mappings: Vec<crate::DnsMapping>,
    },
    /// An operation admission or access decision.
    RemoteDecision {
        /// A probe without a rule returns `None` until the remote tree is
        /// stopped.
        allowed: Option<bool>,
    },
    /// Kernel-captured task and grants selected by the daemon's policy store.
    #[serde(skip_deserializing)]
    NetworkSnapshot {
        /// Captured task facts; no publisher-supplied path overrides.
        context: Box<crate::network_snapshot::CapturedNetworkContext>,
        /// Eligible literal TCP endpoints.
        grants: Vec<std::net::SocketAddrV4>,
    },

    /// Successful UI registration, echoing the assigned role and session.
    RegisterUi(RegisterUiReply),

    /// Reply to a pipelined proxy check or cancellation.
    Proxy(ProxyReply),

    /// Result of starting a proxied proxy session.
    ProxySession(ProxySessionReply),

    /// Result of claiming a network flow attribution.
    FlowClaim(FlowClaimReply),

    /// The cgroups policyd holds frozen: the reply to a subscription, and
    /// each later publication on the subscribed connection.
    FrozenCgroups {
        /// Every cgroup with a freeze requested on it.
        cgroups: BTreeSet<PathBuf>,
    },

    /// Policyd's decision generation: the reply to a subscription, and each
    /// later publication on the subscribed connection.
    DecisionGeneration {
        /// Opaque; compared for equality only.
        generation: u64,
    },

    /// Filesystem access check result.
    FilesystemCheck(FilesystemCheckReply),

    /// Resource access check result.
    ResourceCheck(ResourceCheckReply),

    /// D-Bus access check result.
    DbusCheck(DbusCheckReply),

    /// Authoritative package resolution result for a sandbox instance.
    SandboxPackage(SandboxPackageReply),

    /// Secret Service access check result.
    SecretCheck(SecretCheckReply),

    /// Result of starting or stopping a filesystem monitor.
    FilesystemMonitor(FilesystemMonitorReply),

    /// Current merged filesystem rules for a privileged monitor.
    FilesystemSnapshot {
        /// Filesystem allow and deny rules from all applicable layers.
        filesystem: crate::FilesystemSection,
        /// Inodes the hard-link deny defense protects. Any other file cannot
        /// alias a denied file through a hard link.
        denied_inodes: std::collections::HashSet<crate::InodeIdentity>,
    },

    /// HTTP access check result.
    HttpCheck(HttpCheckReply),

    /// Network flow access check result.
    Check(CheckReply),

    /// Result of an elevation attempt.
    Elevate(ElevateReply),

    /// Payload of a successful approve/deny/approve-host scope action.
    ScopeAction(ScopeActionReply),

    /// Process status: the merged policy and pending push requests.
    Status(Box<StatusReply>),

    /// Failure reply.
    Error(ErrorReply),

    /// Minimal success acknowledgment.
    Simple(SimpleOkReply),
}

/// Failure reply carrying a human-readable error message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorReply {
    /// Always `false` for an error reply.
    pub ok: bool,

    /// Human-readable description of the failure.
    pub error: String,
}

impl ErrorReply {
    /// Builds an error reply with the given message and `ok: false`.
    pub fn new(error: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: error.into(),
        }
    }
}

impl From<InvalidScopeError> for RpcReply {
    fn from(err: InvalidScopeError) -> Self {
        Self::Error(ErrorReply::new(err.to_string()))
    }
}

impl From<ScopeResolveError> for RpcReply {
    fn from(err: ScopeResolveError) -> Self {
        Self::Error(ErrorReply::new(err.to_string()))
    }
}

/// Minimal success acknowledgment, carrying only an `ok` flag.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimpleOkReply {
    /// Whether the operation succeeded.
    pub ok: bool,
}

impl SimpleOkReply {
    /// A successful `SimpleOkReply` with `ok: true`.
    pub const OK: Self = Self { ok: true };
}

/// Response to a UI `register` request, echoing the granted role and session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterUiReply {
    /// Whether registration succeeded.
    pub ok: bool,

    /// The role granted to the registering UI session.
    pub role: String,

    /// Identifier of the register UI session.
    pub session_id: String,
}

/// Origin of a check verdict.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum VerdictSource {
    /// A verdict decided by the policy, optionally carrying the policy
    /// comment that authorized it.
    Policy {
        /// The policy comment authorizing the verdict, when present.
        comment: Option<String>,
    },

    /// A verdict granted via an approval scope (once, session, project, ...).
    Scope(ApprovalScope),

    /// A verdict arrived at because the requesting user matched the policy.
    User,

    /// The request was blocked outright rather than judged by policy.
    Blocked,

    /// The request targets static lookup-only content.
    Static,

    /// The request is infrastructure traffic outside the requestable scope.
    Infrastructure,

    /// The request targets port zero (invalid / reserved).
    PortZero,
}

impl VerdictSource {
    /// A policy verdict with no comment attached.
    #[must_use]
    pub const fn policy() -> Self {
        Self::Policy { comment: None }
    }

    /// A policy verdict carrying the given explanatory comment.
    #[must_use]
    pub fn policy_with_comment(comment: impl Into<String>) -> Self {
        Self::Policy {
            comment: Some(comment.into()),
        }
    }

    /// Whether an allow from this source may be replayed from a cache.
    ///
    /// Replayable: the static policy layers, whose revocation retires the
    /// cache. Not replayable:
    /// approval scopes (`Once` grants are consumable, the others expire
    /// without a signal a cache observes), and sources that never carry an
    /// allow.
    ///
    /// The match is exhaustive: a new source must choose its replay rule.
    #[must_use]
    pub const fn replayable_allow(&self) -> bool {
        match self {
            Self::Policy { .. } | Self::Static | Self::Infrastructure => true,
            Self::Scope(_) | Self::User | Self::Blocked | Self::PortZero => false,
        }
    }

    /// A blocked verdict.
    #[must_use]
    pub const fn blocked() -> Self {
        Self::Blocked
    }

    fn to_wire(&self, allowed: bool) -> Result<Cow<'_, str>, &'static str> {
        match (allowed, self) {
            (
                true,
                Self::Policy {
                    comment: Some(comment),
                },
            ) => Ok(Cow::Owned(format!("allow:{comment}"))),

            (true, Self::Policy { comment: None }) => Ok(Cow::Borrowed("allow")),
            (false, Self::Policy { .. }) => Ok(Cow::Borrowed("deny")),
            (true, Self::Scope(scope)) => Ok(Cow::Borrowed(scope.as_str())),
            (false, Self::User) => Ok(Cow::Borrowed("denied")),
            (false, Self::Blocked) => Ok(Cow::Borrowed("blocked")),
            (true, Self::Static) => Ok(Cow::Borrowed("static")),
            (true, Self::Infrastructure) => Ok(Cow::Borrowed("infrastructure")),
            (false, Self::PortZero) => Ok(Cow::Borrowed("port-zero")),
            _ => Err("inconsistent verdict source for allowed flag"),
        }
    }

    fn from_wire(allowed: bool, value: &str) -> Result<Self, String> {
        if allowed {
            if value == "allow" {
                return Ok(Self::policy());
            }

            if let Some(comment) = value.strip_prefix("allow:") {
                return Ok(Self::policy_with_comment(comment));
            }

            if let Ok(scope) = value.parse::<ApprovalScope>() {
                return Ok(Self::Scope(scope));
            }
        }

        match (allowed, value) {
            (false, "deny") => Ok(Self::policy()),
            (false, "denied") => Ok(Self::User),
            (false, "blocked") => Ok(Self::Blocked),
            (true, "static") => Ok(Self::Static),
            (true, "infrastructure") => Ok(Self::Infrastructure),
            (false, "port-zero") => Ok(Self::PortZero),
            _ => Err(format!("invalid source `{value}` for allowed={allowed}")),
        }
    }
}

impl fmt::Display for VerdictSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy {
                comment: Some(comment),
            } => write!(f, "policy:{comment}"),

            Self::Policy { comment: None } => f.write_str("policy"),
            Self::Scope(scope) => f.write_str(scope.as_str()),
            Self::User => f.write_str("user"),
            Self::Blocked => f.write_str("blocked"),
            Self::Static => f.write_str("static"),
            Self::Infrastructure => f.write_str("infrastructure"),
            Self::PortZero => f.write_str("port-zero"),
        }
    }
}

/// Outcome of a permission check: whether it was allowed and by whom.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Verdict {
    /// Whether the request was allowed.
    pub allowed: bool,

    /// The source that produced the verdict.
    pub source: VerdictSource,
}

impl Verdict {
    /// An allowed verdict with the given source.
    #[must_use]
    pub const fn allowed(source: VerdictSource) -> Self {
        Self {
            allowed: true,
            source,
        }
    }

    /// A denied verdict with the given source.
    #[must_use]
    pub const fn denied(source: VerdictSource) -> Self {
        Self {
            allowed: false,
            source,
        }
    }

    /// A blocked (non-policy) denied verdict.
    #[must_use]
    pub const fn blocked() -> Self {
        Self::denied(VerdictSource::Blocked)
    }

    /// Whether the request was denied by policy rather than blocked.
    #[must_use]
    pub const fn is_policy_denied(&self) -> bool {
        !self.allowed && matches!(self.source, VerdictSource::Policy { .. })
    }

    /// Whether the request was granted a one-time approval scope.
    #[must_use]
    pub const fn is_once(&self) -> bool {
        self.allowed && matches!(self.source, VerdictSource::Scope(ApprovalScope::Once))
    }
}

impl Serialize for Verdict {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let source = self
            .source
            .to_wire(self.allowed)
            .map_err(serde::ser::Error::custom)?;

        let mut state = serializer.serialize_struct("Verdict", 2)?;
        state.serialize_field("allowed", &self.allowed)?;
        state.serialize_field("source", source.as_ref())?;
        state.end()
    }
}

#[derive(Deserialize)]
struct WireVerdict {
    allowed: bool,
    source: String,
}

impl<'de> Deserialize<'de> for Verdict {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = WireVerdict::deserialize(deserializer)?;

        Ok(Self {
            allowed: wire.allowed,
            source: VerdictSource::from_wire(wire.allowed, &wire.source)
                .map_err(serde::de::Error::custom)?,
        })
    }
}

impl From<ApprovalScope> for VerdictSource {
    fn from(value: ApprovalScope) -> Self {
        Self::Scope(value)
    }
}

/// Result of a network-flow access check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckReply {
    /// Whether the request was processed (protocol-level success).
    pub ok: bool,

    /// Whether the network flow is permitted and where the verdict came from.
    #[serde(flatten)]
    pub verdict: Verdict,

    /// Human-readable failure detail, present when the verdict denies access.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl CheckReply {
    /// An allowed reply with the given source.
    #[must_use]
    pub const fn allowed(source: VerdictSource) -> Self {
        Self::from_verdict(Verdict::allowed(source))
    }

    /// A denied reply with the given source.
    #[must_use]
    pub const fn denied(source: VerdictSource) -> Self {
        Self::from_verdict(Verdict::denied(source))
    }

    /// Builds a reply from a [`Verdict`].
    #[must_use]
    pub const fn from_verdict(verdict: Verdict) -> Self {
        Self {
            ok: true,
            verdict,
            error: None,
        }
    }

    /// A blocked reply carrying the given message.
    pub fn blocked(message: impl Into<String>) -> Self {
        Self {
            ok: true,
            verdict: Verdict::blocked(),
            error: Some(message.into()),
        }
    }
}

/// HTTP request verdict with the exact normalized request echoed on success.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpCheckReply {
    /// Whether the request was processed (protocol-level success).
    pub ok: bool,

    /// Whether the HTTP request is permitted and where the verdict came from.
    #[serde(flatten)]
    pub verdict: Verdict,

    /// Human-readable failure detail, present when the verdict denies access.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,

    /// The normalized request echoed back on an allowed verdict.
    pub request: Option<HttpRequest>,
}

impl HttpCheckReply {
    /// Builds an allowed reply echoing the normalized `request` and verdict.
    #[must_use]
    pub const fn from_verdict(request: HttpRequest, verdict: Verdict) -> Self {
        Self {
            ok: true,
            verdict,
            error: None,
            request: Some(request),
        }
    }

    /// A blocked reply carrying the given message, with no request echoed.
    #[must_use]
    pub fn blocked(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            verdict: Verdict::blocked(),
            error: Some(message.into()),
            request: None,
        }
    }
}

/// Reply acknowledging creation of a proxied session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxySessionReply {
    /// Whether the session was created.
    pub ok: bool,

    /// The token identifying the proxied session.
    pub proxy_session: ProxySessionToken,
}

/// Reply to a claim of a network flow for attribution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowClaimReply {
    /// Whether the flow was claimed.
    pub ok: bool,

    /// The attribution token granted for the flow.
    pub attribution_token: AttributionToken,

    /// The network flow that was claimed.
    pub flow: NetworkFlowKey,

    /// The normalized policy host matched for the flow.
    pub policy_host: NormalizedPolicyHost,

    /// Cgroup directory of the process that opened the flow. Policyd freezes
    /// it during approvals, so the proxy excludes frozen time from protocol
    /// sniffing deadlines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_cgroup: Option<std::path::PathBuf>,
}

/// Result of a network-flow access check carried on an untyped wire body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkFlowCheckReply {
    /// Whether the request was processed (protocol-level success).
    pub ok: bool,

    /// Whether the network flow is permitted.
    pub allowed: bool,

    /// Wire-level verdict source string.
    pub source: String,

    /// Human-readable failure detail, present when `allowed` is false.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Result of an elevation attempt, echoing the executed process output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElevateReply {
    /// Whether the elevation request was processed.
    pub ok: bool,

    /// Whether elevation was permitted.
    pub allowed: bool,

    /// Exit code of the elevated process, or `1` when denied or failed.
    pub exit_code: i32,

    /// Captured standard output of the elevated process.
    pub stdout: String,

    /// Captured standard error of the elevated process or denial reason.
    pub stderr: String,
}

impl ElevateReply {
    /// A reply for an elevation request that was denied by the operator.
    #[must_use]
    pub fn denied() -> Self {
        Self {
            ok: true,
            allowed: false,
            exit_code: 1,
            stdout: String::new(),
            stderr: "agent-sandbox: elevation denied".into(),
        }
    }

    /// A reply for an elevation that ran to completion with the given output.
    #[must_use]
    pub const fn executed(exit_code: i32, stdout: String, stderr: String) -> Self {
        Self {
            ok: true,
            allowed: true,
            exit_code,
            stdout,
            stderr,
        }
    }

    /// A reply for an elevation that passed policy but failed to execute.
    pub fn exec_failed(err: impl std::fmt::Display) -> Self {
        Self {
            ok: true,
            allowed: true,
            exit_code: 1,
            stdout: String::new(),
            stderr: format!("agent-sandbox: elevation exec failed: {err}"),
        }
    }
}

/// Result of a filesystem access check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilesystemCheckReply {
    /// Whether the request was processed (protocol-level success).
    pub ok: bool,

    /// Whether the filesystem access is permitted and where the verdict came
    /// from.
    #[serde(flatten)]
    pub verdict: Verdict,

    /// The path subjected to the check.
    pub path: PathBuf,

    /// The filesystem access mode checked.
    pub access: FileAccess,

    /// Human-readable failure detail, present when the verdict denies access.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl FilesystemCheckReply {
    /// An allowed reply for `path`/`access` with the given source.
    #[must_use]
    pub const fn allowed(source: VerdictSource, path: PathBuf, access: FileAccess) -> Self {
        Self::from_verdict(Verdict::allowed(source), path, access)
    }

    /// A denied reply for `path`/`access` with the given source.
    #[must_use]
    pub const fn denied(source: VerdictSource, path: PathBuf, access: FileAccess) -> Self {
        Self::from_verdict(Verdict::denied(source), path, access)
    }

    /// Builds a filesystem reply from a [`Verdict`].
    #[must_use]
    pub const fn from_verdict(verdict: Verdict, path: PathBuf, access: FileAccess) -> Self {
        Self {
            ok: true,
            verdict,
            path,
            access,
            error: None,
        }
    }

    /// A blocked reply for `path`/`access` carrying the given message.
    pub fn blocked(message: impl Into<String>, path: PathBuf, access: FileAccess) -> Self {
        Self {
            ok: true,
            verdict: Verdict::blocked(),
            path,
            access,
            error: Some(message.into()),
        }
    }
}

/// Result of a resource access check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceCheckReply {
    /// Whether the request was processed (protocol-level success).
    pub ok: bool,

    /// Whether the resource access is permitted and where the verdict came
    /// from.
    #[serde(flatten)]
    pub verdict: Verdict,

    /// The kind of resource checked.
    pub kind: ResourceKind,

    /// The resource path or device subjected to the check.
    pub path: PathBuf,

    /// The resource access mode checked.
    pub access: ResourceAccess,

    /// Human-readable failure detail, present when the verdict denies access.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl ResourceCheckReply {
    /// An allowed reply for `kind`/`path`/`access` with the given source.
    #[must_use]
    pub const fn allowed(
        source: VerdictSource,
        kind: ResourceKind,
        path: PathBuf,
        access: ResourceAccess,
    ) -> Self {
        Self::from_verdict(Verdict::allowed(source), kind, path, access)
    }

    /// A denied reply for `kind`/`path`/`access` with the given source.
    #[must_use]
    pub const fn denied(
        source: VerdictSource,
        kind: ResourceKind,
        path: PathBuf,
        access: ResourceAccess,
    ) -> Self {
        Self::from_verdict(Verdict::denied(source), kind, path, access)
    }

    /// Builds a resource reply from a [`Verdict`].
    #[must_use]
    pub const fn from_verdict(
        verdict: Verdict,
        kind: ResourceKind,
        path: PathBuf,
        access: ResourceAccess,
    ) -> Self {
        Self {
            ok: true,
            verdict,
            kind,
            path,
            access,
            error: None,
        }
    }

    /// A blocked reply for `kind`/`path`/`access` carrying the given message.
    pub fn blocked(
        message: impl Into<String>,
        kind: ResourceKind,
        path: PathBuf,
        access: ResourceAccess,
    ) -> Self {
        Self {
            ok: true,
            verdict: Verdict::blocked(),
            kind,
            path,
            access,
            error: Some(message.into()),
        }
    }
}

/// Result of a D-Bus access check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbusCheckReply {
    /// Whether the request was processed (protocol-level success).
    pub ok: bool,

    /// Whether the D-Bus access is permitted and where the verdict came from.
    #[serde(flatten)]
    pub verdict: Verdict,

    /// The D-Bus target subjected to the check.
    pub target: DbusTarget,

    /// Human-readable failure detail, present when the verdict denies access.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl DbusCheckReply {
    /// Builds a D-Bus reply from a [`Verdict`] for `target`.
    #[must_use]
    pub const fn from_verdict(verdict: Verdict, target: DbusTarget) -> Self {
        Self {
            ok: true,
            verdict,
            target,
            error: None,
        }
    }

    /// An allowed reply for `target` with the given source.
    #[must_use]
    pub const fn allowed(source: VerdictSource, target: DbusTarget) -> Self {
        Self::from_verdict(Verdict::allowed(source), target)
    }

    /// A denied reply for `target` with the given source.
    #[must_use]
    pub const fn denied(source: VerdictSource, target: DbusTarget) -> Self {
        Self::from_verdict(Verdict::denied(source), target)
    }

    /// A blocked reply for `target` carrying the given message.
    pub fn blocked(message: impl Into<String>, target: DbusTarget) -> Self {
        Self {
            ok: true,
            verdict: Verdict::blocked(),
            target,
            error: Some(message.into()),
        }
    }
}

/// Result of resolving a sandbox instance's authoritative package identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxPackageReply {
    /// Whether the resolution request succeeded.
    pub ok: bool,

    /// Registered package name for the sandbox instance, if attributed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
}

impl SandboxPackageReply {
    /// Builds a successful package-resolution reply.
    #[must_use]
    pub const fn ok(package: Option<String>) -> Self {
        Self { ok: true, package }
    }
}

/// Result of a Secret Service access check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretCheckReply {
    /// Whether the request was processed (protocol-level success).
    pub ok: bool,

    /// Whether the secret operation is permitted and where the verdict came
    /// from.
    #[serde(flatten)]
    pub verdict: Verdict,

    /// The normalized runtime secret request subjected to the check.
    pub request: SecretRequest,

    /// Human-readable failure detail, present when the verdict denies access.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl SecretCheckReply {
    /// Builds a secret check reply from a [`Verdict`] for `request`.
    #[must_use]
    pub const fn from_verdict(verdict: Verdict, request: SecretRequest) -> Self {
        Self {
            ok: true,
            verdict,
            request,
            error: None,
        }
    }

    /// An allowed reply for `request` with the given source.
    #[must_use]
    pub const fn allowed(source: VerdictSource, request: SecretRequest) -> Self {
        Self::from_verdict(Verdict::allowed(source), request)
    }

    /// A denied reply for `request` with the given source.
    #[must_use]
    pub const fn denied(source: VerdictSource, request: SecretRequest) -> Self {
        Self::from_verdict(Verdict::denied(source), request)
    }

    /// A blocked reply for `request` carrying the given message.
    pub fn blocked(message: impl Into<String>, request: SecretRequest) -> Self {
        Self {
            ok: true,
            verdict: Verdict::blocked(),
            request,
            error: Some(message.into()),
        }
    }
}

/// Result of starting or stopping a filesystem monitor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilesystemMonitorReply {
    /// Whether the request was processed.
    pub ok: bool,

    /// Whether the filesystem monitor is currently active.
    pub active: bool,

    /// Human-readable failure detail, present when the monitor is not active.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl FilesystemMonitorReply {
    /// A reply reporting the monitor is active.
    #[must_use]
    pub const fn active() -> Self {
        Self {
            ok: true,
            active: true,
            error: None,
        }
    }

    /// A reply reporting the monitor failed to start, with the given message.
    pub fn failed(message: impl Into<String>) -> Self {
        Self {
            ok: true,
            active: false,
            error: Some(message.into()),
        }
    }
}

/// Approve / deny / approve-host success payloads.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ScopeActionReply {
    /// Remote permission saved by an approval.
    Remote {
        /// Whether the scope was applied.
        ok: bool,
        /// Capability shown to the approver.
        remote: crate::remote::RemoteRequest,
        /// Selected scope.
        scope: String,
        /// Policy file written for persistent decisions.
        path: Option<PathBuf>,
    },
    /// Success payload for a network scope action.
    Network {
        /// Whether the scope action was applied.
        ok: bool,

        /// The host the scope was granted for.
        host: String,

        /// The port the scope was granted for.
        port: u16,

        /// The granted approval scope as a string.
        scope: String,

        /// The policy path the scope was keyed on, when present.
        #[serde(skip_serializing_if = "Option::is_none")]
        path: Option<PathBuf>,
    },

    /// Success payload for an HTTP scope action.
    Http {
        /// Whether the scope action was applied.
        ok: bool,

        /// The HTTP rule target the scope was granted for.
        target: HttpRuleTarget,

        /// The granted approval scope as a string.
        scope: String,

        /// The policy path the scope was keyed on, when present.
        #[serde(skip_serializing_if = "Option::is_none")]
        path: Option<PathBuf>,
    },

    /// Success payload for a sudo scope action.
    Sudo {
        /// Whether the scope action was applied.
        ok: bool,

        /// The command arguments the sudo scope was granted for.
        argv: Vec<String>,

        /// The granted approval scope as a string.
        scope: String,

        /// The policy path the scope was keyed on, when present.
        #[serde(skip_serializing_if = "Option::is_none")]
        path: Option<PathBuf>,
    },

    /// Success payload for an elevation scope action.
    Elevation {
        /// Whether the scope action was applied.
        ok: bool,

        /// The granted approval scope as a string.
        scope: String,

        /// The policy path the scope was keyed on, when present.
        #[serde(skip_serializing_if = "Option::is_none")]
        path: Option<PathBuf>,

        /// Whether elevation was approved.
        allowed: bool,
    },

    /// Success payload for a filesystem scope action.
    Filesystem {
        /// Whether the scope action was applied.
        ok: bool,

        /// The path the scope was granted for.
        path: PathBuf,

        /// The filesystem access mode the scope was granted for.
        access: FileAccess,

        /// The granted approval scope as a string.
        scope: String,

        /// The policy path the granted scope points at, when present.
        #[serde(skip_serializing_if = "Option::is_none")]
        policy_path: Option<PathBuf>,
    },

    /// Success payload for a resource scope action.
    Resource {
        /// Whether the scope action was applied.
        ok: bool,

        /// The resource kind the scope was granted for.
        kind: ResourceKind,

        /// The resource path the scope was granted for.
        path: PathBuf,

        /// The resource access mode the scope was granted for.
        access: ResourceAccess,

        /// The granted approval scope as a string.
        scope: String,

        /// The policy path the granted scope points at, when present.
        #[serde(skip_serializing_if = "Option::is_none")]
        policy_path: Option<PathBuf>,
    },

    /// Success payload for a D-Bus scope action.
    Dbus {
        /// Whether the scope action was applied.
        ok: bool,

        /// The D-Bus target the scope was granted for.
        target: DbusTarget,

        /// The granted approval scope as a string.
        scope: String,

        /// The policy path the scope was keyed on, when present.
        #[serde(skip_serializing_if = "Option::is_none")]
        path: Option<PathBuf>,
    },

    /// Success payload for a Secret Service scope action.
    Secret {
        /// Whether the scope action was applied.
        ok: bool,

        /// The secret target the scope was granted for.
        target: SecretTarget,

        /// The granted approval scope as a string.
        scope: String,

        /// The policy path the scope was persisted to, when present.
        #[serde(skip_serializing_if = "Option::is_none")]
        path: Option<PathBuf>,
    },
}

impl ScopeActionReply {
    /// An HTTP scope-action success payload.
    #[must_use]
    pub fn ok_http(target: HttpRuleTarget, scope: ApprovalScope, path: Option<PathBuf>) -> Self {
        Self::Http {
            ok: true,
            target,
            scope: scope.to_string(),
            path,
        }
    }

    /// A network scope-action success payload.
    #[must_use]
    pub fn ok_network(
        host: String,
        port: u16,
        scope: ApprovalScope,
        path: Option<PathBuf>,
    ) -> Self {
        Self::Network {
            ok: true,
            host,
            port,
            scope: scope.to_string(),
            path,
        }
    }

    /// A sudo scope-action success payload.
    #[must_use]
    pub fn ok_sudo(argv: Vec<String>, scope: ApprovalScope, path: Option<PathBuf>) -> Self {
        Self::Sudo {
            ok: true,
            argv,
            scope: scope.to_string(),
            path,
        }
    }

    /// An elevation approve scope-action success payload.
    #[must_use]
    pub fn ok_elevation_approve(scope: ApprovalScope, path: Option<PathBuf>) -> Self {
        Self::Elevation {
            ok: true,
            scope: scope.to_string(),
            path,
            allowed: true,
        }
    }

    /// A filesystem scope-action success payload.
    #[must_use]
    pub fn ok_filesystem(
        path: PathBuf,
        access: FileAccess,
        scope: ApprovalScope,
        policy_path: Option<PathBuf>,
    ) -> Self {
        Self::Filesystem {
            ok: true,
            path,
            access,
            scope: scope.to_string(),
            policy_path,
        }
    }

    /// A resource scope-action success payload.
    #[must_use]
    pub fn ok_resource(
        kind: ResourceKind,
        path: PathBuf,
        access: ResourceAccess,
        scope: ApprovalScope,
        policy_path: Option<PathBuf>,
    ) -> Self {
        Self::Resource {
            ok: true,
            kind,
            path,
            access,
            scope: scope.to_string(),
            policy_path,
        }
    }

    /// A D-Bus scope-action success payload.
    #[must_use]
    pub fn ok_dbus(target: DbusTarget, scope: ApprovalScope, path: Option<PathBuf>) -> Self {
        Self::Dbus {
            ok: true,
            target,
            scope: scope.to_string(),
            path,
        }
    }

    /// A Secret Service scope-action success payload.
    #[must_use]
    pub fn ok_secret(target: SecretTarget, scope: ApprovalScope, path: Option<PathBuf>) -> Self {
        Self::Secret {
            ok: true,
            target,
            scope: scope.to_string(),
            path,
        }
    }

    /// Whether the scope action was applied successfully.
    #[must_use]
    pub const fn is_ok(&self) -> bool {
        match self {
            Self::Network { ok, .. }
            | Self::Remote { ok, .. }
            | Self::Sudo { ok, .. }
            | Self::Http { ok, .. }
            | Self::Elevation { ok, .. }
            | Self::Filesystem { ok, .. }
            | Self::Resource { ok, .. }
            | Self::Dbus { ok, .. }
            | Self::Secret { ok, .. } => *ok,
        }
    }

    /// The granted approval scope label, as a string.
    #[must_use]
    pub fn scope_label(&self) -> &str {
        match self {
            Self::Http { scope, .. }
            | Self::Remote { scope, .. }
            | Self::Network { scope, .. }
            | Self::Sudo { scope, .. }
            | Self::Elevation { scope, .. }
            | Self::Filesystem { scope, .. }
            | Self::Resource { scope, .. }
            | Self::Dbus { scope, .. }
            | Self::Secret { scope, .. } => scope,
        }
    }

    /// The path this scope action was keyed on, if any.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        match self {
            Self::Http { path, .. }
            | Self::Remote { path, .. }
            | Self::Network { path, .. }
            | Self::Sudo { path, .. }
            | Self::Elevation { path, .. }
            | Self::Dbus { path, .. }
            | Self::Secret { path, .. } => path.as_deref(),

            Self::Filesystem { path, .. } | Self::Resource { path, .. } => Some(path.as_path()),
        }
    }
}

/// Process status reply: the merged policy and pending push requests.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusReply {
    /// Whether the status was retrieved.
    pub ok: bool,

    /// The currently merged policy.
    pub merged: Policy,

    /// Summaries of pending push requests awaiting approval.
    pub pending: Vec<super::push::PendingSummary>,
}

impl RpcReply {
    /// Whether the reply represents a successful outcome.
    #[must_use]
    pub const fn is_ok(&self) -> bool {
        match self {
            Self::Proxy(reply) => match &reply.reply {
                ProxyReplyBody::HttpCheck(reply) => reply.ok,
                ProxyReplyBody::NetworkFlow(reply) => reply.ok,
                ProxyReplyBody::Canceled(reply) => reply.ok,
                ProxyReplyBody::Error(_) => false,
            },

            Self::Error(_) => false,
            _ => true,
        }
    }

    /// Whether the reply is a scope action that applied successfully.
    #[must_use]
    pub const fn scope_succeeded(&self) -> bool {
        matches!(self, Self::ScopeAction(reply) if reply.is_ok())
    }

    /// The granted approval scope label if the reply is a scope action.
    #[must_use]
    pub fn scope_label(&self) -> Option<&str> {
        match self {
            Self::ScopeAction(reply) => Some(reply.scope_label()),
            _ => None,
        }
    }

    /// The path a scope action was keyed on, if the reply is a scope action.
    #[must_use]
    pub fn scope_path(&self) -> Option<String> {
        match self {
            Self::ScopeAction(reply) => reply.path().map(|p| p.display().to_string()),
            _ => None,
        }
    }
}

impl fmt::Display for RpcReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        RpcMessage::Reply(self.clone()).fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::{ApprovalScope, DbusCheckReply, DbusTarget, ScopeActionReply, VerdictSource};
    use crate::policy::DbusMessageKind;

    #[test]
    fn scope_action_reply_omits_irrelevant_fields() {
        let json = serde_json::to_value(ScopeActionReply::ok_network(
            "ex.com".into(),
            443,
            ApprovalScope::Once,
            None,
        ))
        .unwrap();

        assert!(json.get("argv").is_none());
        assert!(json.get("allowed").is_none());
        assert_eq!(json["host"], "ex.com");
    }

    #[test]
    fn dbus_reply_round_trips_typed_target() {
        let target = DbusTarget::session(
            "org.example.Service",
            "/org/example/Object",
            "org.example.Interface",
            "Read",
            DbusMessageKind::MethodCall,
            "s",
            Vec::new(),
        );

        let reply = DbusCheckReply::allowed(VerdictSource::Static, target.clone());
        let value = serde_json::to_value(&reply).expect("D-Bus reply serializes");

        let decoded: DbusCheckReply =
            serde_json::from_value(value).expect("D-Bus reply deserializes");

        assert_eq!(decoded.target, target);
        assert!(decoded.verdict.allowed);
    }
}
