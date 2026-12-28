//! JSON-line RPC types for policyd (UI clients and CLIs depend on these
//! shapes).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::InvalidScopeError;

pub(crate) mod borrow;
mod fast_de;
mod proxy;
mod push;
mod reply;
mod request;

pub use fast_de::decode_rpc_message;
pub use proxy::{
    AttributionToken, FlowContext, FlowRegistration, NetworkFlowKey, NetworkFlowSelector,
    NormalizedPolicyHost, ProcessIdentity, ProcessStartTimeTicks, ProxyConnectionId,
    ProxyRequestId, ProxySessionToken, SocketIdentity, SocketInode,
};
pub use push::{
    PendingSummary, PolicyListing, PolicyListingGroup, PolicyListingKind, PolicyListingRule, UiPush,
};
pub use reply::{
    CheckReply, DbusCheckReply, ElevateReply, ErrorReply, FilesystemCheckReply,
    FilesystemMonitorReply, FlowClaimReply, HttpCheckReply, ProxyReply, ProxyReplyBody,
    ProxySessionReply, RegisterUiReply, ResourceCheckReply, RpcReply, SandboxPackageReply,
    ScopeActionReply, SecretCheckReply, SimpleOkReply, StatusReply, Verdict, VerdictSource,
};
pub use request::{
    ApprovalTarget, HEARTBEAT_FIELD, MAX_REVIEWED_COMMAND_BYTES, RequestContext, RpcEnvelope,
    RpcRequest, WireDbusFdMetadata, WireDbusTarget, WireStringList, parse_rpc_envelope,
};

pub use crate::transport::FlowProtocol;

/// Liveness line policyd writes while it is still working on a request.
///
/// Sent only on connections whose request opted in with the `heartbeat`
/// field (see `HEARTBEAT_FIELD`): a client that predates heartbeats cannot
/// decode this line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Heartbeat {
    /// policyd is alive and still working on the in-flight request.
    #[serde(rename = "heartbeat")]
    Alive,
}

/// Outgoing RPC / UI push message.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RpcMessage {
    /// A reply to an in-flight RPC request.
    Reply(RpcReply),

    /// A UI push sent unsolicited to clients.
    UiPush(UiPush<'static>),

    /// A liveness line for an in-flight request that opted in.
    Heartbeat(Heartbeat),
}

impl RpcMessage {
    /// # Errors
    ///
    /// Returns the JSON serialization error when the message cannot be encoded.
    pub fn encode_line(&self) -> Result<String, serde_json::Error> {
        let mut line = serde_json::to_string(self)?;
        line.push('\n');
        Ok(line)
    }
}

impl fmt::Display for RpcMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let line = self.encode_line().map_err(|_| fmt::Error)?;
        f.write_str(&line)
    }
}

/// Approval scope for network and sudo rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalScope {
    /// Require approval once for this invocation.
    Once,

    /// Require approval for the duration of the current session.
    Session,

    /// Require approval for the current project's package.
    ProjectPackage,

    /// Require approval for the current project.
    Project,

    /// Require approval for any package of the current platform user.
    GlobalPackage,

    /// Require approval globally for the current platform user.
    Global,
}

impl std::str::FromStr for ApprovalScope {
    type Err = InvalidScopeError;

    fn from_str(scope: &str) -> Result<Self, Self::Err> {
        Self::parse_opt(scope).ok_or_else(|| InvalidScopeError::new(scope))
    }
}

impl fmt::Display for ApprovalScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl ApprovalScope {
    /// Every scope, most specific first.
    pub const LADDER: [Self; 6] = [
        Self::Once,
        Self::Session,
        Self::ProjectPackage,
        Self::Project,
        Self::GlobalPackage,
        Self::Global,
    ];

    pub(super) fn parse_opt(scope: &str) -> Option<Self> {
        match scope {
            "once" => Some(Self::Once),
            "session" => Some(Self::Session),
            "project_package" => Some(Self::ProjectPackage),
            "project" => Some(Self::Project),
            "global_package" => Some(Self::GlobalPackage),
            "global" => Some(Self::Global),
            _ => None,
        }
    }

    /// Returns the `snake_case` wire label for this scope.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Once => "once",
            Self::Session => "session",
            Self::ProjectPackage => "project_package",
            Self::Project => "project",
            Self::GlobalPackage => "global_package",
            Self::Global => "global",
        }
    }

    /// Whether the scope is only valid for a registered sandbox session.
    #[must_use]
    pub const fn needs_session(self) -> bool {
        matches!(self, Self::Session)
    }

    /// Whether the scope is only valid for an attributed package.
    #[must_use]
    pub const fn needs_package(self) -> bool {
        matches!(self, Self::ProjectPackage | Self::GlobalPackage)
    }

    /// Whether the scope is stored in a policy file rather than held in memory.
    #[must_use]
    pub const fn is_persistent(self) -> bool {
        !matches!(self, Self::Once | Self::Session)
    }

    /// Whether the scope can be chosen given session and package availability.
    #[must_use]
    pub const fn is_available(self, session_available: bool, package_available: bool) -> bool {
        (session_available || !self.needs_session()) && (package_available || !self.needs_package())
    }
}
