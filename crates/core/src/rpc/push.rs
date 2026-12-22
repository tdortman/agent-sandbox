//! UI push payloads (after `register_ui`).

use std::{
    borrow::Cow,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Deserializer, Serialize};

use super::RequestContext;
use crate::{
    http::{HttpRequest, PendingHttpId},
    policy::{DbusTarget, FileAccess, ResourceAccess, ResourceKind, SecretRequest},
};

/// What a policy file allows, for a reader. Every text is safe to print.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyListing {
    /// The rules by kind, the kinds with the widest effect first.
    pub groups: Vec<PolicyListingGroup>,
}

impl PolicyListing {
    /// Whether a rule, listed or left out, is very broad.
    #[must_use]
    pub fn is_broad(&self) -> bool {
        self.groups.iter().any(|group| {
            group.omitted_broad > 0 || group.rules.iter().any(|rule| rule.reach.is_some())
        })
    }
}

/// The rules of one kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyListingGroup {
    /// The kind of rule.
    pub kind: PolicyListingKind,
    /// Heading of the group.
    pub title: String,
    /// What holds for every rule of the group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// The listed rules, very broad ones first.
    pub rules: Vec<PolicyListingRule>,
    /// Rules left out because the group is too long.
    pub omitted: usize,
    /// How many of the omitted rules are very broad.
    pub omitted_broad: usize,
}

/// A kind of policy rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyListingKind {
    /// Commands run as root.
    Sudo,
    /// Local files.
    Files,
    /// Sockets and devices.
    Resources,
    /// Network destinations and HTTP requests.
    Network,
    /// D-Bus calls and secrets.
    Services,
    /// Remote hosts and SSH keys.
    Remote,
}

/// One allow rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyListingRule {
    /// What may be done.
    pub access: String,
    /// What it may be done to.
    pub target: String,
    /// The remote host the rule belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// What a very broad rule reaches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reach: Option<String>,
}

/// A summary of a pending permission request, pushed to the UI ahead of the
/// full request (`UiPush`).
///
/// Carried under the `kind` tag (`snake_case`) so callers can render a
/// lightweight preview of what is being asked for.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PendingSummary {
    /// Whether to use a project policy file.
    ProjectPolicy {
        /// Request id.
        id: String,
        /// The policy file.
        path: PathBuf,
        /// What the file allows.
        listing: PolicyListing,
        /// Working directory of the requesting process.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<PathBuf>,
        /// Home directory of the requesting process.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        home: Option<PathBuf>,
        /// Project root of the requesting process, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        project_root: Option<PathBuf>,
        /// Sandbox session the request belongs to, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sandbox_session_id: Option<String>,
        /// Attributed package.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        package: Option<String>,
    },
    /// Remote file, network or key access.
    Remote {
        /// Request id.
        id: String,
        /// Requested capability.
        request: crate::remote::RemoteRequest,
        /// Working directory of the requesting process.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<PathBuf>,
        /// Home directory of the requesting process.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        home: Option<PathBuf>,
        /// Project root of the requesting process, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        project_root: Option<PathBuf>,
        /// Sandbox session the request belongs to, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sandbox_session_id: Option<String>,
        /// Attributed package.
        package: Option<String>,
    },
    /// A request to open an outbound network connection.
    Network {
        /// Identifier of the pending request.
        id: String,

        /// Remote host, when known.
        host: Option<String>,

        /// Remote port, when known.
        port: Option<u16>,

        /// Connection scheme (e.g. `tcp`, `udp`), when known.
        scheme: Option<String>,

        /// The URL being contacted, if any.
        url: Option<String>,

        /// Working directory of the requesting process.
        cwd: Option<PathBuf>,

        /// Home directory of the requesting process.
        home: Option<PathBuf>,

        /// Cargo package that made the request, if attributed.
        package: Option<String>,
    },

    /// A pending HTTP request.
    Http {
        /// Identifier of the pending request.
        id: PendingHttpId,

        /// The HTTP request that triggered the permission check.
        request: HttpRequest,

        /// Working directory of the requesting process.
        cwd: Option<PathBuf>,

        /// Home directory of the requesting process.
        home: Option<PathBuf>,

        /// Project root of the requesting process, if any.
        project_root: Option<PathBuf>,

        /// Sandbox session the request belongs to, if any.
        sandbox_session_id: Option<String>,

        /// Cargo package that made the request, if attributed.
        package: Option<String>,
    },

    /// A request to spawn a process, possibly elevated.
    Elevation {
        /// Identifier of the pending request.
        id: String,

        /// Command line of the process to be spawned, if known.
        argv: Option<Vec<String>>,

        /// Working directory of the requesting process.
        cwd: Option<PathBuf>,

        /// Home directory of the requesting process.
        home: Option<PathBuf>,

        /// Cargo package that made the request, if attributed.
        package: Option<String>,
    },

    /// A request to access a filesystem path.
    Filesystem {
        /// Identifier of the pending request.
        id: String,

        /// The path being accessed, if known.
        path: Option<PathBuf>,

        /// The kind of filesystem access requested, if known.
        access: Option<FileAccess>,

        /// Working directory of the requesting process.
        cwd: Option<PathBuf>,

        /// Home directory of the requesting process.
        home: Option<PathBuf>,

        /// Cargo package that made the request, if attributed.
        package: Option<String>,
    },

    /// A request to access a generic resource (e.g. git, shell, package).
    Resource {
        /// Identifier of the pending request.
        id: String,

        /// The kind of resource being accessed.
        resource_kind: ResourceKind,

        /// The resource path or identifier, if any.
        path: Option<PathBuf>,

        /// The kind of resource access requested, if known.
        access: Option<ResourceAccess>,

        /// Working directory of the requesting process.
        cwd: Option<PathBuf>,

        /// Home directory of the requesting process.
        home: Option<PathBuf>,

        /// Cargo package that made the request, if attributed.
        package: Option<String>,
    },

    /// A request to open a D-Bus connection or talk to a D-Bus service.
    Dbus {
        /// Identifier of the pending request.
        id: String,

        /// The D-Bus target (bus, service, interface, ...) being accessed.
        target: DbusTarget,

        /// Working directory of the requesting process.
        cwd: Option<PathBuf>,

        /// Home directory of the requesting process.
        home: Option<PathBuf>,

        /// Project root of the requesting process, if any.
        project_root: Option<PathBuf>,

        /// Sandbox session the request belongs to, if any.
        sandbox_session_id: Option<String>,

        /// Cargo package that made the request, if attributed.
        package: Option<String>,
    },

    /// A request to access or modify a secret in the host Secret Service.
    Secret {
        /// Identifier of the pending request.
        id: String,

        /// Normalized runtime secret operation awaiting approval.
        request: SecretRequest,

        /// Working directory of the requesting process.
        cwd: Option<PathBuf>,

        /// Home directory of the requesting process.
        home: Option<PathBuf>,

        /// Project root of the requesting process, if any.
        project_root: Option<PathBuf>,

        /// Sandbox session the request belongs to, if any.
        sandbox_session_id: Option<String>,

        /// Package that made the request, if attributed.
        package: Option<String>,
    },
}

/// A decoded push outlives the line it was read from, so its context is owned.
fn owned_context<'de, 'a, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<RequestContext<'a>, D::Error> {
    RequestContext::deserialize(deserializer).map(RequestContext::into_owned)
}

/// UI push after `register_ui` (not a request response).
///
/// A sender borrows the fields from what it already holds; a receiver decodes
/// an owned `UiPush<'static>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UiPush<'a> {
    /// A project policy file takes effect only once the user allows it.
    ProjectPolicyRequest {
        /// Pending request id.
        id: Cow<'a, str>,
        /// The policy file.
        path: Cow<'a, Path>,
        /// What the file allows.
        listing: Cow<'a, PolicyListing>,
        /// Working directory of the requesting process.
        cwd: Option<Cow<'a, Path>>,
        /// Home directory of the requesting process.
        home: Option<Cow<'a, Path>>,
        /// Project root of the requesting process, if any.
        project_root: Option<Cow<'a, Path>>,
        /// Sandbox session the request belongs to, if any.
        sandbox_session_id: Option<Cow<'a, str>>,
        /// Calling package.
        package: Option<Cow<'a, str>>,
    },
    /// A remote host or SSH agent access needs a local decision.
    RemoteRequest {
        /// Pending request id.
        id: Cow<'a, str>,
        /// Exact capability.
        request: Cow<'a, crate::remote::RemoteRequest>,
        /// Concrete aliases and existing groups, specific first.
        entries: Cow<'a, [String]>,
        /// Verified local origin.
        #[serde(deserialize_with = "owned_context")]
        ctx: RequestContext<'a>,
        /// Calling package.
        package: Option<Cow<'a, str>>,
    },
    /// A request to open an outbound network connection.
    NetworkRequest {
        /// Identifier of the request.
        id: Cow<'a, str>,

        /// Remote host, when known.
        host: Option<Cow<'a, str>>,

        /// Remote port, when known.
        port: Option<u16>,

        /// Connection scheme (e.g. `tcp`, `udp`), when known.
        scheme: Option<Cow<'a, str>>,

        /// The URL being contacted, if any.
        url: Option<Cow<'a, str>>,

        /// Other names of the contacted host, for attribution in the prompt.
        #[serde(default)]
        aliases: Cow<'a, [String]>,

        /// Working directory of the requesting process.
        cwd: Option<Cow<'a, Path>>,

        /// Home directory of the requesting process.
        home: Option<Cow<'a, Path>>,

        /// Project root of the requesting process, if any.
        project_root: Option<Cow<'a, Path>>,

        /// Cargo package that made the request, if attributed.
        package: Option<Cow<'a, str>>,
    },

    /// A pending HTTP request.
    HttpRequest {
        /// Identifier of the request.
        id: PendingHttpId,

        /// The HTTP request that triggered the permission check.
        request: Cow<'a, HttpRequest>,

        /// Working directory of the requesting process.
        cwd: Option<Cow<'a, Path>>,

        /// Home directory of the requesting process.
        home: Option<Cow<'a, Path>>,

        /// Project root of the requesting process, if any.
        project_root: Option<Cow<'a, Path>>,

        /// Sandbox session the request belongs to, if any.
        sandbox_session_id: Option<Cow<'a, str>>,

        /// Cargo package that made the request, if attributed.
        package: Option<Cow<'a, str>>,
    },

    /// A request to spawn a process, possibly elevated.
    ElevationRequest {
        /// Identifier of the request.
        id: Cow<'a, str>,

        /// Command line of the process to be spawned, if known.
        argv: Option<Cow<'a, [String]>>,

        /// Working directory of the requesting process.
        cwd: Option<Cow<'a, Path>>,

        /// Home directory of the requesting process.
        home: Option<Cow<'a, Path>>,

        /// Project root of the requesting process, if any.
        project_root: Option<Cow<'a, Path>>,

        /// Cargo package that made the request, if attributed.
        package: Option<Cow<'a, str>>,
    },

    /// A request to read from or write to a filesystem path.
    FilesystemRequest {
        /// Identifier of the request.
        id: Cow<'a, str>,

        /// The path being accessed.
        path: Cow<'a, Path>,

        /// The kind of filesystem access requested.
        access: FileAccess,

        /// Working directory of the requesting process.
        cwd: Option<Cow<'a, Path>>,

        /// Home directory of the requesting process.
        home: Option<Cow<'a, Path>>,

        /// Project root of the requesting process, if any.
        project_root: Option<Cow<'a, Path>>,

        /// Cargo package that made the request, if attributed.
        package: Option<Cow<'a, str>>,
    },

    /// A request to access a generic resource (e.g. git, shell, package).
    ResourceRequest {
        /// Identifier of the request.
        id: Cow<'a, str>,

        /// The kind of resource being accessed.
        kind: ResourceKind,

        /// The resource path or identifier.
        path: Cow<'a, Path>,

        /// The kind of resource access requested.
        access: ResourceAccess,

        /// Working directory of the requesting process.
        cwd: Option<Cow<'a, Path>>,

        /// Home directory of the requesting process.
        home: Option<Cow<'a, Path>>,

        /// Project root of the requesting process, if any.
        project_root: Option<Cow<'a, Path>>,

        /// Cargo package that made the request, if attributed.
        package: Option<Cow<'a, str>>,
    },

    /// A request to open a D-Bus connection or talk to a D-Bus service.
    DbusRequest {
        /// Identifier of the request.
        id: Cow<'a, str>,

        /// The D-Bus target (bus, service, interface, ...) being accessed.
        target: Cow<'a, DbusTarget>,

        /// Working directory of the requesting process.
        cwd: Option<Cow<'a, Path>>,

        /// Home directory of the requesting process.
        home: Option<Cow<'a, Path>>,

        /// Project root of the requesting process, if any.
        project_root: Option<Cow<'a, Path>>,

        /// Sandbox session the request belongs to, if any.
        sandbox_session_id: Option<Cow<'a, str>>,

        /// Cargo package that made the request, if attributed.
        package: Option<Cow<'a, str>>,
    },

    /// A request to access or modify a secret in the host Secret Service.
    SecretRequest {
        /// Identifier of the request.
        id: Cow<'a, str>,

        /// Normalized runtime secret operation awaiting approval.
        request: Cow<'a, SecretRequest>,

        /// Working directory of the requesting process.
        cwd: Option<Cow<'a, Path>>,

        /// Home directory of the requesting process.
        home: Option<Cow<'a, Path>>,

        /// Project root of the requesting process, if any.
        project_root: Option<Cow<'a, Path>>,

        /// Sandbox session the request belongs to, if any.
        sandbox_session_id: Option<Cow<'a, str>>,

        /// Package that made the request, if attributed.
        package: Option<Cow<'a, str>>,
    },

    /// A pending request no longer waits for an answer: it was answered
    /// through another UI or the CLI, cancelled by its requester or timed
    /// out. Sent only to UI clients that registered with
    /// `pending_withdrawals`, because older clients cannot decode it.
    PendingWithdrawn {
        /// Identifier of the request, as in the push that prompted for it.
        id: Cow<'a, str>,
    },
}

impl UiPush<'_> {
    /// Identifier of the request this push prompts for; `None` for a push
    /// that is not a prompt.
    #[must_use]
    pub fn request_id(&self) -> Option<Cow<'_, str>> {
        match self {
            Self::HttpRequest { id, .. } => Some(Cow::Owned(id.to_string())),

            Self::NetworkRequest { id, .. }
            | Self::RemoteRequest { id, .. }
            | Self::ElevationRequest { id, .. }
            | Self::FilesystemRequest { id, .. }
            | Self::ResourceRequest { id, .. }
            | Self::DbusRequest { id, .. }
            | Self::SecretRequest { id, .. }
            | Self::ProjectPolicyRequest { id, .. } => Some(Cow::Borrowed(id)),

            Self::PendingWithdrawn { .. } => None,
        }
    }

    /// Whether `pending` is the request this push prompts for.
    #[must_use]
    pub fn is_for(&self, pending: &PendingSummary) -> bool {
        match (self, pending) {
            (Self::HttpRequest { id, .. }, PendingSummary::Http { id: pending, .. }) => {
                id == pending
            }

            (Self::NetworkRequest { id, .. }, PendingSummary::Network { id: pending, .. })
            | (Self::RemoteRequest { id, .. }, PendingSummary::Remote { id: pending, .. })
            | (Self::ElevationRequest { id, .. }, PendingSummary::Elevation { id: pending, .. })
            | (
                Self::FilesystemRequest { id, .. },
                PendingSummary::Filesystem { id: pending, .. },
            )
            | (Self::ResourceRequest { id, .. }, PendingSummary::Resource { id: pending, .. })
            | (Self::DbusRequest { id, .. }, PendingSummary::Dbus { id: pending, .. })
            | (
                Self::ProjectPolicyRequest { id, .. },
                PendingSummary::ProjectPolicy { id: pending, .. },
            )
            | (Self::SecretRequest { id, .. }, PendingSummary::Secret { id: pending, .. }) => {
                id == pending
            }

            _ => false,
        }
    }
}
