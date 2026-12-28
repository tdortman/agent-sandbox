//! Agent sandbox policy daemon (JSON-line RPC over Unix socket).

pub mod error;
mod fuse_mount;
mod loopback_bridge;

pub mod server;
pub mod spawn;
pub mod store;
use std::{sync::Arc, time::Duration};

pub use error::PolicydError;
pub use server::PolicyServer;
pub use store::{
    ObservedNetworkGrants, PackageDeclarative, PolicyStore, PolicydArgs, cleanup_cgroup_freeze,
};
use tracing::error;

/// Write the handoff and return the process exit code, bounded by `timeout`.
///
/// The daemon exits while holding the state lock so no reply can promise state
/// the handoff lacks. A lock that a wedged request never releases must not
/// leave systemd to SIGKILL the daemon with no handoff written at all, so the
/// handoff is best effort: when it fails the caller exits non-zero and the next
/// daemon restores whatever the state file still holds.
pub async fn handoff_or_abort(store: Arc<PolicyStore>, timeout: Duration) -> i32 {
    match tokio::time::timeout(timeout, store.write_handoff()).await {
        Ok(Ok(frozen)) => {
            // Hold the state lock until the process is gone: a reply from here
            // on would describe state the handoff does not carry.
            std::mem::forget(frozen);
            0
        }

        Ok(Err(error)) => {
            error!(%error, "failed to write policyd handoff");
            1
        }

        Err(_) => {
            error!(?timeout, "timed out writing policyd handoff");
            1
        }
    }
}

/// Grouped wire/context fields for policyd.
pub mod wire {
    use std::path::Path;

    use agent_sandbox_core::{ApprovalScope, ApprovalTarget, ResolvedRequestContext, SandboxPaths};

    /// Resolved scope context along with the wire-supplied session and package
    /// data.
    #[derive(Debug, Clone)]
    pub struct ScopeWire {
        /// Sandbox paths for the scope.
        pub paths: SandboxPaths,

        /// Optional session id.
        pub session_id: Option<String>,

        /// Owner uid deduced from the resolved context.
        pub owner_uid: Option<u32>,

        /// Optional sandbox session id.
        pub sandbox_session_id: Option<String>,

        /// Optional free-text comment supplied on the wire.
        pub comment: Option<String>,

        /// Optional package name associated with the scope.
        pub package: Option<String>,
    }

    impl ScopeWire {
        #[must_use]
        /// Build a [`ScopeWire`] from a resolved request context and session
        /// id.
        pub fn from_resolved(ctx: ResolvedRequestContext, session_id: Option<String>) -> Self {
            Self {
                owner_uid: ctx.ids.uid(),
                paths: ctx.paths,
                session_id,
                sandbox_session_id: ctx.sandbox_session_id.map(|id| id.as_ref().to_owned()),
                comment: None,
                package: ctx.package.map(|pkg| pkg.as_ref().to_owned()),
            }
        }
    }

    /// UI spawn context describing an inherited UI policy fd registration.
    pub struct UiSpawnContext<'a> {
        /// Whether a matching UI session exists.
        pub has_matching_ui: bool,

        /// Optional sandbox session id.
        pub sandbox_session_id: Option<&'a str>,

        /// Optional uid of the registering process.
        pub uid: Option<u32>,

        /// Optional home directory.
        pub home: Option<&'a Path>,

        /// Optional current working directory.
        pub cwd: Option<&'a Path>,

        /// Optional project root directory.
        pub project_root: Option<&'a Path>,
    }

    /// A decision awaiting approval, keyed by its pending id.
    #[derive(Debug, Clone)]
    pub struct PendingDecision {
        /// Id identifying this pending decision.
        pub pending_id: String,

        /// Approval scope of the pending decision.
        pub scope: ApprovalScope,

        /// Optional approval target.
        pub target: Option<ApprovalTarget>,

        /// Wire-supplied scope context.
        pub wire: ScopeWire,

        /// Client id that issued the request.
        pub client_id: u64,

        /// `SO_PEERCRED` uid of the connection issuing Approve/Deny.
        pub approver_uid: Option<u32>,
    }
}
