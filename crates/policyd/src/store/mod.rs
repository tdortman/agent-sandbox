//! Policy merge, pending approvals, and UI session state.

mod access;
mod attribution;
mod capabilities;
mod clock;
mod context;
mod decisions;
mod elevation;
pub(crate) mod evaluator;
mod filesystem;
mod handoff;
mod http;
mod lifecycle;
mod network;
mod network_snapshot;
mod pending;
pub(crate) mod persist;
mod project_listing;
mod project_question;
mod project_trust;
mod prompt_queue;
mod proxy;
pub(crate) mod remote;
mod restart;
mod scope;
mod session_export;
mod state;
mod trusted_policy;
mod types;
mod ui;

use std::{
    borrow::Cow,
    fs::{self, DirBuilder, OpenOptions, Permissions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::{Arc, Mutex as StdMutex, MutexGuard, PoisonError},
};

use agent_sandbox_core::{
    PendingSummary, Policy, ResolvedRequestContext, SandboxPaths, StatusReply,
};
pub(crate) use decisions::DecisionAction;
pub use lifecycle::cleanup_cgroup_freeze;
pub(crate) use network::NetworkAsk;
pub(crate) use project_question::Asks;
pub use project_question::{ProjectFile, TrustAnswer};
pub(crate) use session_export::run_session_export_ticker;
pub use types::{
    ConnectionBucket, DenyFingerprint, DenyInodeCache, FlowClaim, HttpPending, HttpPendingKey,
    HttpScopeKey, MAX_CONNECTIONS_PER_UID, MAX_PROXY_FLOWS, MAX_RPC_LINE_BYTES, NetworkPending,
    ObservedNetworkGrants, PackageDeclarative, Pending, PendingKind, PendingRequest, PolicyStore,
    PolicydArgs, ProxyCheckId, ProxyFlowState, ProxySessionState, RuleAsk, TrustedPeer,
    UiClientHandle, UiSessionContext,
};
pub(crate) use types::{DecisionGeneration, SessionRegistrations, evict_oldest};
pub(crate) use ui::run_withdrawal_pump;

use crate::wire::ScopeWire;

impl PolicyStore {
    /// Create a new [`PolicyStore`] from the given daemon arguments.
    #[must_use]
    pub fn new(args: PolicydArgs) -> Self {
        let decision_generation = Arc::new(DecisionGeneration::default());
        let sandbox_sessions =
            Arc::new(SessionRegistrations::new(Arc::clone(&decision_generation)));

        let project_trust = project_trust::ProjectTrust::beside(&args.export_json);

        Self {
            args: Arc::new(args),
            project_trust,
            decision_generation,
            policy_changes_seen: std::sync::atomic::AtomicU64::new(0),
            merged_cache: context::MergedPolicyCache::default(),
            connections: std::sync::Mutex::default(),
            home_cache: context::HomeCache::default(),
            sandbox_sessions: Arc::clone(&sandbox_sessions),
            lifecycle: lifecycle::ScopeLifecycle::host(sandbox_sessions),
            restart: std::sync::Mutex::new(None),
            inner: tokio::sync::Mutex::new(types::PolicyDecisionState::default()),
            network_observation: std::sync::Mutex::new(
                network_snapshot::NetworkObservationState::Idle,
            ),
            network_revocation: std::sync::Mutex::new(None),
            deny_inode_rebuild: tokio::sync::Mutex::new(()),
            ui_registered: tokio::sync::watch::Sender::default(),
            ui_spawn_lock: tokio::sync::Mutex::new(()),
            ui_spawn_last: Arc::default(),
            cgroup_freeze: lifecycle::CgroupFreezeManager::new_without_recovery(),
            warned_legacy_secrets_dbus_paths: std::sync::Mutex::new(
                std::collections::HashSet::new(),
            ),
        }
    }

    /// Enable the cgroup freezer (used across cgroup freeze requests). With
    /// `pause_clock`, the sandbox's monotonic and boot-time clocks are rewound
    /// by the time it spent frozen before it thaws.
    pub fn enable_cgroup_freezer(&mut self, pause_clock: bool) {
        let manager = lifecycle::CgroupFreezeManager::new();
        self.cgroup_freeze = if pause_clock {
            manager.with_clock_pause()
        } else {
            manager
        };
    }

    /// Bind experimental file-only network grants to runtime decisions.
    ///
    /// # Errors
    /// Returns an error if the map cannot be opened or existing decisions
    /// cannot revoke it.
    pub async fn enable_network_revocation(&self, path: &std::path::Path) -> std::io::Result<()> {
        let revocation =
            agent_sandbox_core::network_revocation::NetworkPolicyRevocation::open(path)?;
        let inner = self.inner.lock().await;
        let session = &inner.session;
        let needs_revoke = !session.once_allow.is_empty()
            || session.session_allow.values().any(|r| !r.is_empty())
            || session.session_deny.values().any(|r| !r.is_empty());
        drop(inner);
        let mut observation = self
            .network_observation
            .lock()
            .map_err(|_| std::io::Error::other("network observation lock poisoned"))?;
        let mut current = self
            .network_revocation
            .lock()
            .map_err(|_| std::io::Error::other("network revocation lock poisoned"))?;
        if needs_revoke {
            revocation.revoke()?;
        }
        if let Some(previous) = &*current {
            previous.revoke()?;
        }
        *current = Some(revocation);
        drop(current);
        *observation = network_snapshot::NetworkObservationState::Idle;
        drop(observation);
        Ok(())
    }

    /// Revoke the kernel-side network grants. Whether or not that succeeds,
    /// an earlier answer may no longer hold.
    pub(crate) fn revoke_network_grants(&self) -> std::io::Result<()> {
        let revoked = self
            .network_revocation
            .lock()
            .map_err(|_| std::io::Error::other("network revocation lock poisoned"))
            .and_then(|current| {
                current
                    .as_ref()
                    .map_or(Ok(()), |revocation| revocation.revoke())
            });
        self.decision_generation.bump();
        revoked
    }

    /// Return the daemon arguments the store was created with.
    pub fn args(&self) -> &PolicydArgs {
        &self.args
    }

    /// Produce a [`StatusReply`] summarizing pending approvals and the merged
    /// policy.
    pub async fn status(self: &Arc<Self>, ctx: ResolvedRequestContext) -> StatusReply {
        let pending = self.pending_summaries_for_uid(ctx.ids.uid()).await;
        let merged = self.merged_for_async(ctx).await;

        StatusReply {
            ok: true,
            merged,
            pending,
        }
    }

    pub(crate) async fn pending_summaries_for_uid(&self, uid: Option<u32>) -> Vec<PendingSummary> {
        let Some(uid) = uid.filter(|&u| u > 0) else {
            return Vec::new();
        };

        // Snapshot before locking the state: a request must never wait on a
        // blocking lock while holding the lock every other request needs.
        let sessions = self.sandbox_sessions.snapshot();

        let inner = self.inner.lock().await;

        inner
            .pending
            .pending
            .values()
            .filter(|pending| {
                pending.sandbox_session_id().is_none_or(|session_id| {
                    sessions
                        .get(session_id)
                        .is_some_and(|registration| registration.owner_uid == uid)
                })
            })
            .map(|pending| PendingSummary::from(&**pending))
            .collect()
    }

    pub(crate) async fn merged_for_async(
        self: &Arc<Self>,
        ctx: ResolvedRequestContext,
    ) -> Arc<Policy> {
        let store = Arc::clone(self);

        tokio::task::spawn_blocking(move || store.merged_for(&ctx))
            .await
            .unwrap_or_else(|err| {
                tracing::error!(error = %err, "merged_for worker panicked");
                Arc::default()
            })
    }

    pub(crate) fn audit(action: &str, host: Option<&str>, port: Option<u16>, detail: &str) {
        tracing::info!(target: "audit", action, host, port, detail, "policy event");
    }

    /// Export policy files and emit the audit event of an applied scope.
    pub(super) fn record_scope_applied(
        &self,
        paths: &SandboxPaths,
        action: DecisionAction,
        audit: ScopeAudit<'_>,
    ) {
        let _ = self.export_policy_files(paths.clone());
        Self::audit(action.audit_verb(), audit.host, audit.port, audit.detail);
    }
}

/// The decision context of a request. Two requests with equal contexts are
/// judged by the same policy layers and session decisions; a request without
/// a session never equals one with a session.
///
/// A context looked up with borrows from its request; only a stored one owns
/// its data.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct DecisionContext<'a> {
    /// Sandbox session the request belongs to.
    pub sandbox_session_id: Option<Cow<'a, str>>,

    /// Package attributed to the request after policyd verified it against
    /// the session. Unverified claims leave it empty, which is what keeps a
    /// process that merely names another sandbox's session id apart from it.
    pub package: Option<Cow<'a, str>>,

    /// Project root policy layers are loaded from.
    pub project_root: Option<Cow<'a, Path>>,

    /// Home directory user policy is loaded from.
    pub home: Option<Cow<'a, Path>>,

    /// Working directory, for a request without a session only: session
    /// decisions of such a request route by project root or working
    /// directory.
    pub cwd: Option<Cow<'a, Path>>,
}

impl<'a> DecisionContext<'a> {
    /// The same context, copying only what is still borrowed.
    #[must_use]
    pub fn into_owned(self) -> DecisionContext<'static> {
        let text = |text: Cow<'_, str>| Cow::Owned(text.into_owned());
        let path = |path: Cow<'_, Path>| Cow::Owned(path.into_owned());
        DecisionContext {
            sandbox_session_id: self.sandbox_session_id.map(text),
            package: self.package.map(text),
            project_root: self.project_root.map(path),
            home: self.home.map(path),
            cwd: self.cwd.map(path),
        }
    }

    fn borrowing(
        sandbox_session_id: Option<&'a str>,
        package: Option<&'a str>,
        paths: &'a SandboxPaths,
    ) -> Self {
        Self {
            sandbox_session_id: sandbox_session_id.map(Cow::Borrowed),
            package: package.map(Cow::Borrowed),
            project_root: paths.project_root().map(Cow::Borrowed),
            home: paths.home().map(Cow::Borrowed),
            cwd: sandbox_session_id
                .is_none()
                .then(|| paths.cwd())
                .flatten()
                .map(Cow::Borrowed),
        }
    }
}

impl<'a> From<&'a ResolvedRequestContext> for DecisionContext<'a> {
    fn from(ctx: &'a ResolvedRequestContext) -> Self {
        Self::borrowing(
            ctx.sandbox_session_id.as_deref(),
            ctx.package.as_deref(),
            &ctx.paths,
        )
    }
}

impl<'a> From<&'a ScopeWire> for DecisionContext<'a> {
    /// The context a scope decision on a request of `wire` applies to.
    fn from(wire: &'a ScopeWire) -> Self {
        Self::borrowing(
            wire.sandbox_session_id.as_deref(),
            wire.package.as_deref(),
            &wire.paths,
        )
    }
}

/// A request key qualified by the context it was decided under.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ContextKey<'a, K> {
    /// Context the verdict was decided under.
    pub context: DecisionContext<'a>,

    /// The request.
    pub key: K,
}

impl<'a, K> ContextKey<'a, K> {
    /// Qualify `key` with the context of `ctx`.
    #[must_use]
    pub fn new(ctx: &'a ResolvedRequestContext, key: K) -> Self {
        Self {
            context: DecisionContext::from(ctx),
            key,
        }
    }

    /// The same key with a context that owns its data.
    #[must_use]
    pub fn into_owned(self) -> ContextKey<'static, K> {
        ContextKey {
            context: self.context.into_owned(),
            key: self.key,
        }
    }
}

/// Lock a `std::sync::Mutex`, recovering the inner value if poisoned.
pub(crate) fn lock_unpoisoned<T>(mutex: &StdMutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Read the owning uid of `/proc/<pid>`, if readable.
pub(crate) fn proc_uid(pid: u32) -> Option<u32> {
    fs::metadata(format!("/proc/{pid}"))
        .ok()
        .map(|meta| meta.uid())
}

/// Atomically write `content` to `path` via a sibling temp file, applying
/// `mode` and optional `fsync`.
pub(crate) fn write_atomic_file(
    path: &Path,
    content: &[u8],
    mode: u32,
    tmp_path: &Path,
    sync: bool,
) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(tmp_path)?;
    file.set_permissions(Permissions::from_mode(mode))?;
    file.write_all(content)?;
    if sync {
        file.sync_all()?;
    }
    drop(file);
    fs::rename(tmp_path, path)
}

/// Create `dir` and its missing parents with explicit `mode`, ignoring umask.
pub(crate) fn create_dir_all_mode(dir: &Path, mode: u32) -> io::Result<()> {
    let mut missing = Vec::new();
    let mut current = Some(dir);
    while let Some(candidate) = current.filter(|c| !c.exists()) {
        missing.push(candidate);
        current = candidate.parent();
    }
    for candidate in missing.into_iter().rev() {
        DirBuilder::new().mode(mode).create(candidate)?;
        fs::set_permissions(candidate, Permissions::from_mode(mode))?;
    }
    Ok(())
}

/// Audit identity for one scope-apply reply: the optional host/port plus
/// the human-readable detail recorded in the audit log.
#[derive(Clone, Copy)]
pub(super) struct ScopeAudit<'a> {
    pub(super) host: Option<&'a str>,
    pub(super) port: Option<u16>,
    pub(super) detail: &'a str,
}
