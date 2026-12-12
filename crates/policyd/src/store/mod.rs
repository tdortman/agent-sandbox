//! Policy merge, pending approvals, and UI session state.

mod access;
mod attribution;
mod clock;

mod context;
mod dbus;
pub(crate) mod decision_context;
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
mod prompt_queue;
mod proxy;
pub(crate) mod remote;
#[cfg(test)]
mod replay_tests;
mod resource;
mod restart;
mod scope_apply;
mod scope_filesystem;
mod scope_http;
mod scope_network;
mod scope_sudo;
mod secrets;
mod session_export;
mod state;
mod status;
mod types;
mod ui;
mod ui_route;
mod util;

use std::sync::Arc;
#[cfg(test)]
use std::{path::PathBuf, time::Duration};

pub(crate) use decisions::DecisionAction;
pub use lifecycle::cleanup_cgroup_freeze;
#[cfg(test)]
pub(crate) use restart::RestartPaths;
pub(crate) use session_export::run_session_export_ticker;
pub use types::{
    ConnectionBucket, DenyFingerprint, DenyInodeCache, HttpPendingKey, HttpScopeKey,
    MAX_CONNECTIONS_PER_UID, MAX_PROXY_FLOWS, MAX_RPC_LINE_BYTES, ObservedNetworkGrants,
    PackageDeclarative, Pending, PendingElevation, PendingFilesystem, PendingHttp, PendingKind,
    PendingNetwork, PendingResource, PendingSecret, PolicyStore, PolicydArgs, ProxyCheckId,
    ProxyFlowState, ProxySessionState, TrustedPeer, UiClientHandle, UiSessionContext,
};
pub(crate) use types::{DecisionGeneration, SessionRegistrations, evict_oldest};
pub(crate) use ui::run_withdrawal_pump;

#[cfg(test)]
pub(crate) const fn test_args(
    host_socket: PathBuf,
    sandbox_socket: PathBuf,
    declarative: PathBuf,
    export_json: PathBuf,
    approval_timeout: Duration,
    interactive_approval: bool,
) -> PolicydArgs {
    PolicydArgs {
        host_socket,
        sandbox_socket,
        proxy_socket: None,
        proxy_gid: None,
        declarative,
        export_json,
        export_nix: None,
        approval_timeout,
        interactive_approval,
        ui_spawn_cmd: None,
        package_declarative: Vec::new(),
        fs_monitor_cmd: None,
        fs_ignore_static_allows: true,
        syscall_broker_cmd: None,
        fuse_mount_cmd: None,
    }
}

#[cfg(test)]
pub(crate) fn test_store() -> PolicyStore {
    PolicyStore::new(test_args(
        "/tmp/test.sock".into(),
        "/tmp/test-sandbox.sock".into(),
        "/tmp/declarative.json".into(),
        "/tmp/export.json".into(),
        Duration::from_secs(30),
        true,
    ))
}

impl PolicyStore {
    /// Create a new [`PolicyStore`] from the given daemon arguments.
    #[must_use]
    pub fn new(args: PolicydArgs) -> Self {
        let decision_generation = Arc::new(DecisionGeneration::default());
        let sandbox_sessions =
            Arc::new(SessionRegistrations::new(Arc::clone(&decision_generation)));

        Self {
            args,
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
        let mut observation = self
            .network_observation
            .lock()
            .map_err(|_| std::io::Error::other("network observation lock poisoned"))?;
        let mut current = self
            .network_revocation
            .lock()
            .map_err(|_| std::io::Error::other("network revocation lock poisoned"))?;
        if !session.once_allow.is_empty()
            || session
                .session_allow
                .values()
                .any(|rules| !rules.is_empty())
            || session.session_deny.values().any(|rules| !rules.is_empty())
        {
            revocation.revoke()?;
        }
        if let Some(previous) = &*current {
            previous.revoke()?;
        }
        *current = Some(revocation);
        *observation = network_snapshot::NetworkObservationState::Idle;
        drop(current);
        drop(observation);
        drop(inner);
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
    pub const fn args(&self) -> &PolicydArgs {
        &self.args
    }
}
