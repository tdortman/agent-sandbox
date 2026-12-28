//! Shared decision helpers and direct host approval.

use std::sync::Arc;

use agent_sandbox_core::{
    ApprovalScope, ApprovalTarget, ResolvedRequestContext, RpcReply, normalize_host_cow,
};

use super::types::{Pending, PolicyStore};
use crate::{
    error::PolicydError,
    wire::{PendingDecision, ScopeWire},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionAction {
    Approve,
    Deny,
}

impl DecisionAction {
    pub const fn audit_verb(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Deny => "deny",
        }
    }
}

pub struct TakenPendingDecision {
    pub pending: Arc<Pending>,
    pub wire: ScopeWire,
    pub scope: ApprovalScope,
    pub target: Option<ApprovalTarget>,
}

impl PolicyStore {
    pub(in crate::store) fn scope_wire_for_context(
        wire: ScopeWire,
        context: &ResolvedRequestContext,
    ) -> ScopeWire {
        ScopeWire {
            paths: wire.paths.merged_with(
                context.paths.cwd_path(),
                context.paths.home_path(),
                context.paths.project_root_path(),
            ),
            session_id: wire.session_id,
            owner_uid: wire.owner_uid,
            sandbox_session_id: wire
                .sandbox_session_id
                .or_else(|| context.sandbox_session_id.as_deref().map(str::to_owned)),
            comment: wire.comment,
            package: wire
                .package
                .or_else(|| context.package.as_deref().map(str::to_owned)),
        }
    }

    /// The scope wire of a decision on a pending of `context`. A session
    /// decision that names no session the context routes to is bound to the
    /// first one that does.
    pub(in crate::store) async fn session_scope_wire(
        &self,
        wire: ScopeWire,
        context: &ResolvedRequestContext,
        scope: ApprovalScope,
    ) -> ScopeWire {
        let mut scope_wire = Self::scope_wire_for_context(wire, context);
        if scope != ApprovalScope::Session {
            return scope_wire;
        }
        let inner = self.inner.lock().await;
        let session_ids =
            Self::deciding_ui_session_ids(&inner.ui_clients, &inner.ui_context_by_session, context);
        let replacement = (!scope_wire
            .session_id
            .as_deref()
            .is_some_and(|id| session_ids.clone().any(|s| s == id)))
        .then(|| session_ids.min().map(str::to_owned))
        .flatten();
        if let Some(id) = replacement {
            scope_wire.session_id = Some(id);
        }
        drop(inner);
        scope_wire
    }

    async fn approval_client_authorized(
        &self,
        client_id: u64,
        ui_session_id: Option<&str>,
        sandbox_session_id: Option<&str>,
        approver_uid: Option<u32>,
    ) -> bool {
        let ui_authorized = {
            let inner = self.inner.lock().await;
            let session_id = inner
                .ui_clients
                .get(&client_id)
                .map(|c| c.session_id.as_str())
                .or(ui_session_id);
            let authorized = session_id
                .and_then(|id| {
                    let ctx = inner.ui_context_by_session.get(id)?;
                    inner
                        .ui_clients
                        .get(&ctx.client_id)
                        .filter(|c| c.session_id == id)
                        .map(|_| ctx)
                })
                .is_some_and(|ctx| {
                    ctx.sandbox_session_id.as_deref() == sandbox_session_id
                        && approver_uid.is_none_or(|uid| uid > 0 && ctx.owner_uid == Some(uid))
                });
            drop(inner);
            authorized
        };
        if ui_authorized {
            return true;
        }
        let (Some(uid), Some(session)) = (approver_uid.filter(|&u| u > 0), sandbox_session_id)
        else {
            return false;
        };
        self.sandbox_sessions
            .snapshot()
            .get(session)
            .is_some_and(|reg| reg.owner_uid == uid)
    }

    pub(crate) async fn take_pending_decision(
        &self,
        decision: PendingDecision,
    ) -> Result<TakenPendingDecision, Box<RpcReply>> {
        let pending = self
            .inner
            .lock()
            .await
            .pending
            .lift(&decision.pending_id)
            .ok_or_else(|| Box::new(RpcReply::from(PolicydError::UnknownPendingId)))?;
        if !self
            .approval_client_authorized(
                decision.client_id,
                decision.wire.session_id.as_deref(),
                pending.sandbox_session_id(),
                decision.approver_uid,
            )
            .await
        {
            self.put_back(pending).await;
            return Err(Box::new(PolicydError::UnauthorizedApprovalClient.into()));
        }
        Ok(TakenPendingDecision {
            pending,
            wire: decision.wire,
            scope: decision.scope,
            target: decision.target,
        })
    }

    /// Approve a network host directly (without a pending approval id).
    pub async fn approve_host(
        &self,
        host: String,
        port: u16,
        scope: ApprovalScope,
        session_id: Option<String>,
        mut ctx: ResolvedRequestContext,
    ) -> RpcReply {
        let policy_host = normalize_host_cow(&host);
        if policy_host.is_empty() {
            return PolicydError::HostRequired.into();
        }
        if port == 0 {
            return PolicydError::InvalidPort.into();
        }
        // Policy denies are judged without the package layers.
        let package = ctx.package.take();
        if self.policy_denied(&policy_host, port, &ctx) {
            return PolicydError::HostDeniedByPolicy.into();
        }
        ctx.package = package;
        let wire = ScopeWire::from_resolved(ctx, session_id);
        let reply = self
            .apply_network_scope(
                policy_host.into_owned(),
                port,
                scope,
                &wire,
                DecisionAction::Approve,
            )
            .await;
        if scope != ApprovalScope::Once {
            self.settle_covered_pendings().await;
        }
        reply
    }
}
