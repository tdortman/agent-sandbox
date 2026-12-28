//! Policy store: D-Bus, resource, and Secret Service checks and approvals.

use std::{borrow::Cow, path::Path};

use agent_sandbox_core::{
    DbusCheckReply, ResolvedRequestContext, ResourceAccess, ResourceCheckReply, ResourceKind,
    SandboxPackageReply, SecretCheckReply, Verdict, VerdictSource, WireDbusTarget,
    WireSecretRequest,
};

use super::{
    pending::PromptOutcome,
    state::VerdictKey,
    types::{PendingKind, PolicyStore},
};

impl PolicyStore {
    /// Return the authoritative package registered for the resolved sandbox
    /// instance context.
    #[must_use]
    pub fn resolve_sandbox_package(&self, ctx: ResolvedRequestContext) -> SandboxPackageReply {
        SandboxPackageReply::ok(ctx.package.map(|pkg| pkg.as_ref().to_owned()))
    }

    /// Verdict the merged file policy layers give a runtime secret request, or
    /// `None` when undecided. Denies win over allows.
    pub(crate) fn secret_verdict(
        &self,
        request: &agent_sandbox_core::SecretRequest,
        ctx: &ResolvedRequestContext,
    ) -> Option<Verdict> {
        let merged = self.merged_for(ctx);
        let attributed_package = ctx.package.is_some();
        if merged.custody_failed
            || merged
                .secrets
                .deny
                .iter()
                .any(|r| r.target.validate().is_ok() && r.matches(request, attributed_package))
        {
            return Some(Verdict::denied(VerdictSource::policy()));
        }
        merged
            .secrets
            .allow
            .iter()
            .find(|r| {
                r.target.validate_for_allow().is_ok() && r.matches(request, attributed_package)
            })
            .map(|r| super::evaluator::policy_allow_verdict(r.comment.as_ref()))
    }

    /// Verdict the merged file policy layers give a borrowed wire secret
    /// request, or `None` when undecided. Denies win over allows.
    pub(crate) fn secret_verdict_wire(
        &self,
        request: &WireSecretRequest<'_>,
        ctx: &ResolvedRequestContext,
    ) -> Option<Verdict> {
        let merged = self.merged_for(ctx);
        let attributed_package = ctx.package.is_some();
        if merged.custody_failed
            || merged
                .secrets
                .deny
                .iter()
                .any(|r| r.target.validate().is_ok() && r.matches_wire(request, attributed_package))
        {
            return Some(Verdict::denied(VerdictSource::policy()));
        }
        merged
            .secrets
            .allow
            .iter()
            .find(|r| {
                r.target.validate_for_allow().is_ok() && r.matches_wire(request, attributed_package)
            })
            .map(|r| super::evaluator::policy_allow_verdict(r.comment.as_ref()))
    }

    /// Check a D-Bus target against declarative rules, then route unknown
    /// capabilities through the typed approval path.
    pub async fn check_dbus(
        &self,
        target: WireDbusTarget<'_>,
        ctx: ResolvedRequestContext,
    ) -> DbusCheckReply {
        if let Some(verdict) = self.dbus_decided_verdict_wire(&target, &ctx).await {
            return DbusCheckReply::from_verdict(verdict);
        }
        if ctx.ids.pid().is_none() {
            return DbusCheckReply::blocked(
                "agent-sandbox: cannot identify sandbox process for D-Bus approval",
            );
        }
        if !self.args.interactive_approval {
            return DbusCheckReply::denied(VerdictSource::Blocked);
        }
        let target = target.into_owned();
        let cached = self
            .cached_verdict_for(&VerdictKey::dbus(&ctx, &target))
            .await;
        if let Some(verdict) = cached {
            return DbusCheckReply::from_verdict(verdict);
        }
        let prompt = PendingKind::Dbus { target };
        match self.prompt_verdict(prompt, ctx).await {
            PromptOutcome::Verdict(s) => DbusCheckReply::from_verdict(s.verdict),
            PromptOutcome::Blocked(msg) => DbusCheckReply::blocked(msg),
        }
    }

    /// Evaluate a resource access request, returning an immediate verdict
    /// when declarative rules or the verdict cache decide it, otherwise
    /// routing it through interactive approval.
    pub async fn check_resource(
        &self,
        kind: ResourceKind,
        path: Cow<'_, Path>,
        access: ResourceAccess,
        ctx: ResolvedRequestContext,
    ) -> ResourceCheckReply {
        if let Some(verdict) = self.resource_allow_source(kind, &path, access, &ctx).await {
            return ResourceCheckReply::from_verdict(verdict);
        }
        if !self.args.interactive_approval {
            return ResourceCheckReply::denied(VerdictSource::Blocked);
        }
        let path = path.into_owned();
        let cached = self
            .cached_verdict_for(&VerdictKey::resource(&ctx, kind, &path, access))
            .await;
        if let Some(verdict) = cached {
            return ResourceCheckReply::from_verdict(verdict);
        }
        let prompt = PendingKind::Resource { kind, path, access };
        match self.prompt_verdict(prompt, ctx).await {
            PromptOutcome::Verdict(s) => ResourceCheckReply::from_verdict(s.verdict),
            PromptOutcome::Blocked(msg) => ResourceCheckReply::blocked(msg),
        }
    }

    /// Evaluate a runtime Secret Service request against merged policy layers
    /// and session buckets, then route undecided requests through interactive
    /// approval.
    pub async fn check_secret(
        &self,
        request: WireSecretRequest<'_>,
        ctx: ResolvedRequestContext,
    ) -> SecretCheckReply {
        if let Some(verdict) = self.secret_decided_verdict_wire(&request, &ctx).await {
            return SecretCheckReply::from_verdict(verdict);
        }
        if !self.args.interactive_approval {
            return SecretCheckReply::blocked("agent-sandbox: secret access not allowed by policy");
        }
        if ctx.ids.pid().is_none() {
            return SecretCheckReply::blocked(
                "agent-sandbox: cannot identify sandbox process for secret approval",
            );
        }
        let request = request.into_owned();
        let cached = self
            .cached_verdict_for(&VerdictKey::secret(&ctx, &request))
            .await;
        if let Some(verdict) = cached {
            return SecretCheckReply::from_verdict(verdict);
        }
        let prompt = PendingKind::Secret { request };
        match self.prompt_verdict(prompt, ctx).await {
            PromptOutcome::Verdict(s) => SecretCheckReply::from_verdict(s.verdict),
            PromptOutcome::Blocked(msg) => SecretCheckReply::blocked(msg),
        }
    }
}
