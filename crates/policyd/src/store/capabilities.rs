//! Policy store: D-Bus, resource, and Secret Service checks and approvals.

use std::path::PathBuf;

use agent_sandbox_core::{
    DbusCheckReply, DbusTarget, ResolvedRequestContext, ResourceAccess, ResourceCheckReply,
    ResourceKind, SandboxPackageReply, SecretCheckReply, SecretRequest, Verdict, VerdictSource,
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
        SandboxPackageReply::ok(ctx.package)
    }

    /// Verdict the merged file policy layers give a runtime secret request, or
    /// `None` when undecided. Denies win over allows.
    pub(crate) fn secret_verdict(
        &self,
        request: &SecretRequest,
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
            .map(|r| super::evaluator::policy_allow_verdict(r.comment.as_deref()))
    }

    /// Check a D-Bus target against declarative rules, then route unknown
    /// capabilities through the typed approval path.
    pub async fn check_dbus(
        &self,
        target: DbusTarget,
        ctx: ResolvedRequestContext,
    ) -> DbusCheckReply {
        if let Some(verdict) = self.dbus_decided_verdict(&target, &ctx).await {
            return DbusCheckReply::from_verdict(verdict, target);
        }
        if ctx.ids.pid().is_none() {
            return DbusCheckReply::blocked(
                "agent-sandbox: cannot identify sandbox process for D-Bus approval",
                target,
            );
        }
        if !self.args.interactive_approval {
            return DbusCheckReply::denied(VerdictSource::Blocked, target);
        }
        let cached = self
            .cached_verdict_for(&VerdictKey::dbus(&ctx, &target))
            .await;
        if let Some(verdict) = cached {
            return DbusCheckReply::from_verdict(verdict, target);
        }
        // The queued prompt and this reply each own the target.
        let prompt = PendingKind::Dbus {
            target: target.clone(),
        };
        match self.prompt_verdict(prompt, ctx).await {
            PromptOutcome::Verdict(s) => DbusCheckReply::from_verdict(s.verdict, target),
            PromptOutcome::Blocked(msg) => DbusCheckReply::blocked(msg, target),
        }
    }

    /// Evaluate a resource access request, returning an immediate verdict
    /// when declarative rules or the verdict cache decide it, otherwise
    /// routing it through interactive approval.
    pub async fn check_resource(
        &self,
        kind: ResourceKind,
        path: PathBuf,
        access: ResourceAccess,
        ctx: ResolvedRequestContext,
    ) -> ResourceCheckReply {
        if let Some(verdict) = self.resource_allow_source(kind, &path, access, &ctx).await {
            return ResourceCheckReply::from_verdict(verdict, kind, path, access);
        }
        if self.resource_policy_denied(kind, &path, access, &ctx).await {
            return ResourceCheckReply::denied(VerdictSource::policy(), kind, path, access);
        }
        if !self.args.interactive_approval {
            return ResourceCheckReply::denied(VerdictSource::Blocked, kind, path, access);
        }
        let cached = self
            .cached_verdict_for(&VerdictKey::resource(&ctx, kind, &path, access))
            .await;
        if let Some(verdict) = cached {
            return ResourceCheckReply::from_verdict(verdict, kind, path, access);
        }
        // The queued prompt and this reply each own the path.
        let prompt = PendingKind::Resource {
            kind,
            path: path.clone(),
            access,
        };
        match self.prompt_verdict(prompt, ctx).await {
            PromptOutcome::Verdict(s) => ResourceCheckReply::from_verdict(
                s.verdict,
                kind,
                s.target_path.unwrap_or(path),
                access,
            ),
            PromptOutcome::Blocked(msg) => ResourceCheckReply::blocked(msg, kind, path, access),
        }
    }

    /// Evaluate a runtime Secret Service request against merged policy layers
    /// and session buckets, then route undecided requests through interactive
    /// approval.
    pub async fn check_secret(
        &self,
        request: SecretRequest,
        ctx: ResolvedRequestContext,
    ) -> SecretCheckReply {
        if let Some(verdict) = self.secret_decided_verdict(&request, &ctx).await {
            return SecretCheckReply::from_verdict(verdict, request);
        }
        if !self.args.interactive_approval {
            return SecretCheckReply::blocked(
                "agent-sandbox: secret access not allowed by policy",
                request,
            );
        }
        if ctx.ids.pid().is_none() {
            return SecretCheckReply::blocked(
                "agent-sandbox: cannot identify sandbox process for secret approval",
                request,
            );
        }
        let cached = self
            .cached_verdict_for(&VerdictKey::secret(&ctx, &request))
            .await;
        if let Some(verdict) = cached {
            return SecretCheckReply::from_verdict(verdict, request);
        }
        // The queued prompt and this reply each own the request.
        let prompt = PendingKind::Secret {
            request: request.clone(),
        };
        match self.prompt_verdict(prompt, ctx).await {
            PromptOutcome::Verdict(s) => SecretCheckReply::from_verdict(s.verdict, request),
            PromptOutcome::Blocked(msg) => SecretCheckReply::blocked(msg, request),
        }
    }
}
