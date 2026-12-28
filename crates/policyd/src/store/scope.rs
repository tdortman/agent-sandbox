//! Policy store: unified scope ladder and per-capability scope application.
//!
//! Every capability scope decision resolves a [`ScopeTarget`], applies the
//! in-memory arm under the state lock (session bucket or capability-specific
//! once/invalidation hook), runs the persistent rule writer for persistent
//! arms, and bumps `decision_generation`.

use std::{
    borrow::Cow,
    hash::Hash,
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

use agent_sandbox_core::{
    ApprovalScope, ApprovalTarget, DbusTarget, FileAccess, FilesystemRuleKey, HttpContextKey,
    HttpMethod, HttpMethodMatcher, HttpRequest, HttpRuleTarget, NetworkRuleKey,
    ResolvedRequestContext, ResourceAccess, ResourceKind, ResourceRuleKey, RpcReply, SandboxPaths,
    ScopeActionReply, ScopeContext, ScopeTarget, SecretTarget, VerdictSource, expand_policy_path,
};

use super::{
    ContextKey, DecisionContext, ScopeAudit,
    decisions::DecisionAction,
    http::target_for_request,
    pending::{Decided, Decision},
    state::{SessionBuckets, SessionState},
    types::{HttpPending, HttpPendingKey, HttpScopeKey, Pending, PendingRequest, PolicyStore},
};
use crate::{error::PolicydError, wire::ScopeWire};

/// Capability-specific in-memory work around the ladder's session arm.
pub(super) enum ScopeHook<'a> {
    None,
    Network {
        store: &'a PolicyStore,
        key: &'a NetworkRuleKey,
        context: &'a DecisionContext<'a>,
    },
    Http {
        target: &'a HttpRuleTarget,
        context: &'a HttpContextKey,
        package: Option<&'a str>,
    },
}

/// Optional project-scope log lines emitted after a persistent write.
pub(super) struct ProjectLogs<'a> {
    pub(super) project: Option<&'a str>,
    pub(super) package: Option<&'a str>,
}

impl ProjectLogs<'_> {
    pub(super) const NONE: Self = Self {
        project: None,
        package: None,
    };
}

/// Why a ladder run stopped early.
pub(super) enum ScopeApplyError {
    Resolve(Box<RpcReply>),
    Memory(PolicydError),
    Persist(PolicydError),
}

impl From<ScopeApplyError> for RpcReply {
    fn from(err: ScopeApplyError) -> Self {
        match err {
            ScopeApplyError::Resolve(reply) => *reply,
            ScopeApplyError::Memory(err) | ScopeApplyError::Persist(err) => err.into(),
        }
    }
}

fn target_methods(target: &HttpRuleTarget) -> Result<&[HttpMethod], PolicydError> {
    match &target.method {
        HttpMethodMatcher::Exact(method) => Ok(std::slice::from_ref(method)),
        HttpMethodMatcher::AnyOf(methods) if !methods.is_empty() => Ok(methods),
        HttpMethodMatcher::AnyOf(_) | HttpMethodMatcher::All => {
            Err(PolicydError::InvalidDecisionTarget)
        }
    }
}

fn build_once_keys(
    target: &HttpRuleTarget,
    context: &HttpContextKey,
    package: Option<&str>,
) -> Result<Vec<HttpPendingKey<'static>>, PolicydError> {
    Ok(target_methods(target)?
        .iter()
        .map(|method| {
            HttpPendingKey {
                request: Cow::Owned(HttpRequest {
                    method: method.clone(),
                    url: target.url.clone(),
                    session: None,
                }),
                cwd: context.cwd.as_deref().map(Cow::Borrowed),
                home: context.home.as_deref().map(Cow::Borrowed),
                project_root: context.project_root.as_deref().map(Cow::Borrowed),
                sandbox_session_id: context.sandbox_session_id.as_deref().map(Cow::Borrowed),
                package: package.map(Cow::Borrowed),
            }
            .into_owned()
        })
        .collect())
}

const fn http_verdict_source(allowed: bool, scope: ApprovalScope) -> VerdictSource {
    if allowed {
        VerdictSource::Scope(scope)
    } else {
        VerdictSource::User
    }
}

const fn detail_audit(detail: &str) -> ScopeAudit<'_> {
    ScopeAudit {
        host: None,
        port: None,
        detail,
    }
}

macro_rules! project_logs {
    () => {
        ProjectLogs::NONE
    };
    ($k:literal) => {
        ProjectLogs {
            project: Some(concat!("project ", $k, "policy saved")),
            package: Some(concat!("project package ", $k, "policy saved")),
        }
    };
}

macro_rules! scope_method {
    ($fn_name:ident($($arg:ident: $ty:ty),+)
     setup($self:ident, $scope:ident, $wire:ident, $action:ident, $label:ident, $allow:ident) { $($prep:tt)* } => {
         key: $key:expr, bucket: $bucket:path, hook: $hook:expr,
         logs: $logs:expr, audit: $audit:expr, exact: $exact:expr,
         persist: |$p:ident, $h:ident| $persist:expr,
         ok: |$out:ident| $ok:expr $(,)?
     }) => {
        pub(crate) async fn $fn_name(
            &$self, $($arg: $ty,)+ $scope: ApprovalScope, $wire: &ScopeWire, $action: DecisionAction,
        ) -> RpcReply {
            let $label = $wire.comment.as_deref().unwrap_or_else(|| $scope.as_str());
            let $allow = $action == DecisionAction::Approve;
            $($prep)*
            let run = ScopeRun {
                action: $action, key: $key, bucket: $bucket, hook: $hook,
                scope: $scope, wire: $wire, logs: $logs,
            };
            match $self.apply_standard_scope(run, $audit, $exact, |$p, $h| $persist).await {
                Ok($out) => RpcReply::ScopeAction($ok),
                Err(reply) => *reply,
            }
        }
    };
}

/// Inputs for one scope decision run through
/// [`PolicyStore::apply_scope_ladder`].
pub(super) struct ScopeRun<'a, K> {
    pub(super) action: DecisionAction,
    pub(super) key: &'a K,
    pub(super) bucket: fn(&mut SessionState) -> SessionBuckets<'_, K>,
    pub(super) hook: ScopeHook<'a>,
    pub(super) scope: ApprovalScope,
    pub(super) wire: &'a ScopeWire,
    pub(super) logs: ProjectLogs<'a>,
}

impl PolicyStore {
    scope_method!(apply_network_scope(host: String, port: u16)
    setup(self, scope, wire, action, label, allow) {
        let (ctx, key) = (DecisionContext::from(wire), NetworkRuleKey::new(&host, port));
    } => {
        key: &key, bucket: SessionState::network_buckets,
        hook: ScopeHook::Network { store: self, key: &key, context: &ctx },
        logs: project_logs!(""),
        audit: ScopeAudit { host: Some(&host), port: Some(port), detail: scope.as_str() },
        exact: false,
        persist: |p, h| Self::persist_network_rule(p, &host, port, label, allow, h, wire.owner_uid),
        ok: |p| ScopeActionReply::ok_network(host, port, scope, p),
    });

    scope_method!(apply_filesystem_scope(path: PathBuf, access: FileAccess)
    setup(self, scope, wire, action, label, allow) {
        let key = FilesystemRuleKey::new(expand_policy_path(&path, wire.paths.home(), wire.paths.project_root()), access);
        let detail = format!("path={} access={access:?} scope={}", path.display(), scope.as_str());
    } => {
        key: &key, bucket: SessionState::filesystem_buckets, hook: ScopeHook::None,
        logs: project_logs!("filesystem "), audit: detail_audit(&detail), exact: false,
        persist: |p, h| Self::persist_filesystem_rule(p, &path, access, label, allow, h, wire.owner_uid),
        ok: |p| ScopeActionReply::ok_filesystem(path, access, scope, p),
    });

    scope_method!(apply_resource_scope(kind: ResourceKind, path: PathBuf, access: ResourceAccess)
    setup(self, scope, wire, action, label, allow) {
        let key = ResourceRuleKey::new(kind, &path, access);
        let detail = format!("kind={kind:?} path={} access={access:?} scope={}", path.display(), scope.as_str());
    } => {
        key: &key, bucket: SessionState::resource_buckets, hook: ScopeHook::None,
        logs: project_logs!("resource "), audit: detail_audit(&detail), exact: false,
        persist: |p, h| Self::persist_resource_rule(p, kind, &path, access, label, allow, h, wire.owner_uid),
        ok: |p| ScopeActionReply::ok_resource(kind, path, access, scope, p),
    });

    scope_method!(apply_sudo_scope(argv: Vec<String>, requester: Option<u32>)
    setup(self, scope, wire, action, label, allow) {
        let detail = format!("argv={argv:?} scope={}", scope.as_str());
    } => {
        key: &argv, bucket: SessionState::sudo_buckets, hook: ScopeHook::None,
        logs: project_logs!("sudo "), audit: detail_audit(&detail), exact: false,
        persist: |p, h| {
            Self::persist_sudo_rule(p, &argv, label, allow, h, wire.owner_uid)?;
            self.record_sudo_confirmation(scope, wire, requester, &argv, allow)
        },
        ok: |p| ScopeActionReply::ok_sudo(argv, scope, p),
    });

    scope_method!(apply_dbus_scope(target: DbusTarget)
    setup(self, scope, wire, action, label, allow) {
        let detail = format!("D-Bus target={target:?} scope={label}");
    } => {
        key: &target, bucket: SessionState::dbus_buckets, hook: ScopeHook::None,
        logs: project_logs!(), audit: detail_audit(&detail), exact: true,
        persist: |p, h| Self::persist_dbus_rule(p, &target, label, allow, h, wire.owner_uid),
        ok: |p| ScopeActionReply::ok_dbus(target, scope, p),
    });

    scope_method!(apply_secret_scope(target: SecretTarget)
    setup(self, scope, wire, action, label, allow) {
        let detail = format!("secret target={target:?} scope={label}");
    } => {
        key: &target, bucket: SessionState::secret_buckets, hook: ScopeHook::None,
        logs: project_logs!("secret "), audit: detail_audit(&detail), exact: true,
        persist: |p, h| Self::persist_secret_rule(p, &target, label, allow, h, wire.owner_uid),
        ok: |p| ScopeActionReply::ok_secret(target, scope, p),
    });

    /// Run the full scope ladder for one capability decision, returning the
    /// policy file written by a persistent arm, if any.
    pub(super) async fn apply_scope_ladder<K: Clone + Eq + Hash + Sync>(
        &self,
        run: ScopeRun<'_, K>,
        persist: &mut impl FnMut(&Path, Option<&Path>) -> io::Result<()>,
    ) -> Result<Option<PathBuf>, ScopeApplyError> {
        let home = run.wire.paths.home();
        let target = self
            .resolve_scope_target(
                run.scope,
                run.wire.session_id.as_deref(),
                home,
                run.wire.paths.project_root(),
                run.wire.package.as_deref(),
            )
            .await
            .map_err(ScopeApplyError::Resolve)?;

        {
            let mut inner = self.inner.lock().await;
            match &run.hook {
                ScopeHook::None => {}
                ScopeHook::Network { store, .. } => {
                    if matches!(target, ScopeTarget::Ephemeral | ScopeTarget::Session { .. }) {
                        store
                            .revoke_network_grants()
                            .map_err(|e| ScopeApplyError::Memory(e.into()))?;
                    }
                }
                ScopeHook::Http { .. } => Self::clear_http_verdict_cache_locked(&mut inner),
            }

            match &target {
                ScopeTarget::Ephemeral => match &run.hook {
                    ScopeHook::None => {}
                    ScopeHook::Network { key, context, .. } => {
                        if run.action == DecisionAction::Approve {
                            inner.session.once_allow.insert(ContextKey {
                                context: (*context).clone().into_owned(),
                                key: (*key).clone(),
                            });
                        }
                    }
                    ScopeHook::Http {
                        target,
                        context,
                        package,
                    } => {
                        let session = &mut inner.session;
                        for key in build_once_keys(target, context, *package)
                            .map_err(ScopeApplyError::Memory)?
                        {
                            let (add, rm) = if run.action == DecisionAction::Approve {
                                (&mut session.http_once_allow, &mut session.http_once_deny)
                            } else {
                                (&mut session.http_once_deny, &mut session.http_once_allow)
                            };
                            rm.remove(&key);
                            add.insert(key);
                        }
                    }
                },
                ScopeTarget::Session { session_id } => {
                    (run.bucket)(&mut inner.session).apply(run.action, session_id, run.key);
                }
                ScopeTarget::Global { .. }
                | ScopeTarget::GlobalPackage { .. }
                | ScopeTarget::Project { .. }
                | ScopeTarget::ProjectPackage { .. } => {}
            }
        }

        let project_scope = matches!(target, ScopeTarget::Project { .. });
        let policy_path = match target {
            ScopeTarget::Ephemeral | ScopeTarget::Session { .. } => None,
            ScopeTarget::Global { policy_path, home }
            | ScopeTarget::GlobalPackage {
                policy_path, home, ..
            } => {
                persist(&policy_path, Some(home.as_path()))
                    .map_err(|e| ScopeApplyError::Persist(e.into()))?;
                Some(policy_path)
            }
            ScopeTarget::Project { policy_path, .. }
            | ScopeTarget::ProjectPackage { policy_path, .. } => {
                let package = run.wire.package.as_deref().filter(|_| !project_scope);
                let becomes_known = self
                    .project_save(
                        run.wire,
                        package,
                        &policy_path,
                        run.action == DecisionAction::Approve,
                    )
                    .map_err(|e| ScopeApplyError::Persist(e.into()))?;
                persist(&policy_path, home).map_err(|e| ScopeApplyError::Persist(e.into()))?;
                if let Some(key) = becomes_known {
                    self.record_saved_layer(&key)
                        .map_err(|e| ScopeApplyError::Persist(e.into()))?;
                }
                let log = if project_scope {
                    run.logs.project
                } else {
                    run.logs.package
                };
                if let Some(log) = log {
                    tracing::info!(path = ?policy_path, "{log}");
                }
                Some(policy_path)
            }
        };

        self.decision_generation.bump();
        Ok(policy_path)
    }

    /// Resolve the scope target for one request against the active sessions.
    ///
    /// # Errors
    /// Returns the RPC reply describing why the scope is invalid.
    pub async fn resolve_scope_target(
        &self,
        scope: ApprovalScope,
        session_id: Option<&str>,
        home: Option<&Path>,
        project_root: Option<&Path>,
        package: Option<&str>,
    ) -> Result<ScopeTarget, Box<RpcReply>> {
        let active = self.active_session_ids().await;
        ScopeTarget::resolve(&ScopeContext {
            scope,
            session_id,
            home: home.and_then(Path::to_str),
            project_root: project_root.and_then(Path::to_str),
            package,
            active_session_ids: &active,
        })
        .map_err(|err| Box::new(RpcReply::from(err)))
    }

    /// Shared implementation for standard capability scopes: run the ladder,
    /// audit/export, and return the policy path. When `exact_path` is true,
    /// returns that exact path; otherwise reports the project policy display
    /// path for project-scoped decisions.
    async fn apply_standard_scope<K: Clone + Eq + Hash + Sync>(
        &self,
        run: ScopeRun<'_, K>,
        audit: ScopeAudit<'_>,
        exact_path: bool,
        mut persist: impl FnMut(&Path, Option<&Path>) -> io::Result<()>,
    ) -> Result<Option<PathBuf>, Box<RpcReply>> {
        let (action, scope, wire) = (run.action, run.scope, run.wire);
        let written = self
            .apply_scope_ladder(run, &mut persist)
            .await
            .map_err(|err| Box::new(RpcReply::from(err)))?;
        self.record_scope_applied(&wire.paths, action, audit);
        Ok(if exact_path {
            written
        } else {
            (scope == ApprovalScope::Project)
                .then(|| wire.paths.project_root())
                .flatten()
                .and_then(Self::project_policy_path_display)
                .map(PathBuf::from)
        })
    }

    /// Apply an HTTP approval requested by the host/UI without a pending ID.
    ///
    /// # Errors
    /// Returns [`PolicydError`] when the scope or target is invalid or
    /// persistence fails.
    pub async fn approve_http(
        &self,
        target: HttpRuleTarget,
        scope: ApprovalScope,
        session_id: Option<String>,
        ctx: ResolvedRequestContext,
    ) -> Result<ScopeActionReply, PolicydError> {
        let wire = ScopeWire::from_resolved(ctx, session_id);
        self.apply_http_scope(target, scope, wire, true).await
    }

    /// Apply an HTTP scope rule made for the request context of `wire`.
    async fn apply_http_scope(
        &self,
        target: HttpRuleTarget,
        scope: ApprovalScope,
        wire: ScopeWire,
        allowed: bool,
    ) -> Result<ScopeActionReply, PolicydError> {
        if scope == ApprovalScope::Once && matches!(target.method, HttpMethodMatcher::All) {
            return Err(PolicydError::InvalidDecisionTarget);
        }
        let package = wire.package.as_deref();
        let scope_key = HttpScopeKey {
            target,
            context: HttpContextKey {
                cwd: wire.paths.cwd_path(),
                home: wire.paths.home_path(),
                project_root: wire.paths.project_root_path(),
                sandbox_session_id: wire.sandbox_session_id.clone(),
            },
        };
        let HttpScopeKey { target, context } = &scope_key;
        let action = if allowed {
            DecisionAction::Approve
        } else {
            DecisionAction::Deny
        };
        let label = wire.comment.as_deref().unwrap_or_else(|| scope.as_str());
        let mut persist = |p: &Path, h: Option<&Path>| {
            Self::persist_http_rule(p, target, label, allowed, h, wire.owner_uid)
        };
        let run = ScopeRun {
            action,
            key: &scope_key,
            bucket: SessionState::http_buckets,
            hook: ScopeHook::Http {
                target,
                context,
                package,
            },
            scope,
            wire: &wire,
            logs: ProjectLogs::NONE,
        };
        let scope_path =
            self.apply_scope_ladder(run, &mut persist)
                .await
                .map_err(|err| match err {
                    ScopeApplyError::Resolve(reply) => {
                        PolicydError::Proxy(format!("invalid HTTP scope: {reply:?}").into())
                    }
                    ScopeApplyError::Memory(err) | ScopeApplyError::Persist(err) => err,
                })?;

        if scope_path.is_some() {
            Self::clear_http_verdict_cache_locked(&mut *self.inner.lock().await);
        }

        let pending_ids: Vec<_> = self
            .inner
            .lock()
            .await
            .pending
            .pending
            .values()
            .filter_map(|p| match &p.request {
                PendingRequest::Http(v)
                    if v.context == *context
                        && v.package.as_deref() == package
                        && target.matches(&v.request) =>
                {
                    Some(v.pending_id)
                }
                _ => None,
            })
            .collect();

        let once = scope == ApprovalScope::Once;
        let once_keys = once
            .then(|| build_once_keys(target, context, package))
            .transpose()?
            .unwrap_or_default();

        for pending_id in pending_ids {
            if self
                .finish_http(
                    pending_id,
                    allowed,
                    http_verdict_source(allowed, scope),
                    once,
                )
                .await
                && once
            {
                let mut inner = self.inner.lock().await;
                for key in once_keys {
                    inner.session.http_once_allow.remove(&key);
                    inner.session.http_once_deny.remove(&key);
                }
                drop(inner);
                self.decision_generation.bump();
                break;
            }
        }

        Ok(ScopeActionReply::ok_http(
            scope_key.target,
            scope,
            scope_path,
        ))
    }

    /// Apply a decision to a taken HTTP pending. A decision whose target does
    /// not fit the request leaves the pending unapplied.
    pub(super) async fn decide_http(
        &self,
        pending: &Arc<Pending>,
        http: &HttpPending,
        decision: Decision,
        named: Option<ApprovalTarget>,
    ) -> Decided {
        let allowed = decision.action == DecisionAction::Approve;
        let scope = decision.scope;
        let target = match http_decision_target(&http.request, scope, named) {
            Ok(target) => target,
            Err(err) => return Decided::PutBack(err.into()),
        };
        let context = &http.context;
        let wire = ScopeWire {
            paths: SandboxPaths::new(
                context.cwd.clone().unwrap_or_default(),
                context.home.clone().unwrap_or_default(),
                context.project_root.clone().unwrap_or_default(),
            ),
            session_id: decision.wire.session_id,
            owner_uid: decision.wire.owner_uid.filter(|&uid| uid > 0),
            sandbox_session_id: context.sandbox_session_id.clone(),
            comment: decision.wire.comment,
            package: http.package.clone().or(decision.wire.package),
        };

        let pending_id = http.pending_id;
        // Back on the board first, so the scope finds it with the others it
        // covers.
        self.put_back(Arc::clone(pending)).await;
        let reply = match self.apply_http_scope(target, scope, wire, allowed).await {
            Ok(reply) => reply,
            Err(err) => return Decided::Done(err.into()),
        };
        if scope == ApprovalScope::Once {
            self.finish_http(
                pending_id,
                allowed,
                http_verdict_source(allowed, scope),
                true,
            )
            .await;
        }
        Decided::Done(RpcReply::ScopeAction(reply))
    }
}

/// The rule target a decision on `request` applies to: the one it names, or
/// the exact request. A `once` decision always covers the exact request.
fn http_decision_target(
    request: &HttpRequest,
    scope: ApprovalScope,
    named: Option<ApprovalTarget>,
) -> Result<HttpRuleTarget, PolicydError> {
    match named {
        None => target_for_request(request),
        Some(ApprovalTarget::Http { target })
            if scope != ApprovalScope::Once && target.matches(request) =>
        {
            Ok(target)
        }
        Some(_) => Err(PolicydError::InvalidDecisionTarget),
    }
}
