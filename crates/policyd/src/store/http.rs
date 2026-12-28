//! Typed HTTP policy evaluation, pending requests, and cancellation.

use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use agent_sandbox_core::{
    ApprovalScope, AttributionToken, HttpCheckReply, HttpContextKey, HttpHost, HttpHostRef,
    HttpMethodMatcher, HttpRequest, HttpRuleTarget, ParsedHttpRequestRef, PendingHttpId,
    ProxyRequestId, ProxySessionToken, ResolvedRequestContext, Verdict, VerdictSource,
    host_pattern_matches,
};
use tokio::sync::oneshot;

use super::{
    Asks,
    pending::{VerdictExit, cached_verdict, record_verdict, send_each},
    prompt_queue::PromptSlot,
    state::{PendingWaiter, ProxyCheckId, VerdictKey},
    types::{
        HttpPending, HttpPendingKey, HttpScopeKey, HttpWaiter, MAX_PENDING_APPROVALS,
        MAX_WAITERS_PER_PENDING, Pending, PendingRequest, PendingResult, PolicyDecisionState,
        PolicyStore,
    },
};
use crate::error::PolicydError;

const HTTP_VERDICT_CACHE_TTL: Duration = Duration::from_secs(30);

fn http_context(ctx: &ResolvedRequestContext) -> HttpContextKey {
    HttpContextKey {
        cwd: ctx.paths.cwd_path(),
        home: ctx.paths.home_path(),
        project_root: ctx.paths.project_root_path(),
        sandbox_session_id: ctx.sandbox_session_id.as_deref().map(str::to_owned),
    }
}

/// Who waits for one HTTP check's verdict.
struct HttpWaiterIds {
    proxy_session: ProxySessionToken,
    request_id: ProxyRequestId,
    attribution_token: AttributionToken,
}

/// Whether `held` is the context a request of `ctx` is made in.
fn same_context(held: &HttpContextKey, ctx: &ResolvedRequestContext) -> bool {
    held.cwd.as_deref() == ctx.paths.cwd()
        && held.home.as_deref() == ctx.paths.home()
        && held.project_root.as_deref() == ctx.paths.project_root()
        && held.sandbox_session_id.as_deref() == ctx.sandbox_session_id.as_deref()
}

pub(super) fn target_for_request(request: &HttpRequest) -> Result<HttpRuleTarget, PolicydError> {
    HttpRuleTarget::new(
        HttpMethodMatcher::Exact(request.method.clone()),
        request.url.clone(),
    )
    .map_err(|_| PolicydError::InvalidDecisionTarget)
}

struct HttpPolicyVerdicts {
    deny: Option<Verdict>,
    allow: Option<Verdict>,
}

impl HttpPolicyVerdicts {
    const fn denied() -> Self {
        Self {
            deny: Some(Verdict::denied(VerdictSource::policy())),
            allow: None,
        }
    }
}

fn matching_http_source(
    rules: &[super::context::CompiledHttpRule],
    request: &HttpRequest,
) -> Option<VerdictSource> {
    let displayed = std::cell::LazyCell::new(|| request.url.to_string());
    rules.iter().find_map(|rule| {
        let target = &rule.target;
        let matched = target.method.matches(&request.method)
            && if target.url.has_pattern() {
                target.url.matches_with_display(&request.url, &displayed)
            } else {
                target.url.covers(&request.url)
            };
        matched.then(|| {
            rule.comment
                .as_ref()
                .map_or_else(VerdictSource::policy, |c| {
                    VerdictSource::policy_with_comment(Arc::clone(c))
                })
        })
    })
}

fn matching_http_source_ref(
    rules: &[super::context::CompiledHttpRule],
    request: &ParsedHttpRequestRef<'_>,
) -> Option<VerdictSource> {
    rules.iter().find_map(|rule| {
        rule.target.matches_ref(request).then(|| {
            rule.comment
                .as_ref()
                .map_or_else(VerdictSource::policy, |c| {
                    VerdictSource::policy_with_comment(Arc::clone(c))
                })
        })
    })
}

impl PolicyStore {
    fn http_policy_verdicts_ref(
        &self,
        request: &ParsedHttpRequestRef<'_>,
        ctx: &ResolvedRequestContext,
    ) -> HttpPolicyVerdicts {
        let entry = self.merged_entry_for_worker(ctx);
        let merged = &entry.merged;
        if merged.custody_failed {
            return HttpPolicyVerdicts::denied();
        }
        let port = request.port.get();
        let denied = match &request.host {
            HttpHostRef::Ip(ip) => merged.network.direct.deny.iter().any(|rule| {
                rule.port == port && agent_sandbox_core::host_pattern_matches_ip(&rule.host, *ip)
            }),
            HttpHostRef::Dns(h) => merged
                .network
                .direct
                .deny
                .iter()
                .any(|rule| rule.port == port && host_pattern_matches(&rule.host, h)),
        };
        if denied {
            return HttpPolicyVerdicts::denied();
        }
        HttpPolicyVerdicts {
            deny: matching_http_source_ref(&entry.http_deny, request).map(Verdict::denied),
            allow: matching_http_source_ref(&entry.http_allow, request).map(Verdict::allowed),
        }
    }

    pub(super) async fn evaluate_http_ref(
        &self,
        request: &ParsedHttpRequestRef<'_>,
        ctx: &ResolvedRequestContext,
    ) -> Option<Verdict> {
        let verdicts = self.http_policy_verdicts_ref(request, ctx);
        if verdicts.deny.is_some() {
            return verdicts.deny;
        }
        let mut guard = self.inner.lock().await;
        let inner = &mut *guard;
        let session_ids =
            Self::deciding_ui_session_ids(&inner.ui_clients, &inner.ui_context_by_session, ctx);
        let has_session = |buckets: &HashMap<String, HashSet<HttpScopeKey>>| {
            session_ids.clone().any(|id| {
                buckets.get(id).is_some_and(|rules| {
                    rules
                        .iter()
                        .any(|e| same_context(&e.context, ctx) && e.target.matches_ref(request))
                })
            })
        };
        if has_session(&inner.session.http_session_deny) {
            return Some(Verdict::denied(VerdictSource::User));
        }
        let needs_key = !inner.session.http_once_deny.is_empty()
            || !inner.session.http_once_allow.is_empty()
            || !inner.verdict_cache.is_empty();
        let owned_req;
        let mut cached = None;
        if needs_key {
            owned_req = request.clone().into_owned();
            let key = HttpPendingKey::new(&owned_req, ctx);
            let consume = |grants: &mut HashSet<HttpPendingKey<'static>>| {
                let found = grants.contains(&key);
                if found {
                    grants.retain(|held| *held != key);
                }
                found
            };
            if consume(&mut inner.session.http_once_deny) {
                self.decision_generation.bump();
                return Some(Verdict::denied(VerdictSource::User));
            }
            if consume(&mut inner.session.http_once_allow) {
                self.decision_generation.bump();
                return Some(Verdict::allowed(VerdictSource::Scope(ApprovalScope::Once)));
            }
            if has_session(&inner.session.http_session_allow) {
                return Some(Verdict::allowed(VerdictSource::Scope(
                    ApprovalScope::Session,
                )));
            }
            cached = cached_verdict(
                &inner.verdict_cache,
                &VerdictKey::Http(key),
                HTTP_VERDICT_CACHE_TTL,
            );
        } else if has_session(&inner.session.http_session_allow) {
            return Some(Verdict::allowed(VerdictSource::Scope(
                ApprovalScope::Session,
            )));
        }
        drop(session_ids);
        drop(guard);
        cached.or(verdicts.allow)
    }

    fn http_policy_verdicts(
        &self,
        request: &HttpRequest,
        ctx: &ResolvedRequestContext,
    ) -> HttpPolicyVerdicts {
        let entry = self.merged_entry_for_worker(ctx);
        let merged = &entry.merged;
        if merged.custody_failed {
            return HttpPolicyVerdicts::denied();
        }
        let authority = &request.url.authority;
        let port = authority.port().get();
        let denied = match authority.host() {
            HttpHost::Ip(ip) => merged.network.direct.deny.iter().any(|rule| {
                rule.port == port && agent_sandbox_core::host_pattern_matches_ip(&rule.host, *ip)
            }),
            HttpHost::Dns(h) => merged
                .network
                .direct
                .deny
                .iter()
                .any(|rule| rule.port == port && host_pattern_matches(&rule.host, h)),
        };
        if denied {
            return HttpPolicyVerdicts::denied();
        }
        HttpPolicyVerdicts {
            deny: matching_http_source(&entry.http_deny, request).map(Verdict::denied),
            allow: matching_http_source(&entry.http_allow, request).map(Verdict::allowed),
        }
    }

    pub(super) async fn evaluate_http(
        &self,
        request: &HttpRequest,
        ctx: &ResolvedRequestContext,
    ) -> Option<Verdict> {
        let verdicts = self.http_policy_verdicts(request, ctx);
        if verdicts.deny.is_some() {
            return verdicts.deny;
        }
        let key = HttpPendingKey::new(request, ctx);
        let mut guard = self.inner.lock().await;
        let inner = &mut *guard;
        let session_ids =
            Self::deciding_ui_session_ids(&inner.ui_clients, &inner.ui_context_by_session, ctx);
        let has_session = |buckets: &HashMap<String, HashSet<HttpScopeKey>>| {
            session_ids.clone().any(|id| {
                buckets.get(id).is_some_and(|rules| {
                    rules
                        .iter()
                        .any(|e| same_context(&e.context, ctx) && e.target.matches(request))
                })
            })
        };
        if has_session(&inner.session.http_session_deny) {
            return Some(Verdict::denied(VerdictSource::User));
        }
        // A `once` grant is spent by the request it names.
        let consume = |grants: &mut HashSet<HttpPendingKey<'static>>| {
            let found = grants.contains(&key);
            if found {
                grants.retain(|held| *held != key);
            }
            found
        };
        if consume(&mut inner.session.http_once_deny) {
            self.decision_generation.bump();
            return Some(Verdict::denied(VerdictSource::User));
        }
        if consume(&mut inner.session.http_once_allow) {
            self.decision_generation.bump();
            return Some(Verdict::allowed(VerdictSource::Scope(ApprovalScope::Once)));
        }
        if has_session(&inner.session.http_session_allow) {
            return Some(Verdict::allowed(VerdictSource::Scope(
                ApprovalScope::Session,
            )));
        }
        let cached = cached_verdict(
            &inner.verdict_cache,
            &VerdictKey::Http(key),
            HTTP_VERDICT_CACHE_TTL,
        );
        drop(session_ids);
        drop(guard);
        cached.or(verdicts.allow)
    }

    /// Evaluate one decoded HTTP request and wait for a typed policy verdict.
    ///
    /// # Errors
    /// Returns [`PolicydError`] when the request cannot be registered or the
    /// proxy session is invalid.
    pub async fn request_http_approval(
        &self,
        proxy_session: ProxySessionToken,
        request_id: ProxyRequestId,
        attribution_token: AttributionToken,
        request: HttpRequest,
        ctx: &ResolvedRequestContext,
    ) -> Result<HttpCheckReply, PolicydError> {
        if let Some(verdict) = self.evaluate_http(&request, ctx).await {
            return Ok(HttpCheckReply::from_verdict(verdict));
        }
        if !self.args.interactive_approval {
            return Ok(HttpCheckReply::blocked(
                "agent-sandbox: HTTP approval is disabled",
            ));
        }
        if ctx.ids.pid().is_none() {
            return Ok(HttpCheckReply::blocked(
                "agent-sandbox: cannot identify sandbox process for HTTP approval",
            ));
        }
        self.request_http_approval_after_eval(
            proxy_session,
            request_id,
            attribution_token,
            request,
            ctx,
        )
        .await
    }

    pub(super) async fn request_http_approval_after_eval(
        &self,
        proxy_session: ProxySessionToken,
        request_id: ProxyRequestId,
        attribution_token: AttributionToken,
        request: HttpRequest,
        ctx: &ResolvedRequestContext,
    ) -> Result<HttpCheckReply, PolicydError> {
        if ctx.paths.project_root().is_some() {
            self.ask_project_files(ctx, Asks::Any).await;
            if let Some(verdict) = self.evaluate_http(&request, ctx).await {
                return Ok(HttpCheckReply::from_verdict(verdict));
            }
        }
        let guard = match self.acquire_prompt_guard(ctx, "HTTP").await {
            Ok(guard) => guard,
            Err(message) => return Ok(HttpCheckReply::blocked(message)),
        };
        let pending = self
            .dedup_or_create_http(
                HttpWaiterIds {
                    proxy_session,
                    request_id,
                    attribution_token,
                },
                request,
                ctx,
                &guard.slot,
            )
            .await?;
        let mut id_buf = agent_sandbox_core::StackBuf::<40>::new();
        {
            use std::fmt::Write as _;
            let _ = write!(&mut id_buf, "{}", pending.id);
        }
        let pending_id_str = id_buf.as_str().unwrap_or("");
        if pending.is_new {
            let queued = self
                .inner
                .lock()
                .await
                .pending
                .pending
                .get(pending_id_str)
                .filter(|p| matches!(p.request, PendingRequest::Http(_)))
                .map(Arc::clone);
            let Some(queued) = queued else {
                return Ok(HttpCheckReply::blocked(
                    "agent-sandbox: HTTP pending request disappeared",
                ));
            };
            self.announce(&queued, ctx).await;
        }
        let reply = match self.wait_for_verdict(ctx, pending_id_str, pending.rx).await {
            Ok(reply) => reply,
            Err(VerdictExit::NoUi) => {
                self.remove_http_waiter(proxy_session, request_id).await;
                HttpCheckReply::blocked("agent-sandbox: no policy UI registered")
            }
            Err(VerdictExit::ChannelClosed) => {
                HttpCheckReply::blocked("agent-sandbox: HTTP approval waiter closed")
            }
            Err(VerdictExit::Timeout) => {
                self.remove_http_waiter(proxy_session, request_id).await;
                HttpCheckReply::blocked("agent-sandbox: HTTP approval timed out")
            }
        };
        guard.release().await;
        Ok(reply)
    }

    async fn dedup_or_create_http(
        &self,
        ids: HttpWaiterIds,
        request: HttpRequest,
        ctx: &ResolvedRequestContext,
        slot: &PromptSlot,
    ) -> Result<PendingResult<PendingHttpId, HttpCheckReply>, PolicydError> {
        let (tx, rx) = oneshot::channel();
        let mut inner = self.inner.lock().await;
        let check_id = ProxyCheckId {
            session: ids.proxy_session,
            request: ids.request_id,
        };
        let board = &mut inner.pending;
        if board.http_waiters.contains_key(&check_id) {
            return Err(PolicydError::Proxy(
                "duplicate in-flight HTTP request ID".into(),
            ));
        }
        let existing = board.pending.values().find_map(|p| match &p.request {
            PendingRequest::Http(v)
                if v.request == request
                    && same_context(&v.context, ctx)
                    && v.package.as_deref() == ctx.package.as_deref() =>
            {
                Some(v.pending_id)
            }
            _ => None,
        });
        let pending_id = existing.unwrap_or_else(PendingHttpId::new);
        let mut id_buf = agent_sandbox_core::StackBuf::<40>::new();
        {
            use std::fmt::Write as _;
            let _ = write!(&mut id_buf, "{pending_id}");
        }
        let id_str = id_buf.as_str().unwrap_or("");
        if existing.is_some() {
            if board.waiters.get(id_str).map_or(0, Vec::len) >= MAX_WAITERS_PER_PENDING {
                return Err(PolicydError::Proxy(
                    "too many waiters for one HTTP approval".into(),
                ));
            }
        } else {
            if board.pending.len() >= MAX_PENDING_APPROVALS {
                return Err(PolicydError::Proxy("too many pending approvals".into()));
            }
            let created_at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0.0, |v| v.as_secs_f64());
            let pending = Pending::new_http(created_at, HttpPending {
                pending_id,
                request,
                context: http_context(ctx),
                package: ctx.package.as_deref().map(str::to_owned),
            });
            board.enqueue(Arc::new(pending), slot);
        }
        let waiters = if let Some(waiters) = board.waiters.get_mut(id_str) {
            waiters
        } else {
            board.waiters.entry(Arc::from(id_str)).or_default()
        };
        waiters.push(PendingWaiter::Http(HttpWaiter {
            request_id: ids.request_id,
            proxy_session: ids.proxy_session,
            attribution_token: ids.attribution_token,
            tx,
        }));
        board.http_waiters.insert(check_id, pending_id);
        drop(inner);
        Ok(PendingResult {
            id: pending_id,
            is_new: existing.is_none(),
            rx,
        })
    }

    /// Cancel exactly one HTTP waiter identified by its proxy session and
    /// request ID.
    ///
    /// # Errors
    /// Returns [`PolicydError`] when the proxy session is not active.
    pub async fn cancel_http_check(
        &self,
        proxy_session: &ProxySessionToken,
        request_id: ProxyRequestId,
    ) -> Result<(), PolicydError> {
        let tx = {
            let mut inner = self.inner.lock().await;
            if inner
                .proxy_session
                .as_ref()
                .is_none_or(|s| &s.token != proxy_session)
            {
                return Err(PolicydError::Proxy("proxy session is not active".into()));
            }
            let tx = Self::remove_http_waiter_locked(&mut inner, *proxy_session, request_id);
            drop(inner);
            tx
        };
        if let Some(tx) = tx {
            let _ = tx.send(HttpCheckReply::blocked(
                "agent-sandbox: HTTP check cancelled",
            ));
        }
        Ok(())
    }

    async fn remove_http_waiter(
        &self,
        proxy_session: ProxySessionToken,
        request_id: ProxyRequestId,
    ) {
        let tx = Self::remove_http_waiter_locked(
            &mut *self.inner.lock().await,
            proxy_session,
            request_id,
        );
        if let Some(tx) = tx {
            let _ = tx.send(HttpCheckReply::blocked(
                "agent-sandbox: HTTP check cancelled",
            ));
        }
    }

    fn remove_http_waiter_locked(
        inner: &mut PolicyDecisionState,
        proxy_session: ProxySessionToken,
        request_id: ProxyRequestId,
    ) -> Option<oneshot::Sender<HttpCheckReply>> {
        let pending_id = inner
            .pending
            .http_waiters
            .remove(&ProxyCheckId {
                session: proxy_session,
                request: request_id,
            })?
            .to_string();
        let waiters = inner.pending.waiters.get_mut(pending_id.as_str())?;
        let index = waiters.iter().position(|w| {
            matches!(w, PendingWaiter::Http(h) if h.proxy_session == proxy_session && h.request_id == request_id)
        })?;
        let PendingWaiter::Http(waiter) = waiters.remove(index) else {
            return None;
        };
        if waiters.is_empty() {
            inner.pending.waiters.remove(pending_id.as_str());
            inner.pending.take(&pending_id);
        }
        Some(waiter.tx)
    }

    fn http_waiter_is_live(inner: &PolicyDecisionState, waiter: &HttpWaiter) -> bool {
        !waiter.tx.is_closed()
            && inner
                .proxy_session
                .as_ref()
                .is_some_and(|s| s.token == waiter.proxy_session)
            && inner.flow_for_token(&waiter.attribution_token).is_some()
    }

    /// Resolve a pending HTTP ID. `once` releases all live waiters already
    /// coalesced.
    pub(crate) async fn finish_http(
        &self,
        pending_id: PendingHttpId,
        allowed: bool,
        source: VerdictSource,
        once: bool,
    ) -> bool {
        let id_str = pending_id.to_string();
        let mut inner = self.inner.lock().await;
        let Some(taken) = inner.pending.take(&id_str) else {
            return false;
        };
        let PendingRequest::Http(pending) = &taken.request else {
            return false;
        };
        let waiters = inner
            .pending
            .waiters
            .remove(id_str.as_str())
            .unwrap_or_default();
        let mut live = Vec::with_capacity(waiters.len());
        for waiter in waiters {
            let PendingWaiter::Http(waiter) = waiter else {
                continue;
            };
            if Self::http_waiter_is_live(&inner, &waiter) {
                live.push(waiter);
            } else {
                inner.pending.http_waiters.remove(&ProxyCheckId {
                    session: waiter.proxy_session,
                    request: waiter.request_id,
                });
                let _ = waiter
                    .tx
                    .send(HttpCheckReply::blocked("agent-sandbox: HTTP flow expired"));
            }
        }
        if live.is_empty() {
            return false;
        }
        if !once {
            let context = &pending.context;
            let key = HttpPendingKey {
                request: Cow::Borrowed(&pending.request),
                cwd: context.cwd.as_deref().map(Cow::Borrowed),
                home: context.home.as_deref().map(Cow::Borrowed),
                project_root: context.project_root.as_deref().map(Cow::Borrowed),
                sandbox_session_id: context.sandbox_session_id.as_deref().map(Cow::Borrowed),
                package: pending.package.as_deref().map(Cow::Borrowed),
            };
            record_verdict(
                &mut inner.verdict_cache,
                VerdictKey::Http(key.into_owned()),
                Verdict {
                    allowed,
                    source: source.clone(),
                },
            );
        }
        let board = &mut inner.pending;
        let senders = live.into_iter().map(|waiter| {
            board.http_waiters.remove(&ProxyCheckId {
                session: waiter.proxy_session,
                request: waiter.request_id,
            });
            waiter.tx
        });
        send_each(
            senders,
            HttpCheckReply::from_verdict(Verdict { allowed, source }),
        );
        drop(inner);
        true
    }

    pub(crate) fn clear_http_verdict_cache_locked(inner: &mut PolicyDecisionState) {
        inner
            .verdict_cache
            .retain(|k, _| !matches!(k, VerdictKey::Http(_)));
    }
}
