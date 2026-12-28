//! Trusted transparent-proxy session and flow registry.

use std::{
    borrow::Cow,
    collections::{BTreeSet, HashMap},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use agent_sandbox_core::{
    AttributionToken, CheckReply, FlowClaimReply, FlowProtocol, FlowRegistration, HttpCheckReply,
    HttpRequest, NetworkFlowKey, NetworkFlowSelector, ProcessIds, ProxyConnectionId,
    ProxyRequestId, ProxySessionReply, ProxySessionToken, ResolvedRequestContext, SocketIdentity,
    VerdictSource, WireHttpRequest, WireStringList, scheme_for,
    socket_owner::{
        FastSocketValidation, validate_socket_identity_discover, validate_socket_identity_fast_hint,
    },
};
use tokio::sync::oneshot;

use super::{
    context::ClaimedPaths,
    network::NetworkAsk,
    state::{PendingWaiter, ProxyCheckId},
    types::{
        FlowClaim, MAX_PROXY_FLOWS, PolicyDecisionState, PolicyStore, ProxyCancellation,
        ProxyFlowState, ProxySessionState,
    },
};
use crate::error::PolicydError;

const UNCLAIMED_TTL: Duration = Duration::from_secs(30);
const FLOW_PRUNE_INTERVAL: Duration = Duration::from_secs(1);
const MAX_PROXY_CANCEL_TOMBSTONES: usize = 4096;

fn proxy_error(message: impl Into<Cow<'static, str>>) -> PolicydError {
    PolicydError::Proxy(message.into())
}

/// A claimed flow as one network fallback check judges it.
pub struct NetworkCheck {
    registration: Arc<FlowRegistration>,
    flow: NetworkFlowKey,
    ctx: Arc<ResolvedRequestContext>,
}

/// Result of attempting an inline non-prompting HTTP check.
pub enum FastHttpCheck {
    /// Decided without allocating a prompt or spawning a task.
    Resolved(HttpCheckReply),
    /// Undecided and interactive; caller must spawn
    /// [`PolicyStore::finish_prompt_http_check`].
    NeedsPrompt {
        ctx: Arc<ResolvedRequestContext>,
        cancel_rx: oneshot::Receiver<()>,
        request: HttpRequest,
    },
}

/// Result of attempting an inline non-prompting network-flow check.
pub enum FastNetworkCheck {
    /// Decided without allocating a prompt or spawning a task.
    Resolved(CheckReply),
    /// Undecided and interactive; caller must spawn
    /// [`PolicyStore::finish_prompt_network_check`].
    NeedsPrompt {
        flow: NetworkCheck,
        cancel_rx: oneshot::Receiver<()>,
    },
}

/// What owner revalidation needs of a claimed flow, copied out of the lock.
struct OwnerProbe {
    flow: NetworkFlowKey,
    owner: SocketIdentity,
    fd_hint: Option<u32>,
}

/// The claimed and the pending registration of a rebind, as first validated.
struct RebindSnapshot {
    claimed: Arc<FlowRegistration>,
    pending: Arc<FlowRegistration>,
}

enum CheckAdmission {
    Canceled,
    Ready,
}

async fn revalidate_owner(
    owner: SocketIdentity,
    fd_hint: Option<u32>,
    approval_timeout: Duration,
    verb: &'static str,
) -> Result<Option<u32>, PolicydError> {
    if let Some(hint) = fd_hint {
        match validate_socket_identity_fast_hint(owner, hint) {
            FastSocketValidation::Valid => return Ok(Some(hint)),
            FastSocketValidation::Invalid => return Err(proxy_error("socket owner changed")),
            FastSocketValidation::NeedsScan => {}
        }
    }

    let validation = tokio::time::timeout(
        approval_timeout,
        tokio::task::spawn_blocking(move || validate_socket_identity_discover(owner, fd_hint)),
    )
    .await
    .map_err(|_| proxy_error(format!("socket owner {verb} timed out")))?
    .map_err(|_| proxy_error(format!("socket owner {verb} failed")))?;
    if !validation.valid {
        return Err(proxy_error("socket owner changed"));
    }
    Ok(validation.leader_fd)
}

fn same_socket_owner(a: SocketIdentity, b: SocketIdentity) -> bool {
    a.pid() == b.pid()
        && a.uid() == b.uid()
        && a.process_start_time_ticks() == b.process_start_time_ticks()
}

fn commit_flow_claim(
    inner: &mut PolicyDecisionState,
    flow: NetworkFlowKey,
    connection_id: ProxyConnectionId,
    expected_registration: Option<&FlowRegistration>,
) -> Result<FlowClaimReply, PolicydError> {
    let state = inner
        .proxy_flows
        .get_mut(&flow)
        .ok_or_else(|| proxy_error("flow is not registered"))?;
    if let Some(expected) = expected_registration
        && *state.registration != *expected
    {
        return Err(proxy_error("redirected flow changed during claim"));
    }
    if state.claim.is_some() {
        return Err(proxy_error("flow is already claimed"));
    }
    let attribution_token = AttributionToken::try_new().map_err(proxy_error)?;
    state.claim = Some(FlowClaim {
        token: attribution_token,
        connection_id,
    });
    state.last_check = Instant::now();
    let policy_host = state.registration.policy_host().clone();
    let owner_pid = state.registration.owner().pid().get();
    inner.flow_by_token.insert(attribution_token, flow);
    Ok(FlowClaimReply {
        ok: true,
        attribution_token,
        flow,
        policy_host,
        owner_cgroup: super::lifecycle::process_cgroup(owner_pid).ok(),
    })
}

fn register_check_cancellation(
    inner: &mut PolicyDecisionState,
    key: &ProxyCheckId,
    duplicate_msg: &'static str,
) -> Result<CheckAdmission, PolicydError> {
    validate_session(inner, &key.session)?;
    match inner.proxy_cancellations.get(key) {
        Some(ProxyCancellation::Canceled) => {
            inner.proxy_cancellations.remove(key);
            Ok(CheckAdmission::Canceled)
        }
        Some(ProxyCancellation::Inline | ProxyCancellation::Active(_)) => {
            Err(proxy_error(duplicate_msg))
        }
        None => {
            if inner.proxy_cancellations.len() >= MAX_PROXY_CANCEL_TOMBSTONES {
                return Err(proxy_error("too many in-flight proxy checks"));
            }
            inner
                .proxy_cancellations
                .insert(*key, ProxyCancellation::Inline);
            Ok(CheckAdmission::Ready)
        }
    }
}

fn finish_inline_proxy_check(inner: &mut PolicyDecisionState, key: &ProxyCheckId) -> bool {
    matches!(
        inner.proxy_cancellations.remove(key),
        Some(ProxyCancellation::Inline)
    )
}

fn upgrade_proxy_check_to_prompt(
    inner: &mut PolicyDecisionState,
    key: &ProxyCheckId,
) -> Option<oneshot::Receiver<()>> {
    if matches!(
        inner.proxy_cancellations.get(key),
        Some(ProxyCancellation::Inline)
    ) {
        let (tx, rx) = oneshot::channel();
        inner
            .proxy_cancellations
            .insert(*key, ProxyCancellation::Active(tx));
        Some(rx)
    } else {
        inner.proxy_cancellations.remove(key);
        None
    }
}

impl PolicyStore {
    pub(super) fn flow_context(&self, registration: &FlowRegistration) -> ResolvedRequestContext {
        let owner = registration.owner();
        let context = registration.context();
        self.resolve_trusted_context(
            ClaimedPaths::from(&context.paths),
            ProcessIds::new(owner.pid().get(), owner.uid()),
            context.sandbox_session_id.as_deref(),
        )
    }

    /// Open the one persistent trusted proxy session for a client connection.
    ///
    /// # Errors
    /// Returns [`PolicydError`] when another proxy session is active or token
    /// generation fails.
    pub async fn open_proxy_session(
        &self,
        connection_id: u64,
    ) -> Result<ProxySessionReply, PolicydError> {
        let mut inner = self.inner.lock().await;
        match &inner.proxy_session {
            Some(session) if session.connection_id.is_some() => {
                return Err(proxy_error("a proxy session is already active"));
            }
            Some(_) => {
                let canceled = clear_proxy_session(&mut inner);
                debug_assert!(canceled.is_empty(), "an unbound session has no waiters");
            }
            None => {}
        }
        let token = ProxySessionToken::try_new().map_err(proxy_error)?;
        inner.proxy_session = Some(ProxySessionState {
            token,
            connection_id: Some(connection_id),
        });
        drop(inner);
        Ok(ProxySessionReply {
            ok: true,
            proxy_session: token,
        })
    }

    /// Bind the session handed over from the previous daemon to the proxy's
    /// connection.
    ///
    /// # Errors
    /// Returns [`PolicydError`] when no unbound session carries `token`.
    pub async fn resume_proxy_session(
        &self,
        token: &ProxySessionToken,
        connection_id: u64,
    ) -> Result<ProxySessionReply, PolicydError> {
        let mut inner = self.inner.lock().await;
        let session = inner
            .proxy_session
            .as_mut()
            .filter(|s| s.connection_id.is_none() && &s.token == token)
            .ok_or_else(|| proxy_error("proxy session cannot be resumed"))?;
        session.connection_id = Some(connection_id);
        drop(inner);
        Ok(ProxySessionReply {
            ok: true,
            proxy_session: *token,
        })
    }

    /// The cgroups held frozen, for the proxy that holds the session.
    ///
    /// # Errors
    /// Returns [`PolicydError`] when `token` is not the proxy session's.
    pub async fn frozen_cgroups(
        &self,
        token: &ProxySessionToken,
    ) -> Result<Arc<BTreeSet<PathBuf>>, PolicydError> {
        validate_session(&*self.inner.lock().await, token)?;
        Ok(Arc::clone(&self.cgroup_freeze.watch_frozen().borrow()))
    }

    /// The decision generation, for the subscriber `token` names.
    ///
    /// # Errors
    /// Returns [`PolicydError`] when `token` is not the proxy session's.
    pub async fn decision_generation_for(
        &self,
        token: Option<&ProxySessionToken>,
    ) -> Result<u64, PolicydError> {
        if let Some(token) = token {
            validate_session(&*self.inner.lock().await, token)?;
        }
        Ok(self.decision_generation.current())
    }

    /// Register or refresh one owner-identified flow before proxy use.
    ///
    /// # Errors
    /// Returns [`PolicydError`] for conflicting registrations or a full flow
    /// registry.
    pub async fn register_network_flow(
        &self,
        registration: FlowRegistration,
        owner_fd_hint: Option<u32>,
    ) -> Result<(), PolicydError> {
        let now = Instant::now();
        let context = self.flow_context(&registration);
        if super::remote::enabled() {
            let port = registration.flow().destination_port().get();
            let mut host_buf = agent_sandbox_core::StackBuf::<45>::new();
            let ip_buf = agent_sandbox_core::StackBuf::<45>::try_fmt(format_args!(
                "{}",
                registration.flow().destination_ip()
            ));
            let ip_str = ip_buf.as_ref().and_then(|b| b.as_str().ok()).unwrap_or("");
            let merged = self.merged_for_worker(&context);
            if Self::policy_denied_in(&merged, ip_str, port)
                || Self::policy_denied_in(
                    &merged,
                    registration.policy_host().as_str_into(&mut host_buf),
                    port,
                )
            {
                return Err(proxy_error("destination is denied by policy"));
            }
        }
        let mut inner = self.inner.lock().await;
        if inner
            .proxy_flows
            .get(registration.flow())
            .is_some_and(|s| flow_expired(s, now))
        {
            inner.proxy_flows.remove(registration.flow());
        }
        if inner
            .flows_pruned
            .is_none_or(|p| now.saturating_duration_since(p) >= FLOW_PRUNE_INTERVAL)
        {
            prune_flows(&mut inner, now);
        }
        if let Some(existing) = inner.proxy_flows.get_mut(registration.flow()) {
            if *existing.registration != registration {
                return Err(proxy_error(
                    "flow registration conflicts with an existing owner",
                ));
            }
            if existing.claim.is_none() {
                if existing.owner_fd_hint != owner_fd_hint {
                    existing.owner_fd_hint = owner_fd_hint;
                }
                if *existing.context != context {
                    existing.context = Arc::new(context);
                }
            }
            existing.last_check = now;
            return Ok(());
        }
        if inner.proxy_flows.len() >= MAX_PROXY_FLOWS {
            prune_flows(&mut inner, now);
        }
        if inner.proxy_flows.len() >= MAX_PROXY_FLOWS {
            return Err(proxy_error("proxy flow registry is full"));
        }
        inner
            .proxy_flows
            .insert(*registration.flow(), ProxyFlowState {
                owner_fd_hint,
                registration: Arc::new(registration),
                context: Arc::new(context),
                claim: None,
                last_check: now,
            });
        drop(inner);
        Ok(())
    }

    /// Pin a registered flow to one proxy connection and issue an attribution
    /// token.
    ///
    /// # Errors
    /// Returns [`PolicydError`] when the session or flow is invalid or claimed.
    pub async fn claim_network_flow(
        &self,
        proxy_session: ProxySessionToken,
        flow: NetworkFlowKey,
        connection_id: ProxyConnectionId,
    ) -> Result<FlowClaimReply, PolicydError> {
        let mut inner = self.inner.lock().await;
        let now = Instant::now();
        if inner
            .proxy_flows
            .get(&flow)
            .is_some_and(|s| flow_expired(s, now))
        {
            inner.proxy_flows.remove(&flow);
        }
        validate_session(&inner, &proxy_session)?;
        let reply = commit_flow_claim(&mut inner, flow, connection_id, None);
        drop(inner);
        reply
    }

    /// Claim one registered UDP flow after OUTPUT NAT hid its destination.
    ///
    /// # Errors
    /// Returns [`PolicydError`] when the selector is invalid, ambiguous, or
    /// unclaimed.
    pub async fn claim_network_flow_by_source(
        &self,
        proxy_session: ProxySessionToken,
        selector: NetworkFlowSelector,
        connection_id: ProxyConnectionId,
    ) -> Result<FlowClaimReply, PolicydError> {
        if selector.protocol() != FlowProtocol::Udp {
            return Err(proxy_error("redirected flow selector requires UDP"));
        }
        let expected_registration = {
            let mut inner = self.inner.lock().await;
            prune_flows(&mut inner, Instant::now());
            validate_session(&inner, &proxy_session)?;
            let mut matches = inner.proxy_flows.iter().filter(|(flow, _)| {
                flow.protocol() == selector.protocol()
                    && flow.source_ip() == selector.source_ip()
                    && flow.source_port() == selector.source_port()
                    && flow.destination_port() == selector.destination_port()
            });
            let (_, state) = matches
                .next()
                .ok_or_else(|| proxy_error("redirected flow is not registered"))?;
            if matches.next().is_some() {
                return Err(proxy_error("redirected flow selector is ambiguous"));
            }
            if state.claim.is_some() {
                return Err(proxy_error("redirected flow is already claimed"));
            }
            let registration = Arc::clone(&state.registration);
            drop(inner);
            registration
        };
        revalidate_owner(
            expected_registration.owner(),
            None,
            self.args.approval_timeout,
            "validation",
        )
        .await?;
        let mut inner = self.inner.lock().await;
        prune_flows(&mut inner, Instant::now());
        validate_session(&inner, &proxy_session)?;
        let reply = commit_flow_claim(
            &mut inner,
            *expected_registration.flow(),
            connection_id,
            Some(&expected_registration),
        );
        drop(inner);
        reply
    }

    /// Admit one check and read what it judges from the revalidated flow.
    async fn begin_proxy_check<T>(
        &self,
        key: &ProxyCheckId,
        attribution_token: &AttributionToken,
        duplicate_msg: &'static str,
        read: impl FnOnce(&ProxyFlowState) -> T,
    ) -> Result<Option<T>, PolicydError> {
        let admission =
            register_check_cancellation(&mut *self.inner.lock().await, key, duplicate_msg)?;
        if matches!(admission, CheckAdmission::Canceled) {
            return Ok(None);
        }
        match self
            .flow_for_check(&key.session, attribution_token, read)
            .await
        {
            Ok(flow) => Ok(Some(flow)),
            Err(err) => {
                self.inner.lock().await.proxy_cancellations.remove(key);
                Err(err)
            }
        }
    }

    /// Attempt to answer a network fallback check inline without spawning a
    /// task or cloning `aliases`. Only returns
    /// [`FastNetworkCheck::NeedsPrompt`] when an interactive approval prompt is
    /// actually required.
    ///
    /// # Errors
    /// Returns [`PolicydError`] when the session, claim, or request ID is
    /// invalid.
    pub(crate) async fn try_fast_check_network_flow(
        &self,
        proxy_session: ProxySessionToken,
        request_id: ProxyRequestId,
        attribution_token: AttributionToken,
        aliases: &WireStringList<'_>,
    ) -> Result<FastNetworkCheck, PolicydError> {
        let key = ProxyCheckId {
            session: proxy_session,
            request: request_id,
        };
        let Some(flow) = self
            .begin_proxy_check(
                &key,
                &attribution_token,
                "duplicate in-flight network request ID",
                |state| NetworkCheck {
                    registration: Arc::clone(&state.registration),
                    flow: *state.registration.flow(),
                    ctx: Arc::clone(&state.context),
                },
            )
            .await?
        else {
            return Ok(FastNetworkCheck::Resolved(CheckReply::blocked(
                "agent-sandbox: network check cancelled",
            )));
        };
        let port = flow.flow.destination_port().get();
        let mut host_buf = agent_sandbox_core::StackBuf::<45>::new();
        let host = flow.registration.policy_host().as_str_into(&mut host_buf);
        if super::remote::enabled() {
            let ip_buf = agent_sandbox_core::StackBuf::<45>::try_fmt(format_args!(
                "{}",
                flow.flow.destination_ip()
            ));
            let ip_str = ip_buf.as_ref().and_then(|b| b.as_str().ok()).unwrap_or("");
            let merged = self.merged_for_worker(&flow.ctx);
            if Self::policy_denied_in(&merged, ip_str, port)
                || Self::policy_denied_in(&merged, host, port)
                || aliases
                    .iter()
                    .any(|alias| Self::policy_denied_in(&merged, alias, port))
            {
                let reply = if finish_inline_proxy_check(&mut *self.inner.lock().await, &key) {
                    CheckReply::denied(VerdictSource::policy())
                } else {
                    CheckReply::blocked("agent-sandbox: network check cancelled")
                };
                return Ok(FastNetworkCheck::Resolved(reply));
            }
        }
        if let Some(verdict) = self
            .network_verdict_normalized(host, port, &flow.ctx, true)
            .await
        {
            let reply = if finish_inline_proxy_check(&mut *self.inner.lock().await, &key) {
                CheckReply::from_verdict(verdict)
            } else {
                CheckReply::blocked("agent-sandbox: network check cancelled")
            };
            return Ok(FastNetworkCheck::Resolved(reply));
        }
        if !self.args.interactive_approval {
            let reply = if finish_inline_proxy_check(&mut *self.inner.lock().await, &key) {
                CheckReply::denied(VerdictSource::Blocked)
            } else {
                CheckReply::blocked("agent-sandbox: network check cancelled")
            };
            return Ok(FastNetworkCheck::Resolved(reply));
        }
        let Some(cancel_rx) = upgrade_proxy_check_to_prompt(&mut *self.inner.lock().await, &key)
        else {
            return Ok(FastNetworkCheck::Resolved(CheckReply::blocked(
                "agent-sandbox: network check cancelled",
            )));
        };
        Ok(FastNetworkCheck::NeedsPrompt { flow, cancel_rx })
    }

    /// Finish an interactive network fallback check started by
    /// [`Self::try_fast_check_network_flow`].
    ///
    /// # Errors
    /// Returns [`PolicydError`] only if prompt handling fails.
    pub(crate) async fn finish_prompt_network_check(
        &self,
        proxy_session: ProxySessionToken,
        request_id: ProxyRequestId,
        flow: NetworkCheck,
        cancel_rx: oneshot::Receiver<()>,
        aliases: Vec<String>,
    ) -> Result<CheckReply, PolicydError> {
        let key = ProxyCheckId {
            session: proxy_session,
            request: request_id,
        };
        let NetworkCheck {
            registration,
            flow,
            ctx,
        } = flow;
        let port = flow.destination_port().get();
        let mut host_buf = agent_sandbox_core::StackBuf::<45>::new();
        let host = registration.policy_host().as_str_into(&mut host_buf);
        let reply = self
            .request_network_approval_with_aliases_cancellable(
                NetworkAsk {
                    host,
                    port,
                    scheme: scheme_for(flow.protocol(), port),
                    url: Cow::Borrowed(""),
                    aliases: WireStringList::from_strings(&aliases),
                },
                &ctx,
                Some(key),
                Some(cancel_rx),
            )
            .await;
        self.inner.lock().await.proxy_cancellations.remove(&key);
        Ok(reply)
    }

    /// Evaluate a transport fallback for an attributed flow.
    ///
    /// # Errors
    /// Returns [`PolicydError`] when the session, claim, or request ID is
    /// invalid.
    pub async fn check_network_flow(
        &self,
        proxy_session: ProxySessionToken,
        request_id: ProxyRequestId,
        attribution_token: AttributionToken,
        aliases: WireStringList<'_>,
    ) -> Result<CheckReply, PolicydError> {
        match self
            .try_fast_check_network_flow(proxy_session, request_id, attribution_token, &aliases)
            .await?
        {
            FastNetworkCheck::Resolved(reply) => Ok(reply),
            FastNetworkCheck::NeedsPrompt { flow, cancel_rx } => {
                self.finish_prompt_network_check(
                    proxy_session,
                    request_id,
                    flow,
                    cancel_rx,
                    aliases.into_owned_vec(),
                )
                .await
            }
        }
    }

    /// Attempt to answer an HTTP check inline without spawning a task. Only
    /// returns [`FastHttpCheck::NeedsPrompt`] when an interactive approval
    /// prompt is actually required.
    ///
    /// # Errors
    /// Returns [`PolicydError`] when the session, claim, request, or request ID
    /// is invalid.
    pub(crate) async fn try_fast_check_http(
        &self,
        proxy_session: ProxySessionToken,
        request_id: ProxyRequestId,
        attribution_token: AttributionToken,
        request: &WireHttpRequest<'_>,
    ) -> Result<FastHttpCheck, PolicydError> {
        let parsed = request
            .parse_ref()
            .map_err(|_| proxy_error("invalid HTTP request"))?;
        let key = ProxyCheckId {
            session: proxy_session,
            request: request_id,
        };
        let Some(ctx) = self
            .begin_proxy_check(
                &key,
                &attribution_token,
                "duplicate in-flight HTTP request ID",
                |state| Arc::clone(&state.context),
            )
            .await?
        else {
            return Ok(FastHttpCheck::Resolved(HttpCheckReply::blocked(
                "agent-sandbox: HTTP check cancelled",
            )));
        };
        if let Some(verdict) = self.evaluate_http_ref(&parsed, &ctx).await {
            let reply = if finish_inline_proxy_check(&mut *self.inner.lock().await, &key) {
                HttpCheckReply::from_verdict(verdict)
            } else {
                HttpCheckReply::blocked("agent-sandbox: HTTP check cancelled")
            };
            return Ok(FastHttpCheck::Resolved(reply));
        }
        if !self.args.interactive_approval {
            let reply = if finish_inline_proxy_check(&mut *self.inner.lock().await, &key) {
                HttpCheckReply::blocked("agent-sandbox: HTTP approval is disabled")
            } else {
                HttpCheckReply::blocked("agent-sandbox: HTTP check cancelled")
            };
            return Ok(FastHttpCheck::Resolved(reply));
        }
        if ctx.ids.pid().is_none() {
            let reply = if finish_inline_proxy_check(&mut *self.inner.lock().await, &key) {
                HttpCheckReply::blocked(
                    "agent-sandbox: cannot identify sandbox process for HTTP approval",
                )
            } else {
                HttpCheckReply::blocked("agent-sandbox: HTTP check cancelled")
            };
            return Ok(FastHttpCheck::Resolved(reply));
        }
        let Some(cancel_rx) = upgrade_proxy_check_to_prompt(&mut *self.inner.lock().await, &key)
        else {
            return Ok(FastHttpCheck::Resolved(HttpCheckReply::blocked(
                "agent-sandbox: HTTP check cancelled",
            )));
        };
        Ok(FastHttpCheck::NeedsPrompt {
            ctx,
            cancel_rx,
            request: parsed.into_owned(),
        })
    }

    /// Finish an interactive HTTP check started by
    /// [`Self::try_fast_check_http`].
    ///
    /// # Errors
    /// Returns [`PolicydError`] when the request cannot be registered or the
    /// proxy session is invalid.
    pub(crate) async fn finish_prompt_http_check(
        &self,
        proxy_session: ProxySessionToken,
        request_id: ProxyRequestId,
        attribution_token: AttributionToken,
        request: HttpRequest,
        ctx: Arc<ResolvedRequestContext>,
        cancel_rx: oneshot::Receiver<()>,
    ) -> Result<HttpCheckReply, PolicydError> {
        let key = ProxyCheckId {
            session: proxy_session,
            request: request_id,
        };
        let result = {
            let approval = self.request_http_approval_after_eval(
                key.session,
                request_id,
                attribution_token,
                request,
                &ctx,
            );
            tokio::pin!(approval);
            tokio::select! {
                reply = &mut approval => reply,
                _ = cancel_rx => {
                    let _ = self.cancel_http_check(&key.session, request_id).await;
                    Ok(HttpCheckReply::blocked("agent-sandbox: HTTP check cancelled"))
                },
            }
        };
        self.drop_abandoned_questions().await;
        self.inner.lock().await.proxy_cancellations.remove(&key);
        result
    }

    /// Evaluate one decoded HTTP request for an attributed flow.
    ///
    /// # Errors
    /// Returns [`PolicydError`] when the session, claim, or request ID is
    /// invalid.
    pub async fn check_http(
        &self,
        proxy_session: ProxySessionToken,
        request_id: ProxyRequestId,
        attribution_token: AttributionToken,
        request: &WireHttpRequest<'_>,
    ) -> Result<HttpCheckReply, PolicydError> {
        match self
            .try_fast_check_http(proxy_session, request_id, attribution_token, request)
            .await?
        {
            FastHttpCheck::Resolved(reply) => Ok(reply),
            FastHttpCheck::NeedsPrompt {
                ctx,
                cancel_rx,
                request,
            } => {
                self.finish_prompt_http_check(
                    proxy_session,
                    request_id,
                    attribution_token,
                    request,
                    ctx,
                    cancel_rx,
                )
                .await
            }
        }
    }

    /// Cancel a pending proxy check.
    ///
    /// # Errors
    /// Returns [`PolicydError`] when the session is invalid.
    pub async fn cancel_check(
        &self,
        proxy_session: ProxySessionToken,
        request_id: ProxyRequestId,
    ) -> Result<(), PolicydError> {
        let key = ProxyCheckId {
            session: proxy_session,
            request: request_id,
        };
        let cancel = {
            let mut inner = self.inner.lock().await;
            validate_session(&inner, &key.session)?;
            match inner.proxy_cancellations.get(&key) {
                Some(ProxyCancellation::Inline) => {
                    inner
                        .proxy_cancellations
                        .insert(key, ProxyCancellation::Canceled);
                    None
                }
                Some(ProxyCancellation::Canceled) => None,
                Some(ProxyCancellation::Active(_)) => {
                    match inner.proxy_cancellations.remove(&key) {
                        Some(ProxyCancellation::Active(sender)) => Some(sender),
                        _ => None,
                    }
                }
                None => {
                    if inner.proxy_cancellations.len() >= MAX_PROXY_CANCEL_TOMBSTONES {
                        return Err(proxy_error("too many in-flight proxy checks"));
                    }
                    inner
                        .proxy_cancellations
                        .insert(key, ProxyCancellation::Canceled);
                    drop(inner);
                    None
                }
            }
        };
        if let Some(cancel) = cancel {
            let _ = cancel.send(());
        }
        self.cancel_http_check(&key.session, request_id).await
    }

    /// Rebind a claimed UDP flow to a new tuple after validation.
    ///
    /// # Errors
    /// Returns [`PolicydError`] when the session, attribution, connection,
    /// tuple, or owner is invalid.
    pub async fn rebind_network_flow(
        &self,
        proxy_session: ProxySessionToken,
        attribution_token: AttributionToken,
        connection_id: ProxyConnectionId,
        flow: NetworkFlowKey,
    ) -> Result<(), PolicydError> {
        let RebindSnapshot {
            claimed: claimed_reg,
            pending: pending_reg,
        } = {
            let mut inner = self.inner.lock().await;
            prune_flows(&mut inner, Instant::now());
            validate_session(&inner, &proxy_session)?;
            let state = inner
                .flow_for_token(&attribution_token)
                .ok_or_else(|| proxy_error("flow attribution is invalid"))?;
            let old_key = state.registration.flow();
            if state
                .claim
                .as_ref()
                .is_none_or(|claim| claim.connection_id != connection_id)
            {
                return Err(proxy_error("unknown connection identifier"));
            }
            if old_key.protocol() != FlowProtocol::Udp || flow.protocol() != FlowProtocol::Udp {
                return Err(proxy_error("rebind requires a UDP flow"));
            }
            if flow.destination_ip() != old_key.destination_ip()
                || flow.destination_port() != old_key.destination_port()
            {
                return Err(proxy_error("rebind cannot change the flow destination"));
            }
            if &flow == old_key {
                return Err(proxy_error("rebind requires a new flow tuple"));
            }
            let pending = inner
                .proxy_flows
                .get(&flow)
                .ok_or_else(|| proxy_error("rebind flow is not registered"))?;
            if pending.claim.is_some()
                || pending.registration.policy_host() != state.registration.policy_host()
                || pending.registration.context() != state.registration.context()
            {
                return Err(proxy_error("rebind conflicts with an existing flow"));
            }
            if !same_socket_owner(state.registration.owner(), pending.registration.owner()) {
                return Err(proxy_error("socket owner changed"));
            }
            let snapshot = RebindSnapshot {
                claimed: Arc::clone(&state.registration),
                pending: Arc::clone(&pending.registration),
            };
            drop(inner);
            snapshot
        };
        revalidate_owner(
            pending_reg.owner(),
            None,
            self.args.approval_timeout,
            "validation",
        )
        .await?;
        let mut inner = self.inner.lock().await;
        validate_session(&inner, &proxy_session)?;
        let state = inner
            .proxy_flows
            .get(claimed_reg.flow())
            .ok_or_else(|| proxy_error("flow registration expired"))?;
        if state.registration != claimed_reg
            || state.claim.as_ref().is_none_or(|claim| {
                claim.connection_id != connection_id || claim.token != attribution_token
            })
        {
            return Err(proxy_error("flow claim changed during rebind"));
        }
        let pending = inner
            .proxy_flows
            .get(&flow)
            .ok_or_else(|| proxy_error("rebind flow is no longer registered"))?;
        if !same_socket_owner(claimed_reg.owner(), pending.registration.owner()) {
            return Err(proxy_error("socket owner changed"));
        }
        if pending.claim.is_some() || pending.registration != pending_reg {
            return Err(proxy_error("rebind flow changed during validation"));
        }
        let mut state = inner
            .proxy_flows
            .remove(claimed_reg.flow())
            .ok_or_else(|| proxy_error("flow registration expired"))?;
        // The pending registration is the claimed one under the new tuple.
        state.registration = pending_reg;
        state.owner_fd_hint = None;
        state.last_check = Instant::now();
        inner.flow_by_token.insert(attribution_token, flow);
        inner.proxy_flows.insert(flow, state);
        drop(inner);
        Ok(())
    }

    /// Release a previously claimed network flow.
    ///
    /// # Errors
    /// Returns [`PolicydError`] when the session is invalid or the connection
    /// does not own the claim.
    pub async fn release_network_flow(
        &self,
        proxy_session: ProxySessionToken,
        attribution_token: AttributionToken,
        connection_id: ProxyConnectionId,
    ) -> Result<(), PolicydError> {
        let mut inner = self.inner.lock().await;
        validate_session(&inner, &proxy_session)?;
        if let Some(state) = inner.flow_for_token_mut(&attribution_token) {
            if state
                .claim
                .as_ref()
                .is_none_or(|claim| claim.connection_id != connection_id)
            {
                return Err(proxy_error("unknown connection identifier"));
            }
            if state.registration.flow().protocol() == FlowProtocol::Tcp {
                let flow = *state.registration.flow();
                inner.proxy_flows.remove(&flow);
            } else {
                state.claim = None;
                state.last_check = Instant::now();
            }
            inner.flow_by_token.remove(&attribution_token);
        }
        drop(inner);
        Ok(())
    }

    /// Clear a session and all claims owned by its persistent connection.
    pub async fn close_proxy_session(&self, connection_id: u64) {
        let canceled = {
            let mut inner = self.inner.lock().await;
            if inner
                .proxy_session
                .as_ref()
                .is_none_or(|s| s.connection_id != Some(connection_id))
            {
                return;
            }
            let canceled = clear_proxy_session(&mut inner);
            drop(inner);
            canceled
        };
        for sender in canceled {
            let _ = sender.send(HttpCheckReply::blocked(
                "agent-sandbox: proxy session closed",
            ));
        }
    }

    /// Revalidate the owner of the flow `attribution_token` names and hand
    /// its state to `read` under the lock.
    async fn flow_for_check<T>(
        &self,
        proxy_session: &ProxySessionToken,
        attribution_token: &AttributionToken,
        read: impl FnOnce(&ProxyFlowState) -> T,
    ) -> Result<T, PolicydError> {
        let probe = {
            let inner = self.inner.lock().await;
            validate_session(&inner, proxy_session)?;
            let state = inner
                .flow_for_token(attribution_token)
                .ok_or_else(|| proxy_error("flow attribution is invalid"))?;
            let probe = OwnerProbe {
                flow: *state.registration.flow(),
                owner: state.registration.owner(),
                fd_hint: state.owner_fd_hint,
            };
            drop(inner);
            probe
        };
        let discovered_fd = revalidate_owner(
            probe.owner,
            probe.fd_hint,
            self.args.approval_timeout,
            "revalidation",
        )
        .await?;
        let mut inner = self.inner.lock().await;
        validate_session(&inner, proxy_session)?;
        let state = inner
            .proxy_flows
            .get_mut(&probe.flow)
            .ok_or_else(|| proxy_error("flow registration expired"))?;
        // A claim keeps its policy host and context through every rebind, so
        // the token and owner settle whether the validated registration holds.
        if state.registration.owner() != probe.owner || !claimed_by(state, attribution_token) {
            return Err(proxy_error("flow claim changed during revalidation"));
        }
        if discovered_fd.is_some() {
            state.owner_fd_hint = discovered_fd;
        }
        state.last_check = Instant::now();
        let check = read(state);
        drop(inner);
        Ok(check)
    }
}

fn clear_proxy_session(inner: &mut PolicyDecisionState) -> Vec<oneshot::Sender<HttpCheckReply>> {
    let Some(session) = inner.proxy_session.take() else {
        return Vec::new();
    };
    let token = session.token;
    for (_, state) in inner.proxy_cancellations.drain() {
        if let ProxyCancellation::Active(sender) = state {
            let _ = sender.send(());
        }
    }
    inner.flow_by_token.clear();
    let now = Instant::now();
    for state in inner.proxy_flows.values_mut() {
        state.claim = None;
        state.last_check = now;
    }
    // Taken out of the board so each id moves back with what it retains.
    let http: HashMap<_, _> = inner
        .pending
        .waiters
        .extract_if(|_, waiters| waiters.iter().any(|w| matches!(w, PendingWaiter::Http(_))))
        .collect();
    let mut canceled = Vec::new();
    for (id, waiters) in http {
        let mut retained = Vec::with_capacity(waiters.len());
        for waiter in waiters {
            if let PendingWaiter::Http(hw) = waiter {
                if hw.proxy_session == token {
                    inner.pending.http_waiters.remove(&ProxyCheckId {
                        session: hw.proxy_session,
                        request: hw.request_id,
                    });
                    canceled.push(hw.tx);
                } else {
                    retained.push(PendingWaiter::Http(hw));
                }
            } else {
                retained.push(waiter);
            }
        }
        if retained.is_empty() {
            inner.pending.take(&id);
        } else {
            inner.pending.waiters.insert(id, retained);
        }
    }
    canceled
}

fn validate_session(
    inner: &PolicyDecisionState,
    token: &ProxySessionToken,
) -> Result<(), PolicydError> {
    if inner
        .proxy_session
        .as_ref()
        .is_some_and(|s| &s.token == token)
    {
        Ok(())
    } else {
        Err(proxy_error("proxy session token is invalid"))
    }
}

fn flow_expired(state: &ProxyFlowState, now: Instant) -> bool {
    state.claim.is_none() && now.saturating_duration_since(state.last_check) > UNCLAIMED_TTL
}

fn prune_flows(inner: &mut PolicyDecisionState, now: Instant) {
    inner.proxy_flows.retain(|_, s| !flow_expired(s, now));
    inner.flows_pruned = Some(now);
}

/// Whether `state` is claimed under `token`.
fn claimed_by(state: &ProxyFlowState, token: &AttributionToken) -> bool {
    state
        .claim
        .as_ref()
        .is_some_and(|claim| claim.token == *token)
}

impl PolicyDecisionState {
    pub(super) fn flow_for_token(&self, token: &AttributionToken) -> Option<&ProxyFlowState> {
        self.proxy_flows
            .get(self.flow_by_token.get(token)?)
            .filter(|s| claimed_by(s, token))
    }

    fn flow_for_token_mut(&mut self, token: &AttributionToken) -> Option<&mut ProxyFlowState> {
        self.proxy_flows
            .get_mut(self.flow_by_token.get(token)?)
            .filter(|s| claimed_by(s, token))
    }
}
