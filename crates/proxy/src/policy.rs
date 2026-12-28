//! Policy client logic for the transparent proxy.
//!
//! Builds flow claims and authority keys, stores per-claim policy session
//! state, and communicates with policyd to obtain verdicts for intercepted
//! traffic.
use std::{
    borrow::Cow,
    collections::HashMap,
    env, fs,
    io::ErrorKind,
    net::{IpAddr, SocketAddr},
    num::NonZeroU16,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError, Weak},
    time::Duration,
};

use agent_sandbox_core::{
    APPROVED_BINDINGS_PATH, ApprovedBindings, AttributionToken, CheckReply, FlowClaimReply,
    FlowProtocol, HttpAuthority, HttpCheckReply, HttpHost, HttpRequest, NetworkFlowKey,
    NetworkFlowSelector, NormalizedPolicyHost, PersistentRpcClient, ProxyConnectionId, ProxyReply,
    ProxyReplyBody, ProxyRequestId, ProxySessionReply, ProxySessionToken, RpcClientError,
    RpcConnection, RpcMessage, RpcReply, RpcRequest, StackBuf, WireHttpRequest, WireStringList,
    hosts::sanitize_aliases, lookup_dns_names,
};
use rama_core::error::{BoxError, BoxErrorExt};
use tokio::sync::{AcquireError, Notify, OwnedSemaphorePermit, Semaphore, watch};

use crate::verdict_cache::VerdictCache;

/// What a policy check decided about one HTTP request.
#[derive(Debug, Clone)]
pub struct HttpCheck {
    /// Whether the request may proceed.
    pub allowed: bool,

    /// The normalized request the decision names, shared with the verdict
    /// cache.
    pub request: Option<Arc<HttpRequest>>,
}

/// Both HTTP backends use the same request checks. A remote flow has no local
/// packet claim: its owner is the SSH invocation held by the broker.
#[derive(Clone)]
pub(crate) enum HttpPolicy {
    Local(Arc<PolicySession>),
    Remote(crate::remote::Flow),
}

impl HttpPolicy {
    pub(crate) async fn check(
        &self,
        claim: &FlowClaim,
        request: HttpRequest,
        checks: &ActiveChecks,
        shutdown: &Notify,
    ) -> Result<HttpCheck, BoxError> {
        match self {
            Self::Local(session) => Ok(session
                .check_http_cancellable(
                    claim.attribution_token,
                    request,
                    checks,
                    claim.owner_cgroup.as_ref(),
                    shutdown,
                )
                .await?),
            Self::Remote(flow) => flow.check(request, checks, shutdown).await,
        }
    }
}

/// One claimed intercepted flow and the stable connection identity that owns
/// the claim. The proxy presents both when it rebinds or releases the
/// association, so policyd can reject unknown identifiers.
#[derive(Debug, Clone)]
pub struct FlowClaim {
    /// The attribution token bound to the claimed flow.
    pub attribution_token: AttributionToken,

    /// The stable connection identifier owning this claim.
    pub connection_id: ProxyConnectionId,

    /// The claimed intercepted network flow.
    pub flow: NetworkFlowKey,

    /// The normalized policy host assigned to the flow.
    pub policy_host: NormalizedPolicyHost,

    /// Cgroup directory of the process that opened the flow, when known.
    pub owner_cgroup: Option<Arc<Path>>,
}

/// How many connections policyd admits for the proxy's user; it refuses the
/// rest, which fails the request that needed one.
pub(crate) const POLICYD_CONNECTIONS_PER_UID: usize = 64;

/// Concurrent connections for the short RPCs (claims, releases, rebinds and
/// cancellations). Checks hold one connection each for as long as their
/// decision takes, so they are bounded separately by [`ActiveChecks`]; this
/// separate budget keeps a pending approval from ever starving a claim.
pub(crate) const SHORT_RPC_CONNECTIONS: usize = 12;

/// The connections the proxy can hold at once: the session lease, the frozen
/// cgroups and decision generation subscriptions, the short RPCs and the
/// checks of [`ActiveChecks`] must fit in policyd's limit.
pub(crate) const fn policyd_connections_needed(active_checks: usize) -> usize {
    3 + SHORT_RPC_CONNECTIONS + active_checks
}

/// Wait before the first resubscription to one of policyd's subscriptions
/// (frozen cgroups, decision generation); it doubles up to
/// [`RESUBSCRIBE_BACKOFF_MAX`] while subscriptions keep failing.
const RESUBSCRIBE_BACKOFF_MIN: Duration = Duration::from_millis(100);

const RESUBSCRIBE_BACKOFF_MAX: Duration = Duration::from_secs(5);

/// A long-lived policy session bound to one policyd instance.
///
/// The session carries a stable token and reuses idle Unix RPC connections.
/// Concurrent requests use separate connections, including pending approvals,
/// within the budget policyd admits: short RPCs queue for one of
/// [`SHORT_RPC_CONNECTIONS`] and checks queue in [`ActiveChecks`].
/// Each proxy holds one session; drops remove the readiness marker.
pub struct PolicySession {
    /// Keeps the session lease: policyd closes the proxy session when the
    /// lease connection ends, so RPC failures must never close it. When
    /// policyd restarts the task resumes the session on the new daemon.
    lease: tokio::task::JoinHandle<()>,
    lost: watch::Receiver<LeaseState>,
    idle: Mutex<Vec<PersistentRpcClient>>,
    short_rpcs: Arc<Semaphore>,
    verdicts: VerdictCache,

    socket: PathBuf,
    token: ProxySessionToken,
    timeout: Duration,
    ready_path: Option<PathBuf>,
}

/// Whether the proxy session is still held. A watch (not a one-shot notify)
/// lets every waiter observe `Lost`, including ones that start waiting late.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeaseState {
    Held,
    Lost,
}

/// Outcome of one policyd subscription stream.
enum SubscriptionAction {
    Published,
    Refused,
    Ended,
}

/// A connection that holds a proxy session, and the session's token.
struct Lease {
    connection: RpcConnection,
    token: ProxySessionToken,
}

async fn with_timeout<T, E: std::fmt::Display>(
    timeout: Duration,
    future: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, PolicyError> {
    tokio::time::timeout(timeout, future)
        .await
        .map_err(|_| PolicyError::Rpc(Cow::Borrowed("policy RPC timed out")))?
        .map_err(|error| PolicyError::Rpc(Cow::Owned(error.to_string())))
}

/// Connect to policyd, waiting up to `timeout` for its socket to appear.
async fn connect(socket: &Path, timeout: Duration) -> Result<RpcConnection, PolicyError> {
    with_timeout(timeout, async {
        loop {
            match RpcConnection::connect(socket).await {
                Ok(connection) => return Ok(connection),
                Err(RpcClientError::Io(error))
                    if matches!(
                        error.kind(),
                        ErrorKind::NotFound | ErrorKind::ConnectionRefused
                    ) =>
                {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(error) => return Err(error),
            }
        }
    })
    .await
}

/// Concurrency limit for in-flight policy checks: `limit` proxy-wide, of
/// which one owner (a sandbox's cgroup) holds at most `owner_limit`.
///
/// A check keeps its permit through the whole decision, including a pending
/// approval, so without the per-owner share one sandbox queueing checks
/// behind its own prompts could hold every permit and stall all others.
#[derive(Debug, Clone)]
pub struct ActiveChecks {
    global: Arc<Semaphore>,
    owners: Arc<Mutex<HashMap<Arc<Path>, Weak<Semaphore>>>>,
    owner_limit: usize,
}

/// The permits one check holds until its decision is made.
#[derive(Debug)]
pub struct CheckPermit {
    _owner: OwnedSemaphorePermit,
    _global: OwnedSemaphorePermit,
}

impl ActiveChecks {
    /// A limit of `limit` concurrent checks with at most `owner_limit` per
    /// owner.
    #[must_use]
    pub fn new(limit: usize, owner_limit: usize) -> Self {
        Self {
            global: Arc::new(Semaphore::new(limit)),
            owners: Arc::new(Mutex::new(HashMap::new())),
            owner_limit,
        }
    }

    /// The owner's permits, shared by every concurrent check of that owner.
    /// A flow without an owner cgroup shares one set.
    fn owner_permits(&self, owner: Option<&Arc<Path>>) -> Arc<Semaphore> {
        let mut owners = self.owners.lock().unwrap_or_else(PoisonError::into_inner);
        owners.retain(|_, permits| permits.strong_count() > 0);
        let key = owner.map_or_else(|| Path::new(""), |owner| owner);
        if let Some(permits) = owners.get(key).and_then(Weak::upgrade) {
            return permits;
        }
        let permits = Arc::new(Semaphore::new(self.owner_limit));
        let key = owner.map_or_else(|| Arc::from(key), Arc::clone);
        owners.insert(key, Arc::downgrade(&permits));
        permits
    }

    /// Wait for the owner's permit, then the proxy-wide one. Work over the
    /// owner's share waits without queueing for proxy-wide permits.
    ///
    /// # Errors
    /// Fails only when a semaphore is closed, which nothing here does.
    pub async fn acquire_permit(
        &self,
        owner: Option<&Arc<Path>>,
    ) -> Result<CheckPermit, AcquireError> {
        let owner = self.owner_permits(owner).acquire_owned().await?;
        let global = Arc::clone(&self.global).acquire_owned().await?;
        Ok(CheckPermit {
            _owner: owner,
            _global: global,
        })
    }

    /// [`Self::acquire_permit`], giving up when the proxy shuts down.
    pub(crate) async fn acquire(
        &self,
        owner: Option<&Arc<Path>>,
        shutdown: &Notify,
    ) -> Result<CheckPermit, PolicyError> {
        tokio::select! {
            permit = self.acquire_permit(owner) => permit.map_err(|_| PolicyError::Shutdown),
            () = shutdown.notified() => Err(PolicyError::Shutdown),
        }
    }
}

/// Open or resume the proxy session on a new lease connection.
async fn take_lease(
    socket: &Path,
    timeout: Duration,
    request: RpcRequest<'_>,
) -> Result<Lease, PolicyError> {
    let mut connection = connect(socket, timeout).await?;
    let reply = with_timeout(timeout, connection.request(&request)).await?;
    let RpcReply::ProxySession(ProxySessionReply {
        ok: true,
        proxy_session,
    }) = reply
    else {
        return Err(PolicyError::UnexpectedReply("proxy_session"));
    };
    Ok(Lease {
        connection,
        token: proxy_session,
    })
}

/// Hold the lease, resuming the session each time policyd restarts. Signals
/// `lost` and stops when the new daemon cannot resume the session.
async fn keep_lease(
    mut connection: RpcConnection,
    socket: PathBuf,
    token: ProxySessionToken,
    timeout: Duration,
    lost: watch::Sender<LeaseState>,
) {
    loop {
        // policyd never writes to the lease, so reads end only when the
        // connection does.
        while connection.read_message().await.is_ok() {}
        tracing::warn!("policy session lease ended; resuming the session");

        let resume = RpcRequest::ResumeProxySession {
            proxy_session: token,
        };

        match take_lease(&socket, timeout, resume).await {
            Ok(lease) if lease.token == token => connection = lease.connection,
            Ok(_) => {
                tracing::error!("policyd resumed a different proxy session");
                lost.send_replace(LeaseState::Lost);
                return;
            }
            Err(error) => {
                tracing::error!(%error, "policy session cannot be resumed");
                lost.send_replace(LeaseState::Lost);
                return;
            }
        }
    }
}

/// Cancels a pending HTTP approval when dropped before a reply arrives.
///
/// The drop path runs in a spawned task so the cancellation RPC can be
/// awaited without blocking the dropping frame.
pub struct PendingPolicyCheck {
    policy: Arc<PolicySession>,
    request_id: ProxyRequestId,
    armed: bool,
}

impl PendingPolicyCheck {
    /// Create an armed pending check for the given policy session and request.
    #[must_use]
    pub const fn new(policy: Arc<PolicySession>, request_id: ProxyRequestId) -> Self {
        Self {
            policy,
            request_id,
            armed: true,
        }
    }

    /// Disarm the pending check so dropping it does not send a cancellation.
    pub const fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PendingPolicyCheck {
    fn drop(&mut self) {
        if self.armed {
            let policy = self.policy.clone();
            let request_id = self.request_id;
            tokio::spawn(async move {
                if let Err(error) = policy.cancel(request_id).await {
                    tracing::error!(%error, "failed to cancel dropped HTTP policy check");
                }
            });
        }
    }
}

impl PolicySession {
    /// Open the long-lived policy session used by this proxy.
    ///
    /// # Errors
    ///
    /// Returns an error when the policy socket cannot be reached or rejects
    /// the session.
    pub async fn open(path: impl AsRef<Path>, timeout: Duration) -> Result<Self, PolicyError> {
        let socket = path.as_ref().to_owned();
        let Lease { connection, token } =
            take_lease(&socket, timeout, RpcRequest::OpenProxySession).await?;
        let lost = watch::Sender::new(LeaseState::Held);
        let lost_rx = lost.subscribe();
        let lease = tokio::spawn(keep_lease(connection, socket.clone(), token, timeout, lost));

        Ok(Self {
            lease,
            lost: lost_rx,
            idle: Mutex::new(Vec::new()),
            short_rpcs: Arc::new(Semaphore::new(SHORT_RPC_CONNECTIONS)),
            verdicts: VerdictCache::default(),
            socket,
            token,
            timeout,
            ready_path: session_ready_path(),
        })
    }

    /// Wait until the session is lost: policyd restarted and could not
    /// resume it, so every claim this proxy holds is gone.
    pub async fn lost(&self) {
        // An error means the sender dropped: the lease task ended, which also
        // loses the session.
        drop(
            self.lost
                .clone()
                .wait_for(|state| *state == LeaseState::Lost)
                .await,
        );
    }

    fn lock_idle(&self) -> std::sync::MutexGuard<'_, Vec<PersistentRpcClient>> {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn rpc<T>(
        &self,
        request: RpcRequest<'_>,
        decode: impl FnOnce(RpcReply) -> Result<T, PolicyError>,
    ) -> Result<T, PolicyError> {
        // Checks are bounded by their own permits; everything else waits for
        // a share of the connections policyd admits instead of failing when
        // a burst of connections arrives.
        let _short = if matches!(
            request,
            RpcRequest::CheckHttp { .. } | RpcRequest::CheckNetworkFlow { .. }
        ) {
            None
        } else {
            Some(
                Arc::clone(&self.short_rpcs)
                    .acquire_owned()
                    .await
                    .map_err(|_| PolicyError::Shutdown)?,
            )
        };
        let mut client = self
            .lock_idle()
            .pop()
            .unwrap_or_else(|| PersistentRpcClient::new(&self.socket));
        let reply = client
            .request(&request, self.timeout)
            .await
            .map_err(|error| PolicyError::Rpc(Cow::Owned(error.to_string())))?;
        let result = decode(reply)?;
        // Interrupted, failed, or malformed exchanges drop their connection.
        // Never hold the idle-list lock across an RPC or wait for a busy
        // client.
        let mut idle = self.lock_idle();
        // ponytail: retain eight idle clients; grow this if measured
        // connection churn warrants using more of policyd's per-UID limit.
        if idle.len() < 8 {
            idle.push(client);
        }
        drop(idle);
        Ok(result)
    }

    async fn follow_subscription(
        &self,
        label: &'static str,
        mut make_request: impl FnMut() -> RpcRequest<'static>,
        mut on_reply: impl FnMut(RpcReply) -> SubscriptionAction,
        mut on_end: impl FnMut(),
    ) {
        let mut backoff = RESUBSCRIBE_BACKOFF_MIN;
        loop {
            let mut published = false;
            let refused = async {
                let Ok(mut connection) = RpcConnection::connect(&self.socket).await else {
                    return false;
                };
                if connection.write_request(&make_request()).await.is_err() {
                    return false;
                }
                loop {
                    match connection.read_message().await {
                        Ok(RpcMessage::Reply(reply)) => match on_reply(reply) {
                            SubscriptionAction::Published => published = true,
                            SubscriptionAction::Refused => return true,
                            SubscriptionAction::Ended => return false,
                        },
                        Err(_) => return false,
                        Ok(_) => {}
                    }
                }
            }
            .await;
            on_end();
            if refused {
                return;
            }
            if published {
                backoff = RESUBSCRIBE_BACKOFF_MIN;
            }
            tracing::warn!("{label} subscription ended; resubscribing");
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(RESUBSCRIBE_BACKOFF_MAX);
        }
    }

    /// Keep [`crate::freeze`]'s set of frozen cgroups equal to what policyd
    /// last published, for as long as the proxy runs.
    ///
    /// When the subscription ends the last set stays in force: policyd being
    /// gone means nobody thaws. The subscription is retried with backoff, and
    /// the first publication on the new one replaces the set.
    pub async fn follow_frozen_cgroups(&self) -> ! {
        self.follow_subscription(
            "frozen cgroups",
            || RpcRequest::SubscribeFrozenCgroups {
                proxy_session: self.token,
            },
            |reply| match reply {
                RpcReply::FrozenCgroups { cgroups } => {
                    crate::freeze::publish_frozen_cgroups(Arc::unwrap_or_clone(cgroups));
                    SubscriptionAction::Published
                }
                _ => SubscriptionAction::Ended,
            },
            || {},
        )
        .await;
        std::future::pending().await
    }

    /// Follow policyd's decision generation for as long as the proxy runs,
    /// so [`VerdictCache`] holds replies only while it is known.
    ///
    /// The generation is unknown from the start, whenever the subscription
    /// ends, and for good once policyd answers the subscription with an
    /// error (an older policyd): the proxy then asks policyd for every check.
    /// A subscription that ended is retried with backoff.
    pub async fn follow_decision_generation(&self) {
        self.follow_subscription(
            "decision generation",
            || RpcRequest::SubscribeDecisionGeneration {
                proxy_session: Some(self.token),
            },
            |reply| match reply {
                RpcReply::DecisionGeneration { generation } => {
                    self.verdicts.publish(generation);
                    SubscriptionAction::Published
                }
                RpcReply::Error(_) => SubscriptionAction::Refused,
                _ => SubscriptionAction::Ended,
            },
            || self.verdicts.lose(),
        )
        .await;
    }

    /// Publish the readiness marker after both listeners are bound.
    ///
    /// # Errors
    ///
    /// Returns an error when the systemd invocation ID is invalid or the
    /// marker cannot be installed.
    pub fn mark_ready(&self) -> Result<(), PolicyError> {
        if let Some(path) = &self.ready_path {
            mark_session_ready(path)?;
        }

        Ok(())
    }

    /// Claim one intercepted transport flow for this proxy session.
    ///
    /// # Errors
    ///
    /// Returns an error when policyd rejects or cannot identify the flow.
    pub async fn claim(&self, flow: NetworkFlowKey) -> Result<FlowClaim, PolicyError> {
        let connection_id = ProxyConnectionId::new();

        self.rpc(
            RpcRequest::ClaimNetworkFlow {
                proxy_session: self.token,
                flow,
                connection_id,
            },
            |reply| decode_flow_claim(reply, connection_id, "claim_network_flow"),
        )
        .await
    }

    /// Claim one output-redirected UDP flow by its visible socket tuple.
    ///
    /// # Errors
    ///
    /// Returns an error when policyd rejects or cannot uniquely identify the
    /// registered flow.
    pub async fn claim_udp_redirected(
        &self,
        source: SocketAddr,
        destination_port: u16,
    ) -> Result<FlowClaim, PolicyError> {
        let source_port = nonzero_port(source.port(), "source port must be non-zero")?;
        let destination_port = nonzero_port(destination_port, "destination port must be non-zero")?;
        let connection_id = ProxyConnectionId::new();

        self.rpc(
            RpcRequest::ClaimNetworkFlowBySource {
                proxy_session: self.token,
                selector: NetworkFlowSelector::new(
                    FlowProtocol::Udp,
                    source.ip(),
                    source_port,
                    destination_port,
                ),
                connection_id,
            },
            |reply| decode_flow_claim(reply, connection_id, "claim_network_flow_by_source"),
        )
        .await
    }

    /// Rebind a claimed association to a migrated UDP path.
    ///
    /// # Errors
    ///
    /// Returns an error when policyd rejects the attribution, connection
    /// identifier, owner, tuple, or destination.
    pub async fn rebind(&self, claim: &FlowClaim, flow: NetworkFlowKey) -> Result<(), PolicyError> {
        self.verdicts.forget_flow(&claim.attribution_token);
        self.rpc(
            RpcRequest::RebindNetworkFlow {
                proxy_session: self.token,
                attribution_token: claim.attribution_token,
                connection_id: claim.connection_id,
                flow,
            },
            |reply| decode_simple_reply(reply, "rebind_network_flow"),
        )
        .await
    }

    /// Ask policyd for a decision on one normalized HTTP request.
    ///
    /// # Errors
    ///
    /// Returns an error when the policy RPC fails or has an unexpected reply.
    pub async fn check_http(
        &self,
        request_id: ProxyRequestId,
        attribution_token: AttributionToken,
        request: &HttpRequest,
    ) -> Result<HttpCheckReply, PolicyError> {
        let mut url_buf = StackBuf::<512>::new();
        let wire_req = WireHttpRequest::from_request_into(request, &mut url_buf);
        self.rpc(
            RpcRequest::CheckHttp {
                proxy_session: self.token,
                request_id,
                attribution_token,
                request: wire_req,
            },
            |reply| {
                decode_proxy_reply(reply, request_id, "check_http", |body| match body {
                    ProxyReplyBody::HttpCheck(check) => Some(check),
                    _ => None,
                })
            },
        )
        .await
    }

    async fn run_cancellable_check<T, F>(
        self: &Arc<Self>,
        active_checks: &ActiveChecks,
        owner_cgroup: Option<&Arc<Path>>,
        shutdown: &Notify,
        call: impl FnOnce(ProxyRequestId) -> F,
    ) -> Result<T, PolicyError>
    where
        F: std::future::Future<Output = Result<T, PolicyError>>,
    {
        let _permit = active_checks.acquire(owner_cgroup, shutdown).await?;
        let request_id = ProxyRequestId::new();
        let mut pending = PendingPolicyCheck::new(Arc::clone(self), request_id);

        let check = tokio::select! {
            result = call(request_id) => result?,
            () = shutdown.notified() => {
                self.cancel(request_id).await?;
                pending.disarm();
                return Err(PolicyError::Shutdown);
            }
        };

        pending.disarm();
        Ok(check)
    }

    /// Ask policyd for a decision on one normalized HTTP request, holding
    /// one concurrency permit for the whole decision. A check beyond the cap
    /// queues until a permit frees.
    ///
    /// A request the flow was allowed a moment ago, under a generation policyd
    /// still publishes, is answered from [`VerdictCache`] without a permit or
    /// a round trip.
    ///
    /// The pending check is cancelled when the proxy shuts down before the
    /// decision arrives.
    ///
    /// # Errors
    ///
    /// Returns an error when the proxy shuts down while waiting for a permit
    /// or for the decision, or when the policy RPC fails.
    pub async fn check_http_cancellable(
        self: &Arc<Self>,
        attribution_token: AttributionToken,
        request: HttpRequest,
        active_checks: &ActiveChecks,
        owner_cgroup: Option<&Arc<Path>>,
        shutdown: &Notify,
    ) -> Result<HttpCheck, PolicyError> {
        // A lost session invalidates every claim, so nothing stored for one
        // may answer.
        if *self.lost.borrow() == LeaseState::Held
            && let Some(normalized) = self.verdicts.lookup(&attribution_token, &request)
        {
            tracing::debug!("HTTP check answered from the verdict cache");
            return Ok(HttpCheck {
                allowed: true,
                request: Some(normalized),
            });
        }

        // Read before the check is sent: a reply is stored only if this
        // generation is still the known one when it arrives.
        let generation = self.verdicts.known();

        let HttpCheckReply { ok, verdict, .. } = self
            .run_cancellable_check(active_checks, owner_cgroup, shutdown, |request_id| {
                tracing::debug!("HTTP check sent to policyd");
                self.check_http(request_id, attribution_token, &request)
            })
            .await?;

        let allowed = ok && verdict.allowed;
        let shared = allowed.then(|| Arc::new(request));
        if let Some(ref req) = shared {
            self.verdicts.store(
                attribution_token,
                Arc::clone(req),
                &verdict.source,
                generation,
            );
        }

        Ok(HttpCheck {
            allowed,
            request: shared,
        })
    }

    /// Ask policyd for a connection-level decision on a claimed flow whose
    /// stream carries no HTTP to decode (raw TCP passthrough).
    ///
    /// The check queues for one concurrency permit and is cancelled when the
    /// proxy shuts down before the decision arrives.
    ///
    /// # Errors
    ///
    /// Returns an error when the proxy shuts down while waiting for a permit
    /// or for the decision, or when the policy RPC fails or has an
    /// unexpected reply.
    pub async fn check_network_flow_cancellable(
        self: &Arc<Self>,
        attribution_token: AttributionToken,
        aliases: &[String],
        active_checks: &ActiveChecks,
        owner_cgroup: Option<&Arc<Path>>,
        shutdown: &Arc<Notify>,
    ) -> Result<CheckReply, PolicyError> {
        self.run_cancellable_check(active_checks, owner_cgroup, shutdown, |request_id| {
            self.check_network_flow(request_id, attribution_token, aliases)
        })
        .await
    }

    /// Ask policyd for a connection-level decision on a claimed flow.
    ///
    /// `aliases` are the prompt's attribution hints (see [`flow_alias_hint`]).
    ///
    /// # Errors
    ///
    /// Returns an error when the policy RPC fails or has an unexpected reply.
    pub async fn check_network_flow(
        &self,
        request_id: ProxyRequestId,
        attribution_token: AttributionToken,
        aliases: &[String],
    ) -> Result<CheckReply, PolicyError> {
        self.rpc(
            RpcRequest::CheckNetworkFlow {
                proxy_session: self.token,
                request_id,
                attribution_token,
                aliases: WireStringList::from_strings(aliases),
            },
            |reply| {
                decode_proxy_reply(reply, request_id, "check_network_flow", |body| match body {
                    ProxyReplyBody::NetworkFlow(check) => Some(check),
                    _ => None,
                })
            },
        )
        .await
    }

    /// Cancel a pending HTTP approval request.
    ///
    /// # Errors
    ///
    /// Returns an error when the cancellation RPC fails.
    pub async fn cancel(&self, request_id: ProxyRequestId) -> Result<(), PolicyError> {
        self.rpc(
            RpcRequest::CancelCheck {
                proxy_session: self.token,
                request_id,
            },
            |reply| {
                decode_proxy_reply(reply, request_id, "cancel_check", |body| match body {
                    ProxyReplyBody::Canceled(ok) if ok.ok => Some(()),
                    _ => None,
                })
            },
        )
        .await
    }

    /// Release a previously claimed intercepted flow.
    ///
    /// # Errors
    ///
    /// Returns an error when the release RPC fails or policyd rejects the
    /// claim identifier.
    pub async fn release(&self, claim: &FlowClaim) -> Result<(), PolicyError> {
        self.verdicts.forget_flow(&claim.attribution_token);
        self.rpc(
            RpcRequest::ReleaseNetworkFlow {
                proxy_session: self.token,
                attribution_token: claim.attribution_token,
                connection_id: claim.connection_id,
            },
            |reply| decode_simple_reply(reply, "release_network_flow"),
        )
        .await
    }

    fn clear_session_ready(&self) {
        if let Some(path) = &self.ready_path {
            let _ = fs::remove_file(path);
        }
    }
}

impl Drop for PolicySession {
    fn drop(&mut self) {
        self.lease.abort();
        self.clear_session_ready();
    }
}

fn decode_flow_claim(
    reply: RpcReply,
    connection_id: ProxyConnectionId,
    operation: &'static str,
) -> Result<FlowClaim, PolicyError> {
    if let RpcReply::FlowClaim(FlowClaimReply {
        ok: true,
        attribution_token,
        flow,
        policy_host,
        owner_cgroup,
    }) = reply
    {
        Ok(FlowClaim {
            attribution_token,
            connection_id,
            flow,
            policy_host,
            owner_cgroup: owner_cgroup.map(Arc::from),
        })
    } else {
        Err(PolicyError::UnexpectedReply(operation))
    }
}

fn decode_simple_reply(reply: RpcReply, operation: &'static str) -> Result<(), PolicyError> {
    match reply {
        RpcReply::Simple(ok) if ok.ok => Ok(()),
        RpcReply::Error(error) => Err(PolicyError::Rpc(error.error)),
        _ => Err(PolicyError::UnexpectedReply(operation)),
    }
}

fn decode_proxy_reply<T>(
    reply: RpcReply,
    request_id: ProxyRequestId,
    operation: &'static str,
    extract: impl FnOnce(ProxyReplyBody) -> Option<T>,
) -> Result<T, PolicyError> {
    match reply {
        RpcReply::Proxy(ProxyReply {
            request_id: reply_request_id,
            reply,
        }) if reply_request_id == request_id => match reply {
            ProxyReplyBody::Error(error) => Err(PolicyError::Rpc(error.error)),
            body => extract(body).ok_or(PolicyError::UnexpectedReply(operation)),
        },
        _ => Err(PolicyError::UnexpectedReply(operation)),
    }
}

fn session_ready_path() -> Option<PathBuf> {
    env::var_os("AGENT_SANDBOX_PROXY_SESSION_READY").map(PathBuf::from)
}

fn mark_session_ready(path: &Path) -> Result<(), PolicyError> {
    let invocation_id = env::var("INVOCATION_ID")
        .map_err(|_| PolicyError::Rpc(Cow::Borrowed("systemd invocation ID is unavailable")))?;

    if invocation_id.len() != 32
        || !invocation_id.bytes().all(|byte| {
            byte.is_ascii_digit() || byte.is_ascii_hexdigit() && byte.is_ascii_lowercase()
        })
    {
        return Err(PolicyError::Rpc(Cow::Borrowed(
            "systemd invocation ID is not lowercase hexadecimal",
        )));
    }

    let temporary = PathBuf::from(format!("{}.tmp.{}", path.display(), std::process::id()));

    fs::write(&temporary, format!("{invocation_id}\n")).map_err(|error| {
        PolicyError::Rpc(Cow::Owned(format!("write proxy readiness marker: {error}")))
    })?;

    #[cfg(unix)]
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o644)).map_err(|error| {
        PolicyError::Rpc(Cow::Owned(format!(
            "set proxy readiness marker permissions: {error}"
        )))
    })?;

    if let Err(error) = fs::rename(&temporary, path) {
        let _ = fs::remove_file(&temporary);

        return Err(PolicyError::Rpc(Cow::Owned(format!(
            "install proxy readiness marker: {error}"
        ))));
    }

    Ok(())
}

/// A failure interacting with the policyd service.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    /// The policy RPC failed.
    #[error("policy RPC failed: {0}")]
    Rpc(Cow<'static, str>),

    /// Policyd returned an unexpected reply for the named operation.
    #[error("policyd returned an unexpected reply for {0}")]
    UnexpectedReply(&'static str),

    /// The proxy is shutting down.
    #[error("proxy shutting down")]
    Shutdown,

    /// The request carries conflicting HTTP authorities.
    #[error("conflicting HTTP authorities")]
    AuthorityConflict,
}

impl PolicyError {
    /// Convert to a boxed error, replacing the generic authority conflict
    /// with the call-site message while preserving any other cause.
    pub(crate) fn into_boxed(self, conflict_message: &'static str) -> BoxError {
        match self {
            Self::AuthorityConflict => BoxError::from_static_str(conflict_message),
            other => BoxError::from(other),
        }
    }
}

/// Build the typed flow key used to claim an intercepted flow.
///
/// # Errors
///
/// Returns an error when either socket endpoint has a zero port.
pub fn flow_key(
    protocol: FlowProtocol,
    source: SocketAddr,
    destination: SocketAddr,
) -> Result<NetworkFlowKey, PolicyError> {
    Ok(NetworkFlowKey::new(
        protocol,
        source.ip(),
        nonzero_port(source.port(), "source port must be non-zero")?,
        destination.ip(),
        nonzero_port(destination.port(), "destination port must be non-zero")?,
    ))
}

fn nonzero_port(port: u16, msg: &'static str) -> Result<NonZeroU16, PolicyError> {
    NonZeroU16::new(port).ok_or(PolicyError::Rpc(Cow::Borrowed(msg)))
}

/// Parsed components of a policyd-normalized upstream HTTP target.
pub(crate) struct ParsedPolicyTarget {
    pub(crate) scheme: agent_sandbox_core::HttpScheme,
    pub(crate) host: agent_sandbox_core::HttpHost,
    pub(crate) port: u16,
}

/// Format a policy host and port into `buf` without allocating when it fits.
pub(crate) fn format_policy_authority<'a>(
    host: &HttpHost,
    port: u16,
    buf: &'a mut StackBuf<260>,
) -> &'a str {
    use std::fmt::Write as _;
    let _ = match host {
        HttpHost::Ip(ip) => {
            let ip = agent_sandbox_core::hosts::canonicalize_ip(*ip);
            match ip {
                IpAddr::V6(_) => write!(buf, "[{ip}]:{port}"),
                IpAddr::V4(_) => write!(buf, "{ip}:{port}"),
            }
        }
        HttpHost::Dns(name) => {
            if name.contains(':') {
                write!(buf, "[{name}]:{port}")
            } else {
                write!(buf, "{name}:{port}")
            }
        }
    };
    buf.as_str().unwrap_or("")
}

/// Extract the parsed scheme, host, and port from a normalized policy target
/// without re-formatting or re-parsing through `url`.
pub(crate) fn parse_policy_target(normalized: &HttpRequest) -> ParsedPolicyTarget {
    ParsedPolicyTarget {
        scheme: normalized.url.scheme,
        host: normalized.url.authority.host().clone(),
        port: normalized.url.authority.port_number(),
    }
}

/// Format a host and port as a policy authority.
#[must_use]
pub fn authority_for_policy(host: &str, port: u16) -> String {
    use std::fmt::Write as _;

    let is_ipv6 = host.contains(':');
    let mut out = String::with_capacity(host.len() + if is_ipv6 { 8 } else { 6 });
    if is_ipv6 {
        out.push('[');
        out.push_str(host);
        out.push(']');
    } else {
        out.push_str(host);
    }
    let _ = write!(&mut out, ":{port}");
    out
}

pub(crate) fn parse_authority_with_fallback(
    value: &str,
    fallback_port: u16,
) -> Result<HttpAuthority, PolicyError> {
    if fallback_port != 0 {
        let has_port = if let Some(rest) = value.strip_prefix('[') {
            rest.find(']')
                .is_some_and(|close| rest[close + 1..].starts_with(':'))
        } else {
            value
                .split_once(':')
                .is_some_and(|(_, port)| !port.contains(':'))
        };
        let with_port_buf = if has_port {
            None
        } else {
            StackBuf::<280>::try_fmt(format_args!("{value}:{fallback_port}"))
        };
        let candidate = match (&with_port_buf, has_port) {
            (Some(buf), false) => buf.as_str().ok(),
            (_, true) => Some(value),
            (None, false) => None,
        };
        if let Some(candidate) = candidate
            && let Ok(parsed) =
                HttpAuthority::parse(agent_sandbox_core::HttpScheme::Http, candidate)
        {
            return Ok(parsed);
        }
    }

    let candidate_buf = StackBuf::<280>::try_fmt(format_args!("http://{value}/"));
    let owned;
    let candidate = if let Some(buf) = &candidate_buf {
        buf.as_str().map_err(|error| {
            PolicyError::Rpc(Cow::Owned(format!("invalid HTTP authority: {error}")))
        })?
    } else {
        owned = format!("http://{value}/");
        owned.as_str()
    };
    let url = url::Url::parse(candidate).map_err(|error| {
        PolicyError::Rpc(Cow::Owned(format!("invalid HTTP authority: {error}")))
    })?;
    let host = url.host_str().ok_or(PolicyError::Rpc(Cow::Borrowed(
        "HTTP authority has no host",
    )))?;
    let port = url.port().unwrap_or(fallback_port);
    let authority_buf = StackBuf::<280>::try_fmt(format_args!("{host}:{port}"));
    if let Some(buf) = &authority_buf
        && let Ok(s) = buf.as_str()
        && let Ok(parsed) = HttpAuthority::parse(agent_sandbox_core::HttpScheme::Http, s)
    {
        return Ok(parsed);
    }
    Err(PolicyError::Rpc(Cow::Borrowed("invalid HTTP authority")))
}

/// Normalize an HTTP authority into a typed [`HttpAuthority`] without
/// allocating a formatted `String`.
///
/// # Errors
///
/// Returns an error when the authority is malformed or has no host.
pub(crate) fn normalize_authority_value(
    value: &str,
    fallback_port: u16,
) -> Result<HttpAuthority, PolicyError> {
    parse_authority_with_fallback(value, fallback_port)
}

/// Reconcile HTTP authority candidates into one typed [`HttpAuthority`].
///
/// # Errors
///
/// Returns an error when the candidates disagree or none is present.
pub(crate) fn reconcile_authority_values(
    candidates: &[&str],
    fallback_port: u16,
) -> Result<HttpAuthority, PolicyError> {
    let mut canonical: Option<HttpAuthority> = None;

    for (index, candidate) in candidates.iter().enumerate() {
        if candidates[..index].contains(candidate) {
            continue;
        }
        let parsed = normalize_authority_value(candidate, fallback_port)?;
        if canonical
            .as_ref()
            .is_some_and(|existing| existing != &parsed)
        {
            return Err(PolicyError::AuthorityConflict);
        }
        canonical = Some(parsed);
    }

    canonical.ok_or(PolicyError::Rpc(Cow::Borrowed(
        "HTTP request has no authority",
    )))
}

/// Normalize an HTTP authority and apply a fallback port when absent.
///
/// # Errors
///
/// Returns an error when the authority is malformed or has no host.
pub fn normalize_authority(value: &str, fallback_port: u16) -> Result<String, PolicyError> {
    let parsed = normalize_authority_value(value, fallback_port)?;
    let mut buf = StackBuf::<260>::new();
    let s = format_policy_authority(parsed.host(), parsed.port().get(), &mut buf);
    if !s.is_empty() {
        return Ok(s.to_owned());
    }
    Ok(authority_for_policy(
        &parsed.host().to_string(),
        parsed.port().get(),
    ))
}

/// Reconcile HTTP authority candidates into one canonical authority.
///
/// Every present candidate must normalize to the same authority.
///
/// # Errors
///
/// Returns an error when the candidates disagree or none is present.
pub fn reconcile_authorities(
    candidates: &[&str],
    fallback_port: u16,
) -> Result<String, PolicyError> {
    let parsed = reconcile_authority_values(candidates, fallback_port)?;
    let mut buf = StackBuf::<260>::new();
    let s = format_policy_authority(parsed.host(), parsed.port().get(), &mut buf);
    if !s.is_empty() {
        return Ok(s.to_owned());
    }
    Ok(authority_for_policy(
        &parsed.host().to_string(),
        parsed.port().get(),
    ))
}

/// Prompt hints for a raw flow: the other names its destination address is
/// known by, carried beside the check as aliases.
///
/// A raw flow carries no hostname of its own. The policy host is the name the
/// DNS cache gave the destination, and on a shared address it is only a best
/// guess, so the prompt also lists the other names the DNS forwarder saw for
/// the address and the names earlier approvals bound to it. This is the same
/// source the transport checks of the NFQUEUE path use. Only plain hostnames
/// survive, at most `MAX_ALIASES` of them.
///
/// Empty when there is nothing to add or the files cannot be read: hints
/// never block a check.
pub async fn flow_alias_hint(claim: &FlowClaim) -> Vec<String> {
    let destination = claim.flow.destination_ip().to_canonical();
    let policy_host = claim.policy_host.to_string();

    tokio::task::spawn_blocking(move || {
        let bindings = env::var_os("AGENT_SANDBOX_APPROVED_BINDINGS")
            .map_or_else(|| PathBuf::from(APPROVED_BINDINGS_PATH), PathBuf::from);

        alias_hint(destination, &policy_host, None, &bindings)
    })
    .await
    .unwrap_or_default()
}

/// [`flow_alias_hint`] over explicit DNS cache and approved-bindings files.
fn alias_hint(
    destination: IpAddr,
    policy_host: &str,
    cache_path: Option<&Path>,
    bindings_path: &Path,
) -> Vec<String> {
    let ip = destination.to_string();

    let mut aliases: Vec<String> = lookup_dns_names(&ip, cache_path)
        .into_iter()
        .map(|name| name.host)
        .collect();

    for alias in ApprovedBindings::load(bindings_path).aliases(&ip) {
        if !aliases.iter().any(|known| known == alias) {
            aliases.push(alias.to_owned());
        }
    }

    aliases.retain(|alias| alias != policy_host);
    sanitize_aliases(aliases)
}
