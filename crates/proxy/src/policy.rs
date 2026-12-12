//! Policy client logic for the transparent proxy.
//!
//! Builds flow claims and authority keys, stores per-claim policy session
//! state, and communicates with policyd to obtain verdicts for intercepted
//! traffic.
use std::{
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
    FlowProtocol, HttpCheckReply, HttpRequest, NetworkFlowKey, NetworkFlowSelector,
    NormalizedPolicyHost, PersistentRpcClient, ProxyConnectionId, ProxyReply, ProxyReplyBody,
    ProxyRequestId, ProxySessionReply, ProxySessionToken, RpcClientError, RpcConnection,
    RpcMessage, RpcReply, RpcRequest, attach_check_aliases, hosts::sanitize_aliases,
    lookup_dns_names,
};
use rama_core::error::{BoxError, BoxErrorExt};
use tokio::sync::{AcquireError, Notify, OwnedSemaphorePermit, Semaphore, watch};

use crate::verdict_cache::VerdictCache;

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
    ) -> Result<HttpCheckReply, BoxError> {
        match self {
            Self::Local(session) => Ok(session
                .check_http_cancellable(
                    claim.attribution_token.clone(),
                    request,
                    checks,
                    claim.owner_cgroup.as_deref(),
                    shutdown,
                )
                .await?),
            Self::Remote(flow) => flow.check(request).await,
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
    pub owner_cgroup: Option<PathBuf>,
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

/// How one decision generation subscription ended.
enum GenerationSubscription {
    /// Policyd answered the subscription with an error: it publishes no
    /// generation.
    Refused,

    /// The connection ended; `published` tells whether it carried any
    /// generation.
    Ended { published: bool },
}

/// A connection that holds a proxy session, and the session's token.
struct Lease {
    connection: RpcConnection,
    token: ProxySessionToken,
}

/// Connect to policyd, waiting up to `timeout` for its socket to appear.
async fn connect(socket: &Path, timeout: Duration) -> Result<RpcConnection, PolicyError> {
    tokio::time::timeout(timeout, async {
        loop {
            match RpcConnection::connect(socket).await {
                Ok(connection) => break Ok(connection),
                Err(RpcClientError::Io(error))
                    if matches!(
                        error.kind(),
                        ErrorKind::NotFound | ErrorKind::ConnectionRefused
                    ) =>
                {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(error) => break Err(error),
            }
        }
    })
    .await
    .map_err(|_| PolicyError::Rpc("policy RPC timed out".to_owned()))?
    .map_err(|error| PolicyError::Rpc(error.to_string()))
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
    owners: Arc<Mutex<HashMap<PathBuf, Weak<Semaphore>>>>,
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
    fn owner_permits(&self, owner: Option<&Path>) -> Arc<Semaphore> {
        let mut owners = self.owners.lock().unwrap_or_else(PoisonError::into_inner);
        owners.retain(|_, permits| permits.strong_count() > 0);
        let key = owner.unwrap_or_else(|| Path::new(""));
        if let Some(permits) = owners.get(key).and_then(Weak::upgrade) {
            return permits;
        }
        let permits = Arc::new(Semaphore::new(self.owner_limit));
        owners.insert(key.to_path_buf(), Arc::downgrade(&permits));
        permits
    }

    /// Wait for the owner's permit, then the proxy-wide one. Work over the
    /// owner's share waits without queueing for proxy-wide permits.
    ///
    /// # Errors
    /// Fails only when a semaphore is closed, which nothing here does.
    pub async fn acquire_permit(&self, owner: Option<&Path>) -> Result<CheckPermit, AcquireError> {
        let owner = self.owner_permits(owner).acquire_owned().await?;
        let global = Arc::clone(&self.global).acquire_owned().await?;
        Ok(CheckPermit {
            _owner: owner,
            _global: global,
        })
    }

    /// [`Self::acquire_permit`], giving up when the proxy shuts down.
    async fn acquire(
        &self,
        owner: Option<&Path>,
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
    request: RpcRequest,
) -> Result<Lease, PolicyError> {
    let mut connection = connect(socket, timeout).await?;

    let reply = tokio::time::timeout(timeout, connection.request(request))
        .await
        .map_err(|_| PolicyError::Rpc("policy RPC timed out".to_owned()))?
        .map_err(|error| PolicyError::Rpc(error.to_string()))?;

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
            proxy_session: token.clone(),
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
    state: PendingState,
}

/// Whether dropping a [`PendingPolicyCheck`] must cancel the approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingState {
    Armed,
    Disarmed,
}

impl PendingPolicyCheck {
    /// Create an armed pending check for the given policy session and request.
    #[must_use]
    pub const fn new(policy: Arc<PolicySession>, request_id: ProxyRequestId) -> Self {
        Self {
            policy,
            request_id,
            state: PendingState::Armed,
        }
    }

    /// Disarm the pending check so dropping it does not send a cancellation.
    pub const fn disarm(&mut self) {
        self.state = PendingState::Disarmed;
    }
}

impl Drop for PendingPolicyCheck {
    fn drop(&mut self) {
        if self.state == PendingState::Armed {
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
        let lease = tokio::spawn(keep_lease(
            connection,
            socket.clone(),
            token.clone(),
            timeout,
            lost,
        ));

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

    async fn rpc<T>(
        &self,
        request: RpcRequest,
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
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop()
            .unwrap_or_else(|| PersistentRpcClient::new(&self.socket));
        let reply = client
            .request(request, self.timeout)
            .await
            .map_err(|error| PolicyError::Rpc(error.to_string()))?;
        let result = decode(reply)?;
        // Interrupted, failed, or malformed exchanges drop their connection.
        // Never hold the idle-list lock across an RPC or wait for a busy
        // client.
        {
            let mut idle = self
                .idle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // ponytail: retain eight idle clients; grow this if measured
            // connection churn warrants using more of policyd's per-UID limit.
            if idle.len() < 8 {
                idle.push(client);
            }
        }
        Ok(result)
    }

    /// Keep [`crate::freeze`]'s set of frozen cgroups equal to what policyd
    /// last published, for as long as the proxy runs.
    ///
    /// When the subscription ends the last set stays in force: policyd being
    /// gone means nobody thaws. The subscription is retried with backoff, and
    /// the first publication on the new one replaces the set.
    pub async fn follow_frozen_cgroups(&self) -> ! {
        let mut backoff = RESUBSCRIBE_BACKOFF_MIN;

        loop {
            if self.read_frozen_cgroups().await {
                backoff = RESUBSCRIBE_BACKOFF_MIN;
            }

            tracing::warn!("frozen cgroups subscription ended; resubscribing");
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(RESUBSCRIBE_BACKOFF_MAX);
        }
    }

    /// Publish each set policyd sends on one subscription until it ends.
    /// Returns whether policyd sent any.
    async fn read_frozen_cgroups(&self) -> bool {
        let Ok(mut connection) = RpcConnection::connect(&self.socket).await else {
            return false;
        };
        let request = RpcRequest::SubscribeFrozenCgroups {
            proxy_session: self.token.clone(),
        };

        if connection.write_request(&request).await.is_err() {
            return false;
        }

        let mut published = false;

        loop {
            match connection.read_message().await {
                Ok(RpcMessage::Reply(RpcReply::FrozenCgroups { cgroups })) => {
                    crate::freeze::publish_frozen_cgroups(cgroups);
                    published = true;
                }
                Ok(RpcMessage::Reply(_)) | Err(_) => return published,
                Ok(_) => {}
            }
        }
    }

    /// Follow policyd's decision generation for as long as the proxy runs,
    /// so [`VerdictCache`] holds replies only while it is known.
    ///
    /// The generation is unknown from the start, whenever the subscription
    /// ends, and for good once policyd answers the subscription with an
    /// error (an older policyd): the proxy then asks policyd for every check.
    /// A subscription that ended is retried with backoff.
    pub async fn follow_decision_generation(&self) {
        let mut backoff = RESUBSCRIBE_BACKOFF_MIN;

        loop {
            let ended = self.read_decision_generation().await;

            self.verdicts.lose();

            match ended {
                GenerationSubscription::Refused => return,
                GenerationSubscription::Ended { published } => {
                    if published {
                        backoff = RESUBSCRIBE_BACKOFF_MIN;
                    }
                }
            }

            tracing::warn!("decision generation subscription ended; resubscribing");
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(RESUBSCRIBE_BACKOFF_MAX);
        }
    }

    /// Record each generation policyd sends on one subscription until it
    /// ends.
    async fn read_decision_generation(&self) -> GenerationSubscription {
        let Ok(mut connection) = RpcConnection::connect(&self.socket).await else {
            return GenerationSubscription::Ended { published: false };
        };
        let request = RpcRequest::SubscribeDecisionGeneration {
            proxy_session: Some(self.token.clone()),
        };

        if connection.write_request(&request).await.is_err() {
            return GenerationSubscription::Ended { published: false };
        }

        let mut published = false;

        loop {
            match connection.read_message().await {
                Ok(RpcMessage::Reply(RpcReply::DecisionGeneration { generation })) => {
                    self.verdicts.publish(generation);
                    published = true;
                }
                Ok(RpcMessage::Reply(RpcReply::Error(_))) => {
                    return GenerationSubscription::Refused;
                }
                Ok(RpcMessage::Reply(_)) | Err(_) => {
                    return GenerationSubscription::Ended { published };
                }
                Ok(_) => {}
            }
        }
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
                proxy_session: self.token.clone(),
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
        let source_port = NonZeroU16::new(source.port())
            .ok_or_else(|| PolicyError::Rpc("source port must be non-zero".to_owned()))?;

        let destination_port = NonZeroU16::new(destination_port)
            .ok_or_else(|| PolicyError::Rpc("destination port must be non-zero".to_owned()))?;

        let connection_id = ProxyConnectionId::new();

        self.rpc(
            RpcRequest::ClaimNetworkFlowBySource {
                proxy_session: self.token.clone(),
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
                proxy_session: self.token.clone(),
                attribution_token: claim.attribution_token.clone(),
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
        request: HttpRequest,
    ) -> Result<HttpCheckReply, PolicyError> {
        self.rpc(
            RpcRequest::CheckHttp {
                proxy_session: self.token.clone(),
                request_id,
                attribution_token,
                request,
            },
            |reply| decode_http_check_reply(reply, request_id),
        )
        .await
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
        owner_cgroup: Option<&Path>,
        shutdown: &Notify,
    ) -> Result<HttpCheckReply, PolicyError> {
        // A lost session invalidates every claim, so nothing stored for one
        // may answer.
        if *self.lost.borrow() == LeaseState::Held
            && let Some(reply) = self.verdicts.lookup(&attribution_token, &request)
        {
            tracing::debug!("HTTP check answered from the verdict cache");
            return Ok(reply);
        }

        // Read before the check is sent: a reply is stored only if this
        // generation is still the known one when it arrives.
        let generation = self.verdicts.known();
        let stored_request = generation.is_some().then(|| request.clone());
        let stored_token = attribution_token.clone();
        let _permit = active_checks.acquire(owner_cgroup, shutdown).await?;

        let request_id = ProxyRequestId::new();
        let mut pending = PendingPolicyCheck::new(Arc::clone(self), request_id);
        tracing::debug!("HTTP check sent to policyd");

        let check = tokio::select! {
            result = self.check_http(request_id, attribution_token, request) => result?,
            () = shutdown.notified() => {
                self.cancel(request_id).await?;
                pending.disarm();
                return Err(PolicyError::Shutdown);
            }
        };

        pending.disarm();

        if let Some(request) = stored_request {
            self.verdicts
                .store(&stored_token, request, &check, generation);
        }

        Ok(check)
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
        url: Option<String>,
        active_checks: &ActiveChecks,
        owner_cgroup: Option<&Path>,
        shutdown: &Arc<Notify>,
    ) -> Result<CheckReply, PolicyError> {
        let _permit = active_checks.acquire(owner_cgroup, shutdown).await?;

        let request_id = ProxyRequestId::new();
        let mut pending = PendingPolicyCheck::new(Arc::clone(self), request_id);

        let check = tokio::select! {
            result = self.check_network_flow(request_id, attribution_token, url) => result?,
            () = shutdown.notified() => {
                self.cancel(request_id).await?;
                pending.disarm();
                return Err(PolicyError::Shutdown);
            }
        };

        pending.disarm();
        Ok(check)
    }

    /// Ask policyd for a connection-level decision on a claimed flow.
    ///
    /// `url` carries the prompt's attribution hints (see
    /// [`flow_alias_hint`]).
    ///
    /// # Errors
    ///
    /// Returns an error when the policy RPC fails or has an unexpected reply.
    pub async fn check_network_flow(
        &self,
        request_id: ProxyRequestId,
        attribution_token: AttributionToken,
        url: Option<String>,
    ) -> Result<CheckReply, PolicyError> {
        self.rpc(
            RpcRequest::CheckNetworkFlow {
                proxy_session: self.token.clone(),
                request_id,
                attribution_token,
                url,
            },
            |reply| match reply {
                RpcReply::Proxy(ProxyReply {
                    request_id: reply_request_id,
                    reply,
                }) if reply_request_id == request_id => match reply {
                    ProxyReplyBody::NetworkFlow(check) => Ok(check),
                    ProxyReplyBody::Error(error) => Err(PolicyError::Rpc(error.error)),
                    _ => Err(PolicyError::UnexpectedReply("check_network_flow")),
                },
                _ => Err(PolicyError::UnexpectedReply("check_network_flow")),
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
                proxy_session: self.token.clone(),
                request_id,
            },
            |reply| match reply {
                RpcReply::Proxy(ProxyReply {
                    request_id: reply_request_id,
                    reply: ProxyReplyBody::Canceled(ok),
                }) if reply_request_id == request_id && ok.ok => Ok(()),
                _ => Err(PolicyError::UnexpectedReply("cancel_check")),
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
                proxy_session: self.token.clone(),
                attribution_token: claim.attribution_token.clone(),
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
            owner_cgroup,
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

fn decode_http_check_reply(
    reply: RpcReply,
    request_id: ProxyRequestId,
) -> Result<HttpCheckReply, PolicyError> {
    match reply {
        RpcReply::Proxy(ProxyReply {
            request_id: reply_request_id,
            reply,
        }) if reply_request_id == request_id => match reply {
            ProxyReplyBody::HttpCheck(check) => Ok(check),
            ProxyReplyBody::Error(error) => Err(PolicyError::Rpc(error.error)),
            _ => Err(PolicyError::UnexpectedReply("check_http")),
        },

        _ => Err(PolicyError::UnexpectedReply("check_http")),
    }
}

fn session_ready_path() -> Option<PathBuf> {
    env::var_os("AGENT_SANDBOX_PROXY_SESSION_READY").map(PathBuf::from)
}

fn mark_session_ready(path: &Path) -> Result<(), PolicyError> {
    let invocation_id = env::var("INVOCATION_ID")
        .map_err(|_| PolicyError::Rpc("systemd invocation ID is unavailable".to_owned()))?;

    if invocation_id.len() != 32
        || !invocation_id.bytes().all(|byte| {
            byte.is_ascii_digit() || byte.is_ascii_hexdigit() && byte.is_ascii_lowercase()
        })
    {
        return Err(PolicyError::Rpc(
            "systemd invocation ID is not lowercase hexadecimal".to_owned(),
        ));
    }

    let temporary = PathBuf::from(format!("{}.tmp.{}", path.display(), std::process::id()));

    fs::write(&temporary, format!("{invocation_id}\n"))
        .map_err(|error| PolicyError::Rpc(format!("write proxy readiness marker: {error}")))?;

    #[cfg(unix)]
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o644)).map_err(|error| {
        PolicyError::Rpc(format!("set proxy readiness marker permissions: {error}"))
    })?;

    if let Err(error) = fs::rename(&temporary, path) {
        let _ = fs::remove_file(&temporary);

        return Err(PolicyError::Rpc(format!(
            "install proxy readiness marker: {error}"
        )));
    }

    Ok(())
}

/// A failure interacting with the policyd service.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    /// The policy RPC failed.
    #[error("policy RPC failed: {0}")]
    Rpc(String),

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
    let source_port = NonZeroU16::new(source.port())
        .ok_or_else(|| PolicyError::Rpc("source port must be non-zero".to_owned()))?;

    let destination_port = NonZeroU16::new(destination.port())
        .ok_or_else(|| PolicyError::Rpc("destination port must be non-zero".to_owned()))?;

    Ok(NetworkFlowKey::new(
        protocol,
        source.ip(),
        source_port,
        destination.ip(),
        destination_port,
    ))
}

/// Format a host and port as a policy authority.
#[must_use]
pub fn authority_for_policy(host: &str, port: u16) -> String {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(_)) => format!("[{host}]:{port}"),
        _ => format!("{host}:{port}"),
    }
}

/// Normalize an HTTP authority and apply a fallback port when absent.
///
/// # Errors
///
/// Returns an error when the authority is malformed or has no host.
pub fn normalize_authority(value: &str, fallback_port: u16) -> Result<String, PolicyError> {
    let url = url::Url::parse(&format!("http://{value}/"))
        .map_err(|error| PolicyError::Rpc(format!("invalid HTTP authority: {error}")))?;

    let host = url
        .host_str()
        .ok_or_else(|| PolicyError::Rpc("HTTP authority has no host".to_owned()))?;

    Ok(authority_for_policy(
        host,
        url.port().unwrap_or(fallback_port),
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
    let mut canonical: Option<String> = None;

    for candidate in candidates {
        let normalized = normalize_authority(candidate, fallback_port)?;

        if canonical
            .as_deref()
            .is_some_and(|existing| existing != normalized)
        {
            return Err(PolicyError::AuthorityConflict);
        }

        canonical = Some(normalized);
    }

    canonical.ok_or_else(|| PolicyError::Rpc("HTTP request has no authority".to_owned()))
}

/// Prompt hints for a raw flow: the other names its destination address is
/// known by, attached to the check as an alias fragment.
///
/// A raw flow carries no hostname of its own. The policy host is the name the
/// DNS cache gave the destination, and on a shared address it is only a best
/// guess, so the prompt also lists the other names the DNS forwarder saw for
/// the address and the names earlier approvals bound to it. This is the same
/// source the transport checks of the NFQUEUE path use. Only plain hostnames
/// survive, at most `MAX_ALIASES` of them.
///
/// `None` when there is nothing to add or the files cannot be read: hints
/// never block a check.
pub async fn flow_alias_hint(claim: &FlowClaim) -> Option<String> {
    let destination = claim.flow.destination_ip().to_canonical();
    let policy_host = claim.policy_host.to_string();

    tokio::task::spawn_blocking(move || {
        let bindings = env::var_os("AGENT_SANDBOX_APPROVED_BINDINGS")
            .map_or_else(|| PathBuf::from(APPROVED_BINDINGS_PATH), PathBuf::from);

        alias_hint(destination, &policy_host, None, &bindings)
    })
    .await
    .ok()
    .flatten()
}

/// [`flow_alias_hint`] over explicit DNS cache and approved-bindings files.
fn alias_hint(
    destination: IpAddr,
    policy_host: &str,
    cache_path: Option<&Path>,
    bindings_path: &Path,
) -> Option<String> {
    let ip = destination.to_string();

    let mut aliases: Vec<String> = lookup_dns_names(&ip, cache_path)
        .into_iter()
        .map(|name| name.host)
        .collect();

    for alias in ApprovedBindings::load(bindings_path).aliases(&ip) {
        if !aliases.contains(&alias) {
            aliases.push(alias);
        }
    }

    aliases.retain(|alias| alias != policy_host);
    let aliases = sanitize_aliases(aliases);

    attach_check_aliases(None, &aliases)
}

/// Minimal policyd used by policy-decision tests in this crate.
///
/// Answers session opens and policy checks, and records every check and
/// cancellation it observes. Check replies wait on `release_checks`, so a
/// test can hold a decision pending while it exercises the shutdown path.
#[cfg(test)]
pub(crate) mod test_support {
    use std::{
        path::PathBuf,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
    };

    use agent_sandbox_core::{
        AttributionToken, CheckReply, FlowClaimReply, HttpCheckReply, HttpRequest, NetworkFlowKey,
        NormalizedPolicyHost, ProxyReply, ProxyRequestId, ProxySessionReply, ProxySessionToken,
        RpcReply, SimpleOkReply, Verdict, VerdictSource,
    };
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::UnixListener,
        sync::{Notify, mpsc},
    };

    /// One policy operation observed by the fake service.
    pub enum FakePolicyEvent {
        Check,
        Cancel,
    }

    /// A fake policyd bound to a Unix socket in a temporary directory.
    pub struct FakePolicy {
        pub socket: PathBuf,
        pub events: mpsc::UnboundedReceiver<FakePolicyEvent>,
        pub release_checks: Arc<Notify>,
        pub connections: Arc<AtomicUsize>,
        _dir: tempfile::TempDir,
        _task: tokio::task::JoinHandle<()>,
    }

    impl FakePolicy {
        /// Start the fake service on a fresh socket in a temporary directory.
        pub fn start() -> Self {
            Self::start_with_network_verdict(true)
        }

        /// Start the fake service whose connection-level network checks deny.
        pub fn start_denying_network() -> Self {
            Self::start_with_network_verdict(false)
        }

        fn start_with_network_verdict(allow_network: bool) -> Self {
            let dir = tempfile::tempdir().expect("temporary directory");
            let socket = dir.path().join("policy.sock");
            let listener = UnixListener::bind(&socket).expect("bind fake policy socket");
            let (events_tx, events) = mpsc::unbounded_channel();
            let release_checks = Arc::new(Notify::new());
            let connections = Arc::new(AtomicUsize::new(0));
            let deny_network = Arc::new(AtomicBool::new(!allow_network));
            let task = tokio::spawn(serve(
                listener,
                events_tx,
                release_checks.clone(),
                connections.clone(),
                deny_network,
            ));

            Self {
                socket,
                events,
                release_checks,
                connections,
                _dir: dir,
                _task: task,
            }
        }
    }

    async fn serve(
        listener: UnixListener,
        events: mpsc::UnboundedSender<FakePolicyEvent>,
        release_checks: Arc<Notify>,
        connections: Arc<AtomicUsize>,
        deny_network: Arc<AtomicBool>,
    ) {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };

            connections.fetch_add(1, Ordering::SeqCst);
            let events = events.clone();
            let release_checks = release_checks.clone();
            let deny_network = deny_network.clone();
            tokio::spawn(serve_connection(
                stream,
                events,
                release_checks,
                deny_network,
            ));
        }
    }

    async fn serve_connection(
        stream: tokio::net::UnixStream,
        events: mpsc::UnboundedSender<FakePolicyEvent>,
        release_checks: Arc<Notify>,
        deny_network: Arc<AtomicBool>,
    ) {
        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);
        let mut line = String::new();

        loop {
            line.clear();
            if reader.read_line(&mut line).await.is_err() || line.is_empty() {
                return;
            }

            let value: serde_json::Value = match serde_json::from_str(line.trim()) {
                Ok(value) => value,
                Err(_) => return,
            };

            let reply = match value.get("op").and_then(serde_json::Value::as_str) {
                Some("open_proxy_session") => Some(RpcReply::ProxySession(ProxySessionReply {
                    ok: true,
                    proxy_session: ProxySessionToken::from_bytes([1; 32]),
                })),

                Some("check_http") => {
                    let request_id: ProxyRequestId = field(&value, "request_id");

                    let _ = events.send(FakePolicyEvent::Check);

                    release_checks.notified().await;

                    let request: HttpRequest = field(&value, "request");

                    Some(RpcReply::Proxy(ProxyReply::from_reply(
                        request_id,
                        RpcReply::HttpCheck(HttpCheckReply::from_verdict(
                            request,
                            Verdict::allowed(VerdictSource::policy()),
                        )),
                    )))
                }

                Some("claim_network_flow") => {
                    let flow: NetworkFlowKey = field(&value, "flow");

                    Some(RpcReply::FlowClaim(FlowClaimReply {
                        ok: true,
                        attribution_token: AttributionToken::from_bytes([2; 32]),
                        flow,
                        policy_host: NormalizedPolicyHost::parse("example.test")
                            .expect("static policy host"),
                        owner_cgroup: None,
                    }))
                }

                Some("check_network_flow") => {
                    let _ = events.send(FakePolicyEvent::Check);
                    let allowed = !deny_network.load(Ordering::SeqCst);

                    Some(RpcReply::Proxy(ProxyReply::from_reply(
                        field(&value, "request_id"),
                        RpcReply::Check(if allowed {
                            CheckReply::allowed(VerdictSource::policy())
                        } else {
                            CheckReply::denied(VerdictSource::policy())
                        }),
                    )))
                }

                Some("release_network_flow") => Some(RpcReply::Simple(SimpleOkReply { ok: true })),

                Some("cancel_check") => {
                    let _ = events.send(FakePolicyEvent::Cancel);

                    Some(RpcReply::Proxy(ProxyReply::from_reply(
                        field(&value, "request_id"),
                        RpcReply::Simple(SimpleOkReply { ok: true }),
                    )))
                }

                _ => None,
            };

            let Some(reply) = reply else {
                return;
            };

            let encoded = serde_json::to_vec(&reply).expect("encode policy reply");
            let _ = writer.write_all(&encoded).await;
            let _ = writer.write_all(b"\n").await;
            let _ = writer.flush().await;
        }
    }

    fn field<T: serde::de::DeserializeOwned>(value: &serde_json::Value, name: &str) -> T {
        serde_json::from_value(value.get(name).cloned().expect(name)).expect(name)
    }
}

#[cfg(test)]
mod tests {
    use std::{path::Path, sync::Arc, time::Duration};

    use agent_sandbox_core::{
        AttributionToken, ErrorReply, HttpCheckReply, HttpRequest, ProxyReply, ProxyReplyBody,
        ProxyRequestId, ProxySessionReply, ProxySessionToken, RpcReply,
    };
    use tokio::sync::Notify;

    use super::{
        ActiveChecks, PolicyError, PolicySession, alias_hint, decode_http_check_reply,
        normalize_authority, reconcile_authorities,
    };
    use crate::policy::test_support::{FakePolicy, FakePolicyEvent};

    /// One accepted connection to the fake policyd and the request it sent.
    struct Accepted {
        stream: tokio::net::UnixStream,
        request: serde_json::Value,
    }

    async fn accept_request(listener: &tokio::net::UnixListener) -> Accepted {
        use tokio::io::AsyncBufReadExt;

        let (stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("proxy must connect")
            .expect("accept");
        let mut reader = tokio::io::BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.expect("read request");
        Accepted {
            stream: reader.into_inner(),
            request: serde_json::from_str(&line).expect("request JSON"),
        }
    }

    async fn send_reply(stream: &mut tokio::net::UnixStream, reply: &RpcReply) {
        use tokio::io::AsyncWriteExt;

        let mut line = serde_json::to_vec(reply).expect("encode reply");
        line.push(b'\n');
        stream.write_all(&line).await.expect("write reply");
    }

    /// policyd refuses connections beyond its per-user limit, so a burst of
    /// short RPCs (claims for a flood of new connections) must queue for a
    /// bounded number of connections instead of each opening its own.
    #[tokio::test]
    async fn short_rpcs_queue_for_a_bounded_number_of_connections() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().expect("tempdir");
        let socket = dir.path().join("policy.sock");
        let listener = tokio::net::UnixListener::bind(&socket).expect("bind fake policyd");
        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));

        let server_in_flight = in_flight.clone();
        let server_peak = peak.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let in_flight = server_in_flight.clone();
                let peak = server_peak.clone();
                tokio::spawn(async move {
                    let (reader, mut writer) = stream.into_split();
                    let mut reader = tokio::io::BufReader::new(reader);
                    let mut line = String::new();
                    while reader.read_line(&mut line).await.is_ok_and(|read| read > 0) {
                        let request: serde_json::Value =
                            serde_json::from_str(&line).expect("request JSON");
                        line.clear();
                        let reply = if request["op"] == "open_proxy_session" {
                            RpcReply::ProxySession(ProxySessionReply {
                                ok: true,
                                proxy_session: ProxySessionToken::from_bytes([7; 32]),
                            })
                        } else {
                            let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                            peak.fetch_max(now, Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            in_flight.fetch_sub(1, Ordering::SeqCst);
                            RpcReply::Proxy(ProxyReply::from_reply(
                                serde_json::from_value(request["request_id"].clone())
                                    .expect("request id"),
                                RpcReply::Simple(agent_sandbox_core::SimpleOkReply { ok: true }),
                            ))
                        };
                        let mut encoded = serde_json::to_vec(&reply).expect("encode reply");
                        encoded.push(b'\n');
                        if writer.write_all(&encoded).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });

        let session = Arc::new(
            PolicySession::open(&socket, Duration::from_secs(5))
                .await
                .expect("open session"),
        );
        let mut cancels = tokio::task::JoinSet::new();
        for _ in 0..200 {
            let session = session.clone();
            cancels.spawn(async move { session.cancel(ProxyRequestId::new()).await });
        }
        while let Some(result) = cancels.join_next().await {
            result.expect("cancel task").expect("a queued RPC succeeds");
        }

        let peak = peak.load(Ordering::SeqCst);
        assert!(
            peak <= super::SHORT_RPC_CONNECTIONS,
            "{peak} short RPCs ran at once"
        );
        assert!(peak > 1, "the budget still allows concurrency, peak {peak}");
    }

    /// policyd restarts end the lease connection. The proxy must resume the
    /// same session on the new daemon, and report the session lost when a
    /// daemon refuses to resume it.
    #[tokio::test]
    async fn lease_resumes_session_after_policyd_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let socket = dir.path().join("policy.sock");
        let listener = tokio::net::UnixListener::bind(&socket).expect("bind fake policyd");
        let token = ProxySessionToken::from_bytes([7; 32]);
        let granted = RpcReply::ProxySession(ProxySessionReply {
            ok: true,
            proxy_session: token.clone(),
        });

        let open = tokio::spawn(PolicySession::open(socket, Duration::from_secs(5)));
        let mut first = accept_request(&listener).await;
        assert_eq!(first.request["op"], "open_proxy_session");
        send_reply(&mut first.stream, &granted).await;
        let session = open.await.expect("open task").expect("open session");

        drop(first);
        let mut second = accept_request(&listener).await;
        assert_eq!(second.request["op"], "resume_proxy_session");
        assert_eq!(
            second.request["proxy_session"],
            serde_json::to_value(&token).expect("encode token")
        );
        send_reply(&mut second.stream, &granted).await;

        tokio::time::timeout(Duration::from_millis(200), session.lost())
            .await
            .expect_err("a resumed session is not lost");

        drop(second);
        let mut third = accept_request(&listener).await;
        assert_eq!(third.request["op"], "resume_proxy_session");
        send_reply(
            &mut third.stream,
            &RpcReply::Error(ErrorReply::new("proxy session cannot be resumed")),
        )
        .await;

        tokio::time::timeout(Duration::from_secs(5), session.lost())
            .await
            .expect("a refused resume must report the session lost");
    }

    #[tokio::test]
    async fn frozen_cgroups_follow_policyd_and_survive_its_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let socket = dir.path().join("policy.sock");
        let listener = tokio::net::UnixListener::bind(&socket).expect("bind fake policyd");
        let token = ProxySessionToken::from_bytes([8; 32]);
        let granted = RpcReply::ProxySession(ProxySessionReply {
            ok: true,
            proxy_session: token.clone(),
        });
        let owner = Path::new("/freeze-test/policy/owner");
        let frozen = |cgroups: &[&Path]| RpcReply::FrozenCgroups {
            cgroups: cgroups.iter().map(|path| path.to_path_buf()).collect(),
        };

        let open = tokio::spawn(PolicySession::open(socket, Duration::from_secs(5)));
        let mut lease = accept_request(&listener).await;
        send_reply(&mut lease.stream, &granted).await;
        let session = Arc::new(open.await.expect("open task").expect("open session"));
        let follower = tokio::spawn({
            let session = Arc::clone(&session);
            async move { session.follow_frozen_cgroups().await }
        });

        let mut subscription = accept_request(&listener).await;
        assert_eq!(subscription.request["op"], "subscribe_frozen_cgroups");
        assert_eq!(
            subscription.request["proxy_session"],
            serde_json::to_value(&token).expect("encode token")
        );
        let mut watch = crate::freeze::FreezeWatch::new();
        assert!(!watch.frozen(owner));
        send_reply(&mut subscription.stream, &frozen(&[owner])).await;
        tokio::time::timeout(Duration::from_secs(5), watch.changed())
            .await
            .expect("a publication must reach the proxy");
        assert!(crate::freeze::cgroup_frozen(&owner.join("child")));

        // policyd going away keeps the last set: nobody thaws without it.
        drop(subscription);
        let mut resubscription = accept_request(&listener).await;
        assert_eq!(resubscription.request["op"], "subscribe_frozen_cgroups");
        assert!(crate::freeze::cgroup_frozen(owner));

        send_reply(&mut resubscription.stream, &frozen(&[])).await;
        tokio::time::timeout(Duration::from_secs(5), watch.changed())
            .await
            .expect("the first publication after a reconnect must reach the proxy");
        assert!(!crate::freeze::cgroup_frozen(owner));

        follower.abort();
    }

    #[test]
    fn accepts_matching_pipelined_http_reply() -> Result<(), Box<dyn std::error::Error>> {
        let request_id = ProxyRequestId::new();

        let reply = RpcReply::Proxy(ProxyReply {
            request_id,
            reply: ProxyReplyBody::HttpCheck(HttpCheckReply::blocked("approval pending")),
        });

        assert!(!decode_http_check_reply(reply, request_id)?.ok);
        Ok(())
    }

    #[test]
    fn rejects_pipelined_http_reply_for_another_request() {
        let request_id = ProxyRequestId::new();

        let reply = RpcReply::Proxy(ProxyReply {
            request_id: ProxyRequestId::new(),
            reply: ProxyReplyBody::HttpCheck(HttpCheckReply::blocked("approval pending")),
        });

        assert!(decode_http_check_reply(reply, request_id).is_err());
    }

    #[test]
    fn reports_pipelined_policy_errors() {
        let request_id = ProxyRequestId::new();

        let reply = RpcReply::Proxy(ProxyReply {
            request_id,
            reply: ProxyReplyBody::Error(ErrorReply::new("policy unavailable")),
        });

        assert!(matches!(
            decode_http_check_reply(reply, request_id),
            Err(PolicyError::Rpc(message)) if message == "policy unavailable"
        ));
    }

    #[test]
    fn preserves_explicit_alternate_port() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            normalize_authority("example.test:8080", 80)?,
            "example.test:8080"
        );

        Ok(())
    }

    #[test]
    fn formats_ipv6_authority() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            normalize_authority("[2001:db8::1]:8443", 443)?,
            "[2001:db8::1]:8443"
        );

        Ok(())
    }

    #[test]
    fn reconcile_authorities_accepts_matching_candidates() -> Result<(), Box<dyn std::error::Error>>
    {
        assert_eq!(
            reconcile_authorities(&["example.test", "example.test:80"], 80)?,
            "example.test:80"
        );

        Ok(())
    }

    #[test]
    fn reconcile_authorities_applies_fallback_port() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            reconcile_authorities(&["example.test"], 8080)?,
            "example.test:8080"
        );

        Ok(())
    }

    #[test]
    fn reconcile_authorities_rejects_conflicting_candidates() {
        assert!(reconcile_authorities(&["example.test", "other.test"], 80).is_err());
        assert!(reconcile_authorities(&["example.test:80", "example.test:8080"], 80).is_err());
    }

    #[test]
    fn reconcile_authorities_requires_at_least_one_candidate() {
        assert!(reconcile_authorities(&[], 80).is_err());
    }

    #[tokio::test]
    async fn rpc_pool_reuses_only_validated_exchanges() -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::atomic::Ordering;

        use agent_sandbox_core::RpcRequest;

        let mut fake = FakePolicy::start();
        let policy = Arc::new(PolicySession::open(&fake.socket, Duration::from_secs(2)).await?);
        for _ in 0..2 {
            policy.cancel(ProxyRequestId::new()).await?;
            assert!(matches!(
                fake.events.recv().await,
                Some(FakePolicyEvent::Cancel)
            ));
        }
        assert_eq!(
            fake.connections.load(Ordering::SeqCst),
            2,
            "lease plus one reused RPC connection"
        );
        let invalid = policy
            .rpc(
                RpcRequest::CancelCheck {
                    proxy_session: policy.token.clone(),
                    request_id: ProxyRequestId::new(),
                },
                |_| Err::<(), _>(PolicyError::UnexpectedReply("test")),
            )
            .await;
        assert!(invalid.is_err());
        assert!(matches!(
            fake.events.recv().await,
            Some(FakePolicyEvent::Cancel)
        ));
        policy.cancel(ProxyRequestId::new()).await?;
        assert!(matches!(
            fake.events.recv().await,
            Some(FakePolicyEvent::Cancel)
        ));
        assert_eq!(
            fake.connections.load(Ordering::SeqCst),
            3,
            "invalid exchanges must be discarded"
        );

        let pending = {
            let policy = policy.clone();
            tokio::spawn(async move {
                policy
                    .check_http(
                        ProxyRequestId::new(),
                        AttributionToken::from_bytes([2; 32]),
                        HttpRequest::from_parts("GET", "https", "example.test", "/").unwrap(),
                    )
                    .await
            })
        };
        assert!(matches!(
            fake.events.recv().await,
            Some(FakePolicyEvent::Check)
        ));
        tokio::time::timeout(Duration::from_secs(2), policy.cancel(ProxyRequestId::new()))
            .await??;
        assert!(matches!(
            fake.events.recv().await,
            Some(FakePolicyEvent::Cancel)
        ));
        assert_eq!(
            fake.connections.load(Ordering::SeqCst),
            4,
            "a pending check cannot block another RPC"
        );
        pending.abort();
        assert!(pending.await.unwrap_err().is_cancelled());
        // Discard the completed cancellation connection, leaving no valid idle
        // client. The interrupted check must not have returned its client.
        assert!(
            policy
                .rpc(
                    RpcRequest::CancelCheck {
                        proxy_session: policy.token.clone(),
                        request_id: ProxyRequestId::new()
                    },
                    |_| Err::<(), _>(PolicyError::UnexpectedReply("test")),
                )
                .await
                .is_err()
        );
        assert!(matches!(
            fake.events.recv().await,
            Some(FakePolicyEvent::Cancel)
        ));
        policy.cancel(ProxyRequestId::new()).await?;
        assert_eq!(
            fake.connections.load(Ordering::SeqCst),
            5,
            "interrupted exchanges must be discarded"
        );
        fake.release_checks.notify_one();
        Ok(())
    }

    #[tokio::test]
    async fn cancellable_check_returns_allowed_decision() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut fake = FakePolicy::start();
        let policy = Arc::new(PolicySession::open(&fake.socket, Duration::from_secs(2)).await?);
        let active_checks = ActiveChecks::new(2, 2);
        let shutdown = Arc::new(Notify::new());
        fake.release_checks.notify_one();
        let request = HttpRequest::from_parts("GET", "https", "example.test", "/")?;

        let check = policy
            .check_http_cancellable(
                AttributionToken::from_bytes([2; 32]),
                request,
                &active_checks,
                None,
                &shutdown,
            )
            .await?;

        assert!(check.ok);
        assert!(check.verdict.allowed);

        assert!(matches!(
            fake.events.recv().await,
            Some(FakePolicyEvent::Check)
        ));

        Ok(())
    }

    #[tokio::test]
    async fn cancellable_check_cancels_on_shutdown() -> Result<(), Box<dyn std::error::Error>> {
        let mut fake = FakePolicy::start();
        let policy = Arc::new(PolicySession::open(&fake.socket, Duration::from_secs(2)).await?);
        let active_checks = ActiveChecks::new(2, 2);
        let shutdown = Arc::new(Notify::new());
        let request = HttpRequest::from_parts("GET", "https", "example.test", "/")?;

        let task = {
            let policy = policy.clone();
            let active_checks = active_checks.clone();
            let shutdown = shutdown.clone();

            tokio::spawn(async move {
                policy
                    .check_http_cancellable(
                        AttributionToken::from_bytes([2; 32]),
                        request,
                        &active_checks,
                        None,
                        &shutdown,
                    )
                    .await
            })
        };

        assert!(matches!(
            fake.events.recv().await,
            Some(FakePolicyEvent::Check)
        ));

        shutdown.notify_one();

        assert!(matches!(
            task.await.expect("check task"),
            Err(PolicyError::Shutdown)
        ));

        assert!(matches!(
            fake.events.recv().await,
            Some(FakePolicyEvent::Cancel)
        ));

        fake.release_checks.notify_one();
        Ok(())
    }

    #[tokio::test]
    async fn cancellable_check_waits_for_a_permit() -> Result<(), Box<dyn std::error::Error>> {
        let mut fake = FakePolicy::start();
        let policy = Arc::new(PolicySession::open(&fake.socket, Duration::from_secs(2)).await?);
        let active_checks = ActiveChecks::new(1, 1);
        let shutdown = Arc::new(Notify::new());
        let held = active_checks
            .acquire(None, &Notify::new())
            .await
            .expect("permit");
        fake.release_checks.notify_one();
        let request = HttpRequest::from_parts("GET", "https", "example.test", "/")?;

        let mut task = tokio::spawn({
            let policy = policy.clone();
            let active_checks = active_checks.clone();
            let shutdown = shutdown.clone();

            async move {
                policy
                    .check_http_cancellable(
                        AttributionToken::from_bytes([2; 32]),
                        request,
                        &active_checks,
                        None,
                        &shutdown,
                    )
                    .await
            }
        });

        tokio::time::timeout(Duration::from_millis(200), &mut task)
            .await
            .expect_err("a check beyond the cap must wait for a permit");

        drop(held);

        assert!(task.await.expect("check task")?.verdict.allowed);
        assert!(matches!(
            fake.events.recv().await,
            Some(FakePolicyEvent::Check)
        ));

        Ok(())
    }

    #[tokio::test]
    async fn one_owner_cannot_hold_every_check_permit() {
        let checks = ActiveChecks::new(3, 2);
        let shutdown = Notify::new();
        let hog = Path::new("/sys/fs/cgroup/hog.scope");
        let other = Path::new("/sys/fs/cgroup/other.scope");

        let first = checks.acquire(Some(hog), &shutdown).await.expect("permit");
        let _second = checks.acquire(Some(hog), &shutdown).await.expect("permit");
        tokio::time::timeout(
            Duration::from_millis(50),
            checks.acquire(Some(hog), &shutdown),
        )
        .await
        .expect_err("the hog's third check waits for its own share");

        let _others = tokio::time::timeout(
            Duration::from_secs(2),
            checks.acquire(Some(other), &shutdown),
        )
        .await
        .expect("another owner is not starved")
        .expect("permit");

        drop(first);
        tokio::time::timeout(Duration::from_secs(2), checks.acquire(Some(hog), &shutdown))
            .await
            .expect("a freed share is reusable by its owner")
            .expect("permit");
    }

    #[test]
    fn alias_hint_lists_other_names_for_the_destination_and_nothing_hostile() {
        use agent_sandbox_core::{
            ApprovedBindings, DnsCache, hosts::MAX_ALIASES, split_check_aliases,
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let cache_path = dir.path().join("dns-cache.json");
        let bindings_path = dir.path().join("approved-bindings.json");

        let mut cache = DnsCache::new(Some(&cache_path), 300);

        for name in [
            "chosen.example",
            "other.example",
            "two words.example",
            "a#b.example",
        ] {
            cache.remember("203.0.113.7", name, 60);
        }

        for index in 0..20 {
            cache.remember("203.0.113.7", &format!("n{index}.example"), 60);
        }

        cache.remember("203.0.113.8", "elsewhere.example", 60);

        let mut bindings = ApprovedBindings::load(&bindings_path);
        bindings.record("approved.example", "203.0.113.7");
        bindings.save().expect("save bindings");

        let hint = alias_hint(
            "203.0.113.7".parse().expect("ip"),
            "chosen.example",
            Some(&cache_path),
            &bindings_path,
        );

        let split = split_check_aliases(hint);
        assert_eq!(split.url.as_deref(), Some(""));
        assert!(split.aliases.len() <= MAX_ALIASES);
        assert!(!split.aliases.iter().any(|alias| alias == "chosen.example"));
        assert!(!split.aliases.iter().any(|alias| alias.contains([' ', '#'])));
        assert!(
            !split
                .aliases
                .iter()
                .any(|alias| alias == "elsewhere.example")
        );
        assert_eq!(
            split.aliases.first().map(String::as_str),
            Some("n19.example")
        );

        let only_other = alias_hint(
            "203.0.113.8".parse().expect("ip"),
            "elsewhere.example",
            Some(&cache_path),
            &bindings_path,
        );

        assert_eq!(only_other, None, "a lone name needs no hint");
    }
}
