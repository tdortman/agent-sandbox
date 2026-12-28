//! Downstream QUIC association handling for the HTTP/3 backend.
//!
//! Each intercepted UDP association is claimed with policyd before the QUIC
//! handshake is accepted. Every HTTP/3 request stream is checked against
//! policy before any upstream connection is used. Denied or cancelled
//! streams are reset without closing other approved streams, and the
//! association claim is released when the connection completes.
//!
//! Associations that arrive at an `Alt-Svc` alternative endpoint are
//! attributed to the recorded origin before the flow is claimed. The
//! alternative host and port stay transport details: `:authority`, SNI,
//! certificate identity, policy identity, and the upstream pool keep using
//! the original origin. An association at an alternative endpoint whose
//! mapping is missing or expired is refused before any claim is made.

use std::{future::Future, net::SocketAddr, path::Path, pin::Pin, sync::Arc, time::Duration};

use bytes::Bytes;
use futures_util::{StreamExt, stream::FuturesUnordered};
use h3::{
    error::{Code, StreamError},
    server::RequestStream,
};
use h3_datagram::datagram_handler::HandleDatagramsExt;
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::{
    freeze::FreezeWatch,
    http3::{
        BoxError, ConnectionIdBindings, DatagramRelay, DatagramRouterSlot, DatagramRouterState,
        Http3State, RequestDatagrams, boxed,
        relay::serve_request,
        session::SessionProtocol,
        session_registry::SessionRegistry,
        varint,
        webtransport::{
            PendingWebTransportSessions, WebTransportPrep, WebTransportServeInput,
            prepare_webtransport, reject_webtransport_request, serve_webtransport,
        },
    },
    policy::{FlowClaim, HttpPolicy},
};

pub(super) const MAX_WEBTRANSPORT_SESSIONS: usize = 64;
pub(super) const MAX_INFORMATIONAL_RESPONSES: usize = 16;

/// Interval at which a frozen owner's connection gets its idle timer
/// restarted and a PING sent. Well under the 30 s idle timeout.
const FROZEN_KEEP_ALIVE: Duration = Duration::from_secs(5);

/// One resolved downstream HTTP/3 request with its stream.
pub(super) struct ResolvedRequestValue {
    pub(super) request: http::Request<()>,
    pub(super) stream: RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
}

pub(super) type ResolvedRequest = Result<ResolvedRequestValue, StreamError>;

pub(super) type PendingResolvers =
    FuturesUnordered<Pin<Box<dyn Future<Output = ResolvedRequest> + Send>>>;

/// Resolve the original destination for intercepted UDP associations.
#[derive(Clone, Copy)]
pub struct DestinationResolver {
    port: u16,
    test_destination: Option<SocketAddr>,
    alternative: bool,
}

impl DestinationResolver {
    /// Build a resolver for one listener.
    #[must_use]
    pub const fn new(port: u16, test_destination: Option<SocketAddr>, alternative: bool) -> Self {
        Self {
            port,
            test_destination,
            alternative,
        }
    }

    /// Resolve the original destination for one incoming association.
    pub fn resolve(&self, incoming: &quinn::Incoming) -> Result<SocketAddr, BoxError> {
        if let Some(destination) = self.test_destination {
            return Ok(if self.alternative {
                SocketAddr::new(destination.ip(), self.port)
            } else {
                destination
            });
        }
        let ip = incoming.local_ip().ok_or_else(|| {
            warn!("intercepted QUIC association has no original destination");
            boxed("intercepted QUIC association has no original destination")
        })?;
        Ok(SocketAddr::new(ip, self.port))
    }
}

/// Accept and serve downstream QUIC associations until the endpoint closes.
pub async fn accept_loop(
    endpoint: quinn::Endpoint,
    state: Arc<Http3State>,
    destination: DestinationResolver,
) {
    while let Some(incoming) = endpoint.accept().await {
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(error) = Box::pin(serve_incoming(incoming, state, destination)).await {
                warn!(%error, "downstream QUIC association failed");
            }
        });
    }
}

pub(super) async fn serve_incoming(
    incoming: quinn::Incoming,
    state: Arc<Http3State>,
    destination: DestinationResolver,
) -> Result<(), BoxError> {
    let source = incoming.remote_address();
    let destination_address = match destination.resolve(&incoming) {
        Ok(destination) => destination,
        Err(error) => {
            incoming.refuse();
            return Err(error);
        }
    };

    // An alternative endpoint carries no origin identity of its own. Resolve
    // the recorded origin before claiming the flow so an unmapped or expired
    // alternative fails closed without touching policy state.
    let origin = if destination.alternative {
        let Some(authority) = state
            .alt_svc
            .origin_for(destination_address.ip(), destination_address.port())
        else {
            warn!(%source, %destination_address, "refusing QUIC association at unmapped alternative endpoint");
            incoming.refuse();
            return Ok(());
        };
        let origin_port =
            crate::policy::parse_authority_with_fallback(&authority, state.destination_port)?
                .port_number();
        info!(%source, %destination_address, origin = %authority, origin_port, "attributed alternative QUIC endpoint to its origin");
        Some(AttributedOrigin {
            authority,
            port: origin_port,
        })
    } else {
        None
    };

    let claim = match &state.policy {
        HttpPolicy::Local(policy) => policy
            .claim_udp_redirected(source, destination_address.port())
            .await
            .map_err(BoxError::from),
        HttpPolicy::Remote(flow) => flow
            .claim(agent_sandbox_core::FlowProtocol::Udp)
            .map_err(BoxError::from),
    };
    let claim = match claim {
        Ok(claim) => claim,
        Err(error) => {
            incoming.refuse();
            return Err(error);
        }
    };

    // A sandbox at its connection cap is refused before the handshake.
    let Some(_connection_permit) = state.connection_limits.admit(claim.owner_cgroup.as_ref())
    else {
        incoming.refuse();
        release_claim(&state.policy, &claim).await;
        return Ok(());
    };

    let destination_address = SocketAddr::new(
        claim.flow.destination_ip(),
        claim.flow.destination_port().get(),
    );
    info!(%source, destination = %destination_address, "claimed downstream QUIC association");

    let claim = Arc::new(claim);
    let result = async {
        let connection = incoming
            .accept()
            .map_err(|e| format!("QUIC handshake failed: {e}"))?
            .await
            .map_err(|e| format!("QUIC handshake failed: {e}"))?;
        let tls_server_name = connection
            .handshake_data()
            .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
            .and_then(|d| d.server_name)
            .map(Arc::from);
        spawn_frozen_keep_alive(&connection, claim.owner_cgroup.clone(), FROZEN_KEEP_ALIVE);
        let req = Arc::new(Http3RequestContext {
            state: state.clone(),
            claim: Arc::clone(&claim),
            upstream_destination: origin.as_ref().map_or(destination_address, |origin| {
                SocketAddr::new(destination_address.ip(), origin.port)
            }),
            origin,
            tls_server_name,
            sessions: SessionRegistry::default(),
            pending_webtransport: PendingWebTransportSessions::default(),
        });
        Box::pin(serve_h3_connection(
            connection,
            source,
            destination_address,
            req,
        ))
        .await
    }
    .await;

    release_claim(&state.policy, &claim).await;
    result
}

/// Keep a downstream connection alive while its owner is frozen.
///
/// A frozen client sends nothing, and the idle timeout here would close the
/// connection once a prompt outlasts it. While the owner is frozen, each
/// tick restarts the idle timer as if the client had just been heard from
/// and sends a PING, so the client finds fresh packets waiting when it
/// thaws. While it runs the task only waits for the freezer state to change.
/// The task ends with the connection.
fn spawn_frozen_keep_alive(
    connection: &quinn::Connection,
    owner_cgroup: Option<Arc<Path>>,
    interval: Duration,
) {
    let Some(cgroup) = owner_cgroup else {
        return;
    };
    let connection = connection.clone();
    tokio::spawn(async move {
        let ticker = async {
            let mut freeze = FreezeWatch::new();
            let mut next_tick = None;
            loop {
                if !freeze.frozen(&cgroup) {
                    next_tick = None;
                    freeze.changed().await;
                    continue;
                }
                // The tick time survives changes of the set, so other
                // owners' freezes cannot postpone it.
                let at = *next_tick.get_or_insert_with(|| tokio::time::Instant::now() + interval);
                tokio::select! {
                    () = tokio::time::sleep_until(at) => {
                        connection.restart_idle_timer();
                        connection.ping();
                        next_tick = Some(tokio::time::Instant::now() + interval);
                    }
                    () = freeze.changed() => {}
                }
            }
        };
        tokio::select! {
            _ = connection.closed() => {}
            () = ticker => {}
        }
    });
}

/// The origin an association at an `Alt-Svc` alternative endpoint is
/// attributed to.
pub(super) struct AttributedOrigin {
    pub(super) authority: Arc<str>,
    pub(super) port: u16,
}

pub(super) struct Http3RequestContext {
    pub(super) state: Arc<Http3State>,
    pub(super) claim: Arc<FlowClaim>,
    /// The transport address of the upstream connection. Primary flows route
    /// to the claimed destination. Alternative flows route to the
    /// alternative's address (the origin's own address) with the recorded
    /// origin port; the origin authority still supplies the TLS identity.
    pub(super) upstream_destination: SocketAddr,
    /// Set for associations at an alternative endpoint.
    pub(super) origin: Option<AttributedOrigin>,
    pub(super) tls_server_name: Option<Arc<str>>,
    pub(super) sessions: SessionRegistry,
    pub(super) pending_webtransport: PendingWebTransportSessions,
}

pub(super) struct H3RequestContext {
    pub(super) req: Arc<Http3RequestContext>,
    pub(super) datagram_router: DatagramRouterSlot,
    pub(super) tasks: Vec<tokio::task::JoinHandle<()>>,
}

pub(super) fn reject_0rtt_stream(
    stream: &mut RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
) -> bool {
    if !stream.is_0rtt() {
        return false;
    }
    stream.stop_stream(Code::H3_REQUEST_REJECTED);
    true
}

async fn build_h3_server(
    connection: &quinn::Connection,
    allow_sessions: bool,
) -> Result<h3::server::Connection<h3_quinn::Connection, Bytes>, BoxError> {
    let mut builder = h3::server::builder();
    if allow_sessions {
        builder
            .enable_extended_connect(true)
            .enable_webtransport(true)
            .enable_datagram(true)
            .max_webtransport_sessions(
                u64::try_from(MAX_WEBTRANSPORT_SESSIONS)
                    .expect("WebTransport session limit fits in u64"),
            );
    }
    builder
        .build(h3_quinn::Connection::new(connection.clone()))
        .await
        .map_err(|error| {
            connection.close(varint(Code::H3_INTERNAL_ERROR), b"http3 setup failed");
            format!("HTTP/3 setup failed: {error}").into()
        })
}

async fn serve_h3_connection(
    connection: quinn::Connection,
    source: SocketAddr,
    destination: SocketAddr,
    req: Arc<Http3RequestContext>,
) -> Result<(), BoxError> {
    let allow_sessions = matches!(req.state.policy, HttpPolicy::Local(_));
    let mut h3 = build_h3_server(&connection, allow_sessions).await?;
    let mut connection_ids =
        ConnectionIdBindings::new(&connection, &req.claim, req.state.connection_ids.clone());
    connection_ids.drain_or_close(&connection)?;
    let mut bound_source = source;
    let mut ctx = H3RequestContext {
        req,
        datagram_router: DatagramRouterSlot::default(),
        tasks: Vec::new(),
    };

    let mut pending_resolvers = PendingResolvers::new();
    let (webtransport_tx, mut webtransport_rx) = mpsc::unbounded_channel::<WebTransportPrep>();
    let mut preparing_wt = false;

    let result = loop {
        if let Err(error) = rebind_migrated_path(
            &connection,
            &mut connection_ids,
            &ctx.req.state.policy,
            &ctx.req.claim,
            destination,
            &mut bound_source,
        )
        .await
        {
            break Err(error);
        }

        tokio::select! {
            () = ctx.req.state.shutdown.notified() => break Ok(()),
            () = connection.routing_changed() => {}
            accepted = h3.accept() => match accepted {
                Ok(Some(resolver)) => {
                    pending_resolvers.push(Box::pin(async move {
                        resolver
                            .resolve_request()
                            .await
                            .map(|(request, stream)| ResolvedRequestValue { request, stream })
                    }));
                }
                Ok(None) => break Ok(()),
                Err(error) => {
                    info!(%error, "downstream HTTP/3 connection closed");
                    break Ok(());
                }
            },
            Some(WebTransportPrep { request, setup }) = webtransport_rx.recv(), if preparing_wt => {
                preparing_wt = false;
                match setup {
                    Ok(setup) => {
                        ctx.req
                            .pending_webtransport
                            .remove(&setup.route.upstream, setup.route.upstream_session_id);
                        let H3RequestContext {
                            req,
                            datagram_router,
                            tasks,
                        } = ctx;
                        // Preparation started the router, so this takes the running one.
                        let datagram_router =
                            datagram_router.into_started(|| h3.get_datagram_reader());
                        let input = WebTransportServeInput {
                            request,
                            datagram_router,
                            h3,
                            connection: connection.clone(),
                            destination,
                            bound_source,
                            req,
                            tasks,
                            pending_resolvers,
                            setup,
                            connection_ids,
                        };
                        let result = Box::pin(serve_webtransport(input)).await;
                        connection.close(varint(Code::H3_NO_ERROR), b"proxy shutdown");
                        return result;
                    }
                    Err(error) => {
                        warn!(%error, "downstream WebTransport request rejected");
                    }
                }
            },
            Some(resolved) = pending_resolvers.next(), if !preparing_wt && !pending_resolvers.is_empty() => {
                preparing_wt = handle_resolved_request(
                    resolved,
                    &mut ctx,
                    &h3,
                    &webtransport_tx,
                )
                .await;
            }
        }
    };

    connection_ids.drain_or_close(&connection)?;
    stop_h3_tasks(std::mem::take(&mut ctx.tasks)).await;
    if let Some(DatagramRouterState { task, .. }) = ctx.datagram_router.take() {
        stop_task(task).await;
    }
    ctx.req.pending_webtransport.cleanup().await;
    connection.close(varint(Code::H3_NO_ERROR), b"proxy shutdown");
    result
}

pub(super) fn push_task(
    tasks: &mut Vec<tokio::task::JoinHandle<()>>,
    task: tokio::task::JoinHandle<()>,
) {
    tasks.retain(|handle| !handle.is_finished());
    tasks.push(task);
}

pub(super) fn spawn_h3_request(
    tasks: &mut Vec<tokio::task::JoinHandle<()>>,
    request: http::Request<()>,
    stream: RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    request_context: Arc<Http3RequestContext>,
    datagrams: Option<RequestDatagrams>,
) {
    let downstream_stream_id = stream.id();
    let (relay, router) = datagrams
        .map(|datagrams| (datagrams.relay, datagrams.router))
        .unzip();
    push_task(
        tasks,
        tokio::spawn(async move {
            let result = Box::pin(serve_request(request, stream, &request_context, relay)).await;
            if let Some(router) = router {
                router.unregister(downstream_stream_id).await;
            }
            if let Err(error) = result {
                warn!(%error, "downstream HTTP/3 stream failed");
            }
        }),
    );
}

pub(super) async fn stop_task(task: tokio::task::JoinHandle<()>) {
    task.abort();
    let _ = task.await;
}

pub(super) async fn stop_h3_tasks(tasks: Vec<tokio::task::JoinHandle<()>>) {
    for task in tasks {
        stop_task(task).await;
    }
}

/// Dispatch one accepted downstream HTTP/3 request.
///
/// Returns `true` when a WebTransport preparation was queued, which gates
/// further resolved-request handling until the preparation completes.
async fn handle_resolved_request(
    resolved: ResolvedRequest,
    ctx: &mut H3RequestContext,
    h3: &h3::server::Connection<h3_quinn::Connection, Bytes>,
    webtransport_tx: &mpsc::UnboundedSender<WebTransportPrep>,
) -> bool {
    let ResolvedRequestValue {
        request,
        mut stream,
    } = match resolved {
        Ok(request) => request,
        Err(error) => {
            warn!(%error, "downstream HTTP/3 request resolution failed");
            return false;
        }
    };

    if reject_0rtt_stream(&mut stream) {
        return false;
    }

    if SessionProtocol::is_request(&request, SessionProtocol::WebTransport) {
        if matches!(ctx.req.state.policy, HttpPolicy::Remote(_))
            || request.method() != http::Method::CONNECT
        {
            if let Err(error) = reject_webtransport_request(stream).await {
                warn!(%error, "malformed or unsupported WebTransport request rejected");
            }
            return false;
        }
        ctx.datagram_router
            .get_or_start(|| h3.get_datagram_reader());
        let prepare_tx = webtransport_tx.clone();
        let req = Arc::clone(&ctx.req);
        push_task(
            &mut ctx.tasks,
            tokio::spawn(async move {
                let setup = prepare_webtransport(&request, stream, &req).await;
                let _ = prepare_tx.send(WebTransportPrep { request, setup });
            }),
        );
        return true;
    }

    let downstream_stream_id = stream.id();
    let datagrams = if SessionProtocol::is_request(&request, SessionProtocol::ConnectUdp) {
        let router = ctx
            .datagram_router
            .get_or_start(|| h3.get_datagram_reader())
            .clone();
        Some(RequestDatagrams {
            relay: DatagramRelay {
                reader: router.register(downstream_stream_id).await,
                sender: h3.get_datagram_sender(downstream_stream_id),
            },
            router,
        })
    } else {
        None
    };

    spawn_h3_request(
        &mut ctx.tasks,
        request,
        stream,
        Arc::clone(&ctx.req),
        datagrams,
    );
    false
}

pub(super) async fn rebind_migrated_path(
    connection: &quinn::Connection,
    connection_ids: &mut ConnectionIdBindings,
    policy: &HttpPolicy,
    claim: &FlowClaim,
    destination: SocketAddr,
    bound_source: &mut SocketAddr,
) -> Result<(), BoxError> {
    connection_ids.drain_or_close(connection)?;
    let source = connection.remote_address();
    if source == *bound_source {
        return Ok(());
    }
    let flow = crate::policy::flow_key(agent_sandbox_core::FlowProtocol::Udp, source, destination)?;
    let HttpPolicy::Local(policy) = policy else {
        return Err(boxed("SSH QUIC associations cannot migrate"));
    };
    if let Err(error) = policy.rebind(claim, flow).await {
        connection.close(varint(Code::H3_INTERNAL_ERROR), b"QUIC path rebind failed");
        return Err(error.into());
    }
    *bound_source = source;
    Ok(())
}

async fn release_claim(policy: &HttpPolicy, claim: &FlowClaim) {
    if let HttpPolicy::Local(policy) = policy
        && let Err(error) = policy.release(claim).await
    {
        tracing::error!(%error, "failed to release downstream QUIC association claim");
    }
}
