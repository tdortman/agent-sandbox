//! WebTransport session handling for downstream HTTP/3 associations:
//! preparation, approval, session association, and stream relay.

use std::{collections::HashMap, future::Future, net::SocketAddr, pin::Pin, sync::Arc};

use bytes::{Buf, Bytes};
use futures_util::{StreamExt, stream::FuturesUnordered};
use h3::{
    error::Code,
    quic::{BidiStream as _, RecvStream as _, SendStream as _, StreamId},
    server::RequestStream,
};
use h3_datagram::datagram_handler::DatagramSender;
use h3_quinn::datagram::SendDatagramHandler;
use tokio::sync::{mpsc, watch};
use tracing::warn;

use crate::{
    http3::{
        BoxError, ConnectionIdBindings, DatagramRelay, DatagramRouter, DatagramRouterState,
        RequestDatagrams, RoutedDatagram,
        association::{
            Http3RequestContext, MAX_WEBTRANSPORT_SESSIONS, PendingResolvers, rebind_migrated_path,
            reject_0rtt_stream, spawn_h3_request, stop_h3_tasks, stop_task,
        },
        boxed,
        relay::{
            ApprovedRequest, SessionOpen, UpstreamRequestStream, build_upstream_request,
            prepare_and_authorize_request, relay_request_body, relay_upstream_body,
            reserve_and_open_session,
        },
        session::{self, SessionKey, SessionProtocol},
        session_registry::{SessionBinding, session_key},
        upstream::{IncomingWebTransportReceiver, IncomingWebTransportStream, UpstreamConnection},
    },
    policy::{ParsedPolicyTarget, parse_policy_target},
};

type AcceptedBiResult = Result<
    h3_webtransport::server::AcceptedBi<h3_quinn::Connection, Bytes>,
    h3::error::StreamError,
>;

type PendingAcceptedBi = FuturesUnordered<Pin<Box<dyn Future<Output = AcceptedBiResult> + Send>>>;

enum RouteEvent {
    Incoming {
        binding_id: StreamId,
        stream: IncomingWebTransportStream,
    },
    Failed {
        session_id: h3::webtransport::SessionId,
        message: String,
    },
}

struct WebTransportRoute {
    upstream: Arc<UpstreamConnection>,
    upstream_session_id: h3::webtransport::SessionId,
    downstream_stream_id: StreamId,
    cancel: watch::Sender<bool>,
    incoming_task: tokio::task::JoinHandle<()>,
}

/// An approved WebTransport session with its upstream half open, ready to be
/// accepted downstream.
pub(super) struct WebTransportSetup {
    key: Arc<SessionKey>,
    normalized: Arc<agent_sandbox_core::HttpRequest>,
    downstream_stream: RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    informational_responses: Vec<http::Response<()>>,
    response: http::Response<()>,
    pub(super) route: RouteUpstream,
}

pub(super) struct WebTransportPrep {
    pub(super) request: http::Request<()>,
    pub(super) setup: Result<WebTransportSetup, BoxError>,
}

struct PendingWebTransportSession {
    upstream: Arc<UpstreamConnection>,
    session_id: h3::webtransport::SessionId,
}

#[derive(Default)]
pub(super) struct PendingWebTransportSessions {
    sessions: std::sync::Mutex<Vec<PendingWebTransportSession>>,
}

impl PendingWebTransportSessions {
    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<PendingWebTransportSession>> {
        self.sessions
            .lock()
            .expect("pending WebTransport sessions lock")
    }

    pub(super) fn insert(
        &self,
        upstream: Arc<UpstreamConnection>,
        session_id: h3::webtransport::SessionId,
    ) {
        self.lock().push(PendingWebTransportSession {
            upstream,
            session_id,
        });
    }

    pub(super) fn remove(
        &self,
        upstream: &Arc<UpstreamConnection>,
        session_id: h3::webtransport::SessionId,
    ) {
        self.lock().retain(|pending| {
            pending.session_id != session_id || !Arc::ptr_eq(&pending.upstream, upstream)
        });
    }

    pub(super) async fn remove_and_unregister(
        &self,
        upstream: &Arc<UpstreamConnection>,
        session_id: h3::webtransport::SessionId,
    ) {
        self.remove(upstream, session_id);
        upstream.unregister_webtransport_session(session_id).await;
    }

    pub(super) async fn cleanup(&self) {
        let pending = std::mem::take(&mut *self.lock());
        for pending in pending {
            pending
                .upstream
                .unregister_webtransport_session(pending.session_id)
                .await;
        }
    }
}

pub(super) async fn reject_webtransport_request(
    mut stream: RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
) -> Result<(), BoxError> {
    stream
        .send_response(
            http::Response::builder()
                .status(http::StatusCode::BAD_REQUEST)
                .body(())?,
        )
        .await?;
    stream.finish().await?;
    Ok(())
}

async fn send_informational_responses(
    stream: &mut RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    responses: impl IntoIterator<Item = http::Response<()>>,
) -> Result<(), BoxError> {
    for response in responses {
        stream.send_response(response).await?;
    }
    Ok(())
}

pub(super) struct WebTransportServeInput {
    pub(super) request: http::Request<()>,
    pub(super) h3: h3::server::Connection<h3_quinn::Connection, Bytes>,
    pub(super) connection: quinn::Connection,
    pub(super) destination: SocketAddr,
    pub(super) bound_source: SocketAddr,
    pub(super) req: Arc<Http3RequestContext>,
    pub(super) tasks: Vec<tokio::task::JoinHandle<()>>,
    pub(super) datagram_router: DatagramRouterState,
    pub(super) pending_resolvers: PendingResolvers,
    pub(super) setup: WebTransportSetup,
    pub(super) connection_ids: ConnectionIdBindings,
}

pub(super) async fn serve_webtransport(input: WebTransportServeInput) -> Result<(), BoxError> {
    let WebTransportServeInput {
        request,
        h3,
        connection,
        destination,
        bound_source,
        req,
        tasks,
        datagram_router:
            DatagramRouterState {
                router: datagram_router,
                task: datagram_task,
            },
        pending_resolvers,
        setup,
        connection_ids,
    } = input;
    let WebTransportSetup {
        key,
        normalized,
        mut downstream_stream,
        informational_responses,
        response,
        route,
    } = setup;

    let downstream_stream_id = downstream_stream.id();
    let cleanup_upstream = route.upstream.clone();
    let cleanup_session_id = route.upstream_session_id;
    let binding = SessionBinding {
        key,
        normalized,
        downstream_stream_id,
        upstream_stream_id: route.upstream_stream_id,
    };

    let accepted = async {
        req.sessions.set(binding).await?;
        send_informational_responses(&mut downstream_stream, informational_responses).await?;
        let mut session = h3_webtransport::server::WebTransportSession::accept_with_response(
            request,
            downstream_stream,
            h3,
            response,
        )
        .await?;
        let connect = session
            .take_connect_stream()
            .ok_or_else(|| boxed("WebTransport CONNECT stream already consumed"))?;
        Ok::<_, BoxError>((session, connect))
    }
    .await;

    let (session, downstream_connect) = match accepted {
        Ok(accepted) => accepted,
        Err(error) => {
            cleanup_upstream
                .unregister_webtransport_session(cleanup_session_id)
                .await;
            stop_task(datagram_task).await;
            stop_h3_tasks(tasks).await;
            req.sessions.remove(downstream_stream_id).await;
            return Err(error);
        }
    };

    let (route_event_tx, route_event_rx) = mpsc::unbounded_channel();
    let session_id = session.session_id();

    let mut association = WebTransportAssociation {
        session,
        connection,
        destination,
        bound_source,
        req,
        datagram_router,
        pending_resolvers,
        route_event_rx,
        route_event_tx,
        pending_accepted_bi: PendingAcceptedBi::new(),
        routes: HashMap::new(),
        tasks,
        connection_ids,
    };

    if let Err(error) = association
        .attach_route(session_id, downstream_stream_id, downstream_connect, route)
        .await
    {
        stop_h3_tasks(association.tasks).await;
        cleanup_upstream
            .unregister_webtransport_session(cleanup_session_id)
            .await;
        association.req.sessions.remove(downstream_stream_id).await;
        stop_task(datagram_task).await;
        return Err(error);
    }

    let result = Box::pin(association.run()).await;
    stop_task(datagram_task).await;
    result
}

pub(super) async fn prepare_webtransport(
    request: &http::Request<()>,
    mut downstream_stream: RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    context: &Http3RequestContext,
) -> Result<WebTransportSetup, BoxError> {
    let ApprovedRequest {
        semantic,
        normalized,
    } = prepare_and_authorize_request(
        request,
        &mut downstream_stream,
        context,
        Some(SessionProtocol::WebTransport),
    )
    .await?;

    let Some(normalized) = normalized else {
        downstream_stream.stop_sending(Code::H3_REQUEST_REJECTED);
        downstream_stream.stop_stream(Code::H3_REQUEST_REJECTED);
        return Err(boxed("WebTransport request denied by policy"));
    };

    let ParsedPolicyTarget {
        scheme: upstream_scheme,
        host: upstream_host,
        port: upstream_port,
    } = parse_policy_target(&normalized);
    let mut up_buf = agent_sandbox_core::StackBuf::<260>::new();
    let upstream_authority =
        crate::policy::format_policy_authority(&upstream_host, upstream_port, &mut up_buf);
    let key = session_key(
        &semantic,
        &normalized,
        SessionProtocol::WebTransport,
        context.claim.attribution_token,
    );
    let downstream_stream_id = downstream_stream.id();
    let upstream_request = build_upstream_request(
        &semantic,
        upstream_scheme,
        upstream_authority,
        crate::semantic::filtered_headers_clone(request.headers()),
        Some(key.protocol),
    )?;

    let SessionOpen {
        upstream,
        stream: upstream_connect,
        mut informational_responses,
        mut response,
        route: upstream_incoming,
    } = reserve_and_open_session::<IncomingWebTransportReceiver>(
        context,
        upstream_scheme.as_str(),
        upstream_authority,
        &key,
        upstream_request,
        downstream_stream_id,
    )
    .await?;

    let mut origin_buf = agent_sandbox_core::StackBuf::<260>::new();
    let origin = semantic.write_canonical_authority(&mut origin_buf);
    for header_resp in informational_responses.iter_mut().chain([&mut response]) {
        crate::alt_svc::preserve_response_alt_svc(header_resp, &context.state.alt_svc, origin)
            .await;
    }

    let upstream_stream_id = upstream_connect.id();
    Ok(WebTransportSetup {
        key,
        normalized,
        downstream_stream,
        informational_responses,
        response,
        route: RouteUpstream {
            upstream,
            upstream_session_id: h3::webtransport::SessionId::from(upstream_stream_id),
            upstream_stream_id,
            upstream_incoming,
            upstream_connect,
        },
    })
}

struct WebTransportAssociation {
    session: h3_webtransport::server::WebTransportSession<h3_quinn::Connection, Bytes>,
    connection: quinn::Connection,
    destination: SocketAddr,
    bound_source: SocketAddr,
    req: Arc<Http3RequestContext>,
    datagram_router: DatagramRouter,
    pending_resolvers: PendingResolvers,
    route_event_rx: mpsc::UnboundedReceiver<RouteEvent>,
    route_event_tx: mpsc::UnboundedSender<RouteEvent>,
    pending_accepted_bi: PendingAcceptedBi,
    routes: HashMap<h3::webtransport::SessionId, WebTransportRoute>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    connection_ids: ConnectionIdBindings,
}

impl WebTransportAssociation {
    async fn run(mut self) -> Result<(), BoxError> {
        let result = loop {
            if let Err(error) = rebind_migrated_path(
                &self.connection,
                &mut self.connection_ids,
                &self.req.state.policy,
                &self.req.claim,
                self.destination,
                &mut self.bound_source,
            )
            .await
            {
                break Err(error);
            }

            tokio::select! {
                () = self.connection.routing_changed() => {}
                () = self.req.state.shutdown.notified() => break Ok(()),
                accepted = self.session.accept_bi() => {
                    let resolver = match accepted {
                        Ok(Some(resolver)) => resolver,
                        Ok(None) => break Ok(()),
                        Err(error) => break Err(BoxError::from(format!(
                            "WebTransport bidirectional stream failed: {error}"
                        ))),
                    };
                    // A stream's first frame may never arrive; classify it
                    // without stalling the association loop.
                    self.pending_accepted_bi.push(Box::pin(async move {
                        resolver.resolve().await
                    }));
                }
                Some(resolved) = self.pending_accepted_bi.next(), if !self.pending_accepted_bi.is_empty() => match resolved {
                    Ok(accepted) => {
                        if let Err(error) = Box::pin(self.handle_bi(accepted)).await {
                            warn!(%error, "WebTransport bidirectional stream rejected");
                        }
                    }
                    Err(error) => warn!(%error, "WebTransport bidirectional stream resolution failed"),
                },
                event = self.route_event_rx.recv() => match event {
                    Some(RouteEvent::Incoming { binding_id, stream }) => {
                        if let Err(error) = self.handle_incoming_stream(binding_id, stream).await {
                            warn!(%error, "upstream WebTransport stream rejected");
                        }
                    }
                    Some(RouteEvent::Failed { session_id, message }) => {
                        if let Some(route) = self.routes.remove(&session_id) {
                            warn!(error = %message, session_id = ?session_id, "WebTransport session failed");
                            let _ = route.cancel.send(true);
                            Self::teardown_route(&self.datagram_router, &self.req.sessions, route).await;
                        }
                    }
                    None => break Err(boxed("upstream WebTransport session closed")),
                },
                accepted = self.session.accept_uni() => {
                    let (session_id, stream) = match accepted {
                        Ok(Some(stream)) => stream,
                        Ok(None) => break Ok(()),
                        Err(error) => break Err(BoxError::from(format!(
                            "WebTransport unidirectional stream failed: {error}"
                        ))),
                    };
                    if let Err(error) = self.handle_uni(session_id, stream).await {
                        warn!(%error, "WebTransport unidirectional stream rejected");
                    }
                }
                Some(resolved) = self.pending_resolvers.next(), if !self.pending_resolvers.is_empty() => match resolved {
                    Ok(resolved) => {
                        if let Err(error) =
                            Box::pin(self.handle_request(resolved.request, resolved.stream)).await
                        {
                            warn!(%error, "WebTransport request rejected");
                        }
                    }
                    Err(error) => warn!(%error, "downstream HTTP/3 request resolution failed"),
                }
            }
        };

        stop_h3_tasks(self.tasks).await;
        for (_, route) in self.routes.drain() {
            Self::teardown_route(&self.datagram_router, &self.req.sessions, route).await;
        }
        self.req.pending_webtransport.cleanup().await;
        result
    }

    async fn handle_incoming_stream(
        &mut self,
        binding_id: StreamId,
        stream: IncomingWebTransportStream,
    ) -> Result<(), BoxError> {
        let Some((&session_id, route)) = self
            .routes
            .iter()
            .find(|(_, route)| route.downstream_stream_id == binding_id)
        else {
            reject_webtransport_stream(stream);
            return Ok(());
        };

        match stream {
            IncomingWebTransportStream::Bidi(upstream) => {
                let downstream = self.session.open_bi(session_id).await?;
                spawn_cancellable_relay(
                    &mut self.tasks,
                    &route.cancel,
                    "upstream WebTransport bidirectional stream relay",
                    relay_webtransport_bidi(downstream, *upstream),
                );
            }
            IncomingWebTransportStream::Uni(mut upstream) => {
                let mut downstream = self.session.open_uni(session_id).await?;
                spawn_cancellable_relay(
                    &mut self.tasks,
                    &route.cancel,
                    "upstream WebTransport unidirectional stream relay",
                    async move { relay_quic_direction(&mut upstream, &mut downstream).await },
                );
            }
        }
        Ok(())
    }

    async fn handle_bi(
        &mut self,
        accepted: h3_webtransport::server::AcceptedBi<h3_quinn::Connection, Bytes>,
    ) -> Result<(), BoxError> {
        match accepted {
            h3_webtransport::server::AcceptedBi::BidiStream(session_id, mut stream) => {
                let Some(route) = self.routes.get(&session_id) else {
                    stream.stop_sending(Code::H3_REQUEST_REJECTED.into());
                    stream.reset(Code::H3_REQUEST_REJECTED.value());
                    return Ok(());
                };
                let upstream_stream = route
                    .upstream
                    .open_webtransport_stream(route.upstream_session_id)
                    .await?;
                spawn_cancellable_relay(
                    &mut self.tasks,
                    &route.cancel,
                    "WebTransport stream relay",
                    relay_webtransport_bidi(stream, upstream_stream),
                );
            }
            h3_webtransport::server::AcceptedBi::Request(request, stream) => {
                if let Err(error) = Box::pin(self.handle_request(request, stream)).await {
                    warn!(%error, "WebTransport request rejected");
                }
            }
        }
        Ok(())
    }

    async fn handle_uni(
        &mut self,
        session_id: h3::webtransport::SessionId,
        mut stream: h3_webtransport::stream::RecvStream<h3_quinn::RecvStream, Bytes>,
    ) -> Result<(), BoxError> {
        let Some(route) = self.routes.get(&session_id) else {
            stream.stop_sending(Code::H3_REQUEST_REJECTED.value());
            return Err(boxed(
                "WebTransport uni stream has an invalid session identifier",
            ));
        };
        let mut upstream_stream = route
            .upstream
            .open_webtransport_uni_stream(route.upstream_session_id)
            .await?;
        spawn_cancellable_relay(
            &mut self.tasks,
            &route.cancel,
            "WebTransport uni stream relay",
            async move { relay_quic_direction(&mut stream, &mut upstream_stream).await },
        );
        Ok(())
    }

    async fn handle_request(
        &mut self,
        request: http::Request<()>,
        mut stream: RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    ) -> Result<(), BoxError> {
        if reject_0rtt_stream(&mut stream) {
            return Ok(());
        }
        if SessionProtocol::is_request(&request, SessionProtocol::WebTransport) {
            return Box::pin(self.handle_webtransport_request(request, stream)).await;
        }
        let downstream_stream_id = stream.id();
        let datagrams = if SessionProtocol::is_request(&request, SessionProtocol::ConnectUdp) {
            Some(RequestDatagrams {
                relay: DatagramRelay {
                    reader: self.datagram_router.register(downstream_stream_id).await,
                    sender: self.session.datagram_sender_for(downstream_stream_id),
                },
                router: self.datagram_router.clone(),
            })
        } else {
            None
        };
        spawn_h3_request(
            &mut self.tasks,
            request,
            stream,
            Arc::clone(&self.req),
            datagrams,
        );
        Ok(())
    }

    async fn cleanup_setup(
        req: &Http3RequestContext,
        downstream_stream_id: StreamId,
        upstream: &Arc<UpstreamConnection>,
        upstream_session_id: h3::webtransport::SessionId,
    ) {
        req.sessions.remove(downstream_stream_id).await;
        req.pending_webtransport
            .remove_and_unregister(upstream, upstream_session_id)
            .await;
    }

    async fn handle_webtransport_request(
        &mut self,
        request: http::Request<()>,
        mut stream: RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    ) -> Result<(), BoxError> {
        if request.method() != http::Method::CONNECT {
            reject_webtransport_request(stream).await?;
            return Ok(());
        }
        if self.routes.len() >= MAX_WEBTRANSPORT_SESSIONS {
            stream.stop_sending(Code::H3_REQUEST_REJECTED);
            stream.stop_stream(Code::H3_REQUEST_REJECTED);
            return Ok(());
        }

        let WebTransportSetup {
            key,
            normalized,
            mut downstream_stream,
            informational_responses,
            response,
            route,
        } = prepare_webtransport(&request, stream, &self.req).await?;
        let downstream_stream_id = downstream_stream.id();
        let cleanup_upstream = route.upstream.clone();
        let upstream_session_id = route.upstream_session_id;

        let accepted = async {
            send_informational_responses(&mut downstream_stream, informational_responses).await?;
            self.session
                .accept_request_with_response(request, downstream_stream, response)
                .await
                .map_err(BoxError::from)
        }
        .await;
        let (session_id, downstream_stream) = match accepted {
            Ok(accepted) => accepted,
            Err(error) => {
                Self::cleanup_setup(
                    &self.req,
                    downstream_stream_id,
                    &cleanup_upstream,
                    upstream_session_id,
                )
                .await;
                return Err(error);
            }
        };

        let binding = SessionBinding {
            key,
            normalized,
            downstream_stream_id,
            upstream_stream_id: route.upstream_stream_id,
        };

        let registered: Result<(), BoxError> = async {
            self.req.sessions.set(binding).await?;
            self.attach_route(session_id, downstream_stream_id, downstream_stream, route)
                .await
        }
        .await;

        if let Err(error) = registered {
            Self::cleanup_setup(
                &self.req,
                downstream_stream_id,
                &cleanup_upstream,
                upstream_session_id,
            )
            .await;
            return Err(error);
        }

        self.req
            .pending_webtransport
            .remove(&cleanup_upstream, upstream_session_id);
        Ok(())
    }

    async fn attach_route(
        &mut self,
        session_id: h3::webtransport::SessionId,
        downstream_stream_id: StreamId,
        downstream_connect: RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
        route: RouteUpstream,
    ) -> Result<(), BoxError> {
        let RouteUpstream {
            upstream,
            upstream_session_id,
            upstream_stream_id,
            mut upstream_incoming,
            upstream_connect,
        } = route;
        if self.routes.contains_key(&session_id) {
            return Err(boxed(
                "WebTransport session identifier is already registered",
            ));
        }

        let (cancel, mut connect_cancel) = watch::channel(false);
        let connect_event_tx = self.route_event_tx.clone();
        self.tasks.push(tokio::spawn(async move {
            tokio::select! {
                result = relay_webtransport_connect(downstream_connect, upstream_connect) => {
                    let message = result.err().map_or_else(
                        || "WebTransport CONNECT relay closed".to_owned(),
                        |error| format!("WebTransport CONNECT relay failed: {error}"),
                    );
                    let _ = connect_event_tx.send(RouteEvent::Failed { session_id, message });
                }
                _ = connect_cancel.changed() => {}
            }
        }));

        let downstream_reader = self.datagram_router.register(downstream_stream_id).await;
        let downstream_sender = self.session.datagram_sender_for(downstream_stream_id);
        let mut datagram_cancel = cancel.subscribe();
        let dg_event_tx = self.route_event_tx.clone();
        let datagram_upstream = upstream.clone();
        self.tasks.push(tokio::spawn(async move {
            tokio::select! {
                result = relay_webtransport_datagrams(
                    downstream_reader,
                    downstream_sender,
                    datagram_upstream,
                    upstream_stream_id,
                    false,
                ) => {
                    if let Err(error) = result {
                        let _ = dg_event_tx.send(RouteEvent::Failed {
                            session_id,
                            message: error.to_string(),
                        });
                    }
                }
                _ = datagram_cancel.changed() => {}
            }
        }));

        let incoming_event_tx = self.route_event_tx.clone();
        let incoming_task = tokio::spawn(async move {
            while let Some(stream) = upstream_incoming.recv().await {
                if incoming_event_tx
                    .send(RouteEvent::Incoming {
                        binding_id: downstream_stream_id,
                        stream,
                    })
                    .is_err()
                {
                    return;
                }
            }
            let _ = incoming_event_tx.send(RouteEvent::Failed {
                session_id,
                message: "upstream WebTransport session closed".to_owned(),
            });
        });

        self.routes.insert(session_id, WebTransportRoute {
            upstream,
            upstream_session_id,
            downstream_stream_id,
            cancel,
            incoming_task,
        });
        Ok(())
    }

    async fn teardown_route(
        datagram_router: &DatagramRouter,
        sessions: &crate::http3::session_registry::SessionRegistry,
        route: WebTransportRoute,
    ) {
        stop_task(route.incoming_task).await;
        datagram_router.unregister(route.downstream_stream_id).await;
        route
            .upstream
            .unregister_webtransport_session(route.upstream_session_id)
            .await;
        sessions.remove(route.downstream_stream_id).await;
    }
}

/// Spawn one stream relay that stops when its session's route is cancelled.
fn spawn_cancellable_relay(
    tasks: &mut Vec<tokio::task::JoinHandle<()>>,
    cancel: &watch::Sender<bool>,
    label: &'static str,
    relay: impl Future<Output = Result<(), BoxError>> + Send + 'static,
) {
    let mut cancel = cancel.subscribe();
    tasks.push(tokio::spawn(async move {
        tokio::select! {
            result = relay => {
                if let Err(error) = result {
                    warn!(%error, "{label} failed");
                }
            }
            _ = cancel.changed() => {}
        }
    }));
}

pub(super) async fn relay_webtransport_datagrams(
    mut downstream_reader: mpsc::Receiver<RoutedDatagram>,
    mut downstream_sender: DatagramSender<SendDatagramHandler, Bytes>,
    upstream: Arc<UpstreamConnection>,
    upstream_stream_id: StreamId,
    validate_connect_udp: bool,
) -> Result<(), BoxError> {
    let mut slab = bytes::BytesMut::with_capacity(8 * 1024);
    loop {
        tokio::select! {
            payload = downstream_reader.recv() => {
                let payload = payload
                    .ok_or_else(|| boxed("downstream datagram router closed"))?
                    .map_err(BoxError::from)?;
                if validate_connect_udp {
                    session::decode_connect_udp_datagram(&payload)?;
                }
                upstream.send_datagram(session::encode_http_datagram_into(upstream_stream_id, &payload, &mut slab)?)?;
            }
            datagram = upstream.recv_datagram() => {
                let datagram = datagram?;
                let payload = datagram
                    .slice_ref(session::decode_http_datagram(&datagram, upstream_stream_id)?);
                if validate_connect_udp {
                    session::decode_connect_udp_datagram(&payload)?;
                }
                downstream_sender
                    .send_datagram(payload)
                    .map_err(|error| BoxError::from(format!("downstream HTTP Datagram failed: {error}")))?;
            }
        }
    }
}

async fn relay_webtransport_bidi<U>(
    downstream: h3_webtransport::stream::BidiStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    upstream: U,
) -> Result<(), BoxError>
where
    U: h3::quic::BidiStream<Bytes>,
    U::SendStream: h3::quic::SendStreamUnframed<Bytes>,
    U::RecvStream: h3::quic::RecvStream<Buf = Bytes>,
{
    let (mut ds, mut dr) = downstream.split();
    let (mut us, mut ur) = upstream.split();
    tokio::try_join!(
        relay_quic_direction(&mut dr, &mut us),
        relay_quic_direction(&mut ur, &mut ds),
    )?;
    Ok(())
}

pub(super) fn reject_webtransport_stream(stream: IncomingWebTransportStream) {
    match stream {
        IncomingWebTransportStream::Bidi(mut stream) => {
            stream.stop_sending(Code::H3_REQUEST_REJECTED.value());
            stream.reset(Code::H3_REQUEST_REJECTED.value());
        }
        IncomingWebTransportStream::Uni(mut stream) => {
            stream.stop_sending(Code::H3_REQUEST_REJECTED.value());
        }
    }
}

async fn relay_quic_direction<R, S>(recv: &mut R, output: &mut S) -> Result<(), BoxError>
where
    R: h3::quic::RecvStream<Buf = Bytes>,
    S: h3::quic::SendStream<Bytes> + h3::quic::SendStreamUnframed<Bytes>,
{
    loop {
        let Some(mut data) = std::future::poll_fn(|context| recv.poll_data(context)).await? else {
            std::future::poll_fn(|context| output.poll_finish(context)).await?;
            return Ok(());
        };
        while data.has_remaining() {
            let written =
                std::future::poll_fn(|context| output.poll_send(context, &mut data)).await?;
            if written == 0 {
                return Err(boxed("WebTransport stream made no send progress"));
            }
        }
    }
}

async fn relay_webtransport_connect(
    downstream: RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    upstream: UpstreamRequestStream,
) -> Result<(), BoxError> {
    let (mut ds, mut dr) = downstream.split();
    let (mut us, mut ur) = upstream.split();
    tokio::try_join!(
        relay_request_body(
            &mut dr,
            &mut us,
            Some(SessionProtocol::WebTransport),
            false,
            None,
        ),
        relay_upstream_body(&mut ur, &mut ds),
    )?;
    Ok(())
}

/// The upstream half of one WebTransport session.
pub(super) struct RouteUpstream {
    pub(super) upstream: Arc<UpstreamConnection>,
    pub(super) upstream_session_id: h3::webtransport::SessionId,
    upstream_stream_id: StreamId,
    upstream_incoming: IncomingWebTransportReceiver,
    upstream_connect: UpstreamRequestStream,
}
