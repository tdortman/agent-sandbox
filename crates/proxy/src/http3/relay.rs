//! Request relay for approved downstream HTTP/3 streams: semantic request
//! building, policy authorization, upstream session opening, and body and
//! response relay.

use std::{path::Path, sync::Arc, time::Duration};

use agent_sandbox_core::{AttributionToken, HttpRequest};
use bytes::{Buf, Bytes};
use h3::{
    ConnectionState,
    error::{Code, StreamError},
    quic::StreamId,
    server::RequestStream,
    webtransport::SessionId,
};
use tokio::sync::oneshot;
use tracing::info;

use crate::{
    alt_svc::AltSvcStore,
    freeze::unfrozen_for,
    http3::{
        BoxError, DatagramRelay, Http3State,
        association::{Http3RequestContext, MAX_INFORMATIONAL_RESPONSES},
        boxed,
        session::{self, SessionKey, SessionProtocol},
        session_registry::{SessionBinding, SessionRegistry, session_key},
        upstream::{IncomingWebTransportReceiver, UpstreamConnection},
        webtransport::{PendingWebTransportSessions, relay_webtransport_datagrams},
    },
    policy::{
        FlowClaim, HttpCheck, ParsedPolicyTarget, normalize_authority, parse_policy_target,
        reconcile_authorities,
    },
    readahead::{ReadAhead, process_budget},
    semantic::{SemanticHeaders, SemanticRequest, SemanticRequestParts, semantic_request_headers},
};

/// Unfrozen time a downstream client gets to send its SETTINGS.
const SETTINGS_BUDGET: Duration = Duration::from_secs(2);
const MAX_DENIED_DRAIN_BYTES: usize = 64 * 1024;

pub(super) type UpstreamRequestStream =
    h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

pub(super) struct SessionOpen<R> {
    pub(super) upstream: Arc<UpstreamConnection>,
    pub(super) stream: UpstreamRequestStream,
    pub(super) informational_responses: Vec<http::Response<()>>,
    /// Always a successful response: any other status fails the open.
    pub(super) response: http::Response<()>,
    pub(super) route: R,
}

/// What a session registers on its upstream connection before the response
/// head is read, and discards when that attempt fails.
pub(super) trait UpstreamRoute: Sized + Send {
    /// Register the route for one attempt.
    fn register(
        pending: &PendingWebTransportSessions,
        upstream: &Arc<UpstreamConnection>,
        session_id: SessionId,
    ) -> impl Future<Output = Self> + Send;

    /// Remove the registration of a failed attempt.
    fn discard(
        pending: &PendingWebTransportSessions,
        upstream: &Arc<UpstreamConnection>,
        session_id: SessionId,
    ) -> impl Future<Output = ()> + Send;
}

/// A session carried entirely by its CONNECT stream.
pub(super) struct ConnectStreamOnly;

impl UpstreamRoute for ConnectStreamOnly {
    fn register(
        _: &PendingWebTransportSessions,
        _: &Arc<UpstreamConnection>,
        _: SessionId,
    ) -> impl Future<Output = Self> + Send {
        std::future::ready(Self)
    }

    fn discard(
        _: &PendingWebTransportSessions,
        _: &Arc<UpstreamConnection>,
        _: SessionId,
    ) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }
}

/// A WebTransport session also receives the streams its origin opens.
impl UpstreamRoute for IncomingWebTransportReceiver {
    async fn register(
        pending: &PendingWebTransportSessions,
        upstream: &Arc<UpstreamConnection>,
        session_id: SessionId,
    ) -> Self {
        let incoming = upstream.register_webtransport_session(session_id).await;
        pending.insert(Arc::clone(upstream), session_id);
        incoming
    }

    async fn discard(
        pending: &PendingWebTransportSessions,
        upstream: &Arc<UpstreamConnection>,
        session_id: SessionId,
    ) {
        pending.remove_and_unregister(upstream, session_id).await;
    }
}

/// Validated semantic request and optional policy approval for one HTTP/3
/// stream.
pub(super) struct ApprovedRequest {
    pub(super) semantic: SemanticRequest,
    pub(super) normalized: Option<Arc<HttpRequest>>,
}

/// Uniform data-sending surface for both client and server HTTP/3 request
/// streams.
pub(super) trait H3DataSender {
    fn send_chunk(&mut self, data: Bytes) -> impl Future<Output = Result<(), StreamError>>;
}

impl H3DataSender for h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes> {
    fn send_chunk(&mut self, data: Bytes) -> impl Future<Output = Result<(), StreamError>> {
        self.send_data(data)
    }
}

impl H3DataSender for RequestStream<h3_quinn::SendStream<Bytes>, Bytes> {
    fn send_chunk(&mut self, data: Bytes) -> impl Future<Output = Result<(), StreamError>> {
        self.send_data(data)
    }
}

/// Relay an upstream WebTransport body stream (plus trailers and finish)
/// downstream, validating Capsule Protocol frames.
pub(super) async fn relay_upstream_body(
    recv: &mut h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
    sender: &mut RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
) -> Result<(), BoxError> {
    let mut capsules = session::CapsuleDecoder::default();
    loop {
        match recv.recv_data().await {
            Ok(Some(mut chunk)) => {
                let chunk = chunk.copy_to_bytes(chunk.remaining());
                send_capsules(&mut capsules, &chunk, false, sender).await?;
            }
            Ok(None) => break,
            Err(error) => {
                sender.stop_stream(map_stream_error(&error));
                return Err(BoxError::from(format!(
                    "upstream WebTransport body failed: {error}"
                )));
            }
        }
    }
    capsules.finish()?;
    if let Some(trailers) = recv.recv_trailers().await? {
        sender.send_trailers(trailers).await?;
    }
    sender.finish().await?;
    Ok(())
}

/// Decode, optionally validate CONNECT-UDP context, and emit capsules from one
/// body chunk without allocating an intermediate `Vec<Bytes>`.
pub(super) async fn send_capsules<S: H3DataSender>(
    decoder: &mut session::CapsuleDecoder,
    chunk: &Bytes,
    validate_connect_udp: bool,
    sender: &mut S,
) -> Result<(), BoxError> {
    for capsule in decoder.push(chunk)? {
        let payload = if validate_connect_udp && capsule.kind == session::DATAGRAM_CAPSULE_TYPE {
            session::encode_connect_udp_datagram_payload(session::decode_connect_udp_datagram(
                &capsule.payload,
            )?)
        } else {
            capsule.payload
        };
        sender
            .send_chunk(session::encode_capsule(capsule.kind, &payload))
            .await?;
    }
    Ok(())
}

/// Wait for the downstream client's SETTINGS, giving it a fixed budget of
/// time in which its owner is not frozen: a client frozen mid-handshake
/// cannot send them until the thaw.
pub(super) async fn wait_for_downstream_settings(
    stream: &RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    protocol: SessionProtocol,
    owner_cgroup: Option<&Path>,
) -> Result<(), BoxError> {
    let supported = tokio::select! {
        biased;
        supported = async {
            let settings = stream.peer_settings().await;
            protocol.supported_by_capabilities(
                settings.enable_extended_connect(),
                settings.enable_datagram(),
                settings.enable_webtransport(),
            )
        } => supported,
        () = unfrozen_for(owner_cgroup, SETTINGS_BUDGET) => false,
    };
    if supported {
        return Ok(());
    }
    Err(format!(
        "downstream HTTP/3 peer refused {} settings",
        protocol.name()
    )
    .into())
}

/// Validate a downstream HTTP/3 request, wait for required session SETTINGS,
/// and obtain policy authorization (reusing approved session identities).
pub(super) async fn prepare_and_authorize_request(
    request: &http::Request<()>,
    stream: &mut RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    context: &Http3RequestContext,
    requested_protocol: Option<SessionProtocol>,
) -> Result<ApprovedRequest, BoxError> {
    // An alternative endpoint changes only the transport. The fallback
    // port for a port-less authority stays the origin's port.
    let origin = context.origin.as_ref();
    let fallback_port = origin.map_or(context.state.destination_port, |origin| origin.port);

    let semantic = match semantic_request_with_sni(
        request,
        origin.map(|origin| &*origin.authority),
        context.tls_server_name.as_deref(),
        fallback_port,
    ) {
        Ok(semantic) => semantic,
        Err(error) => {
            stream.stop_sending(Code::H3_MESSAGE_ERROR);
            stream.stop_stream(Code::H3_MESSAGE_ERROR);
            return Err(error);
        }
    };

    if let Some(protocol) = requested_protocol
        && let Err(error) =
            wait_for_downstream_settings(stream, protocol, context.claim.owner_cgroup.as_deref())
                .await
    {
        stream.stop_sending(Code::H3_SETTINGS_ERROR);
        stream.stop_stream(Code::H3_SETTINGS_ERROR);
        return Err(error);
    }

    let normalized = authorize_request(
        request,
        &semantic,
        &context.state,
        &context.claim,
        &context.sessions,
        requested_protocol,
    )
    .await?;

    Ok(ApprovedRequest {
        semantic,
        normalized,
    })
}

pub(super) async fn serve_request(
    request: http::Request<()>,
    mut stream: RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    context: &Http3RequestContext,
    datagrams: Option<DatagramRelay>,
) -> Result<(), BoxError> {
    let requested_protocol = SessionProtocol::from_request(&request)?;
    let ApprovedRequest {
        semantic,
        normalized,
    } = prepare_and_authorize_request(&request, &mut stream, context, requested_protocol).await?;

    let Some(normalized) = normalized else {
        return send_denied_response(&mut stream).await;
    };

    let datagrams = datagrams.filter(|_| requested_protocol == Some(SessionProtocol::ConnectUdp));
    relay_request(stream, semantic, normalized, context, datagrams).await
}

async fn send_denied_response(
    stream: &mut RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
) -> Result<(), BoxError> {
    // Answer the denied request like the TCP backend does, so clients see
    // a policy block instead of a reset connection (and stop retrying).
    let response = http::Response::builder()
        .status(http::StatusCode::FORBIDDEN)
        .header("x-agent-sandbox-policy", "blocked")
        .body(())?;
    stream.send_response(response).await?;
    stream
        .send_data(Bytes::from_static(
            crate::tcp_backend::POLICY_DENIED_BODY.as_bytes(),
        ))
        .await?;
    stream.finish().await?;

    // Bound the post-403 request body drain so a client that never closes
    // its send stream cannot pin tasks or memory indefinitely.
    let mut drained = 0_usize;
    let drain = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(chunk) = stream.recv_data().await? {
            drained = drained.saturating_add(chunk.remaining());
            if drained > MAX_DENIED_DRAIN_BYTES {
                stream.stop_sending(Code::H3_NO_ERROR);
                return Ok::<(), BoxError>(());
            }
        }
        let _ = stream.recv_trailers().await?;
        Ok(())
    })
    .await;
    if drain.is_err() {
        stream.stop_sending(Code::H3_NO_ERROR);
    }
    Ok(())
}

pub(super) async fn authorize_request(
    request: &http::Request<()>,
    semantic: &SemanticRequest,
    state: &Http3State,
    claim: &FlowClaim,
    sessions: &SessionRegistry,
    requested_protocol: Option<SessionProtocol>,
) -> Result<Option<Arc<HttpRequest>>, BoxError> {
    if let Some(protocol) = requested_protocol
        && let Some(reused) = sessions
            .approved(semantic, protocol, &claim.attribution_token)
            .await
    {
        return Ok(Some(reused));
    }

    let check = state
        .policy
        .check(
            claim,
            semantic.policy_request()?,
            &state.active_checks,
            &state.shutdown,
        )
        .await?;
    let HttpCheck {
        allowed: true,
        request: Some(normalized),
    } = check
    else {
        info!(
            method = %request.method().as_str(),
            url = %semantic.forwarding_target(),
            "downstream HTTP/3 request denied by policy"
        );
        return Ok(None);
    };
    Ok(Some(normalized))
}

fn semantic_request_with_sni(
    request: &http::Request<()>,
    origin_authority: Option<&str>,
    tls_server_name: Option<&str>,
    fallback_port: u16,
) -> Result<SemanticRequest, BoxError> {
    let uri = request.uri();
    let authority = uri
        .authority()
        .ok_or_else(|| boxed("HTTP/3 request has no :authority"))?;
    let authority = match origin_authority {
        Some(origin) => reconcile_authorities(&[authority.as_str(), origin], fallback_port)
            .map_err(|error| error.into_boxed("HTTP/3 authority does not match its origin"))?,
        None => normalize_authority(authority.as_str(), fallback_port)?,
    };
    if let Some(sni) = tls_server_name {
        reconcile_authorities(&[&authority, sni], fallback_port)
            .map_err(|error| error.into_boxed("HTTP/3 :authority does not match TLS SNI"))?;
    }
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| boxed("HTTP/3 request has no :scheme"))?;
    let protocol = SessionProtocol::from_request(request)?;
    if request.method() == http::Method::CONNECT && protocol.is_none() {
        return Err(boxed("HTTP/3 CONNECT request has no supported protocol"));
    }
    if request.method() != http::Method::CONNECT && protocol.is_some() {
        return Err(boxed("HTTP/3 session protocol requires CONNECT"));
    }
    let session = protocol
        .map(|protocol| session::metadata(protocol, &authority))
        .transpose()?;
    let headers = semantic_request_headers(request.headers());
    for header in headers
        .as_slice()
        .iter()
        .filter(|header| header.name.as_str() == "host")
    {
        let host = std::str::from_utf8(header.value.as_bytes())
            .map_err(|_| boxed("HTTP/3 Host header is not valid UTF-8"))?;
        reconcile_authorities(&[&authority, host], fallback_port)
            .map_err(|error| error.into_boxed("HTTP/3 Host header does not match :authority"))?;
    }
    Ok(SemanticRequest::from_parts(SemanticRequestParts {
        method: request.method().as_str(),
        scheme,
        authority: &authority,
        path: uri.path(),
        raw_query: uri.query(),
        headers,
        session,
    })?)
}

fn has_capsule_protocol(semantic: &SemanticRequest) -> bool {
    let mut values = semantic
        .headers()
        .as_slice()
        .iter()
        .filter(|header| header.name.as_str() == "capsule-protocol");
    values
        .next()
        .is_some_and(|header| header.value.as_bytes() == b"?1")
        && values.next().is_none()
}

async fn relay_request(
    stream: RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    semantic: SemanticRequest,
    normalized: Arc<HttpRequest>,
    context: &Http3RequestContext,
    datagrams: Option<DatagramRelay>,
) -> Result<(), BoxError> {
    let downstream_stream_id = stream.id();
    let ParsedPolicyTarget {
        url: upstream_url,
        authority: upstream_authority,
        ..
    } = parse_policy_target(&normalized)?;

    let protocol = semantic
        .session()
        .map(|metadata| {
            metadata
                .protocol()
                .ok_or_else(|| BoxError::from("invalid HTTP/3 session protocol"))
                .and_then(|name| {
                    SessionProtocol::from_name(name)
                        .map_err(|_| BoxError::from("invalid HTTP/3 session protocol"))
                })
        })
        .transpose()?;
    let upstream_req =
        build_upstream_request(&semantic, &upstream_url, &upstream_authority, protocol)?;

    let (upstream, request_stream, session) = if let Some(protocol) = protocol {
        let key = session_key(
            &semantic,
            &normalized,
            protocol,
            context.claim.attribution_token,
        );
        // WebTransport sessions never reach this path, so the CONNECT stream
        // carries the whole session.
        let opened = reserve_and_open_session::<ConnectStreamOnly>(
            context,
            upstream_url.scheme(),
            &upstream_authority,
            &key,
            upstream_req,
            downstream_stream_id,
        )
        .await?;
        let head = SessionHead {
            informational_responses: opened.informational_responses,
            response: opened.response,
            binding: SessionBinding {
                key,
                normalized,
                downstream_stream_id,
                upstream_stream_id: opened.stream.id(),
            },
        };
        (opened.upstream, opened.stream, Some(head))
    } else {
        let upstream = connect_upstream_for_request(
            context,
            upstream_url.scheme(),
            &upstream_authority,
            UpstreamUse::Request(&context.claim.attribution_token),
        )
        .await?;
        let stream = upstream.send_request(upstream_req).await?;
        (upstream, stream, None)
    };

    let upstream_stream_id = request_stream.id();
    let binding_id = protocol.map(|_| downstream_stream_id);
    let (mut send_stream, mut recv_response) = request_stream.split();
    let (mut send_half, mut recv_half) = stream.split();
    let capsule_protocol = has_capsule_protocol(&semantic);

    let expects_continue = protocol.is_none()
        && semantic.headers().as_slice().iter().any(|header| {
            header.name.as_str().eq_ignore_ascii_case("expect")
                && header
                    .value
                    .as_bytes()
                    .eq_ignore_ascii_case(b"100-continue")
        });
    let (mut continue_tx, continue_gate) = if expects_continue {
        let (tx, rx) = oneshot::channel();
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };

    let mut body_task = tokio::spawn(async move {
        relay_request_body(
            &mut recv_half,
            &mut send_stream,
            protocol,
            capsule_protocol,
            continue_gate,
        )
        .await
    });
    let mut datagram_task = datagrams.map(|datagrams| {
        tokio::spawn(relay_webtransport_datagrams(
            datagrams.reader,
            datagrams.sender,
            upstream,
            upstream_stream_id,
            true,
        ))
    });

    let mut body_failed = false;
    let (relay_result, body_result) = {
        let relay_fut = async {
            let response_fut = relay_response(
                &mut send_half,
                &mut recv_response,
                session,
                context,
                &semantic,
                capsule_protocol,
                &mut continue_tx,
            );
            let Some(dg_task) = datagram_task.as_mut() else {
                return response_fut.await;
            };
            tokio::select! {
                result = response_fut => {
                    dg_task.abort();
                    result
                }
                result = &mut *dg_task => result
                    .map_err(|error| BoxError::from(format!("HTTP Datagram relay failed: {error}")))?,
            }
        };
        tokio::pin!(relay_fut);

        tokio::select! {
            biased;
            body_result = &mut body_task => {
                let body_result = flatten_join(body_result, "HTTP request body relay failed");
                if body_result.is_err() {
                    body_failed = true;
                    (Ok(()), body_result)
                } else {
                    (relay_fut.await, body_result)
                }
            }
            relay_result = &mut relay_fut => {
                body_task.abort();
                (relay_result, flatten_join(body_task.await, "HTTP request body relay failed"))
            }
        }
    };

    if body_failed {
        if let Some(dg_task) = datagram_task.as_mut() {
            dg_task.abort();
        }
        send_half.stop_stream(Code::H3_MESSAGE_ERROR);
    } else if relay_result.is_err() {
        send_half.stop_stream(Code::H3_MESSAGE_ERROR);
    }

    if (relay_result.is_err() || body_result.is_err())
        && let Some(binding_id) = binding_id
    {
        context.sessions.remove(binding_id).await;
    }

    relay_result?;
    body_result
}

fn flatten_join(
    result: Result<Result<(), BoxError>, tokio::task::JoinError>,
    label: &'static str,
) -> Result<(), BoxError> {
    match result {
        Ok(result) => result,
        Err(error) if error.is_cancelled() => Ok(()),
        Err(error) => Err(BoxError::from(format!("{label}: {error}"))),
    }
}

/// How a request uses its upstream connection.
#[derive(Clone, Copy)]
enum UpstreamUse<'a> {
    /// A plain request shares the pooled connection of its policy context.
    Request(&'a AttributionToken),
    /// A session gets its own connection, which must advertise the settings
    /// of its protocol.
    Session(SessionProtocol),
}

async fn connect_upstream_for_request(
    context: &Http3RequestContext,
    scheme: &str,
    authority: &str,
    usage: UpstreamUse<'_>,
) -> Result<Arc<UpstreamConnection>, BoxError> {
    let pool_context = match usage {
        UpstreamUse::Request(security_context) => Some(security_context),
        UpstreamUse::Session(_) => None,
    };
    let upstream = context
        .state
        .upstream
        .connect_to(
            scheme,
            authority,
            context.upstream_destination,
            pool_context,
        )
        .await?;
    if let UpstreamUse::Session(protocol) = usage {
        upstream.require_session_settings(protocol).await?;
    }
    Ok(upstream)
}

pub(super) async fn reserve_and_open_session<R: UpstreamRoute>(
    context: &Http3RequestContext,
    scheme: &str,
    authority: &str,
    key: &Arc<SessionKey>,
    request: http::Request<()>,
    downstream_stream_id: StreamId,
) -> Result<SessionOpen<R>, BoxError> {
    context.sessions.reserve(downstream_stream_id, key).await?;
    match open_session_request(
        context,
        scheme,
        authority,
        key,
        request,
        downstream_stream_id,
    )
    .await
    {
        Ok(opened) => Ok(opened),
        Err(error) => {
            context.sessions.remove(downstream_stream_id).await;
            Err(error)
        }
    }
}

async fn open_session_request<R: UpstreamRoute>(
    context: &Http3RequestContext,
    scheme: &str,
    authority: &str,
    key: &SessionKey,
    request: http::Request<()>,
    downstream_stream_id: StreamId,
) -> Result<SessionOpen<R>, BoxError> {
    let mut last_error = None;
    for _ in 0..2 {
        context.sessions.validate(downstream_stream_id, key).await?;
        let upstream = match connect_upstream_for_request(
            context,
            scheme,
            authority,
            UpstreamUse::Session(key.protocol),
        )
        .await
        {
            Ok(upstream) => upstream,
            Err(error) => {
                last_error = Some(error);
                continue;
            }
        };
        let mut stream = match upstream.send_request(request.clone()).await {
            Ok(stream) => stream,
            Err(error) => {
                last_error = Some(BoxError::from(format!(
                    "upstream {} session request failed: {error}",
                    key.protocol.name()
                )));
                continue;
            }
        };
        let upstream_session_id = SessionId::from(stream.id());
        let route = R::register(
            &context.pending_webtransport,
            &upstream,
            upstream_session_id,
        )
        .await;

        let outcome = match stream.recv_response_with_informational().await {
            Ok((informational_responses, response)) if response.status().is_success() => context
                .sessions
                .validate(downstream_stream_id, key)
                .await
                .map(|()| SessionOpen {
                    upstream: upstream.clone(),
                    stream,
                    informational_responses,
                    response,
                    route,
                })
                .map_err(Some),
            Ok((_, response)) => Err(Some(BoxError::from(format!(
                "upstream refused approved HTTP/3 session with {}",
                response.status()
            )))),
            Err(error) if is_session_refusal(&error) => Err(Some(BoxError::from(format!(
                "upstream refused approved {} session: {error}",
                key.protocol.name()
            )))),
            Err(error) => {
                last_error = Some(BoxError::from(format!(
                    "upstream {} session response failed: {error}",
                    key.protocol.name()
                )));
                Err(None)
            }
        };
        if let Ok(opened) = outcome {
            return Ok(opened);
        }
        R::discard(
            &context.pending_webtransport,
            &upstream,
            upstream_session_id,
        )
        .await;
        if let Err(Some(fatal)) = outcome {
            return Err(fatal);
        }
    }

    Err(last_error.unwrap_or_else(|| {
        BoxError::from(format!(
            "upstream {} session could not be established",
            key.protocol.name()
        ))
    }))
}

pub(super) fn build_upstream_request(
    semantic: &SemanticRequest,
    upstream_url: &url::Url,
    upstream_authority: &str,
    protocol: Option<SessionProtocol>,
) -> Result<http::Request<()>, BoxError> {
    let uri = format!(
        "{}://{upstream_authority}{}",
        upstream_url.scheme(),
        semantic.forwarding_target()
    );
    let mut request = http::Request::builder()
        .method(semantic.method().as_str())
        .uri(uri)
        .body(())
        .map_err(|error| BoxError::from(format!("invalid upstream request: {error}")))?;
    if let Some(protocol) = protocol {
        request.extensions_mut().insert(protocol.extension());
    }
    *request.headers_mut() = upstream_headers(semantic.headers());
    Ok(request)
}

pub(super) async fn relay_request_body(
    stream: &mut RequestStream<h3_quinn::RecvStream, Bytes>,
    send_stream: &mut h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    protocol: Option<SessionProtocol>,
    capsule_protocol: bool,
    continue_gate: Option<oneshot::Receiver<()>>,
) -> Result<(), BoxError> {
    if let Some(continue_gate) = continue_gate {
        continue_gate
            .await
            .map_err(|_| boxed("upstream closed before 100 Continue"))?;
    }

    let mut capsules = session::CapsuleDecoder::default();
    loop {
        match stream.recv_data().await {
            Ok(Some(mut chunk)) => {
                let chunk = chunk.copy_to_bytes(chunk.remaining());
                if let Err(error) = send_body_chunk(
                    &mut capsules,
                    chunk,
                    protocol,
                    capsule_protocol,
                    send_stream,
                )
                .await
                {
                    return handle_body_send_error(stream, protocol, error);
                }
            }
            Ok(None) => break,
            Err(error) => {
                send_stream.stop_stream(map_stream_error(&error));
                return Err(BoxError::from(format!(
                    "downstream request body failed: {error}"
                )));
            }
        }
    }

    if protocol.is_some_and(SessionProtocol::needs_datagrams) {
        capsules.finish()?;
    }
    if let Some(trailers) = stream.recv_trailers().await?
        && let Err(error) = send_stream.send_trailers(trailers).await
    {
        return origin_stopped_reading(stream, protocol, error);
    }
    if let Err(error) = send_stream.finish().await {
        return origin_stopped_reading(stream, protocol, error);
    }
    Ok(())
}

/// Dispatch one body chunk according to the session protocol (raw bytes or
/// validated Capsule Protocol messages).
pub(super) async fn send_body_chunk<S: H3DataSender>(
    capsules: &mut session::CapsuleDecoder,
    chunk: Bytes,
    protocol: Option<SessionProtocol>,
    capsule_protocol: bool,
    sender: &mut S,
) -> Result<(), BoxError> {
    match protocol {
        Some(SessionProtocol::ConnectUdp) => {
            if !capsule_protocol {
                return Err(boxed(
                    "HTTP/3 CONNECT-UDP body requires Capsule-Protocol: ?1",
                ));
            }
            send_capsules(capsules, &chunk, true, sender).await
        }
        Some(SessionProtocol::WebTransport) => send_capsules(capsules, &chunk, false, sender).await,
        _ => Ok(sender.send_chunk(chunk).await?),
    }
}

fn handle_body_send_error(
    stream: &mut RequestStream<h3_quinn::RecvStream, Bytes>,
    protocol: Option<SessionProtocol>,
    error: BoxError,
) -> Result<(), BoxError> {
    match error.downcast::<StreamError>() {
        Ok(stream_error) if protocol.is_none() => {
            origin_stopped_reading(stream, protocol, *stream_error)
        }
        Ok(stream_error) => Err(stream_error),
        Err(error) => Err(error),
    }
}

/// An upstream write of the request body failed.
///
/// An origin may send a complete response and stop reading the request
/// (RFC 9114 section 4.1). Its `STOP_SENDING` surfaces as `RemoteTerminate` on
/// the next write, which races the end of the response relay. The client's
/// request is then abandoned with the origin's code and the response relay
/// alone decides the outcome: nothing further reaches the origin, and a
/// response cut short still fails the stream. Every other failure, and any
/// session protocol, fails the request.
fn origin_stopped_reading(
    stream: &mut RequestStream<h3_quinn::RecvStream, Bytes>,
    protocol: Option<SessionProtocol>,
    error: StreamError,
) -> Result<(), BoxError> {
    match error {
        StreamError::RemoteTerminate { code, .. } if protocol.is_none() => {
            stream.stop_sending(code);
            Ok(())
        }
        error => Err(error.into()),
    }
}

async fn relay_informational_response(
    stream: &mut RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    mut response: http::Response<()>,
    alt_svc: &AltSvcStore,
    origin: &str,
    continue_tx: &mut Option<oneshot::Sender<()>>,
) -> Result<(), BoxError> {
    let is_continue = response.status().as_u16() == 100;
    crate::alt_svc::preserve_response_alt_svc(&mut response, alt_svc, origin).await;
    stream.send_response(response).await?;
    if is_continue && let Some(tx) = continue_tx.take() {
        let _ = tx.send(());
    }
    Ok(())
}

/// A session's successful response head, read while the session was opened,
/// and the approval it publishes.
struct SessionHead {
    informational_responses: Vec<http::Response<()>>,
    response: http::Response<()>,
    binding: SessionBinding,
}

/// Relay the response downstream. A session brings the head it was opened
/// with; a plain request's head is still to be read from upstream.
async fn relay_response(
    stream: &mut RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    recv_response: &mut h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
    session: Option<SessionHead>,
    context: &Http3RequestContext,
    semantic: &SemanticRequest,
    capsule_protocol: bool,
    continue_tx: &mut Option<oneshot::Sender<()>>,
) -> Result<(), BoxError> {
    let alt_svc = &context.state.alt_svc;
    let origin = semantic.authority();
    let protocol = session.as_ref().map(|head| head.binding.key.protocol);
    let (mut response, binding_id) = if let Some(SessionHead {
        informational_responses,
        response,
        binding,
    }) = session
    {
        for informational in informational_responses {
            relay_informational_response(stream, informational, alt_svc, origin, continue_tx)
                .await?;
        }
        let binding_id = binding.downstream_stream_id;
        if let Err(error) = context.sessions.set(binding).await {
            context.sessions.remove(binding_id).await;
            return Err(error);
        }
        (response, Some(binding_id))
    } else {
        let mut informational_count = 0;
        let response = loop {
            let response = recv_response
                .recv_response_head()
                .await
                .map_err(|error| BoxError::from(format!("upstream response failed: {error}")))?;
            if !response.status().is_informational() {
                break response;
            }
            if informational_count == MAX_INFORMATIONAL_RESPONSES {
                recv_response.stop_sending(Code::H3_EXCESSIVE_LOAD);
                return Err(boxed("too many informational responses"));
            }
            informational_count += 1;
            relay_informational_response(stream, response, alt_svc, origin, continue_tx).await?;
        };
        (response, None)
    };

    let relay_result: Result<(), BoxError> = async {
        crate::alt_svc::preserve_response_alt_svc(&mut response, alt_svc, origin).await;
        stream.send_response(response).await?;

        let queue = ReadAhead::new(context.claim.owner_cgroup.clone(), process_budget());
        let producer = read_upstream_ahead(recv_response, &queue);
        let consumer = relay_upstream_items(stream, &queue, protocol, capsule_protocol);
        tokio::pin!(producer, consumer);

        // The consumer ends the relay on any failure; the producer ends on
        // its own once the upstream body is read, while the consumer still
        // drains what was read ahead.
        tokio::select! {
            result = &mut consumer => result,
            () = &mut producer => consumer.await,
        }
    }
    .await;

    if let Some(binding_id) = binding_id {
        context.sessions.remove(binding_id).await;
    }
    relay_result
}

/// One read of the upstream response body, in the order it was read.
enum UpstreamItem {
    Data(Bytes),
    DataFailed(StreamError),
    Trailers(Result<Option<http::HeaderMap>, StreamError>),
}

/// Read the upstream response body into `queue`. Reads happen on the
/// consumer's demand, or ahead of it while the downstream owner is frozen
/// and cannot take data.
async fn read_upstream_ahead(
    recv_response: &mut h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
    queue: &ReadAhead<UpstreamItem>,
) {
    while queue.permit().await {
        match recv_response.recv_data().await {
            Ok(Some(mut chunk)) => {
                let chunk = chunk.copy_to_bytes(chunk.remaining());
                let bytes = chunk.len();
                queue.push(UpstreamItem::Data(chunk), bytes);
            }
            Ok(None) => {
                queue.push(
                    UpstreamItem::Trailers(recv_response.recv_trailers().await),
                    0,
                );
                break;
            }
            Err(error) => {
                queue.push(UpstreamItem::DataFailed(error), 0);
                break;
            }
        }
    }
    queue.finish();
}

/// Send what the producer read to the downstream stream, then finish it.
async fn relay_upstream_items(
    stream: &mut RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    queue: &ReadAhead<UpstreamItem>,
    protocol: Option<SessionProtocol>,
    capsule_protocol: bool,
) -> Result<(), BoxError> {
    let mut capsules = session::CapsuleDecoder::default();
    while let Some(item) = std::future::poll_fn(|context| queue.poll_next(context)).await {
        match item {
            UpstreamItem::Data(chunk) => {
                send_body_chunk(&mut capsules, chunk, protocol, capsule_protocol, stream).await?;
            }
            UpstreamItem::DataFailed(error) => {
                stream.stop_stream(map_stream_error(&error));
                return Err(BoxError::from(format!(
                    "upstream response body failed: {error}"
                )));
            }
            UpstreamItem::Trailers(trailers) => {
                if protocol.is_some_and(SessionProtocol::needs_datagrams) {
                    capsules.finish()?;
                }
                if let Some(trailers) = trailers? {
                    stream.send_trailers(trailers).await?;
                }
                break;
            }
        }
    }
    stream.finish().await?;
    Ok(())
}

fn upstream_headers(headers: &SemanticHeaders) -> http::HeaderMap {
    let mut map = http::HeaderMap::new();
    for header in headers.as_slice() {
        map.append(header.name.clone(), header.value.clone());
    }
    map.remove("host");
    map
}

const fn is_session_refusal(error: &StreamError) -> bool {
    matches!(
        error,
        StreamError::StreamError {
            code: Code::H3_REQUEST_REJECTED,
            ..
        } | StreamError::RemoteTerminate {
            code: Code::H3_REQUEST_REJECTED,
            ..
        }
    )
}

pub(super) const fn map_stream_error(error: &StreamError) -> Code {
    match error {
        StreamError::StreamError { code, .. } | StreamError::RemoteTerminate { code, .. } => *code,
        StreamError::HeaderTooBig { .. } => Code::H3_EXCESSIVE_LOAD,
        _ => Code::H3_INTERNAL_ERROR,
    }
}
