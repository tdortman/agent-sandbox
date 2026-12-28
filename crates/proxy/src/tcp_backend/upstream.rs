use std::{
    path::Path,
    pin::Pin,
    sync::{Arc, LazyLock},
    task::{Context, Poll},
    time::Duration,
};

use agent_sandbox_core::HttpRequest;
use rama_core::{
    Layer, Service,
    bytes::Bytes,
    error::{BoxError, BoxErrorExt},
    extensions::ExtensionsRef,
    rt::Executor,
    service::BoxService,
};
use rama_dns::client::DnsConnectorLayer;
use rama_http::{
    Body, Request, Response, StreamingBody, Version,
    body::Frame,
    conn::{FallbackHttpVersion, TargetHttpVersion},
};
use rama_http_backend::client::{
    BasicHttpConId, BindBodyToConn, HttpClientService, HttpConnector, HttpPooledConnectorConfig,
};
use rama_net::{
    AuthorityInputExt, ProtocolInputExt, TransportProtocolInputExt,
    address::{Host, HostWithPort},
    client::{
        ConnectRequest, ConnectorTarget, EstablishedClientConnection, pool::MultiplexedConnection,
    },
    http::HttpRequestVersion,
    uri::Uri,
};
use rama_tcp::client::service::TcpConnector;
use rama_tls::client::{NegotiatedTlsParameters, TlsClientConfig};
use rama_tls_rustls::client::{RustlsClientConfigExt, TlsConnector};

use super::{
    FlowState, is_h2_protocol_negotiation_failure, is_protocol_negotiation_failure,
    request_head_clone,
};
use crate::{
    policy::{ActiveChecks, ParsedPolicyTarget, format_policy_authority, parse_policy_target},
    semantic::SemanticRequest,
    upstream_tls::UpstreamClientIdentities,
};

/// Bind transport dialing to the destination claimed by policyd.
///
/// The HTTP authority remains the policy-approved hostname for Host, TLS
/// identity, and pool attribution; `ConnectorTarget` makes the transport
/// connector use this immutable concrete address instead of resolving it.
fn claimed_connector_target(destination: std::net::SocketAddr) -> ConnectorTarget {
    ConnectorTarget(HostWithPort::new(
        Host::from(destination.ip()),
        destination.port(),
    ))
}

type UpstreamConn = BindBodyToConn<MultiplexedConnection<HttpClientService<Body>, BasicHttpConId>>;

/// The connection type the pooled upstream client establishes.
type UpstreamConnection = EstablishedClientConnection<UpstreamConn, Request>;

/// Raw connect-request connection established before re-attaching extensions.
type RawUpstreamConnection = EstablishedClientConnection<UpstreamConn, ConnectRequest>;

fn connect_request_from_http(request: &Request) -> Result<ConnectRequest, BoxError> {
    let application_protocol = request.protocol().cloned();
    let authority = request
        .authority()
        .and_then(|authority| {
            authority.into_host_with_port(
                application_protocol
                    .as_ref()
                    .and_then(|protocol| protocol.default_port()),
            )
        })
        .ok_or_else(|| {
            BoxError::from_static_str("HTTP request authority is missing a host or port")
        })?;
    let extensions = request.extensions().fork();
    extensions.insert(HttpRequestVersion(request.version()));
    Ok(ConnectRequest::new_with_extensions(authority, extensions)
        .maybe_with_application_protocol(application_protocol)
        .maybe_with_transport_protocol(request.transport_protocol()))
}

/// Report whether an HTTP/2-targeted connection negotiated no ALPN protocol.
fn connection_h2_without_alpn(connection: &UpstreamConnection) -> bool {
    let extensions = connection.conn.extensions();
    extensions
        .get_ref::<TargetHttpVersion>()
        .is_some_and(|target| target.0 == Version::HTTP_2)
        && extensions
            .get_ref::<NegotiatedTlsParameters>()
            .is_some_and(|params| params.application_layer_protocol.is_none())
}

/// The connection's effective target HTTP version (request override wins).
fn target_version(connection: &UpstreamConnection) -> Version {
    connection
        .input
        .extensions()
        .get_ref::<TargetHttpVersion>()
        .or_else(|| connection.conn.extensions().get_ref::<TargetHttpVersion>())
        .map_or(Version::HTTP_11, |target| target.0)
}

/// Send one request over an established upstream connection.
async fn send_connection(connection: UpstreamConnection) -> Result<Response, BoxError> {
    let version = target_version(&connection);
    let mut request = connection.input;
    rama_http::layer::version_adapter::adapt_request_version(&mut request, version)?;
    connection.conn.serve(request).await
}

enum ReplaySlot {
    Available(Body),
    Taken,
    Exhausted,
}

struct ReplayBodyState {
    slot: std::sync::Mutex<ReplaySlot>,
}

impl ReplayBodyState {
    const fn new(body: Body) -> Self {
        Self {
            slot: std::sync::Mutex::new(ReplaySlot::Available(body)),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ReplaySlot> {
        self.slot.lock().expect("replay body lock")
    }

    fn can_replay(&self) -> bool {
        matches!(*self.lock(), ReplaySlot::Available(_))
    }
}

struct ReplayBody {
    state: Arc<ReplayBodyState>,
    inner: Option<Body>,
}

impl ReplayBody {
    const fn new(state: Arc<ReplayBodyState>) -> Self {
        Self { state, inner: None }
    }

    fn with_body<R>(&self, empty: R, f: impl FnOnce(&Body) -> R) -> R {
        if let Some(body) = &self.inner {
            return f(body);
        }
        match &*self.state.lock() {
            ReplaySlot::Available(body) => f(body),
            ReplaySlot::Taken | ReplaySlot::Exhausted => empty,
        }
    }
}

impl Drop for ReplayBody {
    fn drop(&mut self) {
        if let Some(body) = self.inner.take() {
            let mut slot = self.state.lock();
            if matches!(*slot, ReplaySlot::Taken) {
                *slot = ReplaySlot::Available(body);
            }
        }
    }
}

impl StreamingBody for ReplayBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let Self { state, inner } = &mut *self;
        if inner.is_none() {
            let mut slot = state.lock();
            match std::mem::replace(&mut *slot, ReplaySlot::Taken) {
                ReplaySlot::Available(body) => *inner = Some(body),
                unavailable => *slot = unavailable,
            }
        }
        let Some(inner) = inner.as_mut() else {
            return Poll::Ready(None);
        };
        let result = Pin::new(inner).poll_frame(cx);
        if matches!(&result, Poll::Ready(Some(Ok(_)))) {
            *state.lock() = ReplaySlot::Exhausted;
        }
        result
    }

    fn is_end_stream(&self) -> bool {
        self.with_body(true, StreamingBody::is_end_stream)
    }

    fn size_hint(&self) -> rama_http::body::SizeHint {
        self.with_body(
            rama_http::body::SizeHint::default(),
            StreamingBody::size_hint,
        )
    }
}

pub struct UpstreamClients {
    automatic: BoxService<ConnectRequest, RawUpstreamConnection, BoxError>,
    http1: BoxService<ConnectRequest, RawUpstreamConnection, BoxError>,
    http2: BoxService<ConnectRequest, RawUpstreamConnection, BoxError>,
}

impl UpstreamClients {
    pub fn new(identities: Arc<UpstreamClientIdentities>) -> Result<Self, BoxError> {
        Self::with_tunnel(identities, None)
    }

    pub(super) fn with_tunnel(
        identities: Arc<UpstreamClientIdentities>,
        tunnel: Option<crate::remote::Flow>,
    ) -> Result<Self, BoxError> {
        // Every dial of a tunneled flow shares one handle.
        let tunnel = tunnel.map(Arc::new);
        Ok(Self {
            automatic: build_upstream_client(identities.clone(), tunnel.clone())?,
            http1: build_upstream_client(identities.clone(), tunnel.clone())?,
            http2: build_upstream_client(identities, tunnel)?,
        })
    }

    /// Send over `connection`, retrying once when an HTTP/2 origin did not
    /// process the request. `head` rebuilds the request for that retry; the
    /// head is copied from the connection's own request only without it.
    async fn send_with_recovery(
        &self,
        connection: UpstreamConnection,
        body: Option<&Arc<ReplayBodyState>>,
        head: Option<&Request>,
    ) -> Result<Response, BoxError> {
        let version = target_version(&connection);
        // Only an HTTP/2 connection can be retried.
        let retryable = version == Version::HTTP_2;
        let replay = || match body {
            Some(state) => Body::new(ReplayBody::new(Arc::clone(state))),
            None => Body::empty(),
        };
        let spare = (retryable && head.is_none())
            .then(|| request_head_clone(&connection.input, version, replay()));
        match send_connection(connection).await {
            Err(error)
                if retryable
                    && body.is_none_or(|state| state.can_replay())
                    && is_unprocessed_h2(error.as_ref()) =>
            {
                let Some(retry) =
                    spare.or_else(|| head.map(|head| request_head_clone(head, version, replay())))
                else {
                    return Err(error);
                };
                // One retry, preserving the destination, policy context and
                // HTTP version.
                send_connection(self.connect(retry).await?).await
            }
            result => result,
        }
    }

    /// Connect without consuming `request`, so a failed negotiation can retry
    /// directly without cloning the request head.
    async fn connect_raw(&self, request: &Request) -> Result<RawUpstreamConnection, BoxError> {
        let connect_request = connect_request_from_http(request)?;
        // Rama's pool key omits the HTTP version. Keep pinned connections out
        // of the automatic pool, including h2 WebSocket Extended CONNECT.
        let client = match request.extensions().get_ref::<TargetHttpVersion>() {
            Some(target) if target.0 == Version::HTTP_2 => &self.http2,
            Some(_) => &self.http1,
            None => &self.automatic,
        };
        client.serve(connect_request).await
    }

    async fn connect(&self, request: Request) -> Result<UpstreamConnection, BoxError> {
        let raw = self.connect_raw(&request).await?;
        let (mut parts, body) = request.into_parts();
        parts.extensions = raw.input.extensions;
        Ok(EstablishedClientConnection {
            conn: raw.conn,
            input: Request::from_parts(parts, body),
        })
    }
}

const fn select_upstream_version(
    requested_http10: bool,
    secure: bool,
    websocket_version: Option<Version>,
) -> Option<Version> {
    if requested_http10 {
        Some(Version::HTTP_10)
    } else if !secure {
        Some(Version::HTTP_11)
    } else {
        websocket_version
    }
}

/// Adjust TLS ALPN and the request version for upstream targets.
///
/// ALPN has no `http/1.0` token, but the TLS connector derives the offered
/// ALPN from `TargetHttpVersion` and would offer the invalid `http/1.0`
/// value. Shadow the target with `HTTP/1.1` during the handshake so the
/// connector offers `http/1.1`, then restore `HTTP/1.0` afterwards so the
/// version adapter still sends HTTP/1.0. TLS can also succeed without ALPN.
/// In that case, return a protocol negotiation error before the HTTP connector
/// starts its HTTP/2 handshake, so the caller can retry with HTTP/1.1.
#[derive(Clone)]
struct TlsAlpnConnector<S> {
    inner: S,
    identities: Arc<UpstreamClientIdentities>,
}

impl<S> TlsAlpnConnector<S> {
    const fn new(inner: S, identities: Arc<UpstreamClientIdentities>) -> Self {
        Self { inner, identities }
    }
}

impl<S, C> Service<ConnectRequest> for TlsAlpnConnector<S>
where
    S: Service<
            ConnectRequest,
            Output = EstablishedClientConnection<C, ConnectRequest>,
            Error: Into<BoxError>,
        >,
    C: ExtensionsRef + Send + 'static,
{
    type Error = BoxError;
    type Output = EstablishedClientConnection<C, ConnectRequest>;

    async fn serve(&self, request: ConnectRequest) -> Result<Self::Output, Self::Error> {
        let http10_target = request
            .extensions()
            .get_ref::<TargetHttpVersion>()
            .is_some_and(|target| target.0 == Version::HTTP_10);

        let http2_target = request
            .extensions()
            .get_ref::<TargetHttpVersion>()
            .is_some_and(|target| target.0 == Version::HTTP_2);

        if http10_target {
            request
                .extensions()
                .insert(TargetHttpVersion(Version::HTTP_11));
        }

        if !self.identities.is_empty() {
            let scheme = request
                .application_protocol
                .as_ref()
                .map_or("http", rama_net::Protocol::as_str);
            let origin_buf = agent_sandbox_core::StackBuf::<280>::try_fmt(format_args!(
                "{scheme}://{}",
                request.authority
            ));
            let resolver = if let Some(buf) = &origin_buf
                && let Ok(origin) = buf.as_str()
            {
                self.identities.resolver(origin)?
            } else {
                self.identities
                    .resolver(&format!("{scheme}://{}", request.authority))?
            };
            if let Some(resolver) = resolver {
                TlsClientConfig::new()
                    .with_modify_rustls_config(move |mut config| {
                        config.client_auth_cert_resolver = resolver.clone();
                        Ok(config)
                    })
                    .write_to(request.extensions());
            }
        }

        let established = self.inner.serve(request).await.map_err(Into::into)?;

        let no_alpn_http2 = http2_target
            && established
                .conn
                .extensions()
                .get_ref::<NegotiatedTlsParameters>()
                .is_some_and(|params| params.application_layer_protocol.is_none());

        if no_alpn_http2 {
            return Err(BoxError::from_static_str("HTTP/2 handshake requires ALPN"));
        }

        if http10_target {
            established
                .input
                .extensions()
                .insert(TargetHttpVersion(Version::HTTP_10));
            established
                .conn
                .extensions()
                .insert(TargetHttpVersion(Version::HTTP_10));
        }

        Ok(established)
    }
}

/// Acknowledge incoming TLS and HTTP records promptly so an origin using
/// Nagle does not hold its response behind our delayed ACK timer. Linux
/// may leave quick-ACK mode during a connection, so rearm after each read.
#[derive(Debug)]
struct QuickAckStream {
    stream: rama_tcp::TcpStream,
}

impl ExtensionsRef for QuickAckStream {
    fn extensions(&self) -> &rama_core::extensions::Extensions {
        self.stream.extensions()
    }
}

impl tokio::io::AsyncRead for QuickAckStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buffer.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buffer);
        if matches!(result, Poll::Ready(Ok(()))) && buffer.filled().len() > before {
            rama_net::socket::core::SockRef::from(&self.stream.stream).set_tcp_quickack(true)?;
        }
        result
    }
}

impl tokio::io::AsyncWrite for QuickAckStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Upper bound on pooled upstream connections, active and idle, per pool.
const UPSTREAM_POOL_CONNECTIONS: usize = 1024;

/// Idle pooled connections close after this long, below common server
/// keep-alive limits.
const UPSTREAM_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Upper bound on pooled upstream connections for a tunneled remote flow.
const REMOTE_UPSTREAM_POOL_CONNECTIONS: usize = 32;

/// Shorter idle timeout for tunneled remote upstream pools so idle connections
/// do not hold remote sockets open needlessly.
const REMOTE_UPSTREAM_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

#[derive(Debug)]
enum UpstreamIo {
    Tcp(QuickAckStream),
    Tunnel(crate::remote::TunnelStream),
}

macro_rules! dispatch_io {
    ($self:expr, $s:ident => $body:expr) => {
        match $self {
            Self::Tcp($s) => $body,
            Self::Tunnel($s) => $body,
        }
    };
}

impl ExtensionsRef for UpstreamIo {
    fn extensions(&self) -> &rama_core::extensions::Extensions {
        dispatch_io!(self, s => s.extensions())
    }
}

impl tokio::io::AsyncRead for UpstreamIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        dispatch_io!(self.get_mut(), s => Pin::new(s).poll_read(cx, buf))
    }
}

impl tokio::io::AsyncWrite for UpstreamIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        dispatch_io!(self.get_mut(), s => Pin::new(s).poll_write(cx, buf))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        dispatch_io!(self.get_mut(), s => Pin::new(s).poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        dispatch_io!(self.get_mut(), s => Pin::new(s).poll_shutdown(cx))
    }
}

fn build_upstream_client(
    identities: Arc<UpstreamClientIdentities>,
    tunnel: Option<Arc<crate::remote::Flow>>,
) -> Result<BoxService<ConnectRequest, RawUpstreamConnection, BoxError>, BoxError> {
    let is_remote = tunnel.is_some();
    let options = Arc::new(rama_net::socket::SocketOptions {
        tcp_no_delay: Some(true),
        ..rama_net::socket::SocketOptions::default_tcp()
    });
    let connector =
        DnsConnectorLayer::new().into_layer(TcpConnector::default().with_connector(options));
    let connector = rama_core::service::service_fn(move |request: ConnectRequest| {
        let connector = connector.clone();
        let tunnel = tunnel.clone();
        async move {
            if let Some(tunnel) = tunnel {
                return Ok(EstablishedClientConnection {
                    input: request,
                    conn: UpstreamIo::Tunnel(tunnel.open_upstream_tcp().await?),
                });
            }
            let connection = connector.serve(request).await?;
            Ok::<_, BoxError>(EstablishedClientConnection {
                input: connection.input,
                conn: UpstreamIo::Tcp(QuickAckStream {
                    stream: connection.conn,
                }),
            })
        }
    });
    let connector = TlsConnector::auto(connector).with_base_config(TlsClientConfig::default_http());
    let connector = TlsAlpnConnector::new(connector, identities);

    let connector = HttpConnector::new(connector, Executor::default());
    let connector = HttpPooledConnectorConfig {
        // The pool is shared by every intercepted flow, and long responses
        // (event streams, downloads) hold connections for minutes. Rama's
        // default of 50 would queue unrelated requests behind them.
        max_total: if is_remote {
            REMOTE_UPSTREAM_POOL_CONNECTIONS
        } else {
            UPSTREAM_POOL_CONNECTIONS
        },
        idle_timeout: Some(if is_remote {
            REMOTE_UPSTREAM_IDLE_TIMEOUT
        } else {
            UPSTREAM_IDLE_TIMEOUT
        }),
        ..HttpPooledConnectorConfig::default()
    }
    .try_build_connector(connector)?;

    // Version resolution is a property of the connector input in rama 0.4: the
    // TLS connector records the ALPN-negotiated version on the connection, and
    // a per-request `FallbackHttpVersion` covers origins that negotiate no
    // ALPN at all.
    let client =
        rama_core::layer::MapErrLayer::new(rama_net::client::ConnectionError::into_box_error)
            .into_layer(connector);
    Ok(BoxService::new(client))
}

pub(super) fn find_error_source<'a, E: std::error::Error + 'static>(
    error: &'a (dyn std::error::Error + 'static),
) -> Option<&'a E> {
    let mut source = Some(error);
    while let Some(current) = source {
        if let Some(found) = current.downcast_ref::<E>() {
            return Some(found);
        }
        source = current.source();
    }
    None
}

fn is_unprocessed_h2(error: &(dyn std::error::Error + 'static)) -> bool {
    find_error_source::<rama_http_core::h2::Error>(error)
        .is_some_and(rama_http_core::h2::Error::is_unprocessed)
}

fn is_no_alpn_h2_cancellation(error: &(dyn std::error::Error + 'static)) -> bool {
    find_error_source::<rama_http_core::Error>(error)
        .is_some_and(rama_http_core::Error::is_canceled)
}

/// Plaintext hosts the proxy resolves at once, in total and per sandbox. The
/// resolver call keeps its blocking thread after a timeout, so the cap (held
/// until the call returns) bounds the threads a sandbox can pin with names
/// whose DNS stalls.
static HOST_LOOKUPS: LazyLock<ActiveChecks> = LazyLock::new(|| ActiveChecks::new(64, 16));

/// How long a request waits for its host to resolve.
const HOST_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

fn origin_list_contains(origins: &[String], scheme: &str, authority: &str) -> bool {
    origins.iter().any(|entry| {
        entry
            .strip_prefix(scheme)
            .and_then(|rest| rest.strip_prefix("://"))
            == Some(authority)
    })
}

async fn plain_http_dial_ip(
    host: &agent_sandbox_core::HttpHost,
    port: u16,
    claimed: std::net::IpAddr,
    owner: Option<&Arc<Path>>,
) -> Result<std::net::IpAddr, BoxError> {
    const DNS_TTL: Duration = Duration::from_secs(5);
    const DNS_CACHE_CAP: usize = 512;

    #[derive(PartialEq, Eq, Hash)]
    struct PlainDnsKey {
        name: Arc<str>,
        port: u16,
        claimed: std::net::IpAddr,
    }

    struct CachedDnsEntry {
        ip: std::net::IpAddr,
        expires: std::time::Instant,
    }

    static PLAIN_DNS_CACHE: std::sync::LazyLock<
        std::sync::Mutex<std::collections::HashMap<PlainDnsKey, CachedDnsEntry>>,
    > = std::sync::LazyLock::new(std::sync::Mutex::default);

    let name = match host {
        agent_sandbox_core::HttpHost::Ip(ip) => {
            return Ok(agent_sandbox_core::hosts::canonicalize_ip(*ip));
        }
        agent_sandbox_core::HttpHost::Dns(name) => name,
    };

    let now = std::time::Instant::now();
    let claimed_canonical = claimed.to_canonical();
    let cache_key = PlainDnsKey {
        name: Arc::clone(name),
        port,
        claimed: claimed_canonical,
    };
    if let Some(entry) = PLAIN_DNS_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&cache_key)
        && entry.expires > now
    {
        return Ok(entry.ip);
    }

    let permit = HOST_LOOKUPS
        .acquire_permit(owner)
        .await
        .map_err(|_| super::PolicyDenied)?;
    let lookup_name = Arc::clone(name);
    let lookup = tokio::spawn(async move {
        let answers = tokio::net::lookup_host((lookup_name.as_ref(), port)).await;
        drop(permit);
        answers.map(|answers| {
            let mut same_family = None;
            let mut first = None;
            for address in answers {
                let ip = address.ip().to_canonical();
                if ip == claimed_canonical {
                    return Some(claimed);
                }
                if first.is_none() {
                    first = Some(ip);
                }
                if same_family.is_none() && ip.is_ipv4() == claimed.is_ipv4() {
                    same_family = Some(ip);
                }
            }
            same_family.or(first)
        })
    });

    match tokio::time::timeout(HOST_LOOKUP_TIMEOUT, lookup).await {
        Ok(Ok(Ok(Some(ip)))) => {
            let mut cache = PLAIN_DNS_CACHE
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if cache.len() >= DNS_CACHE_CAP {
                cache.retain(|_, v| v.expires > now);
                if cache.len() >= DNS_CACHE_CAP {
                    cache.clear();
                }
            }
            cache.insert(cache_key, CachedDnsEntry {
                ip,
                expires: now + DNS_TTL,
            });
            drop(cache);
            Ok(ip)
        }
        outcome => {
            tracing::debug!(?outcome, "cannot resolve plaintext HTTP host");
            Err(Box::new(super::PolicyDenied))
        }
    }
}

/// One upstream HTTP response with the authority that served it.
pub struct UpstreamSendResult {
    /// The response received from the upstream.
    pub response: Response,
    /// The upstream authority that served the response.
    pub authority: agent_sandbox_core::HttpAuthority,
    /// The URI the client requested, before it was rebuilt for the upstream.
    pub original_uri: Uri,
}

pub async fn send_upstream_request(
    mut request: Request,
    state: &FlowState,
    semantic_request: SemanticRequest,
    normalized: &HttpRequest,
    downstream_version: Version,
    websocket: bool,
) -> Result<UpstreamSendResult, BoxError> {
    if let Some(sender) = request
        .extensions()
        .get_ref::<rama_http_core::informational::InformationalSender>()
        .cloned()
    {
        request.extensions().insert(
            rama_http::proto::h1::ext::informational::OnInformational::new_fn(move |head| {
                let mut response = Response::new(());
                *response.status_mut() = head.status();
                let headers = head.headers();
                let has_connection = headers.contains_key("connection");
                response.headers_mut().reserve(headers.len());
                for (name, value) in headers {
                    let is_hop = if has_connection {
                        crate::semantic::is_hop_by_hop_header_iter(
                            name.as_str(),
                            headers
                                .get_all("connection")
                                .iter()
                                .filter_map(|v| v.to_str().ok()),
                        )
                    } else {
                        crate::semantic::is_hop_by_hop_header(name.as_str(), &[])
                    };
                    if !is_hop {
                        response.headers_mut().append(name.clone(), value.clone());
                    }
                }

                // Errors are also recorded in the sender and terminate the
                // downstream.
                let _ = sender.send(response);
            }),
        );
    }

    let ParsedPolicyTarget {
        scheme: upstream_scheme,
        host: upstream_host,
        port: upstream_port,
    } = parse_policy_target(normalized);
    let mut auth_buf = agent_sandbox_core::StackBuf::<260>::new();
    let upstream_authority = format_policy_authority(&upstream_host, upstream_port, &mut auth_buf);

    // The origin the HTTP/1.0 and h2c lists are keyed by: scheme and
    // authority of the URL parsed above, without a trailing-dot host.
    if matches!(&upstream_host, agent_sandbox_core::HttpHost::Dns(name) if name.ends_with('.')) {
        return Err(BoxError::from(format!(
            "upstream origin must not use a trailing dot: {upstream_authority:?}"
        )));
    }

    let scheme_str = upstream_scheme.as_str();
    let displayed_url = std::cell::LazyCell::new(|| normalized.url.to_string());
    let websocket_http11 = websocket
        && state.settings.websocket_http11_urls.iter().any(|pattern| {
            if pattern.has_pattern() {
                pattern.matches_with_display(&normalized.url, &displayed_url)
            } else {
                pattern.covers(&normalized.url)
            }
        });

    let mut uri = String::with_capacity(
        scheme_str.len() + 3 + upstream_authority.len() + semantic_request.forwarding_target_len(),
    );
    uri.push_str(scheme_str);
    uri.push_str("://");
    uri.push_str(upstream_authority);
    semantic_request.write_forwarding_target(&mut uri);
    let original_uri = std::mem::replace(request.uri_mut(), Uri::try_from(uri)?);

    let dial = if state.tls || matches!(state.policy, crate::policy::HttpPolicy::Remote(_)) {
        state.destination
    } else {
        let ip = plain_http_dial_ip(
            &upstream_host,
            upstream_port,
            state.destination.ip(),
            state.claim.owner_cgroup.as_ref(),
        )
        .await?;
        std::net::SocketAddr::new(ip, upstream_port)
    };

    request.extensions().insert(claimed_connector_target(dial));

    let requested_http10 = downstream_version == Version::HTTP_10
        || origin_list_contains(
            &state.settings.http10_upstream_origins,
            scheme_str,
            upstream_authority,
        );

    let websocket_version = websocket.then_some(
        if websocket_http11 || downstream_version <= Version::HTTP_11 {
            Version::HTTP_11
        } else {
            Version::HTTP_2
        },
    );
    let h2c = !websocket
        && origin_list_contains(
            &state.settings.h2c_upstream_origins,
            scheme_str,
            upstream_authority,
        );
    let upstream_version = if h2c {
        Some(Version::HTTP_2)
    } else {
        select_upstream_version(requested_http10, scheme_str == "https", websocket_version)
    };

    if request
        .headers()
        .get("host")
        .map(rama_http::HeaderValue::as_bytes)
        != Some(upstream_authority.as_bytes())
    {
        request
            .headers_mut()
            .insert("host", upstream_authority.parse()?);
    }

    // An HTTPS origin that negotiates no ALPN must fall back to HTTP/1.1
    // instead of attempting an HTTP/2 handshake that can never complete. An
    // explicit target version still wins over this fallback.
    request
        .extensions()
        .insert(FallbackHttpVersion(Version::HTTP_11));

    if let Some(version) = upstream_version {
        request.extensions().insert(TargetHttpVersion(version));
    }

    if upstream_version == Some(Version::HTTP_10) {
        request.headers_mut().remove("transfer-encoding");
        request.headers_mut().remove("trailer");
    }

    let selected_version = request
        .extensions()
        .get_ref::<TargetHttpVersion>()
        .map(|target| target.0);

    let can_retry = h2c || selected_version.is_none_or(|version| version == Version::HTTP_2);
    let response = if can_retry && request.body().is_end_stream() {
        let can_fallback_h1 =
            !h2c && selected_version.is_none_or(|version| version == Version::HTTP_2);
        *request.body_mut() = Body::empty();
        let EstablishedClientConnection { conn, input } =
            match state.settings.upstream_clients.connect_raw(&request).await {
                Ok(raw) => raw,
                Err(error) if is_protocol_negotiation_failure(&error) && can_fallback_h1 => {
                    request
                        .extensions()
                        .insert(TargetHttpVersion(Version::HTTP_11));
                    state
                        .settings
                        .upstream_clients
                        .connect_raw(&request)
                        .await?
                }
                Err(error) => return Err(error),
            };
        let (mut parts, body) = request.into_parts();
        parts.extensions = input.extensions;
        let connection = EstablishedClientConnection {
            conn,
            input: Request::from_parts(parts, body),
        };
        let h2_without_alpn = connection_h2_without_alpn(&connection);
        let retry_request = (can_fallback_h1
            && (target_version(&connection) == Version::HTTP_2 || h2_without_alpn))
            .then(|| request_head_clone(&connection.input, Version::HTTP_11, Body::empty()));
        match state
            .settings
            .upstream_clients
            .send_with_recovery(connection, None, retry_request.as_ref())
            .await
        {
            Ok(response) => response,
            Err(error)
                if (is_h2_protocol_negotiation_failure(error.as_ref(), h2_without_alpn)
                    || (h2_without_alpn && is_no_alpn_h2_cancellation(error.as_ref())))
                    && let Some(retry) = retry_request =>
            {
                send_connection(state.settings.upstream_clients.connect(retry).await?).await?
            }
            Err(error) => return Err(error),
        }
    } else if can_retry {
        let source = std::mem::replace(request.body_mut(), Body::empty());
        let replay_state = Arc::new(ReplayBodyState::new(source));
        let can_fallback_h1 =
            !h2c && selected_version.is_none_or(|version| version == Version::HTTP_2);
        request = request.map(|_| Body::new(ReplayBody::new(replay_state.clone())));
        let EstablishedClientConnection { conn, input } =
            match state.settings.upstream_clients.connect_raw(&request).await {
                Ok(raw) => raw,
                Err(error)
                    if replay_state.can_replay()
                        && is_protocol_negotiation_failure(&error)
                        && can_fallback_h1 =>
                {
                    request
                        .extensions()
                        .insert(TargetHttpVersion(Version::HTTP_11));
                    state
                        .settings
                        .upstream_clients
                        .connect_raw(&request)
                        .await?
                }
                Err(error) => return Err(error),
            };
        let (mut parts, body) = request.into_parts();
        parts.extensions = input.extensions;
        let connection = EstablishedClientConnection {
            conn,
            input: Request::from_parts(parts, body),
        };
        let h2_without_alpn = connection_h2_without_alpn(&connection);
        let retry_request = (can_fallback_h1
            && (target_version(&connection) == Version::HTTP_2 || h2_without_alpn))
            .then(|| {
                request_head_clone(
                    &connection.input,
                    Version::HTTP_11,
                    Body::new(ReplayBody::new(replay_state.clone())),
                )
            });
        match state
            .settings
            .upstream_clients
            .send_with_recovery(connection, Some(&replay_state), retry_request.as_ref())
            .await
        {
            Ok(response) => response,
            Err(error)
                if replay_state.can_replay()
                    && (is_h2_protocol_negotiation_failure(error.as_ref(), h2_without_alpn)
                        || (h2_without_alpn && is_no_alpn_h2_cancellation(error.as_ref())))
                    && let Some(retry) = retry_request =>
            {
                send_connection(state.settings.upstream_clients.connect(retry).await?).await?
            }
            Err(error) => return Err(error),
        }
    } else {
        let connection = state.settings.upstream_clients.connect(request).await?;
        send_connection(connection).await?
    };
    Ok(UpstreamSendResult {
        response,
        authority: normalized.url.authority.clone(),
        original_uri,
    })
}
