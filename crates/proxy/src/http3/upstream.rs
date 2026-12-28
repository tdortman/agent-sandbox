//! Upstream HTTP/3 client connections for the proxy's QUIC backend.
//!
//! Upstream associations are separate from the downstream associations the
//! proxy terminates. They are pooled by origin authority, transport address,
//! and policy context, then closed when the peer goes away or the idle timeout
//! expires, so ownership of an upstream association is released after its
//! exchange completes.
//!
//! Each origin's TLS configuration carries the verified upstream ECH
//! configuration when its DNS zone advertises one; origins without ECH keep
//! ordinary TLS, where the SNI and certificate identity still bind to the
//! policy target. An unverifiable advertised configuration fails closed.

use std::{
    borrow::Cow,
    collections::HashMap,
    future::poll_fn,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{Arc, Weak},
    task::{Context, Poll},
    time::Duration,
};

use agent_sandbox_core::AttributionToken;
use bytes::Bytes;
use h3::{
    ConnectionState,
    client::SendRequest,
    quic::{OpenStreams as _, SendStream as _},
};

use super::{BoxError, UpstreamEch, session::SessionProtocol};

fn err_ctx(label: &str, error: impl std::fmt::Display) -> BoxError {
    BoxError::from(format!("{label}: {error}"))
}

pub(crate) enum IncomingWebTransportStream {
    Bidi(Box<h3_webtransport::stream::BidiStream<h3_quinn::BidiStream<Bytes>, Bytes>>),
    Uni(h3_webtransport::stream::RecvStream<h3_quinn::RecvStream, Bytes>),
}

pub(crate) type IncomingWebTransportReceiver =
    tokio::sync::mpsc::Receiver<IncomingWebTransportStream>;

type IncomingWebTransportSender = tokio::sync::mpsc::Sender<IncomingWebTransportStream>;

/// Incoming stream routes of the WebTransport sessions on one upstream
/// connection.
type IncomingSessions =
    Arc<tokio::sync::Mutex<HashMap<h3::webtransport::SessionId, IncomingWebTransportSender>>>;

/// Pool identity for one upstream HTTP/3 connection. Lookups borrow the
/// request's origin; only stored keys own their strings.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct UpstreamPoolKey<'a> {
    scheme: Cow<'a, str>,
    authority: Cow<'a, str>,
    security_context: AttributionToken,
    address: SocketAddr,
}

impl UpstreamPoolKey<'_> {
    fn into_owned(self) -> UpstreamPoolKey<'static> {
        UpstreamPoolKey {
            scheme: Cow::Owned(self.scheme.into_owned()),
            authority: Cow::Owned(self.authority.into_owned()),
            security_context: self.security_context,
            address: self.address,
        }
    }
}

/// Live pooled connections.
type ConnectionPool = HashMap<Arc<UpstreamPoolKey<'static>>, Weak<UpstreamConnection>>;

/// Outcome of one dial, as every request that waited for it sees it.
type DialResult = Result<Arc<UpstreamConnection>, Arc<str>>;

/// The one dial in progress for each pool key.
type InflightDials = HashMap<Arc<UpstreamPoolKey<'static>>, Arc<tokio::sync::OnceCell<DialResult>>>;

/// One request's share of the dial in progress for a pool key. The entry
/// leaves the table when the dial finishes or its last request is dropped.
struct DialShare<'a> {
    inflight: &'a std::sync::Mutex<InflightDials>,
    pool_key: &'a UpstreamPoolKey<'static>,
    /// `Some` until the share is dropped.
    dial: Option<Arc<tokio::sync::OnceCell<DialResult>>>,
}

impl Drop for DialShare<'_> {
    fn drop(&mut self) {
        // Shares are only cloned under this lock, so the count is exact.
        let mut inflight = self
            .inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(dial) = self.dial.take() else {
            return;
        };
        let ours = inflight
            .get(self.pool_key)
            .is_some_and(|entry| Arc::ptr_eq(entry, &dial));

        // Two holders are this share and the table.
        if ours && (dial.initialized() || Arc::strong_count(&dial) == 2) {
            inflight.remove(self.pool_key);
        }
    }
}

/// Pool of upstream HTTP/3 connections keyed by origin and policy context.
pub struct UpstreamPool {
    endpoint: quinn::Endpoint,
    tunnel: Option<SocketAddr>,
    connections: Arc<std::sync::Mutex<ConnectionPool>>,
    inflight: Arc<std::sync::Mutex<InflightDials>>,
    tls: UpstreamTls,
    ech: UpstreamEch,
    handshake_timeout: Duration,
}

/// Shared upstream TLS material: the crypto provider and the verified roots.
/// The per-origin ECH configuration cache lives in [`UpstreamEch`].
struct UpstreamTls {
    provider: Arc<rustls::crypto::CryptoProvider>,
    roots: Arc<rustls::RootCertStore>,
    identities: Arc<crate::upstream_tls::UpstreamClientIdentities>,
    transport: Arc<quinn::TransportConfig>,
    default_client_config: std::sync::OnceLock<quinn::ClientConfig>,
}

impl UpstreamPool {
    fn from_endpoint(
        endpoint: quinn::Endpoint,
        tunnel: Option<SocketAddr>,
        roots: Arc<rustls::RootCertStore>,
        identities: Arc<crate::upstream_tls::UpstreamClientIdentities>,
        test_ech_dns: Option<SocketAddr>,
        handshake_timeout: Duration,
    ) -> Self {
        let mut transport = quinn::TransportConfig::default();
        if let Ok(timeout) = Duration::from_secs(10).max(handshake_timeout).try_into() {
            transport.max_idle_timeout(Some(timeout));
        }
        Self {
            endpoint,
            tunnel,
            connections: Arc::new(std::sync::Mutex::new(HashMap::new())),
            inflight: Arc::new(std::sync::Mutex::new(HashMap::new())),
            tls: UpstreamTls {
                provider: Arc::new(rustls::crypto::ring::default_provider()),
                roots,
                identities,
                transport: Arc::new(transport),
                default_client_config: std::sync::OnceLock::new(),
            },
            ech: UpstreamEch::new(test_ech_dns),
            handshake_timeout,
        }
    }

    /// Create the upstream client endpoint.
    ///
    /// # Errors
    ///
    /// Returns an error when the client endpoint or its TLS configuration
    /// cannot be built.
    pub fn new(
        ca_file: &Path,
        test_ech_dns: Option<SocketAddr>,
        handshake_timeout: Duration,
        identities: Arc<crate::upstream_tls::UpstreamClientIdentities>,
    ) -> Result<Self, BoxError> {
        if handshake_timeout.is_zero() {
            return Err(
                std::io::Error::other("upstream QUIC handshake timeout must be positive").into(),
            );
        }
        let roots = crate::remote::load_root_cert_store(ca_file)?;
        let socket = std::net::UdpSocket::bind((IpAddr::from([0, 0, 0, 0, 0, 0, 0, 0]), 0))?;
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            socket,
            quic_runtime()?,
        )
        .map_err(BoxError::from)?;
        Ok(Self::from_endpoint(
            endpoint,
            None,
            roots,
            identities,
            test_ech_dns,
            handshake_timeout,
        ))
    }

    pub(super) fn over_abstract_tunnel(
        roots: Arc<rustls::RootCertStore>,
        socket: Arc<dyn quinn::AsyncUdpSocket>,
        peer: SocketAddr,
    ) -> Result<Self, BoxError> {
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            socket,
            quic_runtime()?,
        )
        .map_err(BoxError::from)?;
        Ok(Self::from_endpoint(
            endpoint,
            Some(peer),
            roots,
            Arc::default(),
            None,
            Duration::from_secs(30),
        ))
    }

    /// Get a live upstream connection for an origin authority at a known
    /// transport address, or establish one.
    ///
    /// The address supplies routing only. The authority still supplies the
    /// TLS server name and HTTP origin identity.
    ///
    /// # Errors
    ///
    /// Returns an error when the advertised ECH configuration is unverifiable
    /// or the QUIC and HTTP/3 handshakes fail.
    ///
    /// # Panics
    ///
    /// Panics when the pool lock is poisoned by a panicking task.
    pub async fn connect_to(
        self: &Arc<Self>,
        scheme: &str,
        authority: &str,
        address: SocketAddr,
        security_context: Option<&AttributionToken>,
    ) -> Result<Arc<UpstreamConnection>, BoxError> {
        let parts = split_authority(authority)?;
        let address = SocketAddr::new(address.ip(), parts.port);

        self.connect_address(scheme, authority, parts.host, address, security_context)
            .await
    }

    fn cached_connection(&self, pool_key: &UpstreamPoolKey<'_>) -> Option<Arc<UpstreamConnection>> {
        self.connections
            .lock()
            .expect("upstream pool lock")
            .get(pool_key)
            .and_then(Weak::upgrade)
    }

    async fn connect_address(
        &self,
        scheme: &str,
        authority: &str,
        host: &str,
        address: SocketAddr,
        security_context: Option<&AttributionToken>,
    ) -> Result<Arc<UpstreamConnection>, BoxError> {
        // A connection without a policy context serves one session and is never
        // pooled.
        let Some(security_context) = security_context else {
            return self.establish(scheme, host, authority, address, None).await;
        };
        let pool_key = UpstreamPoolKey {
            scheme: Cow::Borrowed(scheme),
            authority: Cow::Borrowed(authority),
            security_context: *security_context,
            address,
        };
        if let Some(connection) = self.cached_connection(&pool_key) {
            return Ok(connection);
        }

        // Shared by both tables and the watcher that evicts the connection.
        let pool_key = Arc::new(pool_key.into_owned());
        let share = DialShare {
            inflight: &self.inflight,
            pool_key: &pool_key,
            dial: Some(Arc::clone(
                self.inflight
                    .lock()
                    .expect("upstream inflight lock")
                    .entry(Arc::clone(&pool_key))
                    .or_default(),
            )),
        };
        let Some(dial) = &share.dial else {
            unreachable!("a share holds its dial until it is dropped");
        };

        dial.get_or_init(|| async {
            // A dial that finished since the lookup above left its connection.
            if let Some(connection) = self.cached_connection(&pool_key) {
                return Ok(connection);
            }

            let connection = self
                .establish(scheme, host, authority, address, Some(&pool_key))
                .await
                .map_err(|error| Arc::<str>::from(error.to_string()))?;

            self.connections
                .lock()
                .expect("upstream pool lock")
                .insert(Arc::clone(&pool_key), Arc::downgrade(&connection));

            Ok(connection)
        })
        .await
        .clone()
        .map_err(|error| BoxError::from(&*error))
    }

    async fn establish(
        &self,
        scheme: &str,
        host: &str,
        authority: &str,
        address: SocketAddr,
        pool_key: Option<&Arc<UpstreamPoolKey<'static>>>,
    ) -> Result<Arc<UpstreamConnection>, BoxError> {
        let client_config = self.client_config(scheme, host, authority).await?;
        let connecting =
            self.endpoint
                .connect_with(client_config, self.tunnel.unwrap_or(address), host)?;
        let connection = tokio::time::timeout(self.handshake_timeout, connecting)
            .await
            .map_err(|_| {
                BoxError::from(format!("upstream QUIC handshake timed out for {authority}"))
            })?
            .map_err(|e| {
                err_ctx(
                    &format!("upstream QUIC handshake failed for {authority}"),
                    e,
                )
            })?;

        let mut builder = h3::client::builder();
        builder
            .enable_extended_connect(true)
            .enable_datagram(true)
            .enable_webtransport(true);
        let (h3_connection, send_request) = builder
            .build(h3_quinn::Connection::new(connection.clone()))
            .await
            .map_err(|e| {
                err_ctx(
                    &format!("upstream HTTP/3 handshake failed for {authority}"),
                    e,
                )
            })?;

        let connection = Arc::new(UpstreamConnection {
            connection,
            send_request: tokio::sync::Mutex::new(send_request),
            incoming_sessions: Arc::default(),
        });

        let watcher = connection.clone();
        let pool = Arc::clone(&self.connections);
        let pool_key = pool_key.map(Arc::clone);
        tokio::spawn(async move {
            tokio::select! {
                _ = watcher.connection.closed() => {}
                () = drive_upstream(h3_connection, &watcher.incoming_sessions) => {}
            }
            watcher.incoming_sessions.lock().await.clear();
            if let Some(pool_key) = pool_key {
                pool.lock().expect("upstream pool lock").retain(|k, entry| {
                    k != &pool_key || entry.upgrade().is_some_and(|e| !Arc::ptr_eq(&e, &watcher))
                });
            }
        });
        Ok(connection)
    }

    /// Build the per-origin QUIC client configuration.
    ///
    /// A verified ECH configuration enables ECH for the handshake; a missing
    /// or unadvertised configuration keeps ordinary TLS. An unverifiable
    /// advertised configuration is an error, so the connection fails closed.
    async fn client_config(
        &self,
        scheme: &str,
        host: &str,
        authority: &str,
    ) -> Result<quinn::ClientConfig, BoxError> {
        // The workstation must not resolve the remote origin.
        let ech = if self.tunnel.is_some() {
            None
        } else {
            self.ech.config_for(host).await?
        };

        let resolver = if self.tls.identities.is_empty() {
            None
        } else if let Some(buf) =
            agent_sandbox_core::StackBuf::<280>::try_fmt(format_args!("{scheme}://{authority}"))
            && let Ok(origin) = buf.as_str()
        {
            self.tls.identities.resolver(origin)?
        } else {
            self.tls
                .identities
                .resolver(&format!("{scheme}://{authority}"))?
        };

        if ech.is_none() && resolver.is_none() {
            if let Some(cached) = self.tls.default_client_config.get() {
                return Ok(cached.clone());
            }
            let built = self.build_client_config(None, None)?;
            let _ = self.tls.default_client_config.set(built.clone());
            return Ok(built);
        }

        self.build_client_config(ech, resolver)
    }

    fn build_client_config(
        &self,
        ech: Option<Arc<rustls::client::EchConfig>>,
        resolver: Option<Arc<dyn rustls::client::ResolvesClientCert>>,
    ) -> Result<quinn::ClientConfig, BoxError> {
        // `with_ech` fixes TLS 1.3 as the only protocol version; the plain
        // path keeps the safe defaults instead.
        let builder = rustls::ClientConfig::builder_with_provider(self.tls.provider.clone());

        let builder = match ech {
            Some(config) => builder
                .with_ech(rustls::client::EchMode::Enable((*config).clone()))
                .map_err(BoxError::from)?,
            None => builder.with_safe_default_protocol_versions()?,
        };

        let mut tls = builder
            .with_root_certificates(self.tls.roots.clone())
            .with_no_client_auth();

        if let Some(resolver) = resolver {
            tls.client_auth_cert_resolver = resolver;
        }
        tls.enable_early_data = false;
        tls.alpn_protocols = vec![b"h3".to_vec()];

        let client_config =
            quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(BoxError::from)?;

        let mut client_config = quinn::ClientConfig::new(Arc::new(client_config));
        client_config.transport_config(Arc::clone(&self.tls.transport));
        Ok(client_config)
    }
}
/// One origin authority split into its host and port.
struct AuthorityParts<'a> {
    host: &'a str,
    port: u16,
}

/// Split one origin authority into its host and port.
///
/// # Errors
///
/// Returns an error when the authority has no parseable port.
fn split_authority(authority: &str) -> Result<AuthorityParts<'_>, BoxError> {
    let (host, port) = authority
        .rsplit_once(':')
        .ok_or_else(|| BoxError::from(format!("origin authority has no port: {authority}")))?;
    let port = port
        .parse::<u16>()
        .map_err(|_| BoxError::from(format!("origin authority has no port: {authority}")))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');

    Ok(AuthorityParts { host, port })
}

enum UpstreamEvent {
    Bidi(h3_quinn::BidiStream<Bytes>),

    Uni(
        h3::webtransport::SessionId,
        h3_webtransport::stream::RecvStream<h3_quinn::RecvStream, Bytes>,
    ),
}

fn pop_wt_uni(
    connection: &mut h3::client::Connection<h3_quinn::Connection, Bytes>,
) -> Option<UpstreamEvent> {
    let (session_id, stream) = connection
        .inner
        .accepted_streams_mut()
        .wt_uni_streams
        .pop()?;
    Some(UpstreamEvent::Uni(
        session_id,
        h3_webtransport::stream::RecvStream::new(stream),
    ))
}

fn poll_upstream_event(
    connection: &mut h3::client::Connection<h3_quinn::Connection, Bytes>,
    context: &mut Context<'_>,
) -> Poll<Result<UpstreamEvent, h3::error::ConnectionError>> {
    if let Some(event) = pop_wt_uni(connection) {
        return Poll::Ready(Ok(event));
    }

    match connection.poll_accept_bi(context) {
        Poll::Ready(Ok(stream)) => return Poll::Ready(Ok(UpstreamEvent::Bidi(stream))),
        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
        Poll::Pending => {}
    }

    match connection.poll_close(context) {
        Poll::Ready(error) => Poll::Ready(Err(error)),
        Poll::Pending => pop_wt_uni(connection).map_or(Poll::Pending, |e| Poll::Ready(Ok(e))),
    }
}

async fn drive_upstream(
    mut connection: h3::client::Connection<h3_quinn::Connection, Bytes>,
    sessions: &IncomingSessions,
) {
    loop {
        match poll_fn(|cx| poll_upstream_event(&mut connection, cx)).await {
            Ok(UpstreamEvent::Bidi(stream)) => {
                let sessions = Arc::clone(sessions);
                tokio::spawn(async move {
                    match h3_webtransport::stream::accept_bidi(stream).await {
                        Ok((sid, s)) => {
                            dispatch_incoming(
                                sid,
                                IncomingWebTransportStream::Bidi(Box::new(s)),
                                &sessions,
                            )
                            .await;
                        }
                        Err(e) => tracing::warn!("upstream WebTransport stream rejected: {e}"),
                    }
                });
            }
            Ok(UpstreamEvent::Uni(sid, s)) => {
                dispatch_incoming(sid, IncomingWebTransportStream::Uni(s), sessions).await;
            }
            Err(e) => {
                tracing::debug!("upstream HTTP/3 driver closed: {e}");
                return;
            }
        }
    }
}

async fn dispatch_incoming(
    session_id: h3::webtransport::SessionId,
    stream: IncomingWebTransportStream,
    sessions: &IncomingSessions,
) {
    let sender = sessions.lock().await.get(&session_id).cloned();
    if let Some(sender) = sender {
        match sender.send(stream).await {
            Ok(()) => return,
            Err(error) => {
                sessions.lock().await.remove(&session_id);
                return super::webtransport::reject_webtransport_stream(error.0);
            }
        }
    }
    super::webtransport::reject_webtransport_stream(stream);
}

/// One live upstream HTTP/3 association.
pub struct UpstreamConnection {
    connection: quinn::Connection,
    send_request: tokio::sync::Mutex<SendRequest<h3_quinn::OpenStreams, Bytes>>,

    incoming_sessions: IncomingSessions,
}

macro_rules! open_wt {
    ($self:expr, $session_id:expr, $open:ident, $header:expr, $stream_err:literal, $hdr_err:literal) => {{
        let h3 = h3_quinn::Connection::new($self.connection.clone());
        let mut opener = <h3_quinn::Connection as h3::quic::Connection<Bytes>>::opener(&h3);
        let mut stream = poll_fn(|context| opener.$open(context))
            .await
            .map_err(|error| BoxError::from(format!("{}: {error}", $stream_err)))?;
        stream
            .send_data($header)
            .map_err(|error| BoxError::from(format!("{}: {error}", $hdr_err)))?;
        poll_fn(|context| stream.poll_ready(context))
            .await
            .map_err(|error| BoxError::from(format!("{}: {error}", $hdr_err)))?;
        Ok(stream)
    }};
}

impl UpstreamConnection {
    /// Send one request over the upstream association.
    ///
    /// # Errors
    ///
    /// Returns an error when the association cannot open the request stream.
    pub async fn send_request(
        &self,
        request: http::Request<()>,
    ) -> Result<h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>, BoxError> {
        self.send_request
            .lock()
            .await
            .send_request(request)
            .await
            .map_err(|e| err_ctx("upstream request failed", e))
    }

    /// Require the peer settings for one approved session protocol.
    ///
    /// # Errors
    ///
    /// Returns an error when the peer does not advertise the required
    /// settings before the session timeout.
    pub async fn require_session_settings(
        &self,
        protocol: SessionProtocol,
    ) -> Result<(), BoxError> {
        for _ in 0..200 {
            let settings = {
                let send_request = self.send_request.lock().await;
                *send_request.settings()
            };

            if protocol.supported_by_capabilities(
                settings.enable_extended_connect(),
                settings.enable_datagram(),
                settings.enable_webtransport(),
            ) {
                return Ok(());
            }

            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        Err(BoxError::from(format!(
            "upstream HTTP/3 peer refused {} settings",
            protocol.name()
        )))
    }

    pub(crate) async fn register_webtransport_session(
        &self,
        session_id: h3::webtransport::SessionId,
    ) -> IncomingWebTransportReceiver {
        let (sender, receiver) = tokio::sync::mpsc::channel(64);

        self.incoming_sessions
            .lock()
            .await
            .insert(session_id, sender);

        receiver
    }

    pub(crate) async fn unregister_webtransport_session(
        &self,
        session_id: h3::webtransport::SessionId,
    ) {
        self.incoming_sessions.lock().await.remove(&session_id);
    }

    /// Open one upstream WebTransport bidirectional stream.
    ///
    /// # Errors
    ///
    /// Returns an error when the upstream association cannot open or
    /// initialise the stream.
    pub(crate) async fn open_webtransport_stream(
        &self,
        session_id: h3::webtransport::SessionId,
    ) -> Result<h3_quinn::BidiStream<Bytes>, BoxError> {
        open_wt!(
            self,
            session_id,
            poll_open_bidi,
            h3::stream::BidiStreamHeader::WebTransportBidi(session_id),
            "upstream WebTransport stream failed",
            "upstream WebTransport header failed"
        )
    }

    /// Open one upstream WebTransport unidirectional stream.
    ///
    /// # Errors
    ///
    /// Returns an error when the upstream association cannot open or
    /// initialise the stream.
    pub async fn open_webtransport_uni_stream(
        &self,
        session_id: h3::webtransport::SessionId,
    ) -> Result<h3_quinn::SendStream<Bytes>, BoxError> {
        open_wt!(
            self,
            session_id,
            poll_open_send,
            h3::stream::UniStreamHeader::WebTransportUni(session_id),
            "upstream WebTransport uni stream failed",
            "upstream WebTransport uni header failed"
        )
    }

    /// Send one raw QUIC datagram through this HTTP/3 association.
    ///
    /// # Errors
    ///
    /// Returns an error when QUIC rejects the datagram.
    pub fn send_datagram(&self, datagram: Bytes) -> Result<(), BoxError> {
        self.connection
            .send_datagram(datagram)
            .map_err(|e| err_ctx("upstream HTTP Datagram failed", e))
    }

    /// Receive one raw QUIC datagram from this HTTP/3 association.
    ///
    /// # Errors
    ///
    /// Returns an error when the association closes.
    pub async fn recv_datagram(&self) -> Result<Bytes, BoxError> {
        self.connection
            .read_datagram()
            .await
            .map_err(|e| err_ctx("upstream HTTP Datagram failed", e))
    }
}

fn quic_runtime() -> Result<Arc<dyn quinn::Runtime>, BoxError> {
    quinn::default_runtime()
        .ok_or_else(|| std::io::Error::other("no async runtime available").into())
}
