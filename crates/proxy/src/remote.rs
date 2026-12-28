//! In-process SSH transport for the HTTP/1.x, HTTP/2, HTTP/3, and raw TCP
//! proxy backends.
//!
//! Only the remote host broker owns the SSH channel. Proxied flows move over
//! in-memory duplex streams and bounded datagram channels without ephemeral
//! loopback sockets or per-connection subprocesses.

use std::{
    fmt,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    task::{Context, Poll},
};

use agent_sandbox_core::{
    AttributionToken, FlowProtocol, HttpRequest, HttpScheme, NormalizedPolicyHost,
    ProxyConnectionId,
};
use bytes::Bytes;
use rama_core::{
    error::{BoxError, BoxErrorExt},
    extensions::{Extensions, ExtensionsRef},
};
use rustls::pki_types::pem::PemObject;
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf},
    sync::{Notify, futures::OwnedNotified, mpsc},
};

use crate::{
    cert::CertificateIssuer,
    policy::{ActiveChecks, FlowClaim, HttpCheck, PolicyError, flow_key},
    tcp_backend::new_active_checks,
};

/// Default in-memory buffer capacity for each tunneled TCP stream half.
pub const TUNNEL_STREAM_BUFFER_BYTES: usize = 256 * 1024;

/// Maximum queued UDP datagrams per direction on an in-memory QUIC tunnel.
pub const TUNNEL_UDP_QUEUE_LEN: usize = 256;

/// Policy review request raised by the proxy for a remote flow.
#[derive(Debug, Clone)]
pub enum RemoteReview {
    /// Non-HTTP raw TCP stream after protocol peek.
    RawTcp,
    /// Decoded HTTP/1.x, HTTP/2, or HTTP/3 request, shared with the proxy.
    Http(Arc<HttpRequest>),
}

/// In-memory bidirectional byte stream carrying one tunneled TCP stream inside
/// the broker process.
#[derive(Debug)]
pub struct TunnelStream {
    inner: DuplexStream,
    extensions: Extensions,
}

impl TunnelStream {
    /// Wrap a `tokio::io::DuplexStream` for use as a Rama transport stream.
    #[must_use]
    pub fn new(inner: DuplexStream) -> Self {
        Self {
            inner,
            extensions: Extensions::new(),
        }
    }
}

impl ExtensionsRef for TunnelStream {
    fn extensions(&self) -> &Extensions {
        &self.extensions
    }
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Connected halves of an in-memory TCP tunnel stream.
pub struct TunnelStreamPair {
    /// Proxy-facing stream.
    pub proxy: TunnelStream,
    /// Broker-facing stream bridged to the SSH transport.
    pub broker: DuplexStream,
}

/// Create a paired in-memory stream for bridging one tunneled TCP flow.
#[must_use]
pub fn tunnel_stream_pair(buffer_bytes: usize) -> TunnelStreamPair {
    let (proxy, broker) = tokio::io::duplex(buffer_bytes);
    TunnelStreamPair {
        proxy: TunnelStream::new(proxy),
        broker,
    }
}

/// In-memory `quinn::AsyncUdpSocket` backed by bounded `mpsc` channels so
/// remote QUIC / HTTP/3 traffic never touches loopback UDP sockets.
pub struct InMemoryUdpSocket {
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
    outbound_tx: mpsc::Sender<Bytes>,
    outbound_slab: Mutex<bytes::BytesMut>,
    inbound_rx: Mutex<mpsc::Receiver<Bytes>>,
    write_ready: Arc<Notify>,
}

impl fmt::Debug for InMemoryUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryUdpSocket")
            .field("local_addr", &self.local_addr)
            .field("peer_addr", &self.peer_addr)
            .finish_non_exhaustive()
    }
}

struct InMemoryUdpPoller {
    outbound_tx: mpsc::Sender<Bytes>,
    write_ready: Arc<Notify>,
    /// Wait for the broker to take datagrams off a full queue.
    drained: Option<Pin<Box<OwnedNotified>>>,
}

impl fmt::Debug for InMemoryUdpPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryUdpPoller").finish_non_exhaustive()
    }
}

impl quinn::UdpPoller for InMemoryUdpPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            let drained = this.drained.get_or_insert_with(|| {
                let mut drained = Box::pin(Arc::clone(&this.write_ready).notified_owned());
                // Registered before the queue is inspected, so a drain that
                // follows wakes it.
                drained.as_mut().enable();
                drained
            });
            // A closed queue is writable: `try_send` reports the closure.
            if this.outbound_tx.capacity() > 0 || this.outbound_tx.is_closed() {
                return Poll::Ready(Ok(()));
            }
            std::task::ready!(drained.as_mut().poll(cx));
            this.drained = None;
        }
    }
}

impl quinn::AsyncUdpSocket for InMemoryUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(InMemoryUdpPoller {
            outbound_tx: self.outbound_tx.clone(),
            write_ready: Arc::clone(&self.write_ready),
            drained: None,
        })
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        let len = transmit.contents.len();
        let bytes = {
            let mut slab = self
                .outbound_slab
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if slab.capacity() < len {
                slab.reserve(len.max(64 * 1024));
            }
            slab.extend_from_slice(transmit.contents);
            slab.split_to(len).freeze()
        };
        match self.outbound_tx.try_send(bytes) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                Err(io::Error::from(io::ErrorKind::WouldBlock))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "tunnel closed"))
            }
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        metas: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let Some(buffer) = bufs.first_mut() else {
            return Poll::Ready(Ok(0));
        };
        let Some(meta) = metas.first_mut() else {
            return Poll::Ready(Err(io::Error::other(
                "quinn supplied no receive metadata slot",
            )));
        };

        let mut rx = self
            .inbound_rx
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match rx.poll_recv(cx) {
            Poll::Ready(Some(datagram)) => {
                let len = datagram.len().min(buffer.len());
                buffer[..len].copy_from_slice(&datagram[..len]);
                meta.addr = self.peer_addr;
                meta.len = len;
                meta.stride = len;
                meta.ecn = None;
                meta.dst_ip = Some(self.local_addr.ip());
                Poll::Ready(Ok(1))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "remote QUIC tunnel closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

/// Paired endpoints of an in-memory UDP tunnel channel.
pub struct UdpTunnelPair {
    /// Proxy-facing `AsyncUdpSocket` passed to `quinn`.
    pub socket: InMemoryUdpSocket,
    /// Broker sends datagrams received from the remote host here.
    pub inbound_tx: mpsc::Sender<Bytes>,
    /// Broker reads datagrams produced by `quinn` here and forwards them over
    /// SSH.
    pub outbound_rx: mpsc::Receiver<Bytes>,
    /// The broker calls `notify_waiters` after taking a datagram off
    /// `outbound_rx`, and after dropping it, to wake `quinn`.
    pub write_ready: Arc<Notify>,
}

/// Create a paired in-memory UDP channel for a remote QUIC flow.
#[must_use]
pub fn udp_tunnel_pair(local_addr: SocketAddr, peer_addr: SocketAddr) -> UdpTunnelPair {
    let (inbound_tx, inbound_rx) = mpsc::channel(TUNNEL_UDP_QUEUE_LEN);
    let (outbound_tx, outbound_rx) = mpsc::channel(TUNNEL_UDP_QUEUE_LEN);
    let write_ready = Arc::new(Notify::new());
    UdpTunnelPair {
        socket: InMemoryUdpSocket {
            local_addr,
            peer_addr,
            outbound_tx,
            outbound_slab: Mutex::new(bytes::BytesMut::with_capacity(64 * 1024)),
            inbound_rx: Mutex::new(inbound_rx),
            write_ready: Arc::clone(&write_ready),
        },
        inbound_tx,
        outbound_rx,
        write_ready,
    }
}

/// Broker callbacks for one intercepted remote flow.
pub trait RemoteFlowHandler: Send + Sync + 'static {
    /// Evaluate a raw TCP or HTTP request against policyd. Dropping the
    /// returned future cancels any pending review.
    fn review<'a>(
        &'a self,
        review: RemoteReview,
    ) -> Pin<Box<dyn Future<Output = Result<bool, BoxError>> + Send + 'a>>;

    /// Open a tunneled upstream TCP stream to the flow's pinned destination on
    /// the remote host.
    fn open_upstream_tcp<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<TunnelStream, BoxError>> + Send + 'a>>;

    /// Open the tunneled upstream UDP channel to the flow's pinned destination
    /// on the remote host.
    ///
    /// # Errors
    /// Returns an error if the broker cannot allocate an upstream UDP stream.
    fn open_upstream_udp(&self) -> Result<InMemoryUdpSocket, BoxError>;
}

/// Shared per-SSH-session proxy state reused across all flows in the session.
pub struct RemoteSessionContext {
    /// Ephemeral session CA issuer with cached leaf certificates.
    pub issuer: CertificateIssuer,
    /// Shared downstream TLS configuration template for remote TCP flows.
    pub tcp_tls: Arc<rustls::ServerConfig>,
    /// Pre-parsed upstream CA root store (loaded once per broker process).
    pub roots: Arc<rustls::RootCertStore>,
    /// Synthetic freeze key registered with
    /// [`crate::freeze::set_remote_frozen`].
    pub freeze_key: Arc<Path>,
    /// Shutdown signal fired when the SSH session ends.
    pub shutdown: Arc<Notify>,
    /// Bounded concurrent policy check permits shared across flows.
    pub active_checks: ActiveChecks,
}

impl RemoteSessionContext {
    /// Create a shared proxy context for one remote SSH session.
    ///
    /// # Panics
    /// Panics if the default ring TLS server configuration cannot be built.
    #[must_use]
    pub fn new(
        issuer: CertificateIssuer,
        roots: Arc<rustls::RootCertStore>,
        freeze_key: Arc<Path>,
    ) -> Self {
        let tcp_tls = Arc::new(
            crate::tcp_backend::build_tcp_tls_config(
                issuer.clone(),
                None,
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            )
            .expect("building remote TCP TLS config with ring provider"),
        );
        Self {
            issuer,
            tcp_tls,
            roots,
            freeze_key,
            shutdown: Arc::new(Notify::new()),
            active_checks: new_active_checks(),
        }
    }
}

/// Load a PEM CA bundle into a shared [`rustls::RootCertStore`] once at broker
/// startup.
///
/// # Errors
/// Returns an error if the file cannot be read, parsed, or holds no valid
/// certificates.
pub fn load_root_cert_store(ca_file: &Path) -> Result<Arc<rustls::RootCertStore>, BoxError> {
    let pem = std::fs::read(ca_file)?;
    let certificates =
        rustls::pki_types::CertificateDer::pem_slice_iter(&pem).collect::<Result<Vec<_>, _>>()?;
    if certificates.is_empty() {
        return Err(io::Error::other("upstream CA bundle contains no certificates").into());
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(certificates);
    Ok(Arc::new(roots))
}

/// Handle to one remote flow inside the in-process proxy backends.
#[derive(Clone)]
pub struct Flow {
    /// Pinned destination address on the remote host.
    pub destination: SocketAddr,
    pub(crate) secure: bool,
    pub(crate) freeze_key: Arc<Path>,
    handler: Arc<dyn RemoteFlowHandler>,
}

impl Flow {
    /// Create a new remote flow handle bound to `destination` and `handler`.
    #[must_use]
    pub fn new(
        destination: SocketAddr,
        secure: bool,
        freeze_key: Arc<Path>,
        handler: Arc<dyn RemoteFlowHandler>,
    ) -> Self {
        Self {
            destination,
            secure,
            freeze_key,
            handler,
        }
    }

    pub(crate) fn claim(&self, protocol: FlowProtocol) -> Result<FlowClaim, PolicyError> {
        let synthetic_source = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1);
        Ok(FlowClaim {
            attribution_token: AttributionToken::new(),
            connection_id: ProxyConnectionId::new(),
            flow: flow_key(protocol, synthetic_source, self.destination)?,
            policy_host: NormalizedPolicyHost::parse(&self.destination.ip().to_string())
                .map_err(|msg| PolicyError::Rpc(std::borrow::Cow::Owned(msg)))?,
            owner_cgroup: Some(Arc::clone(&self.freeze_key)),
        })
    }

    pub(crate) async fn review_raw_tcp(&self) -> Result<bool, BoxError> {
        self.handler.review(RemoteReview::RawTcp).await
    }

    pub(crate) async fn check(
        &self,
        request: HttpRequest,
        checks: &ActiveChecks,
        shutdown: &Notify,
    ) -> Result<HttpCheck, BoxError> {
        let port_ok = request.url.authority.port_number() == self.destination.port()
            && request.url.authority.port_number() != 53;
        let scheme_ok = (request.url.scheme == HttpScheme::Https) == self.secure;
        let request = Arc::new(request);
        let allowed = if port_ok && scheme_ok && request.session.is_none() {
            let permit = checks
                .acquire(Some(&self.freeze_key), shutdown)
                .await
                .map_err(BoxError::from)?;
            let result = tokio::select! {
                () = shutdown.notified() => {
                    Err(BoxError::from_static_str("remote session shutting down"))
                }
                res = self.handler.review(RemoteReview::Http(Arc::clone(&request))) => res,
            };
            drop(permit);
            result?
        } else {
            false
        };
        Ok(HttpCheck {
            allowed,
            request: Some(request),
        })
    }

    pub(crate) async fn open_upstream_tcp(&self) -> Result<TunnelStream, BoxError> {
        self.handler.open_upstream_tcp().await
    }

    pub(crate) fn open_upstream_udp(&self) -> Result<InMemoryUdpSocket, BoxError> {
        self.handler.open_upstream_udp()
    }
}

/// Serve one tunneled remote TCP connection (HTTP/1.x, HTTP/2, TLS MITM, or
/// approved raw TCP passthrough) directly in-process.
///
/// # Errors
/// Returns an error if protocol handling or upstream transport fails.
pub async fn serve_tcp(
    stream: TunnelStream,
    flow: Flow,
    session: Arc<RemoteSessionContext>,
    http_only: bool,
) -> Result<(), BoxError> {
    crate::tcp_backend::serve_remote(stream, flow, session, http_only).await
}

/// Serve one tunneled remote QUIC / HTTP/3 connection directly in-process.
///
/// # Errors
/// Returns an error if the QUIC endpoint or HTTP/3 association fails.
pub async fn serve_http3(
    downstream: InMemoryUdpSocket,
    flow: Flow,
    session: Arc<RemoteSessionContext>,
) -> Result<(), BoxError> {
    crate::http3::serve_remote(downstream, flow, session).await
}
