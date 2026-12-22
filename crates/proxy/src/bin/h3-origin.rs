//! Controllable HTTP/3 origin for the transparent proxy harness.
//!
//! The origin speaks HTTP/3 over QUIC and records one line per request,
//! connection event, and received UDP datagram to a log file. Harness tests
//! can observe upstream attempts without instrumenting the proxy.
//!
//! The `/stream` path sends one chunk, then waits until the gate file
//! exists before sending the rest. This gives deterministic streaming
//! tests a way to observe partial responses. The `/stop-reading` path sends
//! the same way, but stops reading the request before the gate opens.

use std::{
    fs::{File, OpenOptions},
    future::poll_fn,
    io::{self, IoSliceMut, Write},
    net::{IpAddr, SocketAddr, UdpSocket},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use agent_sandbox_proxy::http3::CapsuleDecoder;
use bytes::{Buf, Bytes};
use clap::Parser;
use h3::{error::Code, ext::Protocol, quic};
use h3_datagram::datagram_handler::HandleDatagramsExt;
use h3_webtransport::server::{AcceptedBi, WebTransportSession};
use http::{HeaderMap, HeaderValue, Response};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tokio::io::unix::AsyncFd;

type AnyError = Box<dyn std::error::Error + Send + Sync>;
type Result<T> = std::result::Result<T, AnyError>;
type OriginStream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
type Log = Arc<Mutex<File>>;

const MAX_INFORMATIONAL_RESPONSES: usize = 16;

#[derive(Debug)]
struct LoggedUdpSocket {
    inner: Arc<AsyncFd<UdpSocket>>,
    bound: SocketAddr,
    log: Log,
}

#[derive(Debug)]
struct LoggedUdpPoller(Arc<AsyncFd<UdpSocket>>);

impl quinn::UdpPoller for LoggedUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll_write_ready(cx).map(|r| r.map(|_| ()))
    }
}

impl quinn::AsyncUdpSocket for LoggedUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(LoggedUdpPoller(Arc::clone(&self.inner)))
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        self.inner
            .get_ref()
            .send_to(transmit.contents, transmit.destination)
            .map(|_| ())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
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
        loop {
            let mut guard = std::task::ready!(self.inner.poll_read_ready(cx))?;
            match self.inner.get_ref().recv_from(buffer) {
                Ok((len, addr)) => {
                    log_line(&self.log, &format!("datagram {len}"));
                    *meta = quinn::udp::RecvMeta {
                        addr,
                        len,
                        stride: len,
                        ecn: None,
                        dst_ip: None,
                    };
                    return Poll::Ready(Ok(1));
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => guard.clear_ready(),
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.bound)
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

#[derive(Debug, Parser)]
#[command(name = "h3-origin")]
struct Args {
    #[arg(long)]
    port: u16,
    #[arg(long)]
    certificate: PathBuf,
    #[arg(long)]
    private_key: PathBuf,
    #[arg(long, default_value = "127.0.0.1")]
    address: IpAddr,
    #[arg(long)]
    log: PathBuf,
    /// File holding the advertised `Alt-Svc` port; read on every response
    /// so the harness can advertise a port discovered after startup.
    #[arg(long)]
    alt_svc_file: Option<PathBuf>,
    #[arg(long)]
    gate: Option<PathBuf>,
    /// Omit extended CONNECT, WebTransport, and HTTP Datagram settings.
    #[arg(long)]
    reject_sessions: bool,
    /// Refuse extended CONNECT requests with a non-success response.
    #[arg(long)]
    refuse_sessions: bool,
    /// Close the first extended CONNECT before sending its response.
    #[arg(long)]
    drop_first_session: bool,
}

struct Origin {
    log: Log,
    gate: Option<PathBuf>,
    alt_svc_file: Option<PathBuf>,
    reject_sessions: bool,
    refuse_sessions: bool,
    drop_first_session: AtomicBool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let log = Arc::new(Mutex::new(
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(&args.log)?,
    ));
    let certs = CertificateDer::pem_file_iter(&args.certificate)?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(&args.private_key)?;
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(certs, key)?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls)?,
    ));
    let socket = UdpSocket::bind(SocketAddr::new(args.address, args.port))?;
    socket.set_nonblocking(true)?;
    let bound = socket.local_addr()?;
    // SAFETY: the `UdpSocket` owns its descriptor, open until the `AsyncFd` is
    // dropped.
    #[allow(unsafe_code, reason = "AsyncFd registration is unsafe")]
    let inner = Arc::new(unsafe { AsyncFd::register(socket) }?);
    let socket = Arc::new(LoggedUdpSocket {
        inner,
        bound,
        log: log.clone(),
    });
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(server_config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    log_line(&log, &format!("listening {}", endpoint.local_addr()?));
    let origin = Arc::new(Origin {
        log,
        gate: args.gate,
        alt_svc_file: args.alt_svc_file,
        reject_sessions: args.reject_sessions,
        refuse_sessions: args.refuse_sessions,
        drop_first_session: AtomicBool::new(args.drop_first_session),
    });

    while let Some(incoming) = endpoint.accept().await {
        let origin = origin.clone();
        log_line(
            &origin.log,
            &format!("incoming from {}", incoming.remote_address()),
        );
        tokio::spawn(async move {
            log_line(&origin.log, "conn-opened");
            if let Err(err) = serve_connection(incoming, &origin).await {
                log_line(&origin.log, &format!("conn-error {err}"));
            }
            log_line(&origin.log, "conn-closed");
        });
    }
    Ok(())
}

async fn serve_connection(incoming: quinn::Incoming, origin: &Origin) -> Result<()> {
    let connection = incoming.accept()?.await?;
    let mut builder = h3::server::builder();
    if !origin.reject_sessions {
        builder
            .enable_extended_connect(true)
            .enable_datagram(true)
            .enable_webtransport(true);
    }
    let mut h3 = builder.build(h3_quinn::Connection::new(connection)).await?;
    while let Some(resolver) = h3.accept().await? {
        let (request, mut stream) = resolver.resolve_request().await?;
        let path = request.uri().path().to_owned();
        log_line(&origin.log, &format!("request {} {path}", request.method()));
        if let Some(protocol) = request.extensions().get::<Protocol>().copied() {
            if origin.refuse_sessions {
                send_fixed(&mut stream, 403, b"", None, None).await?;
                continue;
            }
            if origin.drop_first_session.swap(false, Ordering::SeqCst) {
                log_line(&origin.log, "session-dropped");
                return Ok(());
            }
            match protocol {
                Protocol::CONNECT_UDP => {
                    serve_connect_udp(stream, &h3).await?;
                    continue;
                }
                Protocol::WEBSOCKET => {
                    stream
                        .send_response(Response::builder().status(200).body(())?)
                        .await?;
                    stream
                        .send_data(Bytes::from_static(b"websocket-response\n"))
                        .await?;
                    while stream.recv_data().await?.is_some() {}
                    stream.finish().await?;
                    continue;
                }
                Protocol::WEB_TRANSPORT => {
                    return serve_webtransport(request, stream, h3, &origin.log).await;
                }
                _ => {}
            }
        }
        serve_request(&path, &mut stream, origin).await?;
    }
    Ok(())
}

async fn serve_connect_udp(
    mut stream: OriginStream,
    h3: &h3::server::Connection<h3_quinn::Connection, Bytes>,
) -> Result<()> {
    let stream_id = stream.id();
    let mut reader = h3.get_datagram_reader();
    let mut sender = h3.get_datagram_sender(stream_id);
    stream
        .send_response(Response::builder().status(200).body(())?)
        .await?;
    tokio::select! {
        datagram = reader.read_datagram() => {
            let datagram = datagram?;
            if datagram.stream_id() != stream_id {
                return Err("invalid CONNECT-UDP datagram context".into());
            }
            let payload = datagram.into_payload();
            if payload.first() != Some(&0) {
                return Err("invalid CONNECT-UDP inner context".into());
            }
            sender.send_datagram(payload)?;
            while stream.recv_data().await?.is_some() {}
        }
        first = stream.recv_data() => {
            let Some(mut first) = first? else {
                return Err("CONNECT-UDP Capsule Protocol body is empty".into());
            };
            let mut capsules = first.copy_to_bytes(first.remaining()).to_vec();
            while let Some(mut chunk) = stream.recv_data().await? {
                capsules.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
            }
            let mut decoder = CapsuleDecoder::default();
            decoder.push(&capsules)?;
            decoder.finish()?;
            stream.send_data(capsules.into()).await?;
        }
    }
    stream.finish().await?;
    Ok(())
}

/// Read one WebTransport receive stream to its end.
async fn read_to_end<R: quic::RecvStream<Buf = Bytes>>(stream: &mut R) -> Result<Vec<u8>> {
    let mut received = Vec::new();
    while let Some(mut chunk) = poll_fn(|cx| stream.poll_data(cx)).await? {
        received.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    Ok(received)
}

/// Write `payload` to a WebTransport send stream and finish it.
async fn write_and_finish<S: quic::SendStream<Bytes> + quic::SendStreamUnframed<Bytes>>(
    stream: &mut S,
    payload: Vec<u8>,
) -> Result<()> {
    let mut payload = Bytes::from(payload);
    while payload.has_remaining() {
        poll_fn(|cx| stream.poll_send(cx, &mut payload)).await?;
    }
    poll_fn(|cx| stream.poll_finish(cx)).await?;
    Ok(())
}

async fn serve_webtransport(
    request: http::Request<()>,
    stream: OriginStream,
    h3: h3::server::Connection<h3_quinn::Connection, Bytes>,
    log: &Log,
) -> Result<()> {
    let response = Response::builder()
        .status(200)
        .header("x-origin-webtransport", "preserved")
        .body(())?;
    let session = WebTransportSession::accept_with_response(request, stream, h3, response).await?;
    log_line(log, "webtransport-session");
    let mut reader = session.datagram_reader();
    let mut sender = session.datagram_sender();
    let dg_log = log.clone();
    let dg_task = tokio::spawn(async move {
        while let Ok(datagram) = reader.read_datagram().await {
            let payload = datagram.into_payload();
            log_line(
                &dg_log,
                &format!(
                    "webtransport-datagram {}",
                    String::from_utf8_lossy(&payload)
                ),
            );
            if sender.send_datagram(payload).is_err() {
                break;
            }
        }
    });

    // Accepting both stream kinds from one task keeps every wake-up with
    // the task that polls the shared connection.
    let result: Result<()> = async {
        loop {
            tokio::select! {
                bidi = session.accept_bi() => {
                    let Some(resolver) = bidi? else { return Ok(()) };
                    match resolver.resolve().await? {
                        AcceptedBi::BidiStream(sid, mut s) => {
                            if sid != session.session_id() {
                                return Err("invalid WebTransport session identifier".into());
                            }
                            let received = read_to_end(&mut s).await?;
                            log_line(log, &format!("webtransport-bidi {}", String::from_utf8_lossy(&received)));
                            let mut echo = b"webtransport-response\n".to_vec();
                            echo.extend_from_slice(&received);
                            write_and_finish(&mut s, echo).await?;
                        }
                        AcceptedBi::Request(_, mut s) => {
                            s.stop_sending(Code::H3_REQUEST_REJECTED);
                            s.stop_stream(Code::H3_REQUEST_REJECTED);
                        }
                    }
                }
                uni = session.accept_uni() => {
                    let Some((sid, mut incoming)) = uni? else { return Ok(()) };
                    let received = read_to_end(&mut incoming).await?;
                    log_line(log, &format!("webtransport-uni {}", String::from_utf8_lossy(&received)));
                    let mut echo = b"uni-echo:".to_vec();
                    echo.extend_from_slice(&received);
                    let mut outgoing = session.open_uni(sid).await?;
                    write_and_finish(&mut outgoing, echo).await?;
                }
            }
        }
    }
    .await;
    dg_task.abort();
    let _ = dg_task.await;
    result
}

async fn send_fixed(
    stream: &mut OriginStream,
    status: u16,
    body: &'static [u8],
    alt_svc: Option<String>,
    trailers: Option<HeaderMap>,
) -> Result<()> {
    let mut builder = Response::builder()
        .status(status)
        .header("content-length", body.len().to_string());
    if let Some(alt_svc) = alt_svc {
        builder = builder.header("alt-svc", alt_svc);
    }
    stream.send_response(builder.body(())?).await?;
    stream.send_data(Bytes::from_static(body)).await?;
    if let Some(trailers) = trailers {
        stream.send_trailers(trailers).await?;
    }
    stream.finish().await?;
    Ok(())
}

async fn serve_request(path: &str, stream: &mut OriginStream, origin: &Origin) -> Result<()> {
    if let Some((count, link)) = match path {
        "/informational" => Some((1, true)),
        "/informational-overflow" => Some((MAX_INFORMATIONAL_RESPONSES + 1, false)),
        _ => None,
    } {
        for _ in 0..count {
            let mut b = Response::builder().status(103);
            if link {
                b = b.header("link", "</style.css>; rel=preload");
            }
            stream.send_response(b.body(())?).await?;
        }
    }

    let alt_svc = match path {
        "/alt-svc-clear" => Some("clear".to_owned()),
        "/alt-svc-filtered" => Some("h3=\":59999\"".to_owned()),
        _ => origin.alt_svc_file.as_deref().and_then(read_alt_svc),
    };

    match path {
        "/expect" | "/request-trailers" => {
            let early = path == "/expect"
                && matches!(
                    tokio::time::timeout(Duration::from_millis(250), stream.recv_data()).await,
                    Ok(Ok(Some(_)))
                );
            if path == "/expect" {
                stream
                    .send_response(Response::builder().status(100).body(())?)
                    .await?;
            }
            let mut body = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await? {
                body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
            }
            let trailers = stream.recv_trailers().await?.unwrap_or_default();
            let valid = !early
                && body == b"request-body"
                && (path == "/expect"
                    || trailers
                        .get("x-request-trailer")
                        .is_some_and(|v| v == "present"));
            let (status, reply) = if valid {
                (200, b"request-body-ok\n".as_slice())
            } else {
                (400, b"request-body-invalid\n".as_slice())
            };
            send_fixed(stream, status, reply, None, None).await
        }
        "/stop-reading" | "/stream" => {
            // `/stop-reading` tells the client it will not read the rest of
            // the request before waiting for the gate to finish the response.
            let stop = path == "/stop-reading";
            let mut builder = Response::builder().status(200);
            if !stop {
                builder = builder.header("content-type", "application/octet-stream");
                if let Some(alt_svc) = alt_svc {
                    builder = builder.header("alt-svc", alt_svc);
                }
            }
            stream.send_response(builder.body(())?).await?;
            let (head, tail) = if stop {
                (b"response-head;".as_slice(), b"response-tail".as_slice())
            } else {
                (b"first-chunk".as_slice(), b"second-chunk".as_slice())
            };
            stream.send_data(Bytes::from_static(head)).await?;
            if stop {
                stream.stop_sending(Code::H3_NO_ERROR);
            }
            if let Some(gate) = origin.gate.as_deref() {
                while !gate.exists() {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
            stream.send_data(Bytes::from_static(tail)).await?;
            stream.finish().await?;
            Ok(())
        }
        _ => {
            let body = match path {
                "/allowed" => b"allowed-get\n".as_slice(),
                "/denied" => b"denied-get\n".as_slice(),
                _ => b"origin-response\n".as_slice(),
            };
            let trailers = (path == "/trailers").then(|| {
                HeaderMap::from_iter([(
                    http::header::HeaderName::from_static("x-origin-trailer"),
                    HeaderValue::from_static("present"),
                )])
            });
            send_fixed(stream, 200, body, alt_svc, trailers).await
        }
    }
}

/// Read the advertised alternative endpoint from `path`, written by the
/// harness once the proxy reports the port it actually bound.
///
/// The file holds either a bare port (`4444`, advertising the same host)
/// or a validated `host:port` (`169.254.100.1:4444`, advertising an
/// absolute alternative that needs no hostname resolution).
fn read_alt_svc(path: &Path) -> Option<String> {
    let contents = std::fs::read_to_string(path).ok()?;
    let contents = contents.trim();
    if let Ok(addr) = contents.parse::<SocketAddr>() {
        return Some(format!("h3=\"{addr}\"; persist=1"));
    }
    Some(format!(
        "h3=\":{}\"; persist=1",
        contents.parse::<u16>().ok()?
    ))
}

fn log_line(log: &Log, line: &str) {
    if let Ok(mut log) = log.lock() {
        let _ = writeln!(log, "{line}");
        let _ = log.flush();
    }
}
