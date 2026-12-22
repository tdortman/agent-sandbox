//! DNS forwarder that records query→answer mappings for transport-layer policy
//! checks.
//!
//! Runs on the host, listens on the veth gateway address. Sandbox processes
//! send DNS here via resolv.conf. Forwards raw DNS queries to the configured
//! upstream resolver, records IP→hostname mappings from upstream responses for
//! NFQUEUE prompts, and returns the upstream bytes unchanged.

use std::{
    net::{IpAddr, SocketAddr},
    os::unix::net::UnixDatagram,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use agent_sandbox_core::{
    DEFAULT_CACHE_PATH, DEFAULT_MAX_TTL, DnsCache, EchRewrite, log_pace::LogPace,
    mappings_from_response, rewrite_ech_config, strip_dnssec,
};
use clap::Parser;
use hickory_proto::{
    op::{Message, MessageType, Query, ResponseCode},
    rr::{RData, rdata::svcb::SvcParamKey},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Semaphore,
};
use tracing::{debug, info, warn};

/// Build a DNS `SERVFAIL` response for a parseable query packet.
///
/// Returns `None` when `query` is not a DNS query message. `handle_udp` sends
/// the returned bytes directly to the client; `handle_tcp` writes them with the
/// usual two-byte length prefix.
fn servfail_response(query: &[u8]) -> Option<Vec<u8>> {
    let message = Message::from_vec(query).ok()?;

    if message.metadata.message_type != MessageType::Query {
        return None;
    }

    let mut response = Message::new(
        message.metadata.id,
        MessageType::Response,
        message.metadata.op_code,
    );

    response.metadata.recursion_desired = message.metadata.recursion_desired;
    response.metadata.recursion_available = false;
    response.metadata.response_code = ResponseCode::ServFail;

    response.queries = message.queries;

    response.to_vec().ok()
}

#[derive(Parser, Debug)]
#[command(name = "agent-sandbox-dns-forwarder")]
struct Args {
    #[arg(long, default_value = "169.254.100.1")]
    listen_host: String,

    #[arg(long, default_value_t = 53)]
    listen_port: u16,

    #[arg(long, default_value = DEFAULT_CACHE_PATH)]
    cache_path: PathBuf,

    #[arg(long, default_value_t = DEFAULT_MAX_TTL)]
    max_ttl: u32,

    #[arg(long, default_value = "/run/agent-sandbox/dns-push.sock")]
    push_socket: PathBuf,

    /// Cache DNS attribution only for clients from this exact IP address.
    ///
    /// When omitted, responses from every client are eligible for attribution
    /// for standalone deployments. Proxy-mode launches must set this to the
    /// sandbox namespace address so an unrelated DNS client cannot poison the
    /// policy cache.
    #[arg(long)]
    cache_client_ip: Option<IpAddr>,

    #[arg(long, default_value = "127.0.0.53:53")]
    forward_target: SocketAddr,

    #[arg(long, default_value_t = 5_000)]
    forward_timeout_ms: u64,

    #[arg(long, env = "AGENT_SANDBOX_ECH_CONFIG_PATH")]
    ech_config_path: Option<PathBuf>,

    /// Keep rewritten ECH configuration while removing endpoint metadata
    /// such as QUIC ALPNs, ports, and address hints.
    #[arg(long)]
    suppress_https_svcb: bool,
}

const MAX_ADMITTED_WORK: usize = 256;
const TCP_READ_TIMEOUT: Duration = Duration::from_secs(30);
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const TCP_MAX_REQUESTS: usize = 128;

/// Largest push datagram, in bytes. nfq's receive buffer is larger.
const PUSH_FRAME_LIMIT: usize = 4096;

/// The query a forwarded reply must answer: same transaction ID and
/// question section.
struct ExpectedReply {
    id: u16,
    queries: Vec<Query>,
}

fn invalid_data(msg: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg.into())
}

fn timeout_err() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "dns upstream forward timed out",
    )
}

impl ExpectedReply {
    /// Capture the ID and questions of `query`; a query that is not a DNS
    /// message cannot be matched and is not forwarded.
    fn from_query(query: &[u8]) -> std::io::Result<Self> {
        let message = Message::from_vec(query)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        Ok(Self {
            id: message.metadata.id,
            queries: message.queries,
        })
    }

    /// Whether `reply` is a response to the captured query.
    fn matches(&self, reply: &[u8]) -> bool {
        Message::from_vec(reply).is_ok_and(|message| {
            message.metadata.message_type == MessageType::Response
                && message.metadata.id == self.id
                && message.queries == self.queries
        })
    }
}

struct DnsForwarder {
    cache: std::sync::Mutex<DnsCache>,
    max_ttl: u32,
    suppress_https_svcb: bool,
    push_socket: UnixDatagram,
    push_socket_path: PathBuf,
    cache_client_ip: Option<IpAddr>,
    ech_config_path: Option<PathBuf>,
    forward_target: SocketAddr,
    forward_timeout: Duration,
    admission: Arc<Semaphore>,
    push_warn_pace: LogPace,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "agent_sandbox_dns=info".into()),
        )
        .with_writer(std::io::stderr)
        .with_target(false)
        .without_time()
        .init();

    let args = Args::parse();
    let mut dns_cache = DnsCache::new(Some(&args.cache_path), args.max_ttl);
    dns_cache.reload();

    if let Some(parent) = args.push_socket.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }

    // A full nfq receive queue must not stall the forwarder: a send that
    // would block is dropped, and nfq falls back to the on-disk cache.
    let push_socket = UnixDatagram::unbound()?;
    push_socket.set_nonblocking(true)?;

    let forwarder = Arc::new(DnsForwarder {
        cache: std::sync::Mutex::new(dns_cache),
        max_ttl: args.max_ttl,
        suppress_https_svcb: args.suppress_https_svcb,
        push_socket,
        push_socket_path: args.push_socket,
        cache_client_ip: args.cache_client_ip,
        ech_config_path: args.ech_config_path,
        forward_target: args.forward_target,
        forward_timeout: Duration::from_millis(args.forward_timeout_ms),
        admission: Arc::new(Semaphore::new(MAX_ADMITTED_WORK)),
        push_warn_pace: LogPace::every(Duration::from_secs(10)),
    });

    let bind = format!("{}:{}", args.listen_host, args.listen_port);
    let udp = UdpSocket::bind(&bind).await?;
    let tcp = TcpListener::bind(&bind).await?;

    info!(
        %bind,
        cache = %args.cache_path.display(),
        forward = %args.forward_target,
        "dns forwarder listening"
    );

    let udp = Arc::new(udp);
    let udp_forwarder = Arc::clone(&forwarder);

    let udp_task = tokio::spawn(async move {
        let mut buf = vec![0_u8; 65_535];
        loop {
            let Ok((len, peer)) = udp.recv_from(&mut buf).await else {
                continue;
            };
            let Ok(permit) = Arc::clone(&udp_forwarder.admission).try_acquire_owned() else {
                debug!(%peer, "dns work admission full; dropping udp request");
                continue;
            };
            let data = buf[..len].to_vec();
            let sock = Arc::clone(&udp);
            let forwarder = Arc::clone(&udp_forwarder);
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(err) = forwarder.handle_udp(&data, peer, &sock).await {
                    warn!(%peer, error = %err, "dns udp error");
                }
            });
        }
    });

    let tcp_task = tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = tcp.accept().await else {
                continue;
            };
            let Ok(permit) = Arc::clone(&forwarder.admission).try_acquire_owned() else {
                debug!(%peer, "dns work admission full; rejecting tcp connection");
                drop(stream);
                continue;
            };
            let forwarder = Arc::clone(&forwarder);
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(err) = forwarder.handle_tcp(stream, peer).await {
                    warn!(%peer, error = %err, "dns tcp error");
                }
            });
        }
    });

    let _ = tokio::join!(udp_task, tcp_task);
    Ok(())
}

impl DnsForwarder {
    fn finalize_response(
        &self,
        query: &[u8],
        forwarded: std::io::Result<Vec<u8>>,
        proto: &str,
    ) -> Option<Vec<u8>> {
        let resp = match forwarded {
            Ok(resp) => resp,
            Err(err) => {
                warn!(error = %err, "dns upstream {proto} forward failed");
                return servfail_response(query);
            }
        };

        match self.sanitize_response(resp) {
            Ok(resp) => Some(resp),
            Err(err) => {
                warn!(error = %err, "dns response sanitization failed");
                servfail_response(query)
            }
        }
    }

    async fn handle_udp(
        &self,
        data: &[u8],
        peer: SocketAddr,
        sock: &UdpSocket,
    ) -> std::io::Result<()> {
        let Some(resp) = self.finalize_response(data, self.forward_udp(data).await, "udp") else {
            return Ok(());
        };

        self.record_mappings_from_response(&resp, peer);
        sock.send_to(&resp, peer).await?;
        Ok(())
    }

    async fn handle_tcp(&self, mut stream: TcpStream, peer: SocketAddr) -> std::io::Result<()> {
        let mut handled = 0_usize;
        while handled < TCP_MAX_REQUESTS {
            let len = match tokio::time::timeout(TCP_IDLE_TIMEOUT, stream.read_u16()).await {
                Ok(Ok(0)) => continue,
                Ok(Ok(n)) => n,
                Ok(Err(err)) if err.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Ok(Err(err)) => return Err(err),
                Err(_) => return Ok(()),
            };
            handled += 1;

            let mut data = vec![0_u8; usize::from(len)];

            match tokio::time::timeout(TCP_READ_TIMEOUT, stream.read_exact(&mut data)).await {
                Ok(Ok(_)) => {}
                Ok(Err(err)) if err.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Ok(Err(err)) => return Err(err),
                Err(_) => return Ok(()),
            }

            let Some(resp) = self.finalize_response(&data, self.forward_tcp(&data).await, "tcp")
            else {
                continue;
            };

            let Ok(resp_len) = u16::try_from(resp.len()) else {
                warn!(len = resp.len(), "dns tcp response exceeds u16 length");
                continue;
            };
            self.record_mappings_from_response(&resp, peer);
            stream.write_u16(resp_len).await?;
            stream.write_all(&resp).await?;
        }

        Ok(())
    }

    async fn forward_udp(&self, data: &[u8]) -> std::io::Result<Vec<u8>> {
        let bind_addr = match self.forward_target.ip() {
            IpAddr::V4(_) => "0.0.0.0:0",
            IpAddr::V6(_) => "[::]:0",
        };

        let expected = ExpectedReply::from_query(data)?;
        let sock = UdpSocket::bind(bind_addr).await?;

        // A connected socket only receives datagrams sent from the upstream
        // address.
        sock.connect(self.forward_target).await?;

        let forward_fut = async {
            sock.send(data).await?;
            let mut buf = vec![0_u8; 65_535];
            let mut warned = false;

            loop {
                let len = sock.recv(&mut buf).await?;

                if expected.matches(&buf[..len]) {
                    buf.truncate(len);
                    return Ok::<Vec<u8>, std::io::Error>(buf);
                }

                if !std::mem::replace(&mut warned, true) {
                    warn!(
                        upstream = %self.forward_target,
                        "dropping dns upstream datagram that does not answer the query"
                    );
                }
            }
        };

        tokio::time::timeout(self.forward_timeout, forward_fut)
            .await
            .map_err(|_| timeout_err())?
    }

    async fn forward_tcp(&self, data: &[u8]) -> std::io::Result<Vec<u8>> {
        let expected = ExpectedReply::from_query(data)?;
        let mut stream = tokio::time::timeout(
            self.forward_timeout,
            TcpStream::connect(self.forward_target),
        )
        .await
        .map_err(|_| timeout_err())??;

        let forward_fut = async {
            let len = u16::try_from(data.len()).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "dns query too large for tcp framing",
                )
            })?;
            stream.write_u16(len).await?;
            stream.write_all(data).await?;
            let resp_len = stream.read_u16().await?;
            let mut resp = vec![0_u8; usize::from(resp_len)];
            stream.read_exact(&mut resp).await?;

            if !expected.matches(&resp) {
                return Err(invalid_data("dns upstream reply does not answer the query"));
            }

            Ok(resp)
        };

        tokio::time::timeout(self.forward_timeout, forward_fut)
            .await
            .map_err(|_| timeout_err())?
    }

    fn sanitize_response(&self, response: Vec<u8>) -> std::io::Result<Vec<u8>> {
        let response = if let Some(path) = &self.ech_config_path {
            let replacement = std::fs::read(path)?;
            match rewrite_ech_config(&response, &replacement) {
                Ok(EchRewrite::Rewritten(rewritten)) => rewritten,
                Ok(EchRewrite::Unchanged) => response,
                Err(error) => return Err(invalid_data(error)),
            }
        } else {
            response
        };

        if !self.suppress_https_svcb {
            return Ok(response);
        }

        let mut message = Message::from_vec(&response).map_err(|e| invalid_data(e.to_string()))?;

        // Records keep only their ECH parameter and are dropped when nothing
        // remains.
        let mut stripped = false;
        for records in [
            &mut message.answers,
            &mut message.authorities,
            &mut message.additionals,
        ] {
            records.retain_mut(|record| {
                let params = match &mut record.data {
                    RData::HTTPS(https) => &mut https.0.svc_params,
                    RData::SVCB(svcb) => &mut svcb.svc_params,
                    _ => return true,
                };
                let before = params.len();
                params.retain(|(key, _)| *key == SvcParamKey::EchConfigList);
                if before == 0 || params.len() != before {
                    stripped = true;
                }
                !params.is_empty()
            });
        }
        if !stripped {
            return Ok(response);
        }
        strip_dnssec(&mut message);
        message.to_vec().map_err(|e| invalid_data(e.to_string()))
    }

    fn send_push_frame(&self, frame: &str) {
        if let Err(error) = self
            .push_socket
            .send_to(frame.as_bytes(), &self.push_socket_path)
            && self.push_warn_pace.due()
        {
            warn!(
                %error,
                socket = %self.push_socket_path.display(),
                "cannot push DNS mapping to nfq; it falls back to the on-disk cache"
            );
        }
    }

    fn record_mappings_from_response(&self, response: &[u8], peer: SocketAddr) {
        if let Some(expected) = self.cache_client_ip
            && peer.ip() != expected
        {
            debug!(
                %peer,
                %expected,
                "ignoring DNS response from an untrusted client peer"
            );

            return;
        }

        let mappings = mappings_from_response(response);

        if mappings.is_empty() {
            return;
        }

        {
            // One file write per answer, finished before the reply is sent:
            // nfq's disk fallback reads the mapping once the client connects.
            let mut cache = self.cache.lock().expect("dns cache lock");
            for mapping in &mappings {
                cache.remember_ephemeral(
                    &mapping.ip,
                    &mapping.hostname,
                    mapping.ttl.min(self.max_ttl),
                );
            }
            if let Err(error) = cache.persist() {
                warn!(%error, "cannot save DNS names; prompts may show only addresses");
            }
        }

        // One datagram of JSON lines per answer; a very large answer splits
        // into several so each stays below nfq's receive buffer.
        let mut frame = String::new();

        for mapping in &mappings {
            let payload = serde_json::json!({
                "ip": &mapping.ip,
                "host": &mapping.hostname,
                "ttl": mapping.ttl.min(self.max_ttl),
            });

            let line = format!("{payload}\n");

            if !frame.is_empty() && frame.len() + line.len() > PUSH_FRAME_LIMIT {
                self.send_push_frame(&frame);
                frame.clear();
            }

            frame.push_str(&line);
        }

        self.send_push_frame(&frame);

        if let Some(first) = mappings.first() {
            // Field values are only evaluated when the event is enabled.
            debug!(
                hostname = %first.hostname,
                addrs = %mappings
                    .iter()
                    .map(|m| m.ip.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                "resolved"
            );
        }
    }
}
