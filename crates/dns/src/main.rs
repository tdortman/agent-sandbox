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
    time::{Duration, Instant},
};

use agent_sandbox_core::{
    DEFAULT_CACHE_PATH, DEFAULT_MAX_TTL, DnsCache, EchRewrite, mappings_from_response,
    rewrite_ech_config, strip_dnssec,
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

    for question in &message.queries {
        response.add_query(question.clone());
    }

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

impl ExpectedReply {
    /// Capture the ID and questions of `query`; a query that is not a DNS
    /// message cannot be matched and is not forwarded.
    fn from_query(query: &[u8]) -> std::io::Result<Self> {
        let message = Message::from_vec(query).map_err(|error| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, error.to_string())
        })?;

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

#[derive(Clone)]
struct DnsForwarder {
    cache: Arc<std::sync::Mutex<DnsCache>>,
    max_ttl: u32,
    suppress_https_svcb: bool,
    push_socket: Arc<UnixDatagram>,
    push_socket_path: PathBuf,
    cache_client_ip: Option<IpAddr>,
    ech_config_path: Option<PathBuf>,
    forward_target: SocketAddr,
    forward_timeout: Duration,
    admission: Arc<Semaphore>,
    /// When the last push-failure warning was logged, so a dead nfq listener
    /// does not log once per answer.
    push_warned_at: Arc<std::sync::Mutex<Option<Instant>>>,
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
    let cache = Arc::new(std::sync::Mutex::new(dns_cache));

    if let Some(parent) = args.push_socket.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }

    // A full nfq receive queue must not stall the forwarder: a send that
    // would block is dropped, and nfq falls back to the on-disk cache.
    let push_socket = UnixDatagram::unbound()?;
    push_socket.set_nonblocking(true)?;
    let push_socket = Arc::new(push_socket);

    let forwarder = DnsForwarder {
        cache,
        max_ttl: args.max_ttl,
        suppress_https_svcb: args.suppress_https_svcb,
        push_socket,
        push_socket_path: args.push_socket,
        cache_client_ip: args.cache_client_ip,
        ech_config_path: args.ech_config_path,
        forward_target: args.forward_target,
        forward_timeout: Duration::from_millis(args.forward_timeout_ms),
        admission: Arc::new(Semaphore::new(MAX_ADMITTED_WORK)),
        push_warned_at: Arc::default(),
    };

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
    let udp_forwarder = forwarder.clone();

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
            let forwarder = udp_forwarder.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(err) = forwarder.handle_udp(data, peer, sock).await {
                    warn!(%peer, error = %err, "dns udp error");
                }
            });
        }
    });

    let tcp_forwarder = forwarder.clone();

    let tcp_task = tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = tcp.accept().await else {
                continue;
            };
            let Ok(permit) = Arc::clone(&tcp_forwarder.admission).try_acquire_owned() else {
                debug!(%peer, "dns work admission full; rejecting tcp connection");
                drop(stream);
                continue;
            };
            let forwarder = tcp_forwarder.clone();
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
    async fn handle_udp(
        &self,
        data: Vec<u8>,
        peer: SocketAddr,
        sock: Arc<UdpSocket>,
    ) -> std::io::Result<()> {
        let resp = match self.forward_udp(&data).await {
            Ok(resp) => resp,
            Err(err) => {
                warn!(error = %err, "dns upstream udp forward failed");
                match servfail_response(&data) {
                    Some(resp) => resp,
                    None => return Ok(()),
                }
            }
        };

        let resp = match self.sanitize_response(resp) {
            Ok(resp) => resp,
            Err(err) => {
                warn!(error = %err, "dns response sanitization failed");
                match servfail_response(&data) {
                    Some(resp) => resp,
                    None => return Ok(()),
                }
            }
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

            let resp = match self.forward_tcp(&data).await {
                Ok(resp) => resp,
                Err(err) => {
                    warn!(error = %err, "dns upstream tcp forward failed");
                    match servfail_response(&data) {
                        Some(resp) => resp,
                        None => continue,
                    }
                }
            };

            let resp = match self.sanitize_response(resp) {
                Ok(resp) => resp,
                Err(err) => {
                    warn!(error = %err, "dns response sanitization failed");
                    match servfail_response(&data) {
                        Some(resp) => resp,
                        None => continue,
                    }
                }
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
                    return Ok::<Vec<u8>, std::io::Error>(buf[..len].to_vec());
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
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "dns upstream forward timed out",
                )
            })?
    }

    async fn forward_tcp(&self, data: &[u8]) -> std::io::Result<Vec<u8>> {
        let expected = ExpectedReply::from_query(data)?;
        let mut stream = tokio::time::timeout(
            self.forward_timeout,
            TcpStream::connect(self.forward_target),
        )
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "dns upstream forward timed out",
            )
        })??;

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
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "dns upstream reply does not answer the query",
                ));
            }

            Ok(resp)
        };

        tokio::time::timeout(self.forward_timeout, forward_fut)
            .await
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "dns upstream forward timed out",
                )
            })?
    }

    fn sanitize_response(&self, response: Vec<u8>) -> std::io::Result<Vec<u8>> {
        let response = if let Some(path) = &self.ech_config_path {
            let replacement = std::fs::read(path)?;

            match rewrite_ech_config(&response, &replacement) {
                Ok(EchRewrite::Rewritten(response)) => response,
                Ok(EchRewrite::Unchanged) => response,
                Err(error) => {
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, error));
                }
            }
        } else {
            response
        };

        if !self.suppress_https_svcb {
            return Ok(response);
        }

        let mut message = Message::from_vec(&response).map_err(|error| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string())
        })?;

        // Records keep only their ECH parameter and are dropped when nothing
        // remains.
        let needs_strip = message
            .answers
            .iter()
            .chain(&message.authorities)
            .chain(&message.additionals)
            .any(|record| {
                let params = match &record.data {
                    RData::HTTPS(https) => &https.0.svc_params,
                    RData::SVCB(svcb) => &svcb.svc_params,
                    _ => return false,
                };

                params.is_empty()
                    || params
                        .iter()
                        .any(|(key, _)| *key != SvcParamKey::EchConfigList)
            });

        if !needs_strip {
            return Ok(response);
        }

        strip_dnssec(&mut message);

        let strip_metadata = |records: &mut Vec<hickory_proto::rr::Record>| {
            records.retain_mut(|record| {
                let params = match &mut record.data {
                    RData::HTTPS(https) => &mut https.0.svc_params,
                    RData::SVCB(svcb) => &mut svcb.svc_params,
                    _ => return true,
                };

                params.retain(|(key, _)| *key == SvcParamKey::EchConfigList);
                !params.is_empty()
            });
        };

        strip_metadata(&mut message.answers);
        strip_metadata(&mut message.authorities);
        strip_metadata(&mut message.additionals);

        message.to_vec().map_err(|error| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string())
        })
    }

    /// Warn that nfq was not told about a mapping, at most once per interval.
    /// nfq then relies on the on-disk cache, which can name a different host
    /// for a shared IP.
    fn warn_push_failure(&self, error: &std::io::Error) {
        const INTERVAL: Duration = Duration::from_secs(10);

        let mut last = self.push_warned_at.lock().expect("push warning lock");
        let now = Instant::now();

        if last.is_some_and(|at| now.duration_since(at) < INTERVAL) {
            return;
        }

        *last = Some(now);
        drop(last);
        warn!(
            %error,
            socket = %self.push_socket_path.display(),
            "cannot push DNS mapping to nfq; it falls back to the on-disk cache"
        );
    }

    fn send_push_frame(&self, frame: &str) {
        if let Err(error) = self
            .push_socket
            .send_to(frame.as_bytes(), &self.push_socket_path)
        {
            self.warn_push_failure(&error);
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
            let _ = cache.persist();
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

        let addrs = mappings
            .iter()
            .map(|m| m.ip.as_str())
            .collect::<Vec<_>>()
            .join(", ");

        if let Some(hostname) = mappings.first().map(|m| m.hostname.as_str()) {
            debug!(%hostname, addrs = %addrs, "resolved");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{Ipv4Addr, SocketAddr},
        os::unix::net::UnixDatagram,
    };

    use hickory_proto::{
        op::{Message, MessageType, OpCode, Query, ResponseCode},
        rr::{Name, RData, Record, RecordType, rdata::TXT},
    };

    use super::*;

    fn example_query(record_type: RecordType) -> Vec<u8> {
        let name = Name::from_ascii("example.com.").expect("valid name");
        let mut query = Message::new(0x1234, MessageType::Query, OpCode::Query);
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(name, record_type));
        query.to_vec().expect("encode query")
    }

    fn test_forwarder(forward_target: SocketAddr) -> DnsForwarder {
        DnsForwarder {
            cache: Arc::new(std::sync::Mutex::new(DnsCache::new(
                None::<PathBuf>,
                DEFAULT_MAX_TTL,
            ))),
            max_ttl: DEFAULT_MAX_TTL,
            suppress_https_svcb: false,
            push_socket: Arc::new(UnixDatagram::unbound().expect("unbound push socket")),
            ech_config_path: None,
            push_socket_path: PathBuf::from("/nonexistent/dns-push.sock"),
            cache_client_ip: None,
            forward_target,
            forward_timeout: Duration::from_secs(2),
            admission: Arc::new(Semaphore::new(MAX_ADMITTED_WORK)),
            push_warned_at: Arc::default(),
        }
    }

    #[tokio::test]
    async fn stalled_tcp_length_read_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let forwarder = test_forwarder(SocketAddr::from(([127, 0, 0, 1], 1)));

        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.expect("accept");
            forwarder.handle_tcp(stream, peer).await
        });

        let client = TcpStream::connect(addr).await.expect("connect");
        drop(client);
        let result = tokio::time::timeout(Duration::from_secs(1), server).await;
        assert!(result.is_ok(), "closed stalled connection must be reaped");
    }

    fn upstream_txt_response() -> Vec<u8> {
        let name = Name::from_ascii("example.com.").expect("valid name");
        let mut message = Message::new(0x1234, MessageType::Response, OpCode::Query);
        message.metadata.response_code = ResponseCode::NoError;

        message
            .add_query(Query::query(name.clone(), RecordType::TXT))
            .add_answer(Record::from_rdata(
                name,
                300,
                RData::TXT(TXT::try_from("sandbox-test".to_string()).expect("valid TXT")),
            ));

        message.to_vec().expect("encode response")
    }

    #[test]
    fn suppresses_https_and_svcb_answers() -> Result<(), Box<dyn std::error::Error>> {
        use hickory_proto::rr::rdata::svcb::SVCB;

        let name = Name::from_ascii("example.com.")?;
        let mut message = Message::new(0x1234, MessageType::Response, OpCode::Query);

        message.add_answer(Record::from_rdata(
            name,
            300,
            RData::SVCB(SVCB::new(1, Name::root(), Vec::new())),
        ));

        let mut forwarder = test_forwarder("127.0.0.1:53".parse()?);
        forwarder.suppress_https_svcb = true;
        let filtered = Message::from_vec(&forwarder.sanitize_response(message.to_vec()?)?)?;
        assert_eq!(filtered.answers, Vec::new());
        Ok(())
    }

    #[test]
    fn strips_dnssec_authenticated_metadata_as_unauthenticated()
    -> Result<(), Box<dyn std::error::Error>> {
        use hickory_proto::rr::rdata::svcb::SVCB;

        let name = Name::from_ascii("example.com.")?;
        let mut message = Message::new(0x1234, MessageType::Response, OpCode::Query);
        message.metadata.authentic_data = true;

        message.add_answer(Record::from_rdata(
            name,
            300,
            RData::SVCB(SVCB::new(1, Name::root(), Vec::new())),
        ));

        let mut forwarder = test_forwarder("127.0.0.1:53".parse()?);
        forwarder.suppress_https_svcb = true;

        let filtered = Message::from_vec(&forwarder.sanitize_response(message.to_vec()?)?)?;

        assert!(!filtered.metadata.authentic_data);
        assert_eq!(filtered.answers, Vec::new());
        Ok(())
    }

    #[test]
    fn passes_dnssec_authenticated_answers_without_svcb_metadata()
    -> Result<(), Box<dyn std::error::Error>> {
        let name = Name::from_ascii("example.com.")?;
        let mut message = Message::new(0x1234, MessageType::Response, OpCode::Query);
        message.metadata.authentic_data = true;
        message.add_query(Query::query(name.clone(), RecordType::A));
        message.add_answer(Record::from_rdata(
            name,
            300,
            RData::A(std::net::Ipv4Addr::new(192, 0, 2, 7).into()),
        ));
        let response = message.to_vec()?;

        let mut forwarder = test_forwarder("127.0.0.1:53".parse()?);
        forwarder.suppress_https_svcb = true;

        assert_eq!(forwarder.sanitize_response(response.clone())?, response);
        Ok(())
    }

    #[test]
    fn missing_ech_config_path_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
        let mut forwarder = test_forwarder("127.0.0.1:53".parse()?);
        forwarder.ech_config_path = Some(PathBuf::from("/nonexistent/ech-config-list"));

        let error = forwarder
            .sanitize_response(upstream_txt_response())
            .expect_err("unavailable downstream ECH configuration must fail closed");

        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
        Ok(())
    }

    #[test]
    fn suppresses_metadata_but_keeps_rewritten_ech() -> Result<(), Box<dyn std::error::Error>> {
        use hickory_proto::rr::rdata::svcb::{EchConfigList, SVCB, SvcParamKey, SvcParamValue};

        let name = Name::from_ascii("example.com.")?;
        let mut message = Message::new(0x1234, MessageType::Response, OpCode::Query);

        message.add_answer(Record::from_rdata(
            name,
            300,
            RData::SVCB(SVCB::new(1, Name::root(), vec![
                (SvcParamKey::Port, SvcParamValue::Port(8443)),
                (
                    SvcParamKey::EchConfigList,
                    SvcParamValue::EchConfigList(EchConfigList(vec![1, 2, 3])),
                ),
            ])),
        ));

        let mut forwarder = test_forwarder("127.0.0.1:53".parse()?);

        let ech_path =
            std::env::temp_dir().join(format!("agent-sandbox-test-ech-{}.bin", std::process::id()));

        std::fs::write(&ech_path, [4, 5, 6])?;
        forwarder.ech_config_path = Some(ech_path);
        forwarder.suppress_https_svcb = true;
        let filtered = Message::from_vec(&forwarder.sanitize_response(message.to_vec()?)?)?;

        let RData::SVCB(svcb) = &filtered.answers[0].data else {
            panic!("expected SVCB answer");
        };

        assert_eq!(svcb.svc_params.len(), 1);
        assert_eq!(svcb.svc_params[0].0, SvcParamKey::EchConfigList);

        assert_eq!(
            svcb.svc_params[0].1,
            SvcParamValue::EchConfigList(EchConfigList(vec![4, 5, 6]))
        );

        Ok(())
    }

    #[tokio::test]
    async fn udp_forwarding_preserves_upstream_response() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.expect("bind upstream");
        let upstream_addr = upstream.local_addr().expect("upstream addr");
        let expected = upstream_txt_response();
        let expected_for_responder = expected.clone();

        let responder = tokio::spawn(async move {
            let mut buf = vec![0_u8; 65_535];
            let (len, peer) = upstream.recv_from(&mut buf).await.expect("recv query");
            upstream
                .send_to(&expected_for_responder, peer)
                .await
                .expect("send response");
            len
        });

        let forwarder = test_forwarder(upstream_addr);
        let query = example_query(RecordType::TXT);
        let result = forwarder.forward_udp(&query).await.expect("forward udp");
        assert_eq!(result, expected);
        responder.await.expect("responder task");
    }

    #[tokio::test]
    async fn tcp_forwarding_preserves_upstream_response() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream");

        let upstream_addr = listener.local_addr().expect("upstream addr");
        let expected = upstream_txt_response();
        let expected_for_responder = expected.clone();

        let responder = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let len = stream.read_u16().await.expect("read len");
            let mut data = vec![0_u8; usize::from(len)];
            stream.read_exact(&mut data).await.expect("read query");
            let resp_len = u16::try_from(expected_for_responder.len()).expect("resp len");
            stream.write_u16(resp_len).await.expect("write len");
            stream
                .write_all(&expected_for_responder)
                .await
                .expect("write resp");
        });

        let forwarder = test_forwarder(upstream_addr);
        let query = example_query(RecordType::TXT);
        let result = forwarder.forward_tcp(&query).await.expect("forward tcp");
        assert_eq!(result, expected);
        responder.await.expect("responder task");
    }

    #[test]
    fn servfail_preserves_query_id_and_question() {
        let query = example_query(RecordType::A);
        let resp = servfail_response(&query).expect("servfail response");
        let message = Message::from_vec(&resp).expect("parse servfail");
        assert_eq!(message.metadata.id, 0x1234);
        assert_eq!(message.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(message.queries.len(), 1);
        assert_eq!(message.queries[0].name().to_ascii(), "example.com.");
        assert_eq!(message.queries[0].query_type(), RecordType::A);
    }

    #[tokio::test]
    async fn handle_udp_sends_servfail_on_upstream_failure() {
        let recv = UdpSocket::bind("127.0.0.1:0").await.expect("bind recv");
        let recv_addr = recv.local_addr().expect("recv addr");
        let send = UdpSocket::bind("127.0.0.1:0").await.expect("bind send");
        let forwarder = test_forwarder(SocketAddr::from(([127, 0, 0, 1], 1)));
        let query = example_query(RecordType::A);

        let task = tokio::spawn(async move {
            forwarder
                .handle_udp(query, recv_addr, Arc::new(send))
                .await
                .expect("handle udp");
        });

        let mut buf = vec![0_u8; 65_535];
        let (len, _) = recv.recv_from(&mut buf).await.expect("recv servfail");
        let message = Message::from_vec(&buf[..len]).expect("parse response");
        assert_eq!(message.metadata.response_code, ResponseCode::ServFail);
        task.await.expect("udp task");
    }

    #[tokio::test]
    async fn handle_tcp_writes_framed_servfail_on_upstream_failure() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind forwarder listener");

        let listener_addr = listener.local_addr().expect("listener addr");
        let forwarder = test_forwarder(SocketAddr::from(([127, 0, 0, 1], 1)));
        let query = example_query(RecordType::A);

        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.expect("accept");
            forwarder
                .handle_tcp(stream, peer)
                .await
                .expect("handle tcp");
        });

        let mut client = TcpStream::connect(listener_addr)
            .await
            .expect("connect to forwarder");

        let query_len = u16::try_from(query.len()).expect("query len");
        client.write_u16(query_len).await.expect("write query len");
        client.write_all(&query).await.expect("write query");
        let resp_len = client.read_u16().await.expect("read resp len");
        let mut resp = vec![0_u8; usize::from(resp_len)];
        client.read_exact(&mut resp).await.expect("read resp");
        let message = Message::from_vec(&resp).expect("parse servfail");
        assert_eq!(message.metadata.response_code, ResponseCode::ServFail);

        // Close the client side so handle_tcp's read loop sees EOF and
        // returns, instead of blocking waiting for a second query frame.
        drop(client);

        server.await.expect("server task");
    }

    #[test]
    fn mappings_from_response_returns_all_addresses_for_example_com() {
        let name = Name::from_ascii("example.com.").expect("valid name");
        let mut message = Message::new(0x1234, MessageType::Response, OpCode::Query);

        message
            .add_query(Query::query(name.clone(), RecordType::A))
            .add_answer(Record::from_rdata(
                name.clone(),
                300,
                RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(93, 184, 216, 34))),
            ))
            .add_answer(Record::from_rdata(
                name,
                300,
                RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(93, 184, 216, 35))),
            ));

        let resp = message.to_vec().expect("encode response");
        let mappings = mappings_from_response(&resp);
        assert_eq!(mappings.len(), 2);

        for m in &mappings {
            assert_eq!(m.hostname, "example.com");
        }

        assert_eq!(mappings[0].ip, "93.184.216.34");
        assert_eq!(mappings[1].ip, "93.184.216.35");
    }

    #[test]
    fn answer_with_several_records_is_one_push_frame_and_one_cache_file() {
        let dir =
            std::env::temp_dir().join(format!("agent-sandbox-dns-push-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let cache_path = dir.join("dns-cache.json");
        let socket_path = dir.join("push.sock");
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixDatagram::bind(&socket_path).expect("bind push listener");
        listener
            .set_read_timeout(Some(Duration::from_millis(200)))
            .expect("read timeout");

        let name = Name::from_ascii("example.com.").expect("valid name");
        let mut message = Message::new(0x4321, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(name.clone(), RecordType::A));

        for last in [20, 21, 22] {
            message.add_answer(Record::from_rdata(
                name.clone(),
                300,
                RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(192, 0, 2, last))),
            ));
        }

        let mut forwarder = test_forwarder(SocketAddr::from(([127, 0, 0, 1], 1)));
        forwarder.cache = Arc::new(std::sync::Mutex::new(DnsCache::new(
            Some(&cache_path),
            DEFAULT_MAX_TTL,
        )));
        forwarder.push_socket_path = socket_path;
        forwarder.record_mappings_from_response(
            &message.to_vec().expect("encode response"),
            SocketAddr::from(([192, 0, 2, 10], 5353)),
        );

        let mut buf = [0_u8; PUSH_FRAME_LIMIT];
        let len = listener.recv(&mut buf).expect("one push frame");
        let frame = std::str::from_utf8(&buf[..len]).expect("utf8 frame");
        assert_eq!(frame.lines().count(), 3, "{frame}");
        assert!(listener.recv(&mut buf).is_err(), "exactly one frame");

        let mut reader = DnsCache::new(Some(&cache_path), DEFAULT_MAX_TTL);
        reader.reload();

        for last in [20, 21, 22] {
            assert_eq!(
                reader.lookup(&format!("192.0.2.{last}")),
                Some("example.com".to_owned())
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_client_ip_filters_attribution_to_exact_udp_and_tcp_peer() {
        let name = Name::from_ascii("example.com.").expect("valid name");
        let mut message = Message::new(0x4321, MessageType::Response, OpCode::Query);

        message
            .add_query(Query::query(name.clone(), RecordType::A))
            .add_answer(Record::from_rdata(
                name,
                300,
                RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(192, 0, 2, 20))),
            ));

        let response = message.to_vec().expect("encode response");
        let mut forwarder = test_forwarder(SocketAddr::from(([127, 0, 0, 1], 1)));
        let trusted = SocketAddr::from(([192, 0, 2, 10], 5353));
        let untrusted = SocketAddr::from(([192, 0, 2, 11], 5353));
        forwarder.cache_client_ip = Some(trusted.ip());
        forwarder.record_mappings_from_response(&response, untrusted);

        assert!(
            forwarder
                .cache
                .lock()
                .expect("cache lock")
                .lookup("192.0.2.20")
                .is_none(),
            "untrusted UDP/TCP peer must not mutate attribution"
        );

        forwarder.record_mappings_from_response(&response, trusted);

        assert_eq!(
            forwarder
                .cache
                .lock()
                .expect("cache lock")
                .lookup("192.0.2.20"),
            Some("example.com".to_owned())
        );
    }

    #[test]
    fn cli_defaults_preserve_standalone_fallbacks() {
        let args = Args::try_parse_from(["agent-sandbox-dns-forwarder"])
            .expect("standalone invocation has valid defaults");

        assert_eq!(args.listen_host, "169.254.100.1");
        assert_eq!(args.cache_path, PathBuf::from(DEFAULT_CACHE_PATH));

        assert_eq!(
            args.push_socket,
            PathBuf::from("/run/agent-sandbox/dns-push.sock")
        );

        assert_eq!(
            args.forward_target,
            "127.0.0.53:53"
                .parse::<SocketAddr>()
                .expect("valid default forward target")
        );
    }

    #[test]
    fn cli_accepts_nix_supplied_launch_facts() {
        let args = Args::try_parse_from([
            "agent-sandbox-dns-forwarder",
            "--listen-host",
            "192.0.2.10",
            "--cache-path",
            "/var/lib/test/dns-cache.json",
            "--push-socket",
            "/run/test/dns-push.sock",
            "--forward-target",
            "192.0.2.53:53",
        ])
        .expect("explicit launch facts parse");

        assert_eq!(args.listen_host, "192.0.2.10");

        assert_eq!(
            args.cache_path,
            PathBuf::from("/var/lib/test/dns-cache.json")
        );

        assert_eq!(args.push_socket, PathBuf::from("/run/test/dns-push.sock"));

        assert_eq!(
            args.forward_target,
            "192.0.2.53:53"
                .parse::<SocketAddr>()
                .expect("valid test forward target")
        );
    }

    fn upstream_a_response(id: u16, qname: &str) -> Vec<u8> {
        let name = Name::from_ascii(qname).expect("valid name");
        let mut message = Message::new(id, MessageType::Response, OpCode::Query);

        message
            .add_query(Query::query(name.clone(), RecordType::A))
            .add_answer(Record::from_rdata(
                name,
                300,
                RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(203, 0, 113, 9))),
            ));

        message.to_vec().expect("encode response")
    }

    fn txt_response_with_id(id: u16) -> Vec<u8> {
        let mut message = Message::from_vec(&upstream_txt_response()).expect("parse response");
        message.metadata.id = id;
        message.to_vec().expect("encode response")
    }

    #[tokio::test]
    async fn udp_forwarding_skips_replies_that_do_not_answer_the_query() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.expect("bind upstream");
        let upstream_addr = upstream.local_addr().expect("upstream addr");
        let expected = upstream_txt_response();
        let expected_for_responder = expected.clone();

        let responder = tokio::spawn(async move {
            let mut buf = vec![0_u8; 65_535];
            let (_, peer) = upstream.recv_from(&mut buf).await.expect("recv query");

            for reply in [
                txt_response_with_id(0x9999),
                upstream_a_response(0x1234, "evil.example."),
                expected_for_responder,
            ] {
                upstream.send_to(&reply, peer).await.expect("send reply");
            }
        });

        let forwarder = test_forwarder(upstream_addr);
        let query = example_query(RecordType::TXT);
        let result = forwarder.forward_udp(&query).await.expect("forward udp");
        assert_eq!(result, expected);
        responder.await.expect("responder task");
    }

    #[tokio::test]
    async fn forged_upstream_reply_is_neither_answered_nor_cached() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.expect("bind upstream");
        let upstream_addr = upstream.local_addr().expect("upstream addr");

        let responder = tokio::spawn(async move {
            let mut buf = vec![0_u8; 65_535];
            let (_, peer) = upstream.recv_from(&mut buf).await.expect("recv query");

            upstream
                .send_to(&upstream_a_response(0x9999, "example.com."), peer)
                .await
                .expect("send forged reply");

            upstream
                .send_to(&upstream_a_response(0x1234, "evil.example."), peer)
                .await
                .expect("send forged reply");
        });

        let recv = UdpSocket::bind("127.0.0.1:0").await.expect("bind recv");
        let recv_addr = recv.local_addr().expect("recv addr");
        let send = UdpSocket::bind("127.0.0.1:0").await.expect("bind send");
        let mut forwarder = test_forwarder(upstream_addr);
        forwarder.forward_timeout = Duration::from_millis(300);
        let cache = Arc::clone(&forwarder.cache);

        forwarder
            .handle_udp(example_query(RecordType::A), recv_addr, Arc::new(send))
            .await
            .expect("handle udp");

        let mut buf = vec![0_u8; 65_535];
        let (len, _) = recv.recv_from(&mut buf).await.expect("recv servfail");
        let message = Message::from_vec(&buf[..len]).expect("parse response");
        assert_eq!(message.metadata.response_code, ResponseCode::ServFail);

        assert!(
            cache
                .lock()
                .expect("cache lock")
                .lookup("203.0.113.9")
                .is_none(),
            "a reply that does not answer the query must not populate the cache"
        );

        responder.await.expect("responder task");
    }

    #[tokio::test]
    async fn tcp_forwarding_rejects_reply_with_wrong_id() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream");

        let upstream_addr = listener.local_addr().expect("upstream addr");
        let forged = txt_response_with_id(0x9999);

        let responder = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let len = stream.read_u16().await.expect("read len");
            let mut data = vec![0_u8; usize::from(len)];
            stream.read_exact(&mut data).await.expect("read query");
            let resp_len = u16::try_from(forged.len()).expect("resp len");
            stream.write_u16(resp_len).await.expect("write len");
            stream.write_all(&forged).await.expect("write resp");
        });

        let forwarder = test_forwarder(upstream_addr);
        let error = forwarder
            .forward_tcp(&example_query(RecordType::TXT))
            .await
            .expect_err("forged reply must be rejected");

        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        responder.await.expect("responder task");
    }
}
