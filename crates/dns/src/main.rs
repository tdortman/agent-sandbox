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
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use agent_sandbox_core::{
    DEFAULT_CACHE_PATH, DEFAULT_MAX_TTL, DnsCache, StackBuf, for_each_mapping_in_response,
    log_pace::LogPace, rewrite_ech_config_in_place, strip_dnssec,
};
use clap::Parser;
use hickory_proto::{
    op::Message,
    rr::{RData, rdata::svcb::SvcParamKey},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Semaphore,
};
use tracing::{debug, info, warn};

/// Build a DNS `SERVFAIL` response directly from wire bytes for a valid query
/// packet, avoiding `Message::from_vec` / `Message::to_vec` allocations.
///
/// Returns `None` when `query` is not a DNS query message.
fn servfail_response(query: &[u8]) -> Option<PacketBuf> {
    let parsed = parse_question_end(query)?;
    // QR bit must be 0 (query).
    if query[2] & 0x80 != 0 {
        return None;
    }
    let out_len = parsed.questions_end;
    let write_header = |out: &mut [u8]| {
        out[..12].copy_from_slice(&query[..12]);
        // Set QR=1, keep opcode + RD, clear AA/TC/RA/Z/AD/CD, set
        // RCODE=ServFail (2).
        out[2] = 0x80 | (query[2] & 0x79);
        out[3] = 0x02;
        // ANCOUNT = NSCOUNT = ARCOUNT = 0.
        out[6..12].fill(0);
        out[12..out_len].copy_from_slice(&query[12..out_len]);
    };
    if out_len <= 512 {
        let mut bytes = [0_u8; 512];
        write_header(&mut bytes[..out_len]);
        Some(PacketBuf::Inline {
            len: u16::try_from(out_len).expect("out_len <= 512"),
            bytes,
        })
    } else {
        let mut out = vec![0_u8; out_len];
        write_header(&mut out);
        Some(PacketBuf::Heap(out))
    }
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

/// Maximum DNS compression-pointer jumps followed while parsing a name.
const MAX_NAME_JUMPS: usize = 16;

/// Inline buffer for typical UDP DNS queries; larger EDNS0 packets spill to
/// the heap.
#[allow(
    clippy::large_enum_variant,
    reason = "inline 512-byte UDP packet avoids heap allocation on typical DNS queries"
)]
enum PacketBuf {
    Inline { len: u16, bytes: [u8; 512] },
    Heap(Vec<u8>),
}

impl PacketBuf {
    fn from_slice(src: &[u8]) -> Self {
        if src.len() <= 512 {
            let mut bytes = [0_u8; 512];
            bytes[..src.len()].copy_from_slice(src);
            Self::Inline {
                len: u16::try_from(src.len()).expect("len <= 512"),
                bytes,
            }
        } else {
            Self::Heap(src.to_vec())
        }
    }
}

impl std::ops::Deref for PacketBuf {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Inline { len, bytes } => &bytes[..usize::from(*len)],
            Self::Heap(vec) => vec.as_slice(),
        }
    }
}

/// Bounded pool of 65,535-byte UDP receive buffers so upstream replies never
/// truncate EDNS0 payloads and steady-state queries perform zero heap allocs.
struct RecvBufPool {
    free: Mutex<Vec<Vec<u8>>>,
}

impl RecvBufPool {
    const fn new() -> Self {
        Self {
            free: Mutex::new(Vec::new()),
        }
    }

    fn take(&self) -> PooledBuf<'_> {
        let mut buf = self
            .free
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop()
            .unwrap_or_else(|| vec![0_u8; 65_535]);
        if buf.len() != 65_535 {
            buf.resize(65_535, 0);
        }
        PooledBuf {
            pool: self,
            buf: Some(buf),
        }
    }
}

struct PooledBuf<'a> {
    pool: &'a RecvBufPool,
    buf: Option<Vec<u8>>,
}

impl Drop for PooledBuf<'_> {
    fn drop(&mut self) {
        if let Some(mut buf) = self.buf.take() {
            let mut free = self
                .pool
                .free
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if free.len() < MAX_ADMITTED_WORK {
                if buf.capacity() >= 65_535 {
                    buf.resize(65_535, 0);
                }
                free.push(buf);
            }
        }
    }
}

impl std::ops::Deref for PooledBuf<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.buf.as_deref().unwrap_or(&[])
    }
}

impl std::ops::DerefMut for PooledBuf<'_> {
    fn deref_mut(&mut self) -> &mut [u8] {
        self.buf.as_deref_mut().unwrap_or(&mut [])
    }
}

/// File metadata stamp used to cache `ech-config-list` across queries while
/// reloading immediately if the file is replaced or modified.
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    dev: u64,
    ino: u64,
    len: u64,
    modified: Option<SystemTime>,
}

impl FileStamp {
    fn of(meta: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            modified: meta.modified().ok(),
        }
    }
}

struct CachedEchConfig {
    stamp: FileStamp,
    bytes: Arc<[u8]>,
}

struct ParsedQuestionEnd {
    questions_end: usize,
}

struct MatchedReply {
    has_https_or_svcb: bool,
}

/// Advance past one DNS wire name starting at `offset`, validating bounds and
/// compression pointers. Returns the offset immediately following the name in
/// the wire buffer.
fn skip_dns_name(packet: &[u8], mut offset: usize) -> Option<usize> {
    let mut jumps = 0_usize;
    let mut end_offset: Option<usize> = None;

    loop {
        let len_byte = *packet.get(offset)?;
        match len_byte & 0xC0 {
            0x00 => {
                offset += 1;
                if len_byte == 0 {
                    return Some(end_offset.unwrap_or(offset));
                }
                let next = offset.checked_add(usize::from(len_byte))?;
                if next > packet.len() {
                    return None;
                }
                offset = next;
            }
            0xC0 => {
                let low = *packet.get(offset + 1)?;
                let target = usize::from(u16::from_be_bytes([len_byte & 0x3F, low]));
                if target >= packet.len() || jumps >= MAX_NAME_JUMPS {
                    return None;
                }
                if end_offset.is_none() {
                    end_offset = Some(offset + 2);
                }
                offset = target;
                jumps += 1;
            }
            _ => return None,
        }
    }
}

/// Compare two DNS wire names case-insensitively across compression pointers.
fn dns_wire_names_eq(
    left_pkt: &[u8],
    mut left_off: usize,
    right_pkt: &[u8],
    mut right_off: usize,
) -> Option<bool> {
    let mut left_jumps = 0_usize;
    let mut right_jumps = 0_usize;

    let advance_to_label = |pkt: &[u8], off: &mut usize, jumps: &mut usize| -> Option<u8> {
        loop {
            let b = *pkt.get(*off)?;
            match b & 0xC0 {
                0x00 => return Some(b),
                0xC0 => {
                    let low = *pkt.get(*off + 1)?;
                    let target = usize::from(u16::from_be_bytes([b & 0x3F, low]));
                    if target >= pkt.len() || *jumps >= MAX_NAME_JUMPS {
                        return None;
                    }
                    *off = target;
                    *jumps += 1;
                }
                _ => return None,
            }
        }
    };

    loop {
        let l_len = advance_to_label(left_pkt, &mut left_off, &mut left_jumps)?;
        let r_len = advance_to_label(right_pkt, &mut right_off, &mut right_jumps)?;
        if l_len != r_len {
            return Some(false);
        }
        if l_len == 0 {
            return Some(true);
        }
        let l_end = left_off.checked_add(1 + usize::from(l_len))?;
        let r_end = right_off.checked_add(1 + usize::from(r_len))?;
        let l_label = left_pkt.get(left_off + 1..l_end)?;
        let r_label = right_pkt.get(right_off + 1..r_end)?;
        if !l_label.eq_ignore_ascii_case(r_label) {
            return Some(false);
        }
        left_off = l_end;
        right_off = r_end;
    }
}

fn parse_question_end(packet: &[u8]) -> Option<ParsedQuestionEnd> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let mut offset = 12_usize;
    for _ in 0..qdcount {
        offset = skip_dns_name(packet, offset)?;
        offset = offset.checked_add(4)?;
        if offset > packet.len() {
            return None;
        }
    }
    Some(ParsedQuestionEnd {
        questions_end: offset,
    })
}

/// The query a forwarded reply must answer: same transaction ID and
/// question section, borrowed from the query bytes without heap allocation.
struct ExpectedReply<'a> {
    query: &'a [u8],
    id: u16,
    qdcount: u16,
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

impl<'a> ExpectedReply<'a> {
    /// Validate the header and question section of `query` without allocating.
    fn from_query(query: &'a [u8]) -> std::io::Result<Self> {
        parse_question_end(query).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid DNS query packet")
        })?;
        Ok(Self {
            query,
            id: u16::from_be_bytes([query[0], query[1]]),
            qdcount: u16::from_be_bytes([query[4], query[5]]),
        })
    }

    /// Whether `reply` is a well-framed response answering the captured query,
    /// also reporting whether any record has type SVCB (64) or HTTPS (65).
    fn match_reply(&self, reply: &[u8]) -> Option<MatchedReply> {
        if reply.len() < 12 || reply[2] & 0x80 == 0 {
            return None;
        }
        if u16::from_be_bytes([reply[0], reply[1]]) != self.id
            || u16::from_be_bytes([reply[4], reply[5]]) != self.qdcount
        {
            return None;
        }

        let mut q_off = 12_usize;
        let mut r_off = 12_usize;
        for _ in 0..usize::from(self.qdcount) {
            if !dns_wire_names_eq(self.query, q_off, reply, r_off)? {
                return None;
            }
            let next_q = skip_dns_name(self.query, q_off)?;
            let next_r = skip_dns_name(reply, r_off)?;
            let q_tail = self.query.get(next_q..next_q.checked_add(4)?)?;
            let r_tail = reply.get(next_r..next_r.checked_add(4)?)?;
            if q_tail != r_tail {
                return None;
            }
            q_off = next_q + 4;
            r_off = next_r + 4;
        }

        let an = usize::from(u16::from_be_bytes([reply[6], reply[7]]));
        let ns = usize::from(u16::from_be_bytes([reply[8], reply[9]]));
        let ar = usize::from(u16::from_be_bytes([reply[10], reply[11]]));
        let mut has_https_or_svcb = false;
        let total_rr = an.checked_add(ns)?.checked_add(ar)?;

        for _ in 0..total_rr {
            r_off = skip_dns_name(reply, r_off)?;
            let meta = reply.get(r_off..r_off.checked_add(10)?)?;
            let rr_type = u16::from_be_bytes([meta[0], meta[1]]);
            let rdlen = usize::from(u16::from_be_bytes([meta[8], meta[9]]));
            if matches!(rr_type, 64 | 65) {
                has_https_or_svcb = true;
            }
            r_off = r_off.checked_add(10)?.checked_add(rdlen)?;
            if r_off > reply.len() {
                return None;
            }
        }

        Some(MatchedReply { has_https_or_svcb })
    }
}

#[allow(
    clippy::large_enum_variant,
    reason = "inline 512-byte PacketBuf avoids heap allocation for SERVFAIL replies"
)]
enum ReplyBytes<'a> {
    Pooled { buf: PooledBuf<'a>, len: usize },
    Inline(PacketBuf),
    Owned(Vec<u8>),
}

impl ReplyBytes<'_> {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Pooled { buf, len } => &buf[..*len],
            Self::Inline(pkt) => pkt,
            Self::Owned(vec) => vec.as_slice(),
        }
    }

    fn into_vec(self) -> Vec<u8> {
        match self {
            Self::Owned(vec) => vec,
            Self::Pooled { buf, len } => buf[..len].to_vec(),
            Self::Inline(PacketBuf::Heap(vec)) => vec,
            Self::Inline(PacketBuf::Inline { len, bytes }) => bytes[..usize::from(len)].to_vec(),
        }
    }
}

struct ForwardedReply<'a> {
    bytes: ReplyBytes<'a>,
    has_https_or_svcb: bool,
}

struct DnsForwarder {
    cache: Mutex<DnsCache>,
    max_ttl: u32,
    suppress_https_svcb: bool,
    push_socket: UnixDatagram,
    push_socket_path: PathBuf,
    cache_client_ip: Option<IpAddr>,
    ech_config_path: Option<PathBuf>,
    ech_cache: Mutex<Option<CachedEchConfig>>,
    udp_bufs: RecvBufPool,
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
        cache: Mutex::new(dns_cache),
        max_ttl: args.max_ttl,
        suppress_https_svcb: args.suppress_https_svcb,
        push_socket,
        push_socket_path: args.push_socket,
        cache_client_ip: args.cache_client_ip,
        ech_config_path: args.ech_config_path,
        ech_cache: Mutex::new(None),
        udp_bufs: RecvBufPool::new(),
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
            let data = PacketBuf::from_slice(&buf[..len]);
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
    fn ech_config_bytes(&self, path: &Path) -> std::io::Result<Arc<[u8]>> {
        let meta = std::fs::metadata(path)?;
        let stamp = FileStamp::of(&meta);
        if let Some(cached) = self
            .ech_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .filter(|cached| cached.stamp == stamp)
        {
            return Ok(Arc::clone(&cached.bytes));
        }
        let bytes: Arc<[u8]> = Arc::from(std::fs::read(path)?);
        *self
            .ech_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(CachedEchConfig {
            stamp,
            bytes: Arc::clone(&bytes),
        });
        Ok(bytes)
    }

    fn finalize_response<'a>(
        &self,
        query: &[u8],
        forwarded: std::io::Result<ForwardedReply<'a>>,
        proto: &str,
    ) -> Option<ReplyBytes<'a>> {
        let resp = match forwarded {
            Ok(resp) => resp,
            Err(err) => {
                warn!(error = %err, "dns upstream {proto} forward failed");
                return servfail_response(query).map(ReplyBytes::Inline);
            }
        };

        match self.sanitize_response(resp) {
            Ok(resp) => Some(resp),
            Err(err) => {
                warn!(error = %err, "dns response sanitization failed");
                servfail_response(query).map(ReplyBytes::Inline)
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

        self.record_mappings_from_response(resp.as_slice(), peer);
        sock.send_to(resp.as_slice(), peer).await?;
        Ok(())
    }

    async fn handle_tcp(&self, mut stream: TcpStream, peer: SocketAddr) -> std::io::Result<()> {
        let mut handled = 0_usize;
        let mut data = Vec::new();
        let mut resp_buf = Vec::new();
        while handled < TCP_MAX_REQUESTS {
            let len = match tokio::time::timeout(TCP_IDLE_TIMEOUT, stream.read_u16()).await {
                Ok(Ok(0)) => continue,
                Ok(Ok(n)) => n,
                Ok(Err(err)) if err.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Ok(Err(err)) => return Err(err),
                Err(_) => return Ok(()),
            };
            handled += 1;

            data.resize(usize::from(len), 0);

            match tokio::time::timeout(TCP_READ_TIMEOUT, stream.read_exact(&mut data)).await {
                Ok(Ok(_)) => {}
                Ok(Err(err)) if err.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Ok(Err(err)) => return Err(err),
                Err(_) => return Ok(()),
            }

            let forwarded = self.forward_tcp(&data, &mut resp_buf).await;
            let Some(resp) = self.finalize_response(&data, forwarded, "tcp") else {
                continue;
            };

            let slice = resp.as_slice();
            let Ok(resp_len) = u16::try_from(slice.len()) else {
                warn!(len = slice.len(), "dns tcp response exceeds u16 length");
                continue;
            };
            self.record_mappings_from_response(slice, peer);
            stream.write_u16(resp_len).await?;
            stream.write_all(slice).await?;
            resp_buf = resp.into_vec();
        }

        Ok(())
    }

    async fn forward_udp(&self, data: &[u8]) -> std::io::Result<ForwardedReply<'_>> {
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
            let mut buf = self.udp_bufs.take();
            let mut warned = false;

            loop {
                let len = sock.recv(&mut buf).await?;

                if let Some(matched) = expected.match_reply(&buf[..len]) {
                    return Ok::<ForwardedReply<'_>, std::io::Error>(ForwardedReply {
                        bytes: ReplyBytes::Pooled { buf, len },
                        has_https_or_svcb: matched.has_https_or_svcb,
                    });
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

    async fn forward_tcp(
        &self,
        data: &[u8],
        resp_buf: &mut Vec<u8>,
    ) -> std::io::Result<ForwardedReply<'static>> {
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
            resp_buf.resize(usize::from(resp_len), 0);
            stream.read_exact(resp_buf).await?;

            let Some(matched) = expected.match_reply(resp_buf) else {
                return Err(invalid_data("dns upstream reply does not answer the query"));
            };

            Ok(ForwardedReply {
                bytes: ReplyBytes::Owned(std::mem::take(resp_buf)),
                has_https_or_svcb: matched.has_https_or_svcb,
            })
        };

        tokio::time::timeout(self.forward_timeout, forward_fut)
            .await
            .map_err(|_| timeout_err())?
    }

    fn sanitize_response<'a>(
        &self,
        response: ForwardedReply<'a>,
    ) -> std::io::Result<ReplyBytes<'a>> {
        if self.ech_config_path.is_none() && !self.suppress_https_svcb {
            return Ok(response.bytes);
        }

        // Still verify the ECH config file is readable even when the answer has
        // no HTTPS/SVCB records.
        let replacement = self
            .ech_config_path
            .as_deref()
            .map(|path| self.ech_config_bytes(path))
            .transpose()?;

        if !response.has_https_or_svcb {
            return Ok(response.bytes);
        }

        let mut message = Message::from_vec(response.bytes.as_slice())
            .map_err(|e| invalid_data(e.to_string()))?;

        let mut modified = false;
        if let Some(replacement) = replacement.as_deref() {
            modified |= rewrite_ech_config_in_place(&mut message, replacement);
        }

        if self.suppress_https_svcb {
            // Records keep only their ECH parameter and are dropped when
            // nothing remains.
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
                        modified = true;
                    }
                    !params.is_empty()
                });
            }
        }

        if !modified {
            return Ok(response.bytes);
        }
        strip_dnssec(&mut message);
        message
            .to_vec()
            .map(ReplyBytes::Owned)
            .map_err(|e| invalid_data(e.to_string()))
    }

    fn send_push_frame(&self, frame: &[u8]) {
        if let Err(error) = self.push_socket.send_to(frame, &self.push_socket_path)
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

        let mut any_mapped = false;
        {
            // One file write per answer, finished before the reply is sent:
            // nfq's disk fallback reads the mapping once the client connects.
            let mut cache = self.cache.lock().expect("dns cache lock");
            for_each_mapping_in_response(response, |ip, hostname, ttl| {
                any_mapped = true;
                cache.remember_ephemeral_ip(ip, hostname, ttl.min(self.max_ttl));
            });
            if !any_mapped {
                return;
            }
            if let Err(error) = cache.persist() {
                warn!(%error, "cannot save DNS names; prompts may show only addresses");
            }
        }

        // One datagram of JSON lines per answer; a very large answer splits
        // into several so each stays below nfq's receive buffer.
        let mut frame = StackBuf::<PUSH_FRAME_LIMIT>::new();
        let mut line_buf = StackBuf::<512>::new();
        let mut ip_buf = StackBuf::<45>::new();

        for_each_mapping_in_response(response, |ip, hostname, ttl| {
            use std::fmt::Write as _;
            ip_buf.clear();
            if write!(&mut ip_buf, "{ip}").is_err() {
                return;
            }
            let Ok(ip_str) = ip_buf.as_str() else {
                return;
            };

            line_buf.clear();
            let ttl = ttl.min(self.max_ttl);
            let ok = line_buf.push_bytes(br#"{"ip":"#)
                && serde_json::to_writer(&mut line_buf, ip_str).is_ok()
                && line_buf.push_bytes(br#","host":"#)
                && serde_json::to_writer(&mut line_buf, hostname).is_ok()
                && line_buf.push_bytes(br#","ttl":"#)
                && serde_json::to_writer(&mut line_buf, &ttl).is_ok()
                && line_buf.push_bytes(b"}\n");
            if !ok {
                return;
            }
            let line = line_buf.as_bytes();

            if !frame.is_empty() && frame.len() + line.len() > PUSH_FRAME_LIMIT {
                self.send_push_frame(frame.as_bytes());
                frame.clear();
            }

            let _ = frame.push_bytes(line);
        });

        if !frame.is_empty() {
            self.send_push_frame(frame.as_bytes());
        }

        if tracing::enabled!(tracing::Level::DEBUG) {
            let mut first_host = String::new();
            let mut addrs = String::new();
            for_each_mapping_in_response(response, |ip, hostname, _| {
                use std::fmt::Write as _;
                if first_host.is_empty() {
                    first_host.push_str(hostname);
                }
                if !addrs.is_empty() {
                    addrs.push_str(", ");
                }
                let _ = write!(&mut addrs, "{ip}");
            });
            if !first_host.is_empty() {
                debug!(hostname = %first_host, addrs = %addrs, "resolved");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_query(id: u16, name: &[u8], qtype: u16) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&id.to_be_bytes());
        pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        pkt.extend_from_slice(name);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&1_u16.to_be_bytes());
        pkt
    }

    fn build_reply_header(pkt: &mut Vec<u8>, id: u16, ancount: u16) {
        pkt.extend_from_slice(&id.to_be_bytes());
        pkt.extend_from_slice(&[0x81, 0x80, 0x00, 0x01]);
        pkt.extend_from_slice(&ancount.to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn wire_expected_reply_and_https_svcb_scanner() {
        let query = build_query(0x1234, b"\x03www\x07example\x03com\x00", 1);
        let expected = ExpectedReply::from_query(&query).unwrap();

        // Case-insensitive question + compressed A record answer.
        let mut a_reply = Vec::new();
        build_reply_header(&mut a_reply, 0x1234, 1);
        a_reply.extend_from_slice(b"\x03WWW\x07Example\x03COM\x00\x00\x01\x00\x01");
        a_reply
            .extend_from_slice(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04");
        assert!(!expected.match_reply(&a_reply).unwrap().has_https_or_svcb);

        // Compressed HTTPS (65) record triggers has_https_or_svcb.
        let mut https_reply = Vec::new();
        build_reply_header(&mut https_reply, 0x1234, 1);
        https_reply.extend_from_slice(b"\x03www\x07example\x03com\x00\x00\x01\x00\x01");
        https_reply
            .extend_from_slice(b"\xc0\x0c\x00\x41\x00\x01\x00\x00\x00\x3c\x00\x03\x00\x01\x00");
        assert!(
            expected
                .match_reply(&https_reply)
                .unwrap()
                .has_https_or_svcb
        );

        // Self-referencing compression pointer loop is rejected.
        let mut loop_reply = Vec::new();
        build_reply_header(&mut loop_reply, 0x1234, 0);
        loop_reply.extend_from_slice(b"\xc0\x0c\x00\x01\x00\x01");
        assert!(expected.match_reply(&loop_reply).is_none());

        // Truncated packet is rejected.
        assert!(
            expected
                .match_reply(&a_reply[..a_reply.len() - 1])
                .is_none()
        );
    }
}
