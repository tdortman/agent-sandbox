//! Multiplexed SSH remote operation session: supervisor bootstrap, versioned
//! remote policy cache invalidation, sliding-window stream forwarding, and
//! in-process `agent-sandbox-proxy` HTTP/1/2/3 & raw TCP inspection.

use std::{
    borrow::Cow,
    collections::{BTreeSet, HashMap},
    future::Future,
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    path::{Path, PathBuf},
    pin::Pin,
    process::Stdio,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use agent_sandbox_core::{
    DeviceAccess, DnsCache, FileAccess, FlowProtocol, HttpHost, HttpScheme, ResourceAccess,
    hosts::{MAX_ALIASES, canonicalize_ip},
    remote::{Access, NetworkReview, Operation, RemoteHost, RemoteHosts, entry_matches},
};
use agent_sandbox_proxy::{
    cert::CertificateIssuer,
    freeze::{set_remote_frozen, unfrozen_for},
    remote::{
        Flow, InMemoryUdpSocket, RemoteFlowHandler, RemoteReview, RemoteSessionContext,
        TUNNEL_STREAM_BUFFER_BYTES, TunnelStream, serve_http3, serve_tcp, tunnel_stream_pair,
        udp_tunnel_pair,
    },
};
use agent_sandbox_sysutil::remote::{MAX_RUNTIME_FRAME, MAX_SAFE_PREFIXES};
use bytes::{BufMut, Bytes};
use nix::{
    errno::Errno,
    poll::{PollFd, PollFlags, PollTimeout, poll},
};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream},
    net::unix::OwnedReadHalf,
    process::{Child, ChildStdin, ChildStdout, Command},
    sync::{Mutex, Notify, futures::OwnedNotified, mpsc, oneshot},
};
use tracing::{debug, warn};
use uuid::Uuid;

use crate::{
    group_deny::{GroupDenySet, fetch_group_denies},
    inventory::{
        BrokerEnv, InventoryCache, ResolvedTarget, SshRoute, denied, eof, invalid_data,
        invalid_input, run_ssh, sha256_hex, timed_out,
    },
    lock,
    policyd::{
        CallerIdentity, CheckSubject, PolicydClient, Probe, PromptCheck, RemotePolicySnapshot,
    },
    ssh_args::{ParsedRemoteCommand, locked_ssh_args},
};

const MAGIC_BANNER: &[u8; 7] = b"ASBX10\0";
const STREAM_CHUNK: usize = 32768;
const STREAM_CHUNK_U32: u32 = 32768;
const STREAM_WINDOW: u32 = 512 * 1024;
const CREDIT_FLUSH_THRESHOLD: u32 = 65536;
const PAIRS_END: u16 = 512;
const MAX_STREAMS: u16 = 1024;
/// How long a proxy review waits for the supervisor's `'q'`.
const REVIEW_ACK_TIMEOUT: Duration = Duration::from_secs(15);
/// How long an upstream TCP connect may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the upstream of a DNS or QUIC stream pair may take to connect.
const DNS_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// How long the command has to exit on `SIGTERM` once `ssh-front` is gone.
const FRONT_GONE_GRACE: Duration = Duration::from_secs(2);

/// Session-wide ephemeral interception CA.
struct EphemeralCa {
    cert_pem: String,
    issuer: CertificateIssuer,
}

fn mint_session_ca() -> io::Result<EphemeralCa> {
    let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|err| io::Error::other(format!("generate session CA key: {err}")))?;
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
        .distinguished_name
        .push(DnType::CommonName, "agent-sandbox remote session CA");
    // rcgen default validity spans decades; leaf certs issued from it inherit
    // safe lifetimes and long cluster jobs never expire after 24 hours.
    let cert = params
        .self_signed(&key_pair)
        .map_err(|err| io::Error::other(format!("self-sign session CA: {err}")))?;
    let cert_pem = cert.pem();
    let issuer = CertificateIssuer::from_pem(&cert_pem, &key_pair.serialize_pem())
        .map_err(|err| io::Error::other(format!("build session CA issuer: {err}")))?;
    Ok(EphemeralCa { cert_pem, issuer })
}

/// Payload bytes of a supervisor frame; small control frames stay inline.
enum FramePayload {
    Inline { bytes: [u8; 8], len: u8 },
    Heap(Bytes),
}

impl FramePayload {
    fn into_vec(self) -> Vec<u8> {
        match self {
            Self::Inline { bytes, len } => bytes[..usize::from(len)].to_vec(),
            Self::Heap(bytes) => bytes.to_vec(),
        }
    }

    fn into_bytes(self) -> Bytes {
        match self {
            Self::Inline { bytes, len } => Bytes::copy_from_slice(&bytes[..usize::from(len)]),
            Self::Heap(bytes) => bytes,
        }
    }
}

impl std::ops::Deref for FramePayload {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Inline { bytes, len } => &bytes[..usize::from(*len)],
            Self::Heap(bytes) => bytes.as_ref(),
        }
    }
}

/// Framed message received from the remote supervisor.
struct Frame {
    kind: u8,
    payload: FramePayload,
}

/// Frame queued for the remote supervisor. Fixed-size fields sit inline in
/// `head` and bulk data is moved into `body`, so no payload is concatenated on
/// the heap.
struct Outbound {
    kind: u8,
    head: [u8; 6],
    head_len: usize,
    body: Bytes,
}

impl Outbound {
    const fn tag(kind: u8) -> Self {
        Self {
            kind,
            head: [0; 6],
            head_len: 0,
            body: Bytes::new(),
        }
    }

    /// A frame whose payload starts with the stream `id`.
    fn stream(kind: u8, id: u16) -> Self {
        Self::tag(kind).head(&id.to_be_bytes())
    }

    /// Append fixed-size payload fields, at most six bytes per frame.
    fn head(mut self, bytes: &[u8]) -> Self {
        self.head[self.head_len..][..bytes.len()].copy_from_slice(bytes);
        self.head_len += bytes.len();
        self
    }

    /// Set the payload bytes that follow the fixed-size fields.
    fn body(mut self, body: Bytes) -> Self {
        self.body = body;
        self
    }
}

async fn write_frame(stdin: &mut (impl AsyncWrite + Unpin), frame: &Outbound) -> io::Result<()> {
    let len = u32::try_from(frame.head_len + frame.body.len())
        .map_err(|_| invalid_input("frame too large"))?;
    let mut prefix = [0_u8; 11];
    prefix[0] = frame.kind;
    prefix[1..5].copy_from_slice(&len.to_be_bytes());
    prefix[5..].copy_from_slice(&frame.head);
    stdin.write_all(&prefix[..5 + frame.head_len]).await?;
    if !frame.body.is_empty() {
        stdin.write_all(&frame.body).await?;
    }
    stdin.flush().await
}

async fn read_frame(
    stdout: &mut ChildStdout,
    slab: &mut bytes::BytesMut,
) -> io::Result<Option<Frame>> {
    let mut header = [0_u8; 5];
    match stdout.read_exact(&mut header).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let len = usize::try_from(u32::from_be_bytes([
        header[1], header[2], header[3], header[4],
    ]))
    .map_err(|_| invalid_data("invalid frame length"))?;
    if len > 256 * 1024 {
        return Err(invalid_data("oversize supervisor frame"));
    }
    let payload = if len <= 8 {
        let mut bytes = [0_u8; 8];
        if len > 0 {
            stdout.read_exact(&mut bytes[..len]).await?;
        }
        FramePayload::Inline {
            bytes,
            len: u8::try_from(len).expect("len <= 8"),
        }
    } else {
        if slab.capacity() < len {
            slab.reserve(len.max(64 * 1024));
        }
        slab.resize(len, 0);
        stdout.read_exact(&mut slab[..len]).await?;
        FramePayload::Heap(slab.split_to(len).freeze())
    };
    Ok(Some(Frame {
        kind: header[0],
        payload,
    }))
}

/// Read stdout byte-by-byte up to 64 KiB until `done` returns `Some(value)`.
async fn read_boot_until<T>(
    stdout: &mut ChildStdout,
    mut done: impl FnMut(u8) -> Option<T>,
    overflow_msg: &'static str,
) -> io::Result<T> {
    let mut byte = [0_u8; 1];
    for _ in 0..64 * 1024 {
        stdout.read_exact(&mut byte).await?;
        if let Some(val) = done(byte[0]) {
            return Ok(val);
        }
    }
    Err(invalid_data(overflow_msg))
}

fn find_supervisor_binary(arch: &str) -> io::Result<Vec<u8>> {
    let arch = match arch.trim() {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        other => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported remote architecture: {other}"),
            ));
        }
    };
    let filename = format!("remote-{arch}");
    let candidates = [
        std::env::var_os("AGENT_SANDBOX_REMOTE_LIBEXEC").map(|d| PathBuf::from(d).join(&filename)),
        std::env::current_exe()
            .ok()
            .and_then(|e| e.parent().and_then(Path::parent).map(Path::to_path_buf))
            .map(|p| p.join("libexec/agent-sandbox").join(&filename)),
    ];
    for candidate in candidates.into_iter().flatten() {
        if candidate.is_file() {
            return std::fs::read(candidate);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("cannot locate remote supervisor binary {filename}"),
    ))
}

/// Probe the remote host architecture, upload the static supervisor binary if
/// absent or mismatched, and exec it with `--v10`.
async fn bootstrap_and_spawn(
    env: &BrokerEnv,
    route: &SshRoute,
    stderr_fd: OwnedFd,
) -> io::Result<SpawnedSupervisor> {
    // 1. Detect remote arch with system-only PATH (immune to trojan $HOME/bin).
    let arch_out = run_ssh(
        env,
        route,
        "/bin/sh -c 'PATH=/run/current-system/sw/bin:/usr/bin:/bin; printf ASBX_ARCH:; uname -m'"
            .into(),
        "remote arch probe timed out",
    )
    .await?;
    if !arch_out.status.success() {
        return Err(io::Error::other(format!(
            "remote arch probe failed: {}",
            String::from_utf8_lossy(&arch_out.stderr).trim()
        )));
    }
    let arch_stdout = String::from_utf8_lossy(&arch_out.stdout);
    let arch = arch_stdout
        .lines()
        .find_map(|line| line.split_once("ASBX_ARCH:").map(|(_, a)| a.trim()))
        .ok_or_else(|| io::Error::other("remote arch probe produced no architecture"))?;

    let binary = find_supervisor_binary(arch)?;
    let digest_hex = sha256_hex(&binary);
    let size = binary.len();

    // 2. Single-line portable POSIX bootstrap (works under tcsh/csh/fish and
    // tolerates setgid NFS $HOME mode 2700). The command keeps the login PATH.
    let bootstrap_script = format!(
        "/bin/sh -c 'set -eu; login_path=${{PATH-}}; \
         PATH=/run/current-system/sw/bin:/usr/bin:/bin; dir=\"$HOME/.agent-sandbox-remote\"; \
         bin=\"$dir/{arch}-{digest_hex}\"; mkdir -p -m 700 \"$dir\"; uid=$(id -u); st=$(stat -c \
         \"%u:%a\" \"$dir\"); case \"$st\" in \"$uid:700\"|\"$uid:2700\") ;; *) exit 125 ;; esac; \
         if [ -x \"$bin\" ] && [ \"$(sha256sum < \"$bin\" | cut -d\" \" -f1)\" = \"{digest_hex}\" \
         ]; then printf \"ASBX_BOOT_OK\\n\"; else printf \"ASBX_BOOT_UP\\n\"; tmp=$(mktemp \
         \"$dir/.stage.XXXXXX\"); trap \"rm -f \\\"$tmp\\\"\" EXIT; head -c {size} > \"$tmp\"; [ \
         \"$(sha256sum < \"$tmp\" | cut -d\" \" -f1)\" = \"{digest_hex}\" ]; chmod 700 \"$tmp\"; \
         mv -f \"$tmp\" \"$bin\"; trap - EXIT; fi; PATH=$login_path; exec \"$bin\" --v10'"
    );

    let mut ssh_args = locked_ssh_args(env, route);
    ssh_args.push(bootstrap_script);
    let mut child = Command::new("ssh")
        .args(&ssh_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(stderr_fd))
        .kill_on_drop(true)
        .spawn()?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("ssh stdin unavailable"))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("ssh stdout unavailable"))?;

    // Wait for either ASBX_BOOT_OK\n or ASBX_BOOT_UP\n.
    let mut line = Vec::new();
    let needs_upload = read_boot_until(
        &mut stdout,
        |b| match b {
            b'\n' if line.ends_with(b"ASBX_BOOT_OK") => Some(false),
            b'\n' if line.ends_with(b"ASBX_BOOT_UP") => Some(true),
            b'\n' => {
                line.clear();
                None
            }
            b'\r' => None,
            _ => {
                line.push(b);
                None
            }
        },
        "remote bootstrap output exceeded 64 KiB",
    )
    .await?;
    if needs_upload {
        stdin.write_all(&binary).await?;
        stdin.flush().await?;
    }

    // Scan to supervisor's unambiguous magic banner before reading frames
    // (tolerating `.bashrc` / MOTD text emitted before our helper starts).
    let mut matched = 0_usize;
    read_boot_until(
        &mut stdout,
        |b| {
            if b == MAGIC_BANNER[matched] {
                matched += 1;
                (matched == MAGIC_BANNER.len()).then_some(())
            } else {
                matched = usize::from(b == MAGIC_BANNER[0]);
                None
            }
        },
        "remote bootstrap banner exceeded 64 KiB without marker",
    )
    .await?;

    let mut boot_slab = bytes::BytesMut::with_capacity(1024);
    let ready = read_frame(&mut stdout, &mut boot_slab)
        .await?
        .ok_or_else(|| eof("supervisor closed early"))?;
    if ready.kind != b'R' {
        return Err(invalid_data("expected supervisor ready frame"));
    }
    let remote_home = PathBuf::from(
        String::from_utf8(ready.payload.into_vec())
            .map_err(|_| invalid_data("non-UTF-8 remote HOME"))?,
    );
    if !remote_home.is_absolute() {
        return Err(invalid_data("remote HOME is not absolute"));
    }
    Ok(SpawnedSupervisor {
        child,
        stdin,
        stdout,
        remote_home,
    })
}

struct SpawnedSupervisor {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
    remote_home: PathBuf,
}

// ---------------------------------------------------------------------------
// Safe remote read-only prefix computation for supervisor fast-path cache
// ---------------------------------------------------------------------------

fn resolve_remote_rule_path(
    rule_path: &Path,
    remote_home: &Path,
    workspace: Option<&Path>,
) -> Option<PathBuf> {
    if let Ok(rest) = rule_path.strip_prefix("~") {
        Some(remote_home.join(rest))
    } else if let Ok(rest) = rule_path.strip_prefix(".") {
        Some(workspace?.join(rest))
    } else {
        rule_path.is_absolute().then(|| rule_path.to_path_buf())
    }
}

fn paths_could_overlap(
    prefix: &Path,
    deny_rule: &Path,
    remote_home: &Path,
    workspace: Option<&Path>,
) -> bool {
    let Some(resolved) = resolve_remote_rule_path(deny_rule, remote_home, workspace) else {
        // Cannot resolve (e.g. `./` without workspace): fail safe and assume
        // overlap.
        return true;
    };
    let check_path = if agent_sandbox_core::contains_glob_syntax(&resolved.to_string_lossy()) {
        let lit: PathBuf = resolved
            .components()
            .take_while(|c| {
                !agent_sandbox_core::contains_glob_syntax(&c.as_os_str().to_string_lossy())
            })
            .map(|c| c.as_os_str())
            .collect();
        if lit.as_os_str().is_empty() || lit == Path::new("/") {
            return true;
        }
        lit
    } else {
        resolved
    };
    prefix.starts_with(&check_path) || check_path.starts_with(prefix)
}

/// Compute literal absolute prefixes that are 100% safe to fast-allow for `'r'`
/// reads inside `remote-supervisor` (zero overlapping deny rules or protected
/// `$HOME` paths), encoded as newline-delimited bytes for frame `'K'`.
fn compute_safe_read_prefixes(
    host: &RemoteHost,
    group_deny: &GroupDenySet,
    remote_home: &Path,
    nix_store_read_allowed: bool,
) -> Vec<u8> {
    let workspace = host.workspace_root(remote_home);
    let mut candidates = BTreeSet::new();
    if nix_store_read_allowed {
        candidates.insert(PathBuf::from("/nix/store"));
    }
    for rule in &host.filesystem.allow {
        if rule.access.covers(FileAccess::Read)
            && !agent_sandbox_core::contains_glob_syntax(&rule.path.to_string_lossy())
            && let Some(r) = resolve_remote_rule_path(&rule.path, remote_home, workspace.as_deref())
        {
            candidates.insert(r);
        }
    }
    let denies: Vec<&Path> = host
        .filesystem
        .deny
        .iter()
        .chain(group_deny.rules.filesystem.deny.iter())
        .filter(|rule| rule.access.covers(FileAccess::Read))
        .map(|rule| rule.path.as_path())
        .collect();

    let mut payload = Vec::new();
    let mut listed = 0;
    for p in candidates {
        // Never fast-prefix anything overlapping $HOME (protected paths live
        // under $HOME; individual $HOME files still exact-path cache via 'C').
        if !p.starts_with(remote_home)
            && !remote_home.starts_with(&p)
            && p != Path::new("/")
            && !p.starts_with("/dev")
            && !denies
                .iter()
                .any(|d| paths_could_overlap(&p, d, remote_home, workspace.as_deref()))
        {
            let line = p.as_os_str().as_encoded_bytes();
            // What does not fit is reviewed on each access instead.
            if listed < MAX_SAFE_PREFIXES && payload.len() + line.len() < MAX_RUNTIME_FRAME {
                payload.extend_from_slice(line);
                payload.push(b'\n');
                listed += 1;
            }
        }
    }
    payload
}

/// Compute HTTP/HTTPS interception port map from the effective remote host
/// rules (`b'H'` for HTTP-only ports, `b'S'` for HTTPS/QUIC ports).
fn intercept_ports(host: &RemoteHost, group_deny: &GroupDenySet) -> HashMap<u16, u8> {
    let mut ports = HashMap::from([(80, b'H'), (443, b'S')]);
    for rule in host
        .network
        .http
        .allow
        .iter()
        .chain(&host.network.http.deny)
        .chain(&group_deny.rules.network.http.deny)
    {
        if let Ok(target) = rule.target() {
            let kind = if target.url.scheme == HttpScheme::Https {
                b'S'
            } else {
                b'H'
            };
            let entry = ports
                .entry(target.url.authority.port_number())
                .or_insert(kind);
            if kind == b'S' {
                *entry = b'S';
            }
        }
    }
    ports
}

fn merged_host_for(remote_hosts: &RemoteHosts, aliases: &[String]) -> Option<RemoteHost> {
    remote_hosts
        .iter()
        .filter(|(k, _)| entry_matches(k, aliases))
        .fold(None::<RemoteHost>, |mut acc, (_, rules)| {
            acc.get_or_insert_with(RemoteHost::default).merge(rules);
            acc
        })
}

// ---------------------------------------------------------------------------
// Per-session shared state & stream table
// ---------------------------------------------------------------------------

struct StreamEndpoint {
    tx: mpsc::Sender<StreamInbound>,
    credit_notify: Arc<Notify>,
    send: SendState,
    udp: bool,
}

/// The broker-to-supervisor half of a stream.
enum SendState {
    Open {
        credit: u32,
        /// Waiting for the supervisor's `'j'` on a broker-opened upstream.
        connected_tx: Option<oneshot::Sender<bool>>,
    },
    /// Nothing more is sent on this stream.
    Closed,
}

/// Answer to a sender asking for credit.
enum CreditClaim {
    /// Bytes reserved for the sender.
    Granted(u32),
    /// Nothing more is sent on this stream.
    Closed,
    /// Not enough credit: ask again once this resolves. It is registered while
    /// the stream table is locked, so a grant that follows cannot be missed.
    Wait(OwnedNotified),
}

impl StreamEndpoint {
    fn close_with_error(&mut self, send_error: bool) {
        if let SendState::Open {
            connected_tx: Some(tx),
            ..
        } = std::mem::replace(&mut self.send, SendState::Closed)
        {
            let _ = tx.send(false);
        }
        if send_error {
            let _ = self.tx.try_send(StreamInbound::Error);
        }
        self.credit_notify.notify_waiters();
    }

    fn connected(&mut self) {
        if let SendState::Open { connected_tx, .. } = &mut self.send
            && let Some(tx) = connected_tx.take()
        {
            let _ = tx.send(true);
        }
    }

    /// Take between `min` and `max` bytes of credit.
    fn claim_credit(&mut self, min: u32, max: u32) -> CreditClaim {
        match &mut self.send {
            SendState::Closed => CreditClaim::Closed,
            SendState::Open { credit, .. } if *credit < min => {
                CreditClaim::Wait(Arc::clone(&self.credit_notify).notified_owned())
            }
            SendState::Open { credit, .. } => {
                let granted = max.min(*credit);
                *credit -= granted;
                CreditClaim::Granted(granted)
            }
        }
    }

    fn add_credit(&mut self, delta: u32) {
        if let SendState::Open { credit, .. } = &mut self.send {
            *credit = credit.saturating_add(delta);
            self.credit_notify.notify_waiters();
        }
    }

    /// Resolves on the next credit return, while sent data is unacknowledged.
    fn unacknowledged(&self) -> Option<OwnedNotified> {
        matches!(self.send, SendState::Open { credit, .. } if credit < STREAM_WINDOW)
            .then(|| Arc::clone(&self.credit_notify).notified_owned())
    }
}

fn insert_endpoint(
    streams: &mut HashMap<u16, Option<StreamEndpoint>>,
    id: u16,
    connected_tx: Option<oneshot::Sender<bool>>,
    udp: bool,
) -> mpsc::Receiver<StreamInbound> {
    let (tx, rx) = mpsc::channel(128);
    streams.insert(
        id,
        Some(StreamEndpoint {
            tx,
            credit_notify: Arc::new(Notify::new()),
            send: SendState::Open {
                credit: STREAM_WINDOW,
                connected_tx,
            },
            udp,
        }),
    );
    rx
}

struct PairChannels {
    upstream_id: u16,
    client_rx: mpsc::Receiver<StreamInbound>,
    upstream_rx: mpsc::Receiver<StreamInbound>,
    connected_rx: oneshot::Receiver<bool>,
}

enum StreamInbound {
    Data(StreamData),
    Eof,
    Error,
}

/// A supervisor `'x'` payload, kept in the received frame's buffer: the
/// two-byte stream id followed by the data.
struct StreamData(Bytes);

impl StreamData {
    fn bytes(&self) -> &[u8] {
        &self.0[2..]
    }

    fn into_bytes(self) -> Bytes {
        self.0.slice(2..)
    }

    /// The same data as an `'x'` frame for stream `id`.
    fn forward_to(self, id: u16) -> Outbound {
        Outbound::stream(b'x', id).body(self.0.slice(2..))
    }
}

struct NetworkReviewHint {
    program: String,
    hosts_name: Option<String>,
}

impl NetworkReviewHint {
    fn into_review(self, protocol: FlowProtocol) -> NetworkReview {
        NetworkReview {
            protocol,
            program: self.program,
            hosts_name: self.hosts_name,
        }
    }
}

struct PolicyCacheState {
    /// Declared aliases of the destination account.
    destinations: Arc<[String]>,
    /// The alias connected through.
    route: SshRoute,
    snapshot: RemotePolicySnapshot,
    host: RemoteHost,
    /// Shared so a check can borrow its deny paths after the lock is
    /// released.
    group_deny: Arc<GroupDenySet>,
    ports: HashMap<u16, u8>,
    /// The last refresh failed: the supervisor holds no cached decision until
    /// one succeeds.
    stale: bool,
}

struct PendingProxyReview {
    ready_tx: oneshot::Sender<NetworkReviewHint>,
    done_rx: oneshot::Receiver<bool>,
}

/// Why a session ends other than by the remote command finishing.
enum SessionEnd {
    /// The caller is gone, or closed its stdout.
    Abandoned,
    /// Policy no longer allows the session.
    Revoked(io::Error),
}

/// The names observed for one address. `policyd` accepts at most
/// `MAX_ALIASES`, so the newest are presented and older ones are only screened
/// for denies.
struct AddressNames {
    presented: Vec<String>,
    older: Vec<String>,
    /// The HTTP request's host, which every set of names must include.
    required: Option<String>,
}

impl AddressNames {
    fn all_iter(&self) -> impl Iterator<Item = &str> + Clone {
        self.presented.iter().chain(&self.older).map(String::as_str)
    }
}

/// Cancels the prompts of one session.
#[derive(Default)]
struct PromptCancel {
    ended: AtomicBool,
    notify: Notify,
}

impl PromptCancel {
    /// Cancel the prompts waiting now.
    fn interrupt(&self) {
        self.notify.notify_waiters();
    }

    /// Cancel the prompts waiting now and every later one: the session is
    /// over.
    fn end(&self) {
        self.ended.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    fn has_ended(&self) -> bool {
        self.ended.load(Ordering::SeqCst)
    }

    /// Wait for the next [`interrupt`](Self::interrupt), or not at all once
    /// the session has ended.
    async fn cancelled(&self) {
        // Registered before the flag is read, so an end in between wakes it.
        let notified = self.notify.notified();
        if !self.has_ended() {
            notified.await;
        }
    }
}

struct SessionShared {
    env: Arc<BrokerEnv>,
    policyd: Arc<PolicydClient>,
    caller: CallerIdentity,
    /// The destination account, fixed for the session.
    target: ResolvedTarget,
    inventory: InventoryCache,
    operation: Operation,
    remote_home: Arc<Path>,
    freeze_key: Arc<Path>,
    frame_tx: mpsc::Sender<Outbound>,
    policy: Mutex<PolicyCacheState>,
    dns: StdMutex<DnsCache>,
    streams: Mutex<HashMap<u16, Option<StreamEndpoint>>>,
    /// One proxy review at a time: the supervisor tracks a single pending `'q'`
    /// per stream.
    review_turn: Mutex<()>,
    // Pending 'q' review waiting for supervisor's 'q' -> 'f' handshake.
    pending_q_reviews: Mutex<HashMap<u16, PendingProxyReview>>,
    prompt_cancel: PromptCancel,
    end_tx: mpsc::Sender<SessionEnd>,
}

impl SessionShared {
    async fn send(&self, frame: Outbound) -> bool {
        self.frame_tx.send(frame).await.is_ok()
    }

    async fn tag(&self, kind: u8) -> bool {
        self.send(Outbound::tag(kind)).await
    }

    async fn reply_bool(&self, allowed: bool) {
        let _ = self.tag(if allowed { b'+' } else { b'-' }).await;
    }

    /// End the session for a reason its frame stream does not carry.
    fn end(&self, reason: SessionEnd) {
        // A full channel means an end is already pending, which is as good.
        if self.end_tx.try_send(reason).is_err() {
            debug!("remote session is already ending");
        }
    }

    /// End the session because policy no longer allows it.
    fn revoke(&self, reason: &'static str) -> io::Error {
        self.end(SessionEnd::Revoked(denied(reason)));
        denied(reason)
    }

    /// Bring the policy up to date. If it changed, the remote supervisor's
    /// cache is invalidated (`'I'`) and new safe read prefixes are pushed
    /// (`'K'`). While it cannot be refreshed the supervisor keeps no cached
    /// decision at all.
    async fn refresh_policy(&self) -> io::Result<()> {
        // Slots reserved before locking keep `'I'` and `'K'` in policy order
        // without waiting on the channel while the policy is locked.
        let frames = self
            .frame_tx
            .reserve_many(2)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "SSH channel closed"))?;
        let mut current = self.policy.lock().await;
        let mut push = None;
        let result = match self.apply_policy(&mut current).await {
            Ok(prefixes) => {
                push = prefixes;
                Ok(())
            }
            Err(err) => {
                if !current.stale {
                    warn!(%err, "remote policy refresh failed; dropping cached decisions");
                    current.stale = true;
                    push = Some(Vec::new());
                }
                Err(err)
            }
        };
        if let Some(prefixes) = push {
            let update = [
                Outbound::tag(b'I'),
                Outbound::tag(b'K').body(Bytes::from(prefixes)),
            ];
            frames
                .zip(update)
                .for_each(|(slot, frame)| slot.send(frame));
        }
        // Held across the sends, so updates reach the supervisor in order.
        drop(current);
        result
    }

    /// Apply the policy `policyd` reports now to `current`, returning the new
    /// safe read prefixes if the supervisor's cached decisions are outdated.
    async fn apply_policy(&self, current: &mut PolicyCacheState) -> io::Result<Option<Vec<u8>>> {
        let fresh = self.policyd.remote_policy(&self.caller).await?;
        // Which aliases reach the destination changes with the declared hosts
        // and with the SSH configuration.
        let declared = fresh
            .remote_hosts
            .keys()
            .map(|group| Cow::Borrowed(group.as_str()))
            .collect();
        let reached = self
            .inventory
            .resolve_unchanged(&self.env, declared)
            .await?
            .reaching(&self.target, &current.route.alias)
            .ok_or_else(|| self.revoke("SSH destination is no longer a declared remote host"))?;
        let aliases_changed = *current.destinations != *reached.aliases;
        let hosts_changed = fresh.remote_hosts != current.snapshot.remote_hosts
            || fresh.nix_store_read_allowed != current.snapshot.nix_store_read_allowed;
        if !current.stale
            && !aliases_changed
            && !hosts_changed
            && fresh.decision_generation == current.snapshot.decision_generation
        {
            return Ok(None);
        }
        let host = merged_host_for(&fresh.remote_hosts, &reached.aliases)
            .ok_or_else(|| self.revoke("remote host removed from effective policy"))?;
        current.destinations = reached.aliases.into();
        current.route = reached.route;
        if host.group_deny != current.host.group_deny {
            current.group_deny =
                Arc::new(fetch_group_denies(&self.env, &current.route, &host.group_deny).await?);
        }
        let subject = admission(&current.destinations, self.operation, &current.group_deny);
        if current.group_deny.rules.deny.contains(&self.operation)
            || !self.policyd.remote_check(&self.caller, subject).await?
        {
            return Err(self.revoke("remote operation is no longer allowed"));
        }
        let safe_prefixes = compute_safe_read_prefixes(
            &host,
            &current.group_deny,
            &self.remote_home,
            fresh.nix_store_read_allowed,
        );
        current.ports = intercept_ports(&host, &current.group_deny);
        current.snapshot = fresh;
        current.host = host;
        current.stale = false;
        Ok(Some(safe_prefixes))
    }

    /// The aliases policy is asked about.
    async fn destinations(&self) -> Arc<[String]> {
        Arc::clone(&self.policy.lock().await.destinations)
    }

    async fn probe_policy<'a>(
        &'a self,
        destinations: &'a [String],
        access: Access,
        deny_paths: Vec<Cow<'a, Path>>,
    ) -> io::Result<Probe<'a>> {
        let subject = CheckSubject {
            destinations,
            operation: Some(self.operation),
            access: Some(access),
            deny_paths,
        };
        self.policyd.remote_probe(&self.caller, subject).await
    }

    /// Whether policy denies `access` under a name it was not presented with.
    /// `access` builds the request for one set of names.
    async fn denied_under_older_names(
        &self,
        destinations: &[String],
        names: &AddressNames,
        access: &(impl Fn(Vec<String>) -> Access + Sync),
    ) -> io::Result<bool> {
        let chunk_len = MAX_ALIASES - usize::from(names.required.is_some());
        for chunk in names.older.chunks(chunk_len) {
            let screened = names.required.iter().chain(chunk).cloned().collect();
            let probe = self
                .probe_policy(destinations, access(screened), Vec::new())
                .await?;
            if matches!(probe, Probe::Decided { allowed: false, .. }) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn check_frozen<'a>(&'a self, check: PromptCheck<'a>) -> bool {
        set_remote_frozen(&self.freeze_key, true);
        let allowed = tokio::select! {
            biased;
            () = self.prompt_cancel.cancelled() => false,
            res = self.policyd.remote_prompt(&self.caller, check) => res.unwrap_or_else(|err| {
                warn!(%err, "remote prompt failed");
                false
            }),
        };
        set_remote_frozen(&self.freeze_key, false);
        allowed
    }

    async fn insert_stream_pair(&self, client_id: u16, udp: bool) -> PairChannels {
        let upstream_id = client_id + 1;
        let (conn_tx, conn_rx) = oneshot::channel();
        let mut streams = self.streams.lock().await;
        let client_rx = insert_endpoint(&mut streams, client_id, None, udp);
        let upstream_rx = insert_endpoint(&mut streams, upstream_id, Some(conn_tx), udp);
        drop(streams);
        PairChannels {
            upstream_id,
            client_rx,
            upstream_rx,
            connected_rx: conn_rx,
        }
    }

    async fn wait_upstream_connected(
        &self,
        upstream_id: u16,
        conn_rx: oneshot::Receiver<bool>,
    ) -> bool {
        let _ = self.send(Outbound::stream(b'j', upstream_id)).await;
        // The supervisor finishes no connect while a prompt freezes it.
        tokio::select! {
            connected = conn_rx => connected.unwrap_or(false),
            () = unfrozen_for(Some(&self.freeze_key), DNS_CONNECT_TIMEOUT) => false,
        }
    }

    async fn open_upstream_tcp(self: &Arc<Self>, origin_id: u16) -> io::Result<TunnelStream> {
        let mut streams = self.streams.lock().await;
        let id = (PAIRS_END..MAX_STREAMS)
            .find(|c| !streams.contains_key(c))
            .ok_or_else(|| io::Error::other("remote upstream stream table full"))?;
        let (conn_tx, conn_rx) = oneshot::channel();
        let in_rx = insert_endpoint(&mut streams, id, Some(conn_tx), false);
        drop(streams);

        let request = Outbound::stream(b'j', id).head(&origin_id.to_be_bytes());
        if !self.send(request).await {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "SSH channel closed",
            ));
        }
        let connected = tokio::select! {
            connected = conn_rx => connected.unwrap_or(false),
            () = unfrozen_for(Some(&self.freeze_key), CONNECT_TIMEOUT) => {
                self.close_stream(id).await;
                return Err(timed_out("remote upstream connect timed out"));
            }
        };
        if !connected {
            self.close_stream(id).await;
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "remote upstream connection failed",
            ));
        }
        let pair = tunnel_stream_pair(TUNNEL_STREAM_BUFFER_BYTES);
        // The bridge task runs on its own and closes the stream when done.
        drop(spawn_tcp_stream_bridge(
            Arc::clone(self),
            id,
            pair.broker,
            in_rx,
        ));
        Ok(pair.proxy)
    }

    async fn close_stream(&self, id: u16) {
        self.pending_q_reviews.lock().await.remove(&id);
        let mut streams = self.streams.lock().await;
        let removed = if id >= PAIRS_END {
            // Keep a `None` tombstone until the supervisor echoes `'z'` so the
            // ID is not reused while old frames for this slot are still in
            // flight.
            if let Some(slot) = streams.get_mut(&id)
                && let Some(mut ep) = slot.take()
            {
                ep.close_with_error(false);
                true
            } else {
                false
            }
        } else {
            let removed = streams.remove(&id).flatten().is_some();
            if let Some(mut ep) = streams.remove(&(id ^ 1)).flatten() {
                ep.close_with_error(false);
            }
            removed
        };
        drop(streams);
        if removed {
            let _ = self.send(Outbound::stream(b'z', id)).await;
        }
    }

    /// Reserve between `min` and `max` bytes of send credit, waiting for them.
    /// `None` once nothing more is sent on the stream.
    async fn wait_send_credit(&self, id: u16, min: u32, max: u32) -> Option<u32> {
        loop {
            let claim = match self.streams.lock().await.get_mut(&id) {
                Some(Some(ep)) => ep.claim_credit(min, max),
                Some(None) | None => return None,
            };
            match claim {
                CreditClaim::Granted(granted) => return Some(granted),
                CreditClaim::Closed => return None,
                CreditClaim::Wait(returned) => returned.await,
            }
        }
    }

    async fn refund_credit(&self, id: u16, unused: u32) {
        if unused > 0
            && let Some(Some(ep)) = self.streams.lock().await.get_mut(&id)
        {
            ep.add_credit(unused);
        }
    }

    /// Wait until the supervisor has written everything sent on `id`, which
    /// its credit returns acknowledge. `'z'` discards what it still holds.
    async fn drain_stream(&self, id: u16) {
        loop {
            let returned = match self.streams.lock().await.get(&id) {
                Some(Some(ep)) => ep.unacknowledged(),
                Some(None) | None => None,
            };
            let Some(returned) = returned else {
                return;
            };
            returned.await;
        }
    }

    async fn flush_credit(&self, id: u16, acked: &mut u32, force: bool) {
        if *acked >= CREDIT_FLUSH_THRESHOLD || (force && *acked > 0) {
            let ack = Outbound::stream(b'a', id).head(&acked.to_be_bytes());
            let _ = self.send(ack).await;
            *acked = 0;
        }
    }

    async fn observe_dns(&self, packet: &[u8]) {
        if let Ok(mappings) = self.policyd.remote_dns(&self.caller, packet).await {
            let mut dns = lock(&self.dns);
            for m in mappings {
                if let Ok(ip) = m.ip.parse::<IpAddr>() {
                    let canon = canonicalize_ip(ip);
                    if let Some(buf) =
                        agent_sandbox_core::StackBuf::<45>::try_fmt(format_args!("{canon}"))
                        && let Ok(key) = buf.as_str()
                    {
                        dns.remember_ephemeral(key, &m.hostname, m.ttl);
                    } else {
                        dns.remember_ephemeral(&canon.to_string(), &m.hostname, m.ttl);
                    }
                }
            }
        }
    }

    /// The names observed for `ip`. `required` is presented however old.
    fn address_names(&self, ip: IpAddr, required: Option<&str>) -> AddressNames {
        let canon = canonicalize_ip(ip);
        let ip_stack = agent_sandbox_core::StackBuf::<45>::try_fmt(format_args!("{canon}"));
        let ip_heap;
        let ip = if let Some(s) = ip_stack.as_ref().and_then(|b| b.as_str().ok()) {
            s
        } else {
            ip_heap = canon.to_string();
            ip_heap.as_str()
        };
        // Most recently remembered first.
        let mut presented: Vec<String> = lock(&self.dns)
            .live_names(ip)
            .map(|name| name.host.to_owned())
            .collect();
        let required_at = required.and_then(|host| presented.iter().position(|name| name == host));
        if let Some(at) = required_at
            && at >= MAX_ALIASES
        {
            let name = presented.remove(at);
            presented.insert(MAX_ALIASES - 1, name);
        }
        let required = required_at.and(required).map(str::to_owned);
        let older = presented.split_off(presented.len().min(MAX_ALIASES));
        // policyd expects the least recently remembered first.
        presented.reverse();
        AddressNames {
            presented,
            older,
            required,
        }
    }
}

/// What `policyd` is asked to admit `operation` with.
fn admission<'a>(
    destinations: &'a [String],
    operation: Operation,
    group_deny: &'a GroupDenySet,
) -> CheckSubject<'a> {
    CheckSubject {
        destinations,
        operation: Some(operation),
        access: None,
        deny_paths: group_deny
            .rules
            .filesystem
            .deny
            .iter()
            .map(|r| Cow::Borrowed(r.path.as_path()))
            .collect(),
    }
}

// ---------------------------------------------------------------------------
// In-process RemoteFlowHandler implementation
// ---------------------------------------------------------------------------

struct BrokerFlowHandler {
    session: Arc<SessionShared>,
    origin_id: u16,
    destination: SocketAddr,
    protocol: FlowProtocol,
    udp_upstream: StdMutex<Option<InMemoryUdpSocket>>,
}

impl RemoteFlowHandler for BrokerFlowHandler {
    fn review<'a>(
        &'a self,
        review: RemoteReview,
    ) -> Pin<Box<dyn Future<Output = Result<bool, rama_core::error::BoxError>> + Send + 'a>> {
        Box::pin(async move {
            let s = &self.session;
            s.refresh_policy()
                .await
                .map_err(rama_core::error::BoxError::from)?;
            let ip = self.destination.ip();
            let url_host = match &review {
                RemoteReview::Http(request) => match request.url.authority.host() {
                    HttpHost::Dns(host) => Some(host.as_ref()),
                    HttpHost::Ip(_) => None,
                },
                RemoteReview::RawTcp => None,
            };
            let destinations = s.destinations().await;
            let names = s.address_names(ip, url_host);
            let access_with = |names: Vec<String>| match &review {
                RemoteReview::RawTcp => Access::Connect {
                    host: ip,
                    port: self.destination.port(),
                    names,
                    review: None,
                },
                RemoteReview::Http(request) => Access::Http {
                    request: Arc::clone(request),
                    ip,
                    names,
                },
            };

            // 1. Check remote administrator group_deny locally.
            {
                let policy = s.policy.lock().await;
                let denied = match &review {
                    RemoteReview::RawTcp => policy.group_deny.denies_direct_iter(
                        ip,
                        self.destination.port(),
                        &names.all_iter(),
                    ),
                    RemoteReview::Http(request) => {
                        policy
                            .group_deny
                            .denies_http_iter(request, ip, &names.all_iter())
                    }
                };
                if denied {
                    return Ok(false);
                }
            }

            // 2. Local policyd probe FIRST: 0 SSH round trips and 0 supervisor
            // freezes for statically allowed/denied HTTP and TCP requests!
            let probe = s
                .probe_policy(
                    &destinations,
                    access_with(names.presented.clone()),
                    Vec::new(),
                )
                .await
                .map_err(rama_core::error::BoxError::from)?;
            if matches!(probe, Probe::Decided { allowed: false, .. })
                || s.denied_under_older_names(&destinations, &names, &access_with)
                    .await
                    .map_err(rama_core::error::BoxError::from)?
            {
                return Ok(false);
            }
            let mut check = match probe {
                Probe::Decided { allowed, .. } => return Ok(allowed),
                Probe::Miss(check) => check,
            };

            // 3. Interactive prompt needed: ask the supervisor to let the
            // frame loop freeze it ('q'), one proxy review at a time.
            let _turn = s.review_turn.lock().await;
            let (ready_tx, ready_rx) = oneshot::channel();
            let (done_tx, done_rx) = oneshot::channel();
            s.pending_q_reviews
                .lock()
                .await
                .insert(self.origin_id, PendingProxyReview { ready_tx, done_rx });
            if !s.send(Outbound::stream(b'q', self.origin_id)).await {
                s.pending_q_reviews.lock().await.remove(&self.origin_id);
                return Ok(false);
            }
            // Another prompt may hold the frame loop: its frozen time does
            // not count.
            let hint = tokio::select! {
                hint = ready_rx => hint.ok(),
                () = unfrozen_for(Some(&s.freeze_key), REVIEW_ACK_TIMEOUT) => None,
            };
            let Some(hint) = hint else {
                return Ok(false);
            };
            check.set_network_review(hint.into_review(self.protocol));
            let allowed = s.check_frozen(check).await;
            let _ = done_tx.send(allowed);
            Ok(allowed)
        })
    }

    fn open_upstream_tcp<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<TunnelStream, rama_core::error::BoxError>> + Send + 'a>>
    {
        Box::pin(async move {
            self.session
                .open_upstream_tcp(self.origin_id)
                .await
                .map_err(rama_core::error::BoxError::from)
        })
    }

    fn open_upstream_udp(&self) -> Result<InMemoryUdpSocket, rama_core::error::BoxError> {
        lock(&self.udp_upstream)
            .take()
            .ok_or_else(|| rama_core::error::BoxError::from("remote UDP upstream already taken"))
    }
}

enum InboundSink {
    Tcp(tokio::io::WriteHalf<DuplexStream>),
    Udp(mpsc::Sender<Bytes>),
}

async fn pump_inbound(
    session: &SessionShared,
    id: u16,
    mut in_rx: mpsc::Receiver<StreamInbound>,
    mut sink: InboundSink,
) {
    let min_cost = usize::from(matches!(sink, InboundSink::Udp(_)));
    let mut acked = 0_u32;
    while let Some(msg) = in_rx.recv().await {
        match msg {
            StreamInbound::Data(data) => {
                let cost = u32::try_from(data.bytes().len().max(min_cost)).unwrap_or(u32::MAX);
                let ok = match &mut sink {
                    InboundSink::Tcp(w) => w.write_all(data.bytes()).await.is_ok(),
                    InboundSink::Udp(tx) => tx.send(data.into_bytes()).await.is_ok(),
                };
                if !ok {
                    break;
                }
                acked = acked.saturating_add(cost);
                session.flush_credit(id, &mut acked, in_rx.is_empty()).await;
            }
            StreamInbound::Eof => {
                if min_cost == 0 {
                    session.flush_credit(id, &mut acked, true).await;
                }
                break;
            }
            StreamInbound::Error => break,
        }
    }
    if let InboundSink::Tcp(mut w) = sink {
        let _ = w.shutdown().await;
    }
}

/// Bridge one in-memory `DuplexStream` to a supervisor sliding-window stream
/// ID (`'x'`, `'a'`, `'z'`). The returned task ends once everything written to
/// the duplex has been sent.
fn spawn_tcp_stream_bridge(
    session: Arc<SessionShared>,
    id: u16,
    duplex: DuplexStream,
    in_rx: mpsc::Receiver<StreamInbound>,
) -> tokio::task::JoinHandle<()> {
    let (mut read_half, write_half) = tokio::io::split(duplex);

    // Supervisor -> Proxy direction (with sliding-window credit acks)
    let session_in = Arc::clone(&session);
    let in_task = tokio::spawn(async move {
        pump_inbound(&session_in, id, in_rx, InboundSink::Tcp(write_half)).await;
    });

    // Proxy -> Supervisor direction (honoring supervisor send_credit)
    tokio::spawn(async move {
        let mut slab = bytes::BytesMut::with_capacity(64 * 1024);
        while let Some(granted) = session.wait_send_credit(id, 1, STREAM_CHUNK_U32).await {
            let limit = usize::try_from(granted).unwrap_or(STREAM_CHUNK);
            if slab.capacity() < limit {
                slab.reserve(limit.max(64 * 1024));
            }
            let read = read_half.read_buf(&mut (&mut slab).limit(limit)).await;
            // Return what was reserved and not read.
            let used = read
                .as_ref()
                .map_or(0, |&n| u32::try_from(n).unwrap_or(granted));
            session
                .refund_credit(id, granted.saturating_sub(used))
                .await;
            match read {
                Ok(0) => {
                    // Propagate TCP half-close (EOF) cleanly without closing
                    // the whole upstream stream prematurely!
                    let _ = session.send(Outbound::stream(b'x', id)).await;
                    break;
                }
                Ok(n) => {
                    let chunk = slab.split_to(n).freeze();
                    let data = Outbound::stream(b'x', id).body(chunk);
                    if !session.send(data).await {
                        break;
                    }
                }
                Err(_) => {
                    session.close_stream(id).await;
                    return;
                }
            }
        }
        if id >= PAIRS_END {
            if let Err(err) = in_task.await {
                warn!(%err, "remote stream bridge failed");
            }
            session.drain_stream(id).await;
            session.close_stream(id).await;
        }
    })
}

fn spawn_udp_stream_bridge(
    session: Arc<SessionShared>,
    id: u16,
    inbound_tx: mpsc::Sender<Bytes>,
    mut outbound_rx: mpsc::Receiver<Bytes>,
    write_ready: Arc<Notify>,
    in_rx: mpsc::Receiver<StreamInbound>,
) {
    // Supervisor -> Quinn
    let session_in = Arc::clone(&session);
    tokio::spawn(async move {
        pump_inbound(&session_in, id, in_rx, InboundSink::Udp(inbound_tx)).await;
    });

    // Quinn -> Supervisor
    tokio::spawn(async move {
        while let Some(dgram) = outbound_rx.recv().await {
            write_ready.notify_waiters();
            // A datagram is sent whole, so it needs all of its credit.
            let cost = u32::try_from(dgram.len().max(1)).unwrap_or(1);
            if session.wait_send_credit(id, cost, cost).await.is_none()
                || !session.send(Outbound::stream(b'x', id).body(dgram)).await
            {
                break;
            }
        }
        drop(outbound_rx);
        write_ready.notify_waiters();
        session.close_stream(id).await;
    });
}

async fn relay_dns_direction(
    session: &SessionShared,
    src_id: u16,
    dst_id: u16,
    mut rx: mpsc::Receiver<StreamInbound>,
    decode_dns: bool,
) {
    let mut dns_buf = Vec::new();
    while let Some(msg) = rx.recv().await {
        match msg {
            StreamInbound::Data(data) => {
                let delta = u32::try_from(data.bytes().len()).unwrap_or(0);
                if delta > 0 {
                    let ack = Outbound::stream(b'a', src_id).head(&delta.to_be_bytes());
                    let _ = session.send(ack).await;
                }
                if decode_dns {
                    dns_buf.extend_from_slice(data.bytes());
                    while dns_buf.len() >= 2 {
                        let msg_len = usize::from(u16::from_be_bytes([dns_buf[0], dns_buf[1]]));
                        if dns_buf.len() < 2 + msg_len {
                            break;
                        }
                        session.observe_dns(&dns_buf[2..2 + msg_len]).await;
                        dns_buf.drain(..2 + msg_len);
                    }
                }
                if !session.send(data.forward_to(dst_id)).await {
                    break;
                }
            }
            StreamInbound::Eof => {
                let _ = session.send(Outbound::stream(b'x', dst_id)).await;
                break;
            }
            StreamInbound::Error => break,
        }
    }
}

fn parse_endpoint(text: &str) -> Option<SocketAddr> {
    let (ip_str, port_str) = text.split_once(' ')?;
    Some(SocketAddr::new(
        canonicalize_ip(ip_str.parse::<IpAddr>().ok()?),
        port_str.parse::<u16>().ok()?,
    ))
}

fn parse_freeze_details(payload: &[u8]) -> NetworkReviewHint {
    let mut parts = payload.splitn(2, |&b| b == 0);
    let part = |b: Option<&[u8]>| {
        b.map(|s| String::from_utf8_lossy(s).into_owned())
            .filter(|s| !s.is_empty())
    };
    NetworkReviewHint {
        program: part(parts.next()).unwrap_or_else(|| "remote".into()),
        hosts_name: part(parts.next()),
    }
}

fn poll_retry<T>(
    fd: BorrowedFd<'_>,
    flags: PollFlags,
    mut op: impl FnMut() -> io::Result<T>,
) -> Option<io::Result<T>> {
    loop {
        match op() {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                let mut pfd = [PollFd::new(fd, flags)];
                if poll(&mut pfd, PollTimeout::from(100_u16)).is_err() {
                    return None;
                }
            }
            other => return Some(other),
        }
    }
}

/// The thread forwarding local stdin as the supervisor grants credit.
struct StdinReader {
    /// Dropping it stops the thread.
    stop: io::PipeWriter,
    thread: std::thread::JoinHandle<()>,
}

fn spawn_stdin_reader(
    fd: OwnedFd,
    mut credit_rx: mpsc::Receiver<()>,
    frame_tx: mpsc::Sender<Outbound>,
) -> io::Result<StdinReader> {
    let (stopped, stop) = io::pipe()?;
    let thread = std::thread::spawn(move || {
        let file = std::fs::File::from(fd);
        let mut slab = bytes::BytesMut::with_capacity(64 * 1024);
        while credit_rx.blocking_recv().is_some() {
            if slab.capacity() < 4096 {
                slab.reserve(64 * 1024);
            }
            slab.resize(4096, 0);
            let len = loop {
                let mut fds = [
                    PollFd::new(file.as_fd(), PollFlags::POLLIN),
                    PollFd::new(stopped.as_fd(), PollFlags::POLLIN),
                ];
                match poll(&mut fds, PollTimeout::NONE) {
                    Ok(_) => {}
                    Err(Errno::EINTR) => continue,
                    Err(err) => {
                        warn!(%err, "cannot wait for local stdin");
                        break 0;
                    }
                }
                // Checked first: input arriving once the session is over
                // belongs to the caller.
                if fds[1].any().unwrap_or(true) {
                    return;
                }
                match (&file).read(&mut slab[..4096]) {
                    Ok(len) => break len,
                    Err(err)
                        if matches!(
                            err.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) => {}
                    Err(err) => {
                        debug!(%err, "local stdin failed");
                        break 0;
                    }
                }
            };
            // An empty frame is end of input.
            let body = if len == 0 {
                slab.clear();
                Bytes::new()
            } else {
                let frozen = slab.split_to(len).freeze();
                slab.clear();
                frozen
            };
            let data = Outbound::tag(b'd').body(body);
            if frame_tx.blocking_send(data).is_err() || len == 0 {
                return;
            }
        }
    });
    Ok(StdinReader { stop, thread })
}

fn spawn_stdout_writer(fd: OwnedFd, mut rx: mpsc::Receiver<Bytes>) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let file = std::fs::File::from(fd);
        while let Some(chunk) = rx.blocking_recv() {
            let mut off = 0;
            while off < chunk.len() {
                match poll_retry(file.as_fd(), PollFlags::POLLOUT, || {
                    (&file).write(&chunk[off..])
                }) {
                    Some(Ok(n)) if n > 0 => off += n,
                    _ => return,
                }
            }
        }
    })
}

/// What one admitted remote operation runs with.
pub struct RemoteSession {
    pub env: Arc<BrokerEnv>,
    pub policyd: Arc<PolicydClient>,
    pub caller: CallerIdentity,
    /// How to reach the destination.
    pub route: SshRoute,
    /// Declared aliases of the destination account, for policy matching.
    pub destinations: Vec<String>,
    /// The destination account and where its aliases are looked up again.
    pub target: ResolvedTarget,
    pub inventory: InventoryCache,
    pub parsed: ParsedRemoteCommand,
    pub initial_snapshot: RemotePolicySnapshot,
    pub roots: Arc<rustls::RootCertStore>,
    pub stdin_fd: OwnedFd,
    pub stdout_fd: OwnedFd,
    pub stderr_fd: OwnedFd,
    /// Signal bytes from `ssh-front`; end of stream means it is gone.
    pub signals: OwnedReadHalf,
}

/// Execute one admitted remote operation (`exec` or `sftp`) through the
/// remote supervisor with full policy enforcement and in-process proxy
/// inspection. Returns the remote exit code.
///
/// # Errors
/// Returns an error if bootstrap, group deny loading, policy admission, or the
/// SSH transport fails, or if policy stops allowing the session.
pub async fn run_remote_session(request: RemoteSession) -> io::Result<i32> {
    let RemoteSession {
        env,
        policyd,
        caller,
        route,
        destinations,
        target,
        inventory,
        parsed,
        initial_snapshot,
        roots,
        stdin_fd,
        stdout_fd,
        stderr_fd,
        mut signals,
    } = request;
    let initial_host = merged_host_for(&initial_snapshot.remote_hosts, &destinations)
        .ok_or_else(|| denied("destination is not configured as a remote host"))?;

    // Fetch remote administrator group_deny lists before starting the command
    // (fails closed on any fetch/parse error).
    let group_deny = fetch_group_denies(&env, &route, &initial_host.group_deny).await?;
    if group_deny.rules.deny.contains(&parsed.operation) {
        return Err(denied("remote operation denied by group deny list"));
    }

    // Check operation admission with policyd.
    let subject = admission(&destinations, parsed.operation, &group_deny);
    if !policyd.remote_check(&caller, subject).await? {
        return Err(denied("remote operation refused by policy"));
    }

    let ca = mint_session_ca()?;
    let freeze_key: Arc<Path> = PathBuf::from(format!("/remote-ssh/{}", Uuid::new_v4())).into();
    let proxy_ctx = Arc::new(RemoteSessionContext::new(
        ca.issuer,
        roots,
        Arc::clone(&freeze_key),
    ));
    let SpawnedSupervisor {
        mut child,
        mut stdin,
        mut stdout,
        remote_home,
    } = bootstrap_and_spawn(&env, &route, stderr_fd).await?;

    // Configure supervisor: CA cert ('T'), optional clock pause ('P'), initial
    // safe read prefixes ('K'), then start command ('C') or SFTP ('S').
    let trust = Outbound::tag(b'T').body(Bytes::from(ca.cert_pem));
    write_frame(&mut stdin, &trust).await?;
    if std::env::var_os("AGENT_SANDBOX_REMOTE_PAUSE_CLOCK").is_some_and(|v| v == "1") {
        write_frame(&mut stdin, &Outbound::tag(b'P')).await?;
    }
    let prefixes = compute_safe_read_prefixes(
        &initial_host,
        &group_deny,
        &remote_home,
        initial_snapshot.nix_store_read_allowed,
    );
    if !prefixes.is_empty() {
        write_frame(&mut stdin, &Outbound::tag(b'K').body(Bytes::from(prefixes))).await?;
    }
    let start = match parsed.operation {
        Operation::Sftp => Outbound::tag(b'S'),
        Operation::Exec => Outbound::tag(b'C').body(Bytes::from(parsed.command)),
    };
    write_frame(&mut stdin, &start).await?;

    let (frame_tx, mut frame_rx) = mpsc::channel::<Outbound>(512);
    let writer_task = tokio::spawn(async move {
        while let Some(frame) = frame_rx.recv().await {
            if write_frame(&mut stdin, &frame).await.is_err() {
                break;
            }
        }
    });

    let initial_ports = intercept_ports(&initial_host, &group_deny);
    let (end_tx, mut end_rx) = mpsc::channel(1);
    let session = Arc::new(SessionShared {
        env,
        policyd,
        caller,
        target,
        inventory,
        operation: parsed.operation,
        remote_home: remote_home.into(),
        freeze_key,
        frame_tx,
        policy: Mutex::new(PolicyCacheState {
            destinations: destinations.into(),
            route,
            snapshot: initial_snapshot,
            host: initial_host,
            group_deny: Arc::new(group_deny),
            ports: initial_ports,
            stale: false,
        }),
        dns: StdMutex::new(DnsCache::new(None::<PathBuf>, 600)),
        streams: Mutex::new(HashMap::new()),
        review_turn: Mutex::new(()),
        pending_q_reviews: Mutex::new(HashMap::new()),
        prompt_cancel: PromptCancel::default(),
        end_tx,
    });

    let (stdin_credit_tx, stdin_credit_rx) = mpsc::channel::<()>(16);
    let stdin_reader = spawn_stdin_reader(stdin_fd, stdin_credit_rx, session.frame_tx.clone())?;
    let (stdout_tx, stdout_rx) = mpsc::channel::<Bytes>(64);
    let stdout_writer = spawn_stdout_writer(stdout_fd, stdout_rx);

    // Forward signals from ssh-front (SIGINT/SIGTERM/SIGHUP), and end the
    // session if ssh-front disconnects.
    let sig_s = Arc::clone(&session);
    let sig_task = tokio::spawn(async move {
        let mut buf = [0_u8; 64];
        loop {
            match signals.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    sig_s.prompt_cancel.end();
                    let term = u8::try_from(libc::SIGTERM).unwrap_or(15);
                    let terminate = sig_s.send(Outbound::tag(b's').head(&[term]));
                    if tokio::time::timeout(FRONT_GONE_GRACE, terminate)
                        .await
                        .is_err()
                    {
                        debug!("remote channel stalled; not waiting to deliver SIGTERM");
                    }
                    // The command may ignore it.
                    tokio::time::sleep(FRONT_GONE_GRACE).await;
                    sig_s.end(SessionEnd::Abandoned);
                    break;
                }
                Ok(n) => {
                    for &sig in &buf[..n] {
                        if matches!(sig as i32, libc::SIGINT | libc::SIGTERM | libc::SIGHUP) {
                            let _ = sig_s.send(Outbound::tag(b's').head(&[sig])).await;
                            if matches!(sig as i32, libc::SIGINT | libc::SIGTERM) {
                                sig_s.prompt_cancel.interrupt();
                            }
                        }
                    }
                }
            }
        }
    });

    // Background policy generation watcher: invalidates supervisor cache
    // promptly even if no network request happens between file opens.
    let watch_s = Arc::clone(&session);
    let watch_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(500));
        loop {
            interval.tick().await;
            if watch_s.prompt_cancel.has_ended() {
                break;
            }
            if let Err(err) = watch_s.refresh_policy().await {
                debug!(%err, "remote policy refresh failed; retrying");
            }
        }
    });

    // Main supervisor stdout frame dispatcher.
    let mut frames = FrameLoop {
        session: &session,
        proxy_ctx: &proxy_ctx,
        stdout: &mut stdout,
        read_slab: bytes::BytesMut::with_capacity(64 * 1024),
        stdout_tx: &stdout_tx,
        stdin_credit_tx: &stdin_credit_tx,
    };
    let ended = tokio::select! {
        biased;
        Some(reason) = end_rx.recv() => Err(reason),
        result = frames.run() => Ok(result),
    };

    // Teardown: abort background tasks, close every stream and drop `session`
    // before joining `writer_task`. A caller that is gone no longer drains
    // stdout.
    let front_gone = session.prompt_cancel.has_ended();
    session.prompt_cancel.end();
    proxy_ctx.shutdown.notify_waiters();
    set_remote_frozen(&session.freeze_key, false);
    sig_task.abort();
    watch_task.abort();
    writer_task.abort();
    let streams = std::mem::take(&mut *session.streams.lock().await);
    for mut stream in streams.into_values().flatten() {
        stream.close_with_error(false);
    }
    drop((session, stdin_credit_tx, stdout_tx));
    let _ = writer_task.await;
    // Stopped before the caller gets its reply, so its later input stays
    // unread.
    drop(stdin_reader.stop);
    join_thread(stdin_reader.thread).await?;
    match ended {
        Ok(result) => {
            if !front_gone {
                join_thread(stdout_writer).await?;
            }
            if result.is_err() {
                child.kill().await?;
            }
            let status = child.wait().await?;
            result?;
            Ok(status.code().unwrap_or(255))
        }
        Err(SessionEnd::Abandoned) => {
            child.kill().await?;
            Ok(255)
        }
        Err(SessionEnd::Revoked(err)) => {
            child.kill().await?;
            Err(err)
        }
    }
}

async fn join_thread(thread: std::thread::JoinHandle<()>) -> io::Result<()> {
    tokio::task::spawn_blocking(move || thread.join())
        .await?
        .map_err(|_| io::Error::other("remote stdio thread panicked"))
}

struct FrameLoop<'a> {
    session: &'a Arc<SessionShared>,
    proxy_ctx: &'a Arc<RemoteSessionContext>,
    stdout: &'a mut ChildStdout,
    read_slab: bytes::BytesMut,
    stdout_tx: &'a mpsc::Sender<Bytes>,
    stdin_credit_tx: &'a mpsc::Sender<()>,
}

impl FrameLoop<'_> {
    async fn run(&mut self) -> io::Result<()> {
        while let Some(frame) = read_frame(self.stdout, &mut self.read_slab).await? {
            let Some(frame) = self.dispatch_bg(frame).await else {
                continue;
            };
            match frame.kind {
                b'q' => self.handle_proxy_freeze_review(&frame.payload).await?,
                b'r' | b'w' | b'b' | b'l' | b'R' | b'W' | b'B' => {
                    self.handle_path_decision(frame.kind, frame.payload.into_vec())
                        .await?;
                }
                b'c' | b'u' | b't' => {
                    self.handle_connect_decision(frame.kind, &frame.payload)
                        .await?;
                }
                other => {
                    warn!(kind = other, "unknown frame from remote supervisor");
                    return Err(invalid_data("unknown supervisor frame"));
                }
            }
        }
        Ok(())
    }

    async fn dispatch_bg(&self, frame: Frame) -> Option<Frame> {
        let p = &frame.payload;
        match frame.kind {
            b'o' => {
                if self
                    .stdout_tx
                    .send(frame.payload.into_bytes())
                    .await
                    .is_err()
                {
                    // The caller closed its stdout: nothing can reach it.
                    self.session.end(SessionEnd::Abandoned);
                }
            }
            b'i' => {
                let _ = self.stdin_credit_tx.try_send(());
            }
            b'D' => self.session.observe_dns(&frame.payload).await,
            b'v' if p.len() >= 4 => handle_new_stream(self.session, self.proxy_ctx, p).await,
            b'j' | b'e' | b'z' if p.len() == 2 => {
                let id = u16::from_be_bytes([p[0], p[1]]);
                let mut streams = self.session.streams.lock().await;
                if frame.kind == b'z' {
                    if let Some(Some(mut ep)) = streams.remove(&id) {
                        ep.close_with_error(false);
                    }
                } else if let Some(Some(ep)) = streams.get_mut(&id) {
                    if frame.kind == b'e' {
                        ep.close_with_error(true);
                    } else {
                        ep.connected();
                    }
                }
                drop(streams);
            }
            b'a' if p.len() == 6 => {
                let id = u16::from_be_bytes([p[0], p[1]]);
                let delta = u32::from_be_bytes([p[2], p[3], p[4], p[5]]);
                if let Some(Some(ep)) = self.session.streams.lock().await.get_mut(&id) {
                    ep.add_credit(delta);
                }
            }
            b'x' if p.len() >= 2 => {
                let id = u16::from_be_bytes([p[0], p[1]]);
                let streams = self.session.streams.lock().await;
                if let Some(Some(ep)) = streams.get(&id) {
                    let (tx, is_eof) = (ep.tx.clone(), p.len() == 2 && !ep.udp);
                    drop(streams);
                    let msg = if is_eof {
                        StreamInbound::Eof
                    } else {
                        StreamInbound::Data(StreamData(frame.payload.into_bytes()))
                    };
                    let _ = tx.send(msg).await;
                }
            }
            _ => return Some(frame),
        }
        None
    }

    /// Read the supervisor's `'f'` freeze acknowledgement while dispatching any
    /// in-flight background frames (`'o'`, `'i'`, `'D'`, `'v'`, `'j'`, `'e'`,
    /// `'z'`, `'a'`, `'x'`) without dropping them.
    async fn request_remote_freeze(&mut self) -> io::Result<NetworkReviewHint> {
        if !self.session.tag(b'f').await {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "SSH channel closed",
            ));
        }
        loop {
            let frame = read_frame(self.stdout, &mut self.read_slab)
                .await?
                .ok_or_else(|| eof("supervisor closed while freezing"))?;
            if frame.kind == b'f' {
                return Ok(parse_freeze_details(&frame.payload));
            }
            let _ = self.dispatch_bg(frame).await;
        }
    }

    /// Freeze the remote command and prompt. Every freeze happens here, one
    /// at a time, as the supervisor's frames are handled.
    async fn freeze_check(
        &mut self,
        mut check: PromptCheck<'_>,
        protocol: Option<FlowProtocol>,
    ) -> io::Result<bool> {
        let hint = self.request_remote_freeze().await?;
        if let Some(protocol) = protocol {
            check.set_network_review(hint.into_review(protocol));
        }
        Ok(self.session.check_frozen(check).await)
    }

    async fn handle_proxy_freeze_review(&mut self, payload: &[u8]) -> io::Result<()> {
        let origin_id = std::str::from_utf8(payload)
            .ok()
            .and_then(|s| s.parse::<u16>().ok());
        let pending = match origin_id {
            Some(id) => self.session.pending_q_reviews.lock().await.remove(&id),
            None => None,
        };
        // A review nobody awaits any more needs no freeze.
        let Some(pending) = pending.filter(|pending| !pending.ready_tx.is_closed()) else {
            self.session.reply_bool(false).await;
            return Ok(());
        };
        let hint = self.request_remote_freeze().await?;
        let _ = pending.ready_tx.send(hint);
        self.session
            .reply_bool(pending.done_rx.await.unwrap_or(false))
            .await;
        Ok(())
    }

    async fn handle_path_decision(&mut self, kind: u8, payload: Vec<u8>) -> io::Result<()> {
        let Ok(path) = String::from_utf8(payload).map(PathBuf::from) else {
            // Reject non-UTF-8 remote paths cleanly instead of crashing the
            // session.
            self.session.reply_bool(false).await;
            return Ok(());
        };
        let session = self.session;
        if let Err(err) = session.refresh_policy().await {
            debug!(%err, "refusing a path access while remote policy is stale");
            session.reply_bool(false).await;
            return Ok(());
        }
        let home = Arc::clone(&session.remote_home);
        let access = match kind {
            b'r' | b'w' | b'b' | b'l' => Access::File {
                path,
                home,
                workspace: None,
                access: match kind {
                    b'r' => FileAccess::Read,
                    b'w' => FileAccess::Write,
                    b'b' => FileAccess::ReadWrite,
                    _ => FileAccess::Execute,
                },
            },
            _ => Access::Device {
                path,
                home,
                workspace: None,
                access: ResourceAccess::Device(match kind {
                    b'R' => DeviceAccess::Read,
                    b'W' => DeviceAccess::Write,
                    _ => DeviceAccess::ReadWrite,
                }),
            },
        };
        let policy = session.policy.lock().await;
        if policy.group_deny.denies_access(&access) {
            drop(policy);
            let _ = session.tag(b'N').await;
            return Ok(());
        }
        let group_deny = Arc::clone(&policy.group_deny);
        let destinations = Arc::clone(&policy.destinations);
        drop(policy);
        let deny_paths = group_deny.deny_paths_for(&access);

        let probe = match session
            .probe_policy(&destinations, access, deny_paths)
            .await
        {
            Ok(probe) => probe,
            Err(err) => {
                warn!(%err, "remote path check failed");
                session.reply_bool(false).await;
                return Ok(());
            }
        };
        let reply = match probe {
            Probe::Decided {
                allowed: true,
                cacheable: true,
            } => b'C',
            Probe::Decided {
                allowed: true,
                cacheable: false,
            } => b'+',
            Probe::Decided {
                allowed: false,
                cacheable: true,
            } => b'N',
            Probe::Decided {
                allowed: false,
                cacheable: false,
            } => b'-',
            Probe::Miss(check) => {
                let allowed = self.freeze_check(check, None).await?;
                // A deny chosen for the whole session narrows what the
                // supervisor may read unasked, from this reply on.
                if let Err(err) = session.refresh_policy().await {
                    debug!(%err, "remote policy is stale after a prompt");
                }
                if allowed { b'+' } else { b'-' }
            }
        };
        let _ = self.session.tag(reply).await;
        Ok(())
    }

    async fn handle_connect_decision(&mut self, kind: u8, payload: &[u8]) -> io::Result<()> {
        let Some(destination) = std::str::from_utf8(payload).ok().and_then(parse_endpoint) else {
            self.session.reply_bool(false).await;
            return Ok(());
        };
        let session = self.session;
        if let Err(err) = session.refresh_policy().await {
            debug!(%err, "refusing a connection while remote policy is stale");
            session.reply_bool(false).await;
            return Ok(());
        }
        let names = session.address_names(destination.ip(), None);
        let access_with = |names: Vec<String>| Access::Connect {
            host: destination.ip(),
            port: destination.port(),
            names,
            review: None,
        };
        let policy = session.policy.lock().await;
        if policy.group_deny.denies_direct_iter(
            destination.ip(),
            destination.port(),
            &names.all_iter(),
        ) {
            drop(policy);
            self.session.reply_bool(false).await;
            return Ok(());
        }
        let intercept = policy.ports.get(&destination.port()).copied();
        let destinations = Arc::clone(&policy.destinations);
        drop(policy);

        let protocol = if kind == b'u' {
            FlowProtocol::Udp
        } else {
            FlowProtocol::Tcp
        };
        // Always pre-check direct denies (including UDP/443!) so denied
        // endpoints are rejected before allocating any stream or QUIC endpoint.
        let probe = match session
            .probe_policy(
                &destinations,
                access_with(names.presented.clone()),
                Vec::new(),
            )
            .await
        {
            Ok(probe) => probe,
            Err(err) => {
                warn!(%err, "remote connection check failed");
                self.session.reply_bool(false).await;
                return Ok(());
            }
        };
        let denied = matches!(probe, Probe::Decided { allowed: false, .. })
            || session
                .denied_under_older_names(&destinations, &names, &access_with)
                .await
                .unwrap_or_else(|err| {
                    warn!(%err, "remote connection check failed");
                    true
                });
        if denied {
            self.session.reply_bool(false).await;
            return Ok(());
        }
        // Intercept TCP streams for HTTP(S)/raw-TCP classification ('P' on HTTP
        // ports, 'A' on other non-DNS ports), and UDP on HTTPS/QUIC ports
        // ('S').
        if kind == b'c' {
            let _ = self
                .session
                .tag(if intercept.is_some() { b'P' } else { b'A' })
                .await;
            return Ok(());
        }
        if kind == b'u' && intercept == Some(b'S') {
            let _ = self.session.tag(b'S').await;
            return Ok(());
        }
        // Direct UDP (non-QUIC) or TCP DNS ('t'): decide directly.
        let allowed = match probe {
            Probe::Decided { allowed, .. } => allowed,
            Probe::Miss(check) => self.freeze_check(check, Some(protocol)).await?,
        };
        self.session.reply_bool(allowed).await;
        Ok(())
    }
}

async fn handle_new_stream(
    session: &Arc<SessionShared>,
    proxy_ctx: &Arc<RemoteSessionContext>,
    payload: &[u8],
) {
    let client_id = u16::from_be_bytes([payload[0], payload[1]]);
    let proto = payload[2];
    let Some(destination) = std::str::from_utf8(&payload[3..])
        .ok()
        .and_then(parse_endpoint)
    else {
        session.close_stream(client_id).await;
        return;
    };

    let make_flow = |protocol, secure, udp_upstream| {
        let handler = Arc::new(BrokerFlowHandler {
            session: Arc::clone(session),
            origin_id: client_id,
            destination,
            protocol,
            udp_upstream: StdMutex::new(udp_upstream),
        });
        Flow::new(destination, secure, session.freeze_key.clone(), handler)
    };
    let (s_bg, proxy_bg) = (Arc::clone(session), Arc::clone(proxy_ctx));

    if proto == b'D' || proto == b'Q' {
        let pair = session.insert_stream_pair(client_id, proto == b'Q').await;
        if proto == b'D' {
            // Relay TCP DNS stream pair and parse 2-byte length-prefixed DNS
            // answers into policyd.remote_dns.
            tokio::spawn(async move {
                if s_bg
                    .wait_upstream_connected(pair.upstream_id, pair.connected_rx)
                    .await
                {
                    let s_up = Arc::clone(&s_bg);
                    let c2u = tokio::spawn(async move {
                        relay_dns_direction(
                            &s_up,
                            client_id,
                            pair.upstream_id,
                            pair.client_rx,
                            false,
                        )
                        .await;
                    });
                    relay_dns_direction(&s_bg, pair.upstream_id, client_id, pair.upstream_rx, true)
                        .await;
                    c2u.abort();
                }
                s_bg.close_stream(client_id).await;
            });
        } else {
            let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), destination.port());
            let peer =
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40000 + (client_id % 20000));
            // QUIC refuses a peer of the other address family.
            let upstream_local = if destination.is_ipv6() {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), peer.port())
            } else {
                peer
            };
            let (ds, us) = (
                udp_tunnel_pair(local, peer),
                udp_tunnel_pair(upstream_local, destination),
            );
            let flow = make_flow(FlowProtocol::Udp, true, Some(us.socket));
            tokio::spawn(async move {
                if s_bg
                    .wait_upstream_connected(pair.upstream_id, pair.connected_rx)
                    .await
                {
                    spawn_udp_stream_bridge(
                        Arc::clone(&s_bg),
                        client_id,
                        ds.inbound_tx,
                        ds.outbound_rx,
                        ds.write_ready,
                        pair.client_rx,
                    );
                    spawn_udp_stream_bridge(
                        Arc::clone(&s_bg),
                        pair.upstream_id,
                        us.inbound_tx,
                        us.outbound_rx,
                        us.write_ready,
                        pair.upstream_rx,
                    );
                    if let Err(err) = serve_http3(ds.socket, flow, proxy_bg).await {
                        debug!(%err, %destination, "remote HTTP/3 flow ended");
                    }
                }
                s_bg.close_stream(client_id).await;
            });
        }
        return;
    }

    // TCP ('A' auto-sniff or 'P' HTTP-only)
    let rx = insert_endpoint(&mut *session.streams.lock().await, client_id, None, false);
    let pair = tunnel_stream_pair(TUNNEL_STREAM_BUFFER_BYTES);
    let outbound = spawn_tcp_stream_bridge(Arc::clone(session), client_id, pair.broker, rx);
    let flow = make_flow(FlowProtocol::Tcp, false, None);
    tokio::spawn(async move {
        if let Err(err) = serve_tcp(pair.proxy, flow, proxy_bg, proto == b'P').await {
            debug!(%err, %destination, "remote TCP flow ended");
        }
        // The proxy is done with its end. Send what it left buffered, and let
        // the supervisor write it, before closing: that discards both.
        if let Err(err) = outbound.await {
            warn!(%err, "remote stream bridge failed");
        }
        s_bg.drain_stream(client_id).await;
        s_bg.close_stream(client_id).await;
    });
}
