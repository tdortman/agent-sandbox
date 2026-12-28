//! Confined remote networking: sliding-window multiplexed proxy streams,
//! connect/sendto interception, DNS response capture, QUIC/UDP forwarding, and
//! CUDA UVM listener isolation — built on `nix::sys::socket`.

use std::{
    collections::{HashSet, VecDeque},
    fs,
    io::{self, IoSliceMut, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    ops::Deref,
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
    path::PathBuf,
    time::UNIX_EPOCH,
};

use agent_sandbox_sysutil::{
    StackBuf, connect_raw,
    remote::{
        SeccompNotif, UDP_SEGMENT, getsockopt_cookie, seccomp_notif_id_valid, sendmsg_udp_gso,
    },
    sendto_raw,
};
use nix::{
    fcntl::{FcntlArg, OFlag, fcntl},
    poll::{PollFd, PollFlags, PollTimeout, poll},
    sys::{
        socket::{
            AddressFamily, GetSockOpt, MsgFlags, Shutdown, SockFlag, SockType, SockaddrLike,
            SockaddrStorage, UnixAddr, accept4, bind, connect, getpeername, getsockname,
            getsockopt, listen, recv, recvmsg, send, shutdown, socket, sockopt,
        },
        time::TimeVal,
    },
    unistd::{mkdtemp, unlink},
};

use crate::{
    clock::ClockState,
    mem::{self, DispatchOutcome, caught_signal, dup_fd, err_code, int_arg, io_err, respond},
    protocol::{
        ConnectKind, RedirectProtocol, ReviewAnswer, StreamCommandRef, SupervisorFrame,
        invalid_data, write_supervisor_frame,
    },
};

/// Stream data chunk size (32 KiB).
pub const CHUNK: usize = 32 * 1024;
/// Sliding-window credit per stream (512 KiB).
pub const STREAM_WINDOW: u32 = 512 * 1024;
/// Batch credit ack flush threshold (64 KiB).
pub const CREDIT_FLUSH_THRESHOLD: u32 = 64 * 1024;
/// Even/odd stream pairs `[0..PAIRS_END)` for redirected connections;
/// `[PAIRS_END..MAX_STREAMS)` for broker-opened upstream connections.
pub const PAIRS_END: u16 = 512;
/// Total stream table capacity.
pub const MAX_STREAMS: usize = 1024;

const MSG_NAMELEN_OFF: u64 = 8;
const MSG_CONTROLLEN_OFF: u64 = 40;
const MSG_FLAGS_OFF: u64 = 48;
const MMSG_LEN_OFF: u64 = 56;

/// Largest DNS reply forwarded to the broker.
const DNS_PEEK_LEN: usize = 8192;
/// How long a receive awaiting a DNS reply is held without a socket timeout.
const DNS_REPLY_WAIT_NS: i64 = 5_000_000_000;
/// How often held calls are checked for a signal their caller catches.
pub const SIGNAL_CHECK_MS: u16 = 50;
/// The kernel-internal result that restarts a call under `SA_RESTART` and
/// fails it with `EINTR` otherwise.
const ERESTARTSYS: i32 = 512;

fn open_nonblock_socket(dest: SocketAddr, udp: bool) -> nix::Result<OwnedFd> {
    let fam = if dest.is_ipv4() {
        AddressFamily::Inet
    } else {
        AddressFamily::Inet6
    };
    let stype = if udp {
        SockType::Datagram
    } else {
        SockType::Stream
    };
    socket(
        fam,
        stype,
        SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
        None,
    )
}

enum OutChunk {
    /// Half-close the write side: the peer's TCP EOF.
    Shutdown,
    Data {
        data: Vec<u8>,
        sent: usize,
    },
}

/// The socket of a stream slot.
enum Link {
    /// No socket: the slot awaits the broker's `'j'`, or its failure has been
    /// reported.
    Down,
    /// Dialing or socket I/O failed: `'e'` is owed to the broker.
    Failed(Option<OwnedFd>),
    /// Nonblocking `connect()` in flight.
    Dialing(OwnedFd),
    /// Connected; `reading` until the peer's EOF.
    Open { fd: OwnedFd, reading: bool },
}

impl Link {
    fn fd(&self) -> Option<BorrowedFd<'_>> {
        match self {
            Self::Dialing(fd) | Self::Open { fd, .. } | Self::Failed(Some(fd)) => Some(fd.as_fd()),
            Self::Down | Self::Failed(None) => None,
        }
    }

    /// Mark the link failed, keeping its socket open until `'e'` is emitted.
    fn fail(&mut self) {
        *self = match std::mem::replace(self, Self::Down) {
            Self::Dialing(fd) | Self::Open { fd, .. } => Self::Failed(Some(fd)),
            Self::Down => Self::Failed(None),
            failed @ Self::Failed(_) => failed,
        };
    }
}

struct StreamSlot {
    link: Link,
    review: bool,
    udp: bool,
    send_credit: u32,
    acked: u32,
    cookie: u64,
    caller: u32,
    endpoint: SocketAddr,
    out_queue: VecDeque<OutChunk>,
}

impl StreamSlot {
    const fn new(endpoint: SocketAddr, udp: bool) -> Self {
        Self {
            link: Link::Down,
            review: false,
            udp,
            send_credit: STREAM_WINDOW,
            acked: 0,
            cookie: 0,
            caller: 0,
            endpoint,
            out_queue: VecDeque::new(),
        }
    }

    fn dial(&mut self) {
        self.link = match open_nonblock_socket(self.endpoint, self.udp) {
            Ok(fd)
                if matches!(
                    connect(fd.as_raw_fd(), &SockaddrStorage::from(self.endpoint)),
                    Ok(()) | Err(nix::errno::Errno::EINPROGRESS)
                ) =>
            {
                Link::Dialing(fd)
            }
            _ => Link::Failed(None),
        };
    }

    fn flush_ack(&mut self, id: u16, force: bool, out: &mut impl Write) -> io::Result<()> {
        if self.acked >= CREDIT_FLUSH_THRESHOLD || (force && self.acked > 0) {
            let delta = self.acked;
            self.acked = 0;
            write_supervisor_frame(out, SupervisorFrame::StreamCredit { id, delta })?;
        }
        Ok(())
    }
}

/// A stream review requested by the broker via `'q'` waiting for `review()`.
#[derive(Debug, Clone, Copy)]
pub struct PendingStreamReview {
    pub id: u16,
    pub caller: u32,
    pub endpoint: SocketAddr,
}

#[derive(PartialEq, Eq)]
struct FileStamp {
    secs: u64,
    nanos: u32,
    size: u64,
}

/// Cached `/etc/resolv.conf` nameserver addresses.
#[derive(Default)]
struct ResolverCache {
    /// Version of the file `addrs` was read from, once read.
    stamp: Option<FileStamp>,
    addrs: Vec<IpAddr>,
}

impl ResolverCache {
    fn is_resolver(&mut self, ip: IpAddr) -> bool {
        if let Ok(meta) = fs::metadata("/etc/resolv.conf") {
            let (secs, nanos) = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()));
            let stamp = Some(FileStamp {
                secs,
                nanos,
                size: meta.len(),
            });
            if stamp != self.stamp {
                self.addrs = fs::read_to_string("/etc/resolv.conf").map_or_else(
                    |_| Vec::new(),
                    |text| {
                        text.lines()
                            .filter_map(|line| {
                                let mut parts = line.split_whitespace();
                                (parts.next() == Some("nameserver"))
                                    .then(|| parts.next()?.parse::<IpAddr>().ok())
                                    .flatten()
                            })
                            .take(16)
                            .collect()
                    },
                );
                self.stamp = stamp;
            }
        }
        self.addrs.contains(&ip)
    }
}

/// Multiplexed stream table and remote network state.
pub struct NetState {
    slots: Vec<Option<StreamSlot>>,
    active_max: usize,
    deferred_z: Vec<u16>,
    resolvers: ResolverCache,
    /// Reusable scratch buffer for stream reads (avoids per-chunk allocation).
    read_buf: Vec<u8>,
    /// Reusable scratch buffer for datagram payloads, grown on demand.
    packet_buf: Vec<u8>,
    /// Tracee calls waiting on a blocking socket.
    blocked: Vec<Blocked>,
    /// Cookies of UDP sockets that sent a query to a configured resolver.
    resolver_queries: HashSet<u64>,
}

impl Default for NetState {
    fn default() -> Self {
        Self {
            slots: Vec::new(),
            active_max: 0,
            deferred_z: Vec::new(),
            resolvers: ResolverCache::default(),
            read_buf: vec![0_u8; CHUNK],
            packet_buf: Vec::new(),
            blocked: Vec::new(),
            resolver_queries: HashSet::new(),
        }
    }
}

fn sockaddr_storage_to_ip(addr: &SockaddrStorage) -> Option<SocketAddr> {
    if let Some(v4) = addr.as_sockaddr_in() {
        return Some(SocketAddr::V4(SocketAddrV4::new(v4.ip(), v4.port())));
    }
    let v6 = addr.as_sockaddr_in6()?;
    let ip = v6.ip();
    (ip.to_ipv4_mapped().is_none() && v6.scope_id() == 0)
        .then(|| SocketAddr::V6(SocketAddrV6::new(ip, v6.port(), v6.flowinfo(), 0)))
}

fn parse_raw_ip_sockaddr(raw: &[u8]) -> Option<SocketAddr> {
    let fam = (raw.len() >= 2).then(|| i32::from(mem::ne_u16(raw, 0)))?;
    if fam == libc::AF_INET && raw.len() == std::mem::size_of::<libc::sockaddr_in>() {
        return Some(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(raw[4], raw[5], raw[6], raw[7]),
            u16::from_be_bytes([raw[2], raw[3]]),
        )));
    }
    if fam == libc::AF_INET6 && raw.len() == std::mem::size_of::<libc::sockaddr_in6>() {
        let octets: [u8; 16] = raw[8..24].try_into().ok()?;
        let ip = Ipv6Addr::from(octets);
        if ip.to_ipv4_mapped().is_some() || mem::ne_u32(raw, 24) != 0 {
            return None;
        }
        return Some(SocketAddr::V6(SocketAddrV6::new(
            ip,
            u16::from_be_bytes([raw[2], raw[3]]),
            mem::ne_u32(raw, 4),
            0,
        )));
    }
    None
}

/// A socket address in the kernel's byte layout, held inline.
pub struct RawSockaddr {
    buf: [u8; std::mem::size_of::<libc::sockaddr_storage>()],
    len: usize,
}

impl RawSockaddr {
    /// Copy `len` address bytes out of the tracee. `None` if `len` exceeds a
    /// `sockaddr_storage` or the read fails.
    fn read(pid: u32, addr: u64, len: usize) -> Option<Self> {
        let mut buf = [0_u8; std::mem::size_of::<libc::sockaddr_storage>()];
        mem::read_exact_buf(pid, addr, buf.get_mut(..len)?).ok()?;
        Some(Self { buf, len })
    }
}

impl Deref for RawSockaddr {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

fn encode_ip_sockaddr(addr: SocketAddr) -> RawSockaddr {
    let mut buf = [0_u8; std::mem::size_of::<libc::sockaddr_storage>()];
    let len = match addr {
        SocketAddr::V4(v4) => {
            buf[0..2].copy_from_slice(&(u16::try_from(libc::AF_INET).unwrap_or(2)).to_ne_bytes());
            buf[2..4].copy_from_slice(&v4.port().to_be_bytes());
            buf[4..8].copy_from_slice(&v4.ip().octets());
            16
        }
        SocketAddr::V6(v6) => {
            buf[0..2].copy_from_slice(&(u16::try_from(libc::AF_INET6).unwrap_or(10)).to_ne_bytes());
            buf[2..4].copy_from_slice(&v6.port().to_be_bytes());
            buf[4..8].copy_from_slice(&v6.flowinfo().to_ne_bytes());
            buf[8..24].copy_from_slice(&v6.ip().octets());
            buf[24..28].copy_from_slice(&v6.scope_id().to_ne_bytes());
            28
        }
    };
    RawSockaddr { buf, len }
}

/// The first `len` bytes of a reusable buffer, grown on demand. Their contents
/// are stale until overwritten.
fn scratch(buf: &mut Vec<u8>, len: usize) -> &mut [u8] {
    if buf.len() < len {
        buf.resize(len, 0);
    }
    &mut buf[..len]
}

impl NetState {
    /// Check if `ip` is listed as a `nameserver` in `/etc/resolv.conf`.
    pub fn is_resolver(&mut self, ip: IpAddr) -> bool {
        self.resolvers.is_resolver(ip)
    }

    fn ensure_slot_len(&mut self, len: usize) {
        if self.slots.len() < len {
            self.slots.resize_with(len, || None);
        }
    }

    /// Take the next pending `'q'` proxy review, if any.
    pub fn take_pending_review(&mut self) -> Option<PendingStreamReview> {
        let limit = self.active_max.min(self.slots.len());
        let (idx, slot) = self.slots[..limit]
            .iter_mut()
            .enumerate()
            .find_map(|(idx, slot)| Some((idx, slot.as_mut().filter(|s| s.review)?)))?;
        slot.review = false;
        Some(PendingStreamReview {
            id: u16::try_from(idx).unwrap_or(0),
            caller: slot.caller,
            endpoint: slot.endpoint,
        })
    }

    /// Flush deferred `'z'` acknowledgements emitted after `review()` exits.
    ///
    /// # Errors
    /// Returns an I/O error if writing to stdout fails.
    pub fn flush_deferred_z(&mut self, out: &mut impl Write) -> io::Result<()> {
        for id in self.deferred_z.drain(..) {
            write_supervisor_frame(out, SupervisorFrame::StreamClose(id))?;
        }
        Ok(())
    }

    /// Handle one decoded [`StreamCommandRef`] from the broker.
    ///
    /// # Errors
    /// Returns an error on fatal protocol corruption or stdout write failure.
    pub fn handle_command(
        &mut self,
        cmd: StreamCommandRef<'_>,
        in_review: bool,
        out: &mut impl Write,
    ) -> io::Result<()> {
        let id = match &cmd {
            StreamCommandRef::Connect { id, .. }
            | StreamCommandRef::Close { id }
            | StreamCommandRef::RequestReview { id }
            | StreamCommandRef::Credit { id, .. }
            | StreamCommandRef::Data { id, .. } => *id,
        };
        let idx = usize::from(id);

        if let StreamCommandRef::Connect {
            id,
            origin: Some(origin_raw),
        } = cmd
            && id >= PAIRS_END
            && idx < MAX_STREAMS
            && self.slots.get(idx).is_none_or(Option::is_none)
        {
            let origin = usize::from(origin_raw | 1);
            let endpoint = match self.slots.get(origin) {
                Some(Some(parent)) if origin < usize::from(PAIRS_END) && !parent.udp => {
                    parent.endpoint
                }
                _ => return Err(invalid_data("bad proxy origin")),
            };
            let mut slot = StreamSlot::new(endpoint, false);
            slot.dial();
            self.ensure_slot_len(idx + 1);
            self.slots[idx] = Some(slot);
            self.active_max = self.active_max.max(idx + 1);
            return Ok(());
        }

        let Some(slot) = self.slots.get_mut(idx).and_then(Option::as_mut) else {
            return if idx < MAX_STREAMS && !matches!(cmd, StreamCommandRef::Connect { .. }) {
                Ok(())
            } else {
                Err(invalid_data("unknown stream"))
            };
        };

        match cmd {
            StreamCommandRef::Close { id } => {
                let end = if id < PAIRS_END {
                    usize::from(id | 1)
                } else {
                    idx
                };
                let slice_end = (end + 1).min(self.slots.len());
                if idx < slice_end {
                    self.slots[idx..slice_end].fill_with(|| None);
                }
                if id >= PAIRS_END {
                    if in_review {
                        if self.deferred_z.len() < MAX_STREAMS {
                            self.deferred_z.push(id);
                        }
                    } else {
                        write_supervisor_frame(out, SupervisorFrame::StreamClose(id))?;
                    }
                }
            }
            StreamCommandRef::RequestReview { .. } => slot.review = true,
            StreamCommandRef::Connect { id, .. }
                if (id >= PAIRS_END || (id & 1) == 1) && slot.link.fd().is_none() =>
            {
                slot.dial();
            }
            StreamCommandRef::Credit { delta, .. } => {
                slot.send_credit = slot.send_credit.saturating_add(delta);
            }
            StreamCommandRef::Data { id, data } if data.len() <= CHUNK => {
                if data.is_empty() && !slot.udp {
                    slot.out_queue.push_back(OutChunk::Shutdown);
                } else if slot.out_queue.is_empty()
                    && let Link::Open { fd, .. } = &slot.link
                {
                    match send(
                        fd.as_raw_fd(),
                        data,
                        MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_NOSIGNAL,
                    ) {
                        Ok(n) if n > 0 || (n == 0 && data.is_empty() && slot.udp) => {
                            slot.acked = slot
                                .acked
                                .saturating_add(u32::try_from(n.max(1)).unwrap_or(1));
                            if n < data.len() {
                                slot.out_queue.push_back(OutChunk::Data {
                                    data: data[n..].to_vec(),
                                    sent: 0,
                                });
                            }
                            slot.flush_ack(id, slot.out_queue.is_empty(), out)?;
                        }
                        Ok(_) | Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR) => {
                            slot.out_queue.push_back(OutChunk::Data {
                                data: data.to_vec(),
                                sent: 0,
                            });
                        }
                        Err(_) => slot.link.fail(),
                    }
                } else {
                    slot.out_queue.push_back(OutChunk::Data {
                        data: data.to_vec(),
                        sent: 0,
                    });
                }
            }
            _ => return Err(invalid_data("bad proxy frame")),
        }
        Ok(())
    }

    /// Emit pending `'e'` error frames and fill per-stream poll events.
    ///
    /// # Errors
    /// Returns an I/O error if writing `'e'` fails.
    pub fn prepare_poll(
        &mut self,
        entries: &mut Vec<PollFlags>,
        out: &mut impl Write,
    ) -> io::Result<()> {
        entries.clear();
        let limit = self.active_max.min(self.slots.len());
        for (idx, slot) in self.slots[..limit].iter_mut().enumerate() {
            let Some(slot) = slot else {
                entries.push(PollFlags::empty());
                continue;
            };
            if matches!(slot.link, Link::Failed(_)) {
                write_supervisor_frame(
                    out,
                    SupervisorFrame::StreamError(u16::try_from(idx).unwrap_or(0)),
                )?;
                slot.link = Link::Down;
                slot.out_queue.clear();
                entries.push(PollFlags::empty());
                continue;
            }
            let mut events = PollFlags::empty();
            if matches!(slot.link, Link::Open { reading: true, .. }) && slot.send_credit > 0 {
                events |= PollFlags::POLLIN;
            }
            if matches!(slot.link, Link::Dialing(_)) || !slot.out_queue.is_empty() {
                events |= PollFlags::POLLOUT;
            }
            entries.push(events);
        }
        Ok(())
    }

    /// Borrow the descriptor of stream `idx` if active.
    #[must_use]
    pub fn slot_fd(&self, idx: usize) -> Option<BorrowedFd<'_>> {
        self.slots.get(idx)?.as_ref()?.link.fd()
    }

    /// Service ready stream descriptors after `poll()`.
    ///
    /// # Errors
    /// Returns an I/O error if writing outbound frames fails.
    pub fn handle_ready(&mut self, revents: &[PollFlags], out: &mut impl Write) -> io::Result<()> {
        for (idx, &flags) in revents.iter().enumerate() {
            if flags.is_empty() || idx >= self.active_max || idx >= self.slots.len() {
                continue;
            }
            let id = u16::try_from(idx).unwrap_or(0);
            let Some(slot) = &mut self.slots[idx] else {
                continue;
            };
            let Some(raw_fd) = slot.link.fd().map(|fd| fd.as_raw_fd()) else {
                continue;
            };

            if matches!(slot.link, Link::Dialing(_)) {
                slot.link = match std::mem::replace(&mut slot.link, Link::Down) {
                    Link::Dialing(fd) if getsockopt(&fd, sockopt::SocketError).ok() == Some(0) => {
                        Link::Open { fd, reading: true }
                    }
                    Link::Dialing(fd) => Link::Failed(Some(fd)),
                    other => other,
                };
                if matches!(slot.link, Link::Failed(_)) {
                    continue;
                }
                write_supervisor_frame(out, SupervisorFrame::StreamConnected(id))?;
            }

            while let Some(front) = slot.out_queue.front_mut() {
                let OutChunk::Data { data, sent } = front else {
                    match shutdown(raw_fd, Shutdown::Write) {
                        Ok(()) | Err(nix::errno::Errno::ENOTCONN) => {
                            slot.out_queue.pop_front();
                            continue;
                        }
                        Err(_) => {
                            slot.link.fail();
                            break;
                        }
                    }
                };
                let slice = &data[*sent..];
                match send(
                    raw_fd,
                    slice,
                    MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_NOSIGNAL,
                ) {
                    Ok(n) if n > 0 || (n == 0 && slice.is_empty() && slot.udp) => {
                        *sent += n;
                        slot.acked = slot
                            .acked
                            .saturating_add(u32::try_from(n.max(1)).unwrap_or(1));
                        if *sent == data.len() {
                            slot.out_queue.pop_front();
                        }
                    }
                    Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR) => break,
                    _ => {
                        slot.link.fail();
                        break;
                    }
                }
            }
            if matches!(slot.link, Link::Failed(_)) {
                continue;
            }
            let force_ack = slot.out_queue.is_empty();
            slot.flush_ack(id, force_ack, out)?;

            // Drain up to 4 chunks per poll wakeup using the reusable scratch
            // buffer.
            for _ in 0..4 {
                if !matches!(slot.link, Link::Open { reading: true, .. }) || slot.send_credit == 0 {
                    break;
                }
                let max_read = if slot.udp {
                    CHUNK
                } else {
                    usize::try_from(slot.send_credit)
                        .unwrap_or(CHUNK)
                        .min(CHUNK)
                };
                let rflags = if slot.udp {
                    MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_TRUNC
                } else {
                    MsgFlags::MSG_DONTWAIT
                };
                match recv(raw_fd, &mut self.read_buf[..max_read], rflags) {
                    Ok(n) if n <= CHUNK => {
                        let cost = if n == 0 {
                            u32::from(slot.udp)
                        } else {
                            u32::try_from(n).unwrap_or(u32::MAX)
                        };
                        slot.send_credit = slot.send_credit.saturating_sub(cost);
                        write_supervisor_frame(out, SupervisorFrame::StreamData {
                            id,
                            data: &self.read_buf[..n],
                        })?;
                        if n == 0 && !slot.udp {
                            if let Link::Open { reading, .. } = &mut slot.link {
                                *reading = false;
                            }
                            break;
                        }
                    }
                    Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR) => break,
                    _ => {
                        slot.link.fail();
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    /// Redirect a child's `connect()` socket to an internal loopback socketpair
    /// bridged to the broker via `'v'`.
    pub fn redirect_stream(
        &mut self,
        child_fd: BorrowedFd<'_>,
        dest: SocketAddr,
        protocol: RedirectProtocol,
        caller: u32,
        out: &mut impl Write,
    ) -> i32 {
        let Some(idx) = (0..usize::from(PAIRS_END))
            .step_by(2)
            .find(|&i| self.slots.get(i).is_none_or(Option::is_none))
        else {
            return -libc::EMFILE;
        };
        let udp = protocol == RedirectProtocol::Quic;
        let setup = || -> Result<OwnedFd, i32> {
            let server = open_nonblock_socket(dest, udp).map_err(|e| -(e as i32))?;
            let ip = if dest.is_ipv4() {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            };
            let loopback = SockaddrStorage::from(SocketAddr::new(ip, 0));
            bind(server.as_raw_fd(), &loopback).map_err(|_| -libc::EACCES)?;
            if !udp {
                let bl = nix::sys::socket::Backlog::new(8).expect("valid backlog");
                listen(&server, bl).map_err(|_| -libc::EACCES)?;
            }
            let bound =
                getsockname::<SockaddrStorage>(server.as_raw_fd()).map_err(|_| -libc::EACCES)?;
            if !matches!(
                connect(child_fd.as_raw_fd(), &bound),
                Ok(()) | Err(nix::errno::Errno::EINPROGRESS)
            ) {
                return Err(-libc::EACCES);
            }
            let source =
                getsockname::<SockaddrStorage>(child_fd.as_raw_fd()).map_err(|_| -libc::EACCES)?;
            let source_sa = sockaddr_storage_to_ip(&source).ok_or(-libc::EACCES)?;
            if udp {
                connect(server.as_raw_fd(), &source).map_err(|_| -libc::EACCES)?;
                return Ok(server);
            }
            let deadline = ClockState::now_ns(libc::CLOCK_MONOTONIC) + 500_000_000;
            loop {
                match accept4(&server, SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK) {
                    Ok(cand) => {
                        if getpeername::<SockaddrStorage>(cand.as_raw_fd())
                            .ok()
                            .and_then(|p| sockaddr_storage_to_ip(&p))
                            == Some(source_sa)
                        {
                            return Ok(cand);
                        }
                    }
                    Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR) => {
                        let rem_ms =
                            (deadline - ClockState::now_ns(libc::CLOCK_MONOTONIC)) / 1_000_000;
                        if rem_ms <= 0 {
                            return Err(-libc::EACCES);
                        }
                        let mut pfd = [PollFd::new(server.as_fd(), PollFlags::POLLIN)];
                        let timeout = PollTimeout::from(u16::try_from(rem_ms).unwrap_or(500));
                        if !matches!(poll(&mut pfd, timeout), Ok(n) if n > 0) {
                            return Err(-libc::EACCES);
                        }
                    }
                    Err(_) => return Err(-libc::EACCES),
                }
            }
        };
        let client_fd = match setup() {
            Ok(fd) => fd,
            Err(e) => return e,
        };
        let cookie = if udp {
            match getsockopt_cookie(child_fd) {
                Ok(c) => c,
                Err(_) => return -libc::EACCES,
            }
        } else {
            0
        };

        self.ensure_slot_len(idx + 2);
        self.slots[idx] = Some(StreamSlot {
            link: Link::Open {
                fd: client_fd,
                reading: true,
            },
            cookie,
            caller,
            ..StreamSlot::new(dest, udp)
        });
        self.slots[idx + 1] = Some(StreamSlot::new(dest, udp));
        self.active_max = self.active_max.max(idx + 2);
        write_supervisor_frame(out, SupervisorFrame::StreamOpen {
            id: u16::try_from(idx).unwrap_or(0),
            protocol,
            endpoint: dest,
        })
        .map_or(-libc::EIO, |()| 0)
    }

    /// Look up the real upstream destination of a redirected QUIC UDP socket.
    #[must_use]
    pub fn quic_peer(&self, fd: BorrowedFd<'_>) -> Option<SocketAddr> {
        let cookie = getsockopt_cookie(fd).ok()?;
        let limit = self
            .active_max
            .min(usize::from(PAIRS_END))
            .min(self.slots.len());
        (0..limit)
            .step_by(2)
            .find(|&i| {
                self.slots[i]
                    .as_ref()
                    .is_some_and(|s| s.udp && s.cookie == cookie)
            })
            .and_then(|i| self.slots[i + 1].as_ref().map(|s| s.endpoint))
    }

    /// Handle `SYS_recvfrom`, `SYS_recvmsg`, `SYS_recvmmsg`. The kernel runs
    /// the call, which keeps blocking, control data and batching intact, except
    /// on redirected QUIC sockets, which are emulated to report the real peer
    /// address. A blocking receive for a DNS reply that has not arrived is
    /// held until it does, so the reply can be read.
    ///
    /// # Errors
    /// Returns an I/O error if forwarding a DNS reply fails.
    pub fn handle_receive_udp(
        &mut self,
        listener: BorrowedFd<'_>,
        notif: &SeccompNotif,
        out: &mut impl Write,
    ) -> io::Result<DispatchOutcome> {
        let args = notif.data.args;
        let Ok(fd) = dup_fd(notif.pid, int_arg(args[0])) else {
            return Ok(DispatchOutcome::Continue);
        };
        if getsockopt(&fd, sockopt::SockType).ok() != Some(SockType::Datagram) {
            return Ok(DispatchOutcome::Continue);
        }
        let flags_arg = if i64::from(notif.data.nr) == libc::SYS_recvmsg {
            args[2]
        } else {
            args[3]
        };
        let raw_flags = int_arg(flags_arg);
        if let Some(peer) = self.quic_peer(fd.as_fd()) {
            return Ok(self
                .receive_quic(listener, notif, fd.as_fd(), peer, raw_flags)
                .map_or(DispatchOutcome::Continue, DispatchOutcome::Reply));
        }
        let awaits_dns = !self.resolver_queries.is_empty()
            && raw_flags & (libc::MSG_OOB | libc::MSG_ERRQUEUE) == 0
            && getsockopt_cookie(fd.as_fd())
                .is_ok_and(|cookie| self.resolver_queries.contains(&cookie));
        if !awaits_dns {
            return Ok(DispatchOutcome::Continue);
        }
        if let Some(outcome) =
            observe_dns(fd.as_fd(), &mut self.packet_buf, &mut self.resolvers, out)?
        {
            return Ok(outcome);
        }
        let nonblocking = raw_flags & libc::MSG_DONTWAIT != 0
            || fcntl(&fd, FcntlArg::F_GETFL)
                .is_ok_and(|bits| OFlag::from_bits_retain(bits).contains(OFlag::O_NONBLOCK));
        if nonblocking {
            return Ok(DispatchOutcome::Continue);
        }
        let own_timeout = socket_timeout_ns(fd.as_fd(), sockopt::ReceiveTimeout);
        let wait = own_timeout.unwrap_or(DNS_REPLY_WAIT_NS);
        self.blocked.push(Blocked {
            id: notif.id,
            tid: notif.pid,
            deadline: Some(ClockState::now_ns(libc::CLOCK_MONOTONIC).saturating_add(wait)),
            fd,
            call: BlockedCall::DnsReply {
                timed: own_timeout.is_some(),
            },
        });
        Ok(DispatchOutcome::Deferred)
    }

    /// Receive on a redirected QUIC socket, reporting the original peer rather
    /// than the relay's loopback address. One packet is a valid mmsg batch.
    fn receive_quic(
        &mut self,
        listener: BorrowedFd<'_>,
        notif: &SeccompNotif,
        fd: BorrowedFd<'_>,
        peer: SocketAddr,
        raw_flags: i32,
    ) -> Option<i32> {
        struct MsgWriteback {
            ptr: u64,
            namelen: u32,
            is_batch: bool,
        }

        let args = notif.data.args;
        let nr = i64::from(notif.data.nr);
        let (iovs, name_ptr, len_ptr, total, msg_wb) = if nr == libc::SYS_recvfrom {
            if args[4] == 0 {
                return None;
            }
            let total = usize::try_from(args[2]).unwrap_or(0).min(65536);
            (
                TraceeIovecs::single(TraceeIovec {
                    base: args[1],
                    len: total,
                }),
                args[4],
                args[5],
                total,
                None,
            )
        } else {
            // SYS_recvmsg or SYS_recvmmsg (on 64-bit Linux, `struct mmsghdr`
            // starts with `struct msghdr` at offset 0 followed by `u32 msg_len`
            // at offset 56).
            let is_batch = nr == libc::SYS_recvmmsg;
            if is_batch && args[2] == 0 {
                return Some(0);
            }
            let Some(msg) = read_tracee_msghdr(notif.pid, args[1]) else {
                return Some(-libc::EFAULT);
            };
            if msg.name_ptr == 0 {
                return None;
            }
            if msg.iovlen == 0 || msg.iovlen > MAX_IOVECS {
                return Some(-libc::EINVAL);
            }
            let Some(iovs) = TraceeIovecs::read(notif.pid, msg.iov_ptr, msg.iovlen) else {
                return Some(-libc::EFAULT);
            };
            let total = iovs
                .iter()
                .fold(0_usize, |acc, v| acc.saturating_add(v.len))
                .min(65536);
            (
                iovs,
                msg.name_ptr,
                args[1] + MSG_NAMELEN_OFF,
                total,
                Some(MsgWriteback {
                    ptr: args[1],
                    namelen: msg.namelen,
                    is_batch,
                }),
            )
        };

        let flags = MsgFlags::from_bits_truncate(raw_flags & (libc::MSG_PEEK | libc::MSG_TRUNC))
            | MsgFlags::MSG_DONTWAIT;
        let buf = scratch(&mut self.packet_buf, total);
        let n = match recv(fd.as_raw_fd(), buf, flags) {
            Ok(n) => n,
            Err(err) => return Some(err_code(err)),
        };
        if !seccomp_notif_id_valid(listener, notif.id) {
            return Some(-libc::EFAULT);
        }

        let copy_len = n.min(total);
        let run_wb = || -> Result<i32, i32> {
            let mut off = 0_usize;
            for iov in &*iovs {
                if off >= copy_len {
                    break;
                }
                let take = (copy_len - off).min(iov.len);
                if take > 0 {
                    mem::write_exact(notif.pid, iov.base, &buf[off..off + take])?;
                }
                off += take;
            }
            if len_ptr != 0 {
                let user_len = match &msg_wb {
                    Some(wb) => usize::try_from(wb.namelen).unwrap_or(0),
                    None => usize::try_from(u32::from_ne_bytes(mem::read_exact::<4>(
                        notif.pid, len_ptr,
                    )?))
                    .unwrap_or(0),
                };
                if msg_wb.is_none() || user_len > 0 {
                    let encoded = encode_ip_sockaddr(peer);
                    let write_len = user_len.min(encoded.len());
                    if write_len > 0 {
                        mem::write_exact(notif.pid, name_ptr, &encoded[..write_len])?;
                    }
                    mem::write_exact(
                        notif.pid,
                        len_ptr,
                        &u32::try_from(encoded.len()).unwrap_or(0).to_ne_bytes(),
                    )?;
                }
            }
            let reported_len = if (raw_flags & libc::MSG_TRUNC) != 0 {
                n
            } else {
                copy_len
            };
            if let Some(wb) = msg_wb {
                let out_flags: i32 = if n > total { libc::MSG_TRUNC } else { 0 };
                mem::write_exact(notif.pid, wb.ptr + MSG_CONTROLLEN_OFF, &0_u64.to_ne_bytes())?;
                mem::write_exact(notif.pid, wb.ptr + MSG_FLAGS_OFF, &out_flags.to_ne_bytes())?;
                if wb.is_batch {
                    mem::write_exact(
                        notif.pid,
                        wb.ptr + MMSG_LEN_OFF,
                        &u32::try_from(reported_len)
                            .unwrap_or(u32::MAX)
                            .to_ne_bytes(),
                    )?;
                    return Ok(1);
                }
            }
            Ok(count(reported_len))
        };
        Some(run_wb().unwrap_or_else(|e| e))
    }

    /// Handle `SYS_sendmsg` for redirected QUIC UDP sockets (with optional
    /// `UDP_SEGMENT` GSO) and already-connected non-QUIC sockets. `None` while
    /// a blocking socket is still draining.
    pub fn handle_sendmsg(
        &mut self,
        listener: BorrowedFd<'_>,
        notif: &SeccompNotif,
    ) -> Option<i32> {
        let Ok(fd) = dup_fd(notif.pid, int_arg(notif.data.args[0])) else {
            return Some(-libc::EBADF);
        };
        let Some(msg) = read_tracee_msghdr(notif.pid, notif.data.args[1]) else {
            return Some(-libc::EFAULT);
        };
        if msg.iovlen == 0 || msg.iovlen > MAX_IOVECS {
            return Some(-libc::EACCES);
        }
        let Some(iovs) = TraceeIovecs::read(notif.pid, msg.iov_ptr, msg.iovlen) else {
            return Some(-libc::EFAULT);
        };

        let quic_gso = if let Some(peer) = self.quic_peer(fd.as_fd()) {
            if msg.name_ptr != 0 {
                let encoded_peer = encode_ip_sockaddr(peer);
                let nlen = usize::try_from(msg.namelen).unwrap_or(usize::MAX);
                if nlen != encoded_peer.len() {
                    return Some(-libc::EACCES);
                }
                if RawSockaddr::read(notif.pid, msg.name_ptr, nlen)
                    .is_none_or(|name| *name != *encoded_peer)
                {
                    return Some(-libc::EACCES);
                }
            }
            let gso = if msg.controllen > 0 {
                match parse_tracee_udp_gso(notif.pid, msg.control_ptr, msg.controllen) {
                    Some(seg) => Some(seg),
                    None => return Some(-libc::EACCES),
                }
            } else {
                None
            };
            Some(gso)
        } else if msg.name_ptr == 0
            && msg.controllen == 0
            && getpeername::<SockaddrStorage>(fd.as_raw_fd()).is_ok()
        {
            None
        } else {
            return Some(-libc::EACCES);
        };

        let Some(payload) = gather_iovecs(notif.pid, &iovs, &mut self.packet_buf) else {
            return Some(-libc::EFAULT);
        };
        if !seccomp_notif_id_valid(listener, notif.id) {
            return Some(-libc::EACCES);
        }
        if let Some(gso) = quic_gso {
            return Some(
                sendmsg_udp_gso(
                    fd.as_fd(),
                    payload,
                    gso,
                    libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
                )
                .map_or_else(|e| io_err(&e, libc::EIO), count),
            );
        }
        let nonblocking = int_arg(notif.data.args[2]) & libc::MSG_DONTWAIT != 0
            || fcntl(&fd, FcntlArg::F_GETFL)
                .is_ok_and(|bits| OFlag::from_bits_retain(bits).contains(OFlag::O_NONBLOCK));
        let stream = getsockopt(&fd, sockopt::SockType).ok() == Some(SockType::Stream);
        let sent = match send_now(fd.as_fd(), payload) {
            Ok(n) if nonblocking || !stream || n == payload.len() => return Some(count(n)),
            Ok(n) => n,
            Err(nix::errno::Errno::EAGAIN) if !nonblocking => 0,
            Err(err) => return Some(err_code(err)),
        };
        self.blocked.push(Blocked {
            id: notif.id,
            tid: notif.pid,
            deadline: send_deadline(fd.as_fd()),
            fd,
            call: BlockedCall::Send {
                prefix_sent: sent,
                data: payload[sent..].to_vec(),
                sent: 0,
                stream,
            },
        });
        None
    }

    /// Number of descriptors currently returned by [`Self::blocked_fds`].
    #[must_use]
    pub fn blocked_poll_count(&self) -> usize {
        self.blocked
            .iter()
            .filter(|b| b.interest().is_some())
            .count()
    }

    /// Descriptors whose readiness can finish a parked call.
    pub fn blocked_fds(&self) -> impl Iterator<Item = PollFd<'_>> {
        self.blocked.iter().filter_map(|blocked| {
            blocked
                .interest()
                .map(|flags| PollFd::new(blocked.fd.as_fd(), flags))
        })
    }

    /// Milliseconds until parked calls need another look, if any are parked.
    #[must_use]
    pub fn blocked_timeout_ms(&self) -> Option<u16> {
        if self.blocked.is_empty() {
            None
        } else if self.blocked.iter().all(|b| b.interest().is_some()) {
            // Only to notice signals, killed callers and expired deadlines.
            Some(SIGNAL_CHECK_MS)
        } else {
            Some(10)
        }
    }

    /// Advance every parked call, answering those that finished or timed out
    /// and forgetting those whose caller is gone.
    ///
    /// # Errors
    /// Returns an I/O error if answering a notification or forwarding a DNS
    /// reply fails.
    pub fn resume_blocked(
        &mut self,
        listener: BorrowedFd<'_>,
        out: &mut impl Write,
    ) -> io::Result<()> {
        let mut idx = 0;
        while let Some(blocked) = self.blocked.get_mut(idx) {
            if !seccomp_notif_id_valid(listener, blocked.id) {
                self.blocked.swap_remove(idx);
            } else if let Some(outcome) =
                blocked.resume(&mut self.packet_buf, &mut self.resolvers, out)?
            {
                respond(listener, blocked.id, outcome)?;
                self.blocked.swap_remove(idx);
            } else {
                idx += 1;
            }
        }
        Ok(())
    }

    /// Forget every parked call: their callers are gone.
    pub fn drop_blocked(&mut self) {
        self.blocked.clear();
    }
}

/// A tracee call the supervisor finishes from its poll loop, so that a blocking
/// socket never blocks the loop itself.
struct Blocked {
    /// Seccomp notification still to be answered.
    id: u64,
    /// The calling task.
    tid: u32,
    /// The tracee's socket.
    fd: OwnedFd,
    call: BlockedCall,
    /// `CLOCK_MONOTONIC` nanoseconds at which to give up waiting.
    deadline: Option<i64>,
}

enum BlockedCall {
    /// `sendmsg()` with `prefix_sent` already written and `data[sent..]` still
    /// to be accepted.
    Send {
        prefix_sent: usize,
        data: Vec<u8>,
        sent: usize,
        stream: bool,
    },
    /// A receive on a socket that awaits a DNS reply. `timed` when the
    /// deadline is the socket's own `SO_RCVTIMEO`.
    DnsReply { timed: bool },
}

impl Blocked {
    /// The readiness that tracks progress, if any does. A connected datagram
    /// socket can stay writable while its peer's queue is full.
    const fn interest(&self) -> Option<PollFlags> {
        match self.call {
            BlockedCall::Send { stream: true, .. } => Some(PollFlags::POLLOUT),
            BlockedCall::DnsReply { .. } => Some(PollFlags::POLLIN),
            BlockedCall::Send { stream: false, .. } => None,
        }
    }

    fn ready(&self, flags: PollFlags) -> bool {
        let mut fds = [PollFd::new(self.fd.as_fd(), flags)];
        matches!(poll(&mut fds, PollTimeout::ZERO), Ok(n) if n > 0)
    }

    /// The answer to the call, once there is one.
    fn resume(
        &mut self,
        packet_buf: &mut Vec<u8>,
        resolvers: &mut ResolverCache,
        out: &mut impl Write,
    ) -> io::Result<Option<DispatchOutcome>> {
        let signal = caught_signal(self.tid);
        let expired = self
            .deadline
            .is_some_and(|at| ClockState::now_ns(libc::CLOCK_MONOTONIC) >= at);
        let code = match &mut self.call {
            BlockedCall::Send {
                prefix_sent,
                data,
                sent,
                ..
            } => {
                let failed = match send_now(self.fd.as_fd(), &data[*sent..]) {
                    Ok(n) => {
                        *sent += n;
                        None
                    }
                    Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR) => None,
                    Err(err) => Some(err_code(err)),
                };
                let total_sent = *prefix_sent + *sent;
                let give_up = failed
                    .or_else(|| {
                        signal.map(|only_us| if only_us { -ERESTARTSYS } else { -libc::EINTR })
                    })
                    .or_else(|| expired.then_some(-libc::EAGAIN));
                if *sent == data.len() || (give_up.is_some() && total_sent > 0) {
                    Some(count(total_sent))
                } else {
                    give_up
                }
            }
            &mut BlockedCall::DnsReply { timed } => {
                // The kernel handles a signal and an elapsed wait by running
                // the receive itself.
                if signal.is_some() {
                    return Ok(Some(DispatchOutcome::Continue));
                }
                if self.ready(PollFlags::POLLIN) {
                    return observe_dns(self.fd.as_fd(), packet_buf, resolvers, out);
                }
                // Continuing after `SO_RCVTIMEO` would wait it out a second
                // time.
                let outcome = if timed {
                    DispatchOutcome::Reply(-libc::EAGAIN)
                } else {
                    DispatchOutcome::Continue
                };
                return Ok(expired.then_some(outcome));
            }
        };
        Ok(code.map(DispatchOutcome::Reply))
    }
}

/// Forward the DNS reply the kernel is about to deliver: peek it without
/// blocking, then let the call continue. `None` while nothing has arrived.
fn observe_dns(
    fd: BorrowedFd<'_>,
    packet_buf: &mut Vec<u8>,
    resolvers: &mut ResolverCache,
    out: &mut impl Write,
) -> io::Result<Option<DispatchOutcome>> {
    let buf = scratch(packet_buf, DNS_PEEK_LEN);
    let (len, from) = {
        let mut iov = [IoSliceMut::new(buf)];
        let flags = MsgFlags::MSG_PEEK | MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_TRUNC;
        match recvmsg::<SockaddrStorage>(fd.as_raw_fd(), &mut iov, None, flags) {
            Ok(r) => (r.bytes, r.address),
            Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR) => return Ok(None),
            // The peek consumed the socket's pending error.
            Err(err) => return Ok(Some(DispatchOutcome::Reply(err_code(err)))),
        }
    };
    if let Some(from) = from.as_ref().and_then(sockaddr_storage_to_ip)
        && len <= DNS_PEEK_LEN
        && from.port() == 53
        && resolvers.is_resolver(from.ip())
    {
        write_supervisor_frame(out, SupervisorFrame::DnsReply(&packet_buf[..len]))?;
    }
    Ok(Some(DispatchOutcome::Continue))
}

fn send_now(fd: BorrowedFd<'_>, data: &[u8]) -> nix::Result<usize> {
    send(
        fd.as_raw_fd(),
        data,
        MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_NOSIGNAL,
    )
}

/// A socket's `SO_SNDTIMEO` or `SO_RCVTIMEO` in nanoseconds, if it has one.
fn socket_timeout_ns<O>(fd: BorrowedFd<'_>, option: O) -> Option<i64>
where
    O: GetSockOpt<Val = TimeVal>,
{
    let timeout = getsockopt(&fd, option).ok()?;
    let nanos = timeout
        .tv_sec()
        .saturating_mul(1_000_000_000)
        .saturating_add(timeout.tv_usec().saturating_mul(1_000));
    (nanos > 0).then_some(nanos)
}

/// Expiry of a blocking send, if the socket has a send timeout.
fn send_deadline(fd: BorrowedFd<'_>) -> Option<i64> {
    socket_timeout_ns(fd, sockopt::SendTimeout)
        .map(|nanos| ClockState::now_ns(libc::CLOCK_MONOTONIC).saturating_add(nanos))
}

/// A transferred byte count as a syscall return value.
fn count(n: usize) -> i32 {
    i32::try_from(n).unwrap_or(i32::MAX)
}

/// Handle `SYS_socket`: permit `AF_UNIX`, and TCP or UDP over `AF_INET` and
/// `AF_INET6`. Other protocols (SCTP, MPTCP, ICMP) would reach the network
/// without review.
#[must_use]
pub fn handle_socket(notif: &SeccompNotif) -> Option<i32> {
    let [domain, ty, protocol] = [0, 1, 2].map(|i| int_arg(notif.data.args[i]));
    let allowed = match (domain, ty & 0xFF) {
        (libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_DGRAM | libc::SOCK_SEQPACKET) => {
            protocol == 0
        }
        (libc::AF_INET | libc::AF_INET6, libc::SOCK_STREAM) => {
            matches!(protocol, 0 | libc::IPPROTO_TCP)
        }
        (libc::AF_INET | libc::AF_INET6, libc::SOCK_DGRAM) => {
            matches!(protocol, 0 | libc::IPPROTO_UDP)
        }
        _ => false,
    };
    (!allowed).then_some(-libc::EAFNOSUPPORT)
}

/// Handle `SYS_bind` and `SYS_listen` for CUDA's abstract UVM listener socket.
pub fn handle_uvm_listener(listener: BorrowedFd<'_>, notif: &SeccompNotif) -> i32 {
    let Ok(fd) = dup_fd(notif.pid, int_arg(notif.data.args[0])) else {
        return -libc::EBADF;
    };
    let Ok(current) = getsockname::<SockaddrStorage>(fd.as_raw_fd()) else {
        return -libc::EACCES;
    };
    if current.family() != Some(AddressFamily::Unix)
        || getsockopt(&fd, sockopt::SockType).ok() != Some(SockType::SeqPacket)
    {
        return -libc::EACCES;
    }
    if i64::from(notif.data.nr) == libc::SYS_listen {
        let is_bound_fs = current
            .as_unix_addr()
            .and_then(UnixAddr::path)
            .is_some_and(|p| p.is_absolute());
        if is_bound_fs && seccomp_notif_id_valid(listener, notif.id) {
            let backlog = int_arg(notif.data.args[1]).max(1);
            let Ok(bl) = nix::sys::socket::Backlog::new(backlog) else {
                return -libc::EINVAL;
            };
            return listen(&fd, bl).map_or_else(|e| -(e as i32), |()| 0);
        }
        return -libc::EACCES;
    }

    let addr_len = usize::try_from(int_arg(notif.data.args[2])).unwrap_or(usize::MAX);
    if !(14..=std::mem::size_of::<libc::sockaddr_un>()).contains(&addr_len) {
        return -libc::EACCES;
    }
    let Some(raw) = RawSockaddr::read(notif.pid, notif.data.args[1], addr_len) else {
        return -libc::EACCES;
    };
    if i32::from(mem::ne_u16(&raw, 0)) != libc::AF_UNIX || !raw[2..].starts_with(b"\0cuda-uvmfd-") {
        return -libc::EACCES;
    }
    let tmp = std::env::var("TMPDIR")
        .ok()
        .filter(|s| s.starts_with('/') && s.len() <= 64);
    let tmp_dir = tmp.as_deref().unwrap_or("/tmp");
    if !seccomp_notif_id_valid(listener, notif.id) {
        return -libc::EACCES;
    }
    let dir = if let Some(template) =
        StackBuf::<128>::try_fmt(format_args!("{tmp_dir}/agent-uvm-XXXXXX"))
    {
        let Ok(template) = template.as_str() else {
            return -libc::EACCES;
        };
        let Ok(dir) = mkdtemp(template) else {
            return -libc::EACCES;
        };
        dir
    } else {
        let Ok(dir) = mkdtemp(format!("{tmp_dir}/agent-uvm-XXXXXX").as_str()) else {
            return -libc::EACCES;
        };
        dir
    };
    let sock_path: PathBuf = dir.join("socket");
    let res = UnixAddr::new(&sock_path).map_or(-libc::EACCES, |addr| {
        bind(fd.as_raw_fd(), &addr).map_or_else(|e| -(e as i32), |()| 0)
    });
    let _ = unlink(&sock_path);
    let _ = fs::remove_dir(&dir);
    res
}

/// Captured connect/sendto request ready for broker review.
pub struct NetworkRequest {
    pub fd: OwnedFd,
    pub sock_type: SockType,
    pub endpoint: SocketAddr,
    pub raw_addr: RawSockaddr,
    pub kind: ConnectKind,
}

/// Capture and validate a `connect()` or `sendto()` syscall notification.
pub fn parse_network_request(
    net: &mut NetState,
    notif: &SeccompNotif,
    sending: bool,
) -> Result<NetworkRequest, i32> {
    let args = notif.data.args;
    let size =
        usize::try_from(int_arg(if sending { args[5] } else { args[2] })).unwrap_or(usize::MAX);
    let ptr = if sending { args[4] } else { args[1] };
    let raw_addr = RawSockaddr::read(notif.pid, ptr, size).ok_or(-libc::EINVAL)?;
    let endpoint = parse_raw_ip_sockaddr(&raw_addr)
        .filter(|ep| ep.port() != 0)
        .ok_or(-libc::EACCES)?;
    let fd = dup_fd(notif.pid, int_arg(args[0]))?;
    let sock_type = getsockopt(&fd, sockopt::SockType).map_err(|e| -(e as i32))?;
    let kind = if sock_type == SockType::Datagram {
        ConnectKind::Udp
    } else if sock_type == SockType::Stream
        && endpoint.port() == 53
        && net.is_resolver(endpoint.ip())
    {
        ConnectKind::TcpDns
    } else {
        ConnectKind::Tcp
    };
    Ok(NetworkRequest {
        fd,
        sock_type,
        endpoint,
        raw_addr,
        kind,
    })
}

/// Execute an approved `connect()` or `sendto()` after broker review returns.
pub fn finish_network_request(
    net: &mut NetState,
    listener: BorrowedFd<'_>,
    notif: &SeccompNotif,
    req: &NetworkRequest,
    sending: bool,
    answer: ReviewAnswer,
    out: &mut impl Write,
) -> i32 {
    if !seccomp_notif_id_valid(listener, notif.id) {
        return -libc::EACCES;
    }
    let redirect = match answer {
        ReviewAnswer::Deny | ReviewAnswer::DenyCached => return -libc::EACCES,
        ReviewAnswer::RedirectAutoSniff if !sending && req.sock_type == SockType::Stream => {
            Some(RedirectProtocol::AutoSniff)
        }
        ReviewAnswer::RedirectHttpOnly if !sending && req.sock_type == SockType::Stream => {
            Some(RedirectProtocol::HttpOnly)
        }
        ReviewAnswer::RedirectQuic if !sending && req.sock_type == SockType::Datagram => {
            Some(RedirectProtocol::Quic)
        }
        ReviewAnswer::Allow | ReviewAnswer::AllowCached => None,
        _ => return -libc::EACCES,
    };
    if let Some(proto) = redirect {
        return net.redirect_stream(req.fd.as_fd(), req.endpoint, proto, notif.pid, out);
    }

    // Replies to this socket are watched for names, so remember it.
    let query_cookie = (req.sock_type == SockType::Datagram
        && req.endpoint.port() == 53
        && net.is_resolver(req.endpoint.ip()))
    .then(|| getsockopt_cookie(req.fd.as_fd()).ok())
    .flatten();
    let result = if sending {
        let len = usize::try_from(notif.data.args[2]).unwrap_or(usize::MAX);
        if req.sock_type != SockType::Datagram || len > 65536 {
            return -libc::EACCES;
        }
        let payload = scratch(&mut net.packet_buf, len);
        if mem::read_exact_buf(notif.pid, notif.data.args[1], payload).is_err() {
            return -libc::EACCES;
        }
        sendto_raw(
            req.fd.as_fd(),
            payload,
            libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
            &req.raw_addr,
        )
        .map_or_else(
            |e| io_err(&e, libc::EIO),
            |n| i32::try_from(n).unwrap_or(i32::MAX),
        )
    } else if req.kind == ConnectKind::TcpDns {
        net.redirect_stream(
            req.fd.as_fd(),
            req.endpoint,
            RedirectProtocol::TcpDns,
            notif.pid,
            out,
        )
    } else {
        // Only datagram sockets are allowed to connect directly; this never
        // blocks. Streams are redirected to the broker.
        connect_raw(req.fd.as_fd(), &req.raw_addr).map_or_else(|e| io_err(&e, libc::EACCES), |()| 0)
    };
    if result >= 0 {
        net.resolver_queries.extend(query_cookie);
    }
    result
}

// ---------------------------------------------------------------------------
// Tracee msghdr / iovec / cmsg decoders
// ---------------------------------------------------------------------------

struct TraceeMsgHdr {
    name_ptr: u64,
    namelen: u32,
    iov_ptr: u64,
    iovlen: usize,
    control_ptr: u64,
    controllen: usize,
}

/// The kernel's `msg_iovlen` limit accepted from a tracee.
const MAX_IOVECS: usize = 16;

#[derive(Clone, Copy, Default)]
struct TraceeIovec {
    base: u64,
    len: usize,
}

/// A tracee's iovec array, held inline.
struct TraceeIovecs {
    entries: [TraceeIovec; MAX_IOVECS],
    len: usize,
}

impl TraceeIovecs {
    fn single(iov: TraceeIovec) -> Self {
        let mut entries = [TraceeIovec::default(); MAX_IOVECS];
        entries[0] = iov;
        Self { entries, len: 1 }
    }

    /// Read `count` entries at `ptr`. `None` if `count` exceeds
    /// [`MAX_IOVECS`] or the tracee memory is unreadable.
    fn read(pid: u32, ptr: u64, count: usize) -> Option<Self> {
        let mut raw = [0_u8; MAX_IOVECS * 16];
        let raw = raw.get_mut(..count.checked_mul(16)?)?;
        mem::read_exact_buf(pid, ptr, raw).ok()?;
        let mut entries = [TraceeIovec::default(); MAX_IOVECS];
        for (entry, c) in entries.iter_mut().zip(raw.as_chunks::<16>().0) {
            *entry = TraceeIovec {
                base: mem::ne_u64(c, 0),
                len: usize::try_from(mem::ne_u64(c, 8)).ok()?,
            };
        }
        Some(Self {
            entries,
            len: count,
        })
    }
}

impl Deref for TraceeIovecs {
    type Target = [TraceeIovec];

    fn deref(&self) -> &[TraceeIovec] {
        &self.entries[..self.len]
    }
}

fn read_tracee_msghdr(pid: u32, addr: u64) -> Option<TraceeMsgHdr> {
    let raw = mem::read_exact::<56>(pid, addr).ok()?;
    Some(TraceeMsgHdr {
        name_ptr: mem::ne_u64(&raw, 0),
        namelen: mem::ne_u32(&raw, 8),
        iov_ptr: mem::ne_u64(&raw, 16),
        iovlen: usize::try_from(mem::ne_u64(&raw, 24)).ok()?,
        control_ptr: mem::ne_u64(&raw, 32),
        controllen: usize::try_from(mem::ne_u64(&raw, 40)).ok()?,
    })
}

fn gather_iovecs<'a>(pid: u32, iovs: &[TraceeIovec], buf: &'a mut Vec<u8>) -> Option<&'a [u8]> {
    let total = iovs
        .iter()
        .try_fold(0_usize, |acc, v| acc.checked_add(v.len))?;
    if total > 65536 {
        return None;
    }
    let out = scratch(buf, total);
    let mut pos = 0_usize;
    for iov in iovs {
        if iov.len > 0 {
            mem::read_exact_buf(pid, iov.base, &mut out[pos..pos + iov.len]).ok()?;
            pos += iov.len;
        }
    }
    Some(out)
}

fn parse_tracee_udp_gso(pid: u32, control_ptr: u64, controllen: usize) -> Option<u16> {
    if !(18..=32).contains(&controllen) {
        return None;
    }
    let mut raw = [0_u8; 32];
    mem::read_exact_buf(pid, control_ptr, &mut raw[..controllen]).ok()?;
    (mem::ne_u64(&raw, 0) == 18
        && mem::ne_i32(&raw, 8) == libc::IPPROTO_UDP
        && mem::ne_i32(&raw, 12) == UDP_SEGMENT)
        .then(|| mem::ne_u16(&raw, 16))
}
