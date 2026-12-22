use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::AsRawFd,
    sync::atomic::{AtomicU32, Ordering},
    time::{Duration, Instant},
};

use nix::{
    errno::Errno,
    sys::{
        socket::{
            AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, bind, recvfrom,
            sendto, setsockopt, socket, sockopt,
        },
        time::{TimeVal, TimeValLike as _},
    },
};

use super::{SocketInode, SocketTableEntry, SocketTuple};
use crate::internal::{read_i32_ne, read_u16_be, read_u16_ne, read_u32_ne};

const NETLINK_HEADER_LEN: usize = 16;
const INET_DIAG_REQUEST_LEN: usize = 56;
const INET_DIAG_MESSAGE_LEN: usize = 72;
const DIAG_BUFFER_LEN: usize = 64 * 1024;
const DIAG_RECEIVE_TIMEOUT: Duration = Duration::from_millis(25);
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_DUMP: u16 = 0x0300;
const NLM_F_DUMP_INTR: u16 = 0x0010;
const NLMSG_NOOP: u16 = 0x0001;
const NLMSG_ERROR: u16 = 0x0002;
const NLMSG_DONE: u16 = 0x0003;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const TCPF_ALL: u32 = 0x0FFF;
static NEXT_SEQUENCE: AtomicU32 = AtomicU32::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct DiagError;

/// One socket of the dump that matches the queried tuple. `inode` is zero
/// for `TIME_WAIT` and request sockets and for orphans.
struct DiagRow {
    uid: u32,
    inode: u32,
    local_ip: IpAddr,
}

/// What the kernel's TCP socket table says about the socket bound to a local
/// address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalTcpSocket {
    /// A descriptor still owns the socket, possibly after `shutdown(SHUT_WR)`.
    Open,
    /// The socket is an orphan with no inode: its owner closed it completely.
    Closed,
    /// The table has no answer: the socket is not visible from here, or the
    /// query failed.
    Unknown,
}

/// Look up the TCP socket bound exactly to `local` in the socket table. The
/// dump needs no capability.
#[must_use]
pub fn local_tcp_socket(local: SocketAddr) -> LocalTcpSocket {
    let Ok(rows) = dump(SocketTuple::from_local(local.ip(), local.port())) else {
        return LocalTcpSocket::Unknown;
    };
    let mut bound = rows.iter().filter(|row| row.local_ip == local.ip());
    match bound.next() {
        None => LocalTcpSocket::Unknown,
        Some(first) if first.inode != 0 || bound.any(|row| row.inode != 0) => LocalTcpSocket::Open,
        Some(_) => LocalTcpSocket::Closed,
    }
}

/// The sockets with an owning descriptor that match `tuple`, once per inode.
pub(super) fn entries(tuple: SocketTuple) -> Result<Vec<SocketTableEntry>, DiagError> {
    let mut entries: Vec<SocketTableEntry> = Vec::new();

    for row in dump(tuple)? {
        // TIME_WAIT and request sockets have no owning descriptor, as in
        // procfs.
        let Ok(inode) = SocketInode::new(u64::from(row.inode)) else {
            continue;
        };

        if let Some(existing) = entries.iter().find(|entry| entry.inode == inode) {
            if existing.uid != row.uid {
                return Err(DiagError);
            }
        } else {
            entries.push(SocketTableEntry {
                uid: row.uid,
                inode,
            });
        }
    }

    Ok(entries)
}

fn dump(tuple: SocketTuple) -> Result<Vec<DiagRow>, DiagError> {
    if tuple.local_port == 0 {
        return Ok(Vec::new());
    }

    let family = u8::try_from(address_family(tuple.local_ip)).map_err(|_| DiagError)?;

    if tuple.remote_port != 0 && address_family(tuple.remote_ip) != i32::from(family) {
        return Err(DiagError);
    }

    let sequence = NEXT_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let request = build_request(tuple, family, sequence)?;

    let socket = socket(
        AddressFamily::Netlink,
        SockType::Datagram,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkSockDiag,
    )
    .map_err(|_| DiagError)?;

    setsockopt(&socket, sockopt::ReceiveTimeout, &TimeVal::milliseconds(25))
        .map_err(|_| DiagError)?;

    let local = NetlinkAddr::new(0, 0);
    bind(socket.as_raw_fd(), &local).map_err(|_| DiagError)?;
    let kernel = NetlinkAddr::new(0, 0);

    let sent =
        sendto(socket.as_raw_fd(), &request, &kernel, MsgFlags::empty()).map_err(|_| DiagError)?;

    if sent != request.len() {
        return Err(DiagError);
    }

    let deadline = Instant::now() + DIAG_RECEIVE_TIMEOUT;
    let mut buffer = vec![0u8; DIAG_BUFFER_LEN];
    let mut entries = Vec::new();

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());

        if remaining.is_zero() {
            return Err(DiagError);
        }

        match recvfrom::<NetlinkAddr>(socket.as_raw_fd(), &mut buffer) {
            Ok((length, sender)) => {
                // recvfrom does not expose MSG_TRUNC. Treat a full buffer as
                // truncated instead of accepting a possibly partial dump.
                if length == 0 || length == buffer.len() || !is_kernel_sender(sender) {
                    return Err(DiagError);
                }

                if parse_datagram(&buffer[..length], sequence, family, tuple, &mut entries)? {
                    return Ok(entries);
                }
            }

            Err(Errno::EINTR) => {}
            Err(_) => return Err(DiagError),
        }
    }
}

const fn address_family(ip: IpAddr) -> i32 {
    match ip {
        IpAddr::V4(_) => libc::AF_INET,
        IpAddr::V6(_) => libc::AF_INET6,
    }
}

fn build_request(tuple: SocketTuple, family: u8, sequence: u32) -> Result<Vec<u8>, DiagError> {
    const MESSAGE_LEN: usize = NETLINK_HEADER_LEN + INET_DIAG_REQUEST_LEN;

    let remote = tuple.remote_port != 0;
    let mut request = Vec::with_capacity(MESSAGE_LEN);

    // Netlink header.
    request.extend(
        u32::try_from(MESSAGE_LEN)
            .map_err(|_| DiagError)?
            .to_ne_bytes(),
    );
    request.extend(SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    request.extend((NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    request.extend(sequence.to_ne_bytes());
    request.extend(0u32.to_ne_bytes());

    // `inet_diag_req_v2`.
    request.push(family);
    request.push(u8::try_from(libc::IPPROTO_TCP).map_err(|_| DiagError)?);
    request.push(0);
    request.push(0);
    request.extend(TCPF_ALL.to_ne_bytes());

    // idiag_sport is the kernel's local source-port filter. Keep the source
    // address wildcarded so both exact and wildcard local listeners remain
    // visible to NFQ's local-only attribution. A bytecode filter adds no
    // selectivity for this one field.
    request.extend(tuple.local_port.to_be_bytes());

    request.extend(if remote {
        tuple.remote_port.to_be_bytes()
    } else {
        0u16.to_be_bytes()
    });

    append_address(&mut request, None, family)?;
    append_address(&mut request, remote.then_some(tuple.remote_ip), family)?;
    request.extend(0u32.to_ne_bytes());
    request.extend(u32::MAX.to_ne_bytes());
    request.extend(u32::MAX.to_ne_bytes());

    if request.len() != MESSAGE_LEN {
        return Err(DiagError);
    }

    Ok(request)
}

fn append_address(
    output: &mut Vec<u8>,
    address: Option<IpAddr>,
    family: u8,
) -> Result<(), DiagError> {
    match (i32::from(family), address) {
        (libc::AF_INET | libc::AF_INET6, None) => {
            output.extend([0; 16]);
        }

        (libc::AF_INET, Some(IpAddr::V4(address))) => {
            output.extend(address.octets());
            output.extend([0; 12]);
        }

        (libc::AF_INET6, Some(IpAddr::V6(address))) => {
            output.extend(address.octets());
        }

        _ => return Err(DiagError),
    }

    Ok(())
}

fn is_kernel_sender(sender: Option<NetlinkAddr>) -> bool {
    sender.is_some_and(|sender| sender.pid() == 0 && sender.groups() == 0)
}

fn parse_datagram(
    datagram: &[u8],
    sequence: u32,
    family: u8,
    tuple: SocketTuple,
    rows: &mut Vec<DiagRow>,
) -> Result<bool, DiagError> {
    if datagram.is_empty() {
        return Err(DiagError);
    }

    let mut offset = 0;
    let mut done = false;

    while offset < datagram.len() {
        let remaining = datagram.len() - offset;
        if done || remaining < NETLINK_HEADER_LEN {
            return Err(DiagError);
        }
        let message_len = read_u32_ne(datagram, offset).ok_or(DiagError)? as usize;
        let aligned_len = message_len.checked_add(3).ok_or(DiagError)? & !3;
        if message_len < NETLINK_HEADER_LEN || message_len > remaining || aligned_len > remaining {
            return Err(DiagError);
        }
        let message_type = read_u16_ne(datagram, offset + 4).ok_or(DiagError)?;
        let flags = read_u16_ne(datagram, offset + 6).ok_or(DiagError)?;
        let message_sequence = read_u32_ne(datagram, offset + 8).ok_or(DiagError)?;
        // The header port ID names the receiver; recvfrom authenticates the
        // kernel sender.
        if message_sequence != sequence || flags & NLM_F_DUMP_INTR != 0 {
            return Err(DiagError);
        }
        let payload = &datagram[offset + NETLINK_HEADER_LEN..offset + message_len];

        match message_type {
            NLMSG_NOOP => {}

            NLMSG_ERROR => {
                if read_i32_ne(payload, 0).ok_or(DiagError)? != 0 {
                    return Err(DiagError);
                }
            }

            NLMSG_DONE => {
                if !payload.is_empty() && read_u32_ne(payload, 0).ok_or(DiagError)? != 0 {
                    return Err(DiagError);
                }
                done = true;
            }

            SOCK_DIAG_BY_FAMILY => parse_entry(payload, family, tuple, rows)?,
            _ => return Err(DiagError),
        }

        offset += aligned_len;
    }

    Ok(done)
}

fn parse_entry(
    payload: &[u8],
    family: u8,
    tuple: SocketTuple,
    rows: &mut Vec<DiagRow>,
) -> Result<(), DiagError> {
    if payload.len() < INET_DIAG_MESSAGE_LEN
        || payload[0] != family
        || read_u16_be(payload, 4).ok_or(DiagError)? != tuple.local_port
    {
        return Err(DiagError);
    }
    let remote_port = read_u16_be(payload, 6).ok_or(DiagError)?;
    let local_ip = decode_address(family, payload.get(8..24).ok_or(DiagError)?)?;
    let remote_ip = decode_address(family, payload.get(24..40).ok_or(DiagError)?)?;
    let uid = read_u32_ne(payload, 64).ok_or(DiagError)?;
    let inode = read_u32_ne(payload, 68).ok_or(DiagError)?;
    let wildcard_ip = match tuple.local_ip {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    if (local_ip != tuple.local_ip && local_ip != wildcard_ip)
        || (tuple.remote_port != 0
            && (remote_port != tuple.remote_port || remote_ip != tuple.remote_ip))
    {
        return Ok(());
    }
    rows.push(DiagRow {
        uid,
        inode,
        local_ip,
    });
    Ok(())
}

fn decode_address(family: u8, bytes: &[u8]) -> Result<IpAddr, DiagError> {
    if bytes.len() != 16 {
        return Err(DiagError);
    }

    match i32::from(family) {
        libc::AF_INET => {
            if bytes[4..].iter().any(|byte| *byte != 0) {
                return Err(DiagError);
            }
            Ok(IpAddr::V4(Ipv4Addr::new(
                bytes[0], bytes[1], bytes[2], bytes[3],
            )))
        }

        libc::AF_INET6 => Ok(IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(bytes).map_err(|_| DiagError)?,
        ))),

        _ => Err(DiagError),
    }
}
