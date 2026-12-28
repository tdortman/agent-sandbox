use std::{
    cell::RefCell,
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
const DIAG_REQUEST_LEN: usize = NETLINK_HEADER_LEN + INET_DIAG_REQUEST_LEN;
const INET_DIAG_MESSAGE_LEN: usize = 72;
const DIAG_BUFFER_LEN: usize = 64 * 1024;

thread_local! {
    static DIAG_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}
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
    let mut seen_any = false;
    let mut seen_open = false;
    let result = for_each_row(SocketTuple::from_local(local.ip(), local.port()), |row| {
        if row.local_ip == local.ip() {
            seen_any = true;
            if row.inode != 0 {
                seen_open = true;
            }
        }
        Ok(())
    });
    if result.is_err() || !seen_any {
        LocalTcpSocket::Unknown
    } else if seen_open {
        LocalTcpSocket::Open
    } else {
        LocalTcpSocket::Closed
    }
}

/// Visit every socket with an owning descriptor that matches `tuple`, once per
/// inode.
pub(super) fn for_each_entry(
    tuple: SocketTuple,
    mut on_entry: impl FnMut(SocketTableEntry),
) -> Result<(), DiagError> {
    let mut seen_stack = [SocketTableEntry {
        uid: 0,
        inode: SocketInode::new(1).expect("1 > 0"),
    }; 8];
    let mut seen_stack_len = 0_usize;
    let mut seen_heap: Vec<SocketTableEntry> = Vec::new();

    for_each_row(tuple, |row| {
        // TIME_WAIT and request sockets have no owning descriptor, as in
        // procfs.
        let Ok(inode) = SocketInode::new(u64::from(row.inode)) else {
            return Ok(());
        };
        let seen: &[SocketTableEntry] = if seen_heap.is_empty() {
            &seen_stack[..seen_stack_len]
        } else {
            &seen_heap
        };

        if let Some(existing) = seen.iter().find(|entry| entry.inode == inode) {
            if existing.uid != row.uid {
                return Err(DiagError);
            }
            return Ok(());
        }
        let entry = SocketTableEntry {
            uid: row.uid,
            inode,
        };
        if seen_stack_len < seen_stack.len() && seen_heap.is_empty() {
            seen_stack[seen_stack_len] = entry;
            seen_stack_len += 1;
        } else {
            if seen_heap.is_empty() {
                seen_heap.extend_from_slice(&seen_stack[..seen_stack_len]);
            }
            seen_heap.push(entry);
        }
        on_entry(entry);

        Ok(())
    })
}

fn for_each_row(
    tuple: SocketTuple,
    mut on_row: impl FnMut(DiagRow) -> Result<(), DiagError>,
) -> Result<(), DiagError> {
    if tuple.local_port == 0 {
        return Ok(());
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

    DIAG_BUF.with(|cell| {
        let mut buffer = cell.borrow_mut();
        if buffer.len() != DIAG_BUFFER_LEN {
            buffer.resize(DIAG_BUFFER_LEN, 0);
        }

        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());

            if remaining.is_zero() {
                return Err(DiagError);
            }

            match recvfrom::<NetlinkAddr>(socket.as_raw_fd(), &mut buffer) {
                Ok((length, sender)) => {
                    // recvfrom does not expose MSG_TRUNC. Treat a full buffer
                    // as truncated instead of accepting a possibly partial
                    // dump.
                    if length == 0 || length == buffer.len() || !is_kernel_sender(sender) {
                        return Err(DiagError);
                    }

                    if parse_datagram(&buffer[..length], sequence, family, tuple, &mut on_row)? {
                        return Ok(());
                    }
                }

                Err(Errno::EINTR) => {}
                Err(_) => return Err(DiagError),
            }
        }
    })
}

const fn address_family(ip: IpAddr) -> i32 {
    match ip {
        IpAddr::V4(_) => libc::AF_INET,
        IpAddr::V6(_) => libc::AF_INET6,
    }
}

fn write_at(dst: &mut [u8], offset: &mut usize, bytes: &[u8]) {
    dst[*offset..*offset + bytes.len()].copy_from_slice(bytes);
    *offset += bytes.len();
}

fn build_request(
    tuple: SocketTuple,
    family: u8,
    sequence: u32,
) -> Result<[u8; DIAG_REQUEST_LEN], DiagError> {
    let remote = tuple.remote_port != 0;
    let mut request = [0_u8; DIAG_REQUEST_LEN];
    let mut offset = 0;

    // Netlink header.
    write_at(
        &mut request,
        &mut offset,
        &u32::try_from(DIAG_REQUEST_LEN)
            .map_err(|_| DiagError)?
            .to_ne_bytes(),
    );
    write_at(
        &mut request,
        &mut offset,
        &SOCK_DIAG_BY_FAMILY.to_ne_bytes(),
    );
    write_at(
        &mut request,
        &mut offset,
        &(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes(),
    );
    write_at(&mut request, &mut offset, &sequence.to_ne_bytes());
    write_at(&mut request, &mut offset, &0u32.to_ne_bytes());

    // `inet_diag_req_v2`.
    write_at(&mut request, &mut offset, &[
        family,
        u8::try_from(libc::IPPROTO_TCP).map_err(|_| DiagError)?,
        0,
        0,
    ]);
    write_at(&mut request, &mut offset, &TCPF_ALL.to_ne_bytes());

    // idiag_sport is the kernel's local source-port filter. Keep the source
    // address wildcarded so both exact and wildcard local listeners remain
    // visible to NFQ's local-only attribution. A bytecode filter adds no
    // selectivity for this one field.
    write_at(&mut request, &mut offset, &tuple.local_port.to_be_bytes());

    write_at(
        &mut request,
        &mut offset,
        &if remote {
            tuple.remote_port.to_be_bytes()
        } else {
            0u16.to_be_bytes()
        },
    );

    offset += write_address(&mut request[offset..], None, family)?;
    offset += write_address(
        &mut request[offset..],
        remote.then_some(tuple.remote_ip),
        family,
    )?;
    write_at(&mut request, &mut offset, &0u32.to_ne_bytes());
    write_at(&mut request, &mut offset, &u32::MAX.to_ne_bytes());
    write_at(&mut request, &mut offset, &u32::MAX.to_ne_bytes());

    if offset != DIAG_REQUEST_LEN {
        return Err(DiagError);
    }

    Ok(request)
}

fn write_address(
    output: &mut [u8],
    address: Option<IpAddr>,
    family: u8,
) -> Result<usize, DiagError> {
    if output.len() < 16 {
        return Err(DiagError);
    }

    match (i32::from(family), address) {
        (libc::AF_INET | libc::AF_INET6, None) => {
            output[..16].fill(0);
        }

        (libc::AF_INET, Some(IpAddr::V4(address))) => {
            output[..4].copy_from_slice(&address.octets());
            output[4..16].fill(0);
        }

        (libc::AF_INET6, Some(IpAddr::V6(address))) => {
            output[..16].copy_from_slice(&address.octets());
        }

        _ => return Err(DiagError),
    }

    Ok(16)
}

fn is_kernel_sender(sender: Option<NetlinkAddr>) -> bool {
    sender.is_some_and(|sender| sender.pid() == 0 && sender.groups() == 0)
}

fn parse_datagram(
    datagram: &[u8],
    sequence: u32,
    family: u8,
    tuple: SocketTuple,
    on_row: &mut impl FnMut(DiagRow) -> Result<(), DiagError>,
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

            SOCK_DIAG_BY_FAMILY => parse_entry(payload, family, tuple, on_row)?,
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
    on_row: &mut impl FnMut(DiagRow) -> Result<(), DiagError>,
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
    on_row(DiagRow {
        uid,
        inode,
        local_ip,
    })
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
