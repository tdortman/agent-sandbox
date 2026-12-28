//! Classification of `connect`, `sendto`, `sendmsg` and `sendmmsg` targets.
//!
//! Destinations are captured once (see [`crate::capture`]); a filesystem
//! `AF_UNIX` destination is additionally pinned by inode so the policy key and
//! the emulated syscall name the same socket.

use std::{
    fmt::Write,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::{fd::AsFd, unix::ffi::OsStrExt},
    path::Path,
};

use agent_sandbox_core::{FlowProtocol, InlineBuf, ResourceAccess, SocketAccess};

use crate::{
    NetworkTarget, ResourceCapture, ResourceTarget, SeccompNotif, SyscallTarget, UnixCapture,
    capture::{Batch, Msghdr, Sockaddr, capture_sendmmsg, capture_sendmsg, read_sockaddr},
    errno_target,
    pinning::{DirBase, PinScope, Resolver},
};

/// Parsed `AF_UNIX` address: a filesystem path or a kernel abstract name.
#[derive(Debug, PartialEq, Eq)]
enum UnixAddress<'a> {
    Path(&'a str),
    /// Keyed as `@abstract:<text>` (printable UTF-8) or `@hex:<lower-hex>`.
    AbstractHex(String),
}

/// Parsed sockaddr: an Internet endpoint or a Unix-domain address with raw
/// bytes.
#[derive(Debug, PartialEq, Eq)]
enum SockaddrTarget<'a> {
    Inet {
        ip: IpAddr,
        port: u16,
    },
    Unix {
        address: UnixAddress<'a>,
        raw: &'a [u8],
    },
}

/// Format a kernel abstract socket name for use as a policy key.
///
/// Printable UTF-8 names become `@abstract:<text>` so users can write glob
/// rules (`nv_target_process_*`). Binary names fall back to `@hex:<hex>` to
/// stay byte-stable when the name is not valid text.
fn format_abstract_name(name: &[u8]) -> String {
    if !name.is_empty()
        && let Ok(s) = std::str::from_utf8(name)
        && s.bytes().all(|b| b >= 0x20 && b != 0x7F)
    {
        return format!("@abstract:{s}");
    }
    let mut out = String::with_capacity(5 + name.len() * 2);
    out.push_str("@hex:");
    for b in name {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Resolve the transport of a tracee fd via `SO_TYPE`, falling back to
/// `default` when `resolve_scheme` is off or inspection fails. DGRAM maps to
/// UDP; everything else maps to TCP.
fn protocol_for_fd(
    notif: &SeccompNotif,
    sockfd: u64,
    default: FlowProtocol,
    resolve_scheme: bool,
) -> FlowProtocol {
    if !resolve_scheme {
        return default;
    }
    let Some(dup) = i32::try_from(sockfd)
        .ok()
        .and_then(|fd| agent_sandbox_sysutil::dup_tracee_fd(notif.pid, fd).ok())
    else {
        return default;
    };
    agent_sandbox_sysutil::socket_type(&dup).map_or(default, |t| {
        if t == libc::SOCK_DGRAM {
            FlowProtocol::Udp
        } else {
            FlowProtocol::Tcp
        }
    })
}

/// Parse a raw sockaddr buffer into a `SockaddrTarget`.
///
/// Supports `AF_INET`/`AF_INET6` (`IpAddr` + port) and `AF_UNIX` (filesystem
/// path or kernel abstract-namespace name). For abstract Unix names the policy
/// key uses the full `addrlen` span (including embedded NULs), not C-string
/// truncation.
fn parse_sockaddr(bytes: &[u8], addrlen: usize) -> Option<SockaddrTarget<'_>> {
    let addrlen = addrlen.min(bytes.len());
    if addrlen < 2 {
        return None;
    }
    let family = i32::from(u16::from_ne_bytes([bytes[0], bytes[1]]));
    match family {
        libc::AF_INET if addrlen >= 16 => Some(SockaddrTarget::Inet {
            ip: IpAddr::V4(Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7])),
            port: u16::from_be_bytes([bytes[2], bytes[3]]),
        }),
        libc::AF_INET6 if addrlen >= 28 => Some(SockaddrTarget::Inet {
            ip: IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[8..24]).ok()?)),
            port: u16::from_be_bytes([bytes[2], bytes[3]]),
        }),
        libc::AF_UNIX if addrlen > 2 => {
            let raw = &bytes[..addrlen];
            // Abstract namespace: the first byte of `sun_path` is NUL.
            if bytes[2] == 0 {
                let name = if addrlen > 3 { &bytes[3..addrlen] } else { &[] };
                Some(SockaddrTarget::Unix {
                    address: UnixAddress::AbstractHex(format_abstract_name(name)),
                    raw,
                })
            } else {
                let path_bytes = &bytes[2..addrlen];
                let end = path_bytes
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(path_bytes.len());
                Some(SockaddrTarget::Unix {
                    address: UnixAddress::Path(std::str::from_utf8(&path_bytes[..end]).ok()?),
                    raw,
                })
            }
        }
        _ => None,
    }
}

/// Extract a target from a `connect` syscall notification.
///
/// # Errors
/// Returns an error if reading tracee memory fails.
pub fn target_from_connect(
    resolver: &Resolver,
    notif: &SeccompNotif,
    resolve_scheme: bool,
) -> io::Result<Option<SyscallTarget>> {
    let a = &notif.data.args;
    let sockaddr = read_sockaddr(notif.pid, a[1], a[2])?;
    Ok(classify(
        resolver,
        notif,
        sockaddr,
        FlowProtocol::Tcp,
        resolve_scheme,
        ResourceAccess::Socket(SocketAccess::Connect),
        None,
    ))
}

/// Extract a target from a `sendto` syscall notification. A null `dest_addr`
/// returns `None` because the socket is already connected.
///
/// # Errors
/// Returns an error if reading tracee memory fails.
pub fn target_from_sendto(
    resolver: &Resolver,
    notif: &SeccompNotif,
    resolve_scheme: bool,
) -> io::Result<Option<SyscallTarget>> {
    let a = &notif.data.args;
    // The seccomp filter already lets a null destination through.
    if a[4] == 0 {
        return Ok(None);
    }
    let sockaddr = read_sockaddr(notif.pid, a[4], a[5])?;
    Ok(classify(
        resolver,
        notif,
        sockaddr,
        FlowProtocol::Udp,
        resolve_scheme,
        ResourceAccess::Socket(SocketAccess::Send),
        None,
    ))
}

/// Extract a target from a `sendmsg` syscall notification. A null `msg_name`
/// returns `None` because the socket is already connected.
///
/// # Errors
/// Returns an error if reading the tracee's `msghdr` or sockaddr fails.
pub fn target_from_sendmsg(
    resolver: &Resolver,
    notif: &SeccompNotif,
    resolve_scheme: bool,
) -> io::Result<Option<SyscallTarget>> {
    let Some(dst) = capture_sendmsg(notif.pid, notif.data.args[1])? else {
        return Ok(None);
    };
    Ok(classify(
        resolver,
        notif,
        Some(dst.sockaddr),
        FlowProtocol::Udp,
        resolve_scheme,
        ResourceAccess::Socket(SocketAccess::Send),
        Some(dst.msghdr),
    ))
}

/// Extract a target from a `sendmmsg` syscall notification. Multiple distinct
/// destinations are denied so a batch cannot bypass per-destination checks.
///
/// # Errors
/// Returns an error if reading tracee memory fails.
pub fn target_from_sendmmsg(
    resolver: &Resolver,
    notif: &SeccompNotif,
    resolve_scheme: bool,
) -> io::Result<Option<SyscallTarget>> {
    let msgvec = notif.data.args[1];
    let vlen = usize::try_from(notif.data.args[2]).unwrap_or(0);
    if msgvec == 0 || vlen == 0 {
        return Ok(None);
    }
    let dst = match capture_sendmmsg(notif.pid, msgvec, vlen)? {
        Batch::Unaddressed => return Ok(None),
        Batch::Conflicting => return Ok(Some(SyscallTarget::Errno(libc::EACCES))),
        Batch::Single(dst) => dst,
    };
    Ok(classify(
        resolver,
        notif,
        Some(dst.sockaddr),
        FlowProtocol::Udp,
        resolve_scheme,
        ResourceAccess::Socket(SocketAccess::Send),
        None,
    ))
}

/// Classify a captured sockaddr into a `Network` or `UnixSocket` target.
fn classify(
    resolver: &Resolver,
    notif: &SeccompNotif,
    sockaddr: Option<Sockaddr>,
    default_protocol: FlowProtocol,
    resolve_scheme: bool,
    access: ResourceAccess,
    msghdr: Option<Msghdr>,
) -> Option<SyscallTarget> {
    let sockaddr = sockaddr?;
    Some(match parse_sockaddr(sockaddr.as_bytes(), sockaddr.len)? {
        // Port 0 means "unspecified": skip gating here; NFQUEUE enforces
        // egress on the real destination port from the packet header.
        SockaddrTarget::Inet { port: 0, .. } => return None,
        SockaddrTarget::Inet { ip, port } => SyscallTarget::Network(NetworkTarget {
            address: SocketAddr::new(ip, port),
            protocol: protocol_for_fd(notif, notif.data.args[0], default_protocol, resolve_scheme),
        }),
        SockaddrTarget::Unix {
            address: UnixAddress::Path(path),
            raw,
        } => pinned_unix_target(resolver, notif.pid, &raw[..2], path, access, msghdr),
        // Abstract names ride in the same InlineBuf field for policyd matching.
        SockaddrTarget::Unix {
            address: UnixAddress::AbstractHex(name),
            raw,
        } => {
            let len = raw.len().min(sockaddr.bytes.len());
            SyscallTarget::Resource(ResourceTarget {
                path: InlineBuf::<256>::from_slice(name.as_bytes()),
                access,
                capture: ResourceCapture::Unix(UnixCapture {
                    addr: crate::UnixAddr {
                        bytes: sockaddr.bytes,
                        len,
                    },
                    pinned: None,
                    msghdr,
                }),
            })
        }
    })
}

/// Pin the socket inode a filesystem `sun_path` names so a `chdir`, symlink
/// swap, or replaced socket after classification cannot redirect an approval.
fn pinned_unix_target(
    resolver: &Resolver,
    pid: u32,
    family: &[u8],
    name: &str,
    access: ResourceAccess,
    msghdr: Option<Msghdr>,
) -> SyscallTarget {
    let pinned = match resolver.pin_name(pid, DirBase::Cwd, Path::new(name), PinScope::default()) {
        Ok(fd) => fd,
        Err(err) => return errno_target(&err),
    };
    // Unlinked since the lookup: connecting by name would fail the same way.
    let Some(path) = resolver.with_fd_path(pinned.as_fd(), |resolved| {
        resolved.map(|p| InlineBuf::<256>::from_slice(p.as_os_str().as_bytes()))
    }) else {
        return SyscallTarget::Errno(libc::ENOENT);
    };
    let mut addr = crate::UnixAddr {
        bytes: [0_u8; 128],
        len: 0,
    };
    let built = resolver.with_self_fd(pinned.as_fd(), |path_fd| {
        let bytes = path_fd.as_os_str().as_bytes();
        let total = family.len().saturating_add(bytes.len()).saturating_add(1);
        if total > addr.bytes.len() {
            return false;
        }
        addr.bytes[..family.len()].copy_from_slice(family);
        addr.bytes[family.len()..family.len() + bytes.len()].copy_from_slice(bytes);
        addr.bytes[family.len() + bytes.len()] = 0;
        addr.len = total;
        true
    });
    if !built {
        return SyscallTarget::Errno(libc::ENAMETOOLONG);
    }
    SyscallTarget::Resource(ResourceTarget {
        path,
        access,
        capture: ResourceCapture::Unix(UnixCapture {
            addr,
            pinned: Some(pinned),
            msghdr,
        }),
    })
}
