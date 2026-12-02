//! The URL scheme of an INET target comes from the socket type, and the
//! socket is only inspected when a caller asks for the scheme.

use std::os::fd::{AsRawFd, OwnedFd};

use agent_sandbox_syscall::policy::nr;
use agent_sandbox_syscall_broker::{
    Resolver, SeccompData, SeccompNotif, SyscallTarget, target_from_notification,
    target_from_notification_with,
};
use nix::sys::socket::{AddressFamily, SockFlag, SockType, socket};

fn datagram_socket() -> OwnedFd {
    socket(
        AddressFamily::Inet,
        SockType::Datagram,
        SockFlag::SOCK_CLOEXEC,
        None,
    )
    .expect("datagram socket")
}

/// The `sockaddr_in` for 192.0.2.1:9.
fn sockaddr() -> Vec<u8> {
    let mut addr = u16::try_from(libc::AF_INET)
        .expect("AF_INET fits sa_family_t")
        .to_ne_bytes()
        .to_vec();
    addr.extend_from_slice(&9_u16.to_be_bytes());
    addr.extend_from_slice(&[192, 0, 2, 1]);
    addr.extend_from_slice(&[0; 8]);
    addr
}

/// `connect(sock, addr)` issued by this process; `addr` must outlive the use.
fn connect_notification(sock: &OwnedFd, addr: &[u8]) -> SeccompNotif {
    SeccompNotif {
        pid: std::process::id(),
        data: SeccompData {
            nr: i32::try_from(nr::CONNECT).expect("syscall number fits"),
            args: [
                u64::try_from(sock.as_raw_fd()).expect("fd is non-negative"),
                addr.as_ptr() as u64,
                u64::try_from(addr.len()).expect("addrlen fits"),
                0,
                0,
                0,
            ],
            ..SeccompData::default()
        },
        ..SeccompNotif::default()
    }
}

fn scheme(target: Option<SyscallTarget>) -> String {
    let Some(SyscallTarget::Network(target)) = target else {
        panic!("expected a network target, got {target:?}");
    };
    target.scheme
}

#[test]
fn scheme_follows_the_socket_type_when_resolved() {
    let sock = datagram_socket();
    let addr = sockaddr();
    let notif = connect_notification(&sock, &addr);
    let resolver = Resolver::default();

    let resolved = target_from_notification(&resolver, &notif).expect("classify connect");
    assert_eq!(scheme(resolved), "udp");

    // Not resolved: the socket is left alone and connect's default stands.
    let unresolved =
        target_from_notification_with(&resolver, &notif, false).expect("classify connect");
    assert_eq!(scheme(unresolved), "tcp");
}
