//! Seccomp user-notification broker for the sandbox.
//!
//! This crate owns the kernel-facing side of syscall mediation: it defines
//! the seccomp notification ioctls and their `repr(C)` structs, classifies
//! notified syscalls into network / resource / filesystem targets, and
//! reaches policyd through [`PersistentPolicyClient`] to decide whether each
//! target is allowed.
//!
//! Tracee arguments are read once per notification ([`capture`]), and the
//! objects they name are pinned through a [`Resolver`] ([`pinning`]); policy
//! dispatch and emulation consume those captured values.

mod capture;
mod filesystem;
mod open;
mod pinning;
mod policy_client;
mod socket;

use std::{io, net::SocketAddr, os::fd::OwnedFd};

use agent_sandbox_core::{FlowProtocol, InlineBuf, ResourceAccess, ResourceKind};
use agent_sandbox_syscall::{floor::FileCreation, policy::nr};
pub use agent_sandbox_sysutil::{
    PATH_MAX, StackBuf, read_tracee_bytes,
    remote::{
        SECCOMP_ADDFD_FLAG_SEND, SECCOMP_IOCTL_NOTIF_ADDFD, SECCOMP_IOCTL_NOTIF_ID_VALID,
        SECCOMP_IOCTL_NOTIF_RECV, SECCOMP_IOCTL_NOTIF_SEND, SECCOMP_USER_NOTIF_FLAG_CONTINUE,
        SeccompData, SeccompNotif, SeccompNotifAddFd as SeccompNotifAddfd, SeccompNotifResp,
    },
};
pub use capture::{Msghdr, OpenHow};
pub use filesystem::{FilesystemChecks, FilesystemMutation, FilesystemTarget};
pub use open::reopen_held_terminal;
pub use pinning::{DirBase, Entry, PinScope, Pinned, Resolver, Start, TraceeFd};
pub use policy_client::PersistentPolicyClient;

/// Reusable per-worker scratch buffers for zero-allocation path resolution and
/// tracee pathname reads.
pub struct PathScratch {
    pub(crate) raw_a: [u8; PATH_MAX],
    pub(crate) link_buf: [u8; PATH_MAX],
    pub(crate) walk_a: [u8; PATH_MAX],
    pub(crate) walk_b: [u8; PATH_MAX],
    pub(crate) proc_buf: StackBuf<PATH_MAX>,
}

impl Default for PathScratch {
    fn default() -> Self {
        Self::new()
    }
}

impl PathScratch {
    /// Allocate a zeroed scratch buffer set on the stack or worker frame.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            raw_a: [0_u8; PATH_MAX],
            link_buf: [0_u8; PATH_MAX],
            walk_a: [0_u8; PATH_MAX],
            walk_b: [0_u8; PATH_MAX],
            proc_buf: StackBuf::new(),
        }
    }
}

/// Classify one seccomp notification for policy dispatch or emulation, with
/// the filesystem mediated.
///
/// # Errors
/// Returns tracee memory, descriptor, and path-resolution errors.
pub fn target_from_notification(
    resolver: &Resolver,
    notif: &SeccompNotif,
) -> io::Result<Option<SyscallTarget>> {
    let mut scratch = PathScratch::new();
    target_from_notification_with_scratch(resolver, notif, true, FileCreation::Broker, &mut scratch)
}

/// [`target_from_notification`] with control over INET URL schemes and over
/// who creates files.
///
/// With `resolve_scheme` off the socket type is not inspected and the scheme
/// is the syscall's default (`tcp` for connect, `udp` for the send family);
/// callers pass `false` only when no decision reads it. With
/// [`FileCreation::Broker`] an `O_CREAT` open of a missing name is a
/// filesystem target.
///
/// # Errors
/// Returns tracee memory, descriptor, and path-resolution errors.
pub fn target_from_notification_with(
    resolver: &Resolver,
    notif: &SeccompNotif,
    resolve_scheme: bool,
    creation: FileCreation,
) -> io::Result<Option<SyscallTarget>> {
    let mut scratch = PathScratch::new();
    target_from_notification_with_scratch(resolver, notif, resolve_scheme, creation, &mut scratch)
}

/// [`target_from_notification_with`] reusing a caller-owned [`PathScratch`].
///
/// # Errors
/// Returns tracee memory, descriptor, and path-resolution errors.
pub fn target_from_notification_with_scratch(
    resolver: &Resolver,
    notif: &SeccompNotif,
    resolve_scheme: bool,
    creation: FileCreation,
    scratch: &mut PathScratch,
) -> io::Result<Option<SyscallTarget>> {
    match i64::from(notif.data.nr) {
        nr::SENDTO => socket::target_from_sendto(resolver, notif, resolve_scheme),
        nr::CONNECT => socket::target_from_connect(resolver, notif, resolve_scheme),
        nr::SENDMSG => socket::target_from_sendmsg(resolver, notif, resolve_scheme),
        nr::SENDMMSG => socket::target_from_sendmmsg(resolver, notif, resolve_scheme),
        nr::OPEN | nr::OPENAT | nr::OPENAT2 | nr::CREAT => {
            Ok(open::target_from_open(resolver, notif, creation, scratch))
        }
        // A file handle names a file without a path, so neither the path policy
        // nor the device classification can see the target. Obtaining one also
        // needs CAP_DAC_READ_SEARCH, which the sandbox never holds, so the API
        // is reported as absent rather than mapped onto a path check.
        nr::IO_URING_SETUP
        | nr::IO_URING_ENTER
        | nr::IO_URING_REGISTER
        | nr::NAME_TO_HANDLE_AT
        | nr::OPEN_BY_HANDLE_AT => Ok(Some(SyscallTarget::Errno(libc::ENOSYS))),
        _ => Ok(filesystem::target_from_filesystem_mutation(
            resolver, notif, scratch,
        )),
    }
}

pub(crate) fn errno_err(errno: i32) -> io::Error {
    io::Error::from_raw_os_error(errno)
}

pub(crate) fn arg_u32(raw: u64) -> io::Result<u32> {
    u32::try_from(raw).map_err(|_| errno_err(libc::EINVAL))
}

/// The target that completes a syscall with the errno of a failed lookup.
pub(crate) fn errno_target(err: &io::Error) -> SyscallTarget {
    SyscallTarget::Errno(err.raw_os_error().unwrap_or(libc::EACCES))
}

/// Network mediation mode selected by the trusted launcher.
///
/// `Direct` preserves transport policy RPC checks. `Proxy` lets the
/// transparent proxy own every TCP and UDP `AF_INET`/`AF_INET6`
/// connect/send decision (TCP is sniffed into HTTP or passthrough, UDP is
/// transport-checked per flow); other network destinations remain gated by
/// seccomp user notification. Unix resources and filesystem mediation remain
/// unchanged in both modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum NetworkMode {
    /// Direct mediation: network transport policy checks are performed
    /// through the normal `Check` RPC, with no transparent proxy.
    Direct,
    /// Proxy mediation: the transparent proxy owns every TCP and UDP
    /// `AF_INET`/`AF_INET6` connect/send decision; other network
    /// destinations stay gated by seccomp user notification.
    Proxy,
}

/// An Internet endpoint target from a sandboxed syscall.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkTarget {
    /// Destination address and port.
    pub address: SocketAddr,
    /// Transport of the socket; its name is the URL scheme policyd sees.
    pub protocol: FlowProtocol,
}

/// Resource access target from a sandboxed syscall: a Unix-domain socket
/// path or a device node gated independently of network policy.
///
/// `capture` carries everything emulation needs, read from the tracee while
/// classifying: the broker never re-reads a pointer-bearing argument after
/// policy approval, which would be TOCTOU-racy.
#[derive(Debug)]
pub struct ResourceTarget {
    /// Canonical path of the pinned inode, or the abstract-name policy key.
    pub path: InlineBuf<256>,
    /// Access mode (read/write/etc.) being requested.
    pub access: ResourceAccess,
    /// Captured arguments consumed by emulation.
    pub capture: ResourceCapture,
}

impl ResourceTarget {
    /// The canonical path or abstract-name key as a [`std::path::Path`].
    #[must_use]
    pub fn as_path(&self) -> &std::path::Path {
        use std::os::unix::ffi::OsStrExt as _;
        std::path::Path::new(std::ffi::OsStr::from_bytes(self.path.as_slice()))
    }

    /// Whether the target is a Unix socket path or a device node.
    #[must_use]
    pub const fn kind(&self) -> ResourceKind {
        match self.capture {
            ResourceCapture::Unix(_) => ResourceKind::UnixSocket,
            ResourceCapture::Device(_) => ResourceKind::Device,
        }
    }
}

/// Tracee arguments captured for emulating a [`ResourceTarget`].
#[derive(Debug)]
pub enum ResourceCapture {
    /// `connect`, `sendto`, `sendmsg` or `sendmmsg` to an `AF_UNIX` address.
    Unix(UnixCapture),
    /// `open`, `openat`, `openat2` or `creat` of a device node.
    Device(DeviceCapture),
}

/// Inline `AF_UNIX` sockaddr buffer; `sockaddr_un` is 110 bytes and captured
/// abstract names are at most 128 bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UnixAddr {
    /// Captured sockaddr bytes.
    pub bytes: [u8; 128],
    /// Number of valid bytes in `bytes`.
    pub len: usize,
}

impl std::fmt::Debug for UnixAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self.as_bytes(), f)
    }
}

impl UnixAddr {
    /// The valid sockaddr bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Number of valid bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether no bytes were captured.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Captured `AF_UNIX` destination of a socket syscall.
#[derive(Debug)]
pub struct UnixCapture {
    /// The sockaddr the emulated syscall uses. For a filesystem socket: the
    /// captured family followed by the procfs path of `pinned`. For an
    /// abstract name: the captured bytes.
    pub addr: UnixAddr,
    /// Socket inode pinned for a filesystem `AF_UNIX` path; `addr` names it,
    /// so it must live until emulation. `None` for abstract sockets.
    pub pinned: Option<OwnedFd>,
    /// The `msghdr` of a `sendmsg`, captured with its destination.
    pub msghdr: Option<Msghdr>,
}

/// Captured device open.
#[derive(Debug)]
pub struct DeviceCapture {
    /// `O_PATH` handle of the device inode the policy decision names.
    pub pinned: OwnedFd,
    /// Open flags the tracee requested.
    pub flags: i32,
    /// Open mode the tracee requested.
    pub mode: u32,
}

/// Classified target of a notified syscall, driving broker dispatch.
///
/// Network targets go through the `Check` RPC, resource targets through
/// `CheckResource`, filesystem targets through `CheckFilesystem`, `Errno`
/// completes the syscall with that errno, and `None` means continue with no
/// further work. Filesystem mutations are emulated or fail closed; they never
/// use `SECCOMP_USER_NOTIF_FLAG_CONTINUE`.
#[derive(Debug)]
#[allow(
    clippy::large_enum_variant,
    reason = "inline Entry::name InlineBuf<256> avoids heap allocation per filesystem syscall"
)]
pub enum SyscallTarget {
    /// Network target, dispatched through the `Check` RPC.
    Network(NetworkTarget),
    /// Resource target (Unix socket / device node), dispatched through
    /// `CheckResource`.
    Resource(ResourceTarget),
    /// Filesystem mutation target, dispatched through `CheckFilesystem`.
    Filesystem(FilesystemTarget),
    /// Complete the syscall by returning this errno value to the tracee.
    Errno(i32),
}

/// Return true when `notif.data.arch` matches the broker's native audit arch.
#[must_use]
pub const fn notification_arch_valid(notif: &SeccompNotif) -> bool {
    notif.data.arch == agent_sandbox_syscall::policy::AUDIT_ARCH_NATIVE
}

/// A received notification the tracee still waits on.
///
/// Only [`recv_notification`] creates one, and answering consumes it, so each
/// notification is answered at most once; `#[must_use]` flags a dropped one.
#[derive(Debug)]
#[must_use = "an unanswered notification leaves the tracee blocked"]
pub struct PendingNotif {
    listener_fd: i32,
    id: u64,
}

/// A kernel notification and the token that answers it.
#[derive(Debug)]
pub struct Received {
    /// The notified syscall.
    pub notif: SeccompNotif,
    /// The obligation to answer `notif`.
    pub pending: PendingNotif,
}

/// [`PendingNotif::send_addfd`] failed; the notification is still pending, so
/// the caller answers it through `pending`.
#[derive(Debug)]
pub struct AddfdFailure {
    /// Why the descriptor could not be installed.
    pub error: io::Error,
    /// The still-unanswered notification.
    pub pending: PendingNotif,
}

/// Receive a seccomp notification from the listener fd.
///
/// # Errors
/// Returns an error if the `SECCOMP_IOCTL_NOTIF_RECV` ioctl fails.
pub fn recv_notification(listener_fd: i32) -> io::Result<Received> {
    let mut notif = SeccompNotif::default();
    agent_sandbox_sysutil::ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_RECV, &mut notif)?;
    Ok(Received {
        pending: PendingNotif {
            listener_fd,
            id: notif.id,
        },
        notif,
    })
}

impl PendingNotif {
    /// Send a response to the seccomp notification.
    ///
    /// `val` is the syscall return value and `error` is the negative errno to
    /// inject. `flags` may request `SECCOMP_USER_NOTIF_FLAG_CONTINUE`.
    ///
    /// The kernel validates the notification id while holding the filter lock,
    /// so a stale id is rejected here with `ENOENT` without a preceding
    /// `SECCOMP_IOCTL_NOTIF_ID_VALID` round trip on the per-syscall hot path.
    ///
    /// # Errors
    /// Returns an error if the notification id is stale or the
    /// `SECCOMP_IOCTL_NOTIF_SEND` ioctl fails.
    pub fn send_response(self, val: i64, error: i32, flags: u32) -> io::Result<()> {
        let mut resp = SeccompNotifResp {
            id: self.id,
            val,
            error,
            flags,
        };
        agent_sandbox_sysutil::ioctl(self.listener_fd, SECCOMP_IOCTL_NOTIF_SEND, &mut resp)
    }

    /// Duplicate a broker-held fd into the tracee as the syscall result.
    ///
    /// `SECCOMP_ADDFD_FLAG_SEND` makes the kernel atomically install the fd
    /// into the tracee's fd table AND complete the notification in one step,
    /// so no follow-up `SECCOMP_IOCTL_NOTIF_SEND` is required.
    ///
    /// # Errors
    /// Returns an [`AddfdFailure`] if the notification id is stale or the
    /// `SECCOMP_IOCTL_NOTIF_ADDFD` ioctl fails; it hands the token back so the
    /// caller can still answer with an errno.
    pub fn send_addfd(self, srcfd: i32, cloexec: bool) -> Result<(), AddfdFailure> {
        let mut addfd = SeccompNotifAddfd {
            id: self.id,
            flags: SECCOMP_ADDFD_FLAG_SEND,
            srcfd: u32::try_from(srcfd).unwrap_or(u32::MAX),
            newfd: 0,
            newfd_flags: if cloexec { libc::O_CLOEXEC as u32 } else { 0 },
        };
        agent_sandbox_sysutil::ioctl(self.listener_fd, SECCOMP_IOCTL_NOTIF_ADDFD, &mut addfd)
            .map_err(|error| AddfdFailure {
                error,
                pending: self,
            })
    }
}

/// Returns true when tracee memory is unreadable because the tracee is gone.
///
/// That covers an exited tracee and a recycled notification. `EPERM` and
/// `EACCES` leave a live tracee whose arguments the broker cannot see, so
/// they are not transient.
#[must_use]
pub fn is_transient_tracee_io_err(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::ESRCH | libc::ENOENT))
}
