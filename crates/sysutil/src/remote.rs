//! Minimal audited Linux syscall primitives not yet wrapped by `nix`,
//! `landlock`, or `seccompiler`, used by `agent-sandbox-remote-supervisor`.
//!
//! Keeps all `unsafe` kernel ABI calls inside `agent-sandbox-sysutil` so
//! `agent-sandbox-remote-supervisor` itself compiles under `unsafe_code =
//! "deny"`.

use std::{
    io,
    mem::{size_of, zeroed},
    os::fd::{AsRawFd, BorrowedFd, OwnedFd},
    ptr,
};

use crate::{fd_from_syscall, ioctl};

/// The longest payload the supervisor accepts in a frame after startup.
pub const MAX_RUNTIME_FRAME: usize = 32 * 1024 + 8;

/// How many safe read prefixes the supervisor keeps.
pub const MAX_SAFE_PREFIXES: usize = 64;

/// `SECCOMP_USER_NOTIF_FLAG_CONTINUE`.
pub const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1;
/// `SECCOMP_ADDFD_FLAG_SEND`.
pub const SECCOMP_ADDFD_FLAG_SEND: u32 = 2;
/// `SO_COOKIE` from `<asm-generic/socket.h>`.
pub const SO_COOKIE: libc::c_int = 57;
/// `UDP_SEGMENT` from `<linux/udp.h>`.
pub const UDP_SEGMENT: libc::c_int = 103;

/// `SECCOMP_IOCTL_NOTIF_RECV` ioctl number.
pub const SECCOMP_IOCTL_NOTIF_RECV: libc::c_ulong = 0xC050_2100;
/// `SECCOMP_IOCTL_NOTIF_SEND` ioctl number.
pub const SECCOMP_IOCTL_NOTIF_SEND: libc::c_ulong = 0xC018_2101;
/// `SECCOMP_IOCTL_NOTIF_ID_VALID` ioctl number.
pub const SECCOMP_IOCTL_NOTIF_ID_VALID: libc::c_ulong = 0x4008_2102;
/// `SECCOMP_IOCTL_NOTIF_ADDFD` ioctl number.
pub const SECCOMP_IOCTL_NOTIF_ADDFD: libc::c_ulong = 0x4018_2103;
const SYS_FCHMODAT2: libc::c_long = 452;

/// Kernel `struct seccomp_data`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SeccompData {
    /// Syscall number.
    pub nr: i32,
    /// `AUDIT_ARCH_*` constant.
    pub arch: u32,
    /// Instruction pointer.
    pub instruction_pointer: u64,
    /// Six syscall argument registers.
    pub args: [u64; 6],
}

/// Kernel `struct seccomp_notif`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SeccompNotif {
    /// Unique notification ID.
    pub id: u64,
    /// Thread ID of the notifying task.
    pub pid: u32,
    /// Notification flags.
    pub flags: u32,
    /// Syscall metadata.
    pub data: SeccompData,
}

/// Kernel `struct seccomp_notif_resp`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SeccompNotifResp {
    /// Notification ID being answered.
    pub id: u64,
    /// Syscall return value (when `error == 0`).
    pub val: i64,
    /// Negated errno (when non-zero).
    pub error: i32,
    /// `SECCOMP_USER_NOTIF_FLAG_*`.
    pub flags: u32,
}

/// Kernel `struct seccomp_notif_addfd`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SeccompNotifAddFd {
    /// Notification ID.
    pub id: u64,
    /// `SECCOMP_ADDFD_FLAG_*`.
    pub flags: u32,
    /// Source FD in the supervisor.
    pub srcfd: u32,
    /// Optional target FD number.
    pub newfd: u32,
    /// `O_CLOEXEC` or 0.
    pub newfd_flags: u32,
}

/// Receive one seccomp user notification from `listener`.
///
/// # Errors
/// Returns the kernel errno (including `ENOENT` or `EINTR`).
pub fn seccomp_notif_recv(listener: BorrowedFd<'_>) -> io::Result<SeccompNotif> {
    let mut notif = SeccompNotif::default();
    ioctl(listener.as_raw_fd(), SECCOMP_IOCTL_NOTIF_RECV, &mut notif)?;
    Ok(notif)
}

/// Send one seccomp user notification response.
///
/// # Errors
/// Returns the kernel errno (including `ENOENT` if the tracee was killed).
pub fn seccomp_notif_send(listener: BorrowedFd<'_>, mut resp: SeccompNotifResp) -> io::Result<()> {
    ioctl(listener.as_raw_fd(), SECCOMP_IOCTL_NOTIF_SEND, &mut resp)
}

/// Check whether seccomp notification `id` is still valid.
#[must_use]
pub fn seccomp_notif_id_valid(listener: BorrowedFd<'_>, mut id: u64) -> bool {
    ioctl(listener.as_raw_fd(), SECCOMP_IOCTL_NOTIF_ID_VALID, &mut id).is_ok()
}

/// Atomically inject `src_fd` into the notifying tracee and complete the
/// notification (`SECCOMP_ADDFD_FLAG_SEND`).
///
/// # Errors
/// Returns the kernel error if injection fails.
pub fn seccomp_notif_addfd_send(
    listener: BorrowedFd<'_>,
    id: u64,
    src_fd: BorrowedFd<'_>,
    cloexec: bool,
) -> io::Result<()> {
    let mut add = SeccompNotifAddFd {
        id,
        flags: SECCOMP_ADDFD_FLAG_SEND,
        srcfd: u32::try_from(src_fd.as_raw_fd())
            .map_err(|_| io::Error::from_raw_os_error(libc::EBADF))?,
        newfd: 0,
        newfd_flags: if cloexec {
            u32::try_from(libc::O_CLOEXEC).unwrap_or(0)
        } else {
            0
        },
    };
    ioctl(listener.as_raw_fd(), SECCOMP_IOCTL_NOTIF_ADDFD, &mut add)
}

fn install_seccomp(filter: &[libc::sock_filter], flags: u64) -> io::Result<libc::c_long> {
    let len = u16::try_from(filter.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "seccomp filter too large"))?;
    let mut prog = libc::sock_fprog {
        len,
        filter: filter.as_ptr().cast_mut(),
    };
    // SAFETY: `prog` references the live `filter` slice for the duration of the
    // syscall.
    Ok(unsafe { libc::syscall(libc::SYS_seccomp, 1_u64, flags, ptr::from_mut(&mut prog)) })
}

/// Install a seccomp user-notification filter requiring
/// `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV` so group `SIGSTOP` does not
/// invalidate pending notifications.
///
/// # Errors
/// Returns the kernel error if installation fails.
pub fn install_seccomp_notify_wait_killable(filter: &[libc::sock_filter]) -> io::Result<OwnedFd> {
    fd_from_syscall(install_seccomp(filter, (1 << 3) | (1 << 5))?)
}

/// Install a regular seccomp filter directly via `SYS_seccomp` (without
/// calling `prctl`, so it remains safe after a `SYS_prctl` user-notification
/// filter is already active).
///
/// # Errors
/// Returns the kernel error if `SECCOMP_SET_MODE_FILTER` fails.
pub fn install_seccomp_filter_raw(filter: &[libc::sock_filter]) -> io::Result<()> {
    crate::syscall_ok(install_seccomp(filter, 0)?)
}

/// `fchmodat2(pin, "", mode, AT_EMPTY_PATH)` with `chmod("/proc/self/fd/N")`
/// fallback on kernels older than 6.6 (`ENOSYS`).
///
/// # Errors
/// Returns the kernel errno on failure.
pub fn fchmodat2_empty(pin: BorrowedFd<'_>, mode: libc::mode_t) -> io::Result<()> {
    // SAFETY: `pin` is live; `c""` is NUL-terminated.
    let rc = unsafe {
        libc::syscall(
            SYS_FCHMODAT2,
            pin.as_raw_fd(),
            c"".as_ptr(),
            mode,
            libc::AT_EMPTY_PATH,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ENOSYS) {
        let mut buf =
            crate::StackBuf::<32>::try_fmt(format_args!("/proc/self/fd/{}", pin.as_raw_fd()))
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
        let link = buf
            .to_cstr()
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
        // SAFETY: `link` is NUL-terminated.
        if unsafe { libc::chmod(link.as_ptr(), mode) } != 0 {
            return Err(io::Error::last_os_error());
        }
        return Ok(());
    }
    Err(err)
}

/// `getsockopt(fd, SOL_SOCKET, SO_COOKIE)` returning the kernel socket cookie.
///
/// # Errors
/// Returns the kernel errno on failure.
pub fn getsockopt_cookie(fd: BorrowedFd<'_>) -> io::Result<u64> {
    let mut cookie: u64 = 0;
    let mut len = u32::try_from(size_of::<u64>()).unwrap_or(8);
    // SAFETY: `cookie` is a valid `u64` out-parameter.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_COOKIE,
            ptr::from_mut(&mut cookie).cast(),
            ptr::from_mut(&mut len),
        )
    };
    if rc != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(cookie)
    }
}

/// A control message length in the integer type libc uses for it, which
/// differs between glibc (`usize`) and musl (`socklen_t`).
fn control_len<T: TryFrom<u32>>(len: u32) -> io::Result<T> {
    T::try_from(len).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
}

/// `sendmsg` for QUIC UDP sockets with optional `UDP_SEGMENT` (GSO) cmsg.
///
/// # Errors
/// Returns the kernel errno on failure.
pub fn sendmsg_udp_gso(
    fd: BorrowedFd<'_>,
    data: &[u8],
    gso_segment_size: Option<u16>,
    flags: libc::c_int,
) -> io::Result<usize> {
    let mut iov = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    };
    // SAFETY: `msghdr` and aligned control buffer are zero-initialized.
    unsafe {
        let mut msg: libc::msghdr = zeroed();
        msg.msg_iov = ptr::from_mut(&mut iov);
        msg.msg_iovlen = 1;

        let segment_len = u32::try_from(size_of::<u16>()).map_err(io::Error::other)?;
        let mut cbuf = [0_u64; 8];
        if let Some(seg) = gso_segment_size {
            msg.msg_control = cbuf.as_mut_ptr().cast();
            msg.msg_controllen = control_len(libc::CMSG_SPACE(segment_len))?;
            let cmsg = libc::CMSG_FIRSTHDR(ptr::from_ref(&msg));
            if cmsg.is_null() {
                return Err(io::Error::from_raw_os_error(libc::EINVAL));
            }
            (*cmsg).cmsg_level = libc::IPPROTO_UDP;
            (*cmsg).cmsg_type = UDP_SEGMENT;
            (*cmsg).cmsg_len = control_len(libc::CMSG_LEN(segment_len))?;
            ptr::copy_nonoverlapping(
                seg.to_ne_bytes().as_ptr(),
                libc::CMSG_DATA(cmsg),
                size_of::<u16>(),
            );
        }

        let n = libc::sendmsg(fd.as_raw_fd(), ptr::from_ref(&msg), flags);
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n.cast_unsigned())
        }
    }
}

/// Set an environment variable in a single-threaded process (before `fork`).
///
/// # Errors
/// Returns an error if `key` or `val` contain NUL bytes.
pub fn set_env_single_threaded(key: &str, val: &str) -> io::Result<()> {
    if key.contains('\0') || val.contains('\0') {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    // SAFETY: caller invokes this before spawning threads or forking.
    unsafe {
        std::env::set_var(key, val);
    }
    Ok(())
}

/// Reset a signal to `SIG_DFL` or `SIG_IGN`, or install an async-signal-safe
/// handler (`nix::sys::signal::signal` is `unsafe` because of handler safety).
///
/// # Errors
/// Returns the kernel error on failure.
pub fn set_signal_handler(
    sig: nix::sys::signal::Signal,
    handler: nix::sys::signal::SigHandler,
) -> io::Result<()> {
    // SAFETY: caller provides `SigDfl`, `SigIgn`, or an async-signal-safe
    // handler.
    unsafe { nix::sys::signal::signal(sig, handler) }
        .map(|_| ())
        .map_err(io::Error::from)
}

/// Read the initial user stack pointer (`rsp` on `x86_64`, `sp` on `aarch64`)
/// of a `PTRACE_EVENT_EXEC`-stopped tracee via `PTRACE_GETREGSET`.
///
/// # Errors
/// Returns the kernel errno if `PTRACE_GETREGSET` fails or returns too few
/// registers.
pub fn ptrace_get_stack_pointer(pid: libc::pid_t) -> io::Result<u64> {
    const NT_PRSTATUS: usize = 1;
    #[cfg(target_arch = "x86_64")]
    const STACK_REG_INDEX: usize = 19; // rsp in Linux x86_64 user_regs_struct
    #[cfg(target_arch = "aarch64")]
    const STACK_REG_INDEX: usize = 31; // sp in Linux arm64 user_pt_regs

    let mut regs = [0_u64; 34];
    let mut iov = libc::iovec {
        iov_base: regs.as_mut_ptr().cast(),
        iov_len: size_of::<[u64; 34]>(),
    };
    // SAFETY: `iov` points to `regs` for the duration of the syscall.
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_GETREGSET,
            pid,
            NT_PRSTATUS as *mut libc::c_void,
            ptr::from_mut(&mut iov).cast::<libc::c_void>(),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    if iov.iov_len <= STACK_REG_INDEX * size_of::<u64>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short exec register set",
        ));
    }
    Ok(regs[STACK_REG_INDEX])
}

/// Write a single machine word into a ptrace-stopped tracee
/// (`PTRACE_POKEDATA`).
///
/// # Errors
/// Returns the kernel errno on failure.
pub fn ptrace_pokedata(pid: libc::pid_t, addr: u64, word: u64) -> io::Result<()> {
    let pointer_sized = |value: u64| {
        usize::try_from(value)
            .map(ptr::without_provenance_mut::<libc::c_void>)
            .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
    };
    let (addr, word) = (pointer_sized(addr)?, pointer_sized(word)?);
    // SAFETY: `addr` and `word` are passed as opaque tracee address / value to
    // the kernel `PTRACE_POKEDATA` request.
    let rc = unsafe { libc::ptrace(libc::PTRACE_POKEDATA, pid, addr, word) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Resume a ptrace-seized tracee in group-stop (`PTRACE_LISTEN`).
///
/// # Errors
/// Returns the kernel errno on failure.
pub fn ptrace_listen(pid: libc::pid_t) -> io::Result<()> {
    // SAFETY: `PTRACE_LISTEN` takes no pointer arguments.
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_LISTEN,
            pid,
            ptr::null_mut::<libc::c_void>(),
            ptr::null_mut::<libc::c_void>(),
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Resume a ptrace-stopped tracee, delivering signal number `sig` (0 for none).
/// Unlike `nix::sys::ptrace::cont`, this passes real-time signals through.
///
/// # Errors
/// Returns the kernel errno on failure.
pub fn ptrace_cont(pid: libc::pid_t, sig: libc::c_int) -> io::Result<()> {
    // SAFETY: `PTRACE_CONT` takes the signal number by value, not as a pointer.
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_CONT,
            pid,
            ptr::null_mut::<libc::c_void>(),
            libc::c_long::from(sig),
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
