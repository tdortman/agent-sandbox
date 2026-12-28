use std::{
    io::{self, IoSlice},
    os::fd::{BorrowedFd, OwnedFd},
};

use agent_sandbox_sysutil::{
    PATH_MAX, StackBuf, dup_tracee_fd, process_vm_readv_into, read_small_file_into,
    remote::{SECCOMP_USER_NOTIF_FLAG_CONTINUE, SeccompNotifResp, seccomp_notif_send},
};
use nix::{
    errno::Errno,
    sys::uio::{RemoteIoVec, process_vm_writev},
    unistd::Pid,
};

pub const fn err_code(err: Errno) -> i32 {
    -(err as i32)
}

pub fn io_err(err: &std::io::Error, fallback: i32) -> i32 {
    -err.raw_os_error().unwrap_or(fallback)
}

/// The low 32 bits of a syscall register, as the kernel reads an `int`
/// argument.
pub const fn int_arg(v: u64) -> i32 {
    let [b0, b1, b2, b3, ..] = v.to_le_bytes();
    i32::from_le_bytes([b0, b1, b2, b3])
}

pub fn dup_fd(pid: u32, fd: i32) -> Result<OwnedFd, i32> {
    dup_tracee_fd(pid, fd).map_err(|e| io_err(&e, libc::EBADF))
}

/// How to answer a seccomp notification.
#[derive(Clone, Copy)]
pub enum DispatchOutcome {
    /// Let the kernel run the call.
    Continue,
    /// A return value, or a negated errno.
    Reply(i32),
    /// Parked, or already answered.
    Deferred,
}

/// Answer notification `id`. A tracee that died in the meantime is not an
/// error.
pub fn respond(listener: BorrowedFd<'_>, id: u64, outcome: DispatchOutcome) -> io::Result<()> {
    let response = match outcome {
        DispatchOutcome::Deferred => return Ok(()),
        DispatchOutcome::Continue => SeccompNotifResp {
            id,
            val: 0,
            error: 0,
            flags: SECCOMP_USER_NOTIF_FLAG_CONTINUE,
        },
        DispatchOutcome::Reply(code) => SeccompNotifResp {
            id,
            val: i64::from(code.max(0)),
            error: code.min(0),
            flags: 0,
        },
    };
    ignore_gone(seccomp_notif_send(listener, response))
}

/// `Some` when task `tid` has a pending signal that it catches. A call held by
/// the supervisor must then return: `WAIT_KILLABLE_RECV` leaves the caller
/// asleep through non-fatal signals, so its handler would not run until we
/// answer. The value tells whether only this task can take the signal, which
/// makes it safe to ask the kernel to restart the call.
pub fn caught_signal(tid: u32) -> Option<bool> {
    let parse = |status: &str| {
        let field = |name: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(name))
                .map(str::trim)
        };
        let mask = |name: &str| u64::from_str_radix(field(name)?, 16).ok();
        let caught = mask("SigCgt:")? & !mask("SigBlk:")?;
        let own = mask("SigPnd:")? & caught;
        let shared = mask("ShdPnd:")? & caught;
        if own != 0 {
            Some(true)
        } else {
            (shared != 0).then(|| field("Threads:") == Some("1"))
        }
    };
    let path = StackBuf::<32>::try_fmt(format_args!("/proc/{tid}/status"))?;
    let mut stack = [0_u8; 4096];
    if let Some(len) = read_small_file_into(path.as_path(), &mut stack).ok()? {
        return parse(std::str::from_utf8(&stack[..len]).ok()?);
    }
    parse(&std::fs::read_to_string(path.as_path()).ok()?)
}

/// Treat a notification the kernel already dropped as answered.
pub fn ignore_gone(sent: io::Result<()>) -> io::Result<()> {
    match sent {
        Err(err) if matches!(err.raw_os_error(), Some(libc::ENOENT | libc::EINTR)) => Ok(()),
        other => other,
    }
}

pub fn read_exact_buf(pid: u32, addr: u64, buf: &mut [u8]) -> Result<(), i32> {
    if buf.is_empty() {
        return Ok(());
    }
    match process_vm_readv_into(pid, addr, buf) {
        Some(n) if n == buf.len() => Ok(()),
        _ => Err(-libc::EFAULT),
    }
}

pub fn read_exact<const N: usize>(pid: u32, addr: u64) -> Result<[u8; N], i32> {
    let mut buf = [0_u8; N];
    read_exact_buf(pid, addr, &mut buf)?;
    Ok(buf)
}

pub fn read_u64(pid: u32, addr: u64) -> Option<u64> {
    read_exact::<8>(pid, addr).ok().map(u64::from_ne_bytes)
}

pub fn read_c_string_into(pid: u32, addr: u64, buf: &mut [u8; PATH_MAX]) -> Result<&[u8], i32> {
    let n = process_vm_readv_into(pid, addr, buf).ok_or(-libc::EFAULT)?;
    let nul = buf[..n].iter().position(|&b| b == 0).ok_or(-libc::EFAULT)?;
    Ok(&buf[..nul])
}

pub const fn ne_u16(b: &[u8], off: usize) -> u16 {
    u16::from_ne_bytes([b[off], b[off + 1]])
}

pub const fn ne_u32(b: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

pub const fn ne_i32(b: &[u8], off: usize) -> i32 {
    i32::from_ne_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

pub fn ne_u64(b: &[u8], off: usize) -> u64 {
    u64::from_ne_bytes(b[off..off + 8].try_into().unwrap_or([0; 8]))
}

pub fn ne_i64(b: &[u8], off: usize) -> i64 {
    i64::from_ne_bytes(b[off..off + 8].try_into().unwrap_or([0; 8]))
}

pub fn write_exact(pid: u32, addr: u64, data: &[u8]) -> Result<(), i32> {
    if data.is_empty() {
        return Ok(());
    }
    let remote = [RemoteIoVec {
        base: usize::try_from(addr).map_err(|_| -libc::EFAULT)?,
        len: data.len(),
    }];
    let n = process_vm_writev(
        Pid::from_raw(pid.cast_signed()),
        &[IoSlice::new(data)],
        &remote,
    )
    .map_err(|_| -libc::EFAULT)?;
    if n != data.len() {
        return Err(-libc::EFAULT);
    }
    Ok(())
}
