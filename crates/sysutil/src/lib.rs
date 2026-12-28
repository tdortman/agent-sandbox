#![allow(
    unsafe_code,
    reason = "unsafe syscall wrappers are reviewed in this crate"
)]
//! Safe wrappers over Linux syscall surfaces used by the agent-sandbox daemons.
//!
//! Every `unsafe` in the workspace that touches a raw syscall lives behind one
//! of the audited functions in this crate. Callers never write their own
//! `unsafe` syscall code.

pub mod remote;
pub mod stack_buf;

use std::{
    cell::RefCell,
    collections::HashMap,
    ffi::CStr,
    io::{self, Read, Seek, SeekFrom},
    os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
    path::{Path, PathBuf},
};

use nix::{
    sys::{
        signal::{SigHandler, Signal},
        socket::{SockaddrStorage, getpeername},
    },
    unistd::Pid,
};
pub use stack_buf::{InlineBuf, StackBuf, read_small_file_into};

/// Whether a live kernel lookup proves an absolute path is already canonical.
///
/// Relative paths and names with empty, `.` or `..` components return false.
/// `RESOLVE_NO_SYMLINKS` rejects both symlinks and procfs magic links. The
/// proof applies to this lookup only; it must not be cached across operations.
///
/// # Errors
/// Returns the lookup error, including `ELOOP` for symlinks and `ENOSYS` or
/// `EINVAL` when the kernel cannot perform the proof.
pub fn is_canonical_path(path: &Path) -> io::Result<bool> {
    let raw = path.as_os_str().as_encoded_bytes();
    if !raw.starts_with(b"/")
        || raw
            .split(|byte| *byte == b'/')
            .skip(1)
            .any(|component| component.is_empty() || component == b"." || component == b"..")
    {
        return Ok(false);
    }

    nix::fcntl::openat2(
        nix::fcntl::AT_FDCWD,
        path,
        nix::fcntl::OpenHow::new()
            .flags(nix::fcntl::OFlag::O_PATH | nix::fcntl::OFlag::O_CLOEXEC)
            .resolve(nix::fcntl::ResolveFlag::RESOLVE_NO_SYMLINKS),
    )
    .map(|_| true)
    .map_err(io::Error::from)
}

/// Run a BPF syscall program with no input context and return its verdict.
///
/// # Errors
/// Returns the kernel error when the descriptor cannot be run.
pub fn bpf_run_syscall_program(program: BorrowedFd<'_>) -> io::Result<u32> {
    let mut attr = [0_u8; 80];
    attr[..4].copy_from_slice(&program.as_raw_fd().to_ne_bytes());
    // SAFETY: BPF_PROG_TEST_RUN reads/writes this live, zeroed attr buffer.
    syscall_ok(unsafe { libc::syscall(libc::SYS_bpf, 10, attr.as_mut_ptr(), attr.len()) })?;
    Ok(u32::from_ne_bytes([attr[4], attr[5], attr[6], attr[7]]))
}

/// Prevent future userspace writes to a BPF map.
///
/// # Errors
/// Returns the kernel error for an invalid, already frozen, or busy map.
pub fn bpf_freeze_map(map: BorrowedFd<'_>) -> io::Result<()> {
    let attr = map.as_raw_fd().to_ne_bytes();
    // SAFETY: BPF_MAP_FREEZE reads the map_fd from this live four-byte attr.
    syscall_ok(unsafe { libc::syscall(libc::SYS_bpf, 22, attr.as_ptr(), attr.len()) })?;
    Ok(())
}

/// Create a BPF map and return its descriptor, closed on drop.
///
/// `map_type` is a `BPF_MAP_TYPE_*` value. Sizes and entry count follow the
/// kernel layout the caller installs.
///
/// # Errors
/// Returns the kernel error for an unsupported type or invalid layout.
pub fn bpf_create_map(
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
) -> io::Result<OwnedFd> {
    let mut attr = [0_u8; 64];
    attr[..4].copy_from_slice(&map_type.to_ne_bytes());
    attr[4..8].copy_from_slice(&key_size.to_ne_bytes());
    attr[8..12].copy_from_slice(&value_size.to_ne_bytes());
    attr[12..16].copy_from_slice(&max_entries.to_ne_bytes());
    // SAFETY: BPF_MAP_CREATE reads this live, zeroed attr buffer.
    let raw = unsafe { libc::syscall(libc::SYS_bpf, 0, attr.as_mut_ptr(), attr.len()) };
    fd_from_syscall(raw)
}

fn bpf_map_attr(map: BorrowedFd<'_>, key: &[u8], value: Option<usize>) -> [u8; 32] {
    let mut attr = [0_u8; 32];
    attr[..4].copy_from_slice(&map.as_raw_fd().to_ne_bytes());
    attr[8..16].copy_from_slice(&(key.as_ptr() as usize).to_ne_bytes());
    if let Some(ptr) = value {
        attr[16..24].copy_from_slice(&ptr.to_ne_bytes());
    }
    attr
}

/// Insert or replace one map element. Flags 0 (`BPF_ANY`) matches the
/// single-writer publication flow; callers that must never overwrite an
/// entry pass `BPF_NOEXIST`.
///
/// # Errors
/// Returns the kernel error for an invalid map, key, value, or flag.
pub fn bpf_map_update(map: BorrowedFd<'_>, key: &[u8], value: &[u8], flags: u64) -> io::Result<()> {
    let mut attr = bpf_map_attr(map, key, Some(value.as_ptr() as usize));
    attr[24..32].copy_from_slice(&flags.to_ne_bytes());
    // SAFETY: BPF_MAP_UPDATE_ELEM reads map_fd, key, value, and flags from
    // this live attr buffer; the key/value slices outlive the call.
    syscall_ok(unsafe { libc::syscall(libc::SYS_bpf, 2, attr.as_mut_ptr(), attr.len()) })
}

/// Open a pidfd referring to `pid` (Linux 5.3+ `pidfd_open(2)`).
///
/// The returned `OwnedFd` closes the pidfd on drop.
///
/// # Errors
/// Returns the kernel error (`ESRCH` when the pid is gone, `EINVAL`/`ENOSYS`
/// on kernels without pidfd support).
pub fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    pidfd_open_with_flags(pid, 0)
}

fn pidfd_open_with_flags(pid: u32, flags: u32) -> io::Result<OwnedFd> {
    // SAFETY: `pidfd_open(pid_t pid, unsigned int flags)`. The
    // returned fd is owned exclusively by this call.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid.cast_signed(), flags) };

    fd_from_syscall(raw)
}

/// Whether tasks `first` and `second` share one file descriptor table
/// (`kcmp(2)` with `KCMP_FILES`).
///
/// # Errors
/// Returns the kernel error: `EPERM` without ptrace read access to both
/// tasks, `ESRCH` when one is gone, `ENOSYS` without `CONFIG_KCMP`.
pub fn shares_file_table(first: u32, second: u32) -> io::Result<bool> {
    const KCMP_FILES: libc::c_int = 2;

    // SAFETY: `kcmp(pid_t, pid_t, int type, unsigned long, unsigned long)`
    // only compares kernel objects; KCMP_FILES ignores both trailing args.
    let result = unsafe {
        libc::syscall(
            libc::SYS_kcmp,
            first.cast_signed(),
            second.cast_signed(),
            KCMP_FILES,
            0_u64,
            0_u64,
        )
    };

    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result == 0)
    }
}

/// Duplicate a foreign fd into this process via `pidfd_getfd(2)` (Linux 5.6+).
///
/// `pidfd` refers to the target task; `fd` is a descriptor in its file table.
/// Returns an `OwnedFd` that closes on drop.
///
/// # Errors
/// Returns the kernel error.
pub fn pidfd_getfd(pidfd: impl AsFd, fd: i32) -> io::Result<OwnedFd> {
    // SAFETY: `pidfd_getfd(int pidfd, int targetfd, unsigned int flags)` with
    // flags=0. The returned fd is owned exclusively by this call.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_getfd, pidfd.as_fd().as_raw_fd(), fd, 0u32) };

    fd_from_syscall(raw)
}

macro_rules! sys_unit {
    ($(#[$meta:meta])* pub fn $name:ident ($($arg:ident : $ty:ty),* $(,)?) => $sys:expr; ($($val:expr),* $(,)?)) => {
        $(#[$meta])*
        pub fn $name($($arg: $ty),*) -> io::Result<()> {
            // SAFETY: caller descriptors and NUL-terminated paths remain live for the call.
            syscall_ok(unsafe { libc::syscall($sys, $($val),*) })
        }
    };
}

sys_unit! {
    /// Rename a path relative to two trusted directory descriptors.
    ///
    /// # Errors
    /// Returns the kernel error from `renameat2(2)`.
    pub fn renameat(old_dir: impl AsFd, old: &CStr, new_dir: impl AsFd, new: &CStr, flags: u32)
        => libc::SYS_renameat2;
        (old_dir.as_fd().as_raw_fd(), old.as_ptr(), new_dir.as_fd().as_raw_fd(), new.as_ptr(), flags)
}

sys_unit! {
    /// Create a hard link relative to trusted directory descriptors.
    ///
    /// # Errors
    /// Returns the kernel error from `linkat(2)`.
    pub fn linkat(old_dir: impl AsFd, old: &CStr, new_dir: impl AsFd, new: &CStr, flags: i32)
        => libc::SYS_linkat;
        (old_dir.as_fd().as_raw_fd(), old.as_ptr(), new_dir.as_fd().as_raw_fd(), new.as_ptr(), flags)
}

sys_unit! {
    /// Create a symbolic link relative to a trusted directory descriptor.
    ///
    /// # Errors
    /// Returns the kernel error from `symlinkat(2)`.
    pub fn symlinkat(target: &CStr, new_dir: impl AsFd, new: &CStr)
        => libc::SYS_symlinkat;
        (target.as_ptr(), new_dir.as_fd().as_raw_fd(), new.as_ptr())
}

sys_unit! {
    /// Remove a directory entry relative to a trusted directory descriptor.
    ///
    /// # Errors
    /// Returns the kernel error from `unlinkat(2)`.
    pub fn unlinkat(dir: impl AsFd, path: &CStr, flags: i32)
        => libc::SYS_unlinkat;
        (dir.as_fd().as_raw_fd(), path.as_ptr(), flags)
}

sys_unit! {
    /// Truncate a file referred to by a path.
    ///
    /// # Errors
    /// Returns the kernel error from `truncate(2)`.
    pub fn truncate(path: &CStr, length: libc::off_t)
        => libc::SYS_truncate;
        (path.as_ptr(), length)
}

sys_unit! {
    /// Truncate an open file descriptor.
    ///
    /// # Errors
    /// Returns the kernel error from `ftruncate(2)`.
    pub fn ftruncate(fd: impl AsFd, length: libc::off_t)
        => libc::SYS_ftruncate;
        (fd.as_fd().as_raw_fd(), length)
}

sys_unit! {
    /// Create a directory relative to a trusted directory descriptor.
    ///
    /// # Errors
    /// Returns the kernel error from `mkdirat(2)`.
    pub fn mkdirat(dir: impl AsFd, path: &CStr, mode: libc::mode_t)
        => libc::SYS_mkdirat;
        (dir.as_fd().as_raw_fd(), path.as_ptr(), mode)
}

sys_unit! {
    /// Create a filesystem node relative to a trusted directory descriptor.
    ///
    /// # Errors
    /// Returns the kernel error from `mknodat(2)`, including `EPERM` for device
    /// nodes, which the sandbox holds no capability to create.
    pub fn mknodat(dir: impl AsFd, path: &CStr, mode: libc::mode_t, device: libc::dev_t)
        => libc::SYS_mknodat;
        (dir.as_fd().as_raw_fd(), path.as_ptr(), mode, device)
}

fn syscall_ok(result: libc::c_long) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn tracee_process_id(thread_id: u32) -> io::Result<u32> {
    let mut path_buf = StackBuf::<32>::new();
    let status_path =
        if std::fmt::Write::write_fmt(&mut path_buf, format_args!("/proc/{thread_id}/status"))
            .is_ok()
        {
            path_buf.as_path()
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "thread status path overflow",
            ));
        };

    let mut raw = [0_u8; 2048];
    let owned;
    let status = if let Some(len) = read_small_file_into(status_path, &mut raw)? {
        std::str::from_utf8(&raw[..len])
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
    } else {
        owned = std::fs::read_to_string(status_path)?;
        owned.as_str()
    };

    status
        .lines()
        .find_map(|line| {
            line.strip_prefix("Tgid:")
                .and_then(|value| value.trim().parse::<u32>().ok())
        })
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("missing thread-group ID for thread {thread_id}"),
            )
        })
}

/// Duplicate a tracee thread's fd into our fd table.
///
/// Use a thread pidfd on Linux 6.9+ to address the exact notifying task.
/// Older kernels use the thread-group leader and its shared descriptor table.
///
/// # Errors
/// Returns the kernel error from either step or from resolving the thread ID.
pub fn dup_tracee_fd(thread_id: u32, fd: i32) -> io::Result<OwnedFd> {
    PIDFD_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= PIDFD_CACHE_CAPACITY {
            cache.clear();
        }
        if let Some(pidfd) = cache.get(&thread_id)
            && let Ok(dup) = pidfd_getfd(pidfd, fd)
        {
            return Ok(dup);
        }
        cache.remove(&thread_id);
        let pidfd = open_thread_pidfd(thread_id)?;
        let dup = pidfd_getfd(&pidfd, fd)?;
        cache.insert(thread_id, pidfd);
        Ok(dup)
    })
}

// Cached pidfds by notifying thread ID, so repeated syscalls from one
// tracee pay `pidfd_open` once instead of on every notification. Each
// thread keeps its own cache; the broker classifies on one thread and
// emulates sockets on another, and sharing nothing keeps both paths
// lock-free.
//
// A pidfd pins its exact task, so pid reuse can never alias entries: a
// dead task's `pidfd_getfd` fails, the entry is dropped, and the next call
// opens a fresh pidfd. The capacity bound keeps short-lived build
// processes from accumulating dead entries.
thread_local! {
    static PIDFD_CACHE: RefCell<HashMap<u32, OwnedFd>> = RefCell::new(HashMap::new());
}

/// Maximum cached pidfds before the cache is dropped wholesale. Reopening
/// after a clear costs one `pidfd_open` per live task; clearing is rare
/// against hundreds of thousands of cache hits in a removal storm.
///
/// Dead tasks' pidfds stay cached until the next clear, so every broker
/// worker thread can hold this many descriptors. The bound keeps four
/// workers' caches under 1024 fds, so a caller left at the default soft
/// `RLIMIT_NOFILE` still has room for the descriptors each notification
/// dups instead of failing them with `EMFILE`.
const PIDFD_CACHE_CAPACITY: usize = 128;

/// Open a pidfd for the exact notifying task, falling back to the
/// thread-group leader where the kernel predates thread pidfds.
fn open_thread_pidfd(thread_id: u32) -> io::Result<OwnedFd> {
    match pidfd_open_with_flags(thread_id, libc::PIDFD_THREAD) {
        Ok(pidfd) => Ok(pidfd),
        Err(error) if error.raw_os_error() == Some(libc::EINVAL) => {
            pidfd_open(tracee_process_id(thread_id)?)
        }
        Err(error) => Err(error),
    }
}

fn fd_from_syscall(raw: libc::c_long) -> io::Result<OwnedFd> {
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }

    let fd = i32::try_from(raw)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "fd out of range"))?;

    // SAFETY: `fd` is a freshly-returned kernel fd not owned by anyone else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Run an ioctl that takes a pointer to a single value, mapping a negative
/// return into the kernel error.
///
/// `arg` is passed by mutable reference. Callers guarantee `arg` matches the
/// shape the kernel expects for `request` on this fd.
///
/// # Errors
/// Returns the kernel error when the ioctl returns a negative value.
pub fn ioctl<T>(fd: std::os::fd::RawFd, request: libc::c_ulong, arg: &mut T) -> io::Result<()> {
    // musl takes the request as a `c_int` holding the same 32 bits, glibc as
    // a `c_ulong`.
    #[cfg(target_env = "musl")]
    let req: libc::Ioctl = u32::try_from(request)
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?
        .cast_signed();
    #[cfg(not(target_env = "musl"))]
    let req: libc::Ioctl = request;
    // SAFETY: the caller guarantees the (fd, request, arg) triple is a valid
    // ioctl and owns `fd`. `arg` is derived from a live mutable reference.
    let rc = unsafe { libc::ioctl(fd, req, std::ptr::from_mut::<T>(arg)) };

    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Read `len` bytes from `pid`'s address space at `addr` via
/// `process_vm_readv`, falling back to `fallback` when the syscall is
/// unavailable.
///
/// `fallback` receives the address and output buffer. Callers with a
/// non-default `/proc` mount (e.g. fsmon after `setns`) supply their own
/// reader; [`read_tracee_bytes`] uses this with the default
/// `/proc/<pid>/mem` path.
///
/// # Errors
/// Returns the `fallback` error when `process_vm_readv` fails.
/// Read up to `buf.len()` bytes from `pid`'s address space at `addr` into
/// `buf` via `process_vm_readv`, calling `fallback` when the syscall is
/// unavailable.
///
/// Returns the byte count written into `buf`.
///
/// # Errors
/// Returns the `fallback` error when `process_vm_readv` fails.
pub fn read_tracee_bytes_into_with<F>(
    pid: u32,
    addr: u64,
    buf: &mut [u8],
    fallback: F,
) -> io::Result<usize>
where
    F: FnOnce(u64, &mut [u8]) -> io::Result<()>,
{
    if let Some(n) = process_vm_readv_into(pid, addr, buf) {
        return Ok(n);
    }

    fallback(addr, buf)?;
    Ok(buf.len())
}

/// Read up to `buf.len()` bytes from `pid`'s address space at `addr` into
/// `buf` via `process_vm_readv`, falling back to `/proc/<pid>/mem` when the
/// syscall is unavailable.
///
/// # Errors
/// Returns an error when both paths fail (process gone, address invalid, or
/// `/proc/<pid>/mem` unreadable).
pub fn read_tracee_bytes_into(pid: u32, addr: u64, buf: &mut [u8]) -> io::Result<usize> {
    read_tracee_bytes_into_with(pid, addr, buf, |addr, dst| {
        let path_buf = StackBuf::<32>::try_fmt(format_args!("/proc/{pid}/mem"))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "proc mem path overflow"))?;
        read_proc_mem(path_buf.as_path(), addr, dst)
    })
}

/// Read `len` bytes from `pid`'s address space at `addr` via
/// `process_vm_readv`, calling `fallback` when the syscall is unavailable.
///
/// `fallback` receives the address and output buffer. Callers with a
/// non-default `/proc` mount (e.g. fsmon after `setns`) pass their own
/// `/proc/<pid>/mem` path.
///
/// # Errors
/// Returns the `fallback` error when `process_vm_readv` fails.
pub fn read_tracee_bytes_with<F>(
    pid: u32,
    addr: u64,
    len: usize,
    fallback: F,
) -> io::Result<Vec<u8>>
where
    F: FnOnce(u64, &mut [u8]) -> io::Result<()>,
{
    let mut buf = vec![0u8; len];
    let n = read_tracee_bytes_into_with(pid, addr, &mut buf, fallback)?;
    buf.truncate(n);
    Ok(buf)
}

/// Read `len` bytes from `pid`'s address space at `addr` via
/// `process_vm_readv`, falling back to `/proc/<pid>/mem` when the syscall is
/// unavailable.
///
/// # Errors
/// Returns an error when both paths fail (process gone, address invalid, or
/// `/proc/<pid>/mem` unreadable).
pub fn read_tracee_bytes(pid: u32, addr: u64, len: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let n = read_tracee_bytes_into(pid, addr, &mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

/// Attempt `process_vm_readv` into `buf`. Returns the byte count read, or
/// `None` when the syscall fails so the caller can apply its own fallback.
///
/// Exposed so callers with a non-default `/proc` mount (e.g. fsmon after
/// `setns`) can build their own `/proc/<pid>/mem` path for the fallback.
pub fn process_vm_readv_into(pid: u32, addr: u64, buf: &mut [u8]) -> Option<usize> {
    if buf.is_empty() {
        return Some(0);
    }

    let len = buf.len();
    let mut local = [std::io::IoSliceMut::new(buf)];

    let remote = [nix::sys::uio::RemoteIoVec {
        base: usize::try_from(addr).unwrap_or(0),
        len,
    }];

    nix::sys::uio::process_vm_readv(Pid::from_raw(pid.cast_signed()), &mut local, &remote).ok()
}

/// Read `buf.len()` bytes from a `/proc/<pid>/mem`-style file at `addr`.
///
/// # Errors
/// Returns an error if the file cannot be opened or `buf` cannot be filled.
pub fn read_proc_mem(mem_path: &Path, addr: u64, buf: &mut [u8]) -> io::Result<()> {
    let mut mem = std::fs::File::open(mem_path)?;
    mem.seek(SeekFrom::Start(addr))?;
    mem.read_exact(buf)?;
    Ok(())
}

/// Longest pathname the kernel accepts, terminating NUL included.
pub const PATH_MAX: usize = 4096;

/// Prefix length read first: nearly every pathname fits, and the copy is paid
/// on every notified open.
const SHORT_PATH: usize = 256;

/// Read the NUL-terminated pathname at `addr`, without the terminator.
///
/// `read_bytes` fetches up to `len` bytes of tracee memory; a short result is
/// a partial read that ran into unmapped memory.
///
/// Reads a short prefix first and only reads up to [`PATH_MAX`] when that
/// prefix has no terminator. The result is never a truncated prefix: a name
/// with no NUL within [`PATH_MAX`] bytes is `ENAMETOOLONG`, and one cut short
/// by unmapped memory is `EFAULT`, as the kernel would report.
///
/// # Errors
/// `EFAULT` for a null pointer or unreadable memory, `ENAMETOOLONG` for an
/// unterminated name, or the error from `read_bytes`.
pub fn read_tracee_path_with<R>(mut read_bytes: R, addr: u64) -> io::Result<Vec<u8>>
where
    R: FnMut(u64, usize) -> io::Result<Vec<u8>>,
{
    if addr == 0 {
        return Err(io::Error::from_raw_os_error(libc::EFAULT));
    }

    let mut asked = SHORT_PATH;
    let mut bytes = read_bytes(addr, asked)?;

    if bytes.len() == asked && !bytes.contains(&0) {
        asked = PATH_MAX;
        bytes = read_bytes(addr, asked)?;
    }

    let Some(end) = bytes.iter().position(|&byte| byte == 0) else {
        let errno = if bytes.len() == asked && asked == PATH_MAX {
            libc::ENAMETOOLONG
        } else {
            libc::EFAULT
        };
        return Err(io::Error::from_raw_os_error(errno));
    };

    bytes.truncate(end);
    Ok(bytes)
}

/// Read the NUL-terminated pathname at `addr` into `buf`, returning the
/// slice before the terminator.
///
/// Reads a short prefix first and only reads the remaining bytes up to
/// [`PATH_MAX`] when that prefix has no terminator.
///
/// # Errors
/// `EFAULT` for a null pointer or unreadable memory, `ENAMETOOLONG` for an
/// unterminated name, or the error from `read_bytes`.
pub fn read_tracee_path_into_with<R>(
    mut read_bytes: R,
    addr: u64,
    buf: &mut [u8; PATH_MAX],
) -> io::Result<&[u8]>
where
    R: FnMut(u64, &mut [u8]) -> io::Result<usize>,
{
    if addr == 0 {
        return Err(io::Error::from_raw_os_error(libc::EFAULT));
    }

    let mut asked = SHORT_PATH;
    let mut filled = read_bytes(addr, &mut buf[..SHORT_PATH])?;

    if filled == SHORT_PATH && !buf[..filled].contains(&0) {
        let tail_addr = addr
            .checked_add(SHORT_PATH as u64)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EFAULT))?;
        asked = PATH_MAX;
        filled += read_bytes(tail_addr, &mut buf[SHORT_PATH..])?;
    }

    let Some(end) = buf[..filled].iter().position(|&byte| byte == 0) else {
        let errno = if filled == asked && asked == PATH_MAX {
            libc::ENAMETOOLONG
        } else {
            libc::EFAULT
        };
        return Err(io::Error::from_raw_os_error(errno));
    };

    Ok(&buf[..end])
}

/// [`read_tracee_path_with`] over the default tracee memory readers.
///
/// # Errors
/// See [`read_tracee_path_with`].
pub fn read_tracee_path(pid: u32, addr: u64) -> io::Result<Vec<u8>> {
    let mut buf = [0_u8; PATH_MAX];
    let bytes = read_tracee_path_into_with(
        |addr, dst| read_tracee_bytes_into(pid, addr, dst),
        addr,
        &mut buf,
    )?;
    Ok(bytes.to_vec())
}

/// [`read_tracee_path_into_with`] for a caller that treats a null pointer or a
/// non-UTF-8 name as "no path".
///
/// # Errors
/// See [`read_tracee_path_into_with`]; a null pointer is `Ok(None)`.
pub fn read_tracee_path_ptr_into_with<R>(
    read_bytes: R,
    path_ptr: u64,
) -> io::Result<Option<PathBuf>>
where
    R: FnMut(u64, &mut [u8]) -> io::Result<usize>,
{
    if path_ptr == 0 {
        return Ok(None);
    }

    let mut buf = [0_u8; PATH_MAX];
    let bytes = read_tracee_path_into_with(read_bytes, path_ptr, &mut buf)?;
    Ok(std::str::from_utf8(bytes).ok().map(PathBuf::from))
}

/// [`read_tracee_path_with`] for a caller that treats a null pointer or a
/// non-UTF-8 name as "no path".
///
/// # Errors
/// See [`read_tracee_path_with`]; a null pointer is `Ok(None)`.
pub fn read_tracee_path_ptr_with<R>(read_bytes: R, path_ptr: u64) -> io::Result<Option<PathBuf>>
where
    R: FnMut(u64, usize) -> io::Result<Vec<u8>>,
{
    if path_ptr == 0 {
        return Ok(None);
    }

    let bytes = read_tracee_path_with(read_bytes, path_ptr)?;
    Ok(String::from_utf8(bytes).ok().map(PathBuf::from))
}

/// Read the `SO_TYPE` of a socket fd. Returns `None` on any failure so
/// callers fall through to a safe default.
///
/// # Panics
/// Never.
#[must_use]
pub fn socket_type(fd: impl AsFd) -> Option<i32> {
    nix::sys::socket::getsockopt(&fd, nix::sys::socket::sockopt::SockType)
        .ok()
        .map(|sock_type| sock_type as i32)
}

/// Return `true` when the socket fd has a connected peer. For `SOCK_STREAM`
/// and `SOCK_SEQPACKET` the kernel ignores `msg_name`, so `CONTINUE` is safe.
#[must_use]
pub fn is_socket_connected(fd: impl AsFd) -> bool {
    getpeername::<SockaddrStorage>(fd.as_fd().as_raw_fd()).is_ok()
}

/// Open `/proc/<pid>/ns/mnt` and `setns(CLONE_NEWNS)` into it.
///
/// The caller is responsible for any policy guard refusing to join the
/// caller's own mount namespace. The opened fd is closed on return.
///
/// # Errors
/// Returns an error if the namespace fd cannot be opened or `setns` fails.
pub fn join_mount_namespace(target_pid: u32) -> io::Result<()> {
    let ns_path = StackBuf::<32>::try_fmt(format_args!("/proc/{target_pid}/ns/mnt"))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "proc ns path overflow"))?;

    let ns_fd = nix::fcntl::open(
        ns_path.as_path(),
        nix::fcntl::OFlag::O_RDONLY,
        nix::sys::stat::Mode::empty(),
    )?;

    nix::sched::setns(&ns_fd, nix::sched::CloneFlags::CLONE_NEWNS).map_err(io::Error::from)
}

/// Lower every ambient capability via `prctl(PR_CAP_AMBIENT,
/// PR_CAP_AMBIENT_LOWER, ...)`.
///
/// The loop stops when the kernel returns `EINVAL` (no more ambient caps to
/// lower).
///
/// # Errors
/// Returns the kernel error when `prctl` fails for a reason other than
/// `EINVAL`.
pub fn clear_ambient_capabilities() -> io::Result<()> {
    // SAFETY: `PR_CAP_AMBIENT` + `PR_CAP_AMBIENT_LOWER`. Stop when the kernel
    // returns EINVAL.
    unsafe {
        for cap in 0_i32.. {
            if libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_LOWER, cap, 0, 0) < 0 {
                let err = io::Error::last_os_error();

                if err.raw_os_error() == Some(libc::EINVAL) {
                    break;
                }

                return Err(err);
            }
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// fanotify. nix 0.31 fanotify is partial, so init/mark stay as raw syscalls
// behind safe wrappers.
// ---------------------------------------------------------------------------

/// `fanotify_init` flags.
const FAN_CLASS_CONTENT: u32 = libc::FAN_CLASS_CONTENT;

const FAN_CLOEXEC: u32 = libc::FAN_CLOEXEC;

/// `fanotify_mark` flags.
const FAN_MARK_ADD: u32 = libc::FAN_MARK_ADD;

const FAN_MARK_MOUNT: u32 = libc::FAN_MARK_MOUNT;

const FAN_MARK_IGNORED_SURV_MODIFY: u32 = libc::FAN_MARK_IGNORED_SURV_MODIFY;

const FAN_MARK_EVICTABLE: u32 = libc::FAN_MARK_EVICTABLE;

const FAN_MARK_IGNORE: u32 = libc::FAN_MARK_IGNORE;

/// Permission event mask for opening a file.
pub const FAN_OPEN_PERM: u64 = libc::FAN_OPEN_PERM;

/// Permission event mask for opening a file for executable execution.
pub const FAN_OPEN_EXEC_PERM: u64 = libc::FAN_OPEN_EXEC_PERM;

/// fanotify response value permitting the requested access.
pub const FAN_ALLOW: u32 = 0x01;

/// fanotify response value denying the requested access.
pub const FAN_DENY: u32 = 0x02;

/// Fanotify descriptor and the process identity format reported by the kernel.
pub struct FanotifyInit {
    /// Owned descriptor receiving permission events.
    pub fd: OwnedFd,
    /// Whether event metadata identifies the opener thread rather than its
    /// process.
    pub reports_tid: bool,
}
/// Open a fanotify fd suitable for open permission events.
///
/// Returns a descriptor with `reports_tid` true when the kernel
/// honours `FAN_REPORT_TID` and `meta.pid` is the opener thread id.
///
/// # Errors
/// Returns an error if fanotify cannot be initialised on any flag combination.
pub fn fanotify_init_content() -> io::Result<FanotifyInit> {
    for (flags, reports_tid) in [
        (FAN_CLASS_CONTENT | FAN_CLOEXEC | libc::FAN_REPORT_TID, true),
        (FAN_CLASS_CONTENT | FAN_CLOEXEC, false),
    ] {
        // SAFETY: `fanotify_init(unsigned int flags, unsigned int
        // event_f_flags)` with event_f_flags=0. The returned fd is
        // owned exclusively by us.
        let raw_fd = unsafe { libc::syscall(libc::SYS_fanotify_init, flags, 0u32) };

        let fd = i32::try_from(raw_fd)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "fanotify fd overflow"))?;

        if fd >= 0 {
            return Ok(FanotifyInit {
                // SAFETY: freshly-returned kernel fd.
                fd: unsafe { OwnedFd::from_raw_fd(fd) },
                reports_tid,
            });
        }

        let err = io::Error::last_os_error();

        if reports_tid && matches!(err.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP)) {
            continue;
        }

        return Err(err);
    }

    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "fanotify_init failed",
    ))
}

/// Add a fanotify mark on a mount point path for open and exec permission
/// events.
///
/// Opening is the only filesystem event that needs a policy request: every way
/// of reading or writing a file has to open it first, and the kernel reports
/// the requested access mode with the open event. Per-read access events would
/// instead block every read on a response that can only allow it.
///
/// # Errors
/// Returns an error if the mark cannot be applied.
pub fn fanotify_mark(fan_fd: impl AsFd, path: &CStr) -> io::Result<()> {
    mark_mount(fan_fd.as_fd().as_raw_fd(), path)
}

fn mark_mount(fan_fd: libc::c_int, path: &CStr) -> io::Result<()> {
    let mask = FAN_OPEN_PERM | FAN_OPEN_EXEC_PERM;

    // SAFETY: `fanotify_mark(int fanotify_fd, unsigned int flags, __u64 mask,
    // int dirfd, const char *pathname)`. The fd and path are live for the call.
    syscall_ok(unsafe {
        libc::syscall(
            libc::SYS_fanotify_mark,
            fan_fd,
            i64::from(FAN_MARK_ADD | FAN_MARK_MOUNT),
            mask,
            libc::AT_FDCWD,
            path.as_ptr(),
        )
    })
}

/// Like [`fanotify_mark`], but resolve `path` as `uid`/`gid` in a forked
/// child that keeps `CAP_SYS_ADMIN`.
///
/// A FUSE mount without `allow_other` refuses every process whose real,
/// effective and saved ids differ from the mount owner's, root included. The
/// mark lands in the shared fanotify group, so the caller's own credentials
/// never change. The child makes only raw syscalls, so a multi-threaded
/// caller is safe.
///
/// # Errors
/// Returns the child's errno if the mark cannot be applied, or an error if the
/// child cannot be forked or reaped.
pub fn fanotify_mark_as(
    fan_fd: impl AsFd,
    path: &CStr,
    uid: libc::uid_t,
    gid: libc::gid_t,
) -> io::Result<()> {
    let fan_fd = fan_fd.as_fd().as_raw_fd();

    // SAFETY: the child runs only raw syscalls before `_exit`.
    match unsafe { nix::unistd::fork() }.map_err(io::Error::from)? {
        nix::unistd::ForkResult::Child => {
            let code = match mark_mount_as(fan_fd, path, uid, gid) {
                Ok(()) => 0,
                Err(error) => error.raw_os_error().unwrap_or(libc::EIO),
            };
            // SAFETY: `_exit` skips the parent's atexit handlers and buffers.
            unsafe { libc::_exit(code) }
        }
        nix::unistd::ForkResult::Parent { child } => {
            match nix::sys::wait::waitpid(child, None).map_err(io::Error::from)? {
                nix::sys::wait::WaitStatus::Exited(_, 0) => Ok(()),
                nix::sys::wait::WaitStatus::Exited(_, code) => {
                    Err(io::Error::from_raw_os_error(code))
                }
                status => Err(io::Error::other(format!(
                    "fanotify mark helper ended abnormally: {status:?}"
                ))),
            }
        }
    }
}

/// Kernel `struct __user_cap_header_struct`.
#[repr(C)]
struct CapHeader {
    version: u32,
    pid: libc::c_int,
}

/// Kernel `struct __user_cap_data_struct`.
#[repr(C)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
/// `CAP_SYS_ADMIN` from `linux/capability.h`; `libc` does not export it.
const CAP_SYS_ADMIN_BIT: u32 = 1 << 21;

fn mark_mount_as(
    fan_fd: libc::c_int,
    path: &CStr,
    uid: libc::uid_t,
    gid: libc::gid_t,
) -> io::Result<()> {
    // SAFETY: plain syscalls on integer arguments.
    syscall_ok(unsafe { libc::syscall(libc::SYS_prctl, libc::PR_SET_KEEPCAPS, 1, 0, 0, 0) })?;
    // SAFETY: plain syscall on integer arguments; ids change while still root.
    syscall_ok(unsafe { libc::syscall(libc::SYS_setresgid, gid, gid, gid) })?;
    let groups = [gid];
    // SAFETY: `groups` holds one live gid for the call. Root's supplementary
    // groups still make the mount refuse the lookup.
    syscall_ok(unsafe { libc::syscall(libc::SYS_setgroups, 1, groups.as_ptr()) })?;
    // SAFETY: plain syscall on integer arguments.
    syscall_ok(unsafe { libc::syscall(libc::SYS_setresuid, uid, uid, uid) })?;

    let header = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = [
        CapData {
            effective: CAP_SYS_ADMIN_BIT,
            permitted: CAP_SYS_ADMIN_BIT,
            inheritable: 0,
        },
        CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
    ];
    // SAFETY: the header and both data words are live for the call.
    syscall_ok(unsafe { libc::syscall(libc::SYS_capset, &raw const header, data.as_ptr()) })?;

    mark_mount(fan_fd, path)
}

/// Add an ignore mask of permission events to the inode pinned by the event
/// fd.
///
/// Marks may be reclaimed under memory pressure, which only costs another
/// permission event.
///
/// # Errors
/// Returns an error if the ignore mask cannot be applied.
pub fn fanotify_mark_ignore(fan_fd: impl AsFd, event_fd: impl AsFd, mask: u64) -> io::Result<()> {
    // SAFETY: both descriptors are live. With a null pathname, dirfd is the
    // object to mark and does not need to refer to a directory.
    syscall_ok(unsafe {
        libc::syscall(
            libc::SYS_fanotify_mark,
            fan_fd.as_fd().as_raw_fd(),
            i64::from(
                FAN_MARK_ADD | FAN_MARK_IGNORE | FAN_MARK_IGNORED_SURV_MODIFY | FAN_MARK_EVICTABLE,
            ),
            mask,
            event_fd.as_fd().as_raw_fd(),
            std::ptr::null::<libc::c_char>(),
        )
    })
}

/// Flush all inode marks, including renamed or unlinked ignored inodes.
/// Mount permission marks are retained.
///
/// # Errors
/// Returns an error if the inode marks cannot be flushed.
pub fn fanotify_flush_inode_marks(fan_fd: impl AsFd) -> io::Result<()> {
    // SAFETY: the fd is live; FLUSH ignores mask, dirfd and pathname.
    syscall_ok(unsafe {
        libc::syscall(
            libc::SYS_fanotify_mark,
            fan_fd.as_fd().as_raw_fd(),
            i64::from(libc::FAN_MARK_FLUSH),
            0u64,
            libc::AT_FDCWD,
            std::ptr::null::<libc::c_char>(),
        )
    })
}

/// Look up one map element, writing the value into `value`.
///
/// Returns `Ok(false)` when the key is absent (`ENOENT`) and `Ok(true)` when
/// the kernel filled `value`. The attribute buffer mirrors
/// [`bpf_map_update`]: map fd, key pointer, value pointer.
///
/// # Errors
/// Returns the kernel error for an invalid map, key, or value, other than a
/// missing key.
pub fn bpf_map_lookup(map: BorrowedFd<'_>, key: &[u8], value: &mut [u8]) -> io::Result<bool> {
    let mut attr = bpf_map_attr(map, key, Some(value.as_mut_ptr() as usize));
    // SAFETY: BPF_MAP_LOOKUP_ELEM reads map_fd, key, and value from this live
    // attr buffer; the key/value slices outlive the call.
    let ret = unsafe { libc::syscall(libc::SYS_bpf, 1, attr.as_mut_ptr(), attr.len()) };
    if ret == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ENOENT) {
        return Ok(false);
    }
    Err(err)
}

/// Delete one map element. Deleting a missing key reports `ENOENT`.
///
/// # Errors
/// Returns the kernel error for an invalid map or key.
pub fn bpf_map_delete(map: BorrowedFd<'_>, key: &[u8]) -> io::Result<()> {
    let mut attr = bpf_map_attr(map, key, None);
    // SAFETY: BPF_MAP_DELETE_ELEM reads map_fd and key from this live attr
    // buffer; the key slice outlives the call.
    syscall_ok(unsafe { libc::syscall(libc::SYS_bpf, 3, attr.as_mut_ptr(), attr.len()) })
}

/// Kernel `struct fanotify_event_metadata`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct FanotifyEventMetadata {
    /// Length of the event including any information records.
    pub event_len: u32,

    /// Version of this struct.
    pub vers: u8,

    /// Reserved, always zero as returned by the kernel.
    pub reserved: u8,

    /// Length of the event metadata (not including information records).
    pub metadata_len: u16,

    /// Mask describing the event.
    pub mask: u64,

    /// Fd describing the object being accessed, or negative.
    pub fd: i32,

    /// Pid of the process that triggered the event.
    pub pid: i32,
}

/// Parse a `FanotifyEventMetadata` from a byte slice, bounds-checked.
///
/// Returns `None` when the slice is too short to hold the struct.
#[must_use]
pub const fn fanotify_event(bytes: &[u8]) -> Option<FanotifyEventMetadata> {
    let n = std::mem::size_of::<FanotifyEventMetadata>();

    if bytes.len() < n {
        return None;
    }

    let mut meta = std::mem::MaybeUninit::<FanotifyEventMetadata>::uninit();

    // SAFETY: `bytes` holds at least `n` bytes. `copy_nonoverlapping` copies
    // them into the `MaybeUninit` without forming a stricter-aligned pointer.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), std::ptr::addr_of_mut!(meta).cast::<u8>(), n);
    }

    // SAFETY: the bytes were boundary-checked and copied verbatim into the
    // initialised `MaybeUninit`, so `assume_init` is valid.
    Some(unsafe { meta.assume_init() })
}

/// Kernel `struct fanotify_response`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct FanotifyResponse {
    /// Fd of the event the response acknowledges.
    pub fd: i32,

    /// `FAN_ALLOW` or `FAN_DENY` verdict for the permission event.
    pub response: u32,
}

/// Take ownership of a kernel fanotify event fd for automatic cleanup.
///
/// Returns `None` when `fd` is negative (no event fd to close).
/// The returned `OwnedFd` closes the fd on drop.
#[must_use]
pub fn take_fanotify_event_fd(fd: i32) -> Option<OwnedFd> {
    if fd >= 0 {
        // SAFETY: the fd is a kernel-handed fanotify event fd not owned
        // by anyone else.
        Some(unsafe { OwnedFd::from_raw_fd(fd) })
    } else {
        None
    }
}

/// View a [`FanotifyResponse`] as a byte slice for writing to a fanotify fd.
#[must_use]
pub const fn fanotify_response_bytes(resp: &FanotifyResponse) -> &[u8] {
    // SAFETY: `FanotifyResponse` is `#[repr(C)]` POD. The returned slice
    // borrows `resp` for its lifetime.
    unsafe {
        std::slice::from_raw_parts(
            std::ptr::from_ref::<FanotifyResponse>(resp).cast::<u8>(),
            std::mem::size_of::<FanotifyResponse>(),
        )
    }
}

fn rc_ok(rc: isize) -> io::Result<isize> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

/// Perform `connect` with a raw sockaddr byte buffer.
///
/// The kernel reads `addr` for the call duration. Callers guarantee the
/// buffer matches the expected sockaddr layout for the socket family.
///
/// # Errors
/// Returns the kernel error if `connect` fails.
pub fn connect_raw(fd: impl AsFd, addr: &[u8]) -> io::Result<()> {
    // SAFETY: `addr` is caller-provided sockaddr bytes, valid for the
    // kernel call. `fd` is a live descriptor.
    syscall_ok(libc::c_long::from(unsafe {
        libc::connect(
            fd.as_fd().as_raw_fd(),
            addr.as_ptr().cast(),
            u32::try_from(addr.len()).unwrap_or(u32::MAX),
        )
    }))
}

/// Perform `sendto` with a raw sockaddr byte buffer.
///
/// The kernel reads `buf` and `addr` for the call duration.
///
/// # Errors
/// Returns the kernel error if `sendto` fails.
pub fn sendto_raw(fd: impl AsFd, buf: &[u8], flags: i32, addr: &[u8]) -> io::Result<isize> {
    // SAFETY: `buf` and `addr` are caller-owned slices valid for the
    // kernel call. `fd` is a live descriptor.
    rc_ok(unsafe {
        libc::sendto(
            fd.as_fd().as_raw_fd(),
            buf.as_ptr().cast(),
            buf.len(),
            flags,
            addr.as_ptr().cast(),
            u32::try_from(addr.len()).unwrap_or(u32::MAX),
        )
    })
}

/// Perform `sendmsg` with a pre-constructed `msghdr`. The kernel reads
/// `msg.msg_name`, `msg.msg_iov`, and `msg.msg_control` for the call.
///
/// # Safety
///
/// The caller guarantees all pointers reachable through `msg` point to
/// valid, live memory for the kernel call.
///
/// # Errors
/// Returns the kernel error if `sendmsg` fails.
pub unsafe fn sendmsg_raw(fd: impl AsFd, msg: &libc::msghdr, flags: i32) -> io::Result<isize> {
    // SAFETY: deferred to caller per the function's safety contract.
    rc_ok(unsafe { libc::sendmsg(fd.as_fd().as_raw_fd(), msg, flags) })
}

/// Install a seccomp filter with `SECCOMP_FILTER_FLAG_NEW_LISTENER`.
///
/// The filter also sets `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV` (Linux 5.19)
/// so a notification the supervisor has received is only withdrawn by a fatal
/// signal. Otherwise the cgroup freezer, which pauses the sandbox during an
/// approval, interrupts the wait: the supervisor's emulated side effect (a
/// connected socket, a renamed file) lands while the tracee restarts the
/// syscall and fails against it. Older kernels reject the flag and get the
/// filter without it.
///
/// Returns an `OwnedFd` for the seccomp user-notification listener.
///
/// # Errors
/// Returns the kernel error if the seccomp syscall fails.
pub fn install_seccomp_notify(prog: &mut libc::sock_fprog) -> io::Result<OwnedFd> {
    // Stable kernel UAPI constants from <linux/seccomp.h>.
    const SECCOMP_SET_MODE_FILTER: u32 = 1;

    const SECCOMP_FILTER_FLAG_NEW_LISTENER: u32 = 1 << 3;

    const SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV: u32 = 1 << 5;

    let install = |flags: u32, prog: &mut libc::sock_fprog| {
        // SAFETY: `prog` is a valid BPF program. The syscall is the standard
        // seccomp install path; the kernel validates the program and flags.
        let raw = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                u64::from(SECCOMP_SET_MODE_FILTER),
                u64::from(flags),
                std::ptr::from_mut::<libc::sock_fprog>(prog),
            )
        };

        fd_from_syscall(raw)
    };

    match install(
        SECCOMP_FILTER_FLAG_NEW_LISTENER | SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV,
        prog,
    ) {
        Err(error) if error.raw_os_error() == Some(libc::EINVAL) => {
            install(SECCOMP_FILTER_FLAG_NEW_LISTENER, prog)
        }
        result => result,
    }
}

/// Fork in a single-threaded pre-exec context.
///
/// # Safety context
///
/// Call only from the main thread before any threads are spawned.
///
/// # Errors
/// Returns the kernel error if `fork` fails.
pub fn pre_exec_fork() -> io::Result<nix::unistd::ForkResult> {
    // SAFETY: documented pre-exec single-threaded constraint.
    unsafe { nix::unistd::fork() }.map_err(io::Error::from)
}

/// Set `O_NONBLOCK` on a raw file descriptor.
///
/// The caller guarantees `fd` is a live file descriptor.
///
/// # Errors
/// Returns the kernel error if `fcntl` fails.
pub fn set_raw_fd_nonblocking(fd: i32) -> io::Result<()> {
    use nix::fcntl::{FcntlArg, OFlag, fcntl};

    // SAFETY: caller guarantees `fd` is live.
    let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };

    let flags = OFlag::from_bits_truncate(fcntl(borrowed, FcntlArg::F_GETFL)?);
    fcntl(borrowed, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
    Ok(())
}

/// First descriptor systemd passes to a socket-activated service.
const SD_LISTEN_FDS_START: i32 = 3;

/// Descriptor number of the activation socket called `name`, given the
/// `LISTEN_PID`, `LISTEN_FDS` and `LISTEN_FDNAMES` values and our own pid.
fn listen_fd_number(
    listen_pid: &str,
    listen_fds: &str,
    listen_fdnames: &str,
    own_pid: u32,
    name: &str,
) -> Option<i32> {
    if listen_pid.parse::<u32>().ok()? != own_pid {
        return None;
    }

    let count = listen_fds.parse::<i32>().ok()?;
    let index = i32::try_from(listen_fdnames.split(':').position(|n| n == name)?).ok()?;

    (index < count).then_some(SD_LISTEN_FDS_START + index)
}

/// Take ownership of the socket-activation descriptors named `names`, in
/// order; a name systemd did not pass yields `None`.
///
/// Follows the `sd_listen_fds` protocol: the descriptors are only ours when
/// `LISTEN_PID` is this process. The `LISTEN_*` variables are removed whenever
/// they address this process, so spawned children never see them. The
/// returned descriptors are close-on-exec.
///
/// Call before any other thread exists: this mutates the process environment.
///
/// # Errors
/// Returns the kernel error if a descriptor cannot be made close-on-exec.
pub fn take_systemd_listen_fds<const N: usize>(
    names: [&str; N],
) -> io::Result<[Option<OwnedFd>; N]> {
    use nix::fcntl::{FcntlArg, FdFlag, fcntl};

    let var = |key: &str| std::env::var(key).unwrap_or_default();
    let listen_pid = var("LISTEN_PID");

    if listen_pid.parse::<u32>().ok() != Some(std::process::id()) {
        return Ok(std::array::from_fn(|_| None));
    }

    let listen_fds = var("LISTEN_FDS");
    let listen_fdnames = var("LISTEN_FDNAMES");
    let numbers = names.map(|name| {
        listen_fd_number(
            &listen_pid,
            &listen_fds,
            &listen_fdnames,
            std::process::id(),
            name,
        )
    });

    for key in ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"] {
        // SAFETY: documented single-threaded constraint.
        unsafe { std::env::remove_var(key) };
    }

    let mut fds = std::array::from_fn(|_| None);
    for (slot, number) in fds.iter_mut().zip(numbers) {
        let Some(number) = number else {
            continue;
        };

        // SAFETY: systemd handed this descriptor to this process by number;
        // nothing else owns it.
        let fd = unsafe { OwnedFd::from_raw_fd(number) };
        fcntl(&fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
        *slot = Some(fd);
    }

    Ok(fds)
}

/// Read the network namespace cookie of a socket (`SO_NETNS_COOKIE`).
///
/// The cookie is stable for the lifetime of the namespace, so a daemon that
/// runs inside a sandbox namespace can read it once and key kernel maps by it.
///
/// # Errors
/// Returns the kernel error when the socket option cannot be read.
pub fn netns_cookie(socket: BorrowedFd<'_>) -> io::Result<u64> {
    let mut value = 0_u64;
    let mut length = u32::try_from(std::mem::size_of::<u64>()).map_err(io::Error::other)?;

    // SAFETY: `getsockopt` writes at most `length` bytes into `value`, which
    // outlives the call, and reports the written size back through `length`.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NETNS_COOKIE,
            std::ptr::from_mut(&mut value).cast(),
            std::ptr::from_mut(&mut length),
        )
    };

    syscall_ok(libc::c_long::from(result))?;
    Ok(value)
}

/// Install a process-wide handler for `SIGTERM` and `SIGINT`.
///
/// The handler runs in signal context, so it may only do async-signal-safe
/// work such as storing to an atomic. Closing a file descriptor is enough to
/// drop fanotify marks, so a daemon that installs this can flush and report
/// before it exits.
///
/// # Errors
/// Returns the kernel error when either signal cannot be installed.
pub fn install_shutdown_signals(handler: extern "C" fn(libc::c_int)) -> io::Result<()> {
    for signal in [Signal::SIGTERM, Signal::SIGINT] {
        // SAFETY: `signal(2)` only installs `handler`, which the caller
        // guarantees is async-signal-safe.
        unsafe { nix::sys::signal::signal(signal, SigHandler::Handler(handler)) }
            .map_err(io::Error::from)?;
    }

    Ok(())
}

/// Take ownership of a socket descriptor inherited from the parent process.
///
/// Refuses the standard streams and anything that is not an open socket, so a
/// bad descriptor number never closes an unrelated descriptor.
///
/// # Errors
/// Returns `EBADF` for a closed descriptor and `ENOTSOCK` for a descriptor
/// that is not a socket.
pub fn take_inherited_socket(fd: i32) -> io::Result<OwnedFd> {
    if fd <= 2 {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }

    // SAFETY: F_GETFD only reads the descriptor flags; it fails for a closed
    // fd.
    if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: the descriptor is open and above the standard streams, and the
    // caller names it as inherited, so no other owner exists in this process.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    socket_type(&owned)
        .map(|_| owned)
        .ok_or_else(|| io::Error::from_raw_os_error(libc::ENOTSOCK))
}

/// Send `payload` on a Unix socket with `fd` attached as `SCM_RIGHTS`.
///
/// # Errors
/// Returns the kernel error when the message cannot be sent.
pub fn send_fd(sock: impl AsFd, payload: &[u8], fd: BorrowedFd<'_>) -> io::Result<()> {
    use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};

    let raw_fds = [fd.as_raw_fd()];
    let iov = [io::IoSlice::new(payload)];

    sendmsg::<()>(
        sock.as_fd().as_raw_fd(),
        &iov,
        &[ControlMessage::ScmRights(&raw_fds)],
        MsgFlags::MSG_NOSIGNAL,
        None,
    )
    .map(drop)
    .map_err(io::Error::from)
}

/// Send `payload` on a Unix socket with `fds` attached as `SCM_RIGHTS`.
///
/// # Errors
/// Returns the kernel error when the message cannot be sent.
/// Send vectored `iov` buffers on a Unix socket, optionally attaching `fds` as
/// `SCM_RIGHTS`. Returns the number of payload bytes accepted by the kernel.
///
/// # Errors
/// Returns the kernel error when the message cannot be sent.
pub fn send_iov_with_fds(
    sock: impl AsFd,
    iov: &[io::IoSlice<'_>],
    fds: &[BorrowedFd<'_>],
) -> io::Result<usize> {
    use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};

    if fds.is_empty() {
        return sendmsg::<()>(
            sock.as_fd().as_raw_fd(),
            iov,
            &[],
            MsgFlags::MSG_NOSIGNAL,
            None,
        )
        .map_err(io::Error::from);
    }

    let mut inline = [0; 16];
    let heap: Vec<std::os::fd::RawFd>;
    let raw_fds = if fds.len() <= inline.len() {
        for (dst, src) in inline.iter_mut().zip(fds) {
            *dst = src.as_raw_fd();
        }
        &inline[..fds.len()]
    } else {
        heap = fds.iter().map(AsRawFd::as_raw_fd).collect();
        &heap
    };

    sendmsg::<()>(
        sock.as_fd().as_raw_fd(),
        iov,
        &[ControlMessage::ScmRights(raw_fds)],
        MsgFlags::MSG_NOSIGNAL,
        None,
    )
    .map_err(io::Error::from)
}

/// Send `payload` on a Unix socket with `fds` attached as `SCM_RIGHTS`.
///
/// # Errors
/// Returns the kernel error when the message cannot be sent.
pub fn send_fds(sock: impl AsFd, payload: &[u8], fds: &[BorrowedFd<'_>]) -> io::Result<()> {
    let iov = [io::IoSlice::new(payload)];
    send_iov_with_fds(sock, &iov, fds).map(drop)
}

/// What one [`recv_with_fds`] call read.
pub struct ReceivedFds {
    /// Number of payload bytes written to the caller's buffer.
    pub len: usize,

    /// Descriptors that arrived as `SCM_RIGHTS`, closed on drop.
    pub fds: Vec<OwnedFd>,
}

/// Receive one message from a Unix socket into `buf`, collecting every
/// descriptor passed with it. Received descriptors are close-on-exec. A
/// receive a signal interrupts is retried.
///
/// # Errors
/// Returns the kernel error when the receive fails, or `ENOBUFS` when the
/// ancillary data did not fit, after closing the descriptors that did arrive.
pub fn recv_with_fds(sock: impl AsFd, buf: &mut [u8]) -> io::Result<ReceivedFds> {
    use std::mem::MaybeUninit;

    use rustix::{
        io::Errno,
        net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, recvmsg},
    };

    // Room for SCM_RIGHTS plus any kernel-attached SCM_CREDENTIALS / SCM_PIDFD
    // ancillary headers when the socket has SO_PASSCRED enabled.
    let mut space = [MaybeUninit::uninit();
        rustix::cmsg_space!(ScmRights(64), ScmCredentials(1), ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut iov = [io::IoSliceMut::new(buf)];

    // A socket with a receive timeout fails with EINTR instead of restarting
    // when a signal, a stop or a cgroup freeze interrupts the wait.
    let message = loop {
        match recvmsg(
            sock.as_fd(),
            &mut iov,
            &mut control,
            RecvFlags::CMSG_CLOEXEC,
        ) {
            Err(Errno::INTR) => {}
            result => break result?,
        }
    };

    let mut fds = Vec::new();
    for cmsg in control.drain() {
        if let RecvAncillaryMessage::ScmRights(received) = cmsg {
            let (low, high) = received.size_hint();
            fds.reserve(high.unwrap_or(low));
            fds.extend(received);
        }
    }
    // The kernel installs what fits before it reports truncation: returning
    // here drops, and so closes, those descriptors.
    if message.flags.contains(ReturnFlags::CTRUNC) {
        return Err(Errno::NOBUFS.into());
    }

    Ok(ReceivedFds {
        len: message.bytes,
        fds,
    })
}

fn with_path_cstr<R>(path: &Path, f: impl FnOnce(&CStr) -> R) -> io::Result<R> {
    let bytes = path.as_os_str().as_encoded_bytes();
    let mut stack = StackBuf::<256>::new();
    if stack.push_bytes(bytes)
        && let Some(cstr) = stack.to_cstr()
    {
        return Ok(f(cstr));
    }
    let owned =
        std::ffi::CString::new(bytes).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    Ok(f(&owned))
}

/// Read the target of symbolic link `path` into `buf` without allocating.
///
/// Returns `Ok(Some(len))` when the entire target fit strictly inside `buf`,
/// or `Ok(None)` when the output filled `buf` (indicating possible truncation)
/// so the caller can fall back to `std::fs::read_link`.
///
/// # Errors
/// Returns any OS error reported by `readlink(2)`, or `EINVAL` if `path`
/// contains an interior NUL byte.
pub fn readlink_into(path: &Path, buf: &mut [u8]) -> io::Result<Option<usize>> {
    if buf.is_empty() {
        return Ok(None);
    }
    with_path_cstr(path, |c_path| {
        // SAFETY: `c_path` is NUL-terminated and `buf` is a live writable
        // slice.
        let n = unsafe {
            libc::readlink(
                c_path.as_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let len = n.cast_unsigned();
        Ok((len < buf.len()).then_some(len))
    })?
}

/// Read the target of symbolic link `path` relative to `dirfd` into `buf`
/// without allocating.
///
/// Returns `Ok(Some(len))` when the entire target fit strictly inside `buf`,
/// or `Ok(None)` when the output filled `buf` (indicating possible truncation)
/// so the caller can fall back to `nix::fcntl::readlinkat`.
///
/// # Errors
/// Returns any OS error reported by `readlinkat(2)`, or `EINVAL` if `path`
/// contains an interior NUL byte.
pub fn readlinkat_into(
    dirfd: BorrowedFd<'_>,
    path: &Path,
    buf: &mut [u8],
) -> io::Result<Option<usize>> {
    if buf.is_empty() {
        return Ok(None);
    }
    with_path_cstr(path, |c_path| {
        // SAFETY: `dirfd` is borrowed live, `c_path` is NUL-terminated, and
        // `buf` is a live writable slice.
        let n = unsafe {
            libc::readlinkat(
                dirfd.as_raw_fd(),
                c_path.as_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let len = n.cast_unsigned();
        Ok((len < buf.len()).then_some(len))
    })?
}
