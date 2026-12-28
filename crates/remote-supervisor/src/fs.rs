//! Confined remote filesystem operations, metadata mutations, and `execve`
//! `ptrace` verification (including `#!` shebang TOCTOU defense), built on
//! `nix` and `agent_sandbox_sysutil`.

use std::{
    collections::HashMap,
    ffi::{CStr, CString},
    fs,
    io::Read,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::{Path, PathBuf},
};

use agent_sandbox_sysutil::{
    InlineBuf, PATH_MAX, StackBuf, mkdirat, read_small_file_into, readlinkat_into,
    remote::{
        SeccompNotif, fchmodat2_empty, ptrace_cont, ptrace_get_stack_pointer, ptrace_listen,
        ptrace_pokedata, seccomp_notif_addfd_send, seccomp_notif_id_valid,
    },
    renameat, symlinkat, truncate, unlinkat,
};
use nix::{
    fcntl::{AtFlags, FcntlArg, OFlag, open, openat, readlink, readlinkat},
    sys::{
        ptrace,
        stat::{Mode, SFlag, UtimensatFlags, fstat, fstatat, makedev, stat, umask, utimensat},
        time::TimeSpec,
    },
    unistd::{AccessFlags, Pid, faccessat, getuid},
};

use crate::{
    bpf::SYSCALL_FCHMODAT2,
    mem::{self, dup_fd, err_code, int_arg, io_err},
    protocol::PathAccessKind,
};

const NAME_MAX: usize = 255;

fn pin_fd_path(path: &Path, extra_flags: i32) -> Result<OwnedFd, i32> {
    let flags = OFlag::from_bits_retain(libc::O_PATH | libc::O_CLOEXEC | extra_flags);
    open(path, flags, Mode::empty()).map_err(err_code)
}

fn proc_fd_link(fd: BorrowedFd<'_>) -> StackBuf<32> {
    StackBuf::<32>::try_fmt(format_args!("/proc/self/fd/{}", fd.as_raw_fd()))
        .expect("/proc/self/fd/<fd> fits in 32 bytes")
}

const fn ftype(st: &libc::stat) -> SFlag {
    SFlag::from_bits_truncate(st.st_mode)
}

fn mode_arg(v: u64) -> libc::mode_t {
    libc::mode_t::try_from(v & 0xFFFF).unwrap_or(0)
}

/// Run `create` under the umask of task `pid`, as the kernel would have.
fn with_tracee_umask<T>(pid: u32, create: impl FnOnce() -> T) -> Result<T, i32> {
    let parse = |status: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix("Umask:"))
            .and_then(|value| libc::mode_t::from_str_radix(value.trim(), 8).ok())
            .ok_or(-libc::EACCES)
    };
    let path = StackBuf::<32>::try_fmt(format_args!("/proc/{pid}/status")).ok_or(-libc::EACCES)?;
    let mut stack = [0_u8; 2048];
    let mask = if let Some(len) =
        read_small_file_into(path.as_path(), &mut stack).map_err(|e| io_err(&e, libc::EACCES))?
    {
        parse(std::str::from_utf8(&stack[..len]).map_err(|_| -libc::EACCES)?)?
    } else {
        parse(&fs::read_to_string(path.as_path()).map_err(|e| io_err(&e, libc::EACCES))?)?
    };
    let own = umask(Mode::from_bits_truncate(mask));
    let created = create();
    umask(own);
    Ok(created)
}

fn approve_ok(
    r: &mut impl PathReviewer,
    l: BorrowedFd<'_>,
    id: u64,
    k: PathAccessKind,
    p: &Path,
) -> Result<(), i32> {
    (r.approve_path(k, p) && seccomp_notif_id_valid(l, id))
        .then_some(())
        .ok_or(-libc::EACCES)
}

/// Callback interface to ask the supervisor's cache/broker for a path approval.
pub trait PathReviewer {
    /// Ask whether `(kind, canonical_path)` is approved.
    fn approve_path(&mut self, kind: PathAccessKind, path: &Path) -> bool;
    /// Path of the ephemeral session CA bundle (exempt from read prompts).
    fn ca_path(&self) -> Option<&Path>;
}

/// Parse `/dev/stdin`, `/dev/stdout`, `/dev/stderr`, `/dev/fd/N`,
/// `/proc/self/fd/N`, or `/proc/thread-self/fd/N`.
#[must_use]
pub fn parse_child_fd_path(raw: &str) -> Option<i32> {
    match raw {
        "/dev/stdin" => return Some(0),
        "/dev/stdout" => return Some(1),
        "/dev/stderr" => return Some(2),
        _ => {}
    }
    let s = raw
        .strip_prefix("/dev/fd/")
        .or_else(|| raw.strip_prefix("/proc/self/fd/"))
        .or_else(|| raw.strip_prefix("/proc/thread-self/fd/"))?;
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse::<i32>().ok().filter(|&fd| fd >= 0))
        .flatten()
}

fn approve_symlink_target(
    dir: BorrowedFd<'_>,
    target: &std::ffi::OsStr,
    reviewer: &mut impl PathReviewer,
) -> bool {
    let Ok(pin) = openat(dir, target, OFlag::O_PATH | OFlag::O_CLOEXEC, Mode::empty()) else {
        return false;
    };
    let Ok(st) = fstat(pin.as_fd()) else {
        return false;
    };
    if !matches!(ftype(&st), SFlag::S_IFDIR | SFlag::S_IFREG) {
        return false;
    }
    with_pinned_path(pin.as_fd(), |resolved| {
        Ok(reviewer.approve_path(PathAccessKind::FileRead, resolved))
    })
    .unwrap_or(false)
}

fn resolve_tracee_bytes_into<'a>(
    pid: u32,
    dir: i32,
    raw: &[u8],
    out: &'a mut StackBuf<PATH_MAX>,
) -> Result<&'a Path, i32> {
    if raw.is_empty() {
        return Err(-libc::ENOENT);
    }
    struct PathParts<'a> {
        prefix: &'a str,
        suffix: &'a [u8],
    }
    let prefix_buf;
    let parts = if let Some(rest) = raw
        .strip_prefix(b"/proc/self/")
        .or_else(|| raw.strip_prefix(b"/proc/thread-self/"))
    {
        prefix_buf = StackBuf::<32>::try_fmt(format_args!("/proc/{pid}/")).ok_or(-libc::EACCES)?;
        PathParts {
            prefix: prefix_buf.as_str().map_err(|_| -libc::EACCES)?,
            suffix: rest,
        }
    } else if matches!(raw, b"/proc/self" | b"/proc/thread-self") {
        prefix_buf = StackBuf::<32>::try_fmt(format_args!("/proc/{pid}")).ok_or(-libc::EACCES)?;
        PathParts {
            prefix: prefix_buf.as_str().map_err(|_| -libc::EACCES)?,
            suffix: b"",
        }
    } else if raw[0] == b'/' {
        PathParts {
            prefix: "",
            suffix: raw,
        }
    } else if dir == libc::AT_FDCWD {
        prefix_buf =
            StackBuf::<32>::try_fmt(format_args!("/proc/{pid}/cwd/")).ok_or(-libc::EACCES)?;
        PathParts {
            prefix: prefix_buf.as_str().map_err(|_| -libc::EACCES)?,
            suffix: raw,
        }
    } else {
        let fd_link =
            StackBuf::<32>::try_fmt(format_args!("/proc/{pid}/fd/{dir}")).ok_or(-libc::EBADF)?;
        if !fd_link.as_path().is_symlink() {
            return Err(-libc::EBADF);
        }
        prefix_buf =
            StackBuf::<32>::try_fmt(format_args!("/proc/{pid}/fd/{dir}/")).ok_or(-libc::EBADF)?;
        PathParts {
            prefix: prefix_buf.as_str().map_err(|_| -libc::EACCES)?,
            suffix: raw,
        }
    };
    let total = parts.prefix.len().saturating_add(parts.suffix.len());
    if total >= PATH_MAX {
        return Err(-libc::ENAMETOOLONG);
    }
    let suffix = std::str::from_utf8(parts.suffix).map_err(|_| -libc::EACCES)?;
    out.clear();
    if !out.push_str(parts.prefix) || !out.push_str(suffix) {
        return Err(-libc::ENAMETOOLONG);
    }
    Ok(out.as_path())
}

fn with_resolved_tracee_path<R>(
    notif: &SeccompNotif,
    dir: i32,
    ptr: u64,
    f: impl FnOnce(&Path) -> Result<R, i32>,
) -> Result<R, i32> {
    let mut raw_buf = [0_u8; PATH_MAX];
    let raw = mem::read_c_string_into(notif.pid, ptr, &mut raw_buf)?;
    let mut out = StackBuf::<PATH_MAX>::new();
    let path = resolve_tracee_bytes_into(notif.pid, dir, raw, &mut out)?;
    f(path)
}

fn with_pinned_path<R>(
    fd: BorrowedFd<'_>,
    f: impl FnOnce(&Path) -> Result<R, i32>,
) -> Result<R, i32> {
    let link = proc_fd_link(fd);
    let mut buf = [0_u8; PATH_MAX];
    let owned;
    let bytes = match agent_sandbox_sysutil::readlink_into(link.as_path(), &mut buf) {
        Ok(Some(len)) => &buf[..len],
        Ok(None) => {
            owned = readlink(link.as_path()).map_err(|_| -libc::EACCES)?;
            owned.as_bytes()
        }
        Err(_) => return Err(-libc::EACCES),
    };
    if bytes.is_empty() || bytes.len() >= PATH_MAX || bytes[0] != b'/' {
        return Err(-libc::EACCES);
    }
    let s = std::str::from_utf8(bytes).map_err(|_| -libc::EACCES)?;
    if s.contains(" (deleted)") || s.starts_with("/proc/") || s.starts_with("/sys/") {
        return Err(-libc::EACCES);
    }
    f(Path::new(s))
}

struct DirEntry {
    dir: OwnedFd,
    full_path: InlineBuf<256>,
    name: StackBuf<256>,
}

impl DirEntry {
    fn full_path(&self) -> &Path {
        Path::new(std::ffi::OsStr::from_bytes(self.full_path.as_slice()))
    }

    fn name_cstr(&self) -> &CStr {
        CStr::from_bytes_with_nul(self.name.as_bytes()).expect("NUL-terminated DirEntry::name")
    }
}

fn capture_entry_path(resolved: &Path) -> Result<DirEntry, i32> {
    let mut raw = resolved.as_os_str().as_bytes();
    while raw.len() > 1
        && let Some(trimmed) = raw.strip_suffix(b"/")
    {
        raw = trimmed;
    }
    let slash = raw.iter().rposition(|&b| b == b'/').ok_or(-libc::EINVAL)?;
    let name_bytes = &raw[slash + 1..];
    if name_bytes.is_empty()
        || name_bytes == b"."
        || name_bytes == b".."
        || name_bytes.len() > NAME_MAX
        || name_bytes.contains(&0)
    {
        return Err(-libc::EINVAL);
    }
    let _ = std::str::from_utf8(name_bytes).map_err(|_| -libc::EACCES)?;
    let mut name = StackBuf::<256>::new();
    if !name.push_bytes(name_bytes) || !name.push_byte(0) {
        return Err(-libc::EINVAL);
    }
    let parent = if slash == 0 {
        Path::new("/")
    } else {
        Path::new(std::str::from_utf8(&raw[..slash]).map_err(|_| -libc::EACCES)?)
    };
    let dir = pin_fd_path(parent, libc::O_DIRECTORY)?;
    let full_path = with_pinned_path(dir.as_fd(), |parent_path| {
        let parent_bytes = parent_path.as_os_str().as_bytes();
        let sep = usize::from(!parent_bytes.ends_with(b"/"));
        let total = parent_bytes
            .len()
            .saturating_add(sep)
            .saturating_add(name_bytes.len());
        if total >= PATH_MAX {
            return Err(-libc::ENAMETOOLONG);
        }
        if total <= 256 {
            let mut buf = [0_u8; 256];
            buf[..parent_bytes.len()].copy_from_slice(parent_bytes);
            if sep == 1 {
                buf[parent_bytes.len()] = b'/';
            }
            buf[parent_bytes.len() + sep..total].copy_from_slice(name_bytes);
            Ok(InlineBuf::from_slice(&buf[..total]))
        } else {
            let mut buf = Vec::with_capacity(total);
            buf.extend_from_slice(parent_bytes);
            if sep == 1 {
                buf.push(b'/');
            }
            buf.extend_from_slice(name_bytes);
            Ok(InlineBuf::from_vec(buf))
        }
    })?;
    Ok(DirEntry {
        dir,
        full_path,
        name,
    })
}

fn capture_entry(notif: &SeccompNotif, dir: i32, ptr: u64) -> Result<DirEntry, i32> {
    with_resolved_tracee_path(notif, dir, ptr, capture_entry_path)
}

fn parse_open_args(notif: &SeccompNotif) -> Result<OpenArgs, i32> {
    let a = notif.data.args;
    let nr = i64::from(notif.data.nr);
    Ok(match nr {
        #[cfg(target_arch = "x86_64")]
        libc::SYS_open => OpenArgs {
            dir: libc::AT_FDCWD,
            ptr: a[0],
            flags: i32::try_from(a[1]).unwrap_or(0),
            mode: mode_arg(a[2]),
        },
        #[cfg(target_arch = "x86_64")]
        libc::SYS_creat => OpenArgs {
            dir: libc::AT_FDCWD,
            ptr: a[0],
            flags: libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
            mode: mode_arg(a[1]),
        },
        libc::SYS_openat2 => {
            if usize::try_from(a[3]).unwrap_or(0) != 24 {
                return Err(-libc::EINVAL);
            }
            let how = mem::read_exact::<24>(notif.pid, a[2])?;
            let flags = mem::ne_u64(&how, 0);
            if mem::ne_u64(&how, 16) != 0 || flags > u64::from(u32::MAX) {
                return Err(-libc::EPERM);
            }
            OpenArgs {
                dir: int_arg(a[0]),
                ptr: a[1],
                // Checked above to fit in 32 bits.
                flags: int_arg(flags),
                mode: mode_arg(mem::ne_u64(&how, 8)),
            }
        }
        _ => OpenArgs {
            dir: int_arg(a[0]),
            ptr: a[1],
            flags: int_arg(a[2]),
            mode: mode_arg(a[3]),
        },
    })
}

struct OpenArgs {
    dir: i32,
    ptr: u64,
    flags: i32,
    mode: libc::mode_t,
}

/// Handle `open`, `creat`, `openat`, `openat2`. Returns `None` when the
/// notification was already completed atomically via `SECCOMP_ADDFD_FLAG_SEND`.
pub fn handle_open(
    listener: BorrowedFd<'_>,
    reviewer: &mut impl PathReviewer,
    notif: &SeccompNotif,
) -> Option<i32> {
    let open_args = match parse_open_args(notif) {
        Ok(args) => args,
        Err(e) => return Some(e),
    };
    let cloexec = (open_args.flags & libc::O_CLOEXEC) != 0;
    let run = (|| -> Result<OwnedFd, i32> {
        let OpenArgs {
            dir,
            ptr,
            mut flags,
            mode,
        } = open_args;
        let mut raw_buf = [0_u8; PATH_MAX];
        let raw_bytes = mem::read_c_string_into(notif.pid, ptr, &mut raw_buf)?;
        if raw_bytes.is_empty() {
            return Err(-libc::ENOENT);
        }
        if (flags & libc::O_TMPFILE) == libc::O_TMPFILE || (flags & libc::O_ACCMODE) == 3 {
            return Err(-libc::EINVAL);
        }
        let writing =
            (flags & (libc::O_WRONLY | libc::O_RDWR | libc::O_TRUNC | libc::O_CREAT)) != 0;

        if let Ok(raw_str) = std::str::from_utf8(raw_bytes) {
            if let Some(child_fd) = parse_child_fd_path(raw_str) {
                return dup_fd(notif.pid, child_fd);
            }
            if !writing && matches!(raw_str, "/proc/self/maps" | "/proc/thread-self/maps") {
                let p = Path::new("/proc/self/maps");
                approve_ok(reviewer, listener, notif.id, PathAccessKind::FileRead, p)?;
                let oflags = OFlag::from_bits_retain(flags | libc::O_CLOEXEC);
                let maps = StackBuf::<32>::try_fmt(format_args!("/proc/{}/maps", notif.pid))
                    .ok_or(-libc::EACCES)?;
                return open(maps.as_path(), oflags, Mode::empty()).map_err(err_code);
            }
        }

        let mut resolved_buf = StackBuf::<PATH_MAX>::new();
        let path = resolve_tracee_bytes_into(notif.pid, dir, raw_bytes, &mut resolved_buf)?;
        let access_kind = if !writing {
            PathAccessKind::FileRead
        } else if (flags & libc::O_ACCMODE) == libc::O_WRONLY {
            PathAccessKind::FileWrite
        } else {
            PathAccessKind::FileReadWrite
        };

        for attempt in 0..2 {
            match pin_fd_path(path, flags & (libc::O_DIRECTORY | libc::O_NOFOLLOW)) {
                Ok(pin) => {
                    let st = fstat(pin.as_fd()).map_err(|_| -libc::EACCES)?;
                    let ft = ftype(&st);
                    if (flags & (libc::O_CREAT | libc::O_EXCL)) == (libc::O_CREAT | libc::O_EXCL) {
                        return Err(-libc::EEXIST);
                    }
                    with_pinned_path(pin.as_fd(), |real_path| {
                        if ft == SFlag::S_IFLNK {
                            if (flags & libc::O_PATH) == 0 {
                                return Err(-libc::ELOOP);
                            }
                            return approve_ok(
                                reviewer,
                                listener,
                                notif.id,
                                PathAccessKind::FileRead,
                                real_path,
                            );
                        }
                        if ft == SFlag::S_IFCHR && real_path.starts_with("/dev") {
                            if st.st_rdev == makedev(5, 0) {
                                return Err(-libc::ENXIO);
                            }
                            let dev_kind = match access_kind {
                                PathAccessKind::FileRead => PathAccessKind::DeviceRead,
                                PathAccessKind::FileWrite => PathAccessKind::DeviceWrite,
                                _ => PathAccessKind::DeviceReadWrite,
                            };
                            if !reviewer.approve_path(dev_kind, real_path) {
                                return Err(-libc::EACCES);
                            }
                            flags |= libc::O_NOCTTY;
                        // FIFOs are refused: opening one would block the
                        // supervisor until a peer appears.
                        } else if !matches!(ft, SFlag::S_IFREG | SFlag::S_IFDIR)
                            || (ft == SFlag::S_IFREG
                                && st.st_nlink > 1
                                && (writing || st.st_uid == getuid().as_raw()))
                            || ((writing || reviewer.ca_path() != Some(real_path))
                                && !reviewer.approve_path(access_kind, real_path))
                        {
                            return Err(-libc::EACCES);
                        }
                        Ok(())
                    })?;
                    if ft == SFlag::S_IFLNK {
                        return Ok(pin);
                    }
                    if !seccomp_notif_id_valid(listener, notif.id) {
                        return Err(-libc::EACCES);
                    }
                    let reopen = OFlag::from_bits_retain(
                        (flags & !(libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW))
                            | libc::O_CLOEXEC,
                    );
                    let link = proc_fd_link(pin.as_fd());
                    return open(link.as_path(), reopen, Mode::empty()).map_err(err_code);
                }
                Err(e) if e == -libc::ENOENT && (flags & libc::O_CREAT) != 0 => {
                    let entry = capture_entry_path(path)?;
                    approve_ok(reviewer, listener, notif.id, access_kind, entry.full_path())?;
                    let cflags = OFlag::from_bits_retain(
                        flags | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    );
                    let created = with_tracee_umask(notif.pid, || {
                        openat(
                            entry.dir.as_fd(),
                            entry.name_cstr(),
                            cflags,
                            Mode::from_bits_truncate(mode & 0o777),
                        )
                    })?;
                    match created {
                        Ok(file) => return Ok(file),
                        Err(nix::errno::Errno::EEXIST)
                            if (flags & libc::O_EXCL) == 0 && attempt == 0 => {}
                        Err(err) => return Err(err_code(err)),
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Err(-libc::EACCES)
    })();
    match run {
        Ok(file) => seccomp_notif_addfd_send(listener, notif.id, file.as_fd(), cloexec)
            .err()
            .map(|e| io_err(&e, libc::EACCES)),
        Err(e) => Some(e),
    }
}

/// Handle `unlink`/`unlinkat`, `mkdir`/`mkdirat`, `rmdir`,
/// `rename`/`renameat`/`renameat2`, `symlink`/`symlinkat`.
pub fn handle_mutate<R: PathReviewer>(
    listener: BorrowedFd<'_>,
    reviewer: &mut R,
    notif: &SeccompNotif,
) -> i32 {
    let a = notif.data.args;
    let nr = i64::from(notif.data.nr);
    let run = (|| -> Result<(), i32> {
        enum Op {
            Unlink(i32),
            Mkdir(u32),
            Symlink(u64),
            Rename { flags: u32, ddir: i32, dptr: u64 },
        }
        let (dir, ptr, op) = match nr {
            #[cfg(target_arch = "x86_64")]
            libc::SYS_unlink => (libc::AT_FDCWD, a[0], Op::Unlink(0)),
            #[cfg(target_arch = "x86_64")]
            libc::SYS_rmdir => (libc::AT_FDCWD, a[0], Op::Unlink(libc::AT_REMOVEDIR)),
            #[cfg(target_arch = "x86_64")]
            libc::SYS_mkdir => (libc::AT_FDCWD, a[0], Op::Mkdir(mode_arg(a[1]))),
            #[cfg(target_arch = "x86_64")]
            libc::SYS_symlink => (libc::AT_FDCWD, a[1], Op::Symlink(a[0])),
            #[cfg(target_arch = "x86_64")]
            libc::SYS_rename => (libc::AT_FDCWD, a[0], Op::Rename {
                flags: 0,
                ddir: libc::AT_FDCWD,
                dptr: a[1],
            }),
            libc::SYS_renameat => (int_arg(a[0]), a[1], Op::Rename {
                flags: 0,
                ddir: int_arg(a[2]),
                dptr: a[3],
            }),
            libc::SYS_unlinkat => (int_arg(a[0]), a[1], Op::Unlink(int_arg(a[2]))),
            libc::SYS_mkdirat => (int_arg(a[0]), a[1], Op::Mkdir(mode_arg(a[2]))),
            libc::SYS_symlinkat => (int_arg(a[1]), a[2], Op::Symlink(a[0])),
            libc::SYS_renameat2 => (int_arg(a[0]), a[1], Op::Rename {
                flags: int_arg(a[4]).cast_unsigned(),
                ddir: int_arg(a[2]),
                dptr: a[3],
            }),
            _ => return Err(-libc::EPERM),
        };
        let entry = capture_entry(notif, dir, ptr)?;
        let approve_src = |r: &mut R| {
            approve_ok(
                r,
                listener,
                notif.id,
                PathAccessKind::FileWrite,
                entry.full_path(),
            )
        };
        match op {
            Op::Unlink(flags) => {
                faccessat(
                    entry.dir.as_fd(),
                    ".",
                    AccessFlags::W_OK | AccessFlags::X_OK,
                    AtFlags::AT_EACCESS,
                )
                .map_err(err_code)?;
                approve_src(reviewer)?;
                unlinkat(entry.dir.as_fd(), entry.name_cstr(), flags)
            }
            Op::Mkdir(mode) => {
                approve_src(reviewer)?;
                with_tracee_umask(notif.pid, || {
                    mkdirat(entry.dir.as_fd(), entry.name_cstr(), mode & 0o777)
                })?
            }
            Op::Rename { flags, ddir, dptr } => {
                let st = fstatat(
                    entry.dir.as_fd(),
                    entry.name_cstr(),
                    AtFlags::AT_SYMLINK_NOFOLLOW,
                )
                .map_err(err_code)?;
                let ft = ftype(&st);
                if !matches!(ft, SFlag::S_IFREG | SFlag::S_IFLNK) || st.st_nlink != 1 || flags > 1 {
                    return Err(-libc::EACCES);
                }
                let dst = capture_entry(notif, ddir, dptr)?;
                if ft == SFlag::S_IFLNK {
                    let mut target_buf = [0_u8; PATH_MAX];
                    let owned_target;
                    let target_os = if let Some(len) = readlinkat_into(
                        entry.dir.as_fd(),
                        Path::new(std::ffi::OsStr::from_bytes(entry.name_cstr().to_bytes())),
                        &mut target_buf,
                    )
                    .map_err(|_| -libc::EACCES)?
                    {
                        std::ffi::OsStr::from_bytes(&target_buf[..len])
                    } else {
                        owned_target = readlinkat(entry.dir.as_fd(), entry.name_cstr())
                            .map_err(|_| -libc::EACCES)?;
                        owned_target.as_os_str()
                    };
                    if !approve_symlink_target(dst.dir.as_fd(), target_os, reviewer) {
                        return Err(-libc::EACCES);
                    }
                }
                // Moving a file lets it be read under its new name, so the
                // source needs the read right too.
                if !reviewer.approve_path(PathAccessKind::FileReadWrite, entry.full_path()) {
                    return Err(-libc::EACCES);
                }
                approve_ok(
                    reviewer,
                    listener,
                    notif.id,
                    PathAccessKind::FileWrite,
                    dst.full_path(),
                )?;
                renameat(
                    entry.dir.as_fd(),
                    entry.name_cstr(),
                    dst.dir.as_fd(),
                    dst.name_cstr(),
                    flags,
                )
            }
            Op::Symlink(target_ptr) => {
                let mut raw_buf = [0_u8; PATH_MAX];
                let raw_target = mem::read_c_string_into(notif.pid, target_ptr, &mut raw_buf)?;
                if raw_target.is_empty() {
                    return Err(-libc::ENOENT);
                }
                let mut c_buf = StackBuf::<PATH_MAX>::new();
                let target_len = raw_target.len();
                let owned_c;
                let c_target = if c_buf.push_bytes(raw_target)
                    && let Some(c) = c_buf.to_cstr()
                {
                    c
                } else {
                    owned_c = CString::new(&raw_target[..target_len]).map_err(|_| -libc::EINVAL)?;
                    owned_c.as_c_str()
                };
                if !approve_symlink_target(
                    entry.dir.as_fd(),
                    std::ffi::OsStr::from_bytes(c_target.to_bytes()),
                    reviewer,
                ) {
                    return Err(-libc::EACCES);
                }
                approve_src(reviewer)?;
                symlinkat(c_target, entry.dir.as_fd(), entry.name_cstr())
            }
        }
        .map_err(|e| io_err(&e, libc::EACCES))
    })();
    run.map_or_else(|e| e, |()| 0)
}

/// Handle `chmod`, `fchmod`, `fchmodat`, `fchmodat2`, `truncate`, `utimensat`.
pub fn handle_change_output(
    listener: BorrowedFd<'_>,
    reviewer: &mut impl PathReviewer,
    notif: &SeccompNotif,
) -> i32 {
    let args = notif.data.args;
    let nr = i64::from(notif.data.nr);
    let is_stamp = nr == libc::SYS_utimensat;
    let run = (|| -> Result<(), i32> {
        let mut mode = mode_arg(args[2]);
        let times: [TimeSpec; 2] = if is_stamp && args[2] != 0 {
            let raw = mem::read_exact::<32>(notif.pid, args[2])?;
            [
                TimeSpec::new(mem::ne_i64(&raw, 0), mem::ne_i64(&raw, 8)),
                TimeSpec::new(mem::ne_i64(&raw, 16), mem::ne_i64(&raw, 24)),
            ]
        } else {
            [TimeSpec::UTIME_NOW, TimeSpec::UTIME_NOW]
        };

        let pin = if nr == libc::SYS_fchmod || (is_stamp && args[1] == 0 && args[3] == 0) {
            mode = mode_arg(args[1]);
            dup_fd(notif.pid, int_arg(args[0]))?
        } else {
            let mut dir = int_arg(args[0]);
            let mut ptr = args[1];
            #[cfg(target_arch = "x86_64")]
            if nr == libc::SYS_chmod {
                dir = libc::AT_FDCWD;
                ptr = args[0];
                mode = mode_arg(args[1]);
            }
            if nr == libc::SYS_truncate {
                dir = libc::AT_FDCWD;
                ptr = args[0];
            }
            let flags = if is_stamp || notif.data.nr == SYSCALL_FCHMODAT2 {
                int_arg(args[3])
            } else {
                0
            };
            if (flags & !(libc::AT_SYMLINK_NOFOLLOW | libc::AT_EMPTY_PATH)) != 0 {
                return Err(-libc::EPERM);
            }
            if (flags & libc::AT_EMPTY_PATH) != 0 {
                if ptr != 0 && mem::read_exact::<1>(notif.pid, ptr)?[0] != 0 {
                    return Err(-libc::EINVAL);
                }
                dup_fd(notif.pid, dir)?
            } else {
                with_resolved_tracee_path(notif, dir, ptr, |path| {
                    pin_fd_path(path, flags & libc::O_NOFOLLOW)
                })?
            }
        };

        let st = fstat(pin.as_fd()).map_err(|_| -libc::EPERM)?;
        let ft = ftype(&st);
        if st.st_uid != getuid().as_raw()
            || (st.st_mode & 0o7000) != 0
            || !((ft == SFlag::S_IFREG && st.st_nlink == 1) || (is_stamp && ft == SFlag::S_IFDIR))
        {
            return Err(-libc::EPERM);
        }
        with_pinned_path(pin.as_fd(), |real_path| {
            approve_ok(
                reviewer,
                listener,
                notif.id,
                PathAccessKind::FileWrite,
                real_path,
            )
        })
        .map_err(|_| -libc::EPERM)?;

        if is_stamp {
            let link = proc_fd_link(pin.as_fd());
            utimensat(
                nix::fcntl::AT_FDCWD,
                link.as_path(),
                &times[0],
                &times[1],
                UtimensatFlags::FollowSymlink,
            )
            .map_err(err_code)
        } else if nr == libc::SYS_truncate {
            let mut link = proc_fd_link(pin.as_fd());
            let c_link = link.to_cstr().ok_or(-libc::EPERM)?;
            // The kernel reads the register as a signed length and refuses a
            // negative one.
            truncate(c_link, args[1].cast_signed()).map_err(|e| io_err(&e, libc::EPERM))
        } else if (mode & 0o7000) != 0 || (mode & !st.st_mode & 0o666) != 0 {
            // Linkers add execute bits and tools remove rights, but new read or
            // write bits would expose the file to other users.
            Err(-libc::EPERM)
        } else {
            fchmodat2_empty(pin.as_fd(), mode & 0o777).map_err(|e| io_err(&e, libc::EPERM))
        }
    })();
    run.map_or_else(|e| e, |()| 0)
}

// ---------------------------------------------------------------------------
// execve / execveat verification + ptrace PTRACE_EVENT_EXEC TOCTOU guard
// ---------------------------------------------------------------------------

struct PendingExec {
    pin: OwnedFd,
    shebang: Option<Shebang>,
}

/// Tracks pinned executables across `prepare_exec` -> `PTRACE_EVENT_EXEC`.
#[derive(Default)]
pub struct ExecTracker {
    images: HashMap<Pid, PendingExec>,
}

impl ExecTracker {
    /// Remove tracking state when a traced thread exits.
    pub fn forget(&mut self, tid: Pid) {
        self.images.remove(&tid);
    }

    /// Pin and approve an `execve`/`execveat` target before letting the kernel
    /// execute it, and seize the thread for post-exec inode verification.
    pub fn prepare_exec(
        &mut self,
        listener: BorrowedFd<'_>,
        reviewer: &mut impl PathReviewer,
        notif: &SeccompNotif,
    ) -> i32 {
        let a = notif.data.args;
        let is_at = i64::from(notif.data.nr) == libc::SYS_execveat;
        let flags = if is_at { int_arg(a[4]) } else { 0 };
        let dir = if is_at { int_arg(a[0]) } else { libc::AT_FDCWD };
        let path_arg = if is_at { a[1] } else { a[0] };

        let run = (|| -> Result<(), i32> {
            let pin = match with_resolved_tracee_path(notif, dir, path_arg, |path| {
                pin_fd_path(path, flags & libc::O_NOFOLLOW)
            }) {
                Err(e) if e == -libc::ENOENT && (flags & libc::AT_EMPTY_PATH) != 0 => {
                    dup_fd(notif.pid, dir)?
                }
                Err(e) => return Err(e),
                Ok(pin) => pin,
            };
            if !readable_image(pin.as_fd(), reviewer) || !seccomp_notif_id_valid(listener, notif.id)
            {
                return Err(-libc::EACCES);
            }
            let tid = Pid::from_raw(notif.pid.cast_signed());
            if !self.images.contains_key(&tid) {
                ptrace::seize(
                    tid,
                    ptrace::Options::PTRACE_O_TRACEEXEC | ptrace::Options::PTRACE_O_EXITKILL,
                )
                .map_err(|_| -libc::EACCES)?;
            }
            let shebang = follow_shebangs(notif.pid, pin.as_fd());
            self.images.insert(tid, PendingExec { pin, shebang });
            Ok(())
        })();
        run.map_or_else(|e| e, |()| 0)
    }

    /// Handle a `PTRACE_EVENT_EXEC` stop, group-stop, or ordinary ptrace
    /// signal stop, as reported by the raw wait `status`.
    pub fn handle_ptrace_event(
        &mut self,
        reviewer: &mut impl PathReviewer,
        pause_clock: bool,
        pid: Pid,
        status: i32,
    ) -> Result<(), &'static str> {
        let event = status >> 16;
        let sig = libc::WSTOPSIG(status);
        match event {
            libc::PTRACE_EVENT_EXEC => {
                let tid = match ptrace::getevent(pid) {
                    Ok(raw) => Pid::from_raw(i32::try_from(raw).unwrap_or_else(|_| pid.as_raw())),
                    Err(nix::errno::Errno::ESRCH) => return Ok(()),
                    Err(_) => return Err("identify remote exec"),
                };
                let ok = self
                    .images
                    .get(&tid)
                    .is_some_and(|pending| verify_image(pid, pending, reviewer));
                self.forget(tid);
                self.forget(pid);
                if !ok {
                    return ignore_esrch_nix(ptrace::kill(pid), "abort swapped remote exec");
                }
                if pause_clock {
                    disable_vdso_clock(pid)?;
                }
                // Detach immediately after exec verification so subsequent
                // group SIGSTOP/SIGCONT freezes never trap the running task in
                // ptrace.
                ignore_esrch_nix(ptrace::detach(pid, None), "release remote exec")
            }
            libc::PTRACE_EVENT_STOP if sig != libc::SIGTRAP => {
                ignore_esrch_io(ptrace_listen(pid.as_raw()), "remote group stop")
            }
            _ => {
                // Only a signal-delivery stop has a signal to pass on.
                let deliver = if event == 0 { sig } else { 0 };
                ignore_esrch_io(ptrace_cont(pid.as_raw(), deliver), "resume remote exec")
            }
        }
    }
}

fn ignore_esrch_io(res: std::io::Result<()>, msg: &'static str) -> Result<(), &'static str> {
    match res {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::ESRCH) => Ok(()),
        Err(_) => Err(msg),
    }
}

const fn ignore_esrch_nix(res: nix::Result<()>, msg: &'static str) -> Result<(), &'static str> {
    match res {
        Ok(()) | Err(nix::errno::Errno::ESRCH) => Ok(()),
        Err(_) => Err(msg),
    }
}

/// Clear `AT_SYSINFO_EHDR` in the new image's ELF auxiliary vector before the
/// dynamic loader runs so libc uses real `clock_gettime` syscalls (intercepted
/// by seccomp) instead of the vDSO.
fn disable_vdso_clock(pid: Pid) -> Result<(), &'static str> {
    const AT_NULL: u64 = 0;
    const AT_IGNORE: u64 = 1;
    const AT_SYSINFO_EHDR: u64 = 33;

    let mut ptr = match ptrace_get_stack_pointer(pid.as_raw()) {
        Ok(sp) => sp,
        Err(err) if err.raw_os_error() == Some(libc::ESRCH) => return Ok(()),
        Err(_) => return Err("read exec registers"),
    };
    let read_u64 = |addr: u64| mem::read_u64(pid.as_raw().cast_unsigned(), addr);
    let argc = read_u64(ptr)
        .filter(|&n| n <= u64::try_from(i32::MAX).unwrap_or(u64::MAX))
        .ok_or("read exec arguments")?;
    ptr = ptr.saturating_add(argc.saturating_add(2).saturating_mul(8));
    // Walk past envp NULL terminator to reach the auxiliary vector.
    while read_u64(ptr).ok_or("read exec environment")? != 0 {
        ptr = ptr.saturating_add(8);
    }
    ptr = ptr.saturating_add(8);
    for _ in 0..256 {
        match read_u64(ptr).ok_or("read auxiliary vector")? {
            AT_NULL => return Ok(()),
            AT_SYSINFO_EHDR => {
                return ignore_esrch_io(
                    ptrace_pokedata(pid.as_raw(), ptr, AT_IGNORE),
                    "select syscall clock",
                );
            }
            _ => ptr = ptr.saturating_add(16),
        }
    }
    Ok(())
}

fn readable_image(pin: BorrowedFd<'_>, reviewer: &mut impl PathReviewer) -> bool {
    let Ok(st) = fstat(pin) else {
        return false;
    };
    if ftype(&st) != SFlag::S_IFREG || (st.st_mode & 0o111) == 0 {
        return false;
    }
    if st.st_nlink == 0 && nix::fcntl::fcntl(pin, FcntlArg::F_GET_SEALS).is_ok() {
        return true;
    }
    if st.st_nlink > 1 && st.st_uid == getuid().as_raw() {
        return false;
    }
    with_pinned_path(pin, |path| {
        Ok(reviewer.approve_path(PathAccessKind::FileExecute, path))
    })
    .unwrap_or(false)
}

fn inspect_shebang(pin: BorrowedFd<'_>) -> Option<InlineBuf<256>> {
    // Opening anything else, such as a FIFO, could block the supervisor.
    if ftype(&fstat(pin).ok()?) != SFlag::S_IFREG {
        return None;
    }
    let mut head = [0_u8; 256];
    let link = proc_fd_link(pin);
    let n = fs::File::open(link.as_path()).ok()?.read(&mut head).ok()?;
    if n < 3 || &head[..2] != b"#!" {
        return None;
    }
    let line = std::str::from_utf8(head[2..n].split(|&b| b == b'\n').next()?).ok()?;
    let interp = line
        .trim_start_matches([' ', '\t'])
        .split([' ', '\t'])
        .next()?;
    (!interp.is_empty()).then(|| InlineBuf::from_slice(interp.as_bytes()))
}

/// Call `f` with `path` as task `pid` resolves it.
fn with_in_cwd<R>(pid: impl std::fmt::Display, path: &Path, f: impl FnOnce(&Path) -> R) -> R {
    if path.is_absolute() {
        return f(path);
    }
    let mut buf = StackBuf::<PATH_MAX>::new();
    if std::fmt::Write::write_fmt(&mut buf, format_args!("/proc/{pid}/cwd/")).is_ok()
        && buf.push_bytes(path.as_os_str().as_bytes())
    {
        return f(buf.as_path());
    }
    let fallback = PathBuf::from(format!("/proc/{pid}/cwd")).join(path);
    f(&fallback)
}

/// The kernel's limit on scripts interpreted by scripts.
const MAX_SHEBANG_DEPTH: usize = 5;

/// Where a `#!` chain ends: the binary the kernel runs, and how many scripts
/// lead to it.
struct Shebang {
    interp: InlineBuf<256>,
    depth: usize,
}

impl Shebang {
    fn interp_path(&self) -> &Path {
        Path::new(std::ffi::OsStr::from_bytes(self.interp.as_slice()))
    }
}

fn follow_shebangs(pid: u32, script: BorrowedFd<'_>) -> Option<Shebang> {
    let mut chain = None;
    let mut next = inspect_shebang(script);
    for depth in 1..=MAX_SHEBANG_DEPTH {
        let Some(interp) = next.take() else {
            break;
        };
        let interp_path = Path::new(std::ffi::OsStr::from_bytes(interp.as_slice()));
        next = with_in_cwd(pid, interp_path, |path| pin_fd_path(path, 0))
            .ok()
            .and_then(|pin| inspect_shebang(pin.as_fd()));
        chain = Some(Shebang { interp, depth });
    }
    chain
}

fn verify_shebang_cmdline(pid: Pid, requested: &libc::stat, depth: usize) -> bool {
    let Some(path) = StackBuf::<32>::try_fmt(format_args!("/proc/{pid}/cmdline")) else {
        return false;
    };
    let mut stack = [0_u8; 4096];
    let heap;
    let data: &[u8] = match read_small_file_into(path.as_path(), &mut stack) {
        Ok(Some(len)) => &stack[..len],
        Ok(None) => {
            let Ok(bytes) = fs::read(path.as_path()) else {
                return false;
            };
            heap = bytes;
            &heap
        }
        Err(_) => return false,
    };
    // Each script in the chain adds its path and at most one option.
    data.split(|&b| b == 0)
        .skip(1)
        .take(2 * depth)
        .filter_map(|b| std::str::from_utf8(b).ok().filter(|s| !s.is_empty()))
        .any(|arg| {
            let matches_stat = |candidate: &Path| {
                stat(candidate)
                    .is_ok_and(|st| st.st_ino == requested.st_ino && st.st_dev == requested.st_dev)
            };
            if let Some(fd_num) = arg.strip_prefix("/dev/fd/") {
                StackBuf::<32>::try_fmt(format_args!("/proc/{pid}/fd/{fd_num}"))
                    .is_some_and(|p| matches_stat(p.as_path()))
            } else {
                with_in_cwd(pid, Path::new(arg), matches_stat)
            }
        })
}

/// One line of `/proc/<pid>/maps`.
struct Mapping<'a> {
    dev: libc::dev_t,
    inode: u64,
    path: &'a str,
}

fn parse_mapping(line: &str) -> Option<Mapping<'_>> {
    // `address perms offset major:minor inode    path`
    let mut fields = line.splitn(6, ' ').skip(3);
    let (major, minor) = fields.next()?.split_once(':')?;
    Some(Mapping {
        dev: makedev(
            u64::from_str_radix(major, 16).ok()?,
            u64::from_str_radix(minor, 16).ok()?,
        ),
        inode: fields.next()?.parse().ok()?,
        path: fields.next().unwrap_or_default().trim_start(),
    })
}

/// Approve every file the kernel mapped for the new image besides the one
/// already approved through `pin`: the ELF loader and any shebang interpreter.
fn approve_mappings(
    pid: Pid,
    pin: BorrowedFd<'_>,
    requested: &libc::stat,
    reviewer: &mut impl PathReviewer,
) -> bool {
    let expected = with_pinned_path(pin, |path| {
        let mut buf = StackBuf::<PATH_MAX>::new();
        if buf.push_bytes(path.as_os_str().as_bytes()) {
            Ok(Some(buf))
        } else {
            Ok(None)
        }
    })
    .ok()
    .flatten();
    let Some(maps_path) = StackBuf::<32>::try_fmt(format_args!("/proc/{pid}/maps")) else {
        return false;
    };
    let Ok(mut file) = fs::File::open(maps_path.as_path()) else {
        return false;
    };
    let mut chunk = [0_u8; 4096];
    let mut line_stack = StackBuf::<4224>::new();
    let mut line_heap: Option<Vec<u8>> = None;
    let mut previous = StackBuf::<PATH_MAX>::new();
    let mut previous_heap: Option<String> = None;
    let mut mapped_any = false;
    let mut check_line = |raw_line: &[u8]| -> bool {
        let Ok(line) = std::str::from_utf8(raw_line) else {
            return false;
        };
        let Some(mapping) = parse_mapping(line) else {
            return false;
        };
        if mapping.inode == 0 {
            return true;
        }
        mapped_any = true;
        // A memfd has no path to compare: its device identifies it.
        if mapping.inode == requested.st_ino
            && requested.st_nlink == 0
            && mapping.dev == requested.st_dev
        {
            return true;
        }
        if !mapping.path.starts_with('/')
            || mapping.path.contains("\\012")
            || mapping.path.contains(" (deleted)")
        {
            return false;
        }
        let path = Path::new(mapping.path);
        let prev_matches = previous_heap.as_deref().map_or_else(
            || previous.as_bytes() == mapping.path.as_bytes(),
            |p| p == mapping.path,
        );
        if (mapping.inode == requested.st_ino
            && expected.as_ref().map(StackBuf::as_path) == Some(path))
            || prev_matches
        {
            return true;
        }
        let Ok(mapped) = pin_fd_path(path, 0) else {
            return false;
        };
        if !(fstat(mapped.as_fd()).is_ok_and(|st| st.st_ino == mapping.inode)
            && with_pinned_path(mapped.as_fd(), |pinned| Ok(pinned == path)).unwrap_or(false)
            && readable_image(mapped.as_fd(), reviewer))
        {
            return false;
        }
        previous.clear();
        if previous.push_str(mapping.path) {
            previous_heap = None;
        } else {
            previous_heap = Some(mapping.path.to_owned());
        }
        true
    };
    loop {
        let Ok(n) = file.read(&mut chunk) else {
            return false;
        };
        if n == 0 {
            let leftover = line_heap
                .as_deref()
                .unwrap_or_else(|| line_stack.as_bytes());
            if !leftover.is_empty() && !check_line(leftover) {
                return false;
            }
            break;
        }
        let mut slice = &chunk[..n];
        while let Some(pos) = slice.iter().position(|&b| b == b'\n') {
            let part = &slice[..pos];
            let ok = if let Some(ref mut heap) = line_heap {
                heap.extend_from_slice(part);
                let ok = check_line(heap.as_slice());
                heap.clear();
                line_heap = None;
                ok
            } else if line_stack.is_empty() {
                check_line(part)
            } else if line_stack.push_bytes(part) {
                let ok = check_line(line_stack.as_bytes());
                line_stack.clear();
                ok
            } else {
                let mut heap = Vec::with_capacity(line_stack.len() + part.len());
                heap.extend_from_slice(line_stack.as_bytes());
                heap.extend_from_slice(part);
                line_stack.clear();
                check_line(&heap)
            };
            if !ok {
                return false;
            }
            slice = &slice[pos + 1..];
        }
        if !slice.is_empty() {
            if let Some(ref mut heap) = line_heap {
                heap.extend_from_slice(slice);
            } else if !line_stack.push_bytes(slice) {
                let mut heap = Vec::with_capacity(line_stack.len() + slice.len());
                heap.extend_from_slice(line_stack.as_bytes());
                heap.extend_from_slice(slice);
                line_stack.clear();
                line_heap = Some(heap);
            }
        }
    }
    mapped_any
}

/// Whether the kernel runs the image `prepare_exec` reviewed, and everything it
/// mapped to run it is executable under policy.
fn verify_image(pid: Pid, pending: &PendingExec, reviewer: &mut impl PathReviewer) -> bool {
    let Some(exe_path) = StackBuf::<32>::try_fmt(format_args!("/proc/{pid}/exe")) else {
        return false;
    };
    let (Ok(requested), Ok(exe_pin)) = (
        fstat(pending.pin.as_fd()),
        pin_fd_path(exe_path.as_path(), 0),
    ) else {
        return false;
    };
    let Ok(running) = fstat(exe_pin.as_fd()) else {
        return false;
    };
    let runs = |st: &libc::stat| st.st_dev == running.st_dev && st.st_ino == running.st_ino;
    let expected_image = runs(&requested)
        || pending.shebang.as_ref().is_some_and(|shebang| {
            with_in_cwd(pid, shebang.interp_path(), |p| {
                stat(p).is_ok_and(|st| runs(&st))
            }) && verify_shebang_cmdline(pid, &requested, shebang.depth)
        });
    expected_image && approve_mappings(pid, pending.pin.as_fd(), &requested, reviewer)
}
