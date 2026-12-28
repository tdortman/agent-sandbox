//! Emulation of policy-allowed syscalls from their captured arguments.
//!
//! Classification read every decision-relevant tracee argument once (see the
//! library's `capture` module); emulation only consumes those captured values.
//! The one thing it still reads from the tracee is payload bytes, reached
//! through the `iovec` pointer of the captured `msghdr` or the `buf` register
//! of `sendto`, which no decision depends on.

use std::{
    cell::Cell,
    ffi::{CStr, CString, OsStr},
    io,
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
};

use agent_sandbox_syscall::policy::nr;
use agent_sandbox_syscall_broker::{
    AddfdFailure, Entry, FilesystemMutation, FilesystemTarget, OpenHow, PendingNotif, Resolver,
    ResourceCapture, ResourceTarget, SECCOMP_USER_NOTIF_FLAG_CONTINUE, SeccompNotif, UnixCapture,
    read_tracee_bytes,
};
use agent_sandbox_sysutil::{
    StackBuf, connect_raw, ftruncate, is_socket_connected, linkat, mkdirat, mknodat,
    read_tracee_bytes_into, renameat, sendmsg_raw, sendto_raw, socket_type, symlinkat, unlinkat,
};
use nix::{
    errno::Errno,
    fcntl::{AT_FDCWD, AtFlags, OFlag, ResolveFlag},
    sched::CloneFlags,
    sys::stat::{Mode, fstatat, umask},
};
use tracing::{debug, info, warn};

/// Largest payload the broker copies out of the tracee for one send.
const MAX_PAYLOAD: usize = 1024 * 1024;
/// Most `iovec` entries a `sendmsg` may carry through emulation.
const MAX_IOVECS: usize = 1024;
/// Size of one `struct iovec`.
const IOVEC_LEN: usize = 16;

/// How an emulated syscall completes.
#[derive(Debug)]
pub enum Completion {
    /// Run the syscall unmodified.
    Continue,
    /// Return this value to the tracee.
    Return(i64),
    /// Fail with this errno.
    Errno(i32),
    /// Install this broker descriptor as the syscall's result.
    InstallFd { fd: OwnedFd, cloexec: bool },
}

fn errno_of(err: &io::Error) -> i32 {
    err.raw_os_error().unwrap_or(libc::EACCES)
}

fn finish(pending: PendingNotif, result: io::Result<Completion>) -> io::Result<()> {
    let completion = match &result {
        Ok(completion) => completion,
        Err(err) => &Completion::Errno(errno_of(err)),
    };
    let sent = match completion {
        Completion::Continue => pending.send_response(0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE),
        Completion::Return(value) => pending.send_response(*value, 0, 0),
        Completion::Errno(errno) => pending.send_response(0, -*errno, 0),
        // `fd` closes on drop once the kernel has installed its copy.
        Completion::InstallFd { fd, cloexec } => {
            match pending.send_addfd(fd.as_raw_fd(), *cloexec) {
                Ok(()) => Ok(()),
                Err(AddfdFailure { error, pending }) => {
                    debug!(error = %error, "installing descriptor failed");
                    pending.send_response(0, -errno_of(&error), 0)
                }
            }
        }
    };
    super::log_notification_response(sent);
    result.map(|_| ())
}

/// Emulate a policy-allowed resource syscall without continuing it and answer
/// the notification.
///
/// # Errors
/// The emulation could not be planned; the notification is already answered
/// with the error's errno, so the error is only for logging.
pub fn resource(
    resolver: &Resolver,
    pending: PendingNotif,
    notif: &SeccompNotif,
    target: &ResourceTarget,
) -> io::Result<()> {
    finish(pending, plan_resource(resolver, notif, target))
}

/// Decide how a policy-allowed resource syscall completes.
pub fn plan_resource(
    resolver: &Resolver,
    notif: &SeccompNotif,
    target: &ResourceTarget,
) -> io::Result<Completion> {
    match &target.capture {
        ResourceCapture::Unix(unix) => plan_unix_socket(notif, unix),
        // Open the pinned device with broker privileges and install the fd so
        // the tracee never re-runs the open with live pointer arguments.
        ResourceCapture::Device(device) => Ok(match device.open(resolver, 0) {
            Ok(fd) => Completion::InstallFd {
                fd,
                cloexec: device.flags & libc::O_CLOEXEC != 0,
            },
            Err(err) => Completion::Errno(errno_of(&err)),
        }),
    }
}

/// Whether `sock` is a connected `SOCK_STREAM` / `SOCK_SEQPACKET` socket, whose
/// destination is fixed by the prior approved `connect`.
fn is_connected_stream(sock: &OwnedFd) -> bool {
    matches!(
        socket_type(sock.as_fd()),
        Some(libc::SOCK_STREAM | libc::SOCK_SEQPACKET)
    ) && is_socket_connected(sock.as_fd())
}

fn plan_unix_socket(notif: &SeccompNotif, unix: &UnixCapture) -> io::Result<Completion> {
    let sockfd = i32::try_from(notif.data.args[0]).unwrap_or(-1);
    if sockfd < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid sockfd in notification",
        ));
    }
    let dup = agent_sandbox_sysutil::dup_tracee_fd(notif.pid, sockfd)?;
    // An empty capture is a broker bug: deny rather than CONTINUE.
    if unix.addr.is_empty() {
        return Ok(Completion::Errno(libc::EACCES));
    }
    let completion = match i64::from(notif.data.nr) {
        nr::CONNECT => match connect_raw(&dup, unix.addr.as_bytes()) {
            Ok(()) => Completion::Return(0),
            Err(err) => Completion::Errno(errno_of(&err)),
        },
        nr::SENDTO => return plan_sendto(notif, &dup, unix),
        nr::SENDMSG => return plan_sendmsg(notif, &dup, unix),
        // Multi-message emulation is unsupported; CONTINUE is only safe on a
        // connected stream socket where the destination cannot be redirected.
        nr::SENDMMSG if is_connected_stream(&dup) => Completion::Continue,
        nr::SENDMMSG => {
            info!("sendmmsg on AF_UNIX denied: multi-message emulation not supported");
            Completion::Errno(libc::EACCES)
        }
        _ => Completion::Errno(libc::EACCES),
    };
    Ok(completion)
}

fn plan_sendto(notif: &SeccompNotif, dup: &OwnedFd, unix: &UnixCapture) -> io::Result<Completion> {
    let len = usize::try_from(notif.data.args[2]).unwrap_or(0);
    if len > MAX_PAYLOAD {
        return Ok(Completion::Errno(libc::E2BIG));
    }
    let flags = i32::try_from(notif.data.args[3]).unwrap_or(0);
    let mut stack = [0_u8; 4096];
    let sent = if len <= stack.len() {
        let filled = read_tracee_bytes_into(notif.pid, notif.data.args[1], &mut stack[..len])?;
        sendto_raw(dup, &stack[..filled], flags, unix.addr.as_bytes())
    } else {
        let payload = read_tracee_bytes(notif.pid, notif.data.args[1], len)?;
        sendto_raw(dup, &payload, flags, unix.addr.as_bytes())
    };
    Ok(match sent {
        Ok(sent) => Completion::Return(i64::try_from(sent).unwrap_or(0)),
        Err(err) => Completion::Errno(errno_of(&err)),
    })
}

fn plan_sendmsg(notif: &SeccompNotif, dup: &OwnedFd, unix: &UnixCapture) -> io::Result<Completion> {
    let flags = i32::try_from(notif.data.args[2]).unwrap_or(0);
    // The kernel ignores `msg_name` on a connected stream socket, covering
    // sendmsg with SCM_RIGHTS (D-Bus, Wayland fd passing).
    if is_connected_stream(dup) {
        return Ok(Completion::Continue);
    }
    let Some(msghdr) = unix.msghdr else {
        return Ok(Completion::Errno(libc::EACCES));
    };
    if msghdr.has_control() {
        info!("sendmsg with control data denied");
        return Ok(Completion::Errno(libc::EACCES));
    }
    let iov_count = usize::try_from(msghdr.iov_len)
        .unwrap_or(usize::MAX)
        .min(MAX_IOVECS);
    let mut stack_iovs = [0_u8; 16 * IOVEC_LEN];
    let heap_iovs;
    let vector_bytes = iov_count * IOVEC_LEN;
    let vector = if iov_count <= 16 {
        let filled =
            read_tracee_bytes_into(notif.pid, msghdr.iov, &mut stack_iovs[..vector_bytes])?;
        &stack_iovs[..filled]
    } else {
        heap_iovs = read_tracee_bytes(notif.pid, msghdr.iov, vector_bytes)?;
        heap_iovs.as_slice()
    };
    if vector.len() < vector_bytes {
        return Ok(Completion::Errno(libc::EINVAL));
    }
    let mut total: usize = 0;
    for iov in vector.as_chunks::<IOVEC_LEN>().0 {
        let len_bytes = &iov[IOVEC_LEN / 2..];
        let len = usize::try_from(u64::from_ne_bytes(
            len_bytes
                .try_into()
                .map_err(|_| io::ErrorKind::InvalidData)?,
        ))
        .unwrap_or(usize::MAX);
        total = total.saturating_add(len);
        if total > MAX_PAYLOAD {
            return Ok(Completion::Errno(libc::E2BIG));
        }
    }
    let mut stack_payload = [0_u8; 4096];
    let mut heap_payload;
    let payload: &mut [u8] = if total <= stack_payload.len() {
        &mut stack_payload[..total]
    } else {
        heap_payload = vec![0_u8; total];
        &mut heap_payload[..]
    };
    let mut written = 0_usize;
    for iov in vector.as_chunks::<IOVEC_LEN>().0 {
        let (base_bytes, len_bytes) = iov.split_at(IOVEC_LEN / 2);
        let base = u64::from_ne_bytes(
            base_bytes
                .try_into()
                .map_err(|_| io::ErrorKind::InvalidData)?,
        );
        let len = usize::try_from(u64::from_ne_bytes(
            len_bytes
                .try_into()
                .map_err(|_| io::ErrorKind::InvalidData)?,
        ))
        .unwrap_or(usize::MAX);
        if len == 0 {
            continue;
        }
        let filled = read_tracee_bytes_into(notif.pid, base, &mut payload[written..written + len])?;
        written += filled;
    }
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: written,
    };
    let msg = libc::msghdr {
        msg_name: unix
            .addr
            .as_bytes()
            .as_ptr()
            .cast::<libc::c_void>()
            .cast_mut(),
        msg_namelen: u32::try_from(unix.addr.len()).unwrap_or(u32::MAX),
        msg_iov: &raw mut iov,
        msg_iovlen: 1,
        msg_control: std::ptr::null_mut(),
        msg_controllen: 0,
        msg_flags: 0,
    };
    // SAFETY: `msg` is a broker-owned msghdr with valid iovecs and captured
    // sockaddr.
    #[allow(unsafe_code, reason = "raw seccomp notification iovec construction")]
    let sent = unsafe { sendmsg_raw(dup, &msg, flags) };
    Ok(match sent {
        Ok(sent) => Completion::Return(i64::try_from(sent).unwrap_or(0)),
        Err(err) => Completion::Errno(errno_of(&err)),
    })
}

/// Emulate a captured filesystem mutation and answer the notification.
///
/// # Errors
/// The mutation could not be set up; the notification is already answered
/// with the error's errno, so the error is only for logging.
pub fn filesystem_mutation(
    resolver: &Resolver,
    pending: PendingNotif,
    notif: &SeccompNotif,
    target: &FilesystemTarget,
) -> io::Result<()> {
    finish(pending, apply_mutation(resolver, notif, target))
}

fn apply_mutation(
    resolver: &Resolver,
    notif: &SeccompNotif,
    target: &FilesystemTarget,
) -> io::Result<Completion> {
    let result = match &target.operation {
        FilesystemMutation::Create {
            entry,
            how,
            openat2,
        } => return create(resolver, notif.pid, entry, *how, *openat2),
        FilesystemMutation::Rename { old, new, flags } => with_cstr(&old.name, |old_name| {
            with_cstr(&new.name, |new_name| {
                renameat(&old.dir, old_name, &new.dir, new_name, *flags)
            })
        })??,
        FilesystemMutation::Link { old, new, flags } => with_cstr(&old.name, |old_name| {
            with_cstr(&new.name, |new_name| {
                linkat(&old.dir, old_name, &new.dir, new_name, flags.cast_signed())
            })
        })??,
        FilesystemMutation::LinkFd { fd, new } => {
            resolver.with_self_fd(fd.as_fd(), |self_fd| {
                with_cstr(self_fd.as_os_str().as_encoded_bytes(), |old_name| {
                    with_cstr(&new.name, |new_name| {
                        linkat(
                            AT_FDCWD,
                            old_name,
                            &new.dir,
                            new_name,
                            libc::AT_SYMLINK_FOLLOW,
                        )
                    })
                })
            })??
        }
        FilesystemMutation::Symlink { target, link } => with_cstr(target, |target_name| {
            with_cstr(&link.name, |link_name| {
                symlinkat(target_name, &link.dir, link_name)
            })
        })??,
        FilesystemMutation::Unlink { entry, flags } => with_cstr(&entry.name, |name| {
            unlinkat(&entry.dir, name, flags.cast_signed())
        })?,
        FilesystemMutation::Truncate { file, len } => {
            // Reopen the pinned `O_PATH` handle through procfs so the name is
            // never looked up again. Mirrors `truncate(2)`: regular files only.
            match nix::sys::stat::fstat(file)?.st_mode & libc::S_IFMT {
                libc::S_IFREG => {}
                libc::S_IFDIR => return Err(io::Error::from_raw_os_error(libc::EISDIR)),
                _ => return Err(io::Error::from_raw_os_error(libc::EINVAL)),
            }
            let writer = resolver.with_self_fd(file.as_fd(), |path| {
                nix::fcntl::open(path, OFlag::O_WRONLY | OFlag::O_CLOEXEC, Mode::empty())
            })?;
            ftruncate(&writer, *len as libc::off_t)
        }
        FilesystemMutation::Ftruncate { fd, len } => ftruncate(fd, *len as libc::off_t),
        FilesystemMutation::Mkdir { entry, mode } => with_cstr(&entry.name, |name| {
            with_tracee_umask(resolver, notif.pid, || {
                mkdirat(&entry.dir, name, *mode as libc::mode_t)
            })
        })??,
        FilesystemMutation::Mknod {
            entry,
            mode,
            device,
        } => with_cstr(&entry.name, |name| {
            with_tracee_umask(resolver, notif.pid, || {
                mknodat(
                    &entry.dir,
                    name,
                    *mode as libc::mode_t,
                    *device as libc::dev_t,
                )
            })
        })??,
    };
    Ok(match result {
        Ok(()) => Completion::Return(0),
        Err(err) => {
            debug!(error = %err, operation = ?target.operation, pid = notif.pid, "filesystem mutation syscall failed");
            Completion::Errno(errno_of(&err))
        }
    })
}

fn with_cstr<R>(bytes: &[u8], f: impl FnOnce(&CStr) -> R) -> io::Result<R> {
    let mut stack = StackBuf::<256>::new();
    if stack.push_bytes(bytes)
        && let Some(cstr) = stack.to_cstr()
    {
        return Ok(f(cstr));
    }
    let owned = CString::new(bytes).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    Ok(f(&owned))
}

/// Run a creating call under the tracee's umask, so the kernel applies it, or
/// the parent's default ACL, as it would for the tracee.
fn with_tracee_umask<T>(
    resolver: &Resolver,
    pid: u32,
    create: impl FnOnce() -> T,
) -> io::Result<T> {
    thread_local! {
        static PRIVATE_UMASK: Cell<bool> = const { Cell::new(false) };
    }
    if !PRIVATE_UMASK.get() {
        // Threads share their umask until they unshare the filesystem context.
        nix::sched::unshare(CloneFlags::CLONE_FS)?;
        PRIVATE_UMASK.set(true);
    }
    umask(resolver.tracee_umask(pid)?);
    Ok(create())
}

/// Create and open the file of an `O_CREAT` open for the tracee.
fn create(
    resolver: &Resolver,
    pid: u32,
    entry: &Entry,
    how: OpenHow,
    openat2: bool,
) -> io::Result<Completion> {
    // `O_EXCL` opens nothing but the file this call creates.
    let flags =
        OFlag::from_bits_retain(how.flags) | OFlag::O_EXCL | OFlag::O_CLOEXEC | OFlag::O_NOCTTY;
    let name = OsStr::from_bytes(&entry.name);
    let opened = with_tracee_umask(resolver, pid, || {
        if openat2 {
            // `openat2` refuses the unknown bits `openat` ignores.
            let how = nix::fcntl::OpenHow::new()
                .flags(flags)
                .mode(Mode::from_bits_retain(how.mode))
                .resolve(ResolveFlag::from_bits_retain(how.resolve));
            nix::fcntl::openat2(&entry.dir, name, how)
        } else {
            nix::fcntl::openat(&entry.dir, name, flags, Mode::from_bits_truncate(how.mode))
        }
    })?;
    Ok(match opened {
        Ok(fd) => Completion::InstallFd {
            fd,
            cloexec: how.flags & libc::O_CLOEXEC != 0,
        },
        // The name appeared since classification: the kernel opens it.
        Err(Errno::EEXIST) if how.flags & libc::O_EXCL == 0 => Completion::Continue,
        Err(error) => {
            // The fanotify gate refuses with `EPERM` once the file exists.
            if error == Errno::EPERM {
                remove_refused(entry);
            }
            Completion::Errno(error as i32)
        }
    })
}

/// Remove the empty file of a creating open the fanotify gate refused.
fn remove_refused(entry: &Entry) {
    let empty = fstatat(&entry.dir, entry.component(), AtFlags::AT_SYMLINK_NOFOLLOW)
        .is_ok_and(|stat| stat.st_mode & libc::S_IFMT == libc::S_IFREG && stat.st_size == 0);
    if empty
        && let Err(error) =
            with_cstr(&entry.name, |name| unlinkat(&entry.dir, name, 0)).and_then(|res| res)
    {
        warn!(%error, path = %entry.as_path().display(), "removing a refused file failed");
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use agent_sandbox_syscall_broker::FilesystemChecks;
    use agent_sandbox_sysutil::InlineBuf;

    use super::*;

    fn entry_for(dir: &std::path::Path, name: &[u8]) -> Entry {
        let dir_fd = OwnedFd::from(fs::File::open(dir).unwrap());
        let path = dir.join(OsStr::from_bytes(name));
        Entry {
            dir: dir_fd,
            name: InlineBuf::from_slice(name),
            path: InlineBuf::from_slice(path.as_os_str().as_bytes()),
        }
    }

    fn unlink_target(dir: &std::path::Path, name: &[u8], flags: u32) -> FilesystemTarget {
        FilesystemTarget {
            checks: FilesystemChecks::Empty,
            operation: FilesystemMutation::Unlink {
                entry: entry_for(dir, name),
                flags,
            },
        }
    }

    #[test]
    fn mutation_kernel_errors_return_errno_completion() {
        let dir =
            std::env::temp_dir().join(format!("syscall-broker-unlink-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let resolver = Resolver::default();
        let notif = SeccompNotif {
            pid: std::process::id(),
            ..SeccompNotif::default()
        };

        let missing = apply_mutation(&resolver, &notif, &unlink_target(&dir, b"missing", 0));
        assert!(
            matches!(missing, Ok(Completion::Errno(libc::ENOENT))),
            "expected Ok(Completion::Errno(ENOENT)), got {missing:?}"
        );

        let missing_dir = apply_mutation(
            &resolver,
            &notif,
            &unlink_target(&dir, b"missing", libc::AT_REMOVEDIR.cast_unsigned()),
        );
        assert!(
            matches!(missing_dir, Ok(Completion::Errno(libc::ENOENT))),
            "expected Ok(Completion::Errno(ENOENT)) for AT_REMOVEDIR, got {missing_dir:?}"
        );

        let present_path = dir.join("present");
        fs::write(&present_path, b"data").unwrap();
        let removed = apply_mutation(&resolver, &notif, &unlink_target(&dir, b"present", 0));
        assert!(
            matches!(removed, Ok(Completion::Return(0))),
            "expected Ok(Completion::Return(0)), got {removed:?}"
        );
        assert!(!present_path.exists());

        let rename_target = FilesystemTarget {
            checks: FilesystemChecks::Empty,
            operation: FilesystemMutation::Rename {
                old: entry_for(&dir, b"missing_src"),
                new: entry_for(&dir, b"dst"),
                flags: 0,
            },
        };
        let renamed = apply_mutation(&resolver, &notif, &rename_target);
        assert!(
            matches!(renamed, Ok(Completion::Errno(libc::ENOENT))),
            "expected Ok(Completion::Errno(ENOENT)) for Rename, got {renamed:?}"
        );

        fs::create_dir(dir.join("existing_dir")).unwrap();
        let mkdir_target = FilesystemTarget {
            checks: FilesystemChecks::Empty,
            operation: FilesystemMutation::Mkdir {
                entry: entry_for(&dir, b"existing_dir"),
                mode: 0o755,
            },
        };
        let mkdir_res = apply_mutation(&resolver, &notif, &mkdir_target);
        assert!(
            matches!(mkdir_res, Ok(Completion::Errno(libc::EEXIST))),
            "expected Ok(Completion::Errno(EEXIST)) for Mkdir, got {mkdir_res:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
