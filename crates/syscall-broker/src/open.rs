//! Classification of `open`, `openat`, `openat2` and `creat` against the
//! device gate and file creation, and reopening of terminals the tracee already
//! holds.
//!
//! Existing regular files and directories continue unmodified: fanotify gates
//! them, and emulating every open would proxy all file I/O through the broker.
//! Device nodes are emulated, on the inode pinned while classifying, so the
//! approved object is the one the emulated open reaches. So is an `O_CREAT`
//! open of a missing name, which the filesystem gate judges before anything
//! exists.

use std::{
    io,
    os::{
        fd::{AsFd, OwnedFd},
        unix::{
            ffi::{OsStrExt, OsStringExt},
            fs::{FileTypeExt, MetadataExt},
        },
    },
    path::Path,
};

use agent_sandbox_core::{
    DeviceAccess, InlineBuf, ResourceAccess, open_flags_to_file_access, policy::FilesystemCheck,
};
use agent_sandbox_syscall::{floor::FileCreation, policy::nr};
use agent_sandbox_sysutil::readlinkat_into;
use nix::{errno::Errno, fcntl::AtFlags};

use crate::{
    DeviceCapture, PathScratch, ResourceCapture, ResourceTarget, SeccompNotif, SyscallTarget,
    capture::{OPEN_HOW_SIZE, OpenArgs, OpenCapture, OpenHow},
    filesystem::{FilesystemChecks, FilesystemMutation, target_with},
    pinning::{DirBase, Entry, MAX_LINKS, PinScope, RESOLVE_IN_ROOT, Resolver, Start, is_procfs},
};

/// The ungated devices the jail bind-mounts into its `/dev` tmpfs. A mount
/// point cannot be unlinked, renamed or replaced from inside the jail, so the
/// name always reaches the same ungated node. `/dev/ptmx` is left out: the jail
/// does not mount it, so a tracee can create that name itself and point it at
/// a gated device.
const MOUNTED_UNGATED_DEVICES: &[&str] = &[
    "/dev/null",
    "/dev/zero",
    "/dev/urandom",
    "/dev/random",
    "/dev/full",
    "/dev/tty",
    "/dev/pts/ptmx",
];

/// Classify an open: a device node goes to the resource gate, and an
/// `O_CREAT` open of a missing name to the filesystem gate.
///
/// Other opens of regular files, directories and bypass devices return `None`
/// and continue unmodified: their access is covered by fanotify/fsmon. If the
/// tracee arguments cannot be read, or `stat` is inconclusive on a non-`/dev`
/// path, the open is allowed to continue so fanotify can gate it; the Landlock
/// floor keeps a continued open from creating a file. A pathname with no
/// terminator within `PATH_MAX` is `ENAMETOOLONG`, as the kernel reports.
pub fn target_from_open(
    resolver: &Resolver,
    notif: &SeccompNotif,
    creation: FileCreation,
    scratch: &mut PathScratch,
) -> Option<SyscallTarget> {
    let args = OpenArgs::from_notification(notif)?;
    if args.proves_not_a_device() {
        return None;
    }
    let openat2 = i64::from(notif.data.nr) == nr::OPENAT2;
    // The kernel rejects, or extends the meaning of, any other `open_how` size.
    if openat2 && usize::try_from(notif.data.args[3]) != Ok(OPEN_HOW_SIZE) {
        return None;
    }
    match args.capture(notif.pid) {
        Ok(Some(capture)) => {
            classify_open_with_scratch(resolver, notif.pid, &capture, openat2, creation, scratch)
        }
        Err(err) if err.raw_os_error() == Some(libc::ENAMETOOLONG) => {
            Some(SyscallTarget::Errno(libc::ENAMETOOLONG))
        }
        Ok(None) | Err(_) => None,
    }
}

/// How an `O_CREAT` open proceeds.
#[allow(
    clippy::large_enum_variant,
    reason = "short-lived stack return value; boxing would heap-allocate on every creating open"
)]
enum CreatingOpen {
    /// The classification is final; `None` continues the syscall.
    Settled(Option<SyscallTarget>),
    /// The name is a device node, or a link whose object only the resource
    /// gate's lookup reaches: the device classification decides.
    Device,
}

/// Classify an open that may create its final component.
///
/// The Landlock floor refuses file creation by the tracee's own syscalls, so a
/// missing name is judged here and created by the broker. A name that exists is
/// left to the kernel, which cannot create anything should it vanish before the
/// continued open runs.
fn classify_creating_open(
    resolver: &Resolver,
    pid: u32,
    capture: &OpenCapture,
    openat2: bool,
    scratch: &mut PathScratch,
) -> io::Result<CreatingOpen> {
    let how = capture.how;
    if capture.path.is_empty() {
        return Ok(CreatingOpen::Settled(None));
    }
    let start = if how.resolve & RESOLVE_IN_ROOT == 0 {
        Start::of_syscall(capture.dirfd, &capture.path)?
    } else {
        Start::Tracee(DirBase::from_arg(capture.dirfd)?)
    };
    let mut entry = resolver.entry_with_scratch(
        pid,
        start,
        &capture.path,
        how.resolve,
        &mut scratch.link_buf,
        &mut scratch.proc_buf,
        &mut scratch.walk_a,
        &mut scratch.walk_b,
    )?;
    for _ in 0..=MAX_LINKS {
        // The kernel answers `EISDIR` for `.`, `..` and a trailing slash.
        if !entry.names_entry() || entry.name.ends_with(b"/") {
            break;
        }
        let found =
            nix::sys::stat::fstatat(&entry.dir, entry.component(), AtFlags::AT_SYMLINK_NOFOLLOW);
        let mode = match found {
            Ok(stat) => stat.st_mode,
            Err(Errno::ENOENT) => {
                let target = create_target(entry, how, openat2);
                return Ok(CreatingOpen::Settled(Some(target)));
            }
            Err(error) => return Err(error.into()),
        };
        if how.flags & libc::O_EXCL != 0 {
            let exists = SyscallTarget::Errno(libc::EEXIST);
            return Ok(CreatingOpen::Settled(Some(exists)));
        }
        match mode & libc::S_IFMT {
            libc::S_IFLNK if how.flags & libc::O_NOFOLLOW == 0 => {
                // A procfs link names an object that exists, which may be the
                // device behind `/dev/stderr`. shortcut: an `openat2` with
                // `RESOLVE_*` flags never creates through a dangling final
                // symlink; follow it under those flags if a program needs that.
                if how.resolve != 0 || is_procfs(&entry.dir)? {
                    return Ok(CreatingOpen::Device);
                }
                let next = if let Some(len) = readlinkat_into(
                    entry.dir.as_fd(),
                    Path::new(entry.component()),
                    &mut scratch.raw_a,
                )? {
                    resolver.entry_with_scratch(
                        pid,
                        Start::Pinned(entry.dir.as_fd()),
                        &scratch.raw_a[..len],
                        0,
                        &mut scratch.link_buf,
                        &mut scratch.proc_buf,
                        &mut scratch.walk_a,
                        &mut scratch.walk_b,
                    )?
                } else {
                    let target = nix::fcntl::readlinkat(&entry.dir, entry.component())?.into_vec();
                    resolver.entry_with_scratch(
                        pid,
                        Start::Pinned(entry.dir.as_fd()),
                        &target,
                        0,
                        &mut scratch.link_buf,
                        &mut scratch.proc_buf,
                        &mut scratch.walk_a,
                        &mut scratch.walk_b,
                    )?
                };
                entry = next;
            }
            libc::S_IFCHR | libc::S_IFBLK => return Ok(CreatingOpen::Device),
            _ => break,
        }
    }
    Ok(CreatingOpen::Settled(None))
}

fn create_target(entry: Entry, how: OpenHow, openat2: bool) -> SyscallTarget {
    let check = FilesystemCheck {
        path: entry.as_path().to_path_buf(),
        access: open_flags_to_file_access(how.flags),
    };
    let operation = FilesystemMutation::Create {
        entry,
        how,
        openat2,
    };
    target_with(FilesystemChecks::One([check]), operation)
}

fn classify_open_with_scratch(
    resolver: &Resolver,
    pid: u32,
    capture: &OpenCapture,
    openat2: bool,
    creation: FileCreation,
    scratch: &mut PathScratch,
) -> Option<SyscallTarget> {
    let how = capture.how;
    let in_root = how.resolve & RESOLVE_IN_ROOT != 0;
    // `RESOLVE_IN_ROOT` re-roots an absolute name under `dirfd`, where the
    // name is not the mounted node.
    if !in_root
        && MOUNTED_UNGATED_DEVICES
            .iter()
            .any(|entry| capture.path.as_slice() == entry.as_bytes())
    {
        return None;
    }
    if creation == FileCreation::Broker
        && how.flags & libc::O_CREAT != 0
        && how.flags & (libc::O_PATH | libc::O_DIRECTORY) == 0
    {
        match classify_creating_open(resolver, pid, capture, openat2, scratch) {
            Ok(CreatingOpen::Device) => {}
            Ok(CreatingOpen::Settled(target)) => return target,
            // A lookup that fails here fails the kernel's open too.
            Err(_) => return None,
        }
    }
    // A non-UTF-8 name cannot be policy-keyed; fanotify gates it.
    let name = Path::new(std::str::from_utf8(&capture.path).ok()?);
    // The kernel ignores `dirfd` for an absolute name, so a bogus one only
    // matters when the name is relative or scoped under it.
    let base = match DirBase::from_arg(capture.dirfd) {
        Ok(base) => base,
        Err(_) if name.is_absolute() && !in_root => DirBase::Cwd,
        Err(_) => return None,
    };
    // stat follows aliases, so definite non-devices (including ENOENT/ENOTDIR)
    // need no pin.
    match resolver
        .with_lookup(
            pid,
            base,
            name,
            in_root,
            &mut scratch.link_buf,
            &mut scratch.proc_buf,
            |path| std::fs::metadata(path),
        )
        .ok()?
    {
        Ok(meta) if !meta.file_type().is_block_device() && !meta.file_type().is_char_device() => {
            return None;
        }
        Err(err) if matches!(err.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => {
            return None;
        }
        _ => {}
    }
    let pinned = resolver
        .pin_name(pid, base, name, PinScope {
            nofollow: how.flags & libc::O_NOFOLLOW != 0,
            resolve: how.resolve,
        })
        .ok()?;
    let path = resolver.with_fd_path(pinned.as_fd(), |resolved| {
        let resolved = resolved?;
        if !resolved.starts_with("/dev")
            || agent_sandbox_syscall::floor::UNGATED_DEVICES
                .iter()
                .any(|entry| resolved == Path::new(entry))
        {
            return None;
        }
        Some(InlineBuf::<256>::from_slice(
            resolved.as_os_str().as_bytes(),
        ))
    })?;
    let file_type = nix::sys::stat::fstat(&pinned).ok()?.st_mode & libc::S_IFMT;
    if file_type != libc::S_IFCHR && file_type != libc::S_IFBLK {
        return None;
    }
    let access = match how.flags & libc::O_ACCMODE {
        libc::O_WRONLY => DeviceAccess::Write,
        libc::O_RDWR => DeviceAccess::ReadWrite,
        _ => DeviceAccess::Read,
    };
    Some(SyscallTarget::Resource(ResourceTarget {
        path,
        access: ResourceAccess::Device(access),
        capture: ResourceCapture::Device(DeviceCapture {
            pinned,
            flags: how.flags,
            mode: how.mode,
        }),
    }))
}

impl DeviceCapture {
    /// Open the pinned device with the flags the tracee requested plus
    /// `extra_flags`.
    ///
    /// The handle is reopened through procfs, so the open reaches the pinned
    /// inode and never looks the name up again. `O_NOFOLLOW` applied when the
    /// handle was pinned and would fail on the procfs link, so it is dropped.
    ///
    /// # Errors
    /// Returns the `open` error.
    pub fn open(&self, resolver: &Resolver, extra_flags: i32) -> io::Result<OwnedFd> {
        let flags = (self.flags | extra_flags) & !libc::O_NOFOLLOW;
        resolver
            .with_self_fd(self.pinned.as_fd(), |path| {
                nix::fcntl::open(
                    path,
                    nix::fcntl::OFlag::from_bits_truncate(flags),
                    nix::sys::stat::Mode::from_bits_truncate(self.mode),
                )
            })
            .map_err(io::Error::from)
    }
}

/// Inode identity of an open file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    dev: u64,
    ino: u64,
}

impl FileIdentity {
    fn from_meta(meta: &std::fs::Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }
}

/// Open a pty terminal (`/dev/pts/N`) the tracee already holds, without a
/// policy decision.
///
/// The tracee holds it when it has the terminal open (a sandbox reopening its
/// inherited terminal by path, as libuv does for every TTY stdio) or the pty's
/// controller from `/dev/ptmx` (`openpty` falling back to the terminal path,
/// or Go `creack/pty`). Reopening a terminal the process can already read and
/// write grants nothing new. Every other pty stays policy-gated, so a sandbox
/// cannot read or inject into another terminal's session.
///
/// Both cases match by inode against the pinned terminal, so a pty number
/// recycled in between, or one from another devpts instance, is refused. A
/// held controller yields its own terminal through `TIOCGPTPEER`.
#[must_use]
pub fn reopen_held_terminal(
    resolver: &Resolver,
    pid: u32,
    path: &Path,
    device: &DeviceCapture,
) -> Option<OwnedFd> {
    let index = path
        .strip_prefix("/dev/pts")
        .ok()?
        .to_str()?
        .parse::<u32>()
        .ok()?;
    let st = nix::sys::stat::fstat(&device.pinned).ok()?;
    let wanted = FileIdentity {
        dev: st.st_dev,
        ino: st.st_ino,
    };
    let opened = resolver.tracee_fds(pid).ok()?.find_map(|held| {
        if held.link == path {
            let meta = resolver.tracee_fd_metadata(pid, held.fd).ok()?;
            (FileIdentity::from_meta(&meta) == wanted).then(|| {
                device
                    .open(resolver, libc::O_NOCTTY)
                    .ok()
                    .map(std::fs::File::from)
            })?
        } else if held.link == Path::new("/dev/ptmx") || held.link == Path::new("/dev/pts/ptmx") {
            // Checking the index first keeps TIOCGPTPEER off unrelated
            // controllers, whose terminals would see an extra open and close.
            let held_index = resolver.tracee_tty_index(pid, held.fd).ok()??;
            if held_index != index {
                return None;
            }
            let controller = agent_sandbox_sysutil::dup_tracee_fd(pid, held.fd).ok()?;
            let peer_flags = (device.flags | libc::O_NOCTTY)
                & (libc::O_ACCMODE | libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_CLOEXEC);
            let peer = rustix::pty::ioctl_tiocgptpeer(
                &controller,
                rustix::pty::OpenptFlags::from_bits_retain(peer_flags.cast_unsigned()),
            )
            .ok()?;
            let peer = std::fs::File::from(peer);
            (FileIdentity::from_meta(&peer.metadata().ok()?) == wanted).then_some(peer)
        } else {
            None
        }
    })?;
    Some(opened.into())
}
