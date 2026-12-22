//! Classification of filesystem mutations (`rename`, `link`, `symlink`,
//! `unlink`, `truncate`, `mkdir`, `mknod`, ...).
//!
//! Pointer-bearing arguments and tracee descriptors are copied while
//! classifying the syscall; the broker then emulates the captured operation.
//!
//! A mutation of a directory entry is captured as an [`Entry`]: the parent is
//! pinned once, policy judges the parent's path joined with the final name, and
//! the operation runs relative to the same handle. A final symlink is the entry
//! itself. Operations on the object behind a name (`truncate`, a following
//! `linkat`) pin that object instead.

use std::{
    ffi::OsStr,
    io,
    os::{
        fd::{AsFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::{Path, PathBuf},
    sync::OnceLock,
};

use agent_sandbox_core::{FileAccess, policy::FilesystemCheck};
use agent_sandbox_syscall::policy::nr;
use agent_sandbox_sysutil::read_tracee_path;

use crate::{
    SeccompNotif, SyscallTarget, arg_u32,
    capture::{OpenHow, at_fdcwd_arg},
    errno_err, errno_target,
    pinning::{DirBase, Entry, Resolver, Start},
};

/// Captured operation semantics for a filesystem mutation. Pointer-bearing
/// arguments and tracee descriptors are copied while classifying the syscall.
#[derive(Debug)]
pub enum FilesystemMutation {
    /// Rename one entry to another.
    Rename {
        /// Source entry.
        old: Entry,
        /// Destination entry.
        new: Entry,
        /// `renameat2` flags.
        flags: u32,
    },
    /// Create a hard link to an entry, a symlink included.
    Link {
        /// Source entry.
        old: Entry,
        /// Destination entry.
        new: Entry,
        /// `linkat` flags, without `AT_SYMLINK_FOLLOW`.
        flags: u32,
    },
    /// Create a hard link to a pinned object: a followed source name or an
    /// `AT_EMPTY_PATH` descriptor.
    LinkFd {
        /// Source object pinned through authorization and execution.
        fd: OwnedFd,
        /// Destination entry.
        new: Entry,
    },
    /// Create a symbolic link.
    Symlink {
        /// Link target bytes.
        target: Vec<u8>,
        /// Link entry.
        link: Entry,
    },
    /// Remove a directory entry.
    Unlink {
        /// The entry.
        entry: Entry,
        /// `unlinkat` flags.
        flags: u32,
    },
    /// Truncate a named file.
    Truncate {
        /// `O_PATH` handle of the file the policy check named; the name is
        /// never looked up again.
        file: OwnedFd,
        /// Requested length.
        len: i64,
    },
    /// Truncate an open file description.
    Ftruncate {
        /// Duplicated tracee descriptor.
        fd: OwnedFd,
        /// Requested length.
        len: i64,
    },
    /// Create a directory.
    Mkdir {
        /// The new entry.
        entry: Entry,
        /// Requested mode.
        mode: u32,
    },
    /// Create a filesystem node (regular file, FIFO, socket, device).
    Mknod {
        /// The new entry.
        entry: Entry,
        /// Requested mode, including the file type bits.
        mode: u32,
        /// Device number for device nodes.
        device: u64,
    },
    /// Create a regular file and open it: an `O_CREAT` open of a missing name.
    Create {
        /// The new entry.
        entry: Entry,
        /// Flags and mode of the open.
        how: OpenHow,
        /// Whether the syscall is `openat2`, which rejects unknown bits.
        openat2: bool,
    },
}

impl FilesystemMutation {
    /// The entry the kernel refuses to create over an existing name, so the
    /// refusal can precede any prompt.
    #[must_use]
    pub const fn new_name(&self) -> Option<&Entry> {
        match self {
            Self::Rename { new, flags, .. } if *flags & libc::RENAME_NOREPLACE != 0 => Some(new),
            Self::Link { new, .. } | Self::LinkFd { new, .. } => Some(new),
            Self::Symlink { link, .. } => Some(link),
            Self::Mkdir { entry, .. } | Self::Mknod { entry, .. } => Some(entry),
            _ => None,
        }
    }
}

/// Filesystem mutation target from a sandboxed syscall.
#[derive(Debug)]
pub struct FilesystemTarget {
    /// Path/access pairs to check against policyd's filesystem policy.
    pub checks: Vec<FilesystemCheck>,
    /// Immutable syscall operation captured at classification time.
    pub operation: FilesystemMutation,
}

pub const fn target_with(
    checks: Vec<FilesystemCheck>,
    operation: FilesystemMutation,
) -> SyscallTarget {
    SyscallTarget::Filesystem(FilesystemTarget { checks, operation })
}

fn check(path: &Path, access: FileAccess) -> FilesystemCheck {
    FilesystemCheck {
        path: path.to_path_buf(),
        access,
    }
}

/// The checks of a mutation of `entries`. None when one of them is `.`, `..`
/// or `/`: the kernel refuses the whole operation.
fn entry_checks<const N: usize>(entries: [&Entry; N], access: FileAccess) -> Vec<FilesystemCheck> {
    if !entries.iter().all(|entry| entry.names_entry()) {
        return Vec::new();
    }
    entries.map(|entry| check(&entry.path, access)).into()
}

fn read_name(notif: &SeccompNotif, ptr: u64) -> io::Result<Vec<u8>> {
    let raw = read_tracee_path(notif.pid, ptr)?;
    if raw.is_empty() {
        return Err(errno_err(libc::ENOENT));
    }
    Ok(raw)
}

fn capture_entry(
    resolver: &Resolver,
    notif: &SeccompNotif,
    dirfd: u64,
    ptr: u64,
) -> io::Result<Entry> {
    let raw = read_name(notif, ptr)?;
    let start = Start::of_syscall(dirfd, &raw)?;
    resolver.entry(notif.pid, start, raw, 0)
}

/// Policy path for a pinned file: the resolved path its procfs link names.
fn pinned_check_path(resolver: &Resolver, fd: &OwnedFd) -> io::Result<PathBuf> {
    let path = resolver.fd_link(fd.as_fd())?;
    if !path.is_absolute() || path.as_os_str().as_encoded_bytes().ends_with(b" (deleted)") {
        return Ok(resolver.normalize_path(&path));
    }
    Ok(path)
}

/// `link` and `linkat`: `dirfds` and `names` are the source and the
/// destination arguments.
fn link_target(
    resolver: &Resolver,
    notif: &SeccompNotif,
    [old_dirfd, old_ptr]: [u64; 2],
    [new_dirfd, new_ptr]: [u64; 2],
    flags: u32,
) -> io::Result<SyscallTarget> {
    let follow = libc::AT_SYMLINK_FOLLOW.cast_unsigned();
    let empty_path = libc::AT_EMPTY_PATH.cast_unsigned();
    if flags & !(follow | empty_path) != 0 {
        return Err(errno_err(libc::EINVAL));
    }
    let raw = read_tracee_path(notif.pid, old_ptr)?;
    let source = if raw.is_empty() {
        if flags & empty_path == 0 {
            return Err(errno_err(libc::ENOENT));
        }
        Some(resolver.pin_dir(notif.pid, DirBase::from_arg(old_dirfd)?)?)
    } else if flags & follow != 0 {
        let start = Start::of_syscall(old_dirfd, &raw)?;
        Some(resolver.resolve(notif.pid, start, &raw, false)?.fd)
    } else {
        None
    };
    let Some(fd) = source else {
        let start = Start::of_syscall(old_dirfd, &raw)?;
        let old = resolver.entry(notif.pid, start, raw, 0)?;
        let new = capture_entry(resolver, notif, new_dirfd, new_ptr)?;
        return Ok(target_with(
            entry_checks([&old, &new], FileAccess::ReadWrite),
            FilesystemMutation::Link { old, new, flags },
        ));
    };
    // An `O_TMPFILE` object has no directory entry yet: the kernel names it
    // `#<inode> (deleted)` under its backing directory, which the path rules
    // of that directory cover.
    let source = resolver.fd_link(fd.as_fd())?;
    if !source.is_absolute() {
        return Err(errno_err(libc::EXDEV));
    }
    let new = capture_entry(resolver, notif, new_dirfd, new_ptr)?;
    let checks = if new.names_entry() {
        vec![
            FilesystemCheck {
                path: source,
                access: FileAccess::ReadWrite,
            },
            check(&new.path, FileAccess::ReadWrite),
        ]
    } else {
        Vec::new()
    };
    Ok(target_with(checks, FilesystemMutation::LinkFd { fd, new }))
}

fn symlink_target(
    resolver: &Resolver,
    notif: &SeccompNotif,
    target_ptr: u64,
    link_dirfd: u64,
    link_ptr: u64,
) -> io::Result<SyscallTarget> {
    let target = read_tracee_path(notif.pid, target_ptr)?;
    let link = capture_entry(resolver, notif, link_dirfd, link_ptr)?;
    // A relative target is read from the link's own directory.
    let checks = if link.names_entry() {
        let start = Start::Pinned(link.dir.as_fd());
        let target_path = match resolver.resolve(notif.pid, start, &target, false) {
            Ok(pinned) if pinned.link.is_absolute() => pinned.link,
            _ => {
                let name = Path::new(OsStr::from_bytes(&target));
                let parent = link.path.parent().unwrap_or(&link.path);
                resolver.normalize_path(&parent.join(name))
            }
        };
        vec![
            FilesystemCheck {
                path: target_path,
                access: FileAccess::Read,
            },
            check(&link.path, FileAccess::Write),
        ]
    } else {
        Vec::new()
    };
    Ok(target_with(checks, FilesystemMutation::Symlink {
        target,
        link,
    }))
}

fn is_anonymous_memory_file(fd: &OwnedFd) -> io::Result<bool> {
    use nix::sys::{
        memfd::{MFdFlags, memfd_create},
        stat::fstat,
        statfs::{HUGETLBFS_MAGIC, TMPFS_MAGIC, fstatfs},
    };
    // Slot zero is shmem; hugepage slots are indexed by the page-size exponent.
    static DEVICES: [OnceLock<libc::dev_t>; 64] = [const { OnceLock::new() }; 64];
    let stat = fstat(fd)?;
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG || stat.st_nlink != 0 {
        return Ok(false);
    }
    if DEVICES[0].get().is_some_and(|d| *d == stat.st_dev) {
        return Ok(true);
    }
    let fs = fstatfs(fd)?;
    let huge_shift = match fs.filesystem_type() {
        TMPFS_MAGIC => 0,
        HUGETLBFS_MAGIC => {
            let size = u64::try_from(fs.block_size()).map_err(|_| errno_err(libc::EINVAL))?;
            if !size.is_power_of_two() {
                return Err(errno_err(libc::EINVAL));
            }
            size.ilog2()
        }
        _ => return Ok(false),
    };
    let slot = &DEVICES[huge_shift as usize];
    let expected = if let Some(d) = slot.get() {
        *d
    } else {
        let mut flags = MFdFlags::MFD_CLOEXEC;
        if huge_shift != 0 {
            flags |= MFdFlags::MFD_HUGETLB
                | MFdFlags::from_bits_retain(huge_shift << libc::MFD_HUGE_SHIFT);
        }
        let d = fstat(&memfd_create(c"agent-sandbox-memory", flags)?)?.st_dev;
        let _ = slot.set(d);
        d
    };
    Ok(stat.st_dev == expected)
}

/// Classify a filesystem-mutation syscall; `None` for any other syscall.
pub fn target_from_filesystem_mutation(
    resolver: &Resolver,
    notif: &SeccompNotif,
) -> Option<SyscallTarget> {
    let a = notif.data.args;
    let cwd = at_fdcwd_arg();
    let nr = i64::from(notif.data.nr);
    let result = match nr {
        nr::RENAME | nr::RENAMEAT | nr::RENAMEAT2 => {
            let (old_dir, old_ptr, new_dir, new_ptr, raw_flags) = if nr == nr::RENAME {
                (cwd, a[0], cwd, a[1], 0)
            } else {
                (
                    a[0],
                    a[1],
                    a[2],
                    a[3],
                    if nr == nr::RENAMEAT { 0 } else { a[4] },
                )
            };
            (|| {
                let flags = arg_u32(raw_flags)?;
                let old = capture_entry(resolver, notif, old_dir, old_ptr)?;
                let new = capture_entry(resolver, notif, new_dir, new_ptr)?;
                Ok(target_with(
                    entry_checks([&old, &new], FileAccess::ReadWrite),
                    FilesystemMutation::Rename { old, new, flags },
                ))
            })()
        }
        nr::LINK => link_target(resolver, notif, [cwd, a[0]], [cwd, a[1]], 0),
        nr::LINKAT => arg_u32(a[4])
            .and_then(|flags| link_target(resolver, notif, [a[0], a[1]], [a[2], a[3]], flags)),
        nr::SYMLINK => symlink_target(resolver, notif, a[0], cwd, a[1]),
        nr::SYMLINKAT => symlink_target(resolver, notif, a[0], a[1], a[2]),
        nr::UNLINK | nr::UNLINKAT | nr::RMDIR => {
            let (dir, ptr, raw_flags) = match nr {
                nr::UNLINK => (cwd, a[0], 0),
                nr::RMDIR => (cwd, a[0], u64::from(libc::AT_REMOVEDIR.cast_unsigned())),
                _ => (a[0], a[1], a[2]),
            };
            (|| {
                let flags = arg_u32(raw_flags)?;
                let entry = capture_entry(resolver, notif, dir, ptr)?;
                Ok(target_with(
                    entry_checks([&entry], FileAccess::Write),
                    FilesystemMutation::Unlink { entry, flags },
                ))
            })()
        }
        nr::TRUNCATE => (|| {
            let len = i64::try_from(a[1]).map_err(|_| errno_err(libc::EOVERFLOW))?;
            let raw = read_name(notif, a[0])?;
            let start = Start::of_syscall(cwd, &raw)?;
            let file = resolver.resolve(notif.pid, start, &raw, false)?.fd;
            Ok(target_with(
                vec![FilesystemCheck {
                    path: pinned_check_path(resolver, &file)?,
                    access: FileAccess::Write,
                }],
                FilesystemMutation::Truncate { file, len },
            ))
        })(),
        nr::FTRUNCATE => (|| {
            let fd = agent_sandbox_sysutil::dup_tracee_fd(
                notif.pid,
                i32::try_from(a[0]).map_err(|_| errno_err(libc::EBADF))?,
            )?;
            let len = i64::try_from(a[1]).map_err(|_| errno_err(libc::EOVERFLOW))?;
            // Anonymous memory has no pathname authority; keep the duplicate so
            // an fd-table swap cannot redirect the unchecked operation.
            let checks = if is_anonymous_memory_file(&fd)? {
                Vec::new()
            } else {
                vec![FilesystemCheck {
                    path: pinned_check_path(resolver, &fd)?,
                    access: FileAccess::Write,
                }]
            };
            Ok(target_with(checks, FilesystemMutation::Ftruncate {
                fd,
                len,
            }))
        })(),
        nr::MKDIR | nr::MKDIRAT => {
            let (dir, ptr, raw_mode) = if nr == nr::MKDIR {
                (cwd, a[0], a[1])
            } else {
                (a[0], a[1], a[2])
            };
            (|| {
                let mode = arg_u32(raw_mode)?;
                let entry = capture_entry(resolver, notif, dir, ptr)?;
                Ok(target_with(
                    entry_checks([&entry], FileAccess::Write),
                    FilesystemMutation::Mkdir { entry, mode },
                ))
            })()
        }
        nr::MKNOD | nr::MKNODAT => {
            let (dir, ptr, mode, device) = if nr == nr::MKNOD {
                (cwd, a[0], u32::try_from(a[1]).unwrap_or(0), a[2])
            } else {
                (a[0], a[1], u32::try_from(a[2]).unwrap_or(0), a[3])
            };
            capture_entry(resolver, notif, dir, ptr).map(|entry| {
                target_with(
                    entry_checks([&entry], FileAccess::Write),
                    FilesystemMutation::Mknod {
                        entry,
                        mode,
                        device,
                    },
                )
            })
        }
        _ => return None,
    };
    Some(result.unwrap_or_else(|err: io::Error| errno_target(&err)))
}
