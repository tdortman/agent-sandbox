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

use agent_sandbox_core::{FileAccess, InlineBuf, policy::FilesystemCheck};
use agent_sandbox_syscall::policy::nr;
use agent_sandbox_sysutil::{PATH_MAX, read_tracee_bytes_into, read_tracee_path_into_with};

use crate::{
    PathScratch, SeccompNotif, SyscallTarget, arg_u32,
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
        target: InlineBuf<256>,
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

/// Zero, one, or two filesystem checks stored inline without heap allocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilesystemChecks {
    /// No path checks required.
    Empty,
    /// Single path check.
    One([FilesystemCheck; 1]),
    /// Two path checks.
    Two([FilesystemCheck; 2]),
}

impl FilesystemChecks {
    /// Borrow the checks as a slice.
    #[must_use]
    pub const fn as_slice(&self) -> &[FilesystemCheck] {
        match self {
            Self::Empty => &[],
            Self::One(one) => one.as_slice(),
            Self::Two(two) => two.as_slice(),
        }
    }
}

impl std::ops::Deref for FilesystemChecks {
    type Target = [FilesystemCheck];

    fn deref(&self) -> &[FilesystemCheck] {
        self.as_slice()
    }
}

impl<'a> IntoIterator for &'a FilesystemChecks {
    type IntoIter = std::slice::Iter<'a, FilesystemCheck>;
    type Item = &'a FilesystemCheck;

    fn into_iter(self) -> Self::IntoIter {
        self.as_slice().iter()
    }
}

/// Filesystem mutation target from a sandboxed syscall.
#[derive(Debug)]
pub struct FilesystemTarget {
    /// Path/access pairs to check against policyd's filesystem policy.
    pub checks: FilesystemChecks,
    /// Immutable syscall operation captured at classification time.
    pub operation: FilesystemMutation,
}

pub const fn target_with(checks: FilesystemChecks, operation: FilesystemMutation) -> SyscallTarget {
    SyscallTarget::Filesystem(FilesystemTarget { checks, operation })
}

fn check(path: &Path, access: FileAccess) -> FilesystemCheck {
    FilesystemCheck {
        path: path.to_path_buf(),
        access,
    }
}

/// The check of a mutation of `entry`, or empty for `.`, `..` or `/`.
fn entry_check(entry: &Entry, access: FileAccess) -> FilesystemChecks {
    if !entry.names_entry() {
        return FilesystemChecks::Empty;
    }
    FilesystemChecks::One([check(entry.as_path(), access)])
}

/// The checks of a mutation of `first` and `second`, or empty when either is
/// `.`, `..` or `/`.
fn entry_pair_checks(first: &Entry, second: &Entry, access: FileAccess) -> FilesystemChecks {
    if !first.names_entry() || !second.names_entry() {
        return FilesystemChecks::Empty;
    }
    FilesystemChecks::Two([
        check(first.as_path(), access),
        check(second.as_path(), access),
    ])
}

fn read_tracee_path_into<'a>(
    notif: &SeccompNotif,
    ptr: u64,
    buf: &'a mut [u8; PATH_MAX],
) -> io::Result<&'a [u8]> {
    read_tracee_path_into_with(
        |addr, dst| read_tracee_bytes_into(notif.pid, addr, dst),
        ptr,
        buf,
    )
}

fn read_name_into<'a>(
    notif: &SeccompNotif,
    ptr: u64,
    buf: &'a mut [u8; PATH_MAX],
) -> io::Result<&'a [u8]> {
    let raw = read_tracee_path_into(notif, ptr, buf)?;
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
    scratch: &mut PathScratch,
) -> io::Result<Entry> {
    let raw = read_name_into(notif, ptr, &mut scratch.raw_a)?;
    let start = Start::of_syscall(dirfd, raw)?;
    resolver.entry_with_scratch(
        notif.pid,
        start,
        raw,
        0,
        &mut scratch.link_buf,
        &mut scratch.proc_buf,
        &mut scratch.walk_a,
        &mut scratch.walk_b,
    )
}

/// Policy path for a pinned file: the resolved path its procfs link names.
fn pinned_check_path(
    resolver: &Resolver,
    fd: &OwnedFd,
    link_buf: &mut [u8; PATH_MAX],
) -> io::Result<PathBuf> {
    resolver.with_fd_link(fd.as_fd(), link_buf, |path| {
        if !path.is_absolute() || path.as_os_str().as_encoded_bytes().ends_with(b" (deleted)") {
            resolver.normalize_path(path)
        } else {
            path.to_path_buf()
        }
    })
}

/// `link` and `linkat`: `dirfds` and `names` are the source and the
/// destination arguments.
fn link_target(
    resolver: &Resolver,
    notif: &SeccompNotif,
    [old_dirfd, old_ptr]: [u64; 2],
    [new_dirfd, new_ptr]: [u64; 2],
    flags: u32,
    scratch: &mut PathScratch,
) -> io::Result<SyscallTarget> {
    let follow = libc::AT_SYMLINK_FOLLOW.cast_unsigned();
    let empty_path = libc::AT_EMPTY_PATH.cast_unsigned();
    if flags & !(follow | empty_path) != 0 {
        return Err(errno_err(libc::EINVAL));
    }
    let raw = read_tracee_path_into(notif, old_ptr, &mut scratch.raw_a)?;
    let source = if raw.is_empty() {
        if flags & empty_path == 0 {
            return Err(errno_err(libc::ENOENT));
        }
        Some(resolver.pin_dir(notif.pid, DirBase::from_arg(old_dirfd)?)?)
    } else if flags & follow != 0 {
        let start = Start::of_syscall(old_dirfd, raw)?;
        Some(
            resolver
                .resolve_with_scratch(
                    notif.pid,
                    start,
                    raw,
                    false,
                    &mut scratch.link_buf,
                    &mut scratch.proc_buf,
                    &mut scratch.walk_a,
                    &mut scratch.walk_b,
                )?
                .fd,
        )
    } else {
        None
    };
    let Some(fd) = source else {
        let start = Start::of_syscall(old_dirfd, raw)?;
        let old = resolver.entry_with_scratch(
            notif.pid,
            start,
            raw,
            0,
            &mut scratch.link_buf,
            &mut scratch.proc_buf,
            &mut scratch.walk_a,
            &mut scratch.walk_b,
        )?;
        let new = capture_entry(resolver, notif, new_dirfd, new_ptr, scratch)?;
        return Ok(target_with(
            entry_pair_checks(&old, &new, FileAccess::ReadWrite),
            FilesystemMutation::Link { old, new, flags },
        ));
    };
    // An `O_TMPFILE` object has no directory entry yet: the kernel names it
    // `#<inode> (deleted)` under its backing directory, which the path rules
    // of that directory cover.
    let source = resolver.with_fd_link(fd.as_fd(), &mut scratch.link_buf, |path| {
        if path.is_absolute() {
            Ok(path.to_path_buf())
        } else {
            Err(errno_err(libc::EXDEV))
        }
    })??;
    let new = capture_entry(resolver, notif, new_dirfd, new_ptr, scratch)?;
    let checks = if new.names_entry() {
        FilesystemChecks::Two([
            FilesystemCheck {
                path: source,
                access: FileAccess::ReadWrite,
            },
            check(new.as_path(), FileAccess::ReadWrite),
        ])
    } else {
        FilesystemChecks::Empty
    };
    Ok(target_with(checks, FilesystemMutation::LinkFd { fd, new }))
}

fn symlink_target(
    resolver: &Resolver,
    notif: &SeccompNotif,
    target_ptr: u64,
    link_dirfd: u64,
    link_ptr: u64,
    scratch: &mut PathScratch,
) -> io::Result<SyscallTarget> {
    let raw = read_tracee_path_into(notif, target_ptr, &mut scratch.raw_a)?;
    let target = InlineBuf::<256>::from_slice(raw);
    let link = capture_entry(resolver, notif, link_dirfd, link_ptr, scratch)?;
    // A relative target is read from the link's own directory.
    let checks = if link.names_entry() {
        let start = Start::Pinned(link.dir.as_fd());
        let target_path = match resolver.resolve_with_scratch(
            notif.pid,
            start,
            &target,
            false,
            &mut scratch.link_buf,
            &mut scratch.proc_buf,
            &mut scratch.walk_a,
            &mut scratch.walk_b,
        ) {
            Ok(pinned) if pinned.link_path().is_absolute() => pinned.link_path().to_path_buf(),
            _ => {
                let name = Path::new(OsStr::from_bytes(&target));
                let link_path = link.as_path();
                let parent = link_path.parent().unwrap_or(link_path);
                resolver.normalize_path(&parent.join(name))
            }
        };
        FilesystemChecks::Two([
            FilesystemCheck {
                path: target_path,
                access: FileAccess::Read,
            },
            check(link.as_path(), FileAccess::Write),
        ])
    } else {
        FilesystemChecks::Empty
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
    scratch: &mut PathScratch,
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
                let old = capture_entry(resolver, notif, old_dir, old_ptr, scratch)?;
                let new = capture_entry(resolver, notif, new_dir, new_ptr, scratch)?;
                Ok(target_with(
                    entry_pair_checks(&old, &new, FileAccess::ReadWrite),
                    FilesystemMutation::Rename { old, new, flags },
                ))
            })()
        }
        nr::LINK => link_target(resolver, notif, [cwd, a[0]], [cwd, a[1]], 0, scratch),
        nr::LINKAT => arg_u32(a[4]).and_then(|flags| {
            link_target(resolver, notif, [a[0], a[1]], [a[2], a[3]], flags, scratch)
        }),
        nr::SYMLINK => symlink_target(resolver, notif, a[0], cwd, a[1], scratch),
        nr::SYMLINKAT => symlink_target(resolver, notif, a[0], a[1], a[2], scratch),
        nr::UNLINK | nr::UNLINKAT | nr::RMDIR => {
            let (dir, ptr, raw_flags) = match nr {
                nr::UNLINK => (cwd, a[0], 0),
                nr::RMDIR => (cwd, a[0], u64::from(libc::AT_REMOVEDIR.cast_unsigned())),
                _ => (a[0], a[1], a[2]),
            };
            (|| {
                let flags = arg_u32(raw_flags)?;
                let entry = capture_entry(resolver, notif, dir, ptr, scratch)?;
                Ok(target_with(
                    entry_check(&entry, FileAccess::Write),
                    FilesystemMutation::Unlink { entry, flags },
                ))
            })()
        }
        nr::TRUNCATE => (|| {
            let len = i64::try_from(a[1]).map_err(|_| errno_err(libc::EOVERFLOW))?;
            let raw = read_name_into(notif, a[0], &mut scratch.raw_a)?;
            let start = Start::of_syscall(cwd, raw)?;
            let file = resolver
                .resolve_with_scratch(
                    notif.pid,
                    start,
                    raw,
                    false,
                    &mut scratch.link_buf,
                    &mut scratch.proc_buf,
                    &mut scratch.walk_a,
                    &mut scratch.walk_b,
                )?
                .fd;
            Ok(target_with(
                FilesystemChecks::One([FilesystemCheck {
                    path: pinned_check_path(resolver, &file, &mut scratch.link_buf)?,
                    access: FileAccess::Write,
                }]),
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
                FilesystemChecks::Empty
            } else {
                FilesystemChecks::One([FilesystemCheck {
                    path: pinned_check_path(resolver, &fd, &mut scratch.link_buf)?,
                    access: FileAccess::Write,
                }])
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
                let entry = capture_entry(resolver, notif, dir, ptr, scratch)?;
                Ok(target_with(
                    entry_check(&entry, FileAccess::Write),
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
            capture_entry(resolver, notif, dir, ptr, scratch).map(|entry| {
                target_with(
                    entry_check(&entry, FileAccess::Write),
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
