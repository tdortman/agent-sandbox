//! Pinned handles for tracee-relative names.
//!
//! Every procfs path the broker builds and every lookup of a name the tracee
//! passed goes through [`Resolver`]: `(pid, dirfd | cwd | fd)` becomes a pinned
//! `O_PATH` handle plus the path that names it. Authorization and emulation
//! both use the handle, so a path swapped after classification cannot redirect
//! an approval.

use std::{
    borrow::Cow,
    ffi::OsStr,
    io,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
        unix::ffi::{OsStrExt, OsStringExt},
    },
    path::{Path, PathBuf},
};

use nix::{
    fcntl::{AT_FDCWD, OFlag, OpenHow, ResolveFlag},
    sys::{
        stat::{Mode, SFlag, fstat},
        statfs::{PROC_SUPER_MAGIC, fstatfs},
    },
};

use crate::{capture::syscall_i32_arg, errno_err};

/// `RESOLVE_IN_ROOT`: the starting directory is also the root of the lookup.
pub const RESOLVE_IN_ROOT: u64 = 0x10;

/// Symlinks one lookup follows before the kernel reports `ELOOP`.
pub const MAX_LINKS: u32 = 40;

/// Where a tracee-relative name starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirBase {
    /// The tracee's working directory (`AT_FDCWD`).
    Cwd,
    /// A directory descriptor in the tracee's table.
    Fd(i32),
}

impl DirBase {
    /// Decode a `dirfd` syscall argument from its low 32 bits.
    ///
    /// # Errors
    /// `EBADF` for a negative descriptor other than `AT_FDCWD`.
    pub fn from_arg(dirfd: u64) -> io::Result<Self> {
        match syscall_i32_arg(dirfd) {
            libc::AT_FDCWD => Ok(Self::Cwd),
            fd if fd < 0 => Err(errno_err(libc::EBADF)),
            fd => Ok(Self::Fd(fd)),
        }
    }
}

/// How a pinned lookup follows the final component and its parents.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PinScope {
    /// The open asked for `O_NOFOLLOW`: a final symlink is pinned itself.
    pub nofollow: bool,
    /// `RESOLVE_*` flags from `open_how`; zero for plain lookups.
    pub resolve: u64,
}

/// Where a relative name starts; absolute names start at the tracee's root.
#[derive(Debug, Clone, Copy)]
pub enum Start<'a> {
    /// A directory the tracee names.
    Tracee(DirBase),
    /// A directory the broker already pinned.
    Pinned(BorrowedFd<'a>),
}

impl Start<'_> {
    /// Where `name` starts for a syscall that passed it with `dirfd`. The
    /// kernel ignores `dirfd` for an absolute name, so a bogus one only fails
    /// a relative name.
    ///
    /// # Errors
    /// `EBADF` for a relative name under a negative descriptor.
    pub fn of_syscall(dirfd: u64, name: &[u8]) -> io::Result<Self> {
        if name.starts_with(b"/") {
            return Ok(Self::Tracee(DirBase::Cwd));
        }
        DirBase::from_arg(dirfd).map(Self::Tracee)
    }
}

/// A tracee object pinned together with the target of its procfs link.
#[derive(Debug)]
pub struct Pinned {
    /// `O_PATH` handle of the object, or a duplicate of the tracee's own.
    pub fd: OwnedFd,
    /// The path the kernel reports for `fd`.
    pub link: PathBuf,
}

/// A directory entry a syscall acts on: its parent, looked up once, and the
/// final component the kernel receives relative to it.
#[derive(Debug)]
pub struct Entry {
    /// Pinned parent directory.
    pub dir: OwnedFd,
    /// Final component, with the trailing slashes the tracee wrote.
    pub name: Vec<u8>,
    /// The parent's path joined with the final component: what policy judges.
    pub path: PathBuf,
}

impl Entry {
    /// The final component without trailing slashes.
    #[must_use]
    pub fn component(&self) -> &OsStr {
        OsStr::from_bytes(without_trailing_slashes(&self.name))
    }

    /// Whether the name stands for an entry of the parent. The kernel refuses
    /// every mutation of `.`, `..` and `/`.
    #[must_use]
    pub fn names_entry(&self) -> bool {
        !matches!(without_trailing_slashes(&self.name), b"" | b"." | b"..")
    }

    /// Whether the entry exists, without following it.
    #[must_use]
    pub fn exists(&self) -> bool {
        nix::sys::stat::fstatat(
            &self.dir,
            self.component(),
            nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW,
        )
        .is_ok()
    }
}

fn without_trailing_slashes(name: &[u8]) -> &[u8] {
    let end = name.iter().rposition(|&byte| byte != b'/');
    &name[..end.map_or(0, |last| last + 1)]
}

/// Whether every component of an absolute name is a plain one, so that a name
/// reached without symlinks is the path the kernel reports for it.
fn is_plain_absolute(name: &[u8]) -> bool {
    name.starts_with(b"/")
        && without_trailing_slashes(name)
            .split(|&byte| byte == b'/')
            .skip(1)
            .all(|component| !matches!(component, b"" | b"." | b".."))
}

pub fn is_procfs(fd: &OwnedFd) -> io::Result<bool> {
    Ok(fstatfs(fd)?.filesystem_type() == PROC_SUPER_MAGIC)
}

fn file_type(fd: &OwnedFd) -> io::Result<SFlag> {
    Ok(SFlag::from_bits_truncate(fstat(fd)?.st_mode) & SFlag::S_IFMT)
}

fn open_at(dir: &OwnedFd, name: &OsStr, flags: OFlag) -> io::Result<OwnedFd> {
    nix::fcntl::openat(dir, name, flags, Mode::empty()).map_err(io::Error::from)
}

/// A descriptor a tracee holds, as listed in its procfs `fd` directory.
#[derive(Debug)]
pub struct TraceeFd {
    /// Descriptor number in the tracee's table.
    pub fd: i32,
    /// Target of the procfs link.
    pub link: PathBuf,
}

/// A path that names the calling process, and what it means under that
/// process's procfs directory.
struct ProcAlias {
    alias: &'static str,
    under_proc: &'static str,
}

const PROC_ALIASES: &[ProcAlias] = &[
    ProcAlias {
        alias: "/proc/self",
        under_proc: "",
    },
    ProcAlias {
        alias: "/proc/thread-self",
        under_proc: "",
    },
    ProcAlias {
        alias: "/dev/fd",
        under_proc: "fd",
    },
    ProcAlias {
        alias: "/dev/stdin",
        under_proc: "fd/0",
    },
    ProcAlias {
        alias: "/dev/stdout",
        under_proc: "fd/1",
    },
    ProcAlias {
        alias: "/dev/stderr",
        under_proc: "fd/2",
    },
];

/// Builds procfs paths and pins the objects tracee names refer to.
#[derive(Debug, Clone)]
pub struct Resolver {
    proc: PathBuf,
}

impl Default for Resolver {
    fn default() -> Self {
        Self::new("/proc")
    }
}

impl Resolver {
    /// A resolver reading tracee state under the procfs mounted at `proc`.
    pub fn new(proc: impl Into<PathBuf>) -> Self {
        Self { proc: proc.into() }
    }

    fn task(&self, pid: u32) -> PathBuf {
        self.proc.join(pid.to_string())
    }

    /// Procfs link to the directory a tracee-relative name starts from.
    #[must_use]
    pub fn base_link(&self, pid: u32, base: DirBase) -> PathBuf {
        match base {
            DirBase::Cwd => self.task(pid).join("cwd"),
            DirBase::Fd(fd) => self.tracee_fd(pid, fd),
        }
    }

    /// Procfs link to descriptor `fd` of the tracee.
    #[must_use]
    pub fn tracee_fd(&self, pid: u32, fd: i32) -> PathBuf {
        self.task(pid).join("fd").join(fd.to_string())
    }

    /// Descriptors the tracee holds, with each procfs link target.
    ///
    /// # Errors
    /// Returns the error from reading the tracee's `fd` directory.
    pub fn tracee_fds(&self, pid: u32) -> io::Result<impl Iterator<Item = TraceeFd> + use<>> {
        Ok(std::fs::read_dir(self.task(pid).join("fd"))?
            .flatten()
            .filter_map(|entry| {
                let fd = entry.file_name().to_str()?.parse::<i32>().ok()?;
                let link = std::fs::read_link(entry.path()).ok()?;
                Some(TraceeFd { fd, link })
            }))
    }

    /// Contents of the tracee's `fdinfo` entry for `fd`.
    ///
    /// # Errors
    /// Returns the error from reading the entry.
    pub fn tracee_fdinfo(&self, pid: u32, fd: i32) -> io::Result<String> {
        std::fs::read_to_string(self.task(pid).join("fdinfo").join(fd.to_string()))
    }

    /// Procfs path naming `fd` in this process.
    #[must_use]
    pub fn self_fd(&self, fd: BorrowedFd<'_>) -> PathBuf {
        self.proc.join("self/fd").join(fd.as_raw_fd().to_string())
    }

    /// Raw target of the procfs link for `fd`, including `(deleted)` and
    /// anonymous names.
    ///
    /// # Errors
    /// Returns the `readlink` error.
    pub fn fd_link(&self, fd: BorrowedFd<'_>) -> io::Result<PathBuf> {
        std::fs::read_link(self.self_fd(fd))
    }

    /// Absolute path the kernel reports for `fd`; `None` for anonymous or
    /// unlinked objects.
    #[must_use]
    pub fn fd_path(&self, fd: BorrowedFd<'_>) -> Option<PathBuf> {
        self.fd_link(fd).ok().filter(|resolved| {
            resolved.is_absolute()
                && !resolved
                    .as_os_str()
                    .as_encoded_bytes()
                    .ends_with(b" (deleted)")
        })
    }

    /// Rewrite a path that names the calling process to the tracee task's
    /// procfs directory. The broker would otherwise resolve it as itself.
    fn alias<'a>(&self, pid: u32, path: impl Into<Cow<'a, Path>>) -> Cow<'a, Path> {
        let path = path.into();
        let aliased = PROC_ALIASES.iter().find_map(|entry| {
            let rest = path.strip_prefix(entry.alias).ok()?;
            let mut target = self.task(pid);
            // Pushing an empty part would append a slash, which only a
            // directory satisfies.
            for part in [Path::new(entry.under_proc), rest] {
                if !part.as_os_str().is_empty() {
                    target.push(part);
                }
            }
            Some(target)
        });
        aliased.map_or(path, Cow::Owned)
    }

    /// The path the kernel would walk for `name` as the tracee issued it:
    /// absolute names stay absolute (with process aliases rewritten to the
    /// tracee), relative names are joined to the directory they start from.
    /// `RESOLVE_IN_ROOT` scopes even absolute names under that directory.
    ///
    /// # Errors
    /// Returns the `readlink` error for the starting directory.
    pub fn lookup<'a>(
        &self,
        pid: u32,
        base: DirBase,
        name: &'a Path,
        in_root: bool,
    ) -> io::Result<Cow<'a, Path>> {
        if name.is_absolute() && !in_root {
            return Ok(self.alias(pid, name));
        }
        let dir = std::fs::read_link(self.base_link(pid, base))?;
        Ok(self.alias(pid, dir.join(name.strip_prefix("/").unwrap_or(name))))
    }

    /// Pin the directory a tracee-relative name starts from.
    ///
    /// # Errors
    /// Returns the error from opening the working directory or duplicating the
    /// tracee's descriptor.
    pub fn pin_dir(&self, pid: u32, base: DirBase) -> io::Result<OwnedFd> {
        match base {
            DirBase::Cwd => pin_path(&self.base_link(pid, base), false),
            DirBase::Fd(fd) => agent_sandbox_sysutil::dup_tracee_fd(pid, fd),
        }
    }

    /// Pin the object `name` reaches when the tracee opens it under `scope`.
    ///
    /// Plain lookups resolve [`Resolver::lookup`]'s path. A lookup with
    /// `RESOLVE_*` flags is repeated through `openat2` from the pinned
    /// starting directory so the kernel applies the same restrictions, and
    /// fails where the tracee's own open would fail.
    ///
    /// # Errors
    /// Returns the lookup error, or `EINVAL` for unknown `RESOLVE_*` bits.
    pub fn pin_name(
        &self,
        pid: u32,
        base: DirBase,
        name: &Path,
        scope: PinScope,
    ) -> io::Result<OwnedFd> {
        if scope.resolve == 0 {
            return pin_path(&self.lookup(pid, base, name, false)?, scope.nofollow);
        }
        let resolve =
            ResolveFlag::from_bits(scope.resolve).ok_or_else(|| errno_err(libc::EINVAL))?;
        let how = OpenHow::new()
            .flags(path_flags(scope.nofollow))
            .resolve(resolve);
        if name.is_absolute() && scope.resolve & RESOLVE_IN_ROOT == 0 {
            return nix::fcntl::openat2(AT_FDCWD, &*self.alias(pid, name), how)
                .map_err(io::Error::from);
        }
        let dir = self.pin_dir(pid, base)?;
        nix::fcntl::openat2(&dir, name, how).map_err(io::Error::from)
    }

    /// The tracee thread's file mode creation mask.
    ///
    /// # Errors
    /// Returns the error from reading the tracee's status.
    pub fn tracee_umask(&self, pid: u32) -> io::Result<Mode> {
        std::fs::read_to_string(self.task(pid).join("status"))?
            .lines()
            .find_map(|line| line.strip_prefix("Umask:"))
            .and_then(|value| u32::from_str_radix(value.trim(), 8).ok())
            .map(Mode::from_bits_truncate)
            .ok_or_else(|| errno_err(libc::EIO))
    }

    /// Canonicalize a filesystem path by resolving symlinks.
    #[must_use]
    pub fn normalize_path(&self, path: &Path) -> PathBuf {
        match pin_path(path, false) {
            Err(error) if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => {
                return path.to_path_buf();
            }
            Ok(fd) => {
                if let Some(resolved) = self.fd_path(fd.as_fd()) {
                    return resolved;
                }
            }
            Err(_) => {}
        }
        // Anonymous descriptors and unlinked handles have no canonical
        // pathname.
        std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
    }

    fn pinned(&self, fd: OwnedFd) -> io::Result<Pinned> {
        let link = self.fd_link(fd.as_fd())?;
        Ok(Pinned { fd, link })
    }

    fn start_dir(&self, pid: u32, start: Start<'_>) -> io::Result<OwnedFd> {
        match start {
            Start::Tracee(base) => self.pin_dir(pid, base),
            Start::Pinned(dir) => dir.try_clone_to_owned(),
        }
    }

    /// Pin the object `name` reaches when the tracee looks it up, following
    /// every symlink, the final one included. An empty name is the starting
    /// directory itself.
    ///
    /// The lookup is the tracee's: absolute names and symlink targets start at
    /// its root, and `/proc/self` is its own procfs directory. A name the
    /// kernel can walk without symlinks costs one open; any other is walked
    /// component by component.
    ///
    /// # Errors
    /// Returns the errno the tracee's own lookup would fail with.
    pub fn resolve(
        &self,
        pid: u32,
        start: Start<'_>,
        name: &[u8],
        directory: bool,
    ) -> io::Result<Pinned> {
        let path = Path::new(OsStr::from_bytes(name));
        let flags = if directory {
            path_flags(false) | OFlag::O_DIRECTORY
        } else {
            path_flags(false)
        };
        if path.is_absolute() {
            if is_plain_absolute(name) {
                let mut rooted = self.task(pid).join("root").into_os_string();
                rooted.push(path);
                // A reported path equal to the name proves the walk met no
                // symlink. Any other outcome is settled by the full walk.
                if let Ok(fd) = nix::fcntl::open(rooted.as_os_str(), flags, Mode::empty())
                    && let Ok(pinned) = self.pinned(fd)
                    && pinned.link == path
                {
                    return Ok(pinned);
                }
            }
            return self.walk(pid, None, name, directory);
        }
        let dir = self.start_dir(pid, start)?;
        if name.is_empty() {
            return self.pinned(dir);
        }
        // `..` stops at the tracee's root, which only the full walk knows.
        if !name.split(|&byte| byte == b'/').any(|part| part == b"..") {
            let how = OpenHow::new()
                .flags(flags)
                .resolve(ResolveFlag::RESOLVE_NO_SYMLINKS);
            match nix::fcntl::openat2(&dir, path, how) {
                Ok(fd) => return self.pinned(fd),
                Err(nix::errno::Errno::ELOOP) => {}
                Err(error) => return Err(error.into()),
            }
        }
        self.walk(pid, Some(dir), name, directory)
    }

    /// [`Self::resolve`] one component at a time.
    fn walk(
        &self,
        pid: u32,
        start: Option<OwnedFd>,
        name: &[u8],
        mut directory: bool,
    ) -> io::Result<Pinned> {
        let root = pin_path(&self.task(pid).join("root"), false)?;
        let mut current = match start {
            Some(dir) if !name.starts_with(b"/") => dir,
            _ => root.try_clone()?,
        };
        let mut rest = name.to_vec();
        let mut links = 0;
        loop {
            let slashes = rest.iter().take_while(|&&byte| byte == b'/').count();
            rest.drain(..slashes);
            if rest.is_empty() {
                break;
            }
            let end = rest.iter().position(|&byte| byte == b'/');
            let part: Vec<u8> = rest.drain(..end.unwrap_or(rest.len())).collect();
            // Trailing slashes and a final `.` require a directory.
            let last = rest.iter().all(|&byte| byte == b'/');
            directory |= last && (!rest.is_empty() || part == b".");
            if part == b"." {
                continue;
            }
            if part == b".." {
                let (here, top) = (fstat(&current)?, fstat(&root)?);
                if (here.st_dev, here.st_ino) != (top.st_dev, top.st_ino) {
                    current = open_at(&current, OsStr::new(".."), path_flags(false))?;
                }
                continue;
            }
            let part = OsStr::from_bytes(&part);
            let next = open_at(&current, part, path_flags(true))?;
            if file_type(&next)? != SFlag::S_IFLNK {
                current = next;
                continue;
            }
            links += 1;
            if links > MAX_LINKS {
                return Err(errno_err(libc::ELOOP));
            }
            if is_procfs(&current)? {
                // `self` reads as the reader: substitute the tracee.
                if part == "self" || part == "thread-self" {
                    current = pin_path(&self.task(pid), false)?;
                    continue;
                }
                let how = OpenHow::new()
                    .flags(path_flags(false))
                    .resolve(ResolveFlag::RESOLVE_NO_MAGICLINKS);
                // A magic link names an object, not a path: follow it.
                if nix::fcntl::openat2(&current, part, how).err() == Some(nix::errno::Errno::ELOOP)
                {
                    current = open_at(&current, part, path_flags(false))?;
                    continue;
                }
            }
            let mut target = nix::fcntl::readlinkat(&current, part)?.into_vec();
            if target.starts_with(b"/") {
                current = root.try_clone()?;
            }
            target.append(&mut rest);
            rest = target;
        }
        if directory && file_type(&current)? != SFlag::S_IFDIR {
            return Err(errno_err(libc::ENOTDIR));
        }
        self.pinned(current)
    }

    /// Split `name` into the directory entry it stands for, looking the parent
    /// up once. The final component is never followed.
    ///
    /// `resolve` carries the `RESOLVE_*` flags of an `openat2`, which the
    /// parent lookup obeys; zero for every other syscall.
    ///
    /// # Errors
    /// Returns the errno of the parent lookup, or `EINVAL` for unknown
    /// `RESOLVE_*` bits.
    pub fn entry(
        &self,
        pid: u32,
        start: Start<'_>,
        mut name: Vec<u8>,
        resolve: u64,
    ) -> io::Result<Entry> {
        let trimmed = without_trailing_slashes(&name);
        let split = trimmed
            .iter()
            .rposition(|&byte| byte == b'/')
            .map_or(0, |slash| slash + 1);
        // A name of only slashes is the root itself.
        let parent: &[u8] = if trimmed.is_empty() && !name.is_empty() {
            b"/"
        } else {
            &name[..split]
        };
        let pinned = if resolve == 0 {
            self.resolve(pid, start, parent, true)?
        } else {
            self.resolve_scoped(pid, start, parent, resolve)?
        };
        if !pinned.link.is_absolute() {
            return Err(errno_err(libc::ENOTDIR));
        }
        let name = name.split_off(split);
        let path = pinned
            .link
            .join(OsStr::from_bytes(without_trailing_slashes(&name)));
        Ok(Entry {
            dir: pinned.fd,
            name,
            path,
        })
    }

    /// Pin a directory under the `RESOLVE_*` flags of an `openat2`.
    fn resolve_scoped(
        &self,
        pid: u32,
        start: Start<'_>,
        name: &[u8],
        resolve: u64,
    ) -> io::Result<Pinned> {
        let mut flags = ResolveFlag::from_bits(resolve).ok_or_else(|| errno_err(libc::EINVAL))?;
        let dir = if name.starts_with(b"/") && resolve & RESOLVE_IN_ROOT == 0 {
            flags |= ResolveFlag::from_bits_retain(RESOLVE_IN_ROOT);
            pin_path(&self.task(pid).join("root"), false)?
        } else {
            self.start_dir(pid, start)?
        };
        let name = if name.is_empty() { b"." } else { name };
        let how = OpenHow::new()
            .flags(path_flags(false) | OFlag::O_DIRECTORY)
            .resolve(flags);
        self.pinned(nix::fcntl::openat2(&dir, OsStr::from_bytes(name), how)?)
    }
}

const fn path_flags(nofollow: bool) -> OFlag {
    let base = OFlag::O_PATH.union(OFlag::O_CLOEXEC);
    if nofollow {
        base.union(OFlag::O_NOFOLLOW)
    } else {
        base
    }
}

/// Pin the object at `path` with an `O_PATH` handle.
///
/// # Errors
/// Returns the `open` error.
pub fn pin_path(path: &Path, nofollow: bool) -> io::Result<OwnedFd> {
    nix::fcntl::open(path, path_flags(nofollow), Mode::empty()).map_err(io::Error::from)
}
