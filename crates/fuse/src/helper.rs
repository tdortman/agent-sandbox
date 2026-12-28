//! The root side of a mount or unmount: enter the requester's mount
//! namespace, check the request there, and act on it.
//!
//! The requester is a pidfd, so a pid that exits and is reused cannot
//! redirect the helper into another namespace. The helper is a single-threaded
//! process because `setns(CLONE_NEWNS)` refuses to run beside threads that
//! share its filesystem state.

use std::{
    io::{self, Read},
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
    path::{Path, PathBuf},
};

use rustix::{
    fs::{AtFlags, Mode, OFlags, open, openat, statat},
    mount::{UnmountFlags, unmount},
    process::fchdir,
    thread::{ThreadNameSpaceType, move_into_thread_name_spaces},
};
use thiserror::Error;

use crate::{
    kernel::{find_mount, mount_fuse, mount_id_from_fdinfo},
    mountpoint::{
        MountpointError, RefusedPaths, open_beneath, open_child, require_clean, validate,
    },
    options::{MountParams, OptionError, parse_mount_options},
    protocol::HelperReply,
};

/// Where the host administrator permits `allow_other`.
const FUSE_CONF: &str = "/etc/fuse.conf";

/// What to do at the mountpoint.
#[derive(Debug, Clone)]
pub enum Action {
    /// Mount a filesystem; carries the client's `-o` string.
    Mount {
        /// The fusermount `-o` option string.
        options: String,
    },

    /// Unmount the requester's own FUSE mount.
    Unmount {
        /// Detach lazily instead of failing while busy.
        lazy: bool,
    },
}

/// A request from policyd, with the identity it verified for the requester.
#[derive(Debug, Clone)]
pub struct HelperRequest {
    /// What to do.
    pub action: Action,

    /// The requester's uid: the mountpoint owner and the FUSE `user_id`.
    pub uid: u32,

    /// The requester's gid: the FUSE `group_id`.
    pub gid: u32,

    /// The mountpoint, as the requester sees it.
    pub mountpoint: PathBuf,

    /// Paths a mount may not touch beyond the built-in set.
    pub refused: RefusedPaths,
}

/// Why the helper refused or failed.
#[derive(Debug, Error)]
pub enum HelperError {
    /// A mount option was refused.
    #[error("{0}")]
    Option(#[from] OptionError),

    /// The mountpoint was refused.
    #[error("{0}")]
    Mountpoint(#[from] MountpointError),

    /// The requester runs in the host mount namespace.
    #[error("refusing to act in the host mount namespace")]
    HostNamespace,

    /// The mountpoint is not a mount the requester may unmount.
    #[error("{0}")]
    NotYours(&'static str),

    /// A mount on this directory would propagate out of the sandbox.
    #[error("mountpoint is on a shared mount that propagates to other mount namespaces")]
    Propagates,

    /// A system call failed.
    #[error("{what}: {source}")]
    Sys {
        /// The step that failed.
        what: &'static str,

        /// The kernel's error.
        source: io::Error,
    },
}

fn sys<E: Into<io::Error>>(what: &'static str) -> impl FnOnce(E) -> HelperError {
    move |source| HelperError::Sys {
        what,
        source: source.into(),
    }
}

/// Whether `/etc/fuse.conf` content enables `user_allow_other`.
#[must_use]
pub fn user_allow_other(conf: &str) -> bool {
    conf.lines().any(|line| line.trim() == "user_allow_other")
}

/// Carry out `request` in the mount namespace of `requester`.
///
/// # Errors
/// The first refusal or failing step; nothing is mounted or unmounted on error.
pub fn run(request: &HelperRequest, requester: BorrowedFd<'_>) -> Result<HelperReply, HelperError> {
    // Everything that must come from the host happens before `setns`.
    let prepared = match &request.action {
        Action::Mount { options } => {
            let conf = std::fs::read_to_string(FUSE_CONF).unwrap_or_default();
            Prepared::Mount(MountSetup {
                params: parse_mount_options(options, user_allow_other(&conf))?,
                dev_fuse: open("/dev/fuse", OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())
                    .map_err(sys("open /dev/fuse"))?,
            })
        }
        Action::Unmount { lazy } => Prepared::Unmount { lazy: *lazy },
    };

    let proc = open_dir("/proc", "open /proc")?;
    let host_namespace = namespace_id(proc.as_fd())?;

    move_into_thread_name_spaces(requester, ThreadNameSpaceType::MOUNT)
        .map_err(sys("enter mount namespace"))?;

    if namespace_id(proc.as_fd())? == host_namespace {
        return Err(HelperError::HostNamespace);
    }

    let root = open_dir("/", "open sandbox root")?;
    match prepared {
        Prepared::Mount(setup) => {
            mount_own(proc.as_fd(), root.as_fd(), request, &setup)?;
            Ok(HelperReply::Mounted(setup.dev_fuse))
        }
        Prepared::Unmount { lazy } => {
            unmount_own(proc.as_fd(), root.as_fd(), request, lazy)?;
            Ok(HelperReply::Unmounted)
        }
    }
}

/// An action holding everything it needs from the host mount namespace.
enum Prepared {
    Mount(MountSetup),
    Unmount { lazy: bool },
}

/// What a mount needs from the host before the namespace changes.
struct MountSetup {
    params: MountParams,
    dev_fuse: OwnedFd,
}

fn open_dir(path: &str, what: &'static str) -> Result<OwnedFd, HelperError> {
    open(
        path,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(sys(what))
}

/// Mount `/dev/fuse` at the request's mountpoint if the checks pass.
fn mount_own(
    proc: BorrowedFd<'_>,
    root: BorrowedFd<'_>,
    request: &HelperRequest,
    setup: &MountSetup,
) -> Result<(), HelperError> {
    let checked = validate(root, &request.mountpoint, request.uid, &request.refused)?;
    let mountinfo = read_proc(proc, "self/mountinfo")?;

    if mount_of(proc, checked.fd.as_fd(), &mountinfo)?.propagates() {
        return Err(HelperError::Propagates);
    }

    mount_fuse(
        setup.dev_fuse.as_fd(),
        checked.fd.as_fd(),
        &setup.params,
        checked.rootmode,
        request.uid,
        request.gid,
    )
    .map_err(sys("mount"))
}

/// Unmount the FUSE mount at the request's mountpoint if it is the
/// requester's.
///
/// The mountpoint is checked through a descriptor, then unmounted by name
/// relative to its parent directory's descriptor: a held descriptor on the
/// mount itself would make a non-lazy unmount fail as busy, and the pinned
/// parent keeps the name from being redirected through a swapped ancestor.
fn unmount_own(
    proc: BorrowedFd<'_>,
    root: BorrowedFd<'_>,
    request: &HelperRequest,
    lazy: bool,
) -> Result<(), HelperError> {
    require_clean(&request.mountpoint)?;

    let name = request
        .mountpoint
        .file_name()
        .ok_or(MountpointError::NotClean)?;

    let parent = match request.mountpoint.parent() {
        Some(parent) if parent != Path::new("/") => open_beneath(root, parent)?,
        _ => root.try_clone_to_owned().map_err(sys("duplicate root"))?,
    };

    {
        let target = open_child(parent.as_fd(), Path::new(name))?;

        let mountinfo = read_proc(proc, "self/mountinfo")?;
        let mount = mount_of(proc, target.as_fd(), &mountinfo)?;

        if !mount.is_fuse() {
            return Err(HelperError::NotYours("mountpoint is not a FUSE mount"));
        }

        if !mount.owned_by(request.uid) {
            return Err(HelperError::NotYours("FUSE mount belongs to another user"));
        }

        if mount.root != "/" {
            return Err(HelperError::NotYours(
                "mountpoint is not the root of a mount",
            ));
        }
    }

    fchdir(&parent).map_err(sys("enter mountpoint parent"))?;

    let mut flags = UnmountFlags::NOFOLLOW;
    flags.set(UnmountFlags::DETACH, lazy);

    unmount(name, flags).map_err(sys("unmount"))
}

/// The `mountinfo` entry of the mount `fd` lives on.
fn mount_of<'a>(
    proc: BorrowedFd<'_>,
    fd: BorrowedFd<'_>,
    mountinfo: &'a str,
) -> Result<crate::kernel::MountInfo<'a>, HelperError> {
    let rel =
        agent_sandbox_core::StackBuf::<32>::try_fmt(format_args!("self/fdinfo/{}", fd.as_raw_fd()))
            .ok_or(HelperError::NotYours("mountpoint fdinfo path overflow"))?;
    let info_fd = openat(
        proc,
        rel.as_path(),
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(sys("read /proc"))?;
    let mut file = std::fs::File::from(info_fd);
    let mut raw = [0_u8; 512];
    let mut filled = 0_usize;
    let overflowed = loop {
        if filled == raw.len() {
            let mut extra = [0_u8; 1];
            match file.read(&mut extra) {
                Ok(0) => break false,
                Ok(_) => break true,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(sys("read /proc")(error)),
            }
        }
        match file.read(&mut raw[filled..]) {
            Ok(0) => break false,
            Ok(n) => filled += n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(sys("read /proc")(error)),
        }
    };
    let owned;
    let fdinfo = if overflowed {
        owned = read_proc(proc, rel.as_str().unwrap_or(""))?;
        owned.as_str()
    } else {
        std::str::from_utf8(&raw[..filled])
            .map_err(|_| HelperError::NotYours("mountpoint fdinfo is not valid UTF-8"))?
    };

    mount_id_from_fdinfo(fdinfo)
        .and_then(|id| find_mount(mountinfo, id))
        .ok_or(HelperError::NotYours(
            "mountpoint is not visible in the mount table",
        ))
}

/// Read a file below the host `/proc` held open as `proc`.
fn read_proc(proc: BorrowedFd<'_>, path: &str) -> Result<String, HelperError> {
    let fd = openat(proc, path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())
        .map_err(sys("read /proc"))?;

    let mut text = String::new();

    std::fs::File::from(fd)
        .read_to_string(&mut text)
        .map_err(sys("read /proc"))?;

    Ok(text)
}

fn namespace_id(proc: BorrowedFd<'_>) -> Result<[u64; 2], HelperError> {
    let stat =
        statat(proc, "self/ns/mnt", AtFlags::empty()).map_err(sys("stat mount namespace"))?;
    Ok([stat.st_dev, stat.st_ino])
}
