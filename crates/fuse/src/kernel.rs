//! The kernel side of a mount: the new mount API and `/proc` text formats.

use std::{
    io,
    os::fd::{AsRawFd, BorrowedFd},
};

use rustix::mount::{
    FsMountFlags, FsOpenFlags, MountAttrFlags, MoveMountFlags, fsconfig_create, fsconfig_set_flag,
    fsconfig_set_string, fsmount, fsopen, move_mount,
};

use crate::options::{AtimeMode, MountParams};

/// Create a `fuse` filesystem on `dev_fuse` and attach it to `target`.
///
/// `nosuid` and `nodev` are always set. `uid` and `gid` become the kernel's
/// `user_id` and `group_id`, the only identity allowed to use the mount
/// without `allow_other`.
///
/// # Errors
/// Returns the first failing syscall's error.
pub fn mount_fuse(
    dev_fuse: BorrowedFd<'_>,
    target: BorrowedFd<'_>,
    params: &MountParams,
    rootmode: u32,
    uid: u32,
    gid: u32,
) -> io::Result<()> {
    let fs = fsopen("fuse", FsOpenFlags::FSOPEN_CLOEXEC)?;
    let set_str = |key, val: &str| fsconfig_set_string(&fs, key, val);

    set_str("source", params.fsname.as_deref().unwrap_or("/dev/fuse"))?;
    if let Some(subtype) = &params.subtype {
        set_str("subtype", subtype)?;
    }
    let mut num_buf = agent_sandbox_core::StackBuf::<16>::new();
    macro_rules! set_fmt {
        ($key:expr, $($arg:tt)*) => {{
            num_buf.clear();
            let _ = std::fmt::Write::write_fmt(&mut num_buf, format_args!($($arg)*));
            set_str(
                $key,
                num_buf
                    .as_str()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
            )?;
        }};
    }
    set_fmt!("fd", "{}", dev_fuse.as_raw_fd());
    set_fmt!("rootmode", "{rootmode:o}");
    set_fmt!("user_id", "{uid}");
    set_fmt!("group_id", "{gid}");

    for (enabled, flag) in [
        (params.default_permissions, "default_permissions"),
        (params.allow_other, "allow_other"),
        (params.read_only, "ro"),
        (params.sync, "sync"),
        (params.dirsync, "dirsync"),
    ] {
        if enabled {
            fsconfig_set_flag(&fs, flag)?;
        }
    }
    for (value, key) in [(params.max_read, "max_read"), (params.blksize, "blksize")] {
        if let Some(value) = value {
            let mut buf = agent_sandbox_core::StackBuf::<16>::new();
            let _ = std::fmt::Write::write_fmt(&mut buf, format_args!("{value}"));
            set_str(
                key,
                buf.as_str()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
            )?;
        }
    }

    fsconfig_create(&fs)?;

    let mut flags = MountAttrFlags::MOUNT_ATTR_NOSUID | MountAttrFlags::MOUNT_ATTR_NODEV;
    flags.set(MountAttrFlags::MOUNT_ATTR_RDONLY, params.read_only);
    flags.set(MountAttrFlags::MOUNT_ATTR_NOEXEC, params.noexec);
    flags.set(MountAttrFlags::MOUNT_ATTR_NODIRATIME, params.nodiratime);
    flags.set(MountAttrFlags::MOUNT_ATTR_NOSYMFOLLOW, params.nosymfollow);
    match params.atime {
        AtimeMode::Relatime => {}
        AtimeMode::Noatime => flags |= MountAttrFlags::MOUNT_ATTR_NOATIME,
        AtimeMode::Strictatime => flags |= MountAttrFlags::MOUNT_ATTR_STRICTATIME,
    }
    let mount = fsmount(&fs, FsMountFlags::FSMOUNT_CLOEXEC, flags)?;

    move_mount(
        &mount,
        "",
        target,
        "",
        MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
    )?;

    Ok(())
}

/// One line of `/proc/<pid>/mountinfo`, borrowed from the listing.
#[derive(Debug, PartialEq, Eq)]
pub struct MountInfo<'a> {
    /// The mount id.
    pub id: u64,

    /// The mounted subtree of the filesystem.
    pub root: &'a str,

    /// Whether optional fields include a `shared:` peer group.
    pub propagates: bool,

    /// The filesystem type.
    pub fstype: &'a str,

    /// Superblock options.
    pub super_options: &'a str,
}

impl MountInfo<'_> {
    /// Whether the mount is a FUSE filesystem mounted as `fuse`.
    #[must_use]
    pub fn is_fuse(&self) -> bool {
        self.fstype == "fuse" || self.fstype.starts_with("fuse.")
    }

    /// Whether the kernel recorded `uid` as the mount's owner.
    #[must_use]
    pub fn owned_by(&self, uid: u32) -> bool {
        self.super_options.split(',').any(|option| {
            option
                .strip_prefix("user_id=")
                .and_then(|value| value.parse::<u32>().ok())
                == Some(uid)
        })
    }

    /// Whether mounts below this one propagate to its peers, which may sit in
    /// another mount namespace. A slave (`master:`) only receives.
    #[must_use]
    pub const fn propagates(&self) -> bool {
        self.propagates
    }
}

/// The mount with `id` in a `mountinfo` listing.
#[must_use]
pub fn find_mount(mountinfo: &str, id: u64) -> Option<MountInfo<'_>> {
    mountinfo
        .lines()
        .filter_map(parse_mountinfo_line)
        .find(|mount| mount.id == id)
}

fn parse_mountinfo_line(line: &str) -> Option<MountInfo<'_>> {
    let mut fields = line.split(' ');
    let id = fields.next()?.parse().ok()?;
    let root = fields.nth(2)?;
    let _mount_point = fields.next()?;
    let _mount_opts = fields.next()?;
    let mut propagates = false;
    loop {
        let field = fields.next()?;
        if field == "-" {
            break;
        }
        if field.starts_with("shared:") {
            propagates = true;
        }
    }
    let fstype = fields.next()?;
    let _source = fields.next()?;
    let super_options = fields.next()?;

    Some(MountInfo {
        id,
        root,
        propagates,
        fstype,
        super_options,
    })
}

/// The `mnt_id` line of a `/proc/<pid>/fdinfo/<fd>` file.
#[must_use]
pub fn mount_id_from_fdinfo(fdinfo: &str) -> Option<u64> {
    fdinfo
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:"))?
        .trim()
        .parse()
        .ok()
}
