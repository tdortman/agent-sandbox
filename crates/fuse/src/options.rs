//! The fusermount `-o` option string, reduced to what a sandbox may ask for.
//!
//! The kernel mount options `user_id`, `group_id`, `rootmode`, `fd`, `nosuid`
//! and `nodev` are never taken from the client: the helper derives them from
//! the verified requester and the mountpoint. Every other option is either on
//! the whitelist below or refused.

use thiserror::Error;

/// Longest `fsname` or `subtype` value accepted.
const MAX_NAME_LEN: usize = 255;

/// How the mount updates access times.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum AtimeMode {
    /// The kernel default (`atime` and `relatime`).
    #[default]
    Relatime,

    /// `noatime`.
    Noatime,

    /// `strictatime`.
    Strictatime,
}

/// A validated mount request.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MountParams {
    /// `fsname=`: the mount source shown in `/proc/mounts`.
    pub fsname: Option<String>,

    /// `subtype=`: the suffix of the `fuse.` filesystem type.
    pub subtype: Option<String>,

    /// `ro`.
    pub read_only: bool,

    /// `noexec`.
    pub noexec: bool,

    /// `noatime`, `strictatime`.
    pub atime: AtimeMode,

    /// `nodiratime`.
    pub nodiratime: bool,

    /// `nosymfollow`.
    pub nosymfollow: bool,

    /// `sync`.
    pub sync: bool,

    /// `dirsync`.
    pub dirsync: bool,

    /// `default_permissions`.
    pub default_permissions: bool,

    /// `allow_other`; only parsed when the host permits it.
    pub allow_other: bool,

    /// `max_read=`.
    pub max_read: Option<u32>,

    /// `blksize=`.
    pub blksize: Option<u32>,

    /// `auto_unmount`: the shim unmounts when the client's socket closes.
    pub auto_unmount: bool,
}

/// Why an option string was refused.
#[derive(Debug, PartialEq, Eq, Error)]
pub enum OptionError {
    /// The option is not on the whitelist.
    #[error("unknown option '{0}'")]
    Unknown(String),

    /// The option needs privilege the sandbox does not have.
    #[error("option '{0}' is not permitted in the sandbox")]
    Privileged(String),

    /// The option is known but its value is not acceptable.
    #[error("invalid value in option '{0}'")]
    Invalid(String),
}

/// Parse a fusermount `-o` string.
///
/// `allow_other_permitted` mirrors `user_allow_other` in `/etc/fuse.conf`.
///
/// # Errors
/// Returns the first option that is unknown, privileged or malformed.
pub fn parse_mount_options(
    raw: &str,
    allow_other_permitted: bool,
) -> Result<MountParams, OptionError> {
    let mut params = MountParams::default();

    for option in split_options(raw) {
        apply(&mut params, option, allow_other_permitted)?;
    }

    Ok(params)
}

/// Iterate comma-separated options without allocating. A backslash escapes the
/// next character only inside `fsname=` and `subtype=`, as fusermount does.
fn split_options(raw: &str) -> impl Iterator<Item = &str> {
    let mut rest = raw;
    std::iter::from_fn(move || {
        loop {
            if rest.is_empty() {
                return None;
            }
            let escapable = rest.starts_with("fsname=") || rest.starts_with("subtype=");
            let mut end = rest.len();
            let mut escaped = false;
            for (idx, ch) in rest.char_indices() {
                if escaped {
                    escaped = false;
                    continue;
                }
                if ch == '\\' && escapable {
                    escaped = true;
                } else if ch == ',' {
                    end = idx;
                    break;
                }
            }
            let token = &rest[..end];
            rest = if end < rest.len() {
                &rest[end + 1..]
            } else {
                ""
            };
            if !token.is_empty() {
                return Some(token);
            }
        }
    })
}

fn apply(
    params: &mut MountParams,
    option: &str,
    allow_other_permitted: bool,
) -> Result<(), OptionError> {
    if let Some((key, value)) = option.split_once('=') {
        let num = |v: &str| v.parse().map_err(|_| OptionError::Invalid(option.into()));
        match key {
            "fsname" => params.fsname = Some(name_value(option, value)?),
            "subtype" => params.subtype = Some(name_value(option, value)?),
            "max_read" => params.max_read = Some(num(value)?),
            "blksize" => params.blksize = Some(num(value)?),
            // fusermount drops these: the kernel values come from the
            // requester.
            "fd" | "rootmode" | "user_id" | "group_id" => {}
            _ => return Err(OptionError::Unknown(option.into())),
        }
        return Ok(());
    }

    match option {
        "ro" => params.read_only = true,
        // Accepted as no-ops; `nosuid`/`nodev` are forced on every mount and
        // `nonempty`/`large_read` are dropped by fusermount.
        "rw" | "async" | "atime" | "relatime" | "diratime" | "norelatime" | "nostrictatime"
        | "symfollow" | "nosuid" | "nodev" | "nonempty" | "large_read" => {}
        "nosymfollow" => params.nosymfollow = true,
        "noexec" => params.noexec = true,
        "exec" => params.noexec = false,
        "noatime" => params.atime = AtimeMode::Noatime,
        "strictatime" => params.atime = AtimeMode::Strictatime,
        "nodiratime" => params.nodiratime = true,
        "sync" => params.sync = true,
        "dirsync" => params.dirsync = true,
        "default_permissions" => params.default_permissions = true,
        "auto_unmount" => params.auto_unmount = true,
        "allow_other" if allow_other_permitted => params.allow_other = true,
        "allow_other" | "suid" | "dev" => return Err(OptionError::Privileged(option.into())),
        _ => return Err(OptionError::Unknown(option.into())),
    }

    Ok(())
}

/// Unescape a `fsname=`/`subtype=` value and reject what a mount table cannot
/// carry.
fn name_value(option: &str, value: &str) -> Result<String, OptionError> {
    let mut name = String::new();
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        name.push(if c == '\\' {
            chars.next().unwrap_or(c)
        } else {
            c
        });
    }
    if name.is_empty() || name.len() > MAX_NAME_LEN || name.chars().any(char::is_control) {
        return Err(OptionError::Invalid(option.into()));
    }
    Ok(name)
}
