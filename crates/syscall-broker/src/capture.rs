//! Tracee syscall arguments, captured once per notification.
//!
//! Every pointer argument a decision depends on (pathname, `open_how`,
//! sockaddr, `msghdr`) is read here exactly once. Classification, policy
//! dispatch and emulation all consume the captured value, so a tracee thread
//! racing the notification cannot make them disagree.

use std::io;

use agent_sandbox_core::InlineBuf;
use agent_sandbox_syscall::policy::nr;
use agent_sandbox_sysutil::{read_tracee_bytes_into, read_tracee_path_into_with};

use crate::{SeccompNotif, errno_err};

/// Largest sockaddr prefix captured; `sockaddr_un` is 110 bytes.
const SOCKADDR_CAPTURE: usize = 128;
/// Messages of a `sendmmsg` batch inspected for their destinations.
const BATCH_LIMIT: usize = 1024;
/// Size of the `struct msghdr` prefix captured.
const MSGHDR_LEN: usize = 56;
/// Size of one `struct mmsghdr` array element.
const MMSGHDR_LEN: usize = 64;

#[cfg(target_pointer_width = "64")]
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(offset_of!(libc::msghdr, msg_name) == 0);
    assert!(offset_of!(libc::msghdr, msg_namelen) == 8);
    assert!(offset_of!(libc::msghdr, msg_iov) == 16);
    assert!(offset_of!(libc::msghdr, msg_iovlen) == 24);
    assert!(offset_of!(libc::msghdr, msg_control) == 32);
    assert!(offset_of!(libc::msghdr, msg_controllen) == 40);
    assert!(size_of::<libc::msghdr>() == MSGHDR_LEN);
    assert!(size_of::<libc::mmsghdr>() == MMSGHDR_LEN);
};

/// Decode an `int` syscall argument from the register's low 32 bits.
pub const fn syscall_i32_arg(arg: u64) -> i32 {
    let b = arg.to_le_bytes();
    i32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// The `dirfd` argument value that means "the working directory".
pub fn at_fdcwd_arg() -> u64 {
    i64::from(libc::AT_FDCWD).cast_unsigned()
}

fn word(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn half_word(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

/// `struct open_how` as the tracee passed it, or its register equivalent for
/// `open`, `openat` and `creat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenHow {
    /// `O_*` flags.
    pub flags: i32,
    /// Mode of a created file.
    pub mode: u32,
    /// `RESOLVE_*` flags; zero for every syscall but `openat2`.
    pub resolve: u64,
}

/// Size of `struct open_how` (`OPEN_HOW_SIZE_VER0`).
pub const OPEN_HOW_SIZE: usize = 24;

impl OpenHow {
    fn parse(bytes: &[u8]) -> io::Result<Self> {
        let (Some(flags), Some(mode), Some(resolve)) =
            (word(bytes, 0), word(bytes, 8), word(bytes, 16))
        else {
            return Err(errno_err(libc::EFAULT));
        };
        Ok(Self {
            flags: i32::try_from(flags).map_err(|_| errno_err(libc::EINVAL))?,
            mode: u32::try_from(mode).map_err(|_| errno_err(libc::EINVAL))?,
            resolve,
        })
    }
}

/// Where the open flags of a notified open-family syscall live.
#[derive(Debug, Clone, Copy)]
enum HowSource {
    Registers(OpenHow),
    Pointer(u64),
}

/// The register-resident arguments of an `open`, `openat`, `openat2` or
/// `creat` notification.
#[derive(Debug, Clone, Copy)]
pub struct OpenArgs {
    path_ptr: u64,
    dirfd: u64,
    how: HowSource,
}

/// An open-family syscall's pointer arguments, read once.
#[derive(Debug)]
pub struct OpenCapture {
    /// Pathname without its terminator.
    pub path: InlineBuf<256>,
    /// Raw `dirfd` argument; `AT_FDCWD` for `open` and `creat`.
    pub dirfd: u64,
    /// Flags, mode and resolve flags the open requested.
    pub how: OpenHow,
}

impl OpenArgs {
    /// Decode an open-family notification; `None` for other syscalls.
    pub fn from_notification(notif: &SeccompNotif) -> Option<Self> {
        let a = &notif.data.args;
        let regs = |path_ptr, dirfd, flags, mode| Self {
            path_ptr,
            dirfd,
            how: HowSource::Registers(OpenHow {
                flags: syscall_i32_arg(flags),
                mode: syscall_i32_arg(mode).cast_unsigned(),
                resolve: 0,
            }),
        };
        match i64::from(notif.data.nr) {
            nr::OPEN => Some(regs(a[0], at_fdcwd_arg(), a[1], a[2])),
            nr::OPENAT => Some(regs(a[1], a[0], a[2], a[3])),
            // creat() takes no flags and truncates an existing path.
            nr::CREAT => Some(regs(
                a[0],
                at_fdcwd_arg(),
                (libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC)
                    .cast_unsigned()
                    .into(),
                a[1],
            )),
            // openat2's flags live behind a pointer, so proving a device
            // cannot be reached would cost the read it is meant to avoid.
            nr::OPENAT2 => Some(Self {
                path_ptr: a[1],
                dirfd: a[0],
                how: HowSource::Pointer(a[2]),
            }),
            _ => None,
        }
    }

    /// Whether the register flags prove the syscall cannot reach an existing
    /// device node, which the resource gate covers, nor create a file:
    /// `O_DIRECTORY` only opens a directory. Skipping classification for it
    /// saves the tracee memory read.
    pub const fn proves_not_a_device(&self) -> bool {
        let HowSource::Registers(how) = self.how else {
            return false;
        };
        how.flags & libc::O_DIRECTORY != 0
    }

    /// Read the pathname and, for `openat2`, the `open_how` behind its
    /// pointer. `None` for a null pathname.
    ///
    /// # Errors
    /// Returns the tracee read error, `ENAMETOOLONG` for an unterminated
    /// pathname, or `EINVAL` for flags outside `int`.
    pub fn capture(&self, pid: u32) -> io::Result<Option<OpenCapture>> {
        if self.path_ptr == 0 {
            return Ok(None);
        }
        let mut buf = [0_u8; agent_sandbox_sysutil::PATH_MAX];
        let path_slice = read_tracee_path_into_with(
            |addr, dst| read_tracee_bytes_into(pid, addr, dst),
            self.path_ptr,
            &mut buf,
        )?;
        let path = InlineBuf::<256>::from_slice(path_slice);
        let how = match self.how {
            HowSource::Registers(how) => how,
            HowSource::Pointer(0) => return Err(errno_err(libc::EFAULT)),
            HowSource::Pointer(ptr) => {
                let mut raw = [0_u8; OPEN_HOW_SIZE];
                let len = read_tracee_bytes_into(pid, ptr, &mut raw)?;
                OpenHow::parse(&raw[..len])?
            }
        };
        Ok(Some(OpenCapture {
            path,
            dirfd: self.dirfd,
            how,
        }))
    }
}

/// A sockaddr captured from the tracee.
#[derive(Clone, Copy)]
pub struct Sockaddr {
    /// Bytes read, at most [`SOCKADDR_CAPTURE`].
    pub bytes: [u8; SOCKADDR_CAPTURE],
    /// Number of valid bytes in `bytes`.
    pub filled: usize,
    /// Length the tracee claimed.
    pub len: usize,
}

impl std::fmt::Debug for Sockaddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sockaddr")
            .field("bytes", &self.as_bytes())
            .field("len", &self.len)
            .finish()
    }
}

impl Sockaddr {
    /// The captured bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.filled]
    }
}

/// Read the sockaddr at `addr`. `None` for a null pointer or zero length.
///
/// # Errors
/// Returns the tracee read error.
pub fn read_sockaddr(pid: u32, addr: u64, len: u64) -> io::Result<Option<Sockaddr>> {
    let len = usize::try_from(len).unwrap_or(0);
    if addr == 0 || len == 0 {
        return Ok(None);
    }
    let mut bytes = [0_u8; SOCKADDR_CAPTURE];
    let filled = read_tracee_bytes_into(pid, addr, &mut bytes[..len.min(SOCKADDR_CAPTURE)])?;
    Ok(Some(Sockaddr { bytes, filled, len }))
}

/// The `struct msghdr` fields the broker uses, copied from the tracee.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Msghdr {
    /// `msg_name`: destination sockaddr pointer.
    pub name: u64,
    /// `msg_namelen`.
    pub name_len: u32,
    /// `msg_iov`: payload vector pointer.
    pub iov: u64,
    /// `msg_iovlen`.
    pub iov_len: u64,
    /// `msg_control`: ancillary data pointer.
    pub control: u64,
    /// `msg_controllen`.
    pub control_len: u64,
}

impl Msghdr {
    fn parse(bytes: &[u8]) -> io::Result<Self> {
        let parsed = (|| {
            Some(Self {
                name: word(bytes, 0)?,
                name_len: half_word(bytes, 8)?,
                iov: word(bytes, 16)?,
                iov_len: word(bytes, 24)?,
                control: word(bytes, 32)?,
                control_len: word(bytes, 40)?,
            })
        })();
        parsed.ok_or_else(|| errno_err(libc::EFAULT))
    }

    /// Whether the message carries ancillary data (`SCM_RIGHTS` and friends).
    #[must_use]
    pub const fn has_control(&self) -> bool {
        self.control != 0 && self.control_len != 0
    }
}

/// A message's destination: its header and the sockaddr it names.
#[derive(Debug)]
pub struct Destination {
    pub msghdr: Msghdr,
    pub sockaddr: Sockaddr,
}

fn read_destination(pid: u32, msghdr: Msghdr) -> io::Result<Option<Destination>> {
    Ok(read_sockaddr(pid, msghdr.name, u64::from(msghdr.name_len))?
        .map(|sockaddr| Destination { msghdr, sockaddr }))
}

/// Capture a `sendmsg` message header and the destination it names. `None`
/// when the message names none.
///
/// # Errors
/// Returns the tracee read error, or `EFAULT` for a header cut short.
pub fn capture_sendmsg(pid: u32, msg: u64) -> io::Result<Option<Destination>> {
    if msg == 0 {
        return Ok(None);
    }
    let mut header = [0_u8; MSGHDR_LEN];
    let filled = read_tracee_bytes_into(pid, msg, &mut header)?;
    read_destination(pid, Msghdr::parse(&header[..filled])?)
}

/// The destinations of a `sendmmsg` batch.
#[derive(Debug)]
pub enum Batch {
    /// No message names a destination.
    Unaddressed,
    /// Every addressed message names this destination (the first one).
    Single(Destination),
    /// Messages name different destinations.
    Conflicting,
}

/// Capture every message header of a `sendmmsg` batch, and each destination it
/// names, once.
///
/// # Errors
/// Returns the tracee read error, or `EFAULT` for a header cut short.
pub fn capture_sendmmsg(pid: u32, msgvec: u64, vlen: usize) -> io::Result<Batch> {
    const CHUNK_HEADERS: usize = 16;
    let mut first: Option<Destination> = None;
    let count = vlen.min(BATCH_LIMIT);
    let mut buf = [0_u8; CHUNK_HEADERS * MMSGHDR_LEN];
    let mut done = 0_usize;
    while done < count {
        let chunk_count = (count - done).min(CHUNK_HEADERS);
        let chunk_bytes = chunk_count * MMSGHDR_LEN;
        let offset = u64::try_from(done * MMSGHDR_LEN).unwrap_or(u64::MAX);
        let filled =
            read_tracee_bytes_into(pid, msgvec.saturating_add(offset), &mut buf[..chunk_bytes])?;
        let headers = &buf[..filled];
        for index in 0..chunk_count {
            let entry = headers.chunks(MMSGHDR_LEN).nth(index).unwrap_or_default();
            let Some(destination) = read_destination(pid, Msghdr::parse(entry)?)? else {
                continue;
            };
            match &first {
                None => first = Some(destination),
                Some(first) if first.sockaddr.as_bytes() != destination.sockaddr.as_bytes() => {
                    return Ok(Batch::Conflicting);
                }
                Some(_) => {}
            }
        }
        done += chunk_count;
    }
    Ok(first.map_or(Batch::Unaddressed, Batch::Single))
}
