//! Resolve the process that owns a local socket through procfs.
//!
//! Socket ownership is deliberately fail-closed. A tuple with no matching
//! socket or with more than one valid process owner never produces an owner
//! identity. Every candidate is checked against the socket table's UID and
//! inode, the process start-time ticks, and the descriptor's socket target.

use std::{
    fmt::Write as _,
    fs,
    io::{BufRead, BufReader},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::NonZeroU32,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use agent_sandbox_sysutil::{StackBuf, read_small_file_into};

use crate::{ProcessIdentity, ProcessStartTimeTicks, SocketIdentity, SocketInode};

#[cfg(target_os = "linux")]
mod sock_diag;

#[cfg(target_os = "linux")]
pub use sock_diag::{LocalTcpSocket, local_tcp_socket};

#[cfg(target_os = "linux")]
mod kernel;

#[cfg(target_os = "linux")]
pub use kernel::KernelOwnerResolver;

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct HintPrograms {
    // Keep all observers attached for exactly the query program's lifetime.
    _share: aya::programs::Lsm,
    _new_files: aya::programs::RawTracePoint,
    _connect: aya::programs::FEntry,
    query_program: aya::programs::RawTracePoint,
    queries: aya::maps::Map,
    results: aya::maps::Map,
}

#[cfg(target_os = "linux")]
impl HintPrograms {
    fn open(pins: &Path) -> std::io::Result<Self> {
        use aya::{
            maps::{Array, HashMap, Map, MapData},
            programs::{FEntry, Lsm, RawTracePoint},
        };
        let map = |name: &str| {
            MapData::from_pin(pins.join("maps").join(name)).map_err(std::io::Error::other)
        };
        // Reusing an eligibility map across an observer outage would be unsafe.
        let clean = Map::LruHashMap(map("clean_files")?);
        let clean = HashMap::<_, u64, [u8; 16]>::try_from(&clean).map_err(std::io::Error::other)?;
        if clean.keys().next().is_some() {
            return Err(std::io::Error::other(
                "ownership observers require fresh empty maps",
            ));
        }
        let mut scope = Map::Array(map("scope")?);
        Array::<_, u64>::try_from(&mut scope)
            .map_err(std::io::Error::other)?
            .set(0, &fs::metadata("/proc/self/ns/net")?.ino(), 0)
            .map_err(std::io::Error::other)?;
        let mut share =
            Lsm::from_pin(pins.join("owner_share_files")).map_err(std::io::Error::other)?;
        share.attach().map_err(std::io::Error::other)?;
        let mut new_files =
            RawTracePoint::from_pin(pins.join("owner_new_files")).map_err(std::io::Error::other)?;
        new_files
            .attach("sched_process_fork")
            .map_err(std::io::Error::other)?;
        let mut connect =
            FEntry::from_pin(pins.join("owner_connect")).map_err(std::io::Error::other)?;
        connect.attach().map_err(std::io::Error::other)?;
        Ok(Self {
            _share: share,
            _new_files: new_files,
            _connect: connect,
            query_program: RawTracePoint::from_pin(pins.join("owner_hint"))
                .map_err(std::io::Error::other)?,
            queries: Map::Array(map("queries")?),
            results: Map::Array(map("results")?),
        })
    }

    fn resolve(&mut self, query: [u8; 48]) -> std::io::Result<Option<[u8; 48]>> {
        use aya::{
            maps::Array,
            programs::{RawTracePointRunOptions, TestRun},
        };
        Array::<_, [u8; 48]>::try_from(&mut self.queries)
            .map_err(std::io::Error::other)?
            .set(0, &query, 0)
            .map_err(std::io::Error::other)?;
        self.query_program
            .test_run(RawTracePointRunOptions::new())
            .map_err(std::io::Error::other)?;
        let result = Array::<_, [u8; 48]>::try_from(&self.results)
            .map_err(std::io::Error::other)?
            .get(&0, 0)
            .map_err(std::io::Error::other)?;
        if result[..8] != query[..8] || result[44..] != [0; 4] {
            return Err(std::io::Error::other("invalid ownership hint response"));
        }
        match u32::from_ne_bytes(result[40..44].try_into().expect("record field")) {
            0 => Ok(None),
            1 => Ok(Some(result)),
            _ => Err(std::io::Error::other("invalid ownership hint status")),
        }
    }
}

/// Transport protocol used by a procfs socket table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SocketProtocol {
    /// Transmission Control Protocol.
    Tcp,

    /// User Datagram Protocol.
    Udp,
}

/// The local and remote endpoints associated with a socket.
///
/// A zero remote port means that the remote endpoint is not available and
/// causes resolution to match only the local endpoint. This is used by NFQ
/// for compatibility with source-port-only attribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SocketTuple {
    local_ip: IpAddr,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
}

impl SocketTuple {
    /// Construct a complete local/remote socket tuple.
    #[must_use]
    pub const fn new(
        local_ip: IpAddr,
        local_port: u16,
        remote_ip: IpAddr,
        remote_port: u16,
    ) -> Self {
        Self {
            local_ip,
            local_port,
            remote_ip,
            remote_port,
        }
    }

    /// Construct a tuple when only the local endpoint is known.
    #[must_use]
    pub const fn from_local(local_ip: IpAddr, local_port: u16) -> Self {
        let remote_ip = match local_ip {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };

        Self::new(local_ip, local_port, remote_ip, 0)
    }
}

/// A process and descriptor snapshot for a resolved socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OwnerSnapshot {
    identity: SocketIdentity,
    tuple: SocketTuple,
    fd: u32,
}

impl OwnerSnapshot {
    impl_getters! {
        /// Descriptor observed during resolution. This is only a hint and must be
        /// revalidated.
        fd_number(self) -> u32 { self.fd }
        /// The typed process/socket identity captured by this snapshot.
        identity(self) -> SocketIdentity { self.identity }
        /// The PID of the owning process.
        ///
        /// The value is non-zero because the owning process must exist to own the
        /// captured socket and PID 1 cannot be resolved as a socket owner.
        pid(self) -> NonZeroU32 { self.identity.pid() }
        /// The owning process PID as a plain `u32`.
        pid_value(self) -> u32 { self.identity.pid().get() }
        /// The UID of the owning process.
        uid(self) -> u32 { self.identity.uid() }
        /// The process start-time ticks captured from the owner at resolution time.
        ///
        /// Comparing against the live `/proc/<pid>/stat` value revalidates that the
        /// process has not been replaced by an unrelated one reusing the same PID.
        process_start_time_ticks(self) -> ProcessStartTimeTicks { self.identity.process_start_time_ticks() }
        /// The socket inode captured by this snapshot.
        socket_inode(self) -> SocketInode { self.identity.socket_inode() }
    }

    const fn new(identity: SocketIdentity, tuple: SocketTuple, fd: u32) -> Self {
        Self {
            identity,
            tuple,
            fd,
        }
    }
}

/// Result of resolving a tuple to one process owner.
///
/// `Missing` and `Ambiguous` are intentionally distinct so callers can log or
/// retry them differently, but both must be treated as a failed attribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OwnerResolution<T = OwnerSnapshot> {
    /// Exactly one owner matched the tuple.
    Unique(T),

    /// No process owned the tuple.
    Missing,

    /// More than one process could own the tuple.
    Ambiguous,
}

/// Revalidate a previously captured socket identity through the owning process.
///
/// This deliberately inspects only `/proc/<pid>` and never resolves the
/// identity through a host-network socket table. Validation fails closed when
/// the process disappears, its UID set changes, its start time changes, or no
/// live descriptor still refers to the captured socket inode.
#[must_use]
pub fn validate_socket_identity(identity: SocketIdentity) -> bool {
    validate_socket_identity_with_hint(identity, None)
}

/// Result of an O(1) hint-only socket identity check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastSocketValidation {
    /// The hinted descriptor still matches the captured owner identity.
    Valid,
    /// The process disappeared, restarted, or changed UID.
    Invalid,
    /// The hinted descriptor no longer points at the socket inode; a full scan
    /// is required to decide whether another descriptor holds it.
    NeedsScan,
}

/// Outcome of a full socket identity validation, carrying the leader
/// descriptor when discovered so callers can cache it as a future hint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketValidation {
    /// Whether the captured identity still holds the socket.
    pub valid: bool,
    /// Matching leader `/proc/<pid>/fd/<n>` descriptor, if found on the leader.
    pub leader_fd: Option<u32>,
}

/// Validate `identity` using only `fd_hint` without scanning `/proc/<pid>/fd`
/// or `/proc/<pid>/task`.
#[must_use]
pub fn validate_socket_identity_fast_hint(
    identity: SocketIdentity,
    fd_hint: u32,
) -> FastSocketValidation {
    let pid = identity.pid().get();
    let expected_uid = identity.uid();
    let expected_start_time = identity.process_start_time_ticks().get();
    let expected_inode = identity.socket_inode().get();

    if process_start_time_ticks(pid) != Some(expected_start_time) {
        return FastSocketValidation::Invalid;
    }

    let Some(process_buf) = StackBuf::<32>::try_fmt(format_args!("/proc/{pid}")) else {
        return FastSocketValidation::NeedsScan;
    };
    let Some(needle) = StackBuf::<32>::try_fmt(format_args!("socket:[{expected_inode}]")) else {
        return FastSocketValidation::NeedsScan;
    };
    let Some(fd_buf) = StackBuf::<64>::try_fmt(format_args!("/proc/{pid}/fd/{fd_hint}")) else {
        return FastSocketValidation::NeedsScan;
    };
    let mut link_buf = [0_u8; 64];
    let is_match = match agent_sandbox_sysutil::readlink_into(fd_buf.as_path(), &mut link_buf) {
        Ok(Some(len)) => &link_buf[..len] == needle.as_bytes(),
        _ => false,
    };
    if !is_match
        || !fs::metadata(fd_buf.as_path()).is_ok_and(|metadata| metadata.ino() == expected_inode)
    {
        return FastSocketValidation::NeedsScan;
    }

    if task_has_uid(process_buf.as_path(), expected_uid)
        && process_start_time_ticks(pid) == Some(expected_start_time)
    {
        FastSocketValidation::Valid
    } else {
        FastSocketValidation::Invalid
    }
}

/// Revalidate identity with an optional descriptor hint, falling back to
/// discovery and reporting a discovered leader descriptor for caching.
#[must_use]
pub fn validate_socket_identity_discover(
    identity: SocketIdentity,
    fd_hint: Option<u32>,
) -> SocketValidation {
    let pid = identity.pid().get();
    let expected_uid = identity.uid();
    let expected_start_time = identity.process_start_time_ticks().get();
    let expected_inode = identity.socket_inode().get();

    if process_start_time_ticks(pid) != Some(expected_start_time) {
        return SocketValidation {
            valid: false,
            leader_fd: None,
        };
    }

    let Some(TaskSocketDescriptor { task, fd }) =
        process_socket_descriptor(pid, expected_inode, fd_hint)
    else {
        return SocketValidation {
            valid: false,
            leader_fd: None,
        };
    };

    let valid = task_has_uid(task.as_path(), expected_uid)
        && process_start_time_ticks(pid) == Some(expected_start_time);
    let leader_fd = if valid && matches!(task, TaskPath::Leader(_)) {
        Some(fd)
    } else {
        None
    };
    SocketValidation { valid, leader_fd }
}

/// Revalidate identity with an optional descriptor hint, falling back to
/// discovery. UID, process generation, descriptor target and inode are always
/// checked fresh.
#[must_use]
pub fn validate_socket_identity_with_hint(identity: SocketIdentity, fd_hint: Option<u32>) -> bool {
    validate_socket_identity_discover(identity, fd_hint).valid
}

/// Resolve a tuple and retain the checked descriptor as an owner snapshot.
#[must_use]
pub fn resolve_owner_snapshot(
    protocol: SocketProtocol,
    tuple: SocketTuple,
) -> OwnerResolution<OwnerSnapshot> {
    let mut owner: Option<OwnerSnapshot> = None;
    let mut ambiguous = false;

    for_each_socket_table_entry(protocol, tuple, |entry| {
        if ambiguous {
            return;
        }
        match process_candidates(entry.inode, entry.uid, tuple) {
            OwnerResolution::Missing => {}
            OwnerResolution::Ambiguous => ambiguous = true,

            OwnerResolution::Unique(candidate) => match &owner {
                None => owner = Some(candidate),

                Some(first)
                    if first.pid_value() == candidate.pid_value()
                        && first.socket_inode() == candidate.socket_inode() => {}

                Some(_) => ambiguous = true,
            },
        }
    });

    if ambiguous {
        OwnerResolution::Ambiguous
    } else {
        owner.map_or(OwnerResolution::Missing, OwnerResolution::Unique)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SocketTableEntry {
    uid: u32,
    inode: SocketInode,
}

fn for_each_socket_table_entry(
    protocol: SocketProtocol,
    tuple: SocketTuple,
    mut on_entry: impl FnMut(SocketTableEntry),
) {
    #[cfg(target_os = "linux")]
    if protocol == SocketProtocol::Tcp && sock_diag::for_each_entry(tuple, &mut on_entry).is_ok() {
        return;
    }

    for entry in socket_table_entries_from_proc(protocol, tuple) {
        on_entry(entry);
    }
}

fn socket_table_entries_from_proc(
    protocol: SocketProtocol,
    tuple: SocketTuple,
) -> Vec<SocketTableEntry> {
    let table_path = match (protocol, tuple.local_ip.is_ipv6()) {
        (SocketProtocol::Tcp, false) => "/proc/net/tcp",
        (SocketProtocol::Udp, false) => "/proc/net/udp",
        (SocketProtocol::Tcp, true) => "/proc/net/tcp6",
        (SocketProtocol::Udp, true) => "/proc/net/udp6",
    };

    let Ok(file) = fs::File::open(table_path) else {
        return Vec::new();
    };
    let mut reader = BufReader::new(file);
    let mut line = String::new();
    if reader.read_line(&mut line).ok().unwrap_or(0) == 0 {
        return Vec::new();
    }

    let exact = proc_addr_field(tuple.local_ip, tuple.local_port);

    let wildcard_ip = match tuple.local_ip {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };

    let wildcard = proc_addr_field(wildcard_ip, tuple.local_port);
    let exact_str = exact.as_str().unwrap_or("");
    let wildcard_str = wildcard.as_str().unwrap_or("");
    let remote = tuple.remote_port != 0;
    let remote_field = remote.then(|| proc_addr_field(tuple.remote_ip, tuple.remote_port));
    let remote_str = remote_field.as_ref().and_then(|buf| buf.as_str().ok());
    let mut entries = Vec::new();

    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }

        let mut parts = line.split_whitespace();

        let Some(local) = parts.nth(1) else {
            continue;
        };

        if local != exact_str && local != wildcard_str {
            continue;
        }

        let peer = parts.next();

        if remote && remote_str != peer {
            continue;
        }

        let Some(uid) = parts.nth(4).and_then(|value| value.parse().ok()) else {
            continue;
        };

        let Some(inode_value) = parts.nth(1).and_then(|value| value.parse().ok()) else {
            continue;
        };

        let Ok(inode) = SocketInode::new(inode_value) else {
            continue;
        };

        if !entries
            .iter()
            .any(|entry: &SocketTableEntry| entry.inode == inode)
        {
            entries.push(SocketTableEntry { uid, inode });
        }
    }

    entries
}

enum TaskPath {
    Leader(StackBuf<32>),
    Thread(PathBuf),
}

impl TaskPath {
    fn as_path(&self) -> &Path {
        match self {
            Self::Leader(buf) => buf.as_path(),
            Self::Thread(path) => path.as_path(),
        }
    }
}

struct TaskSocketDescriptor {
    task: TaskPath,
    fd: u32,
}

/// Check the leader first, then threads with potentially private descriptor
/// tables. Keep the task path so credentials are read from the actual holder.
fn process_socket_descriptor(
    pid: u32,
    inode: u64,
    fd_hint: Option<u32>,
) -> Option<TaskSocketDescriptor> {
    let process_buf = StackBuf::<32>::try_fmt(format_args!("/proc/{pid}"))?;

    if let Some(fd) = task_socket_descriptor(process_buf.as_path(), inode, fd_hint) {
        return Some(TaskSocketDescriptor {
            task: TaskPath::Leader(process_buf),
            fd,
        });
    }

    let task_dir_buf = StackBuf::<40>::try_fmt(format_args!("/proc/{pid}/task"))?;

    // Threads almost always share the leader's descriptor table, so rescanning
    // them repeats the leader's miss; only tables kcmp cannot prove shared are
    // scanned. The BPF iterator avoids this procfs work when available.
    fs::read_dir(task_dir_buf.as_path())
        .ok()?
        .flatten()
        .filter(|task| {
            task.file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
                .is_some_and(|tid| {
                    tid != pid
                        && !agent_sandbox_sysutil::shares_file_table(pid, tid).unwrap_or(false)
                })
        })
        .find_map(|task| {
            let path = task.path();
            task_socket_descriptor(&path, inode, fd_hint).map(|fd| TaskSocketDescriptor {
                task: TaskPath::Thread(path),
                fd,
            })
        })
}

fn task_socket_descriptor(task: &Path, inode: u64, fd_hint: Option<u32>) -> Option<u32> {
    let needle = StackBuf::<32>::try_fmt(format_args!("socket:[{inode}]"))?;
    let needle_os = std::ffi::OsStr::new(needle.as_str().ok()?);
    let fds_buf = StackBuf::<64>::try_fmt(format_args!("{}/fd", task.display()));
    let owned_fds;
    let fds = if let Some(buf) = &fds_buf {
        buf.as_path()
    } else {
        owned_fds = task.join("fd");
        &owned_fds
    };

    let matches_fd = |path: &Path| {
        let mut link_buf = [0_u8; 64];
        let is_match = match agent_sandbox_sysutil::readlink_into(path, &mut link_buf) {
            Ok(Some(len)) => &link_buf[..len] == needle.as_bytes(),
            Ok(None) => fs::read_link(path).is_ok_and(|link| link.as_os_str() == needle_os),
            Err(_) => false,
        };
        is_match && fs::metadata(path).is_ok_and(|metadata| metadata.ino() == inode)
    };

    if let Some(fd) = fd_hint {
        if let Some(hint_buf) = StackBuf::<80>::try_fmt(format_args!("{}/{fd}", fds.display())) {
            if matches_fd(hint_buf.as_path()) {
                return Some(fd);
            }
        } else if matches_fd(&fds.join(fd.to_string())) {
            return Some(fd);
        }
    }

    fs::read_dir(fds).ok()?.flatten().find_map(|fd| {
        let number = fd.file_name().to_str()?.parse::<u32>().ok()?;
        let is_match = if let Some(fd_buf) =
            StackBuf::<80>::try_fmt(format_args!("{}/{number}", fds.display()))
        {
            matches_fd(fd_buf.as_path())
        } else {
            matches_fd(&fd.path())
        };
        is_match.then_some(number)
    })
}

fn process_candidates(
    inode: SocketInode,
    expected_uid: u32,
    tuple: SocketTuple,
) -> OwnerResolution<OwnerSnapshot> {
    let Ok(processes) = fs::read_dir("/proc") else {
        return OwnerResolution::Missing;
    };

    let mut owner = None;

    for process in processes.flatten() {
        let name = process.file_name();

        let Some(pid) = name.to_str().and_then(|value| value.parse::<u32>().ok()) else {
            continue;
        };

        let Some(start_time) = process_start_time_ticks(pid) else {
            continue;
        };

        let Some(TaskSocketDescriptor { task, fd }) =
            process_socket_descriptor(pid, inode.get(), None)
        else {
            continue;
        };

        if process_start_time_ticks(pid) != Some(start_time) {
            continue;
        }

        // A transferred socket remains a holder even if its recipient no longer
        // has the creator UID. Never turn that sharing into a unique owner.
        if !task_has_uid(task.as_path(), expected_uid) || owner.is_some() {
            return OwnerResolution::Ambiguous;
        }

        let Ok(process_identity) = ProcessIdentity::new(pid, expected_uid, start_time) else {
            continue;
        };

        owner = Some(OwnerSnapshot::new(
            SocketIdentity::new(process_identity, inode),
            tuple,
            fd,
        ));
    }

    owner.map_or(OwnerResolution::Missing, OwnerResolution::Unique)
}

fn task_has_uid(task: &Path, expected_uid: u32) -> bool {
    crate::internal::with_proc_status_field(task, "Uid:", |values| {
        values
            .split_whitespace()
            .any(|value| value.parse::<u32>() == Ok(expected_uid))
    })
    .unwrap_or(false)
}

/// Read the kernel start-time discriminator used to distinguish reused PIDs.
#[must_use]
pub fn process_start_time_ticks(pid: u32) -> Option<u64> {
    let path_buf = StackBuf::<32>::try_fmt(format_args!("/proc/{pid}/stat"))?;
    let mut raw = [0_u8; 512];
    let owned;
    let stat = if let Some(len) = read_small_file_into(path_buf.as_path(), &mut raw).ok()? {
        std::str::from_utf8(&raw[..len]).ok()?
    } else {
        owned = fs::read_to_string(path_buf.as_path()).ok()?;
        owned.as_str()
    };
    let end_comm = stat.rfind(')')?;

    stat.get(end_comm + 1..)?
        .split_whitespace()
        .nth(19)?
        .parse()
        .ok()
}

/// Format an address and port as used by `/proc/net/{tcp,udp}`.
fn proc_addr_field(ip: IpAddr, port: u16) -> StackBuf<40> {
    let (v4, v6);
    let octets: &[u8] = match ip {
        IpAddr::V4(ip) => {
            v4 = ip.octets();
            &v4
        }
        IpAddr::V6(ip) => {
            v6 = ip.octets();
            &v6
        }
    };
    let mut out = StackBuf::<40>::new();
    for chunk in octets.chunks(4) {
        for byte in chunk.iter().rev() {
            let _ = write!(&mut out, "{byte:02X}");
        }
    }
    let _ = write!(&mut out, ":{port:04X}");
    out
}
