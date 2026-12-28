//! Permission decisions for fanotify open events.
//!
//! A [`PermissionGate`] carries one permission event to its answer: the
//! monitor's own opens first, then the local policy replica, then the opener's
//! cgroup, then policyd. It owns the ignore marks derived from static allows
//! and revokes them when the policy changes.

use std::{
    collections::HashSet,
    fs::File,
    io::{self, Read},
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::fs::FileExt,
    },
    path::{Path, PathBuf},
    str::SplitWhitespace,
    sync::{
        Arc, Mutex, RwLockWriteGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use agent_sandbox_core::{
    FileAccess, FilesystemReplica, InodeIdentity, LocalFilesystem, PathResolution,
    PersistentRpcClient, PolicydRpc, REFRESH_INTERVAL, RequestContext, StaticPolicyAllow,
    open_flags_to_file_access,
};
use agent_sandbox_sysutil::{
    FAN_ALLOW, FAN_DENY, FAN_OPEN_EXEC_PERM, FAN_OPEN_PERM, FanotifyResponse,
    fanotify_flush_inode_marks, fanotify_mark_ignore, fanotify_response_bytes,
};
use nix::{
    fcntl::{OFlag, openat, readlinkat},
    sys::stat::{FileStat, Mode, SFlag, fstat},
};

use crate::MonitorClient;

/// Host procfs directory opened before `setns` into a sandbox mount namespace.
///
/// Fanotify reports PIDs in the listener's PID namespace (host). After `setns`,
/// the mounted `/proc` belongs to the sandbox and may use different PID
/// assignments, so every procfs lookup must be relative to this saved fd.
pub struct HostProc {
    dir: File,
}

impl HostProc {
    /// Open the procfs mounted at `/proc` in the current mount namespace.
    ///
    /// # Errors
    /// Returns the error from opening `/proc`.
    pub fn open() -> io::Result<Self> {
        Ok(Self {
            dir: File::open("/proc")?,
        })
    }

    fn with_relative_path<R>(pid: i32, leaf: &str, f: impl FnOnce(&Path) -> R) -> R {
        if let Some(buf) = agent_sandbox_core::StackBuf::<64>::try_fmt(format_args!("{pid}/{leaf}"))
        {
            f(buf.as_path())
        } else {
            let owned = PathBuf::from(format!("{pid}/{leaf}"));
            f(&owned)
        }
    }

    /// Open `/proc/<pid>/<leaf>` read-only.
    ///
    /// # Errors
    /// Returns the error from opening the entry.
    pub fn open_entry(&self, pid: i32, leaf: &str) -> io::Result<File> {
        let fd = Self::with_relative_path(pid, leaf, |rel| {
            openat(
                &self.dir,
                rel,
                OFlag::O_RDONLY | OFlag::O_CLOEXEC,
                Mode::empty(),
            )
        })?;
        Ok(File::from(fd))
    }

    fn read_to_string(&self, pid: i32, leaf: &str) -> io::Result<String> {
        let mut content = String::new();
        self.open_entry(pid, leaf)?.read_to_string(&mut content)?;
        Ok(content)
    }

    /// Target of the symlink `/proc/<pid>/<leaf>`.
    ///
    /// # Errors
    /// Returns the error from reading the link.
    pub fn read_link(&self, pid: i32, leaf: &str) -> io::Result<PathBuf> {
        Self::with_relative_path(pid, leaf, |rel| {
            readlinkat(&self.dir, rel).map(PathBuf::from)
        })
        .map_err(io::Error::from)
    }

    fn read_self_fd_link_into<'a>(
        &self,
        fd: i32,
        buf: &'a mut [u8],
    ) -> io::Result<std::borrow::Cow<'a, Path>> {
        use std::os::unix::ffi::OsStrExt;
        let rel = agent_sandbox_core::StackBuf::<24>::try_fmt(format_args!("self/fd/{fd}"))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "fd path overflow"))?;
        match agent_sandbox_sysutil::readlinkat_into(self.dir.as_fd(), rel.as_path(), buf)? {
            Some(len) => Ok(std::borrow::Cow::Borrowed(Path::new(
                std::ffi::OsStr::from_bytes(&buf[..len]),
            ))),
            None => Ok(std::borrow::Cow::Owned(PathBuf::from(readlinkat(
                &self.dir,
                rel.as_path(),
            )?))),
        }
    }

    fn read_memory(&self, pid: i32, addr: u64, buf: &mut [u8]) -> io::Result<()> {
        self.open_entry(pid, "mem")?.read_exact_at(buf, addr)
    }

    /// Thread group id for `pid` (accepts either a tid or tgid).
    fn thread_group_id(&self, pid: i32) -> Option<i32> {
        self.status_pid_field(pid, "Tgid:")
    }

    /// Parent pid of `pid` as seen from the host pid namespace.
    #[must_use]
    pub fn parent_pid(&self, pid: i32) -> Option<i32> {
        self.status_pid_field(pid, "PPid:")
    }

    fn status_pid_field(&self, pid: i32, field: &str) -> Option<i32> {
        if pid <= 0 {
            return None;
        }
        let mut file = self.open_entry(pid, "status").ok()?;
        let mut buf = [0_u8; 512];
        let mut filled = 0_usize;
        let field_bytes = field.as_bytes();

        loop {
            let n = match file.read(&mut buf[filled..]) {
                Ok(0) => return parse_status_pid_line(&buf[..filled], field_bytes),
                Ok(n) => n,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return None,
            };
            filled += n;
            let slice = &buf[..filled];
            let mut start = 0;
            while let Some(rel_nl) = slice[start..].iter().position(|&b| b == b'\n') {
                let line = &slice[start..start + rel_nl];
                if let Some(val) = parse_status_pid_line(line, field_bytes) {
                    return Some(val);
                }
                start += rel_nl + 1;
            }
            if start > 0 {
                buf.copy_within(start..filled, 0);
                filled -= start;
            } else if filled == buf.len() {
                // Single line longer than 512 bytes: fall back to full string
                // read.
                drop(file);
                return self
                    .read_to_string(pid, "status")
                    .ok()?
                    .lines()
                    .find_map(|line| line.strip_prefix(field))
                    .and_then(|rest| rest.trim().parse().ok());
            }
        }
    }
}

/// Immutable cgroup identity captured from the sandbox root before `setns`.
///
/// A process remains in its cgroup after daemonisation/reparenting, while its
/// `PPid` ancestry can immediately point at an unrelated host process.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CgroupPath {
    path: String,
}

impl CgroupPath {
    /// The cgroup v2 path of `pid`, or `None` when it cannot be read.
    #[must_use]
    pub fn read(host_proc: &HostProc, pid: i32) -> Option<Self> {
        let path = host_proc
            .read_to_string(pid, "cgroup")
            .ok()?
            .lines()
            .find_map(|line| {
                let (hierarchy, path) = line.split_once("::")?;
                (hierarchy == "0" && !path.is_empty()).then(|| path.to_string())
            })?;
        Some(Self { path })
    }

    fn contains(&self, host_proc: &HostProc, pid: i32) -> Option<bool> {
        let mut file = host_proc.open_entry(pid, "cgroup").ok()?;
        let mut raw = [0_u8; 512];
        let mut filled = 0_usize;
        let overflowed = loop {
            if filled == raw.len() {
                let mut extra = [0_u8; 1];
                match file.read(&mut extra) {
                    Ok(0) => break false,
                    Ok(_) => break true,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => return None,
                }
            }
            match file.read(&mut raw[filled..]) {
                Ok(0) => break false,
                Ok(n) => filled += n,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
        };
        if !overflowed {
            let text = std::str::from_utf8(&raw[..filled]).ok()?;
            let found = text.lines().find_map(|line| {
                let (hierarchy, path) = line.split_once("::")?;
                (hierarchy == "0" && !path.is_empty()).then_some(path)
            })?;
            return Some(found == self.path);
        }
        Some(Self::read(host_proc, pid)?.path == self.path)
    }
}

/// Path of a fanotify permission event and how far it is resolved.
struct EventPath<'a> {
    path: std::borrow::Cow<'a, str>,
    resolution: PathResolution,
}

/// Syscall number and remaining register arguments from `/proc/<pid>/syscall`.
struct SyscallCall<'a> {
    nr: i64,
    args: SplitWhitespace<'a>,
}

fn parse_syscall_call(content: &str) -> Option<SyscallCall<'_>> {
    let content = content.trim();
    if content == "running" {
        return None;
    }
    let mut args = content.split_whitespace();
    let nr: i64 = args.next()?.parse().ok()?;
    // `0` = idle, `-1` = blocked but not in a syscall (`proc_pid_syscall(5)`).
    (nr > 0).then_some(SyscallCall { nr, args })
}

/// Parse the pathname from a blocked open-family syscall in
/// `/proc/<tid>/syscall`.
fn parse_open_syscall_path(host_proc: &HostProc, trace_pid: i32, content: &str) -> Option<PathBuf> {
    let mut call = parse_syscall_call(content)?;
    let (dirfd, path_arg) = match call.nr {
        n if n == libc::SYS_open || n == libc::SYS_creat => {
            (i64::from(libc::AT_FDCWD), call.args.next()?)
        }
        n if n == libc::SYS_openat || n == libc::SYS_openat2 => (
            i64::try_from(parse_proc_syscall_arg(call.args.next()?)?).ok()?,
            call.args.next()?,
        ),
        _ => return None,
    };
    let path_ptr = parse_proc_syscall_arg(path_arg)?;
    let path = agent_sandbox_sysutil::read_tracee_path_ptr_into_with(
        |addr, buf| read_tracee_bytes_into(host_proc, trace_pid, addr, buf),
        path_ptr,
    )
    .ok()??;
    if path.is_absolute() {
        return Some(path);
    }
    let link = if dirfd == i64::from(libc::AT_FDCWD) {
        host_proc.read_link(trace_pid, "cwd")
    } else {
        let leaf = agent_sandbox_core::StackBuf::<24>::try_fmt(format_args!("fd/{dirfd}"))?;
        host_proc.read_link(trace_pid, leaf.as_str().ok()?)
    };
    Some(link.ok()?.join(path))
}

/// Read the blocked tracee's open syscall args from `/proc/{pid}/syscall`.
///
/// During a `FAN_OPEN_PERM` event the open is blocked: the tracee's fd
/// does not exist yet, and the fanotify event fd is always `O_RDONLY`.
/// The only reliable way to learn the real access mode (or path) is to
/// read the syscall arguments from `/proc/{pid}/syscall`, which the kernel
/// exposes while the task is blocked inside the syscall.
///
/// `FAN_REPORT_TID` identifies the exact opener. The event may reach the
/// monitor before that thread sleeps, when procfs still reports `running`.
/// Wait briefly for its syscall snapshot; another thread's arguments cannot
/// establish this opener's access.
fn syscall_lookup<T>(
    host_proc: &HostProc,
    trace_pid: i32,
    parse: fn(&HostProc, i32, &str) -> Option<T>,
) -> Option<T> {
    if trace_pid <= 0 {
        return None;
    }
    let file = host_proc.open_entry(trace_pid, "syscall").ok()?;
    // The procfs record contains at most nine 64-bit numeric fields. Reject
    // incomplete records rather than classifying truncated arguments.
    let mut buffer = [0u8; 256];
    let mut deadline = None;
    loop {
        let length = file.read_at(&mut buffer, 0).ok()?;
        let content = std::str::from_utf8(&buffer[..length]).ok()?;
        if !content.ends_with('\n') {
            return None;
        }
        if content.trim() != "running" {
            return parse(host_proc, trace_pid, content);
        }
        let deadline = deadline.get_or_insert_with(|| {
            std::time::Instant::now() + std::time::Duration::from_millis(10)
        });
        if std::time::Instant::now() >= *deadline {
            return None;
        }
        std::thread::sleep(std::time::Duration::from_micros(50));
    }
}

/// Best-effort path for a fanotify permission event: event fd first (the
/// kernel reports it canonical), then the blocked tracee's open syscall args.
/// An open follows a final symlink and policy matching does not, so the
/// latter is resolved here.
fn resolve_blocked_open_path<'a>(
    host_proc: &HostProc,
    trace_pid: i32,
    event_fd: &OwnedFd,
    scratch: &'a mut [u8; 4096],
) -> Option<EventPath<'a>> {
    if let Ok(path) = host_proc.read_self_fd_link_into(event_fd.as_fd().as_raw_fd(), scratch) {
        let path_str = match path {
            std::borrow::Cow::Borrowed(p) => match p.to_str() {
                Some(s) => std::borrow::Cow::Borrowed(s),
                None => std::borrow::Cow::Owned(p.to_string_lossy().into_owned()),
            },
            std::borrow::Cow::Owned(p) => std::borrow::Cow::Owned(
                p.into_os_string()
                    .into_string()
                    .unwrap_or_else(|path| path.to_string_lossy().into_owned()),
            ),
        };
        return Some(EventPath {
            path: path_str,
            resolution: PathResolution::Canonical,
        });
    }
    syscall_lookup(host_proc, trace_pid, parse_open_syscall_path).map(|path| EventPath {
        path: std::borrow::Cow::Owned(
            std::fs::canonicalize(&path)
                .unwrap_or(path)
                .to_string_lossy()
                .into_owned(),
        ),
        resolution: PathResolution::Unresolved,
    })
}

/// Read bytes from a tracee's address space into `buf` via `process_vm_readv`,
/// falling back to `/proc/<pid>/mem` when the syscall is unavailable.
fn read_tracee_bytes_into(
    host_proc: &HostProc,
    pid: i32,
    addr: u64,
    buf: &mut [u8],
) -> io::Result<usize> {
    agent_sandbox_sysutil::read_tracee_bytes_into_with(
        pid.cast_unsigned(),
        addr,
        buf,
        |addr, dst| host_proc.read_memory(pid, addr, dst),
    )
}

fn parse_status_pid_line(line: &[u8], field: &[u8]) -> Option<i32> {
    let rest = line.strip_prefix(field)?;
    std::str::from_utf8(rest).ok()?.trim().parse().ok()
}

/// Parse one hex argument from `/proc/<pid>/syscall` (`proc_pid_syscall(5)`).
fn parse_proc_syscall_arg(word: &str) -> Option<u64> {
    let word = word.trim();
    u64::from_str_radix(word.strip_prefix("0x").unwrap_or(word), 16).ok()
}

/// `open(2)` / `openat(2)` pass flags as a signed `int`; procfs and
/// `struct open_how` expose a full 64-bit word.
fn u64_to_open_flags(raw: u64) -> Option<i32> {
    i32::try_from(raw)
        .ok()
        .or_else(|| i32::try_from(raw & 0xFFFF_FFFF).ok())
}

/// Classify a blocked syscall that generated an open permission event.
///
/// Layout per `proc_pid_syscall(5)`: `nr arg0 arg1 ... arg5 sp pc`, where each
/// `argN` is the corresponding syscall argument register in ABI order
/// (`openat(2)`: arg0 `dirfd`, arg1 `pathname`, arg2 `flags`, arg3 `mode`;
/// `openat2(2)`: arg2 `struct open_how *`; `open(2)`: arg1 `flags`).
///
/// Syscall numbers come from `libc::SYS_*` (per-arch). Kept in sync with
/// `syscall-broker` `read_tracee_open_flags_mode`.
fn parse_open_syscall_access(
    host_proc: &HostProc,
    trace_pid: i32,
    content: &str,
) -> Option<FileAccess> {
    let mut call = parse_syscall_call(content)?;
    match call.nr {
        // open(const char *pathname, int flags, mode_t mode)
        n if n == libc::SYS_open => Some(open_flags_to_file_access(u64_to_open_flags(
            parse_proc_syscall_arg(call.args.nth(1)?)?,
        )?)),
        // openat(int dirfd, const char *pathname, int flags, mode_t mode)
        n if n == libc::SYS_openat => Some(open_flags_to_file_access(u64_to_open_flags(
            parse_proc_syscall_arg(call.args.nth(2)?)?,
        )?)),
        // openat2(int dirfd, const char *pathname, struct open_how *how, size_t
        // size)
        n if n == libc::SYS_openat2 => {
            let how_ptr = parse_proc_syscall_arg(call.args.nth(2)?)?;
            if how_ptr == 0 {
                return None;
            }
            let mut bytes = [0_u8; 24];
            let n = read_tracee_bytes_into(host_proc, trace_pid, how_ptr, &mut bytes).ok()?;
            // First eight bytes of `struct open_how`: `__u64 flags`.
            let flags =
                u64_to_open_flags(u64::from_ne_bytes(bytes.get(..n.min(8))?.try_into().ok()?))?;
            Some(open_flags_to_file_access(flags))
        }
        // creat(const char *pathname, mode_t mode) — open(2) with
        // O_WRONLY|O_CREAT|O_TRUNC
        n if n == libc::SYS_creat => Some(FileAccess::Write),
        // do_open_execat opens executables and interpreters with __FMODE_EXEC.
        // fsnotify sends OPEN_EXEC_PERM and OPEN_PERM separately for that open;
        // both occur inside execve/execveat, which have no open-flags argument.
        n if n == libc::SYS_execve || n == libc::SYS_execveat => Some(FileAccess::Execute),
        _ => None,
    }
}

/// Translate a fanotify event mask to the corresponding `FileAccess`.
fn mask_to_access(host_proc: &HostProc, mask: u64, pid: i32) -> FileAccess {
    if mask & FAN_OPEN_EXEC_PERM != 0 {
        return FileAccess::Execute;
    }
    if mask & FAN_OPEN_PERM != 0 {
        // The fanotify event fd is always opened O_RDONLY, so fdinfo on
        // it always yields Read regardless of the tracee's intent. The
        // tracee's own fd does not exist yet (the open is blocked).
        // Read the blocked syscall args from /proc/{pid}/syscall to get
        // the real open flags.
        return syscall_lookup(host_proc, pid, parse_open_syscall_access).unwrap_or_else(|| {
            tracing::warn!(
                pid,
                mask = format_args!("{mask:#x}"),
                "open syscall flags unavailable, defaulting to read_write"
            );
            FileAccess::ReadWrite
        });
    }
    FileAccess::All
}

/// Answer to one permission event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Answer {
    /// The open proceeds.
    Allow,
    /// The open fails.
    Deny,
}

/// One fanotify permission event, owned until its answer.
pub struct PermissionEvent {
    /// Event mask reported by the kernel.
    pub mask: u64,
    /// Thread id of the opener in the host pid namespace.
    pub pid: i32,
    /// Descriptor the kernel opened on the file being opened.
    pub event_fd: OwnedFd,
}

/// Maximum tracked ignore-marked paths.
pub const IGNORE_MARK_CAP: usize = 65536;

/// Ignore marks for statically allowed files the sandbox can never write.
pub struct IgnoreMarks {
    readonly_devices: HashSet<u64>,
    marked: Mutex<HashSet<InodeIdentity>>,
    cap_warned: AtomicBool,
}

impl IgnoreMarks {
    /// Track ignore marks for regular files on `readonly_devices` and for
    /// root-owned ones.
    #[must_use]
    pub fn new(readonly_devices: HashSet<u64>) -> Self {
        Self {
            readonly_devices,
            marked: Mutex::new(HashSet::new()),
            cap_warned: AtomicBool::new(false),
        }
    }
}

/// Decision counters. Relaxed atomics: workers bump them on the hot path
/// while the control loop samples them for the periodic log line.
#[derive(Debug, Default)]
struct Stats {
    events: AtomicU64,
    local_answers: AtomicU64,
    policyd_calls: AtomicU64,
    marks_added: AtomicU64,
    marks_flushed: AtomicU64,
}

/// Decides the permission events of one sandbox.
///
/// A static allow is answered and marked under the policy read lock, and a
/// policy generation is replaced only under the write lock after the marks
/// are flushed, so no mark outlives the rules that granted it.
pub struct PermissionGate {
    /// Fanotify group descriptor events are read from and answered through.
    pub fan_fd: OwnedFd,
    /// Pid of the monitor, whose own opens are always allowed.
    pub self_pid: i32,
    /// Cgroup of the sandbox; openers outside it are allowed unchecked.
    pub sandbox_cgroup: CgroupPath,
    /// Host procfs, for the pids fanotify reports.
    pub host_proc: HostProc,
    /// Request context sent with every policyd request.
    pub ctx: RequestContext<'static>,
    /// Path of the policyd socket.
    pub socket_path: PathBuf,
    /// Local copy of the sandbox's filesystem policy.
    pub policy: FilesystemReplica,
    /// Ignore marks, or `None` to keep every permission event flowing.
    pub ignore_marks: Option<IgnoreMarks>,
    stats: Stats,
    /// Ids of openers proven to belong to the sandbox cgroup, shared by every
    /// worker. Only membership is kept, never an answer: a member's event is
    /// then decided by the policy replica and policyd, so a reused id that
    /// now names another process gets no grant from this set, and policy
    /// revocation (the replica and policyd) is the only path that matters.
    sandbox_pids: Mutex<HashSet<i32>>,
}

/// Where the opener of an event stands relative to the sandbox cgroup.
enum Opener {
    Member,
    Outsider,
    Unreadable,
}

/// An open the local policy allows, with what its answer and mark need.
struct StaticOpen<'a> {
    policy: &'a LocalFilesystem,
    path: &'a EventPath<'a>,
    event_fd: &'a OwnedFd,
    mask: u64,
    stat: Option<&'a FileStat>,
}

/// No event is answered from the policy, and no mark installed, until this
/// drops.
#[must_use]
pub struct GrantsRevoked<'gate> {
    _policy: RwLockWriteGuard<'gate, Arc<LocalFilesystem>>,
}

/// What a [`PermissionGate`] is built from.
pub struct GateSetup {
    /// The fanotify group whose events the gate answers.
    pub fan_fd: OwnedFd,
    /// The monitor's own pid.
    pub self_pid: i32,
    /// The cgroup whose members are the sandbox.
    pub sandbox_cgroup: CgroupPath,
    /// The host procfs openers are looked up in.
    pub host_proc: HostProc,
    /// The sandbox's request context.
    pub ctx: RequestContext<'static>,
    /// The policyd socket.
    pub socket_path: PathBuf,
    /// The local copy of the sandbox's filesystem policy.
    pub policy: FilesystemReplica,
    /// Ignore marks for static allows, when they may be installed.
    pub ignore_marks: Option<IgnoreMarks>,
}

impl PermissionGate {
    /// Construct a gate for one sandbox.
    #[must_use]
    pub fn new(setup: GateSetup) -> Self {
        let GateSetup {
            fan_fd,
            self_pid,
            sandbox_cgroup,
            host_proc,
            ctx,
            socket_path,
            policy,
            ignore_marks,
        } = setup;
        Self {
            fan_fd,
            self_pid,
            sandbox_cgroup,
            host_proc,
            ctx,
            socket_path,
            policy,
            ignore_marks,
            stats: Stats::default(),
            sandbox_pids: Mutex::new(HashSet::new()),
        }
    }

    /// Log the decision counters as one structured line.
    pub fn log_stats(&self, reason: &str) {
        let s = |c: &AtomicU64| c.load(Ordering::Relaxed);
        tracing::info!(
            events = s(&self.stats.events),
            local_answers = s(&self.stats.local_answers),
            policyd_calls = s(&self.stats.policyd_calls),
            marks_added = s(&self.stats.marks_added),
            marks_flushed = s(&self.stats.marks_flushed),
            reason,
            "fsmon decisions",
        );
    }

    /// A worker with its own policyd connection and async runtime.
    ///
    /// # Errors
    /// Returns the error from creating the worker's async runtime.
    pub fn worker(&self) -> io::Result<Worker<'_>> {
        Ok(Worker {
            gate: self,
            runtime: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?,
            rpc: MonitorClient::new(self.socket_path.clone()),
            path_scratch: Box::new([0_u8; 4096]),
        })
    }

    /// Refetch the policy from policyd every [`REFRESH_INTERVAL`] until `stop`
    /// returns true, blocking the caller. A changed policy revokes the ignore
    /// marks before it answers any event.
    ///
    /// # Errors
    /// Returns the error from creating the snapshot source's async runtime.
    pub fn follow_policy(
        &self,
        stop: impl Fn() -> bool,
        stop_sandbox: impl Fn() -> io::Result<()>,
        request_shutdown: impl Fn(),
    ) -> io::Result<()> {
        let mut source = PolicydRpc::new(
            PersistentRpcClient::new(self.socket_path.clone()),
            self.ctx.borrowed(),
        )?;
        self.policy.follow(&mut source, REFRESH_INTERVAL, stop, || {
            self.flush_or_stop_sandbox(&stop_sandbox, &request_shutdown);
        });
        Ok(())
    }

    /// Revoke every ignore mark. No event is answered from the policy, and so
    /// no mark is installed, until the returned guard drops.
    pub fn revoke_grants(
        &self,
        stop_sandbox: impl Fn() -> io::Result<()>,
        request_shutdown: impl Fn(),
    ) -> GrantsRevoked<'_> {
        let policy = self.policy.lock_exclusive();
        self.flush_or_stop_sandbox(&stop_sandbox, &request_shutdown);
        GrantsRevoked { _policy: policy }
    }

    fn answer(&self, event_fd: &OwnedFd, answer: Answer) {
        let response = FanotifyResponse {
            fd: event_fd.as_raw_fd(),
            response: match answer {
                Answer::Allow => FAN_ALLOW,
                Answer::Deny => FAN_DENY,
            },
        };
        if let Err(error) = nix::unistd::write(&self.fan_fd, fanotify_response_bytes(&response)) {
            tracing::warn!(%error, "failed to send fanotify response");
        }
    }

    fn answer_locally(&self, event_fd: &OwnedFd, answer: Answer) {
        self.stats.local_answers.fetch_add(1, Ordering::Relaxed);
        self.answer(event_fd, answer);
    }

    /// Classify the opener of an event by its cgroup. Costs procfs reads
    /// until the opener is known to be a member.
    fn opener(&self, pid: i32) -> Opener {
        if self
            .sandbox_pids
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .contains(&pid)
        {
            return Opener::Member;
        }
        let process_pid = self.host_proc.thread_group_id(pid).unwrap_or(pid);
        match self.sandbox_cgroup.contains(&self.host_proc, process_pid) {
            Some(true) => {
                self.sandbox_pids
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .insert(pid);
                Opener::Member
            }
            Some(false) => Opener::Outsider,
            None => Opener::Unreadable,
        }
    }

    /// Whether the sandbox can never open the file for writing: a regular
    /// file on a read-only superblock, or one owned by root without group or
    /// other write bits (the unprivileged sandbox user cannot chmod it, and
    /// the group bits cap any ACL). The kernel rejects a write open of such a
    /// file before it raises the permission event.
    fn unwritable_by_sandbox(&self, stat: &FileStat) -> bool {
        let regular = stat.st_mode & SFlag::S_IFMT.bits() == SFlag::S_IFREG.bits();
        let read_only_device = self
            .ignore_marks
            .as_ref()
            .is_some_and(|ignore| ignore.readonly_devices.contains(&stat.st_dev));

        regular && (read_only_device || (stat.st_uid == 0 && stat.st_mode & 0o022 == 0))
    }

    /// Allow an open that `open.policy` covers, and mark its inode. `open`
    /// borrows the read guard's generation, so it cannot be replaced, and its
    /// marks flushed, between the rule lookup and the mark.
    ///
    /// `granted` is the access the caller already proved allowed. An exec is
    /// marked before it is answered: the opener's paired open event would
    /// otherwise race the mark and raise a second round. Every other open is
    /// answered first so the opener resumes sooner.
    fn allow_statically(&self, open: &StaticOpen<'_>, granted: Option<FileAccess>) {
        let exec = open.mask & FAN_OPEN_EXEC_PERM != 0;
        if exec {
            self.maybe_mark_static_allow(open, granted);
        }
        self.answer_locally(open.event_fd, Answer::Allow);
        if !exec {
            self.maybe_mark_static_allow(open, granted);
        }
    }

    /// Mark regular files the sandbox can never write (see
    /// [`Self::unwritable_by_sandbox`]). Every hard link shares the content
    /// this open proved readable, and callers never mark a denied inode; a
    /// policy change that can take a grant away flushes the marks. A path
    /// that is already marked is marked again: the kernel may have evicted
    /// the mark, and marking is idempotent.
    fn maybe_mark_static_allow(&self, open: &StaticOpen<'_>, granted: Option<FileAccess>) {
        let (Some(ignore), Some(stat)) = (&self.ignore_marks, open.stat) else {
            return;
        };
        if !self.unwritable_by_sandbox(stat) {
            return;
        }
        let static_allow = open.policy.allow();
        let fs_path = Path::new(open.path.path.as_ref());
        let allowed = |access| {
            granted == Some(access) || static_allow.allows(fs_path, access, open.path.resolution)
        };
        let mut ignored = 0;
        if allowed(FileAccess::Read) {
            ignored |= FAN_OPEN_PERM;
        }
        if allowed(FileAccess::Execute) {
            ignored |= FAN_OPEN_EXEC_PERM;
        }
        if ignored == 0 {
            return;
        }

        let inode = InodeIdentity {
            inode: stat.st_ino,
            device: stat.st_dev,
        };
        let mut marked = ignore
            .marked
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let known = marked.contains(&inode);
        if !known && marked.len() >= IGNORE_MARK_CAP {
            if !ignore.cap_warned.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    cap = IGNORE_MARK_CAP,
                    "ignore-mark set full; no further paths will be marked"
                );
            }
            return;
        }

        // The event pins the inode even if its pathname changes.
        match fanotify_mark_ignore(&self.fan_fd, open.event_fd, ignored) {
            Ok(()) => {
                if !known {
                    marked.insert(inode);
                }
                drop(marked);
                self.stats.marks_added.fetch_add(1, Ordering::Relaxed);
            }
            Err(error) => {
                drop(marked);
                tracing::debug!(path = %open.path.path, %error, "ignore mark failed; events for this path keep flowing");
            }
        }
    }

    /// Flush all inode marks, including those whose pathname changed. Runs
    /// under the policy write lock, which excludes new marks.
    fn flush_ignore_marks(&self, ignore: &IgnoreMarks) -> io::Result<()> {
        let mut marked = ignore
            .marked
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if !marked.is_empty() {
            fanotify_flush_inode_marks(&self.fan_fd)?;
            let flushed = marked.len() as u64;
            marked.clear();
            drop(marked);
            self.stats
                .marks_flushed
                .fetch_add(flushed, Ordering::Relaxed);
        }
        Ok(())
    }

    /// An unremovable ignore mark must not survive as an unrevocable grant,
    /// so a failed flush stops the sandbox.
    fn flush_or_stop_sandbox(
        &self,
        stop_sandbox: &impl Fn() -> io::Result<()>,
        request_shutdown: &impl Fn(),
    ) {
        const MAX_FLUSH_STOP_ATTEMPTS: usize = 10;
        let Some(ignore) = &self.ignore_marks else {
            return;
        };
        for _ in 0..MAX_FLUSH_STOP_ATTEMPTS {
            let Err(error) = self.flush_ignore_marks(ignore) else {
                return;
            };
            tracing::error!(%error, "cannot revoke inode grants; stopping sandbox");
            match stop_sandbox() {
                Ok(()) => return,
                Err(error) => {
                    tracing::error!(%error, "cannot stop sandbox after mark flush failure");
                }
            }
            std::thread::sleep(REFRESH_INTERVAL);
        }
        tracing::error!("exhausted flush/stop retries; requesting monitor shutdown");
        request_shutdown();
    }
}

/// One worker's decisions for a [`PermissionGate`].
pub struct Worker<'gate> {
    gate: &'gate PermissionGate,
    runtime: tokio::runtime::Runtime,
    rpc: MonitorClient,
    path_scratch: Box<[u8; 4096]>,
}

impl Worker<'_> {
    /// Decide `event` and answer it through the kernel exactly once,
    /// installing an ignore mark for a statically allowed open. An
    /// unresolvable path, a policyd error and any reply but an allow are
    /// denied.
    pub fn decide(&mut self, event: PermissionEvent) {
        let gate = self.gate;
        let PermissionEvent {
            mask,
            pid,
            event_fd,
        } = event;

        gate.stats.events.fetch_add(1, Ordering::Relaxed);

        // The monitor's own opens are answered from process identity, so no
        // ignore mark applies here.
        if pid == gate.self_pid {
            gate.answer_locally(&event_fd, Answer::Allow);
            return;
        }

        let Some(path) =
            resolve_blocked_open_path(&gate.host_proc, pid, &event_fd, &mut self.path_scratch)
        else {
            let answer = match gate.opener(pid) {
                Opener::Outsider => Answer::Allow,
                Opener::Unreadable => Answer::Deny,
                Opener::Member => {
                    tracing::warn!(pid, "path resolution failed, denying (fail-closed)");
                    Answer::Deny
                }
            };
            gate.answer_locally(&event_fd, answer);
            return;
        };

        let access = {
            let policy = gate.policy.read();
            let stat = fstat(&event_fd).ok();
            let inode_check = stat
                .as_ref()
                .is_none_or(|stat| needs_inode_check(stat, &policy));
            let open = StaticOpen {
                policy: &policy,
                path: &path,
                event_fd: &event_fd,
                mask,
                stat: stat.as_ref(),
            };
            let static_allow = policy.allow();
            let fs_path = Path::new(path.path.as_ref());
            if !inode_check {
                if !open_needs_access_lookup(mask, &path, static_allow) {
                    gate.allow_statically(&open, None);
                    return;
                }
                // The open cannot be a write, so a read grant covers it
                // without recovering the access mode from the tracee. An
                // exec open is left to its own access.
                if mask & FAN_OPEN_EXEC_PERM == 0
                    && stat
                        .as_ref()
                        .is_some_and(|stat| gate.unwritable_by_sandbox(stat))
                    && static_allow.allows(fs_path, FileAccess::Read, path.resolution)
                {
                    gate.allow_statically(&open, Some(FileAccess::Read));
                    return;
                }
            }
            // A directory cannot be opened for writing: its open is a read,
            // and a traversal reports as one too.
            let directory = stat
                .as_ref()
                .is_some_and(|stat| stat.st_mode & SFlag::S_IFMT.bits() == SFlag::S_IFDIR.bits());
            let access = if directory {
                FileAccess::Read
            } else {
                mask_to_access(&gate.host_proc, mask, pid)
            };
            if !inode_check && static_allow.allows(fs_path, access, path.resolution) {
                gate.allow_statically(&open, Some(access));
                return;
            }
            drop(policy);
            access
        };

        match gate.opener(pid) {
            Opener::Outsider => {
                gate.answer_locally(&event_fd, Answer::Allow);
                return;
            }
            Opener::Unreadable => {
                gate.answer_locally(&event_fd, Answer::Deny);
                return;
            }
            Opener::Member => {}
        }

        gate.stats.policyd_calls.fetch_add(1, Ordering::Relaxed);

        tracing::debug!(path = %path.path, ?access, pid, "filesystem check");
        let reply = self.runtime.block_on(self.rpc.check_filesystem(
            Path::new(path.path.as_ref()),
            access,
            RequestContext {
                pid: u32::try_from(pid).ok(),
                ..gate.ctx.borrowed()
            },
        ));

        let answer = match &reply {
            Ok(reply) if reply.verdict.allowed => Answer::Allow,
            _ => Answer::Deny,
        };

        if answer == Answer::Deny {
            tracing::info!(path = %path.path, ?access, "denied by policy");
        }

        gate.answer(&event_fd, answer);
    }
}

/// Whether the blocked open's access mode must be recovered from the tracee.
///
/// A static rule granting read-write (or all) access covers every access a
/// non-exec open can request, so the verdict is already known and
/// `/proc/<pid>/syscall` need not be read. Execute events and narrower grants
/// still need the real flags: a read-only grant must not admit a write.
fn open_needs_access_lookup(
    mask: u64,
    path: &EventPath<'_>,
    static_allow: &StaticPolicyAllow,
) -> bool {
    if mask & FAN_OPEN_EXEC_PERM != 0 {
        return true;
    }

    !static_allow.allows_literal(
        Path::new(path.path.as_ref()),
        FileAccess::ReadWrite,
        path.resolution,
    )
}

/// Hard-linked regular files need policyd's deny-inode check when they alias
/// a denied inode, or when a link may postdate the denied inode set: `link`
/// updates the inode's ctime. Directory link counts describe subdirectories,
/// not file hard links.
fn needs_inode_check(stat: &FileStat, policy: &LocalFilesystem) -> bool {
    let changed_nanos = i128::from(stat.st_ctime) * 1_000_000_000 + i128::from(stat.st_ctime_nsec);

    SFlag::from_bits_truncate(stat.st_mode).contains(SFlag::S_IFREG)
        && stat.st_nlink != 1
        && policy.hard_link_needs_policyd(
            &InodeIdentity {
                inode: stat.st_ino,
                device: stat.st_dev,
            },
            changed_nanos,
        )
}
