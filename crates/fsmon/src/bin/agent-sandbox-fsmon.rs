//! Root fanotify monitor: setns into the sandbox mount namespace,
//! mark each mountpoint, then event-loop handling permission events.

use std::{
    ffi::CString,
    fs,
    fs::File,
    io,
    io::{Read, Seek, SeekFrom, Write},
    mem::size_of,
    os::{
        fd::{AsFd, OwnedFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Path, PathBuf},
    process,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use agent_sandbox_core::{
    FilesystemReplica, PersistentRpcClient, PolicydRpc, ProcessIds, wire_context,
};
use agent_sandbox_fsmon::permission::{
    CgroupPath, GateSetup, HostProc, IgnoreMarks, PermissionEvent, PermissionGate,
};
use agent_sandbox_sysutil::{
    FAN_OPEN_EXEC_PERM, FAN_OPEN_PERM, FanotifyEventMetadata, take_fanotify_event_fd,
};
use clap::Parser;
use nix::{
    errno::Errno,
    poll::{PollFd, PollFlags, PollTimeout, poll},
    sys::eventfd::EventFd,
};

#[derive(Parser, Debug)]
#[command(
    name = "agent-sandbox-fsmon",
    version,
    about = "fanotify filesystem policy monitor that brokers open() calls to policyd",
    long_about = r#"fanotify-based filesystem monitor that runs in the host mount namespace.
Given a target sandbox PID, it joins the sandbox mount namespace, marks every mount that overlaps the sandbox's working directory/home/project, and processes permission events for open and exec requests.
Each event is forwarded to policyd over a Unix domain socket and the verdict (allow/deny) is written back to the kernel via the fanotify response fd.

Normally spawned by policyd in response to an "agent-sandbox-fs-arm" request, not invoked directly.

EXAMPLES:
# Start a monitor for sandbox PID 12345 with the default policyd socket.
agent-sandbox-fsmon --pid 12345

# Override context for tools that do not export the AGENT_SANDBOX_* env vars.
agent-sandbox-fsmon \
    --pid 12345 \
    --cwd /home/user/project \
    --home /home/user \
    --project-root /home/user/project"#
)]
struct Cli {
    /// PID of the sandbox arm helper. The monitor joins the mount namespace of
    /// this PID and marks its filesystems.
    #[arg(long, value_name = "PID")]
    pid: u32,

    /// Path to the policyd Unix domain socket. fsmon forwards every fanotify
    /// permission event here and waits for an allow/deny verdict.
    #[arg(
        long,
        value_name = "SOCKET",
        default_value = "/run/agent-sandbox/policy.sock"
    )]
    socket: PathBuf,

    /// Working directory inside the sandbox. Used to scope per-project policy
    /// and to pick which mounts are marked. Defaults to the env var
    /// `AGENT_SANDBOX_CWD` if unset.
    #[arg(long, value_name = "DIR", env = "AGENT_SANDBOX_CWD")]
    cwd: Option<PathBuf>,

    /// Home directory inside the sandbox. Used to expand "~" in filesystem
    /// rules and to gate "global" scope. Defaults to the env var
    /// `AGENT_SANDBOX_HOME` if unset.
    #[arg(long, value_name = "DIR", env = "AGENT_SANDBOX_HOME")]
    home: Option<PathBuf>,

    /// Project root directory inside the sandbox. Required for "project" scope
    /// approvals to land in the right per-project policy file. Defaults to the
    /// env var `AGENT_SANDBOX_PROJECT_ROOT` if unset.
    #[arg(long, value_name = "DIR", env = "AGENT_SANDBOX_PROJECT_ROOT")]
    project_root: Option<PathBuf>,

    #[arg(
        long,
        value_name = "BOOL",
        action = clap::ArgAction::Set,
        default_value = "true",
        value_parser = clap::value_parser!(bool)
    )]
    fs_ignore_static_allows: bool,
}

// fanotify constants and event structs come from `agent_sandbox_sysutil`.

/// How long a finished sandbox's launcher may take to exit on its own before
/// it is killed.
const LAUNCHER_EXIT_GRACE: Duration = Duration::from_secs(1);

/// Process pidfds that bound the sandbox's lifetime.
///
/// The peer is the agent. Its parent is the broker or bwrap: when that dies
/// (the launcher was killed) the agent keeps a seccomp filter with no
/// listener, so the sandbox is over even though the peer lives. The launcher
/// is the outer bwrap. policyd kills the sandbox's scope once the launcher it
/// registered exits, so killing the launcher stops every process of the
/// sandbox.
struct SandboxLifetime {
    peer: OwnedFd,
    parent: OwnedFd,
    launcher: Option<OwnedFd>,
}

impl SandboxLifetime {
    fn open(host_proc: &HostProc, peer: u32) -> io::Result<Self> {
        let peer_pid = i32::try_from(peer).map_err(io::Error::other)?;
        let peer_fd = agent_sandbox_sysutil::pidfd_open(peer)?;
        let parent_pid = host_proc
            .parent_pid(peer_pid)
            .and_then(|parent| u32::try_from(parent).ok())
            .filter(|parent| *parent > 0)
            .ok_or_else(|| io::Error::other("cannot read the peer's parent pid"))?;
        let parent_fd = agent_sandbox_sysutil::pidfd_open(parent_pid)?;

        // A pidfd only pins the pid it was opened for, so the peer must still
        // be a child of that process after the open.
        if host_proc.parent_pid(peer_pid) != i32::try_from(parent_pid).ok() {
            return Err(io::Error::other("the peer's parent changed while opening"));
        }

        let launcher = outer_bwrap_pid(host_proc, peer_pid).and_then(|pid| {
            let launcher = agent_sandbox_sysutil::pidfd_open(u32::try_from(pid).ok()?)
                .inspect_err(|error| tracing::warn!(%error, "cannot watch the sandbox launcher"))
                .ok()?;

            (outer_bwrap_pid(host_proc, peer_pid) == Some(pid)).then_some(launcher)
        });

        Ok(Self {
            peer: peer_fd,
            parent: parent_fd,
            launcher,
        })
    }

    /// Whether the sandbox can be stopped from here.
    const fn can_stop(&self) -> bool {
        self.launcher.is_some()
    }

    /// Kill the launcher unless it exits within `grace`.
    fn stop(&self, grace: Duration) -> io::Result<()> {
        let Some(launcher) = &self.launcher else {
            return Err(io::Error::other("the sandbox has no launcher handle"));
        };
        if !grace.is_zero() {
            let mut exited = [PollFd::new(launcher.as_fd(), PollFlags::POLLIN)];

            if matches!(
                poll(
                    &mut exited,
                    PollTimeout::try_from(grace).unwrap_or(PollTimeout::MAX)
                ),
                Ok(ready) if ready > 0
            ) {
                return Ok(());
            }
        }

        match rustix::process::pidfd_send_signal(launcher, rustix::process::Signal::KILL) {
            Err(rustix::io::Errno::SRCH) => Ok(()),
            result => result.map_err(io::Error::from),
        }
    }

    /// Wait up to `timeout` for the peer or its parent to exit, for the
    /// mount table behind `mountinfo` to change, or for `shutdown` to be
    /// signalled.
    fn wait(&self, mountinfo: &File, shutdown: &EventFd, timeout: Duration) -> Wake {
        let mut descriptors = [
            PollFd::new(self.peer.as_fd(), PollFlags::POLLIN),
            PollFd::new(self.parent.as_fd(), PollFlags::POLLIN),
            PollFd::new(mountinfo.as_fd(), PollFlags::POLLPRI),
            PollFd::new(shutdown.as_fd(), PollFlags::POLLIN),
        ];

        match poll(
            &mut descriptors,
            PollTimeout::try_from(timeout).unwrap_or(PollTimeout::MAX),
        ) {
            Ok(0) | Err(Errno::EINTR) => Wake::Idle,
            Ok(_) => {
                let ready = |descriptor: &PollFd<'_>| {
                    descriptor
                        .revents()
                        .is_some_and(|events| !events.is_empty())
                };
                if descriptors[..2].iter().any(ready) {
                    Wake::Ended
                } else if ready(&descriptors[2]) {
                    Wake::MountsChanged
                } else {
                    Wake::Idle
                }
            }
            Err(error) => {
                tracing::warn!(%error, "cannot poll sandbox process handles");
                std::thread::sleep(timeout);
                Wake::Idle
            }
        }
    }
}

/// Why [`SandboxLifetime::wait`] returned.
enum Wake {
    Ended,
    MountsChanged,
    Idle,
}

/// Maximum ppid hops when searching for the sandbox's outer bwrap.
const MAX_ANCESTOR_HOPS: usize = 16;

/// Pid of the outer bwrap: the nearest ancestor of `peer` outside the peer's
/// user namespace.
fn outer_bwrap_pid(host_proc: &HostProc, peer: i32) -> Option<i32> {
    let peer_namespace = host_proc.read_link(peer, "ns/user").ok()?;
    let mut pid = peer;

    for _ in 0..MAX_ANCESTOR_HOPS {
        pid = host_proc.parent_pid(pid)?;
        if host_proc.read_link(pid, "ns/user").ok()? != peer_namespace {
            return Some(pid);
        }
    }

    None
}

/// A mount point entry parsed from /proc/self/mountinfo.
struct MountRecord<'a> {
    mount_point: &'a Path,
    fstype: &'a str,
    readonly_filesystem: bool,
    fuse_owner: Option<FuseOwner>,
    /// Whether another mount namespace propagated the mount here (`master:`).
    propagated: bool,
}

/// Owner of a FUSE mount, from its `user_id=`/`group_id=` super options.
/// Without `allow_other`, only processes with exactly these ids, root
/// included, can resolve paths on the mount.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FuseOwner {
    uid: libc::uid_t,
    gid: libc::gid_t,
}

impl FuseOwner {
    fn parse(fstype: &str, super_options: &str) -> Option<Self> {
        if fstype != "fuse" && !fstype.starts_with("fuse.") {
            return None;
        }

        let option = |key: &str| {
            super_options
                .split(',')
                .find_map(|option| option.strip_prefix(key)?.parse().ok())
        };

        Some(Self {
            uid: option("user_id=")?,
            gid: option("group_id=")?,
        })
    }
}

/// Returns true if the filesystem type is synthetic and should be skipped
/// when adding fanotify marks.
fn is_synthetic_fs(fstype: &str) -> bool {
    matches!(
        fstype,
        "proc"
            | "sysfs"
            | "cgroup"
            | "cgroup2"
            | "devpts"
            | "devtmpfs"
            | "pstore"
            | "bpf"
            | "tracefs"
            | "securityfs"
            | "debugfs"
            | "hugetlbfs"
            | "mqueue"
            | "nsfs"
            | "none"
            | "overlay"
            | "fuse.gvfsd-fuse"
            | "fuse.portal"
    )
}

/// Parse mountinfo text and return all mount entries with their fstype.
fn parse_mountinfo_content(content: &str) -> Vec<MountRecord<'_>> {
    let mut mounts = Vec::new();
    let mut fields = Vec::new();

    for line in content.lines() {
        // Format: id parent_id major:minor root mount_point options ... -
        // fstype source super_options
        fields.clear();
        fields.extend(line.split(' '));

        if fields.len() < 9 {
            continue;
        }

        // Fields: 0=id, 1=parent, 2=dev, 3=root, 4=mount_point, ...
        // The separator `-` is at position fields.len()-4.
        let mount_point = fields[4];

        let sep_idx = fields.iter().position(|&f| f == "-");

        let fstype = sep_idx
            .and_then(|i| fields.get(i + 1))
            .copied()
            .unwrap_or("");
        let super_options = sep_idx
            .and_then(|i| fields.get(i + 3))
            .copied()
            .unwrap_or("");

        mounts.push(MountRecord {
            mount_point: Path::new(mount_point),
            fstype,
            readonly_filesystem: super_options.split(',').any(|option| option == "ro"),
            fuse_owner: FuseOwner::parse(fstype, super_options),
            propagated: sep_idx
                .and_then(|i| fields.get(6..i))
                .is_some_and(|optional| optional.iter().any(|field| field.starts_with("master:"))),
        });
    }

    mounts
}

/// Drop the FUSE mounts made inside the sandbox, and any mount they cover,
/// from a table read after sandboxed programs started. Every mount the host
/// adds by then arrives by propagation, so a FUSE mount that did not is the
/// `fusermount3` shim's and its server runs in the sandbox.
///
/// Reading an event for such a mount opens the file, which waits on the
/// server, whose own opens wait on the same workers. Marking it would deadlock
/// the sandbox and add nothing: the server's opens are already decided.
fn drop_sandbox_fuse_mounts(mounts: &mut Vec<MountRecord<'_>>) {
    let made_inside: Vec<&Path> = mounts
        .iter()
        .filter(|mount| mount.fuse_owner.is_some() && !mount.propagated)
        .map(|mount| mount.mount_point)
        .collect();

    mounts.retain(|mount| {
        !made_inside
            .iter()
            .any(|fuse| mount.mount_point.starts_with(fuse))
    });
}

/// Return the deepest mount point that contains `target`.
fn deepest_covering_mount<'a>(mounts: &[MountRecord<'a>], target: &Path) -> Option<&'a Path> {
    mounts
        .iter()
        .filter(|mount| target.starts_with(mount.mount_point))
        .max_by_key(|mount| mount.mount_point.as_os_str().len())
        .map(|mount| mount.mount_point)
}

/// Mark each mount point, skipping synthetic filesystem types. Returns whether
/// a marked mount covers `home`, or why monitoring under `home` cannot be
/// guaranteed.
fn mark_mountpoints(
    fan_fd: impl std::os::fd::AsFd,
    mounts: &[MountRecord<'_>],
    home: Option<&Path>,
) -> Result<bool, String> {
    let home_covering_mount = home.and_then(|home| deepest_covering_mount(mounts, home));
    let mut home_covered = false;

    for mount in mounts {
        let covers_home = home_covering_mount == Some(mount.mount_point);

        if is_synthetic_fs(mount.fstype) {
            if covers_home {
                return Err(format!(
                    "--home {} is on unsupported synthetic filesystem {} at {}; cannot guarantee \
                     filesystem monitoring",
                    home.map_or_else(|| "?".into(), Path::to_string_lossy),
                    mount.fstype,
                    mount.mount_point.display()
                ));
            }

            tracing::debug!(
                path = %mount.mount_point.display(),
                fstype = %mount.fstype,
                "skipping synthetic mount"
            );

            continue;
        }

        let mp_cstr =
            CString::new(mount.mount_point.as_os_str().as_bytes()).expect("null in mount path");

        let marked = match (
            agent_sandbox_sysutil::fanotify_mark(&fan_fd, &mp_cstr),
            mount.fuse_owner,
        ) {
            (Err(error), Some(owner)) if error.raw_os_error() == Some(libc::EACCES) => {
                agent_sandbox_sysutil::fanotify_mark_as(&fan_fd, &mp_cstr, owner.uid, owner.gid)
            }
            (result, _) => result,
        };

        match marked {
            Ok(()) => {
                home_covered |= covers_home;
                tracing::debug!(path = %mount.mount_point.display(), "marked mountpoint");
            }

            Err(e)
                if covers_home || home.is_some_and(|home| mount.mount_point.starts_with(home)) =>
            {
                return Err(format!(
                    "fanotify_mark {} (under --home): {e}",
                    mount.mount_point.display()
                ));
            }

            Err(e) => {
                tracing::warn!(
                    path = %mount.mount_point.display(),
                    fstype = %mount.fstype,
                    error = %e,
                    "failed to mark mountpoint (not under home, continuing)"
                );
            }
        }
    }

    Ok(home_covered)
}

/// The target's mount table. Mounts that appear after startup, such as a FUSE
/// daemon started later or an automount, propagate into the sandbox unmarked
/// until they are marked here.
struct MountWatch {
    mountinfo: File,
    home: Option<PathBuf>,
}

impl MountWatch {
    /// Open before the first [`Self::read`]: every later change to the mount
    /// table raises `POLLPRI` on this descriptor.
    fn open(host_proc: &HostProc, pid: i32, home: Option<PathBuf>) -> io::Result<Self> {
        Ok(Self {
            mountinfo: host_proc.open_entry(pid, "mountinfo")?,
            home,
        })
    }

    fn read(&mut self) -> io::Result<String> {
        let mut content = String::new();
        self.mountinfo.seek(SeekFrom::Start(0))?;
        self.mountinfo.read_to_string(&mut content)?;
        Ok(content)
    }
}

/// Mark the target's mounts again after its mount table changed. Repeating a
/// mark on an already marked mount only repeats its mask, so mount id reuse
/// cannot hide a new mount. A mount under home that cannot be marked would
/// leave part of home unmonitored, so the sandbox is stopped instead.
fn remark_mounts(shared: &Shared, watch: &mut MountWatch) {
    let result = watch
        .read()
        .map_err(|error| format!("cannot read target mountinfo: {error}"))
        .and_then(|content| {
            let mut mounts = parse_mountinfo_content(&content);
            drop_sandbox_fuse_mounts(&mut mounts);
            mark_mountpoints(&shared.gate.fan_fd, &mounts, watch.home.as_deref())
        });

    let Err(reason) = result else {
        return;
    };

    tracing::error!(%reason, "new mount cannot be monitored; stopping sandbox");
    if let Err(error) = shared.lifetime.stop(Duration::ZERO) {
        tracing::error!(%error, "cannot stop sandbox; the new mount stays unmonitored");
    }
}

/// Maximum concurrent permission decisions. Each worker reads one event from
/// the bounded kernel queue before answering it, including any approval wait.
const WORKER_LIMIT: usize = 4;

struct Shared {
    gate: PermissionGate,
    lifetime: SandboxLifetime,
}

/// How often the control loop logs the decision counters.
const STATS_LOG_INTERVAL: Duration = Duration::from_secs(60);

/// Set by the terminate handler; the control loop flushes ignore marks, logs
/// the final counters, and exits on its next iteration.
static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Signalled together with [`SHUTDOWN_REQUESTED`] so the control loop wakes
/// at once instead of on a timer.
static SHUTDOWN_WAKE: OnceLock<EventFd> = OnceLock::new();

/// Run permission readers and policy refresh independently of the control
/// loop, so shutdown and counters remain responsive even during approval waits.
fn run_event_loop(shared: Shared, mut mount_watch: MountWatch, shutdown_wake: &EventFd) {
    let shared = Arc::new(shared);

    for _ in 0..std::thread::available_parallelism()
        .map_or(1, |parallelism| parallelism.get().min(WORKER_LIMIT))
        .max(1)
    {
        let shared = Arc::clone(&shared);
        std::thread::spawn(move || worker(&shared));
    }

    let refresh_shared = Arc::clone(&shared);
    // Snapshot I/O runs independently of the permission workers because the
    // monitor's own opens can generate permission events.
    std::thread::spawn(move || {
        refresh_shared
            .gate
            .follow_policy(
                || SHUTDOWN_REQUESTED.load(Ordering::Relaxed),
                || refresh_shared.lifetime.stop(Duration::ZERO),
                || request_shutdown(0),
            )
            .expect("tokio runtime");
    });
    let mut last_stats_log = Instant::now();

    loop {
        let wake = shared.lifetime.wait(
            &mount_watch.mountinfo,
            shutdown_wake,
            STATS_LOG_INTERVAL.saturating_sub(last_stats_log.elapsed()),
        );
        if matches!(wake, Wake::MountsChanged) {
            remark_mounts(&shared, &mut mount_watch);
        }
        let sandbox_ended = matches!(wake, Wake::Ended);

        if sandbox_ended {
            tracing::info!("sandbox ended; stopping its launcher");
            if shared.lifetime.can_stop()
                && let Err(error) = shared.lifetime.stop(LAUNCHER_EXIT_GRACE)
            {
                tracing::error!(%error, "cannot stop sandbox launcher");
            }
        }

        if sandbox_ended || SHUTDOWN_REQUESTED.load(Ordering::Relaxed) {
            tracing::info!("flushing ignore marks before exit");
            let _revoked = shared.gate.revoke_grants(
                || shared.lifetime.stop(Duration::ZERO),
                || {
                    request_shutdown(0);
                },
            );
            shared.gate.log_stats("shutdown");
            return;
        }

        if last_stats_log.elapsed() >= STATS_LOG_INTERVAL {
            last_stats_log = Instant::now();
            shared.gate.log_stats("interval");
        }
    }
}

/// Read permission events until killed and hand each to the gate. Fanotify
/// distributes events to the workers through its shared kernel queue.
fn worker(shared: &Shared) -> ! {
    let mut decisions = shared.gate.worker().expect("tokio runtime");
    let fan_fd = &shared.gate.fan_fd;
    // FAN_REPORT_TID adds no information records. Reading one metadata record
    // leaves later events available to workers whose policy calls are ready.
    let mut buf = [0u8; size_of::<FanotifyEventMetadata>()];

    loop {
        let length = match nix::unistd::read(fan_fd, &mut buf) {
            Ok(length) => length,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(nix::errno::Errno::EBADF | nix::errno::Errno::EINVAL) => {
                tracing::error!("fanotify fd became invalid; stopping worker");
                request_shutdown(0);
                std::thread::sleep(Duration::from_millis(250));
                continue;
            }
            Err(error) => {
                tracing::warn!(%error, "read from fanotify fd");
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        let Some(meta) = agent_sandbox_sysutil::fanotify_event(&buf[..length]) else {
            continue;
        };
        let Some(event_fd) = take_fanotify_event_fd(meta.fd) else {
            continue;
        };
        if meta.mask & (FAN_OPEN_PERM | FAN_OPEN_EXEC_PERM) == 0 {
            continue;
        }
        decisions.decide(PermissionEvent {
            mask: meta.mask,
            pid: meta.pid,
            event_fd,
        });
    }
}

/// Join the mount namespace of `target_pid`, refusing when it is our own.
fn join_target_mount_namespace(target_pid: u32) {
    let ns_path = format!("/proc/{target_pid}/ns/mnt");

    // Defense in depth: never mark our own (host) mount namespace. A wrong
    // --pid (e.g. a namespace-local pid like 1 resolving to systemd) would
    // otherwise put FAN_OPEN_PERM marks on every host mount and gate every
    // file access on the machine through policyd.
    match (fs::metadata("/proc/self/ns/mnt"), fs::metadata(&ns_path)) {
        (Ok(self_ns), Ok(target_ns))
            if self_ns.dev() == target_ns.dev() && self_ns.ino() == target_ns.ino() =>
        {
            die(format_args!(
                "refusing to monitor pid {target_pid}: it shares this process's own mount \
                 namespace (would mark every host mount)"
            ));
        }

        (Err(e), _) | (_, Err(e)) => {
            die(format_args!(
                "cannot compare mount namespaces ({ns_path}): {e}"
            ));
        }

        _ => {}
    }

    unwrap_or_die(
        agent_sandbox_sysutil::join_mount_namespace(target_pid),
        &format!("setns {ns_path}"),
    );
}

fn die(msg: impl std::fmt::Display) -> ! {
    // Nobody may be reading stderr; the exit status reports the failure.
    let _ = writeln!(io::stderr(), "agent-sandbox-fsmon: {msg}");
    process::exit(1);
}

fn unwrap_or_die<T>(res: Result<T, impl std::fmt::Display>, label: &str) -> T {
    res.unwrap_or_else(|e| die(format_args!("{label}: {e}")))
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        // Reporting a failed write would print to the same stderr and panic.
        .log_internal_errors(false)
        .init();

    let cli = Cli::parse();

    let self_pid =
        i32::try_from(process::id()).unwrap_or_else(|_| die("process id does not fit in pid_t"));

    // Open fanotify fd.
    let agent_sandbox_sysutil::FanotifyInit { fd, reports_tid } = unwrap_or_die(
        agent_sandbox_sysutil::fanotify_init_content(),
        "fanotify_init failed",
    );

    if !reports_tid {
        die("FAN_REPORT_TID is required to identify the opener safely");
    }

    // Open host procfs before setns. After joining the sandbox mount namespace,
    // `/proc` no longer resolves tracee PIDs reported by fanotify.
    let host_proc = unwrap_or_die(HostProc::open(), "open host /proc");

    // Resolve the request context before joining the sandbox mount namespace.
    // After mark_mountpoints installs FAN_OPEN_PERM marks below, a file read
    // here would raise a permission event to our own fanotify group. The event
    // loop that answers it starts only after the context is resolved, so such
    // a read would deadlock (the process wedges in the kernel, state D).
    let mut ctx = wire_context(
        cli.cwd,
        cli.home.clone(),
        cli.project_root.clone(),
        ProcessIds::default(),
        std::env::var("AGENT_SANDBOX_SESSION_ID").ok(),
    );
    ctx.pid = Some(cli.pid);

    let target_pid = i32::try_from(cli.pid).unwrap_or_else(|_| die("--pid does not fit in pid_t"));

    // Read mountinfo through the host procfs before entering the target
    // namespace. The watch stays open to mark mounts added later.
    let mut mount_watch = unwrap_or_die(
        MountWatch::open(&host_proc, target_pid, cli.home),
        "failed to open target mountinfo",
    );
    let mountinfo = unwrap_or_die(mount_watch.read(), "failed to parse target mountinfo");
    let sandbox_cgroup = CgroupPath::read(&host_proc, target_pid)
        .unwrap_or_else(|| die("cannot read target cgroup membership"));
    // Open the process pidfds before setns.
    let lifetime = unwrap_or_die(
        SandboxLifetime::open(&host_proc, cli.pid),
        "cannot watch sandbox processes",
    );

    let mut snapshots =
        PolicydRpc::new(PersistentRpcClient::new(cli.socket.clone()), ctx.borrowed())
            .expect("tokio runtime");
    let policy = FilesystemReplica::fetch(&mut snapshots, cli.project_root);
    drop(snapshots);

    // setns into the target mount namespace before marking its mounts.
    join_target_mount_namespace(cli.pid);

    let mounts = parse_mountinfo_content(&mountinfo);
    let readonly_devices = mounts
        .iter()
        .filter(|mount| mount.readonly_filesystem)
        .filter_map(|mount| {
            fs::metadata(mount.mount_point)
                .ok()
                .map(|metadata| metadata.dev())
        })
        .collect();

    let home_covered = mark_mountpoints(&fd, &mounts, mount_watch.home.as_deref())
        .unwrap_or_else(|reason| die(reason));

    // Before signaling ready, require that at least one marked mount covers
    // --home.
    if let Some(home) = &mount_watch.home
        && !home_covered
    {
        die(format_args!(
            "no successfully marked mount covers --home {}; cannot guarantee filesystem monitoring",
            home.display()
        ));
    }

    drop(mounts);
    drop(mountinfo);

    // Signal readiness.
    println!("ready");

    let _ = io::stdout().flush();

    let shutdown_wake = unwrap_or_die(EventFd::new(), "cannot create the shutdown eventfd");
    let shutdown_wake = SHUTDOWN_WAKE.get_or_init(|| shutdown_wake);

    // Ask the control loop to flush ignore marks and exit on SIGTERM/SIGINT.
    // Closing the fanotify fd would drop the marks anyway; the explicit flush
    // keeps the unmark path exercised and the counters exact.
    if let Err(error) = agent_sandbox_sysutil::install_shutdown_signals(request_shutdown) {
        tracing::warn!(%error, "cannot install shutdown signals; ignore marks will not be flushed");
    }

    let ignore_marks = (cli.fs_ignore_static_allows && lifetime.can_stop())
        .then(|| IgnoreMarks::new(readonly_devices));

    run_event_loop(
        Shared {
            gate: PermissionGate::new(GateSetup {
                fan_fd: fd,
                self_pid,
                sandbox_cgroup,
                host_proc,
                ctx,
                socket_path: cli.socket,
                policy,
                ignore_marks,
            }),
            lifetime,
        },
        mount_watch,
        shutdown_wake,
    );
}

/// Note a terminate request for the control loop. Runs in signal context:
/// a lock-free atomic store and a `write(2)` to the eventfd, both
/// async-signal-safe.
extern "C" fn request_shutdown(_signum: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::Relaxed);
    if let Some(wake) = SHUTDOWN_WAKE.get() {
        let _ = wake.write(1);
    }
}
