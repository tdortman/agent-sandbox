//! seccomp user-notification broker daemon.
//!
//! Intercepts syscalls from a sandboxed process via seccomp's user
//! notification mechanism, forwards them to policyd for a policy verdict, and
//! issues the corresponding allow/deny response or `addfd` injection.

pub(crate) mod dispatch;
pub(crate) mod emulate;

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
};

use agent_sandbox_core::{
    FilesystemReplica, InodeIdentity, NetworkOwnership, REFRESH_INTERVAL, ResourceKind,
    SessionExport,
    log_pace::{LogPace, STATS_LOG_INTERVAL},
    session_export_path,
};
use agent_sandbox_syscall::{floor::FileCreation, policy::nr};
use agent_sandbox_syscall_broker::{
    NetworkMode, PathScratch, PersistentPolicyClient, Resolver, ResourceTarget, recv_notification,
};
use agent_sandbox_sysutil::set_raw_fd_nonblocking;
use clap::Parser;
use nix::sys::resource::{Resource, getrlimit, setrlimit};
use tracing::{debug, warn};

#[derive(Parser, Debug)]
#[command(
    name = "agent-sandbox-syscall-broker",
    version,
    about = "Host-side seccomp user-notification broker for sandboxed programs",
    long_about = r"Runs OUTSIDE the sandbox (typically as the child of `agent-sandbox-syscall-arm`) and consumes the seccomp user-notification file descriptor the arm inherited from its parent.
For each notification the broker asks policyd whether the target syscall is allowed, then writes a `SECCOMP_IOCTL_NOTIF_SEND` continue response with the chosen errno (or success).
Optionally supervises the sandbox child PID and exits when the child does, tearing the listener down with it.

Spawned by policyd, not invoked by hand.

EXAMPLES:
# Run with a 4 (the inherited listener fd) and the default policyd socket.
agent-sandbox-syscall-broker --listener-fd 4

# Tag the session for policy routing and watch the child pid for early exit.
agent-sandbox-syscall-broker \
    --listener-fd 4 \
    --sandbox-session-id session-2024-05-01-abc \
    --child-pid 12345"
)]
struct Cli {
    /// Trusted network mediation mode. `direct` keeps transport policy RPC
    /// checks; `proxy` delegates Internet transport to the transparent proxy.
    /// The value is required; `AGENT_SANDBOX_NETWORK_MODE` is consulted as a
    /// fallback, and missing or unknown values fail closed at startup.
    #[arg(
        long,
        value_enum,
        value_name = "MODE",
        env = "AGENT_SANDBOX_NETWORK_MODE"
    )]
    network_mode: NetworkMode,
    /// Trusted DNS forwarder endpoint inside the sandbox network namespace.
    /// Only this exact TCP/UDP endpoint bypasses transport policy. If omitted,
    /// `AGENT_SANDBOX_DNS_ENDPOINT` is consulted.
    #[arg(long, value_name = "IP:PORT", env = "AGENT_SANDBOX_DNS_ENDPOINT")]
    dns_endpoint: Option<SocketAddr>,
    /// Inherited seccomp user-notification file descriptor. The arm writes
    /// the fd number over a `pipe2(O_CLOEXEC)` pair and re-acquires the fd
    /// via `pidfd_getfd`, then passes it on exec. The broker sets it
    /// non-blocking and loops on `SECCOMP_IOCTL_NOTIF_RECV`.
    #[arg(long, value_name = "FD")]
    listener_fd: i32,
    /// Path to the policyd Unix domain socket. Used to ask policyd for the
    /// verdict on each notified syscall.
    #[arg(
        long,
        value_name = "SOCKET",
        default_value = "/run/agent-sandbox/policy.sock"
    )]
    policy_socket: PathBuf,
    /// Sandbox session id forwarded to policyd so per-session rules and audit
    /// logs are routed correctly. Falls back to the env var
    /// `AGENT_SANDBOX_SESSION_ID` if unset.
    #[arg(long, value_name = "ID", env = "AGENT_SANDBOX_SESSION_ID")]
    sandbox_session_id: Option<String>,
    /// Max seconds of silence from policyd tolerated while waiting for a
    /// verdict on a notified syscall. policyd sends a heartbeat every 10 s
    /// while a prompt is pending, so a verdict that waits on the user is not
    /// cut off. Fractional values are accepted. The effective wait is clamped
    /// to at least 1 second. Larger values tolerate slow policyd startups but
    /// delay the sandboxed syscall.
    #[arg(long, value_name = "SECONDS", default_value_t = 365.0)]
    policy_timeout: f64,
    /// PID of the immediate child the broker is supervising. The broker becomes
    /// a child subreaper, so daemons the sandbox double-forks stay its
    /// descendants (and readable under Yama `ptrace_scope=1`). When the child
    /// exits, the broker kills every remaining descendant and exits too,
    /// closing the seccomp listener. Optional: omit for a broker that runs
    /// until its listener fd is revoked.
    #[arg(long, value_name = "PID")]
    child_pid: Option<i32>,
    /// The seccomp filter traps filesystem mutations and the Landlock floor
    /// refuses the child's own file creation, so the broker judges and creates
    /// the files `O_CREAT` opens name.
    #[arg(long)]
    filesystem: bool,
}

/// Permanent notification workers. Each owns a policy client and blocks in
/// `SECCOMP_IOCTL_NOTIF_RECV`; the kernel hands each notification to exactly
/// one waiter. Two bound listener contention while keeping policy requests
/// concurrent. See [`serve`] for the extra workers beyond them.
const WORKERS: usize = 2;
/// Log target of the notification counters, so they can be enabled alone:
/// `RUST_LOG=agent_sandbox_syscall_broker::stats=debug`.
const STATS_TARGET: &str = "agent_sandbox_syscall_broker::stats";

/// Notification counters. Relaxed atomics: the workers bump them for every
/// notification and log them from that same path.
struct Stats {
    notifications: AtomicU64,
    opens: AtomicU64,
    sockets: AtomicU64,
    policyd_calls: AtomicU64,
    pace: LogPace,
}

static STATS: Stats = Stats {
    notifications: AtomicU64::new(0),
    opens: AtomicU64::new(0),
    sockets: AtomicU64::new(0),
    policyd_calls: AtomicU64::new(0),
    pace: LogPace::every(STATS_LOG_INTERVAL),
};

impl Stats {
    fn count(&self, nr: i32, by_policyd: bool) {
        self.notifications.fetch_add(1, Ordering::Relaxed);
        if is_open_family_syscall(nr) {
            self.opens.fetch_add(1, Ordering::Relaxed);
        } else if matches!(
            i64::from(nr),
            nr::CONNECT | nr::SENDTO | nr::SENDMSG | nr::SENDMMSG
        ) {
            self.sockets.fetch_add(1, Ordering::Relaxed);
        }
        if by_policyd {
            self.policyd_calls.fetch_add(1, Ordering::Relaxed);
        }
        if self.pace.due() {
            self.log("interval");
        }
    }

    /// Log the counters as one structured line. Stderr is the sandboxed
    /// program's, so the line is off unless the log filter enables debug for
    /// [`STATS_TARGET`].
    fn log(&self, reason: &str) {
        debug!(
            target: STATS_TARGET,
            notifications = self.notifications.load(Ordering::Relaxed),
            opens = self.opens.load(Ordering::Relaxed),
            sockets = self.sockets.load(Ordering::Relaxed),
            policyd_calls = self.policyd_calls.load(Ordering::Relaxed),
            reason,
            "broker notifications",
        );
    }
}

/// State every broker worker shares.
pub(crate) struct Shared {
    pub(crate) policy_socket: PathBuf,
    pub(crate) local_filesystem: FilesystemReplica,
    pub(crate) resolver: Resolver,
    pub(crate) sandbox_session_id: Option<String>,
    listener_fd: i32,
    pub(crate) timeout: Duration,
    pub(crate) network_policy: dispatch::NetworkPolicyBypass,
    pub(crate) creation: FileCreation,
    child_pid: Option<i32>,
    child_resumed: AtomicBool,
    /// Workers waiting for a notification.
    receiving: AtomicUsize,
}

fn main() -> std::io::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "agent_sandbox_syscall_broker=info".into()),
        )
        .with_writer(std::io::stderr)
        // Stderr is the sandboxed program's and may be a closed pipe. The
        // default reports a failed write with `eprintln!`, which panics the
        // logging thread: a worker, or the one that ends the process.
        .log_internal_errors(false)
        .with_target(false)
        .without_time()
        .init();

    let cli = Cli::parse();
    // The inherited soft limit is 1024 only for `select(2)` compatibility;
    // the broker polls through epoll and dups tracee fds per notification.
    let (_, nofile_hard) = getrlimit(Resource::RLIMIT_NOFILE)?;
    setrlimit(Resource::RLIMIT_NOFILE, nofile_hard, nofile_hard)?;
    set_raw_fd_nonblocking(cli.listener_fd)?;
    if let Some(pid) = cli.child_pid {
        nix::sys::prctl::set_child_subreaper(true)?;
        std::thread::spawn(move || supervise_child(pid));
    }
    let project_root = std::env::var("AGENT_SANDBOX_PROJECT_ROOT")
        .ok()
        .map(PathBuf::from);
    // The broker runs as the sandbox user, so it cannot ask policyd for the
    // merged policy; it reads the export policyd keeps for its session in
    // the directory shared with sandboxes, next to the policy socket.
    let mut export = cli
        .sandbox_session_id
        .as_deref()
        .zip(cli.policy_socket.parent())
        .and_then(|(session, shared_dir)| session_export_path(shared_dir, session))
        .map(SessionExport::new);
    let local_filesystem = match &mut export {
        Some(source) => FilesystemReplica::fetch(source, project_root),
        None => FilesystemReplica::new(None, SystemTime::now(), project_root),
    };
    let shared = Arc::new(Shared {
        policy_socket: cli.policy_socket,
        local_filesystem,
        resolver: Resolver::default(),
        sandbox_session_id: cli.sandbox_session_id,
        listener_fd: cli.listener_fd,
        timeout: Duration::from_secs_f64(cli.policy_timeout.max(1.0)),
        network_policy: dispatch::NetworkPolicyBypass {
            ownership: NetworkOwnership {
                proxy_mode: cli.network_mode == NetworkMode::Proxy,
                udp_proxy_ports: Vec::new(),
            },
            dns_endpoint: cli.dns_endpoint,
        },
        creation: if cli.filesystem {
            FileCreation::Broker
        } else {
            FileCreation::Tracee
        },
        child_pid: cli.child_pid,
        child_resumed: AtomicBool::new(false),
        receiving: AtomicUsize::new(0),
    });
    let workers = std::thread::available_parallelism()
        .map_or(1, |parallelism| parallelism.get().min(WORKERS))
        .max(1);
    if let Some(mut source) = export {
        let follower = Arc::clone(&shared);
        std::thread::spawn(move || {
            follower
                .local_filesystem
                .follow(&mut source, REFRESH_INTERVAL, || false, || {});
        });
    }
    let handles: Vec<_> = (1..workers)
        .map(|_| {
            let shared = Arc::clone(&shared);
            std::thread::spawn(move || serve(&shared, false))
        })
        .collect();
    let result = serve(&shared, false);
    for handle in handles {
        let _ = handle.join();
    }
    result
}

/// Serve seccomp notifications. `supervise_child` ends the process.
///
/// Answering a notification can wait on a sandboxed process: a name on a FUSE
/// mount is looked up by its server, whose own trapped syscalls need a worker
/// too. The last receiving worker therefore starts an `extra` one before it
/// answers, and an extra worker ends once [`WORKERS`] others are receiving.
fn serve(shared: &Arc<Shared>, extra: bool) -> std::io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mut policy_client = PersistentPolicyClient::new_trusted(shared.policy_socket.clone());
    let mut scratch = PathScratch::new();
    shared.receiving.fetch_add(1, Ordering::AcqRel);
    loop {
        // Don't SIGCONT the child until the broker is inside its notification
        // loop and ready to receive. The child traps from the first openat
        // onward (dynamic linker), and if the kernel finds a USER_NOTIF filter
        // with no listener-fd holder, it returns ENOSYS to the tracee.
        if let Some(pid) = shared.child_pid
            && shared
                .child_resumed
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            match nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(pid),
                nix::sys::signal::Signal::SIGCONT,
            ) {
                Ok(()) => debug!(child_pid = pid, "resumed sandboxed child"),
                Err(err) => {
                    // Reopen the latch so a later iteration retries.
                    warn!(child_pid = pid, error = %err, "resuming sandboxed child failed");
                    shared.child_resumed.store(false, Ordering::Release);
                }
            }
        }
        let received = match recv_notification(shared.listener_fd) {
            Ok(received) => received,
            Err(err) => {
                let delay = match err.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    // A pending notification was withdrawn (tracee thread
                    // killed by a signal). Do not exit: `supervise_child` owns
                    // exit and the listener stays needed for live threads.
                    Some(libc::ENOENT) => {
                        debug!("notification withdrawn before processing");
                        1
                    }
                    Some(libc::EAGAIN) => 50,
                    _ => {
                        warn!(error = %err, "seccomp notification receive failed");
                        50
                    }
                };
                std::thread::sleep(Duration::from_millis(delay));
                continue;
            }
        };
        if shared.receiving.fetch_sub(1, Ordering::AcqRel) == 1 {
            let shared = Arc::clone(shared);
            let start = move || {
                if let Err(err) = serve(&shared, true) {
                    warn!(error = %err, "extra broker worker failed");
                }
            };
            if let Err(err) = std::thread::Builder::new().spawn(start) {
                warn!(error = %err, "starting an extra broker worker failed");
            }
        }
        let nr = received.notif.data.nr;
        let by_policyd = runtime.block_on(dispatch::dispatch_notification_with_mode(
            shared,
            &mut policy_client,
            &mut scratch,
            received,
        ));
        STATS.count(nr, by_policyd);
        if extra && shared.receiving.load(Ordering::Acquire) >= WORKERS {
            return Ok(());
        }
        shared.receiving.fetch_add(1, Ordering::AcqRel);
    }
}

fn log_notification_response(result: std::io::Result<()>) {
    if let Err(err) = result {
        if err.raw_os_error() == Some(libc::ENOENT) {
            debug!(error = %err, "seccomp notification response failed");
        } else {
            warn!(error = %err, "seccomp notification response failed");
        }
    }
}

fn is_open_family_syscall(nr: i32) -> bool {
    matches!(
        i64::from(nr),
        nr::OPEN | nr::OPENAT | nr::OPENAT2 | nr::CREAT
    )
}

/// Reap every exit among the broker's children (the supervised child plus the
/// orphans it adopts as subreaper). When the supervised child exits, tear the
/// sandbox instance down and exit with the child's status.
fn supervise_child(pid: i32) -> ! {
    use nix::{
        errno::Errno,
        sys::wait::{WaitStatus, waitpid},
    };
    let code = loop {
        match waitpid(None, None) {
            Ok(WaitStatus::Exited(reaped, code)) if reaped.as_raw() == pid => break code,
            Ok(WaitStatus::Signaled(reaped, signal, _)) if reaped.as_raw() == pid => {
                break 128 + signal as i32;
            }
            // An adopted orphan exited: reaping it is all a subreaper owes it.
            Ok(_) | Err(Errno::EINTR) => {}
            Err(err) => {
                warn!(error = %err, "waiting for the sandboxed child failed");
                break 1;
            }
        }
    };
    kill_descendants();
    STATS.log("shutdown");
    std::process::exit(code);
}

/// SIGKILL every remaining descendant. Adopted daemons would otherwise outlive
/// the listener and see `ENOSYS` on every trapped syscall. Killing a child
/// reparents its children to this subreaper, so repeat until none are left.
fn kill_descendants() {
    use nix::{
        errno::Errno,
        sys::{
            signal::{Signal, kill},
            wait::waitpid,
        },
        unistd::Pid,
    };
    loop {
        // Orphans are adopted by whichever broker thread the kernel picks, so
        // every task's `children` list counts.
        for pid in std::fs::read_dir("/proc/self/task")
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|task| std::fs::read_to_string(task.path().join("children")).ok())
            .flat_map(|children| {
                children
                    .split_whitespace()
                    .filter_map(|pid| pid.parse().ok())
                    .collect::<Vec<i32>>()
            })
        {
            let _ = kill(Pid::from_raw(pid), Signal::SIGKILL);
        }
        if waitpid(None, None) == Err(Errno::ECHILD) {
            return;
        }
    }
}

/// Return true if the target is a connect to the broker's own policyd
/// socket. These connects are infrastructure traffic from fs-arm (which runs
/// under the seccomp filter), not agent actions, and should not prompt.
/// Compares by inode and device, not path, to defeat hardlink aliases.
fn is_policy_socket_bypass(
    resolver: &Resolver,
    target: &ResourceTarget,
    policy_socket: &Path,
) -> bool {
    if target.kind() != ResourceKind::UnixSocket {
        return false;
    }
    let path = target.as_path();
    match (
        InodeIdentity::from_path(path),
        InodeIdentity::from_path(policy_socket),
    ) {
        (Some(a), Some(b)) => a == b,
        // Fall back to canonical path comparison if either stat fails.
        _ => resolver.normalize_path(path) == resolver.normalize_path(policy_socket),
    }
}
