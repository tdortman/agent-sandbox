//! Remote SSH confinement supervisor (`agent-sandbox-remote-supervisor --v10`).
//!
//! Runs on the remote machine over SSH stdin/stdout: enforces Landlock (ABI
//! 1..=6), stacked `seccompiler` BPF filters, `SECCOMP_RET_USER_NOTIF` file,
//! device, `execve` (with `ptrace` shebang TOCTOU checks), and network gates,
//! exact-path caching with instant broker invalidation, sliding-window
//! multiplexed proxy streams, and optional monotonic clock pausing.

mod bpf;
mod cache;
mod clock;
mod fs;
mod mem;
mod net;
mod protocol;
mod trust;

use std::{
    ffi::CString,
    fs as stdfs,
    io::{self, BufWriter, Read, Write},
    net::{IpAddr, SocketAddr},
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
    path::{Path, PathBuf},
    process::ExitCode,
};

use agent_sandbox_sysutil::{
    dup_tracee_fd, pre_exec_fork,
    remote::{SeccompNotif, seccomp_notif_recv, set_signal_handler},
};
use clap::Parser;
use nix::{
    fcntl::OFlag,
    poll::{PollFd, PollFlags, PollTimeout, poll},
    sys::{
        signal::{SigHandler, SigSet, Signal, killpg, raise},
        signalfd::{SfdFlags, SignalFd},
        wait::{WaitPidFlag, WaitStatus, waitpid},
    },
    unistd::{ForkResult, Pid, dup2_stdin, dup2_stdout, execv, pipe2, read, setpgid, write},
};
use rustix::process::WaitOptions;

use crate::{
    bpf::{
        SYSCALL_FCHMODAT2, build_filters, create_landlock_ruleset, install_filters,
        restrict_landlock,
    },
    cache::{DecisionCache, is_protected_home_path},
    clock::{ClockSleepOutcome, ClockState},
    fs::{ExecTracker, PathReviewer, handle_change_output, handle_mutate, handle_open},
    mem::{DispatchOutcome, int_arg, respond},
    net::{
        NetState, finish_network_request, handle_socket, handle_uvm_listener, parse_network_request,
    },
    protocol::{
        BrokerFrameRef, ConnectKind, PathAccessKind, ReviewAnswer, StartupFrame, SupervisorFrame,
        invalid_data, read_broker_frame_into, read_startup_frame, write_magic,
        write_supervisor_frame,
    },
    trust::{exec_sftp_server, install_session_ca},
};

#[derive(Parser)]
#[command(name = "agent-sandbox-remote-supervisor")]
struct Cli {
    /// Required wire protocol version flag (`--v10`).
    #[arg(long)]
    v10: bool,
}

enum StartupTarget {
    Exec(CString),
    Sftp,
}

/// The remote command's process group, killed on every way out of the
/// supervisor.
struct ChildGroup(Pid);

impl Drop for ChildGroup {
    fn drop(&mut self) {
        if let Err(err) = signal_group(self.0, Signal::SIGKILL) {
            eprintln!("agent-sandbox-remote: kill remote command: {err}");
        }
    }
}

struct Supervisor<R, W> {
    home: PathBuf,
    ca_path: Option<PathBuf>,
    child: Pid,
    child_input: ChildInput,
    in_review: bool,
    broker_in: R,
    broker_out: W,
    frame_buf: Vec<u8>,
    cache: DecisionCache,
    clock: ClockState,
    net: NetState,
    execs: ExecTracker,
}

/// The remote command's stdin pipe and the credit offered to the broker.
enum ChildInput {
    /// Waiting for the pipe to accept data before offering credit.
    Waiting(OwnedFd),
    /// Credit offered: the broker owes one `'d'` frame.
    Credited(OwnedFd),
    Closed,
}

impl ChildInput {
    fn offer_credit(&mut self) {
        *self = match std::mem::replace(self, Self::Closed) {
            Self::Waiting(fd) => Self::Credited(fd),
            other => other,
        };
    }
}

struct NetReviewTarget {
    caller: u32,
    ip: IpAddr,
}

fn signal_group(pid: Pid, sig: Signal) -> io::Result<()> {
    match killpg(pid, sig) {
        Ok(()) | Err(nix::errno::Errno::ESRCH) => Ok(()),
        Err(err) => Err(io::Error::from(err)),
    }
}

impl<R: Read, W: Write> Supervisor<R, W> {
    fn send(&mut self, frame: SupervisorFrame<'_>) -> io::Result<()> {
        write_supervisor_frame(&mut self.broker_out, frame)
    }

    /// Process one incoming broker frame. Returns `Some(ReviewAnswer)` when the
    /// frame is a decision answering an active `review()`, or `None` for
    /// background frames (signals, stdin, cache invalidation, proxy streams).
    fn receive_one(&mut self, expect_freeze: bool) -> io::Result<ReceiveStep> {
        let step = match read_broker_frame_into(&mut self.broker_in, &mut self.frame_buf)? {
            BrokerFrameRef::Decision(answer) => Ok(ReceiveStep::Answer(answer)),
            BrokerFrameRef::Freeze if expect_freeze => Ok(ReceiveStep::Freeze),
            BrokerFrameRef::Freeze => Err(invalid_data("unexpected freeze outside review")),
            BrokerFrameRef::InvalidateCache => {
                self.cache.clear();
                Ok(ReceiveStep::Handled)
            }
            BrokerFrameRef::SafeReadPrefixes(prefixes) => {
                self.cache.set_safe_prefixes(prefixes);
                Ok(ReceiveStep::Handled)
            }
            BrokerFrameRef::Signal(sig) => {
                let _ = killpg(self.child, sig);
                Ok(ReceiveStep::Handled)
            }
            BrokerFrameRef::StdinData(data) => {
                match std::mem::replace(&mut self.child_input, ChildInput::Closed) {
                    ChildInput::Credited(fd) => {
                        if !data.is_empty() && write_all_fd(fd.as_fd(), data).is_ok() {
                            self.child_input = ChildInput::Waiting(fd);
                        }
                    }
                    uncredited => {
                        self.child_input = uncredited;
                        return Err(invalid_data("stdin data without credit"));
                    }
                }
                Ok(ReceiveStep::Handled)
            }
            BrokerFrameRef::Stream(cmd) => {
                self.net
                    .handle_command(cmd, self.in_review, &mut self.broker_out)?;
                Ok(ReceiveStep::Handled)
            }
        };
        if self.frame_buf.capacity() > 64 * 1024 {
            self.frame_buf.shrink_to(64 * 1024);
        }
        step
    }

    fn review_inner(
        &mut self,
        outbound: SupervisorFrame<'_>,
        target: Option<&NetReviewTarget>,
    ) -> io::Result<ReviewAnswer> {
        self.send(outbound)?;
        self.in_review = true;
        // `CLOCK_MONOTONIC` at the freeze while the group is stopped.
        let mut frozen_at: Option<i64> = None;
        let answer = loop {
            match self.receive_one(true)? {
                ReceiveStep::Handled => {}
                ReceiveStep::Freeze => {
                    if frozen_at.is_some() {
                        return Err(invalid_data("nested freeze remote group"));
                    }
                    signal_group(self.child, Signal::SIGSTOP)?;
                    frozen_at = Some(ClockState::now_ns(libc::CLOCK_MONOTONIC));
                    let hint = target.map(|t| build_network_review_hint(t.caller, t.ip));
                    self.send(SupervisorFrame::FreezeAck {
                        program: hint.as_ref().map(|h| h.program.as_str()),
                        hosts_name: hint.as_ref().and_then(|h| h.hosts_name.as_deref()),
                    })?;
                }
                ReceiveStep::Answer(ans) => break ans,
            }
        };
        self.in_review = false;
        if let Some(frozen_at) = frozen_at {
            if self.clock.pause_clock {
                self.clock.paused_ns +=
                    ClockState::now_ns(libc::CLOCK_MONOTONIC).saturating_sub(frozen_at);
            }
            signal_group(self.child, Signal::SIGCONT)?;
        }
        self.net.flush_deferred_z(&mut self.broker_out)?;
        Ok(answer)
    }

    fn review_connect(
        &mut self,
        kind: ConnectKind,
        endpoint: SocketAddr,
        caller: u32,
    ) -> io::Result<ReviewAnswer> {
        self.review_inner(
            SupervisorFrame::ReviewConnect { kind, endpoint },
            Some(&NetReviewTarget {
                caller,
                ip: endpoint.ip(),
            }),
        )
    }

    fn review_proxy(&mut self, id: u16, caller: u32, endpoint: SocketAddr) -> io::Result<()> {
        let _ = self.review_inner(
            SupervisorFrame::ReviewProxy { id },
            Some(&NetReviewTarget {
                caller,
                ip: endpoint.ip(),
            }),
        )?;
        Ok(())
    }

    fn handle_notification(&mut self, listener: BorrowedFd<'_>) -> io::Result<()> {
        let notif = match seccomp_notif_recv(listener) {
            Ok(n) => n,
            Err(err) if matches!(err.raw_os_error(), Some(libc::ENOENT | libc::EINTR)) => {
                return Ok(());
            }
            Err(err) => return Err(err),
        };
        let outcome = self.dispatch_syscall(listener, &notif)?;
        respond(listener, notif.id, outcome)
    }

    fn with_execs<T>(&mut self, f: impl FnOnce(&mut ExecTracker, &mut Self) -> T) -> T {
        let mut tracker = std::mem::take(&mut self.execs);
        let result = f(&mut tracker, self);
        self.execs = tracker;
        result
    }

    fn dispatch_syscall(
        &mut self,
        listener: BorrowedFd<'_>,
        notif: &SeccompNotif,
    ) -> io::Result<DispatchOutcome> {
        let args = notif.data.args;
        let nr = i64::from(notif.data.nr);

        let out = match nr {
            #[cfg(target_arch = "x86_64")]
            libc::SYS_open | libc::SYS_creat => handle_open(listener, self, notif)
                .map_or(DispatchOutcome::Deferred, DispatchOutcome::Reply),
            libc::SYS_openat | libc::SYS_openat2 => handle_open(listener, self, notif)
                .map_or(DispatchOutcome::Deferred, DispatchOutcome::Reply),
            #[cfg(target_arch = "x86_64")]
            libc::SYS_unlink
            | libc::SYS_rmdir
            | libc::SYS_mkdir
            | libc::SYS_symlink
            | libc::SYS_rename => DispatchOutcome::Reply(handle_mutate(listener, self, notif)),
            libc::SYS_unlinkat
            | libc::SYS_mkdirat
            | libc::SYS_symlinkat
            | libc::SYS_renameat
            | libc::SYS_renameat2 => DispatchOutcome::Reply(handle_mutate(listener, self, notif)),
            #[cfg(target_arch = "x86_64")]
            libc::SYS_chmod => DispatchOutcome::Reply(handle_change_output(listener, self, notif)),
            libc::SYS_execve | libc::SYS_execveat => {
                let code = self.with_execs(|t, s| t.prepare_exec(listener, s, notif));
                if code == 0 {
                    DispatchOutcome::Continue
                } else {
                    DispatchOutcome::Reply(code)
                }
            }
            libc::SYS_fchmod | libc::SYS_fchmodat | libc::SYS_utimensat | libc::SYS_truncate => {
                DispatchOutcome::Reply(handle_change_output(listener, self, notif))
            }
            _ if notif.data.nr == SYSCALL_FCHMODAT2 => {
                DispatchOutcome::Reply(handle_change_output(listener, self, notif))
            }
            libc::SYS_socket => {
                handle_socket(notif).map_or(DispatchOutcome::Continue, DispatchOutcome::Reply)
            }
            libc::SYS_bind | libc::SYS_listen => {
                DispatchOutcome::Reply(handle_uvm_listener(listener, notif))
            }
            libc::SYS_connect => return self.handle_connect_or_sendto(listener, notif, false),
            libc::SYS_sendto if args[4] == 0 => DispatchOutcome::Continue,
            libc::SYS_sendto => return self.handle_connect_or_sendto(listener, notif, true),
            libc::SYS_recvfrom | libc::SYS_recvmsg | libc::SYS_recvmmsg => self
                .net
                .handle_receive_udp(listener, notif, &mut self.broker_out)?,
            libc::SYS_sendmsg => self
                .net
                .handle_sendmsg(listener, notif)
                .map_or(DispatchOutcome::Deferred, DispatchOutcome::Reply),
            libc::SYS_prctl => {
                let opt = int_arg(args[0]);
                if opt == libc::PR_SET_DUMPABLE {
                    // OpenSSH `sftp-server` calls `prctl(PR_SET_DUMPABLE, 0)`
                    // and aborts if it fails. Succeed as a no-op so
                    // `process_vm_readv` and `/proc/<pid>/cwd` stay readable.
                    DispatchOutcome::Reply(if args[1] == 0 { 0 } else { -libc::EPERM })
                } else if opt == libc::PR_SET_SECCOMP
                    || (self.clock.pause_clock && opt == libc::PR_SET_TSC)
                {
                    DispatchOutcome::Reply(-libc::EPERM)
                } else {
                    DispatchOutcome::Continue
                }
            }
            libc::SYS_clock_gettime => self
                .clock
                .handle_clock_gettime(listener, notif)
                .map_or(DispatchOutcome::Continue, DispatchOutcome::Reply),
            libc::SYS_clock_nanosleep => match self.clock.handle_clock_nanosleep(notif) {
                ClockSleepOutcome::ContinueKernel => DispatchOutcome::Continue,
                ClockSleepOutcome::ReplyError(code) => DispatchOutcome::Reply(code),
                ClockSleepOutcome::Deferred => DispatchOutcome::Deferred,
            },
            _ => DispatchOutcome::Reply(-libc::EPERM),
        };
        Ok(out)
    }

    fn handle_connect_or_sendto(
        &mut self,
        listener: BorrowedFd<'_>,
        notif: &SeccompNotif,
        sending: bool,
    ) -> io::Result<DispatchOutcome> {
        let req = match parse_network_request(&mut self.net, notif, sending) {
            Ok(req) => req,
            Err(code) => return Ok(DispatchOutcome::Reply(code)),
        };
        let answer = self.review_connect(req.kind, req.endpoint, notif.pid)?;
        Ok(DispatchOutcome::Reply(finish_network_request(
            &mut self.net,
            listener,
            notif,
            &req,
            sending,
            answer,
            &mut self.broker_out,
        )))
    }
}

impl<R: Read, W: Write> PathReviewer for Supervisor<R, W> {
    fn approve_path(&mut self, kind: PathAccessKind, path: &Path) -> bool {
        if is_protected_home_path(&self.home, path, kind) {
            return false;
        }
        if let Some(cached) = self.cache.lookup(kind, path) {
            return cached;
        }
        let Ok(answer) = self.review_inner(SupervisorFrame::ReviewPath { kind, path }, None) else {
            return false;
        };
        match answer {
            ReviewAnswer::Allow => true,
            ReviewAnswer::AllowCached => {
                self.cache.insert(kind, path, true);
                true
            }
            ReviewAnswer::DenyCached => {
                self.cache.insert(kind, path, false);
                false
            }
            _ => false,
        }
    }

    fn ca_path(&self) -> Option<&Path> {
        self.ca_path.as_deref()
    }
}

enum ReceiveStep {
    Handled,
    Freeze,
    Answer(ReviewAnswer),
}

/// Unbuffered reader over `stdin` (`std::io::Stdin` uses an internal 8 KiB
/// `BufReader`, which would hide prefetched frames from `poll(POLLIN)`).
struct RawStdin(io::Stdin);

impl AsFd for RawStdin {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl Read for RawStdin {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match read(self.0.as_fd(), buf) {
                Ok(n) => return Ok(n),
                Err(nix::errno::Errno::EINTR) => {}
                Err(err) => return Err(io::Error::from(err)),
            }
        }
    }
}

fn write_all_fd(fd: BorrowedFd<'_>, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        match write(fd, data) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "pipe closed")),
            Ok(n) => data = &data[n..],
            Err(nix::errno::Errno::EINTR) => {}
            Err(err) => return Err(io::Error::from(err)),
        }
    }
    Ok(())
}

struct NetworkHint {
    program: String,
    hosts_name: Option<String>,
}

fn build_network_review_hint(pid: u32, ip: IpAddr) -> NetworkHint {
    let program = agent_sandbox_sysutil::StackBuf::<32>::try_fmt(format_args!("/proc/{pid}/exe"))
        .and_then(|path| stdfs::read_link(path.as_path()).ok())
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| format!("pid {pid}"));
    let hosts_name = stdfs::File::open("/etc/hosts").ok().and_then(|file| {
        use std::io::BufRead as _;
        let mut reader = io::BufReader::new(file);
        let mut line = String::new();
        while reader.read_line(&mut line).ok()? > 0 {
            let found = line.split('#').next().and_then(|content| {
                let mut parts = content.split_whitespace();
                let raw_ip = parts.next()?;
                let name = parts.next()?;
                (raw_ip.parse::<IpAddr>().ok() == Some(ip)).then(|| name.to_owned())
            });
            if found.is_some() {
                return found;
            }
            line.clear();
        }
        None
    });
    NetworkHint {
        program,
        hosts_name,
    }
}

fn handoff_listener(child_pid: Pid, hand_r: OwnedFd) -> io::Result<OwnedFd> {
    let mut num_buf = [0_u8; 4];
    stdfs::File::from(hand_r)
        .read_exact(&mut num_buf)
        .map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "child exited before listener handoff",
                )
            } else {
                e
            }
        })?;
    if !matches!(
        waitpid(child_pid, Some(WaitPidFlag::WUNTRACED)),
        Ok(WaitStatus::Stopped(_, _))
    ) {
        return Err(io::Error::other("child failed to stop for handoff"));
    }
    dup_tracee_fd(
        child_pid.as_raw().cast_unsigned(),
        i32::from_ne_bytes(num_buf),
    )
}

fn run(cli: &Cli) -> io::Result<i32> {
    if !cli.v10 {
        return Ok(125);
    }

    let home = std::env::var("HOME")
        .ok()
        .filter(|h| h.starts_with('/'))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "HOME is unset or relative"))?;
    // Policy and the protected-path guard compare canonical paths.
    let home = stdfs::canonicalize(home)?;

    let ruleset = create_landlock_ruleset()
        .map_err(|err| io::Error::new(io::ErrorKind::Unsupported, format!("Landlock: {err}")))?;

    let mut broker_in = RawStdin(io::stdin());
    let mut broker_out = BufWriter::new(io::stdout());

    write_magic(&mut broker_out)?;
    write_supervisor_frame(&mut broker_out, SupervisorFrame::Ready { home: &home })?;

    let mut ca_path: Option<PathBuf> = None;
    let mut pause_clock = false;
    let mut initial_prefixes = Vec::new();
    let target = loop {
        match read_startup_frame(&mut broker_in)? {
            StartupFrame::TrustCa(pem) => {
                let path = install_session_ca(&home.to_string_lossy(), &pem)?;
                ca_path = Some(path);
            }
            StartupFrame::PauseClock => {
                pause_clock = true;
            }
            StartupFrame::SafeReadPrefixes(prefixes) => {
                initial_prefixes = prefixes;
            }
            StartupFrame::Exec(cmd) => break StartupTarget::Exec(cmd),
            StartupFrame::Sftp => break StartupTarget::Sftp,
        }
    };

    // Build seccomp filters BEFORE fork so the child does zero heap allocation
    // between fork() and exec().
    let filters = build_filters(pause_clock);

    let (in_r, in_w) = pipe2(OFlag::O_CLOEXEC).map_err(io::Error::from)?;
    let (out_r, out_w) = pipe2(OFlag::O_CLOEXEC).map_err(io::Error::from)?;
    let (hand_r, hand_w) = pipe2(OFlag::O_CLOEXEC).map_err(io::Error::from)?;

    let child_pid = match pre_exec_fork()? {
        ForkResult::Child => {
            drop(in_w);
            drop(out_r);
            drop(hand_r);
            if setpgid(Pid::from_raw(0), Pid::from_raw(0)).is_err()
                || rustix::process::set_parent_process_death_signal(Some(
                    rustix::process::Signal::KILL,
                ))
                .is_err()
                || dup2_stdin(&in_r).is_err()
                || dup2_stdout(&out_w).is_err()
                || rustix::thread::set_no_new_privs(true).is_err()
                // Rust ignores SIGPIPE, and `execv` would keep that.
                || set_signal_handler(Signal::SIGPIPE, SigHandler::SigDfl).is_err()
                || restrict_landlock(ruleset).is_err()
            {
                std::process::exit(125);
            }
            let Ok(listener_fd) = install_filters(&filters) else {
                std::process::exit(125);
            };
            let raw_num = listener_fd.as_raw_fd().to_ne_bytes();
            if write_all_fd(hand_w.as_fd(), &raw_num).is_err() {
                std::process::exit(125);
            }
            let _ = raise(Signal::SIGSTOP);
            // Keep listener_fd alive until execve closes it (O_CLOEXEC).
            let _ = listener_fd;
            match target {
                StartupTarget::Sftp => {
                    let _ = exec_sftp_server();
                }
                StartupTarget::Exec(cmd) => {
                    let _ = execv(c"/bin/sh", &[c"sh", c"-c", cmd.as_c_str()]);
                }
            }
            std::process::exit(125);
        }
        ForkResult::Parent { child } => child,
    };

    drop(ruleset);
    drop(in_r);
    drop(out_w);
    drop(hand_w);

    let listener_fd = match handoff_listener(child_pid, hand_r) {
        Ok(fd) => fd,
        Err(err) => {
            cleanup_ca(ca_path.as_deref());
            return Err(err);
        }
    };
    let mut child_stdout = Some(out_r);
    let mut listener = Some(listener_fd);
    // Declared after the pipes, so an early return kills the command before
    // closing any of them.
    let group = ChildGroup(child_pid);

    // Block SIGCHLD, SIGTERM, SIGHUP in parent and monitor via signalfd so
    // teardown always cleans ca_path and kills the child process group safely.
    let mut sig_mask = SigSet::empty();
    sig_mask.add(Signal::SIGCHLD);
    sig_mask.add(Signal::SIGTERM);
    sig_mask.add(Signal::SIGHUP);
    sig_mask.thread_block().map_err(io::Error::from)?;
    let sig_fd = SignalFd::with_flags(&sig_mask, SfdFlags::SFD_CLOEXEC).map_err(io::Error::from)?;

    set_signal_handler(Signal::SIGPIPE, SigHandler::SigIgn)?;
    nix::sys::signal::kill(child_pid, Signal::SIGCONT).map_err(io::Error::from)?;

    let mut cache = DecisionCache::default();
    cache.set_safe_prefixes(initial_prefixes);
    let mut sup = Supervisor {
        home,
        ca_path,
        child: child_pid,
        child_input: ChildInput::Waiting(in_w),
        in_review: false,
        broker_in,
        broker_out,
        frame_buf: Vec::new(),
        cache,
        clock: ClockState::new(pause_clock),
        net: NetState::default(),
        execs: ExecTracker::default(),
    };

    let result = main_loop(&mut sup, &mut child_stdout, &mut listener, &sig_fd);
    drop(group);
    cleanup_ca(sup.ca_path.as_deref());
    drop(sup);
    result
}

fn cleanup_ca(ca_path: Option<&Path>) {
    if let Some(path) = ca_path {
        let _ = stdfs::remove_file(path);
    }
}

struct LoopEvents {
    broker: PollFlags,
    stdout: PollFlags,
    stdin: PollFlags,
    notif: PollFlags,
    signal: PollFlags,
}

fn poll_fd_or<'a>(
    fd: Option<BorrowedFd<'a>>,
    flags: PollFlags,
    fallback: BorrowedFd<'a>,
) -> PollFd<'a> {
    match fd {
        Some(f) if !flags.is_empty() => PollFd::new(f, flags),
        _ => PollFd::new(fallback, PollFlags::empty()),
    }
}

fn revents_of(pfd: &PollFd<'_>, active: bool) -> PollFlags {
    if active {
        pfd.revents().unwrap_or_else(PollFlags::empty)
    } else {
        PollFlags::empty()
    }
}

fn main_loop<R: Read + AsFd, W: Write>(
    sup: &mut Supervisor<R, W>,
    child_stdout: &mut Option<OwnedFd>,
    listener: &mut Option<OwnedFd>,
    sig_fd: &SignalFd,
) -> io::Result<i32> {
    // Set once the remote command has exited.
    let mut exit_code: Option<i32> = None;
    let mut stdout_buf = vec![0_u8; 32 * 1024].into_boxed_slice();
    let mut stream_events: Vec<PollFlags> = Vec::new();
    let mut stream_revents: Vec<PollFlags> = Vec::new();

    loop {
        if let Some(code) = exit_code
            && child_stdout.is_none()
        {
            return Ok(code);
        }
        while let Some(rev) = sup.net.take_pending_review() {
            sup.review_proxy(rev.id, rev.caller, rev.endpoint)?;
        }

        sup.net
            .prepare_poll(&mut stream_events, &mut sup.broker_out)?;
        let sleepers = listener
            .as_ref()
            .and_then(|l| sup.clock.wake_sleepers(l.as_fd()));
        let timeout = [sleepers, sup.net.blocked_timeout_ms()]
            .into_iter()
            .flatten()
            .min()
            .map_or(PollTimeout::NONE, PollTimeout::from);

        let watch_out = child_stdout.is_some();
        let watch_in = matches!(sup.child_input, ChildInput::Waiting(_));
        let watch_notif = listener.is_some();
        let fallback = sig_fd.as_fd();

        let events = {
            let total = 5 + stream_events.len() + sup.net.blocked_poll_count();
            let mut stack_fds =
                std::array::from_fn::<_, 64, _>(|_| PollFd::new(fallback, PollFlags::empty()));
            let mut heap_fds;
            let pollfds: &mut [PollFd<'_>] = if total <= stack_fds.len() {
                let slice = &mut stack_fds[..total];
                slice[0] = PollFd::new(sup.broker_in.as_fd(), PollFlags::POLLIN);
                slice[1] = poll_fd_or(
                    child_stdout.as_ref().map(AsFd::as_fd),
                    PollFlags::POLLIN,
                    fallback,
                );
                slice[2] = poll_fd_or(
                    match &sup.child_input {
                        ChildInput::Waiting(fd) => Some(fd.as_fd()),
                        ChildInput::Credited(_) | ChildInput::Closed => None,
                    },
                    PollFlags::POLLOUT,
                    fallback,
                );
                slice[3] = poll_fd_or(
                    listener.as_ref().map(AsFd::as_fd),
                    PollFlags::POLLIN,
                    fallback,
                );
                slice[4] = PollFd::new(fallback, PollFlags::POLLIN);
                let mut offset = 5_usize;
                for (idx, &ev) in stream_events.iter().enumerate() {
                    slice[offset] = poll_fd_or(sup.net.slot_fd(idx), ev, fallback);
                    offset += 1;
                }
                for pfd in sup.net.blocked_fds() {
                    slice[offset] = pfd;
                    offset += 1;
                }
                slice
            } else {
                heap_fds = Vec::with_capacity(total);
                heap_fds.push(PollFd::new(sup.broker_in.as_fd(), PollFlags::POLLIN));
                heap_fds.push(poll_fd_or(
                    child_stdout.as_ref().map(AsFd::as_fd),
                    PollFlags::POLLIN,
                    fallback,
                ));
                heap_fds.push(poll_fd_or(
                    match &sup.child_input {
                        ChildInput::Waiting(fd) => Some(fd.as_fd()),
                        ChildInput::Credited(_) | ChildInput::Closed => None,
                    },
                    PollFlags::POLLOUT,
                    fallback,
                ));
                heap_fds.push(poll_fd_or(
                    listener.as_ref().map(AsFd::as_fd),
                    PollFlags::POLLIN,
                    fallback,
                ));
                heap_fds.push(PollFd::new(fallback, PollFlags::POLLIN));
                for (idx, &ev) in stream_events.iter().enumerate() {
                    heap_fds.push(poll_fd_or(sup.net.slot_fd(idx), ev, fallback));
                }
                heap_fds.extend(sup.net.blocked_fds());
                &mut heap_fds[..]
            };

            match poll(pollfds, timeout) {
                Ok(_) => {}
                Err(nix::errno::Errno::EINTR) => continue,
                Err(err) => return Err(io::Error::from(err)),
            }

            stream_revents.clear();
            for (pfd, &ev) in pollfds[5..].iter().zip(stream_events.iter()) {
                stream_revents.push(revents_of(pfd, !ev.is_empty()));
            }
            LoopEvents {
                broker: revents_of(&pollfds[0], true),
                stdout: revents_of(&pollfds[1], watch_out),
                stdin: revents_of(&pollfds[2], watch_in),
                notif: revents_of(&pollfds[3], watch_notif),
                signal: revents_of(&pollfds[4], true),
            }
        };

        sup.net.handle_ready(&stream_revents, &mut sup.broker_out)?;
        if let Some(l_fd) = listener.as_ref() {
            sup.net.resume_blocked(l_fd.as_fd(), &mut sup.broker_out)?;
        }

        if !events.broker.is_empty() {
            let _ = sup.receive_one(false)?;
        }

        if !events.stdout.is_empty()
            && let Some(out_fd) = child_stdout.as_ref()
        {
            match read(out_fd, &mut stdout_buf) {
                Ok(0) => *child_stdout = None,
                Ok(n) => sup.send(SupervisorFrame::Stdout(&stdout_buf[..n]))?,
                Err(nix::errno::Errno::EINTR) => {}
                Err(err) => return Err(io::Error::from(err)),
            }
        }

        if events.stdin.contains(PollFlags::POLLERR) {
            sup.child_input = ChildInput::Closed;
        } else if events.stdin.contains(PollFlags::POLLOUT) {
            sup.child_input.offer_credit();
            sup.send(SupervisorFrame::StdinCredit)?;
        }

        if events.notif.contains(PollFlags::POLLIN)
            && let Some(l_fd) = listener.as_ref()
        {
            sup.handle_notification(l_fd.as_fd())?;
        }

        if !events.signal.is_empty() {
            if let Ok(Some(info)) = sig_fd.read_signal() {
                let signo = i32::try_from(info.ssi_signo).unwrap_or(0);
                if signo == libc::SIGTERM || signo == libc::SIGHUP {
                    return Ok(128 + signo);
                }
            }
            // `nix` cannot decode deaths and stops by real-time signals.
            let options =
                WaitOptions::NOHANG | WaitOptions::from_bits_retain(libc::__WALL.cast_unsigned());
            loop {
                let (pid, status) = match rustix::process::wait(options) {
                    Ok(Some((pid, status))) => {
                        (Pid::from_raw(pid.as_raw_nonzero().get()), status.as_raw())
                    }
                    Ok(None) | Err(rustix::io::Errno::CHILD) => break,
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(err) => return Err(err.into()),
                };
                if libc::WIFSTOPPED(status) {
                    let pause = sup.clock.pause_clock;
                    sup.with_execs(|t, st| t.handle_ptrace_event(st, pause, pid, status))
                        .map_err(io::Error::other)?;
                    continue;
                }
                let code = if libc::WIFSIGNALED(status) {
                    128 + libc::WTERMSIG(status)
                } else {
                    libc::WEXITSTATUS(status)
                };
                sup.execs.forget(pid);
                if pid == sup.child {
                    exit_code = Some(code);
                    // Its background jobs must not outlive it or hold stdout
                    // open.
                    signal_group(sup.child, Signal::SIGKILL)?;
                    *listener = None;
                    sup.net.drop_blocked();
                }
            }
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(code) => ExitCode::from(u8::try_from(code & 0xFF).unwrap_or(125)),
        Err(err) => {
            eprintln!("agent-sandbox-remote: {err}");
            ExitCode::from(125)
        }
    }
}
