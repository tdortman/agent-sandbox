//! Seccomp-BPF arming CLI used with an external sandbox loader.
//!
//! Loads a syscall allow-list filter (optionally including filesystem
//! syscalls) into the calling thread, then `exec`s a child command. Intended
//! for runtime environments the loader cannot prepare itself (e.g. a foreign
//! architecture or nested sandbox), where the filter is armed in a non-Rust
//! process and a command is launched under it.
use std::{
    env,
    ffi::{CStr, CString, OsString},
    fmt,
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    process,
};

use agent_sandbox_syscall::{
    build_filter, default_syscalls,
    floor::{FileCreation, restrict_self},
    syscalls_without_filesystem,
};
use agent_sandbox_sysutil::{install_seccomp_notify, pidfd_getfd, pidfd_open, pre_exec_fork};
use nix::{
    fcntl::{FcntlArg, FdFlag, OFlag, fcntl},
    sys::{
        prctl::set_no_new_privs,
        signal::{Signal, raise},
    },
    unistd::{ForkResult, Pid, execvp, pipe2},
};

const DEFAULT_POLICY_SOCKET: &str = "/run/agent-sandbox/policy.sock";

const HELP: &str = "Usage: agent-sandbox-syscall-arm [OPTIONS] [COMMAND]...

Options:
  --filesystem  Include filesystem syscalls in the notification filter
  -h, --help    Print help

Everything after the flags is forwarded verbatim to COMMAND.
The broker uses AGENT_SANDBOX_POLICY_SOCKET when set.
";

/// Exit with a diagnostic. Stderr's reader may be gone, so a failed write is
/// ignored and the exit code still reports the failure.
fn fail(message: fmt::Arguments<'_>, code: i32) -> ! {
    let _ = writeln!(io::stderr(), "agent-sandbox-syscall-arm: {message}");
    process::exit(code);
}

fn die(msg: &str) -> ! {
    let error = io::Error::last_os_error();
    fail(format_args!("{msg}: {error}"), 1);
}

fn cstring(bytes: &[u8]) -> CString {
    CString::new(bytes).unwrap_or_else(|_| fail(format_args!("argument contains interior NUL"), 1))
}

fn policy_socket() -> std::borrow::Cow<'static, str> {
    env::var("AGENT_SANDBOX_POLICY_SOCKET").map_or(
        std::borrow::Cow::Borrowed(DEFAULT_POLICY_SOCKET),
        std::borrow::Cow::Owned,
    )
}

fn install_filter(include_filesystem: bool) -> OwnedFd {
    set_no_new_privs()
        .map_err(|_| ())
        .unwrap_or_else(|()| die("prctl PR_SET_NO_NEW_PRIVS failed"));

    // The broker continues syscalls whose pointer arguments the tracee can
    // rewrite afterwards; the floor keeps those away from gated targets.
    let creation = if include_filesystem {
        FileCreation::Broker
    } else {
        FileCreation::Tracee
    };
    if let Err(err) = restrict_self(std::path::Path::new(policy_socket().as_ref()), creation) {
        fail(format_args!("Landlock floor failed: {err}"), 1);
    }

    let syscalls = if include_filesystem {
        default_syscalls()
    } else {
        syscalls_without_filesystem()
    };

    let filter = build_filter(&syscalls, creation);

    // `seccompiler::BpfProgram` is `Vec<seccompiler::sock_filter>`. The
    // seccomp syscall takes a `*mut libc::sock_filter`, both struct types
    // are `#[repr(C)]` with identical field layout (code: u16, jt: u8,
    // jf: u8, k: u32), so the pointer cast is sound. The wrapper statically
    // asserts the size match in `bpf.rs`.
    let mut prog = libc::sock_fprog {
        len: u16::try_from(filter.len()).unwrap_or(u16::MAX),
        filter: filter.as_ptr().cast::<libc::sock_filter>().cast_mut(),
    };

    install_seccomp_notify(&mut prog)
        .unwrap_or_else(|_| die("seccomp user notification install failed"))
}

fn exec_command(os_args: &[OsString]) -> ! {
    let cargs: Vec<CString> = os_args
        .iter()
        .map(|arg| cstring(arg.as_os_str().as_bytes()))
        .collect();

    let cstr_refs: Vec<&CStr> = cargs.iter().map(CString::as_c_str).collect();

    let _ = execvp(&cargs[0], &cstr_refs)
        .map_err(|_| die("execvp command failed"))
        .map(|never| match never {});

    die("execvp command failed");
}

fn exec_broker(listener_fd: &impl AsRawFd, child_pid: Pid, include_filesystem: bool) -> ! {
    let broker = c"agent-sandbox-syscall-broker";
    let fd_arg =
        agent_sandbox_sysutil::StackBuf::<16>::try_fmt(format_args!("{}", listener_fd.as_raw_fd()))
            .unwrap_or_else(|| fail(format_args!("listener fd out of range"), 1));
    let child_arg =
        agent_sandbox_sysutil::StackBuf::<16>::try_fmt(format_args!("{}", child_pid.as_raw()))
            .unwrap_or_else(|| fail(format_args!("child pid out of range"), 1));
    let fd_cstr = cstring(fd_arg.as_bytes());
    let child_cstr = cstring(child_arg.as_bytes());

    let policy_socket = policy_socket();
    let policy_cstr = cstring(policy_socket.as_bytes());
    let session_env = env::var("AGENT_SANDBOX_SESSION_ID").ok();
    let session_cstr = session_env.as_deref().map(|s| cstring(s.as_bytes()));

    let mut broker_args = [
        broker,
        c"--listener-fd",
        fd_cstr.as_c_str(),
        c"--child-pid",
        child_cstr.as_c_str(),
        c"--policy-socket",
        policy_cstr.as_c_str(),
        c"",
        c"",
        c"",
    ];
    let mut count = 7_usize;
    if let Some(ref session) = session_cstr {
        broker_args[count] = c"--sandbox-session-id";
        broker_args[count + 1] = session.as_c_str();
        count += 2;
    }
    if include_filesystem {
        broker_args[count] = c"--filesystem";
        count += 1;
    }

    let _ = execvp(broker, &broker_args[..count])
        .map_err(|_| die("execvp broker failed"))
        .map(|never| match never {});

    die("execvp broker failed");
}

fn main() {
    let mut include_filesystem = false;
    let mut command: Vec<OsString> = Vec::new();
    let mut only_command = false;

    for arg in env::args_os().skip(1) {
        if !only_command && (arg == "--help" || arg == "-h") {
            print!("{HELP}");
            return;
        } else if !only_command && arg == "--filesystem" {
            include_filesystem = true;
        } else if !only_command && arg == "--" {
            only_command = true;
        } else {
            only_command = true;
            command.push(arg);
        }
    }

    if command.is_empty() {
        fail(
            format_args!(
                "missing command\n\nUSAGE:\nagent-sandbox-syscall-arm [--] <command> [args...]"
            ),
            2,
        );
    }

    let (read_end, write_end) = pipe2(OFlag::O_CLOEXEC).unwrap_or_else(|_| die("pipe2 failed"));
    let fork_result = pre_exec_fork().unwrap_or_else(|_| die("fork failed"));

    match fork_result {
        ForkResult::Child => {
            // Child: drop the read end (we only write our side), install the
            // seccomp filter, hand the listener fd NUMBER to the parent, raise
            // SIGSTOP so the parent can re-acquire the listener fd via
            // pidfd_getfd before the command execs, then exec.
            drop(read_end);
            let listener_fd = install_filter(include_filesystem);
            let mut pipe = std::fs::File::from(write_end);
            writeln!(pipe, "{}", listener_fd.as_raw_fd())
                .unwrap_or_else(|_| die("writing listener fd to handoff pipe failed"));
            raise(Signal::SIGSTOP)
                .map_err(|_| ())
                .unwrap_or_else(|()| die("raise SIGSTOP failed"));
            exec_command(&command);
        }

        ForkResult::Parent { child } => {
            drop(write_end);
            let mut pipe = std::fs::File::from(read_end);
            let mut text = [0_u8; 12];
            let mut len = 0_usize;
            let mut byte = [0u8; 1];
            loop {
                pipe.read_exact(&mut byte)
                    .unwrap_or_else(|_| die("reading listener fd from handoff pipe failed"));
                if byte[0] == b'\n' {
                    break;
                }
                if len >= 11 {
                    die("listener fd on handoff pipe was not a decimal integer");
                }
                text[len] = byte[0];
                len += 1;
            }
            let listener_fd_number: i32 = std::str::from_utf8(&text[..len])
                .ok()
                .and_then(|text| text.parse().ok())
                .unwrap_or_else(|| die("listener fd on handoff pipe was not a decimal integer"));
            let child_pid = u32::try_from(child.as_raw())
                .unwrap_or_else(|_| fail(format_args!("child pid out of range"), 1));
            let pidfd = pidfd_open(child_pid).unwrap_or_else(|_| die("pidfd_open child failed"));
            let listener_fd = pidfd_getfd(&pidfd, listener_fd_number)
                .unwrap_or_else(|_| die("pidfd_getfd listener fd failed"));
            if let Ok(flags) = fcntl(&listener_fd, FcntlArg::F_GETFD) {
                let _ = fcntl(
                    &listener_fd,
                    FcntlArg::F_SETFD(FdFlag::from_bits_truncate(flags) & !FdFlag::FD_CLOEXEC),
                );
            }
            // Do NOT SIGCONT the child here; the broker SIGCONTs on its first
            // notification loop iteration so no early syscall hits ENOSYS.
            exec_broker(&listener_fd, child, include_filesystem);
        }
    }
}
