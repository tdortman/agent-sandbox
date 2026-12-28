//! Sandbox-side SSH front (`ssh`, `scp`, `sftp`).
//!
//! Hands arguments and stdio descriptors to the host user's remote host broker
//! over `/run/user/$UID/agent-sandbox-ssh/remote.sock`. Holds no credentials
//! and decides nothing; non-remote destinations fall through to the real
//! OpenSSH binary inside the sandbox.

use std::{
    ffi::OsString,
    io::{self, Read, Write},
    os::{
        fd::{AsFd, BorrowedFd},
        unix::{ffi::OsStrExt, net::UnixStream, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

use nix::{
    poll::{PollFd, PollFlags, PollTimeout, poll},
    sys::{
        signal::{SigSet, Signal},
        signalfd::{SfdFlags, SignalFd},
    },
    unistd::Uid,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
enum BrokerReply {
    Local,
    Exit { code: i32 },
    Error { message: String },
}

fn broker_socket_path() -> PathBuf {
    let uid = Uid::current().as_raw();
    PathBuf::from(format!("/run/user/{uid}/agent-sandbox-ssh/remote.sock"))
}

fn exec_local(binary: &Path, args: &[OsString]) -> ! {
    let err = Command::new(binary).args(args).exec();
    eprintln!("agent-sandbox: exec {} failed: {err}", binary.display());
    std::process::exit(127);
}

/// Run the real `ssh` for a destination the broker leaves to the sandbox.
///
/// `~/.ssh` is read-only here, so a `ControlPath` from the configuration would
/// make `ssh` exit, and a master connection the user holds is not the sandbox's
/// to run commands through. Connections are not shared unless the command line
/// names a socket of its own.
fn exec_local_ssh(binary: &Path, args: &[OsString]) -> ! {
    let names_socket = args.iter().any(|arg| {
        arg.as_bytes()
            .windows(b"controlpath".len())
            .any(|window| window.eq_ignore_ascii_case(b"controlpath"))
    });
    if names_socket {
        exec_local(binary, args);
    }
    let mut forwarded = Vec::with_capacity(args.len() + 1);
    forwarded.push("-oControlPath=none".into());
    forwarded.extend_from_slice(args);
    exec_local(binary, &forwarded);
}

/// The argument frame: a big-endian byte count, then each argument followed by
/// NUL, so any byte string an argument can hold arrives unchanged.
fn argument_frame(args: &[OsString]) -> Option<Vec<u8>> {
    let len: usize = args.iter().map(|arg| arg.len() + 1).sum();
    let mut frame = Vec::with_capacity(4 + len);
    frame.extend_from_slice(&u32::try_from(len).ok()?.to_be_bytes());
    for arg in args {
        frame.extend_from_slice(arg.as_bytes());
        frame.push(0);
    }
    Some(frame)
}

fn main() -> ExitCode {
    // `<tool> <openssh bin dir> <wrapper ssh> [arguments...]`. The arguments
    // are forwarded verbatim, a leading `--` and non-UTF-8 bytes included.
    let mut argv = std::env::args_os().skip(1);
    let (Some(tool), Some(openssh_dir), Some(front_ssh)) = (argv.next(), argv.next(), argv.next())
    else {
        eprintln!("agent-sandbox: usage: <ssh|scp|sftp> <openssh-bin-dir> <ssh> [args...]");
        return ExitCode::from(255);
    };
    let openssh_dir = PathBuf::from(openssh_dir);
    let user_args: Vec<OsString> = argv.collect();

    if tool == "scp" || tool == "sftp" {
        let mut forwarded = Vec::with_capacity(user_args.len() + 2);
        forwarded.push("-S".into());
        forwarded.push(front_ssh);
        forwarded.extend(user_args);
        exec_local(&openssh_dir.join(tool), &forwarded);
    }
    if tool != "ssh" {
        eprintln!("agent-sandbox: unknown SSH tool {}", tool.display());
        return ExitCode::from(255);
    }

    let Ok(mut stream) = UnixStream::connect(broker_socket_path()) else {
        eprintln!("agent-sandbox: SSH broker unavailable");
        return ExitCode::from(255);
    };

    let stdin = io::stdin();
    let stdout = io::stdout();
    let stderr = io::stderr();
    let fds: [BorrowedFd<'_>; 3] = [stdin.as_fd(), stdout.as_fd(), stderr.as_fd()];

    let Some(request) = argument_frame(&user_args) else {
        eprintln!("agent-sandbox: SSH argument list too long");
        return ExitCode::from(255);
    };

    if let Err(err) = agent_sandbox_sysutil::send_fds(&stream, &[0_u8], &fds) {
        eprintln!("agent-sandbox: cannot pass stdio descriptors to SSH broker: {err}");
        return ExitCode::from(255);
    }
    if let Err(err) = stream.write_all(&request) {
        eprintln!("agent-sandbox: cannot send SSH arguments to broker: {err}");
        return ExitCode::from(255);
    }

    let mut sig_mask = SigSet::empty();
    sig_mask.add(Signal::SIGINT);
    sig_mask.add(Signal::SIGTERM);
    sig_mask.add(Signal::SIGHUP);
    let _ = sig_mask.thread_block();
    let sig_fd =
        SignalFd::with_flags(&sig_mask, SfdFlags::SFD_CLOEXEC | SfdFlags::SFD_NONBLOCK).ok();

    let mut reply_buf = Vec::new();
    let mut chunk = [0_u8; 4096];
    let reply_end = loop {
        let mut poll_fds = match &sig_fd {
            Some(sfd) => [
                PollFd::new(stream.as_fd(), PollFlags::POLLIN),
                PollFd::new(sfd.as_fd(), PollFlags::POLLIN),
            ],
            None => [
                PollFd::new(stream.as_fd(), PollFlags::POLLIN),
                PollFd::new(stream.as_fd(), PollFlags::empty()),
            ],
        };
        let poll_len = if sig_fd.is_some() { 2 } else { 1 };
        let active_fds = &mut poll_fds[..poll_len];

        match poll(active_fds, PollTimeout::NONE) {
            Ok(_) => {}
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => break None,
        }

        let stream_ready = active_fds[0].revents().is_some_and(|rev| {
            rev.intersects(PollFlags::POLLIN | PollFlags::POLLHUP | PollFlags::POLLERR)
        });
        let sig_ready = active_fds
            .get(1)
            .and_then(PollFd::revents)
            .is_some_and(|rev| rev.contains(PollFlags::POLLIN));

        if sig_ready && let Some(ref sfd) = sig_fd {
            while let Ok(Some(info)) = sfd.read_signal() {
                if let Ok(sig_byte) = u8::try_from(info.ssi_signo) {
                    let _ = stream.write_all(&[sig_byte]);
                }
            }
        }

        if stream_ready {
            match stream.read(&mut chunk) {
                Ok(0) => break None,
                Ok(n) => {
                    reply_buf.extend_from_slice(&chunk[..n]);
                    if reply_buf.len() > 65536 {
                        break None;
                    }
                    if let Some(nl) = reply_buf.iter().position(|&b| b == b'\n') {
                        break Some(nl);
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break None,
            }
        }
    };

    let Some(reply_end) = reply_end else {
        eprintln!("agent-sandbox: SSH broker closed connection");
        return ExitCode::from(255);
    };

    match serde_json::from_slice::<BrokerReply>(&reply_buf[..reply_end]) {
        Ok(BrokerReply::Local) => {
            let _ = sig_mask.thread_unblock();
            drop(sig_fd);
            drop(stream);
            exec_local_ssh(&openssh_dir.join("ssh"), &user_args);
        }
        Ok(BrokerReply::Exit { code }) => {
            let status = u8::try_from(code & 0xFF).unwrap_or(255);
            ExitCode::from(status)
        }
        Ok(BrokerReply::Error { message }) => {
            eprintln!("agent-sandbox: {message}");
            ExitCode::from(255)
        }
        Err(err) => {
            eprintln!("agent-sandbox: invalid reply from SSH broker: {err}");
            ExitCode::from(255)
        }
    }
}
