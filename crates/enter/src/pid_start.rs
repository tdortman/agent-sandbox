//! Starts a sandbox's process ids at a random high number, then execs
//! bubblewrap.
//!
//! Every sandbox has its own pid namespace, so without this its programs get
//! the same small pids as those of every other sandbox, and a pid file left in
//! a shared directory names an unrelated live process.
//!
//! Writing `ns_last_pid` needs `CAP_CHECKPOINT_RESTORE` or `CAP_SYS_ADMIN` in
//! the user namespace that owns the pid namespace, which the program never
//! has. The user outside has both by owning that namespace, so a helper forked
//! here joins it while bubblewrap waits to start the program. No privilege is
//! involved, and a failure only leaves the ids low.

use std::{
    env,
    ffi::OsString,
    fs::{self, File},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::process::CommandExt,
    },
    process,
};

use agent_sandbox_sysutil::{StackBuf, pre_exec_fork, read_small_file_into};
use nix::{
    fcntl::{FcntlArg, FdFlag, OFlag, fcntl},
    sched::{CloneFlags, setns},
    sys::wait::waitpid,
    unistd::{ForkResult, pipe2},
};

/// The user namespace that owns a namespace.
#[allow(
    unsafe_code,
    reason = "the ioctl wrapper nix generates is an unsafe fn, and returns a raw descriptor"
)]
mod owner {
    use std::{
        io,
        os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
    };

    // `NS_GET_USERNS` from `linux/nsfs.h`.
    nix::ioctl_none!(ns_get_userns, 0xB7, 0x1);

    pub fn user_namespace(namespace: impl AsFd) -> io::Result<OwnedFd> {
        // SAFETY: the descriptor is open and the ioctl takes no argument.
        let owner = unsafe { ns_get_userns(namespace.as_fd().as_raw_fd()) }?;
        // SAFETY: the ioctl returned a new descriptor that nothing else owns.
        Ok(unsafe { OwnedFd::from_raw_fd(owner) })
    }
}

/// The pipe ends bubblewrap is given.
struct Handshake {
    /// bubblewrap reports the sandbox's first process here.
    info: OwnedFd,
    /// bubblewrap starts the program once this reads end of file.
    block: OwnedFd,
}

fn warn(error: &io::Error) {
    // Stderr's reader may be gone, and nothing depends on the message.
    let _ = writeln!(
        io::stderr(),
        "agent-sandbox: process ids in this sandbox start low: {error}"
    );
}

/// Put the next process id of the caller's pid namespace at a random point
/// that leaves at least a quarter of the range before it wraps to the low ids.
fn set_last_pid() -> io::Result<()> {
    let mut max_buf = [0_u8; 32];
    let max: u32 = match read_small_file_into(
        std::path::Path::new("/proc/sys/kernel/pid_max"),
        &mut max_buf,
    )? {
        Some(len) => std::str::from_utf8(&max_buf[..len])
            .map_err(io::Error::other)?
            .trim()
            .parse()
            .map_err(io::Error::other)?,
        None => fs::read_to_string("/proc/sys/kernel/pid_max")?
            .trim()
            .parse()
            .map_err(io::Error::other)?,
    };
    let mut random = [0; 4];
    File::open("/dev/urandom")?.read_exact(&mut random)?;
    let start = max / 4 + u32::from_ne_bytes(random) % (max / 2).max(1);
    let text = StackBuf::<16>::try_fmt(format_args!("{start}"))
        .ok_or_else(|| io::Error::other("start pid overflow"))?;
    fs::write("/proc/sys/kernel/ns_last_pid", text.as_bytes())
}

/// Read bubblewrap's report and set the last pid of the namespace it names.
/// A report that ends early means bubblewrap failed and has said why.
fn start_high(info: OwnedFd) -> io::Result<()> {
    let mut report = String::new();
    File::from(info).read_to_string(&mut report)?;
    let Some(pid) = report
        .split_once("\"child-pid\":")
        .and_then(|(_, rest)| {
            rest.trim_start()
                .split(|c: char| !c.is_ascii_digit())
                .next()
        })
        .and_then(|pid| pid.parse::<u32>().ok())
    else {
        return Ok(());
    };
    let ns_path = StackBuf::<32>::try_fmt(format_args!("/proc/{pid}/ns/pid"))
        .ok_or_else(|| io::Error::other("pid namespace path overflow"))?;
    let pid_namespace = File::open(ns_path.as_path())?;
    let user_namespace = owner::user_namespace(&pid_namespace)?;
    setns(&user_namespace, CloneFlags::CLONE_NEWUSER)?;
    setns(&pid_namespace, CloneFlags::CLONE_NEWPID)?;
    // Only a child is in the joined pid namespace.
    match pre_exec_fork()? {
        ForkResult::Child => {
            let status = set_last_pid().inspect_err(warn).is_err();
            process::exit(i32::from(status));
        }
        ForkResult::Parent { child } => {
            waitpid(child, None)?;
            Ok(())
        }
    }
}

/// Fork the helper and return the ends bubblewrap inherits.
fn spawn_helper() -> io::Result<Handshake> {
    let (info_read, info_write) = pipe2(OFlag::O_CLOEXEC)?;
    let (block_read, block_write) = pipe2(OFlag::O_CLOEXEC)?;
    match pre_exec_fork()? {
        ForkResult::Child => {
            // Fork again, so that bubblewrap inherits no child of this one.
            match pre_exec_fork() {
                Ok(ForkResult::Child) => {
                    drop((info_write, block_read));
                    if let Err(error) = start_high(info_read) {
                        warn(&error);
                    }
                    // Releases bubblewrap.
                    drop(block_write);
                }
                Ok(ForkResult::Parent { .. }) => {}
                Err(error) => warn(&error),
            }
            process::exit(0);
        }
        ForkResult::Parent { child } => {
            waitpid(child, None)?;
            for end in [&info_write, &block_read] {
                fcntl(end, FcntlArg::F_SETFD(FdFlag::empty()))?;
            }
            Ok(Handshake {
                info: info_write,
                block: block_read,
            })
        }
    }
}

fn main() {
    let mut args = env::args_os().skip(1);
    let Some(bwrap) = args.next() else {
        let _ = writeln!(
            io::stderr(),
            "usage: agent-sandbox-pid-start <bwrap> [args...]"
        );
        process::exit(2);
    };
    let mut command = process::Command::new(&bwrap);
    // Held until exec, which hands them to bubblewrap.
    let handshake = spawn_helper().inspect_err(warn).ok();
    if let Some(handshake) = &handshake {
        for (flag, end) in [
            ("--info-fd", &handshake.info),
            ("--block-fd", &handshake.block),
        ] {
            command.args([
                OsString::from(flag),
                OsString::from(end.as_raw_fd().to_string()),
            ]);
        }
    }
    let error = command.args(args).exec();
    let _ = writeln!(
        io::stderr(),
        "agent-sandbox: exec {}: {error}",
        bwrap.display()
    );
    process::exit(1);
}
