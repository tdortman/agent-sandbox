//! `sendto` without a destination address is allowed in-kernel.
//!
//! A child installs the default filter with no notification listener, so any
//! trapped syscall fails with `ENOSYS` instead of reaching a broker. A send on
//! a connected socket (`dest_addr == NULL`) must go through; naming a
//! destination must still trap, including a non-null pointer with a zero
//! length, which the broker answers itself.
//!
//! Raw `fork`/`seccomp` oracle, as in `bpf_open_arg_conditions.rs`.
#![allow(
    unsafe_code,
    reason = "raw fork/seccomp oracle confined to a test child"
)]
#![cfg(target_os = "linux")]

use agent_sandbox_syscall::{build_filter, default_syscalls, floor::FileCreation};

#[test]
fn sendto_traps_only_when_a_destination_is_named() {
    let mut pair = [0_i32; 2];
    // SAFETY: `pair` is a live two-element array, as `socketpair` requires.
    let made = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, pair.as_mut_ptr()) };
    assert_eq!(made, 0, "socketpair failed");
    let filter = build_filter(&default_syscalls(), FileCreation::Broker);

    // SAFETY: `fork` is called with no locks held by this test thread, and the
    // child only issues async-signal-safe syscalls before `_exit`.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");

    if pid == 0 {
        // SAFETY: `child` never returns and touches only the pre-built
        // arguments shared copy-on-write after `fork`.
        unsafe { child(&filter, pair[0]) };
    }

    let mut status = 0;
    // SAFETY: `status` is a live stack slot and `pid` is the forked child.
    let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
    assert_eq!(waited, pid, "waitpid failed");
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "BPF probe failed at check {}",
        libc::WEXITSTATUS(status)
    );
}

/// Install the filter with no listener and exit with the first failing check.
unsafe fn child(filter: &[seccompiler::sock_filter], sock: i32) -> ! {
    let payload = [0_u8; 4];
    let addr = libc::sockaddr_un {
        sun_family: 0,
        sun_path: [0; 108],
    };
    let addr_len = u32::try_from(std::mem::size_of::<libc::sockaddr_un>()).unwrap_or(0);

    // SAFETY: every pointer was built before `fork` and is only read; every
    // syscall below is async-signal-safe, and the function never returns to
    // the test runner.
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            libc::_exit(100);
        }
        let mut prog = libc::sock_fprog {
            len: u16::try_from(filter.len()).unwrap_or(u16::MAX),
            filter: filter.as_ptr().cast::<libc::sock_filter>().cast_mut(),
        };
        let installed = libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER as libc::c_long,
            0,
            std::ptr::addr_of_mut!(prog),
        );
        if installed != 0 {
            libc::_exit(101);
        }

        // 1: a null destination on a connected socket is not trapped.
        if libc::sendto(
            sock,
            payload.as_ptr().cast(),
            payload.len(),
            0,
            std::ptr::null(),
            0,
        ) != payload.len().cast_signed()
        {
            libc::_exit(1);
        }
        // 2: a named destination still traps (ENOSYS with no listener).
        if libc::sendto(
            sock,
            payload.as_ptr().cast(),
            payload.len(),
            0,
            std::ptr::addr_of!(addr).cast(),
            addr_len,
        ) >= 0
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS)
        {
            libc::_exit(2);
        }
        // 3: a non-null pointer with a zero length stays trapped.
        if libc::sendto(
            sock,
            payload.as_ptr().cast(),
            payload.len(),
            0,
            std::ptr::addr_of!(addr).cast(),
            0,
        ) >= 0
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS)
        {
            libc::_exit(3);
        }
        libc::_exit(0);
    }
}
