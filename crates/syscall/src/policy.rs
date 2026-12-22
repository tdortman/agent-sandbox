//! Default syscall sets for the seccomp BPF filter.
//!
//! Numbers are sourced from the `libc` crate (which tracks the kernel
//! syscall table per arch) and re-exported under short names so the
//! broker and tests can spell out what they want to trap. On both
//! `x86_64` and aarch64 the agent-side filter traps packet-emitting
//! syscalls and routes them to the user-notification broker.

use std::collections::BTreeSet;

/// Syscall numbers for the native arch.
///
/// Sourced from `libc` so the values follow the kernel's per-arch
/// syscall table without manual duplication. Re-exported under short
/// names so the broker and tests can reference them without the
/// `SYS_` prefix.
pub mod nr {
    pub use libc::{
        SYS_connect as CONNECT, SYS_creat as CREAT, SYS_io_uring_enter as IO_URING_ENTER,
        SYS_io_uring_register as IO_URING_REGISTER, SYS_io_uring_setup as IO_URING_SETUP,
        SYS_mkdir as MKDIR, SYS_mkdirat as MKDIRAT, SYS_mknod as MKNOD, SYS_mknodat as MKNODAT,
        SYS_name_to_handle_at as NAME_TO_HANDLE_AT, SYS_open as OPEN,
        SYS_open_by_handle_at as OPEN_BY_HANDLE_AT, SYS_openat as OPENAT, SYS_openat2 as OPENAT2,
        SYS_rmdir as RMDIR, SYS_sendmmsg as SENDMMSG, SYS_sendmsg as SENDMSG, SYS_sendto as SENDTO,
    };
    /// Filesystem mutation syscalls, re-exported when `libc` defines them for
    /// the target.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub use libc::{
        SYS_ftruncate as FTRUNCATE, SYS_link as LINK, SYS_linkat as LINKAT, SYS_rename as RENAME,
        SYS_renameat as RENAMEAT, SYS_renameat2 as RENAMEAT2, SYS_symlink as SYMLINK,
        SYS_symlinkat as SYMLINKAT, SYS_truncate as TRUNCATE, SYS_unlink as UNLINK,
        SYS_unlinkat as UNLINKAT,
    };
}

/// Audit arch value for the native architecture, used by the broker to
/// sanity-check tracee pointers. The constants match the values emitted by
/// the kernel in `struct seccomp_data.arch`.
pub const AUDIT_ARCH_NATIVE: u32 = match () {
    #[cfg(target_arch = "x86_64")]
    () => 0xC000_003E,
    #[cfg(target_arch = "aarch64")]
    () => 0xC000_00B7,
};

/// Syscalls trapped by the seccomp filter and routed to the broker.
///
/// Resource-gate set: the syscalls the broker policy-gates for both
/// network egress and sandboxed resource access. Network-egress syscalls
/// (`connect`, `sendto`, `sendmsg`, `sendmmsg`) are routed to policyd via
/// the `Check` RPC. Resource-access syscalls (`open`, `openat`, `openat2`,
/// `creat`) are routed to policyd via the `CheckResource` RPC and emulated
/// with the broker's own privileges, so the tracee cannot open the device
/// directly. Filesystem mutation syscalls (`rename*`, `link*`, `symlink*`,
/// `unlink*`, `truncate`, `ftruncate`, `mkdir*`, `mknod*`, `rmdir`) are routed
/// to policyd via the `CheckFilesystem` RPC and emulated by the broker or
/// denied. Never continue a mutation syscall after policy approval. `mknod*`
/// belongs to that set because `mkfifo` and friends create filesystem nodes
/// without an `open`, and the kernel refuses device nodes with `EPERM` only
/// after the policy decision. `sendmsg` is now trapped
/// because the arm no longer uses `sendmsg(SCM_RIGHTS)` to pass the listener
/// fd. It uses a `pipe2` handoff instead, so the bootstrap deadlock that
/// previously excluded `sendmsg` no longer applies. `io_uring_*` syscalls are
/// trapped so the broker can return `ENOSYS`; allowing rings would let
/// `IORING_OP_OPENAT` execute in-kernel outside seccomp user notification.
/// `name_to_handle_at` and `open_by_handle_at` are trapped for the same reason:
/// a file handle names a target without a path, so neither the path policy nor
/// the device classification can see what is opened.
/// Never trap high-frequency I/O (`write`, `writev`, `sendfile`) or
/// thread/namespace syscalls (`clone3`, `unshare`). The broker classifies
/// notifications serially, so trapping them serializes every I/O call and
/// thread spawn and starves the sandboxed process until its runtime aborts.
/// `SOCKET` is excluded because the broker duplicates tracee socket fds via
/// `pidfd_getfd` to emulate connect/send. Trapping `socket` would deadlock that
/// emulation path. `PR_SET_NO_NEW_PRIVS` blocks `clone3` escape.
#[must_use]
pub fn default_syscalls() -> BTreeSet<i64> {
    syscalls(true)
}

/// Return the syscall set without filesystem mutation traps.
///
/// Filesystem mutations remain unmediated when the filesystem gate is
/// disabled. The syscall gate must not route them to an empty filesystem
/// policy in that configuration.
#[must_use]
pub fn syscalls_without_filesystem() -> BTreeSet<i64> {
    syscalls(false)
}

fn syscalls(include_filesystem: bool) -> BTreeSet<i64> {
    let mut syscalls = BTreeSet::from([
        nr::CONNECT,
        nr::SENDTO,
        nr::SENDMSG,
        nr::SENDMMSG,
        nr::OPEN,
        nr::OPENAT,
        nr::OPENAT2,
        nr::CREAT,
        nr::IO_URING_SETUP,
        nr::IO_URING_ENTER,
        nr::IO_URING_REGISTER,
        nr::NAME_TO_HANDLE_AT,
        nr::OPEN_BY_HANDLE_AT,
    ]);

    if include_filesystem {
        push_filesystem_mutation_syscalls(&mut syscalls);
    }

    syscalls
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn push_filesystem_mutation_syscalls(syscalls: &mut BTreeSet<i64>) {
    use nr::{
        FTRUNCATE, LINK, LINKAT, MKDIR, MKDIRAT, MKNOD, MKNODAT, RENAME, RENAMEAT, RENAMEAT2,
        RMDIR, SYMLINK, SYMLINKAT, TRUNCATE, UNLINK, UNLINKAT,
    };

    for nr in [
        RENAME, RENAMEAT, RENAMEAT2, LINK, LINKAT, SYMLINK, SYMLINKAT, UNLINK, UNLINKAT, TRUNCATE,
        FTRUNCATE, MKDIR, MKDIRAT, MKNOD, MKNODAT, RMDIR,
    ] {
        syscalls.insert(nr);
    }
}
