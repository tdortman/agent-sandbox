//! Seccomp-BPF filter construction via `seccompiler` and Landlock ABI 1..=6
//! confinement via `landlock`.

use std::{collections::BTreeMap, io, os::fd::OwnedFd};

use agent_sandbox_sysutil::remote::{
    install_seccomp_filter_raw, install_seccomp_notify_wait_killable,
};
use landlock::{
    ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, Ruleset, RulesetAttr,
    RulesetCreated, RulesetStatus, Scope,
};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};

// Statically assert seccompiler::sock_filter and libc::sock_filter have
// identical layout.
const _SOCK_FILTER_LAYOUTS_MATCH: () = assert!(
    std::mem::size_of::<seccompiler::sock_filter>() == std::mem::size_of::<libc::sock_filter>(),
    "seccompiler::sock_filter and libc::sock_filter must have identical layout"
);

/// Syscall number for `fchmodat2` (identical on x86_64 and aarch64).
pub const SYSCALL_FCHMODAT2: i32 = 452;
const SYS_FCHMODAT2_I64: i64 = 452;
const SYS_SETXATTRAT_I64: i64 = 463;
const SYS_REMOVEXATTRAT_I64: i64 = 466;

const fn target_arch() -> TargetArch {
    #[cfg(target_arch = "x86_64")]
    {
        TargetArch::x86_64
    }
    #[cfg(target_arch = "aarch64")]
    {
        TargetArch::aarch64
    }
}

/// Create the remote Landlock confinement ruleset, degrading gracefully across
/// Landlock ABI 1..=6 (Linux 5.13+) while requiring at least ABI 1.
///
/// # Errors
/// Returns an error if the kernel does not support Landlock ABI >= 1.
pub fn create_landlock_ruleset() -> Result<RulesetCreated, landlock::RulesetError> {
    let fs_handled = AccessFs::from_all(ABI::V6) & !(AccessFs::Execute | AccessFs::ReadFile);
    Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(fs_handled)?
        .handle_access(AccessNet::from_all(ABI::V6))?
        .scope(Scope::from_all(ABI::V6))?
        .create()
}

/// Restrict the calling child thread with `ruleset`, failing closed if the
/// kernel did not enforce any Landlock ABI.
///
/// # Errors
/// Returns an error if Landlock could not be enforced.
pub fn restrict_landlock(ruleset: RulesetCreated) -> io::Result<()> {
    let status = ruleset
        .restrict_self()
        .map_err(|err| io::Error::other(format!("Landlock enforcement failed: {err}")))?;
    if status.ruleset == RulesetStatus::NotEnforced {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Landlock ABI >= 1 required",
        ));
    }
    Ok(())
}

/// Compiled stacked seccomp filters installed on the confined remote child.
pub struct ConfinedFilters {
    /// Trapped syscalls routed to `SECCOMP_RET_USER_NOTIF`.
    pub notify: Vec<libc::sock_filter>,
    /// `sendmmsg` -> `ENOSYS` so runtimes fall back to `sendmsg`.
    pub enosys: Vec<libc::sock_filter>,
    /// Blocked syscalls + `prlimit64(pid != 0)` -> `EPERM`.
    pub deny_eperm: Vec<libc::sock_filter>,
}

fn compile_filter(
    rules: BTreeMap<i64, Vec<SeccompRule>>,
    match_action: SeccompAction,
) -> Vec<libc::sock_filter> {
    let prog: BpfProgram =
        SeccompFilter::new(rules, SeccompAction::Allow, match_action, target_arch())
            .expect("valid seccomp filter")
            .try_into()
            .expect("filter fits BPF_MAX_LEN");
    prog.into_iter()
        .map(|insn| libc::sock_filter {
            code: insn.code,
            jt: insn.jt,
            jf: insn.jf,
            k: insn.k,
        })
        .collect()
}

/// Prefix `program` with a kill for x32 calls. They carry `x86_64`'s audit
/// arch, which is all `seccompiler` checks, under numbers no rule matches.
#[cfg(target_arch = "x86_64")]
fn kill_x32(program: Vec<libc::sock_filter>) -> Vec<libc::sock_filter> {
    const X32_SYSCALL_BIT: u32 = 0x4000_0000;
    let instruction = |code: u32, jf: u8, k: u32| libc::sock_filter {
        code: u16::try_from(code).expect("BPF opcodes fit u16"),
        jt: 0,
        jf,
        k,
    };
    let mut checked = vec![
        // `seccomp_data.nr` is at offset 0.
        instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0),
        instruction(
            libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K,
            1,
            X32_SYSCALL_BIT,
        ),
        instruction(
            libc::BPF_RET | libc::BPF_K,
            0,
            libc::SECCOMP_RET_KILL_PROCESS,
        ),
    ];
    checked.extend(program);
    checked
}

fn allow_none(rules: &mut BTreeMap<i64, Vec<SeccompRule>>, nrs: &[i64]) {
    rules.extend(nrs.iter().map(|&nr| (nr, Vec::new())));
}

/// Compile the three stacked `seccompiler` BPF programs for the remote child.
#[must_use]
pub fn build_filters(pause_clock: bool) -> ConfinedFilters {
    use libc::*;
    // 1. User-notification filter.
    let mut notify_rules = BTreeMap::new();
    #[cfg(target_arch = "x86_64")]
    allow_none(&mut notify_rules, &[
        SYS_open,
        SYS_creat,
        SYS_unlink,
        SYS_mkdir,
        SYS_rmdir,
        SYS_rename,
        SYS_symlink,
        SYS_chmod,
    ]);
    allow_none(&mut notify_rules, &[
        SYS_truncate,
        SYS_openat,
        SYS_openat2,
        SYS_execve,
        SYS_execveat,
        SYS_unlinkat,
        SYS_mkdirat,
        SYS_renameat,
        SYS_renameat2,
        SYS_symlinkat,
        SYS_socket,
        SYS_connect,
        SYS_sendto,
        SYS_recvfrom,
        SYS_recvmsg,
        SYS_recvmmsg,
        SYS_sendmsg,
        SYS_bind,
        SYS_listen,
        SYS_fchmodat,
        SYS_fchmod,
        SYS_utimensat,
        SYS_FCHMODAT2_I64,
        SYS_prctl,
    ]);
    if pause_clock {
        allow_none(&mut notify_rules, &[SYS_clock_gettime, SYS_clock_nanosleep]);
    }
    let notify = compile_filter(notify_rules, SeccompAction::UserNotif);
    #[cfg(target_arch = "x86_64")]
    let notify = kill_x32(notify);

    // 2. ENOSYS filter (`sendmmsg`).
    let enosys = compile_filter(
        BTreeMap::from([(SYS_sendmmsg, Vec::new())]),
        SeccompAction::Errno(u32::try_from(ENOSYS).unwrap_or(38)),
    );

    // 3. EPERM filter (blocks dangerous syscalls + cross-PID prlimit64).
    let nonzero_pid = SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Ne, 0)
        .expect("valid prlimit64 pid condition");
    let mut deny_rules = BTreeMap::from([(SYS_prlimit64, vec![
        SeccompRule::new(vec![nonzero_pid]).expect("non-empty prlimit64 rule"),
    ])]);

    #[cfg(target_arch = "x86_64")]
    allow_none(&mut deny_rules, &[
        SYS_chown,
        SYS_lchown,
        SYS_utime,
        SYS_utimes,
        SYS_futimesat,
        SYS_uselib,
        SYS_inotify_init,
    ]);
    allow_none(&mut deny_rules, &[
        SYS_accept,
        SYS_accept4,
        SYS_io_uring_setup,
        SYS_io_uring_register,
        SYS_io_uring_enter,
        SYS_open_by_handle_at,
        SYS_name_to_handle_at,
        SYS_ptrace,
        SYS_process_vm_writev,
        SYS_process_vm_readv,
        SYS_process_madvise,
        SYS_pidfd_open,
        SYS_pidfd_getfd,
        SYS_pidfd_send_signal,
        SYS_kcmp,
        SYS_setpriority,
        SYS_ioprio_set,
        SYS_sched_setaffinity,
        SYS_sched_setparam,
        SYS_sched_setattr,
        SYS_sched_setscheduler,
        SYS_move_pages,
        SYS_migrate_pages,
        SYS_shmget,
        SYS_shmat,
        SYS_shmdt,
        SYS_shmctl,
        SYS_msgget,
        SYS_msgsnd,
        SYS_msgrcv,
        SYS_msgctl,
        SYS_semget,
        SYS_semop,
        SYS_semtimedop,
        SYS_semctl,
        SYS_mq_open,
        SYS_mq_unlink,
        SYS_mq_timedsend,
        SYS_mq_timedreceive,
        SYS_mq_notify,
        SYS_mq_getsetattr,
        SYS_inotify_init1,
        SYS_inotify_add_watch,
        SYS_fanotify_init,
        SYS_fanotify_mark,
        SYS_unshare,
        SYS_setns,
        SYS_mount,
        SYS_open_tree,
        SYS_move_mount,
        SYS_fsopen,
        SYS_fspick,
        SYS_fchownat,
        SYS_fchown,
        SYS_setxattr,
        SYS_lsetxattr,
        SYS_fsetxattr,
        SYS_removexattr,
        SYS_lremovexattr,
        SYS_fremovexattr,
        SYS_SETXATTRAT_I64,
        SYS_REMOVEXATTRAT_I64,
        SYS_add_key,
        SYS_request_key,
        SYS_keyctl,
        SYS_bpf,
        SYS_perf_event_open,
        SYS_setsid,
        SYS_setpgid,
        SYS_seccomp,
        SYS_userfaultfd,
    ]);
    let deny_eperm = compile_filter(
        deny_rules,
        SeccompAction::Errno(u32::try_from(EPERM).unwrap_or(1)),
    );

    ConfinedFilters {
        notify,
        enosys,
        deny_eperm,
    }
}

/// Install all three stacked filters on the calling child thread via
/// `SYS_seccomp` (installing `deny_eperm` last because it blocks `SYS_seccomp`,
/// and never calling `prctl` after `notify` is installed), returning the
/// `WAIT_KILLABLE_RECV` user-notification listener FD.
///
/// # Errors
/// Returns an error if installing any filter fails.
pub fn install_filters(filters: &ConfinedFilters) -> io::Result<OwnedFd> {
    let listener = install_seccomp_notify_wait_killable(&filters.notify)?;
    install_seccomp_filter_raw(&filters.enosys)?;
    install_seccomp_filter_raw(&filters.deny_eperm)?;
    Ok(listener)
}
