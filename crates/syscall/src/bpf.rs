//! BPF program builder for the seccomp filter.
//!
//! Wraps [`seccompiler`] to compile the agent's syscall set into a loadable
//! BPF program. Matches deliver to user-space via `SECCOMP_RET_USER_NOTIF`
//! on both `x86_64` and aarch64. The broker parses tracee structs directly,
//! so the filter is arch-neutral now. Anything not in the set passes
//! through with the default `SECCOMP_RET_ALLOW`. See
//! <https://docs.kernel.org/bpf/> for the seccomp BPF ABI the program
//! implements.

use std::collections::BTreeMap;

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};

use crate::floor::FileCreation;

// `seccompiler::sock_filter` and `libc::sock_filter` are both `#[repr(C)]`
// with the same field layout (code: u16, jt: u8, jf: u8, k: u32), so a
// pointer cast between them is sound. The arm main.rs hands the seccomp
// syscall a `*mut libc::sock_filter` pointing at the seccompiler program's
// backing storage. Statically assert the layouts match so that cast is safe.
const _SOCK_FILTER_LAYOUTS_MATCH: () = assert!(
    std::mem::size_of::<seccompiler::sock_filter>() == std::mem::size_of::<libc::sock_filter>(),
    "seccompiler::sock_filter and libc::sock_filter must have identical layout"
);

/// Build a seccomp BPF program from a set of syscall numbers.
///
/// The filter returns [`SeccompAction::UserNotif`] for every syscall
/// listed in `syscalls` on both `x86_64` and aarch64, except that
/// `open`/`openat` with flags the broker has no decision for are allowed
/// in-kernel with no notification round trip (see [`open_notify_rules`]), and
/// `sendto` without a destination address is allowed likewise (see
/// [`sendto_notify_rules`]). Any other syscall is allowed. The filter also
/// validates `struct seccomp_data.arch` against the target architecture,
/// killing the process on a mismatch.
/// # Panics
/// Panics if seccomp filter construction fails or the compiled BPF program
/// exceeds [`seccompiler::BPF_MAX_LEN`].
#[must_use]
pub fn build_filter(
    syscalls: &std::collections::BTreeSet<i64>,
    creation: FileCreation,
) -> BpfProgram {
    let mut rules: BTreeMap<i64, Vec<seccompiler::SeccompRule>> = BTreeMap::new();
    for &nr in syscalls {
        // `open` takes flags as args[1] and `openat` as args[2].
        let rule = if nr == crate::policy::nr::OPEN {
            open_notify_rules(1, creation)
        } else if nr == crate::policy::nr::OPENAT {
            open_notify_rules(2, creation)
        } else if nr == crate::policy::nr::SENDTO {
            sendto_notify_rules()
        } else {
            // An empty rule vector means "match this syscall regardless of
            // its arguments", which is what the agent's pass-through
            // notification model wants for everything else.
            Vec::new()
        };
        rules.insert(nr, rule);
    }

    SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::UserNotif,
        target_arch(),
    )
    .expect("seccomp filter construction is total for non-empty rule maps")
    .try_into()
    .expect("seccomp filter length is bounded by seccompiler::BPF_MAX_LEN")
}

/// Notify rules for an open-family syscall whose flags are a direct register
/// argument: trap unless the flags prove the broker has nothing to decide.
///
/// `O_DIRECTORY` only opens a directory: it reaches no device node and creates
/// nothing. Without brokered creation, `O_CREAT|O_EXCL` is allowed too: it
/// fails with `EEXIST` on anything that already exists, so it cannot reach an
/// existing device node, the only target class the open gate covers. With
/// brokered creation the broker must see it, as the Landlock floor refuses the
/// tracee's own creation. That predicate's negation is a disjunction
/// (`O_DIRECTORY` clear and `O_CREAT` clear, or `O_DIRECTORY` clear and
/// `O_EXCL` clear), so it takes two rules; a syscall matching either rule
/// notifies, and anything else falls through to the filter's default allow.
fn open_notify_rules(flags_arg: u8, creation: FileCreation) -> Vec<SeccompRule> {
    let clear = |flag: i32| {
        SeccompCondition::new(
            flags_arg,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::MaskedEq(u64::from(flag.cast_unsigned())),
            0,
        )
        .expect("open flag conditions use a valid arg index")
    };
    let rule = |conditions| {
        SeccompRule::new(conditions).expect("an open notify rule always carries conditions")
    };
    match creation {
        FileCreation::Broker => vec![rule(vec![clear(libc::O_DIRECTORY)])],
        FileCreation::Tracee => vec![
            rule(vec![clear(libc::O_DIRECTORY), clear(libc::O_CREAT)]),
            rule(vec![clear(libc::O_DIRECTORY), clear(libc::O_EXCL)]),
        ],
    }
}

/// Notify rule for `sendto`: trap only when `dest_addr` (`args[4]`) is
/// non-null. A null destination sends on a connected socket, which names no
/// address for policy to check, so the broker's answer is always `CONTINUE`;
/// the register cannot change after the filter decides.
fn sendto_notify_rules() -> Vec<SeccompRule> {
    let dest_set = SeccompCondition::new(4, SeccompCmpArgLen::Qword, SeccompCmpOp::Ne, 0)
        .expect("sendto destination condition uses a valid arg index");
    vec![SeccompRule::new(vec![dest_set]).expect("a sendto notify rule always carries conditions")]
}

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
