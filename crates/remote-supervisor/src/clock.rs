//! Monotonic and boottime clock virtualization during interactive approval
//! freezes (`'P'` frame), built on `nix::time` and shared tracee memory
//! helpers.

use std::{mem::size_of, os::fd::BorrowedFd};

use agent_sandbox_sysutil::remote::{
    SeccompNotif, SeccompNotifResp, seccomp_notif_id_valid, seccomp_notif_send,
};
use nix::time::{ClockId, clock_gettime};

use crate::{mem, net::SIGNAL_CHECK_MS};

const TIMER_ABSTIME: u64 = 1;

struct Sleeper {
    id: u64,
    tid: u32,
    clock_id: libc::clockid_t,
    deadline: i64,
}

/// Tracks total paused nanoseconds and pending absolute `clock_nanosleep`
/// calls.
#[derive(Default)]
pub struct ClockState {
    /// Whether clock virtualization was enabled by the broker (`'P'` frame).
    pub pause_clock: bool,
    /// Total nanoseconds spent frozen waiting on interactive approvals.
    pub paused_ns: i64,
    sleepers: Vec<Sleeper>,
}

impl ClockState {
    /// New clock state with clock virtualization enabled according to
    /// `pause_clock`.
    #[must_use]
    pub const fn new(pause_clock: bool) -> Self {
        Self {
            pause_clock,
            paused_ns: 0,
            sleepers: Vec::new(),
        }
    }

    /// Current raw monotonic/boottime nanoseconds via
    /// `nix::time::clock_gettime`.
    #[must_use]
    pub fn now_ns(clock_id: libc::clockid_t) -> i64 {
        clock_gettime(ClockId::from_raw(clock_id)).map_or(0, |ts| {
            ts.tv_sec()
                .saturating_mul(1_000_000_000)
                .saturating_add(ts.tv_nsec())
        })
    }

    /// Whether `clock_id` is one of the monotonic/boottime clocks virtualized
    /// while frozen.
    #[must_use]
    pub const fn is_virtual_clock(clock_id: libc::clockid_t) -> bool {
        matches!(
            clock_id,
            libc::CLOCK_MONOTONIC
                | libc::CLOCK_MONOTONIC_RAW
                | libc::CLOCK_MONOTONIC_COARSE
                | libc::CLOCK_BOOTTIME
        )
    }

    fn virtual_clock_id(notif: &SeccompNotif) -> Option<libc::clockid_t> {
        let id = mem::int_arg(notif.data.args[0]);
        Self::is_virtual_clock(id).then_some(id)
    }

    /// Handle `SYS_clock_gettime`: subtract `paused_ns` for monotonic/boottime
    /// clocks. Returns `None` to continue in kernel, or `Some(0 | -errno)`.
    pub fn handle_clock_gettime(
        &self,
        listener: BorrowedFd<'_>,
        notif: &SeccompNotif,
    ) -> Option<i32> {
        let clock_id = Self::virtual_clock_id(notif)?;
        let adjusted = Self::now_ns(clock_id).saturating_sub(self.paused_ns).max(0);
        let mut bytes = [0_u8; size_of::<libc::timespec>()];
        bytes[..8].copy_from_slice(&(adjusted / 1_000_000_000).to_ne_bytes());
        bytes[8..16].copy_from_slice(&(adjusted % 1_000_000_000).to_ne_bytes());
        if !seccomp_notif_id_valid(listener, notif.id) {
            return Some(-libc::EFAULT);
        }
        Some(mem::write_exact(notif.pid, notif.data.args[1], &bytes).map_or_else(|e| e, |()| 0))
    }

    /// Handle `SYS_clock_nanosleep`: enqueue `TIMER_ABSTIME` sleeps on
    /// monotonic/boottime clocks so approval waits do not count toward their
    /// deadlines.
    pub fn handle_clock_nanosleep(&mut self, notif: &SeccompNotif) -> ClockSleepOutcome {
        let Some(clock_id) = Self::virtual_clock_id(notif) else {
            return ClockSleepOutcome::ContinueKernel;
        };
        if (notif.data.args[1] & TIMER_ABSTIME) == 0 {
            return ClockSleepOutcome::ContinueKernel;
        }
        let Ok(raw) =
            mem::read_exact::<{ size_of::<libc::timespec>() }>(notif.pid, notif.data.args[2])
        else {
            return ClockSleepOutcome::ReplyError(-libc::EFAULT);
        };
        let (sec, nsec) = (mem::ne_i64(&raw, 0), mem::ne_i64(&raw, 8));
        if !(0..1_000_000_000).contains(&nsec) || sec < 0 {
            return ClockSleepOutcome::ReplyError(-libc::EINVAL);
        }
        self.sleepers.push(Sleeper {
            id: notif.id,
            tid: notif.pid,
            clock_id,
            deadline: sec.saturating_mul(1_000_000_000).saturating_add(nsec),
        });
        ClockSleepOutcome::Deferred
    }

    /// Wake any due sleepers, and interrupted ones, and return the next
    /// `poll()` timeout in milliseconds (`None` if no sleepers remain).
    pub fn wake_sleepers(&mut self, listener: BorrowedFd<'_>) -> Option<u16> {
        let mut soonest: Option<i64> = None;
        self.sleepers.retain(|s| {
            if !seccomp_notif_id_valid(listener, s.id) {
                return false;
            }
            let virtual_now = Self::now_ns(s.clock_id).saturating_sub(self.paused_ns);
            let wait = s.deadline.saturating_sub(virtual_now);
            // An absolute sleep that a handler interrupts fails with `EINTR`.
            let error = if wait <= 0 {
                Some(0)
            } else {
                mem::caught_signal(s.tid).map(|_| -libc::EINTR)
            };
            if let Some(error) = error {
                let _ = seccomp_notif_send(listener, SeccompNotifResp {
                    id: s.id,
                    val: 0,
                    error,
                    flags: 0,
                });
                return false;
            }
            let ms = (wait + 999_999) / 1_000_000;
            soonest = Some(soonest.map_or(ms, |prev| prev.min(ms)));
            true
        });
        soonest
            .map(|ms| u16::try_from(ms.min(i64::from(SIGNAL_CHECK_MS))).unwrap_or(SIGNAL_CHECK_MS))
    }
}

/// Outcome of handling `SYS_clock_nanosleep`.
pub enum ClockSleepOutcome {
    /// Let the kernel execute the syscall normally.
    ContinueKernel,
    /// Immediately reply with a negated errno.
    ReplyError(i32),
    /// Notification is parked in `sleepers` until virtual deadline elapses.
    Deferred,
}
