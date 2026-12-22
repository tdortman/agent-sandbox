//! Pause a sandbox's monotonic and boot-time clocks while its scope is frozen.
//!
//! With clock pause enabled every sandbox runs in its own time namespace and,
//! just before thaw, the `agent_sandbox_timens` kernel module subtracts the
//! frozen time from that namespace's offsets through
//! `/dev/agent-sandbox-timens`.

use std::{
    collections::HashSet,
    fs::{self, File},
    io,
    os::{fd::AsFd as _, unix::fs::MetadataExt as _},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use nix::{
    errno::Errno,
    poll::{PollFd, PollFlags, PollTimeout, poll},
    sys::inotify::{AddWatchFlags, InitFlags, Inotify},
};
use tracing::{error, warn};

use super::lock_unpoisoned;

const TIMENS_DEVICE: &str = "/dev/agent-sandbox-timens";
const OWN_TIME_NAMESPACE: &str = "/proc/self/ns/time";
const TRAP_GRACE: Duration = Duration::from_secs(1);
const MAX_REWIND_NANOS: u64 = (1 << 32) * 1_000_000_000;
const MAX_CGROUPS: usize = 256;
const MAX_PIDS: usize = 16_384;

/// Mirror of the module's ioctl ABI (`agent_sandbox_timens.h`).
#[allow(
    unsafe_code,
    reason = "the ioctl wrapper nix generates is an unsafe fn"
)]
mod device {
    use std::{fs::File, io, os::fd::AsRawFd as _};

    #[repr(C)]
    pub struct RewindRequest {
        pub ns_fd: i32,
        pub cgroup_fd: i32,
        pub flags: u32,
        pub reserved: u32,
        pub nanoseconds: u64,
    }

    nix::ioctl_write_ptr!(timens_rewind, 0xB7, 2, RewindRequest);

    pub fn rewind(
        device: &File,
        namespace: &File,
        cgroup: &File,
        nanoseconds: u64,
    ) -> io::Result<()> {
        let request = RewindRequest {
            ns_fd: namespace.as_raw_fd(),
            cgroup_fd: cgroup.as_raw_fd(),
            flags: 0,
            reserved: 0,
            nanoseconds,
        };
        // SAFETY: `request` is a live `#[repr(C)]` mirror of the struct the
        // ioctl's request code sizes, and `device` is an open file.
        unsafe { timens_rewind(device.as_raw_fd(), &raw const request) }
            .map(drop)
            .map_err(io::Error::from)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct NamespaceId {
    dev: u64,
    ino: u64,
}

impl NamespaceId {
    fn of(metadata: &fs::Metadata) -> Self {
        Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
        }
    }
}

/// Where a scope's unrewound frozen time starts.
#[derive(Clone)]
pub(super) struct FrozenSince {
    bound: Instant,
    stopped: Arc<Mutex<Option<Instant>>>,
    rewound_to: Option<Instant>,
}

impl FrozenSince {
    /// Track a freeze requested on `scope` just now.
    pub(super) fn requested(scope: &Path) -> Self {
        let bound = Instant::now() + TRAP_GRACE;
        let stopped = Arc::new(Mutex::new(None));
        let watcher = Arc::clone(&stopped);
        let events = scope.join("cgroup.events");
        if let Err(error) = thread::Builder::new()
            .name("freeze-watch".to_owned())
            .spawn(move || watch_frozen(&events, &watcher, bound))
        {
            warn!(%error, "cannot watch a frozen scope; its clocks rewind from the grace bound");
        }
        Self {
            bound,
            stopped,
            rewound_to: None,
        }
    }

    pub(super) fn start(&self) -> Instant {
        let stopped =
            (*lock_unpoisoned(&self.stopped)).map_or(self.bound, |seen| seen.min(self.bound));
        self.rewound_to.map_or(stopped, |end| end.max(stopped))
    }

    pub(super) const fn rewound_to(&mut self, end: Instant) {
        self.rewound_to = Some(end);
    }
}

fn watch_frozen(events: &Path, stopped: &Arc<Mutex<Option<Instant>>>, bound: Instant) {
    let Ok(inotify) = Inotify::init(InitFlags::IN_CLOEXEC | InitFlags::IN_NONBLOCK)
        .inspect_err(|error| warn!(%error, "cannot create an inotify instance for a frozen scope"))
    else {
        return;
    };
    if let Err(error) = inotify.add_watch(events, AddWatchFlags::IN_MODIFY) {
        warn!(%error, "cannot watch the events of a frozen scope");
        return;
    }
    loop {
        if fs::read_to_string(events).is_ok_and(|t| t.lines().any(|l| l == "frozen 1")) {
            *lock_unpoisoned(stopped) = Some(Instant::now());
            return;
        }
        let Some(remaining) = bound.checked_duration_since(Instant::now()) else {
            return;
        };
        let timeout = PollTimeout::try_from(remaining + Duration::from_millis(1))
            .unwrap_or(PollTimeout::NONE);
        let mut ready = [PollFd::new(inotify.as_fd(), PollFlags::POLLIN)];
        if poll(&mut ready, timeout).is_err_and(|errno| errno != Errno::EINTR) {
            return;
        }
        while inotify.read_events().is_ok() {}
    }
}

pub(super) struct ClockPause {
    device_path: PathBuf,
    own: Option<NamespaceId>,
}

impl ClockPause {
    pub(super) fn open() -> Self {
        if !Path::new(TIMENS_DEVICE).exists() {
            error!(
                device = TIMENS_DEVICE,
                "clock pause is enabled but the agent_sandbox_timens kernel module is not loaded; \
                 sandboxes will see the frozen time on thaw"
            );
        }
        let own = fs::metadata(OWN_TIME_NAMESPACE)
            .map_err(|error| error!(%error, "cannot identify policyd's own time namespace"))
            .ok()
            .map(|m| NamespaceId::of(&m));
        Self {
            device_path: PathBuf::from(TIMENS_DEVICE),
            own,
        }
    }

    /// Rewind every time namespace in `scope` by the time it has been frozen
    /// since `since`, up to now.
    pub(super) fn rewind_frozen_time(&self, scope: &Path, since: &FrozenSince) -> Option<Instant> {
        let start = since.start();
        if Instant::now() <= start {
            return None;
        }
        let namespaces = match time_namespaces(scope, self.own) {
            Ok(ns) => ns,
            Err(error) => {
                warn!(%error, errno = ?error.raw_os_error(), scope = %scope.display(), "cannot list sandbox processes to rewind their clocks");
                return None;
            }
        };
        let cgroup = match File::open(scope) {
            Ok(cg) => cg,
            Err(error) => {
                warn!(%error, errno = ?error.raw_os_error(), scope = %scope.display(), "cannot open the scope cgroup to rewind sandbox clocks");
                return None;
            }
        };
        let end = Instant::now();
        let nanoseconds = u64::try_from(end.saturating_duration_since(start).as_nanos())
            .map_or(MAX_REWIND_NANOS, |n| n.min(MAX_REWIND_NANOS));
        if nanoseconds == 0 {
            return None;
        }
        let mut rewound = namespaces.is_empty();
        for namespace in &namespaces {
            let result = File::options()
                .read(true)
                .write(true)
                .open(&self.device_path)
                .and_then(|dev| device::rewind(&dev, namespace, &cgroup, nanoseconds));
            match result {
                Ok(()) => rewound = true,
                Err(error) => warn!(
                    %error,
                    errno = ?error.raw_os_error(),
                    scope = %scope.display(),
                    nanoseconds,
                    "failed to rewind sandbox clocks; the thaw proceeds"
                ),
            }
        }
        rewound.then_some(end)
    }
}

pub(super) fn time_namespaces(scope: &Path, skip: Option<NamespaceId>) -> io::Result<Vec<File>> {
    let mut pids = Vec::new();
    collect_pids(scope, &mut pids, &mut { MAX_CGROUPS })?;
    let mut seen: HashSet<NamespaceId> = skip.into_iter().collect();
    let mut namespaces = Vec::new();
    for pid in pids.into_iter().take(MAX_PIDS) {
        let Ok(file) = File::open(format!("/proc/{pid}/ns/time")) else {
            continue;
        };
        let Ok(metadata) = file.metadata() else {
            continue;
        };
        if seen.insert(NamespaceId::of(&metadata)) {
            namespaces.push(file);
        }
    }
    Ok(namespaces)
}

fn collect_pids(cgroup: &Path, pids: &mut Vec<u32>, budget: &mut usize) -> io::Result<()> {
    let procs = fs::read_to_string(cgroup.join("cgroup.procs"))?;
    *budget = budget.saturating_sub(1);
    pids.extend(
        procs
            .lines()
            .filter_map(|line| line.trim().parse::<u32>().ok()),
    );
    for entry in fs::read_dir(cgroup)?.flatten() {
        if *budget == 0 {
            break;
        }
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            let _ = collect_pids(&entry.path(), pids, budget);
        }
    }
    Ok(())
}
