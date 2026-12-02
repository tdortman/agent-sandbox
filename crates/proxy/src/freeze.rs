//! Freezer state of a flow owner's cgroup.
//!
//! Policyd freezes the whole sandbox while an approval is pending. Frozen
//! processes run no userspace code, so a deadline that waits on the client
//! must not count the time the owner spends frozen.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::LazyLock,
    time::Duration,
};

use tokio::{sync::watch, time::Instant};

/// The cgroups policyd holds frozen, as it last published them. Without a
/// subscriber it stays empty, which counts every owner as running.
static FROZEN: LazyLock<watch::Sender<BTreeSet<PathBuf>>> =
    LazyLock::new(|| watch::Sender::new(BTreeSet::new()));

/// Replace the set of frozen cgroups with policyd's latest publication.
pub fn publish_frozen_cgroups(cgroups: BTreeSet<PathBuf>) {
    FROZEN.send_if_modified(|current| {
        let changed = *current != cgroups;

        if changed {
            *current = cgroups;
        }

        changed
    });
}

/// Whether a freeze is requested on the cgroup or an ancestor.
///
/// Policyd writes `cgroup.freeze`, so its published request decides, not the
/// `frozen` state in `cgroup.events`: the kernel reports that only once every
/// task stopped, and a task waiting on a seccomp notification its frozen
/// broker already received never does. A cgroup policyd does not hold counts
/// as running.
#[must_use]
pub fn cgroup_frozen(cgroup: &Path) -> bool {
    holds(&FROZEN.borrow(), cgroup)
}

fn holds(frozen: &BTreeSet<PathBuf>, cgroup: &Path) -> bool {
    cgroup.ancestors().any(|dir| frozen.contains(dir))
}

/// A view of the frozen set that reports its changes.
pub struct FreezeWatch {
    frozen: watch::Receiver<BTreeSet<PathBuf>>,
}

impl FreezeWatch {
    /// A view that has seen the set as of now.
    #[must_use]
    pub fn new() -> Self {
        Self {
            frozen: FROZEN.subscribe(),
        }
    }

    /// [`cgroup_frozen`] on the set as of now. It also marks that set as
    /// seen, so a [`changed`](Self::changed) after it resolves for every
    /// change since the read and never for the set read here.
    pub fn frozen(&mut self, cgroup: &Path) -> bool {
        holds(&self.frozen.borrow_and_update(), cgroup)
    }

    /// Resolves once the frozen set changed since the last
    /// [`frozen`](Self::frozen) read.
    pub async fn changed(&mut self) {
        // The set lives in a static, so its sender never goes away.
        let _ = self.frozen.changed().await;
    }
}

impl Default for FreezeWatch {
    fn default() -> Self {
        Self::new()
    }
}

/// Resolves once `owner_cgroup` has run for `budget`.
///
/// Time the owner spends frozen does not count; `None` counts all time. While
/// the owner is thawed this sleeps out what is left, and while it is frozen it
/// waits for the set to change.
pub async fn unfrozen_for(owner_cgroup: Option<&Path>, budget: Duration) {
    let Some(owner) = owner_cgroup else {
        tokio::time::sleep(budget).await;
        return;
    };
    let mut freeze = FreezeWatch::new();
    let mut remaining = budget;

    loop {
        if freeze.frozen(owner) {
            freeze.changed().await;
            continue;
        }

        let thawed_at = Instant::now();

        tokio::select! {
            () = tokio::time::sleep(remaining) => return,
            () = freeze.changed() => remaining = remaining.saturating_sub(thawed_at.elapsed()),
        }
    }
}

/// Mark `cgroup` frozen or running, as policyd's publication would.
#[cfg(test)]
pub(crate) fn set_frozen(cgroup: &Path, frozen: bool) {
    FROZEN.send_modify(|set| {
        if frozen {
            set.insert(cgroup.to_path_buf());
        } else {
            set.remove(cgroup);
        }
    });
}

#[cfg(test)]
mod tests {
    use std::{path::Path, time::Duration};

    use tokio::time::Instant;

    use super::{cgroup_frozen, set_frozen, unfrozen_for};

    const BUDGET: Duration = Duration::from_millis(50);

    #[tokio::test(start_paused = true)]
    async fn an_owner_less_wait_counts_all_time() {
        let started = Instant::now();
        unfrozen_for(None, BUDGET).await;
        assert_eq!(started.elapsed(), BUDGET);
    }

    #[test]
    fn freeze_request_on_cgroup_or_ancestor_counts_as_frozen() {
        let root = Path::new("/freeze-test/ancestors");
        let child = root.join("scope");
        assert!(!cgroup_frozen(&child));

        set_frozen(root, true);
        assert!(cgroup_frozen(&child), "ancestor freeze covers the child");

        set_frozen(&child, true);
        set_frozen(root, false);
        assert!(cgroup_frozen(&child));
    }

    #[test]
    fn unpublished_cgroup_counts_as_running() {
        assert!(!cgroup_frozen(Path::new("/freeze-test/gone")));
    }

    #[tokio::test(start_paused = true)]
    async fn unfrozen_for_subtracts_only_thawed_time() {
        let owner = Path::new("/freeze-test/unfrozen-for");
        let started = Instant::now();

        let waiting = tokio::spawn(async move {
            unfrozen_for(
                Some(Path::new("/freeze-test/unfrozen-for")),
                Duration::from_secs(30),
            )
            .await;
            started.elapsed()
        });
        tokio::time::sleep(Duration::from_secs(10)).await;
        set_frozen(owner, true);
        tokio::time::sleep(Duration::from_secs(100)).await;
        assert!(!waiting.is_finished(), "frozen time does not count");
        set_frozen(owner, false);

        let elapsed = waiting.await.expect("waiter");
        assert_eq!(elapsed, Duration::from_secs(10 + 100 + 20));
    }

    #[tokio::test(start_paused = true)]
    async fn unfrozen_for_ignores_changes_of_other_owners() {
        let owner = Path::new("/freeze-test/own");
        let started = Instant::now();
        let waiting = tokio::spawn(async move {
            unfrozen_for(Some(Path::new("/freeze-test/own")), Duration::from_secs(30)).await;
            started.elapsed()
        });
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            set_frozen(Path::new("/freeze-test/other"), true);
            tokio::time::sleep(Duration::from_secs(1)).await;
            set_frozen(Path::new("/freeze-test/other"), false);
        }
        assert_eq!(waiting.await.expect("waiter"), Duration::from_secs(30));
        assert!(!cgroup_frozen(owner));
    }
}
