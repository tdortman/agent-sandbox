//! Local copies of policyd decisions that enforcement gates answer from.
//!
//! A gate may answer a request itself only while its copy agrees with
//! policyd. This module owns every such copy and the contract that keeps it
//! honest:
//!
//! - **Filesystem rules** ([`FilesystemReplica`]): the syscall broker and the
//!   fanotify monitor answer opens from the merged filesystem rules of their
//!   sandbox. Each reads them through a [`SnapshotSource`]: the monitor runs as
//!   root and asks policyd over RPC ([`PolicydRpc`]); the broker runs as the
//!   sandbox user and reads the per-session export policyd keeps current
//!   ([`SessionExport`]). A follower thread refetches every
//!   [`REFRESH_INTERVAL`] and swaps the copy in, so a deny added or an allow
//!   removed after a gate started reaches its local answers within a bounded
//!   number of intervals. A failed fetch replaces the copy with an empty one,
//!   which sends every request to policyd.
//! - **Destination verdicts** ([`replayable_destination_verdict`]): which of
//!   policyd's network answers the packet gate may publish into its kernel
//!   cache. The per-source rule sits next to [`VerdictSource`], so a new source
//!   cannot be added without deciding whether it replays.
//!
//! Readers pay one uncontended `RwLock` read per request and no syscall.
//! Replacement takes the write lock.

use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard},
    time::{Duration, SystemTime},
};

use crate::{
    FilesystemRule, FilesystemSection, InodeIdentity, PersistentRpcClient, Policy, RequestContext,
    RpcReply, RpcRequest, StaticPolicyAllow, VerdictSource,
    policy::FilesystemCheck,
    verdict_map::{VERDICT_ALLOW, VERDICT_DENY},
};

/// Interval between fetches of the current filesystem rules.
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(1);

/// Delay before the first refetch of a follower, so a gate that started before
/// its snapshot source was ready does not stay without local grants for a
/// whole [`REFRESH_INTERVAL`].
const FIRST_REFRESH_DELAY: Duration = Duration::from_millis(100);

/// Timeout for one snapshot request.
const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(1);

/// Filesystems stamp ctime from a coarse clock that can trail the realtime
/// clock, so a link made just after a snapshot request may carry an earlier
/// ctime. Only inodes changed this long before the request are trusted.
const CTIME_CLOCK_SLACK: Duration = Duration::from_secs(1);

/// Directory, below the directory shared with sandboxes, that holds one
/// subdirectory of exports per sandbox session.
pub const SESSION_EXPORT_DIR: &str = "sessions";

/// File name of a session's filesystem export.
pub const SESSION_EXPORT_FILE: &str = "filesystem.json";

/// Directory of every session's export below the shared directory.
#[must_use]
pub fn session_export_root(shared_dir: &Path) -> PathBuf {
    shared_dir.join(SESSION_EXPORT_DIR)
}

/// Path of one session's filesystem export, or `None` when `session_id` is
/// not a plain file name that cannot leave the export directory.
#[must_use]
pub fn session_export_path(shared_dir: &Path, session_id: &str) -> Option<PathBuf> {
    let plain = !session_id.is_empty()
        && !session_id.starts_with('.')
        && session_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));

    plain.then(|| {
        session_export_root(shared_dir)
            .join(session_id)
            .join(SESSION_EXPORT_FILE)
    })
}

/// Decide whether a policyd network answer may be replayed from a cache.
///
/// Denials of any source replay: they fail fast and are healed by the
/// cache's generation bump when grants change. Allows replay only when
/// [`VerdictSource::replayable_allow`] holds. An allow rests on policy state
/// and on the name the destination was judged under, so the cache must retire
/// it when either changes: on a change of policyd's decision generation and on
/// a change of the DNS mapping. An answer without a source is a local
/// fail-closed deny, a transient error rather than a decision, and never
/// replays.
///
/// Replay is within one sandbox only: the cache keys entries by the deciding
/// sandbox's cgroup, because sandboxes merge different policy layers and one
/// sandbox's answer says nothing about another's.
///
/// Returns the verdict byte to publish.
#[must_use]
pub fn replayable_destination_verdict(allowed: bool, source: Option<&VerdictSource>) -> Option<u8> {
    let source = source?;
    if !allowed {
        return Some(VERDICT_DENY);
    }

    source.replayable_allow().then_some(VERDICT_ALLOW)
}

/// Policy state a gate answers filesystem requests from without asking
/// policyd.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FilesystemSnapshot {
    /// Merged filesystem allow and deny rules.
    pub filesystem: FilesystemSection,
    /// Inodes whose hard links policyd must still check.
    pub denied_inodes: HashSet<InodeIdentity>,
}

/// Where a gate obtains its filesystem snapshot.
pub trait SnapshotSource {
    /// The current snapshot, or `None` when it cannot be obtained.
    fn fetch(&mut self) -> Option<FilesystemSnapshot>;
}

/// Snapshots requested from policyd over RPC. Needs a peer policyd lets
/// request them, which is root.
pub struct PolicydRpc<'a> {
    runtime: tokio::runtime::Runtime,
    client: PersistentRpcClient,
    request: RpcRequest<'a>,
}

impl<'a> PolicydRpc<'a> {
    /// A source that requests snapshots for `ctx` through `client`.
    ///
    /// # Errors
    /// Returns the error from creating the source's async runtime.
    pub fn new(client: PersistentRpcClient, ctx: RequestContext<'a>) -> std::io::Result<Self> {
        Ok(Self {
            runtime: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?,
            client,
            request: RpcRequest::FilesystemSnapshot { ctx },
        })
    }
}

impl SnapshotSource for PolicydRpc<'_> {
    fn fetch(&mut self) -> Option<FilesystemSnapshot> {
        let reply = self
            .runtime
            .block_on(self.client.request(&self.request, SNAPSHOT_TIMEOUT));

        match reply {
            Ok(RpcReply::FilesystemSnapshot {
                filesystem,
                denied_inodes,
            }) => Some(FilesystemSnapshot {
                filesystem,
                denied_inodes,
            }),

            Ok(_) => {
                self.client.invalidate();
                tracing::warn!("unexpected reply to filesystem snapshot; disabling local grants");

                None
            }

            Err(error) => {
                tracing::warn!(%error, "filesystem snapshot unavailable; disabling local grants");

                None
            }
        }
    }
}

enum ExportCache {
    Empty,
    Cached(ParsedExport),
}

/// Snapshots read from the per-session export policyd maintains.
///
/// The file is parsed again only when its file version changes. A missing,
/// unreadable or malformed file yields no snapshot.
pub struct SessionExport {
    path: PathBuf,
    parsed: ExportCache,
}

/// The last parsed export and the version of the file it came from.
struct ParsedExport {
    stamp: crate::internal::FileVersion,
    snapshot: FilesystemSnapshot,
}

impl SessionExport {
    /// A source reading the export at `path`.
    #[must_use]
    pub const fn new(path: PathBuf) -> Self {
        Self {
            path,
            parsed: ExportCache::Empty,
        }
    }
}

impl SnapshotSource for SessionExport {
    fn fetch(&mut self) -> Option<FilesystemSnapshot> {
        let outcome = std::fs::metadata(&self.path).and_then(|metadata| {
            let stamp = crate::internal::FileVersion::from_metadata(&metadata);

            match &self.parsed {
                ExportCache::Cached(parsed) if parsed.stamp == stamp => Ok(parsed.snapshot.clone()),
                ExportCache::Empty | ExportCache::Cached(_) => {
                    let filesystem: FilesystemSection =
                        serde_json::from_slice(&std::fs::read(&self.path)?)
                            .map_err(std::io::Error::other)?;
                    let snapshot = FilesystemSnapshot {
                        filesystem,
                        denied_inodes: HashSet::new(),
                    };
                    self.parsed = ExportCache::Cached(ParsedExport {
                        stamp,
                        snapshot: snapshot.clone(),
                    });

                    Ok(snapshot)
                }
            }
        });

        match outcome {
            Ok(snapshot) => Some(snapshot),
            Err(error) => {
                self.parsed = ExportCache::Empty;
                tracing::warn!(
                    path = %self.path.display(),
                    %error,
                    "session filesystem export unavailable; disabling local grants"
                );

                None
            }
        }
    }
}

/// Whether hard-linked regular files can be trusted locally.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkTrust {
    Untrusted,
    SettledBefore(i128),
}

/// One immutable generation of the local filesystem policy.
pub struct LocalFilesystem {
    denied_inodes: HashSet<InodeIdentity>,
    allow: StaticPolicyAllow,
    link_trust: LinkTrust,
}

impl LocalFilesystem {
    /// Build from the snapshot requested at `requested`. Without a snapshot
    /// no local grant applies and every hard-linked file goes to policyd.
    fn build(
        snapshot: Option<FilesystemSnapshot>,
        requested: SystemTime,
        project_root: Option<PathBuf>,
    ) -> Self {
        let link_trust = if snapshot.is_some() {
            links_settled_before(requested)
        } else {
            LinkTrust::Untrusted
        };
        let FilesystemSnapshot {
            filesystem,
            denied_inodes,
        } = snapshot.unwrap_or_default();
        let allow = StaticPolicyAllow::from_policy(
            Policy {
                filesystem,
                ..Policy::default()
            },
            project_root,
        );

        Self {
            denied_inodes,
            allow,
            link_trust,
        }
    }

    /// The allow and deny rules of this generation.
    #[must_use]
    pub const fn allow(&self) -> &StaticPolicyAllow {
        &self.allow
    }

    /// Whether the rules allow every path/access pair. An empty rule set
    /// allows nothing, so every request goes to policyd.
    #[must_use]
    pub fn allows_all(&self, checks: &[FilesystemCheck]) -> bool {
        !self.allow.is_empty() && self.allow.allows_all(checks)
    }

    /// Whether a hard-linked regular file must be checked by policyd: it
    /// aliases a denied inode, or a link may postdate the denied inode set
    /// because `link` updates the inode's ctime.
    #[must_use]
    pub fn hard_link_needs_policyd(&self, inode: &InodeIdentity, changed_nanos: i128) -> bool {
        let postdates = match self.link_trust {
            LinkTrust::Untrusted => true,
            LinkTrust::SettledBefore(cutoff) => changed_nanos >= cutoff,
        };
        postdates || self.denied_inodes.contains(inode)
    }
}

/// Realtime nanoseconds before which a changed inode is covered by a
/// snapshot requested at `requested`.
fn links_settled_before(requested: SystemTime) -> LinkTrust {
    requested
        .checked_sub(CTIME_CLOCK_SLACK)
        .and_then(|settled| settled.duration_since(SystemTime::UNIX_EPOCH).ok())
        .and_then(|settled| i128::try_from(settled.as_nanos()).ok())
        .map_or(LinkTrust::Untrusted, LinkTrust::SettledBefore)
}

/// Whether `next` may take away a grant `prev` made: a deny rule added or
/// widened, an allow rule removed or narrowed, a denied inode added, or hard
/// links no longer trusted as far back as before. Kernel grants derived from
/// `prev` (ignore marks) stay valid when this is false, because the new rules
/// then allow everything the old ones did and deny nothing more.
///
/// Rules are compared by the path's exact bytes and access; comments and order
/// do not matter. A rule counts as kept only when the other generation holds
/// one for the same path whose access covers every access the rule's does, so
/// any other difference (a path spelled differently, an access split in two)
/// counts as a change.
fn grants_may_shrink(prev: &LocalFilesystem, next: &LocalFilesystem) -> bool {
    fn covered<'a>(
        rule: &FilesystemRule,
        mut by: impl Iterator<Item = &'a FilesystemRule>,
    ) -> bool {
        by.any(|other| {
            other.path.as_os_str() == rule.path.as_os_str()
                && other.access.access_superset(rule.access)
        })
    }

    let links_less_trusted = match (prev.link_trust, next.link_trust) {
        (LinkTrust::Untrusted, _) => false,
        (LinkTrust::SettledBefore(_), LinkTrust::Untrusted) => true,
        (LinkTrust::SettledBefore(old), LinkTrust::SettledBefore(new)) => new < old,
    };

    next.allow
        .deny_rules()
        .any(|rule| !covered(rule, prev.allow.deny_rules()))
        || prev
            .allow
            .allow_rules()
            .any(|rule| !covered(rule, next.allow.allow_rules()))
        || !next.denied_inodes.is_subset(&prev.denied_inodes)
        || links_less_trusted
}

/// The local copy of one sandbox's filesystem policy.
///
/// Readers take [`read`](Self::read) for each answer. Replacement takes the
/// write lock, so a caller that must act before the old generation stops
/// answering (revoking kernel grants derived from it) does so inside
/// [`replace`](Self::replace)'s `revoke` hook, with no reader running.
pub struct FilesystemReplica {
    project_root: Option<PathBuf>,
    local: RwLock<Arc<LocalFilesystem>>,
}

impl FilesystemReplica {
    /// A replica holding the snapshot requested at `requested`, or no local
    /// grants for `None`.
    #[must_use]
    pub fn new(
        snapshot: Option<FilesystemSnapshot>,
        requested: SystemTime,
        project_root: Option<PathBuf>,
    ) -> Self {
        Self {
            local: RwLock::new(Arc::new(LocalFilesystem::build(
                snapshot,
                requested,
                project_root.clone(),
            ))),
            project_root,
        }
    }

    /// Fetch the first generation, blocking the caller. An unavailable source
    /// yields a replica without local grants.
    #[must_use]
    pub fn fetch(source: &mut impl SnapshotSource, project_root: Option<PathBuf>) -> Self {
        let requested = SystemTime::now();

        Self::new(source.fetch(), requested, project_root)
    }

    /// The current generation.
    pub fn read(&self) -> RwLockReadGuard<'_, Arc<LocalFilesystem>> {
        self.local
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether the current generation allows every path/access pair.
    ///
    /// The paths are resolved on disk without the lock: a FUSE server may have
    /// to answer, whose own requests would queue behind a waiting replacement.
    #[must_use]
    pub fn allows_all(&self, checks: &[FilesystemCheck]) -> bool {
        let current = Arc::clone(&self.read());
        current.allows_all(checks)
    }

    /// Exclude every reader and replacement until the guard drops.
    pub fn lock_exclusive(&self) -> RwLockWriteGuard<'_, Arc<LocalFilesystem>> {
        self.local
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Install the generation built from `snapshot`.
    ///
    /// The generation is rebuilt even when the rules are unchanged, because
    /// deny rule symlink aliases are resolved once per build. `revoke` runs
    /// only when the new generation can take away something the old one
    /// granted (see [`grants_may_shrink`]), under the write lock and before
    /// the old generation is replaced.
    pub fn replace(
        &self,
        snapshot: Option<FilesystemSnapshot>,
        requested: SystemTime,
        revoke: impl FnOnce(),
    ) {
        let next = LocalFilesystem::build(snapshot, requested, self.project_root.clone());
        let mut local = self.lock_exclusive();
        if grants_may_shrink(&local, &next) {
            revoke();
        }
        *local = Arc::new(next);
    }

    /// Refetch from `source` every `interval` until `stop` returns true,
    /// blocking the caller. A failed fetch installs a generation without
    /// local grants.
    pub fn follow(
        &self,
        source: &mut impl SnapshotSource,
        interval: Duration,
        stop: impl Fn() -> bool,
        mut revoke: impl FnMut(),
    ) {
        let mut delay = interval.min(FIRST_REFRESH_DELAY);
        while !stop() {
            std::thread::sleep(delay);
            delay = interval;
            let requested = SystemTime::now();
            self.replace(source.fetch(), requested, &mut revoke);
        }
    }
}
