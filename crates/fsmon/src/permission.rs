//! Permission decisions for fanotify open events.
//!
//! A [`PermissionGate`] carries one permission event to its answer: the
//! monitor's own opens first, then the local policy replica, then the opener's
//! cgroup, then policyd. It owns the
//! ignore marks derived from static allows and revokes them when the policy
//! changes. Kernel effects go through [`Kernel`].

mod blocked_open;
mod host_proc;

use std::{
    collections::HashSet,
    io,
    os::fd::OwnedFd,
    path::{Path, PathBuf},
    sync::{
        Mutex, RwLockWriteGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use agent_sandbox_core::{
    FileAccess, FilesystemReplica, InodeIdentity, LocalFilesystem, PersistentRpcClient, PolicydRpc,
    REFRESH_INTERVAL, RequestContext, StaticPolicyAllow,
};
use agent_sandbox_sysutil::{FAN_OPEN_EXEC_PERM, FAN_OPEN_PERM};
use nix::sys::stat::{FileStat, SFlag, fstat};

use self::blocked_open::{EventPath, mask_to_access, resolve_blocked_open_path};
pub use self::host_proc::{CgroupPath, HostProc};
use crate::MonitorClient;

/// Answer to one permission event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Answer {
    /// The open proceeds.
    Allow,
    /// The open fails.
    Deny,
}

/// Kernel effects of permission decisions.
pub trait Kernel {
    /// Answer the permission event that owns `event_fd`.
    fn answer(&self, event_fd: &OwnedFd, answer: Answer);

    /// Stop reporting the permission events in `mask` for the inode
    /// `event_fd` pins.
    ///
    /// # Errors
    /// Returns the error from installing the mark.
    fn mark_ignore(&self, event_fd: &OwnedFd, mask: u64) -> io::Result<()>;

    /// Remove every ignore mark, including those whose pathname changed.
    ///
    /// # Errors
    /// Returns the error from flushing the marks.
    fn flush_marks(&self) -> io::Result<()>;
}

/// Last resort when ignore marks cannot be revoked.
pub trait SandboxStop {
    /// Stop every process of the sandbox.
    ///
    /// # Errors
    /// Returns an error when the sandbox cannot be stopped.
    fn stop_sandbox(&self) -> io::Result<()>;

    /// Ask the monitor to exit; its marks end with its fanotify group.
    fn request_shutdown(&self);
}

/// One fanotify permission event, owned until its answer.
pub struct PermissionEvent {
    /// Event mask reported by the kernel.
    pub mask: u64,
    /// Thread id of the opener in the host pid namespace.
    pub pid: i32,
    /// Descriptor the kernel opened on the file being opened.
    pub event_fd: OwnedFd,
}

/// Maximum tracked ignore-marked paths.
pub const IGNORE_MARK_CAP: usize = 65536;

/// Ignore marks for statically allowed files the sandbox can never write.
///
/// A mark is a kernel grant, so marks exist only together with a way to stop
/// the sandbox when they cannot be revoked.
pub struct IgnoreMarks {
    readonly_devices: HashSet<u64>,
    stop: Box<dyn SandboxStop + Send + Sync>,
    marked: Mutex<HashSet<PathBuf>>,
    cap_warned: AtomicBool,
}

impl IgnoreMarks {
    /// Marks for regular files on `readonly_devices` and for root-owned ones,
    /// with `stop` as the fallback when they cannot be revoked.
    #[must_use]
    pub fn new(readonly_devices: HashSet<u64>, stop: Box<dyn SandboxStop + Send + Sync>) -> Self {
        Self {
            readonly_devices,
            stop,
            marked: Mutex::new(HashSet::new()),
            cap_warned: AtomicBool::new(false),
        }
    }
}

/// Decision counters. Relaxed atomics: workers bump them on the hot path
/// while the control loop samples them for the periodic log line.
#[derive(Debug, Default)]
struct Stats {
    events: AtomicU64,
    local_answers: AtomicU64,
    policyd_calls: AtomicU64,
    marks_added: AtomicU64,
    marks_flushed: AtomicU64,
}

/// A sample of the decision counters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecisionCounts {
    /// Permission events handled.
    pub events: u64,
    /// Answers that needed no policyd call (fast path and static allows).
    pub local_answers: u64,
    /// Answers that called policyd.
    pub policyd_calls: u64,
    /// Ignore marks installed.
    pub marks_added: u64,
    /// Tracked paths released by a flush.
    pub marks_flushed: u64,
}

/// What a [`PermissionGate`] decides with.
pub struct GateSetup<K> {
    /// Kernel effects of the decisions.
    pub kernel: K,
    /// Pid of the monitor, whose own opens are always allowed.
    pub self_pid: i32,
    /// Cgroup of the sandbox; openers outside it are allowed unchecked.
    pub sandbox_cgroup: CgroupPath,
    /// Host procfs, for the pids fanotify reports.
    pub host_proc: HostProc,
    /// Request context sent with every policyd request.
    pub ctx: RequestContext,
    /// Path of the policyd socket.
    pub socket_path: PathBuf,
    /// Local copy of the sandbox's filesystem policy.
    pub policy: FilesystemReplica,
    /// Ignore marks, or `None` to keep every permission event flowing.
    pub ignore_marks: Option<IgnoreMarks>,
}

/// Decides the permission events of one sandbox.
///
/// A static allow is answered and marked under the policy read lock, and a
/// policy generation is replaced only under the write lock after the marks
/// are flushed, so no mark outlives the rules that granted it.
pub struct PermissionGate<K> {
    setup: GateSetup<K>,
    stats: Stats,
    /// Ids of openers proven to belong to the sandbox cgroup, shared by every
    /// worker. Only membership is kept, never an answer: a member's event is
    /// then decided by the policy replica and policyd, so a reused id that
    /// now names another process gets no grant from this set, and policy
    /// revocation (the replica and policyd) is the only path that matters.
    sandbox_pids: Mutex<HashSet<i32>>,
}

/// Where the opener of an event stands relative to the sandbox cgroup.
enum Opener {
    Member,
    Outsider,
    Unreadable,
}

/// An open the local policy allows, with what its answer and mark need.
struct StaticOpen<'a> {
    policy: &'a LocalFilesystem,
    path: &'a EventPath,
    event_fd: &'a OwnedFd,
    mask: u64,
    stat: Option<&'a FileStat>,
}

/// No event is answered from the policy, and no mark installed, until this
/// drops.
#[must_use]
pub struct GrantsRevoked<'gate> {
    _policy: RwLockWriteGuard<'gate, LocalFilesystem>,
}

struct RespondedEvent;

impl<K: Kernel> PermissionGate<K> {
    /// A gate deciding with `setup`.
    #[must_use]
    pub fn new(setup: GateSetup<K>) -> Self {
        Self {
            setup,
            stats: Stats::default(),
            sandbox_pids: Mutex::new(HashSet::new()),
        }
    }

    /// The kernel adapter the gate answers through.
    pub const fn kernel(&self) -> &K {
        &self.setup.kernel
    }

    /// The decision counters as of now.
    #[must_use]
    pub fn counts(&self) -> DecisionCounts {
        let sample = |counter: &AtomicU64| counter.load(Ordering::Relaxed);

        DecisionCounts {
            events: sample(&self.stats.events),
            local_answers: sample(&self.stats.local_answers),
            policyd_calls: sample(&self.stats.policyd_calls),
            marks_added: sample(&self.stats.marks_added),
            marks_flushed: sample(&self.stats.marks_flushed),
        }
    }

    /// A worker with its own policyd connection and async runtime.
    ///
    /// # Errors
    /// Returns the error from creating the worker's async runtime.
    pub fn worker(&self) -> io::Result<Worker<'_, K>> {
        Ok(Worker {
            gate: self,
            runtime: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?,
            rpc: MonitorClient::new(self.setup.socket_path.clone()),
        })
    }

    /// Refetch the policy from policyd every [`REFRESH_INTERVAL`] until `stop`
    /// returns true, blocking the caller. A changed policy revokes the ignore
    /// marks before it answers any event.
    ///
    /// # Errors
    /// Returns the error from creating the snapshot source's async runtime.
    pub fn follow_policy(&self, stop: impl Fn() -> bool) -> io::Result<()> {
        let mut source = PolicydRpc::new(
            PersistentRpcClient::new(self.setup.socket_path.clone()),
            self.setup.ctx.clone(),
        )?;
        self.setup
            .policy
            .follow(&mut source, REFRESH_INTERVAL, stop, || {
                self.flush_or_stop_sandbox();
            });

        Ok(())
    }

    /// Revoke every ignore mark. No event is answered from the policy, and so
    /// no mark is installed, until the returned guard drops.
    pub fn revoke_grants(&self) -> GrantsRevoked<'_> {
        let policy = self.setup.policy.lock_exclusive();
        self.flush_or_stop_sandbox();

        GrantsRevoked { _policy: policy }
    }

    fn finish_event(&self, event_fd: &OwnedFd, answer: Answer) -> RespondedEvent {
        self.setup.kernel.answer(event_fd, answer);
        RespondedEvent
    }

    fn answer_locally(&self, event_fd: &OwnedFd, answer: Answer) -> RespondedEvent {
        self.stats.local_answers.fetch_add(1, Ordering::Relaxed);
        self.finish_event(event_fd, answer)
    }

    /// Classify the opener of an event by its cgroup. Costs procfs reads
    /// until the opener is known to be a member.
    fn opener(&self, pid: i32) -> Opener {
        let setup = &self.setup;
        let is_member = self
            .sandbox_pids
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .contains(&pid);
        if is_member {
            return Opener::Member;
        }

        let process_pid = setup.host_proc.thread_group_id(pid).unwrap_or(pid);
        match setup.sandbox_cgroup.contains(&setup.host_proc, process_pid) {
            Some(true) => {
                self.sandbox_pids
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .insert(pid);
                Opener::Member
            }
            Some(false) => Opener::Outsider,
            None => Opener::Unreadable,
        }
    }

    /// Whether the sandbox can never open the file for writing: a regular
    /// file on a read-only superblock, or one owned by root without group or
    /// other write bits (the unprivileged sandbox user cannot chmod it, and
    /// the group bits cap any ACL). The kernel rejects a write open of such a
    /// file before it raises the permission event.
    fn unwritable_by_sandbox(&self, stat: &FileStat) -> bool {
        let regular = stat.st_mode & SFlag::S_IFMT.bits() == SFlag::S_IFREG.bits();
        let read_only_device = self
            .setup
            .ignore_marks
            .as_ref()
            .is_some_and(|ignore| ignore.readonly_devices.contains(&stat.st_dev));

        regular && (read_only_device || (stat.st_uid == 0 && stat.st_mode & 0o022 == 0))
    }

    /// Allow an open that `open.policy` covers, and mark its inode. `open`
    /// borrows the read guard's generation, so it cannot be replaced, and its
    /// marks flushed, between the rule lookup and the mark.
    ///
    /// `granted` is the access the caller already proved allowed. An exec is
    /// marked before it is answered: the opener's paired open event would
    /// otherwise race the mark and raise a second round. Every other open is
    /// answered first so the opener resumes sooner.
    fn allow_statically(
        &self,
        open: &StaticOpen<'_>,
        granted: Option<FileAccess>,
    ) -> RespondedEvent {
        let exec = open.mask & FAN_OPEN_EXEC_PERM != 0;
        if exec {
            self.maybe_mark_static_allow(open, granted);
        }
        let responded = self.finish_event(open.event_fd, Answer::Allow);
        if !exec {
            self.maybe_mark_static_allow(open, granted);
        }
        self.stats.local_answers.fetch_add(1, Ordering::Relaxed);
        responded
    }

    /// Mark regular files the sandbox can never write (see
    /// [`Self::unwritable_by_sandbox`]). Every hard link shares the content
    /// this open proved readable, and callers never mark a denied inode; a
    /// policy change that can take a grant away flushes the marks. A path
    /// that is already marked is marked again: the kernel may have evicted
    /// the mark, and marking is idempotent.
    fn maybe_mark_static_allow(&self, open: &StaticOpen<'_>, granted: Option<FileAccess>) {
        let Some(ignore) = &self.setup.ignore_marks else {
            return;
        };
        let Some(stat) = open.stat else {
            return;
        };
        if !self.unwritable_by_sandbox(stat) {
            return;
        }
        let static_allow = open.policy.allow();
        let fs_path = Path::new(&open.path.path);
        let allowed = |access| {
            granted == Some(access) || static_allow.allows(fs_path, access, open.path.resolution)
        };
        let mut ignored = 0;
        if allowed(FileAccess::Read) {
            ignored |= FAN_OPEN_PERM;
        }
        if allowed(FileAccess::Execute) {
            ignored |= FAN_OPEN_EXEC_PERM;
        }
        if ignored == 0 {
            return;
        }

        let mut marked = ignore
            .marked
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let known = marked.contains(fs_path);
        if !known && marked.len() >= IGNORE_MARK_CAP {
            if !ignore.cap_warned.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    cap = IGNORE_MARK_CAP,
                    "ignore-mark set full; no further paths will be marked"
                );
            }
            return;
        }

        // The event pins the inode even if its pathname changes.
        match self.setup.kernel.mark_ignore(open.event_fd, ignored) {
            Ok(()) => {
                if !known {
                    marked.insert(fs_path.to_path_buf());
                }
                drop(marked);
                self.stats.marks_added.fetch_add(1, Ordering::Relaxed);
            }
            Err(error) => {
                drop(marked);
                tracing::debug!(path = %open.path.path, %error, "ignore mark failed; events for this path keep flowing");
            }
        }
    }

    /// Flush all inode marks, including those whose pathname changed. Runs
    /// under the policy write lock, which excludes new marks.
    fn flush_ignore_marks(&self, ignore: &IgnoreMarks) -> io::Result<()> {
        let mut marked = ignore
            .marked
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if !marked.is_empty() {
            self.setup.kernel.flush_marks()?;
            let flushed = marked.len() as u64;
            marked.clear();
            drop(marked);
            self.stats
                .marks_flushed
                .fetch_add(flushed, Ordering::Relaxed);
        }
        Ok(())
    }

    /// An unremovable ignore mark must not survive as an unrevocable grant,
    /// so a failed flush stops the sandbox.
    fn flush_or_stop_sandbox(&self) {
        const MAX_FLUSH_STOP_ATTEMPTS: usize = 10;
        let Some(ignore) = &self.setup.ignore_marks else {
            return;
        };
        for _ in 0..MAX_FLUSH_STOP_ATTEMPTS {
            if let Err(error) = self.flush_ignore_marks(ignore) {
                tracing::error!(%error, "cannot revoke inode grants; stopping sandbox");
                match ignore.stop.stop_sandbox() {
                    Ok(()) => return,
                    Err(error) => {
                        tracing::error!(%error, "cannot stop sandbox after mark flush failure");
                    }
                }
                std::thread::sleep(REFRESH_INTERVAL);
            } else {
                return;
            }
        }
        tracing::error!("exhausted flush/stop retries; requesting monitor shutdown");
        ignore.stop.request_shutdown();
    }
}

/// One worker's decisions for a [`PermissionGate`].
pub struct Worker<'gate, K> {
    gate: &'gate PermissionGate<K>,
    runtime: tokio::runtime::Runtime,
    rpc: MonitorClient,
}

impl<K: Kernel> Worker<'_, K> {
    /// Decide `event` and answer it through the kernel exactly once,
    /// installing an ignore mark for a statically allowed open. An
    /// unresolvable path, a policyd error and any reply but an allow are
    /// denied.
    pub fn decide(&mut self, event: PermissionEvent) {
        let _responded = self.respond(event);
    }

    fn respond(&mut self, event: PermissionEvent) -> RespondedEvent {
        let gate = self.gate;
        let setup = &gate.setup;
        let PermissionEvent {
            mask,
            pid,
            event_fd,
        } = event;

        gate.stats.events.fetch_add(1, Ordering::Relaxed);

        // The monitor's own opens are answered from process identity, so no
        // ignore mark applies here.
        if pid == setup.self_pid {
            return gate.answer_locally(&event_fd, Answer::Allow);
        }

        let Some(path) = resolve_blocked_open_path(&setup.host_proc, pid, &event_fd) else {
            let answer = match gate.opener(pid) {
                Opener::Outsider => Answer::Allow,
                Opener::Unreadable => Answer::Deny,
                Opener::Member => {
                    tracing::warn!(pid, "path resolution failed, denying (fail-closed)");
                    Answer::Deny
                }
            };
            return gate.answer_locally(&event_fd, answer);
        };

        let access = {
            let policy = setup.policy.read();
            let stat = fstat(&event_fd).ok();
            let inode_check = stat
                .as_ref()
                .is_none_or(|stat| needs_inode_check(stat, &policy));
            let open = StaticOpen {
                policy: &policy,
                path: &path,
                event_fd: &event_fd,
                mask,
                stat: stat.as_ref(),
            };
            let static_allow = policy.allow();
            let fs_path = Path::new(&path.path);
            if !inode_check {
                if !open_needs_access_lookup(mask, &path, static_allow) {
                    return gate.allow_statically(&open, None);
                }
                // The open cannot be a write, so a read grant covers it
                // without recovering the access mode from the tracee. An
                // exec open is left to its own access.
                if mask & FAN_OPEN_EXEC_PERM == 0
                    && stat
                        .as_ref()
                        .is_some_and(|stat| gate.unwritable_by_sandbox(stat))
                    && static_allow.allows(fs_path, FileAccess::Read, path.resolution)
                {
                    return gate.allow_statically(&open, Some(FileAccess::Read));
                }
            }
            let mut access = mask_to_access(&setup.host_proc, mask, pid);
            let directory = stat
                .as_ref()
                .is_some_and(|stat| stat.st_mode & SFlag::S_IFMT.bits() == SFlag::S_IFDIR.bits());
            if access == FileAccess::Execute && directory {
                access = FileAccess::Read;
            }
            if !inode_check && static_allow.allows(fs_path, access, path.resolution) {
                return gate.allow_statically(&open, Some(access));
            }
            drop(policy);
            access
        };

        match gate.opener(pid) {
            Opener::Outsider => return gate.answer_locally(&event_fd, Answer::Allow),
            Opener::Unreadable => return gate.answer_locally(&event_fd, Answer::Deny),
            Opener::Member => {}
        }

        gate.stats.policyd_calls.fetch_add(1, Ordering::Relaxed);

        tracing::debug!(path = %path.path, ?access, pid, "filesystem check");
        let mut event_ctx = setup.ctx.clone();
        event_ctx.pid = u32::try_from(pid).ok();

        let reply = self.runtime.block_on(self.rpc.check_filesystem(
            Path::new(&path.path),
            access,
            event_ctx,
        ));

        let answer = match &reply {
            Ok(reply) if reply.verdict.allowed => Answer::Allow,
            _ => Answer::Deny,
        };

        if answer == Answer::Deny {
            tracing::info!(path = %path.path, ?access, "denied by policy");
        }

        gate.finish_event(&event_fd, answer)
    }
}

/// Whether the blocked open's access mode must be recovered from the tracee.
///
/// A static rule granting read-write (or all) access covers every access a
/// non-exec open can request, so the verdict is already known and
/// `/proc/<pid>/syscall` need not be read. Execute events and narrower grants
/// still need the real flags: a read-only grant must not admit a write.
fn open_needs_access_lookup(mask: u64, path: &EventPath, static_allow: &StaticPolicyAllow) -> bool {
    if mask & FAN_OPEN_EXEC_PERM != 0 {
        return true;
    }

    !static_allow.allows_literal(
        Path::new(&path.path),
        FileAccess::ReadWrite,
        path.resolution,
    )
}

/// Hard-linked regular files need policyd's deny-inode check when they alias
/// a denied inode, or when a link may postdate the denied inode set: `link`
/// updates the inode's ctime. Directory link counts describe subdirectories,
/// not file hard links.
fn needs_inode_check(stat: &FileStat, policy: &LocalFilesystem) -> bool {
    let changed_nanos = i128::from(stat.st_ctime) * 1_000_000_000 + i128::from(stat.st_ctime_nsec);

    SFlag::from_bits_truncate(stat.st_mode).contains(SFlag::S_IFREG)
        && stat.st_nlink != 1
        && policy.hard_link_needs_policyd(
            &InodeIdentity {
                inode: stat.st_ino,
                device: stat.st_dev,
            },
            changed_nanos,
        )
}

#[cfg(test)]
mod tests {
    use agent_sandbox_core::PathResolution;

    use super::*;

    fn static_allow(rule: &str) -> StaticPolicyAllow {
        let policy: agent_sandbox_core::Policy =
            serde_json::from_str(&format!("{{\"filesystem\": {{\"allow\": [{rule}]}}}}"))
                .expect("parse policy fixture");
        StaticPolicyAllow::from_policy(policy, None)
    }

    fn canonical(path: &str) -> EventPath {
        EventPath {
            path: path.to_owned(),
            resolution: PathResolution::Canonical,
        }
    }

    #[test]
    fn read_write_grant_skips_access_lookup_for_non_exec_opens_only() {
        let read_write = static_allow(r#"{"path": "/srv/project", "access": "read_write"}"#);
        assert!(!open_needs_access_lookup(
            FAN_OPEN_PERM,
            &canonical("/srv/project/file"),
            &read_write
        ));
        assert!(open_needs_access_lookup(
            FAN_OPEN_PERM,
            &canonical("/srv/elsewhere/file"),
            &read_write
        ));
        assert!(open_needs_access_lookup(
            FAN_OPEN_EXEC_PERM,
            &canonical("/srv/project/tool"),
            &read_write
        ));

        let all = static_allow(r#"{"path": "/srv/project", "access": "all"}"#);
        assert!(!open_needs_access_lookup(
            FAN_OPEN_PERM,
            &canonical("/srv/project/file"),
            &all
        ));

        let read_only = static_allow(r#"{"path": "/srv/project", "access": "read"}"#);
        assert!(
            open_needs_access_lookup(FAN_OPEN_PERM, &canonical("/srv/project/file"), &read_only),
            "a read-only grant must not admit a write without the tracee's flags"
        );
    }
}
