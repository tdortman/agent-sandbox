//! Policy store: project attribution.
//!
//! Decides which registered sandbox instance, and therefore which package, a
//! request belongs to. [`attribute_trusted`] serves policyd-side and root
//! callers; [`attribute_peer`] serves a sandbox peer whose wire claims are not
//! believed. [`HostProcfs`] reads `/proc` and caches parent chains for the
//! length of one resolution.

use std::{cell::RefCell, collections::HashMap, path::PathBuf};

use agent_sandbox_core::{process_cwd, sandbox_session_id_from_pid};

use super::{
    context::read_proc_ppid,
    lifecycle::{process_cgroup, process_uid},
    types::{PolicyStore, SandboxSessionRegistration, TrustedPeer},
};

/// Translation of the pids a sandbox reports about itself.
#[allow(
    unsafe_code,
    reason = "the ioctl wrapper nix generates is an unsafe fn"
)]
mod pid_namespace {
    use std::{ffi::c_int, fs, io, os::fd::AsRawFd as _};

    use nix::errno::Errno;

    // `NS_GET_PID_FROM_PIDNS` (Linux 6.11): the argument and the result are
    // plain pids.
    nix::ioctl_write_int_bad!(
        ns_get_pid_from_pidns,
        nix::request_code_read!(0xB7, 0x6, size_of::<c_int>())
    );

    /// The host id of the task (process or thread) that is `pid` in the pid
    /// namespace of the host process `member`.
    pub fn host_pid(pid: u32, member: u32) -> io::Result<u32> {
        let namespace = fs::File::open(format!("/proc/{member}/ns/pid"))?;
        // SAFETY: `namespace` is an open namespace file, and the ioctl reads
        // no memory: its argument is a value.
        match unsafe { ns_get_pid_from_pidns(namespace.as_raw_fd(), pid.cast_signed()) } {
            Ok(host) => Ok(host.cast_unsigned()),
            Err(Errno::ENOTTY) => descendant_named(pid, member)
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound)),
            Err(error) => Err(error.into()),
        }
    }

    /// The ids of the host task `task`, from the host's pid namespace down to
    /// the task's own.
    fn namespace_pids(task: u32) -> Option<Vec<u32>> {
        let status = fs::read_to_string(format!("/proc/{task}/status")).ok()?;
        let ids = status
            .lines()
            .find_map(|line| line.strip_prefix("NSpid:"))?;
        ids.split_whitespace().map(|id| id.parse().ok()).collect()
    }

    /// [`host_pid`] for kernels without the ioctl: look through `member` and
    /// its descendants, which hold every task a sandbox reports. Its cost
    /// grows with the number of tasks in the sandbox.
    fn descendant_named(pid: u32, member: u32) -> Option<u32> {
        let depth = namespace_pids(member)?.len().checked_sub(1)?;
        let mut processes = vec![member];
        while let Some(process) = processes.pop() {
            // A task that exits while it is looked at is skipped.
            let Ok(threads) = fs::read_dir(format!("/proc/{process}/task")) else {
                continue;
            };
            for thread in threads.filter_map(Result::ok) {
                let Some(thread) = thread.file_name().to_str().and_then(|id| id.parse().ok())
                else {
                    continue;
                };
                if namespace_pids(thread).and_then(|ids| ids.get(depth).copied()) == Some(pid) {
                    return Some(thread);
                }
                if let Ok(children) =
                    fs::read_to_string(format!("/proc/{process}/task/{thread}/children"))
                {
                    processes.extend(
                        children
                            .split_whitespace()
                            .filter_map(|id| id.parse::<u32>().ok()),
                    );
                }
            }
        }
        None
    }
}

/// Registered sandbox instances by session id.
pub(super) type Registrations = HashMap<String, SandboxSessionRegistration>;

/// Longest parent chain walked when deciding ancestry.
const MAX_ANCESTRY_DEPTH: usize = 256;

/// Authoritative attribution evidence that tied a request to a registered
/// sandbox instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Evidence {
    TrustedCaller,
    Ancestry,
    AgentScope,
    SessionTree,
    BrokerAncestor,
}

/// Outcome of attributing one request.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Attribution {
    pub session_id: Option<String>,
    pub package: Option<String>,
    pub evidence: Option<Evidence>,
}

/// Verified sandbox peer paths, constrained to the registered project root.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct PeerPaths {
    pub cwd: Option<PathBuf>,
    pub project_root: Option<PathBuf>,
}

/// A sandbox peer's request, before its wire claims are believed.
pub(super) struct PeerRequest<'a> {
    pub wire_session_id: Option<&'a str>,
    /// A pid in the peer's own pid namespace.
    pub wire_pid: Option<u32>,
    pub peer: TrustedPeer,
}

/// Outcome of attributing a sandbox peer.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct PeerAttribution {
    pub verified_pid: Option<u32>,
    pub attribution: Attribution,
    pub paths: PeerPaths,
}

fn registered(sessions: &Registrations, id: String, evidence: Evidence) -> Attribution {
    let registration = sessions.get(&id);
    Attribution {
        package: registration.and_then(|reg| reg.package.clone()),
        evidence: registration.map(|_| evidence),
        session_id: Some(id),
    }
}

/// Attribute a request from a policyd-side or root caller.
pub(super) fn attribute_trusted(
    procs: &HostProcfs,
    sessions: &Registrations,
    claim: Option<&str>,
    pid: Option<u32>,
    uid: Option<u32>,
) -> Attribution {
    let Some(pid) = pid else {
        return claim
            .map_or_default(|id| registered(sessions, id.to_owned(), Evidence::TrustedCaller));
    };
    let uid = uid.or_else(|| process_uid(pid).ok());
    adopt_by_process(procs, sessions, pid, uid).map_or_else(Attribution::default, |found| {
        registered(sessions, found.id, found.evidence)
    })
}

/// Attribute a sandbox peer whose wire session id is untrusted.
pub(super) fn attribute_peer(
    procs: &HostProcfs,
    sessions: &Registrations,
    request: &PeerRequest<'_>,
) -> PeerAttribution {
    let peer = request.peer;
    // A sandbox names its tasks by the pids of its own namespace. Without a
    // translation the request stands for the peer itself.
    let wire_pid = request
        .wire_pid
        .filter(|&pid| pid > 0 && peer.pid > 0)
        .and_then(|pid| {
            pid_namespace::host_pid(pid, peer.pid)
                .inspect_err(|error| {
                    tracing::debug!(%error, pid, peer = peer.pid, "cannot translate a sandbox pid");
                })
                .ok()
        });
    let verified_pid = match wire_pid {
        Some(wire) if procs.is_descendant_of(peer.pid, wire) => Some(wire),
        _ if peer.pid > 0 => Some(peer.pid),
        _ => None,
    };
    let mut result = PeerAttribution {
        verified_pid,
        ..PeerAttribution::default()
    };
    let Some(pid) = verified_pid else {
        return result;
    };
    let claimed = request
        .wire_session_id
        .map(std::borrow::Cow::Borrowed)
        .or_else(|| sandbox_session_id_from_pid(pid).map(std::borrow::Cow::Owned));

    let standing = claimed.and_then(|id| {
        let reg = sessions.get(&*id)?;
        (reg.owner_uid == peer.uid)
            .then(|| peer_standing(procs, reg, peer.pid, pid))
            .flatten()
            .map(|evidence| (id, reg, evidence))
    });
    let Some((id, reg, evidence)) = standing else {
        result.paths = peer_paths(pid, None);
        return result;
    };
    let bound = reg.launcher_pid().is_some();
    result.attribution = Attribution {
        session_id: Some(id.into_owned()),
        package: bound.then(|| reg.package.clone()).flatten(),
        evidence: Some(evidence),
    };
    result.paths = peer_paths(pid, bound.then_some(reg));
    result
}

impl PolicyStore {
    /// The registered owner uid of a session.
    pub(crate) fn session_owner_uid(&self, session_id: &str) -> Option<u32> {
        self.with_registrations(|sessions| sessions.get(session_id).map(|reg| reg.owner_uid))
    }

    /// The session `peer` stands in by its place in the process tree and its
    /// agent scope, for a request that names none.
    pub(crate) fn sandbox_session_of_process(&self, peer: TrustedPeer) -> Option<String> {
        if peer.uid == 0 {
            return None;
        }
        self.with_registrations(|sessions| {
            attribute_trusted(
                &HostProcfs::default(),
                sessions,
                None,
                Some(peer.pid),
                Some(peer.uid),
            )
            .session_id
        })
    }

    /// Run `f` over the current registrations snapshot.
    pub(super) fn with_registrations<T>(&self, f: impl FnOnce(&Registrations) -> T) -> T {
        f(&self.sandbox_sessions.snapshot())
    }
}

struct Adopted {
    id: String,
    evidence: Evidence,
}

/// What an anchor process stands for in its session.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AnchorKind {
    /// The root, or the launcher while no root is known, of a session with a
    /// launcher. It and its descendants belong.
    Bound,
    /// The launcher of a session with a known root. Only its descendants
    /// belong.
    Launcher,
    /// The root of a session without a launcher. It and its descendants
    /// belong.
    Unbound,
}

struct Anchor<'a> {
    id: &'a str,
    pid: u32,
    cgroup: Option<&'a PathBuf>,
    kind: AnchorKind,
}

impl Anchor<'_> {
    fn contains(&self, procs: &HostProcfs, pid: u32) -> bool {
        procs.is_descendant_of(self.pid, pid)
            && !(self.kind == AnchorKind::Launcher && self.pid == pid)
    }
}

fn anchors_of<'a>(
    id: &'a str,
    reg: &'a SandboxSessionRegistration,
) -> impl Iterator<Item = Anchor<'a>> {
    let anchor = |pid, kind| {
        Some(Anchor {
            id,
            pid,
            cgroup: reg.cgroup.as_ref(),
            kind,
        })
    };
    match (reg.launcher_pid(), reg.root_pid()) {
        (Some(launcher), Some(root)) => [
            anchor(root, AnchorKind::Bound),
            anchor(launcher, AnchorKind::Launcher),
        ],
        (Some(launcher), None) => [anchor(launcher, AnchorKind::Bound), None],
        (None, Some(root)) => [anchor(root, AnchorKind::Unbound), None],
        (None, None) => [None, None],
    }
    .into_iter()
    .flatten()
}

fn retain_bound<'a>(candidates: &mut Vec<&'a Anchor<'a>>) {
    if candidates.iter().any(|a| a.kind != AnchorKind::Unbound) {
        candidates.retain(|a| a.kind != AnchorKind::Unbound);
    }
}

fn adopt_by_process(
    procs: &HostProcfs,
    sessions: &Registrations,
    pid: u32,
    uid: Option<u32>,
) -> Option<Adopted> {
    let anchors: Vec<Anchor<'_>> = sessions
        .iter()
        .filter(|(_, reg)| reg.owner_uid == 0 || Some(reg.owner_uid) == uid)
        .flat_map(|(id, reg)| anchors_of(id, reg))
        .collect();

    let mut candidates: Vec<&Anchor<'_>> =
        anchors.iter().filter(|a| a.contains(procs, pid)).collect();
    retain_bound(&mut candidates);

    if let Some(anchor) = candidates.iter().find(|c| {
        !candidates
            .iter()
            .any(|o| o.pid != c.pid && procs.is_descendant_of(c.pid, o.pid))
    }) {
        return Some(Adopted {
            id: anchor.id.to_owned(),
            evidence: Evidence::Ancestry,
        });
    }

    let cgroup = process_cgroup(pid).ok()?;
    let mut sharing: Vec<&Anchor<'_>> = anchors
        .iter()
        .filter(|a| a.cgroup == Some(&cgroup))
        .collect();
    retain_bound(&mut sharing);
    let id = sharing.first()?.id;
    sharing.iter().all(|a| a.id == id).then(|| Adopted {
        id: id.to_owned(),
        evidence: Evidence::AgentScope,
    })
}

fn peer_standing(
    procs: &HostProcfs,
    reg: &SandboxSessionRegistration,
    peer_pid: u32,
    pid: u32,
) -> Option<Evidence> {
    let root = reg.root_pid()?;
    let Some(launcher) = reg.launcher_pid() else {
        return procs
            .is_descendant_of(root, pid)
            .then_some(Evidence::SessionTree);
    };
    if peer_pid == launcher || !procs.is_descendant_of(launcher, peer_pid) {
        return None;
    }
    if procs.is_descendant_of(root, pid) {
        return Some(Evidence::SessionTree);
    }
    procs
        .is_descendant_of(peer_pid, root)
        .then_some(Evidence::BrokerAncestor)
}

fn peer_paths(pid: u32, registration: Option<&SandboxSessionRegistration>) -> PeerPaths {
    PeerPaths {
        cwd: process_cwd(pid),
        project_root: registration
            .map(|reg| &reg.project_root)
            .filter(|root| !root.as_os_str().is_empty())
            .cloned(),
    }
}

const INLINE_LINEAGES: usize = 4;
const INLINE_PARENTS: usize = 16;

/// Cached `/proc` parent-chain reader scoped to one attribution resolution.
#[derive(Default)]
pub(super) struct HostProcfs {
    lineages: RefCell<[Option<CachedLineage>; INLINE_LINEAGES]>,
    overflow: RefCell<Option<HashMap<u32, Lineage>>>,
}

struct CachedLineage {
    pid: u32,
    lineage: Lineage,
}

struct Lineage {
    inline_len: u8,
    inline: [u32; INLINE_PARENTS],
    extra: Vec<u32>,
    complete: bool,
}

impl Default for Lineage {
    fn default() -> Self {
        Self {
            inline_len: 0,
            inline: [0; INLINE_PARENTS],
            extra: Vec::new(),
            complete: false,
        }
    }
}

impl Lineage {
    fn len(&self) -> usize {
        usize::from(self.inline_len) + self.extra.len()
    }

    fn last(&self) -> Option<u32> {
        self.extra.last().copied().or_else(|| {
            (self.inline_len > 0).then(|| self.inline[usize::from(self.inline_len) - 1])
        })
    }

    fn contains(&self, ancestor: u32) -> bool {
        self.inline[..usize::from(self.inline_len)].contains(&ancestor)
            || self.extra.contains(&ancestor)
    }

    fn push(&mut self, parent: u32) {
        let len = usize::from(self.inline_len);
        if len < INLINE_PARENTS {
            self.inline[len] = parent;
            self.inline_len += 1;
        } else {
            self.extra.push(parent);
        }
    }

    fn step(&mut self, pid: u32) -> Option<u32> {
        let current = self.last().unwrap_or(pid);
        let parent = (self.len() < MAX_ANCESTRY_DEPTH)
            .then(|| read_proc_ppid(current))
            .flatten();
        match parent {
            Some(p) => {
                self.complete = p <= 1;
                self.push(p);
            }
            None => self.complete = true,
        }
        parent
    }

    fn matches(&mut self, pid: u32, ancestor: u32) -> bool {
        if self.contains(ancestor) {
            return true;
        }
        while !self.complete {
            if self.step(pid) == Some(ancestor) {
                return true;
            }
        }
        false
    }
}

impl HostProcfs {
    fn is_descendant_of(&self, ancestor: u32, pid: u32) -> bool {
        if ancestor == 0 || pid == 0 {
            return false;
        }
        if ancestor == pid {
            return true;
        }
        {
            let mut slots = self.lineages.borrow_mut();
            for slot in slots.iter_mut().flatten() {
                if slot.pid == pid {
                    return slot.lineage.matches(pid, ancestor);
                }
            }
            for slot in slots.iter_mut() {
                if slot.is_none() {
                    let mut lineage = Lineage::default();
                    let found = lineage.matches(pid, ancestor);
                    *slot = Some(CachedLineage { pid, lineage });
                    return found;
                }
            }
        }
        let mut overflow = self.overflow.borrow_mut();
        overflow
            .get_or_insert_with(HashMap::new)
            .entry(pid)
            .or_default()
            .matches(pid, ancestor)
    }
}
