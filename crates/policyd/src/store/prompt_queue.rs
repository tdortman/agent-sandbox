//! Fairness of the approval queue across sandbox scopes.
//!
//! All sandboxes of one user share one prompt line, so what one sandbox
//! queues must not decide what another can ask. Two things are accounted per
//! sandbox scope (the agent cgroup of the requesting process, which a sandbox
//! cannot choose): how many approval requests it may have in flight, and where
//! its prompts stand in line.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use agent_sandbox_core::ResolvedRequestContext;

use super::{lifecycle::scope_owner_pid, types::Pending};

/// Who a request is counted against, by the best identity policyd has.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ScopeKey {
    /// The agent scope cgroup of the requesting process. The kernel reports
    /// it, so a sandbox cannot count its requests against another one.
    Scope(PathBuf),

    /// The session policyd attributed the request to, for a request whose
    /// process is gone or is in no agent scope. Only an attribution backed by
    /// evidence counts (the package is set), never a session id a request
    /// merely names.
    Session(String),

    /// The user, when nothing finer identifies the request.
    User(u32),

    /// Nothing identifies the request.
    Shared,
}

/// Approval requests one sandbox scope may have in flight at once. Beyond
/// it the scope's requests are blocked without queueing, so one sandbox
/// cannot occupy the shared pending table, the policy UI, the NFQUEUE
/// handlers or the connections other sandboxes need.
pub const MAX_PROMPTS_PER_SCOPE: usize = 16;

/// The same cap for the buckets of requests that only a user, or nothing,
/// identifies. It is smaller than [`MAX_PROMPTS_PER_SCOPE`]: whoever fills one
/// blocks the other requests in it, so it stays well under the NFQUEUE
/// handler pool.
pub const MAX_UNATTRIBUTED_PROMPTS: usize = 8;

const fn limit(scope: &ScopeKey) -> usize {
    match scope {
        ScopeKey::Scope(_) | ScopeKey::Session(_) => MAX_PROMPTS_PER_SCOPE,
        ScopeKey::User(_) | ScopeKey::Shared => MAX_UNATTRIBUTED_PROMPTS,
    }
}

#[derive(Default)]
struct InFlight(Mutex<HashMap<ScopeKey, usize>>);

/// One approval request in flight for a scope. Dropping it frees the slot
/// wherever the request ends.
pub struct PromptSlot {
    in_flight: Arc<InFlight>,
    scope: ScopeKey,
    quantum: Duration,
}

impl Drop for PromptSlot {
    fn drop(&mut self) {
        let mut in_flight = self
            .in_flight
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        if let Some(count) = in_flight.get_mut(&self.scope) {
            *count -= 1;

            if *count == 0 {
                in_flight.remove(&self.scope);
            }
        }
    }
}

/// In-flight counts and queue positions of the pending approvals.
#[derive(Default)]
pub struct PromptQueue {
    in_flight: Arc<InFlight>,

    /// Where each pending stands in line, in seconds on the clock of
    /// `created_at`.
    start: HashMap<String, f64>,

    /// When each scope's last queued prompt ends its turn.
    tails: HashMap<ScopeKey, f64>,
}

impl PromptQueue {
    /// Take a slot for one request of `scope`; `quantum` is the length of a
    /// turn in line. `None` at the scope's cap.
    pub(crate) fn acquire(&self, scope: ScopeKey, quantum: Duration) -> Option<PromptSlot> {
        let mut in_flight = self
            .in_flight
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        match in_flight.get_mut(&scope) {
            Some(count) if *count >= limit(&scope) => return None,
            Some(count) => *count += 1,
            None => {
                in_flight.insert(scope.clone(), 1);
            }
        }
        drop(in_flight);

        Some(PromptSlot {
            in_flight: Arc::clone(&self.in_flight),
            scope,
            quantum,
        })
    }

    /// Place the new pending `id` in line.
    ///
    /// A scope's prompts are spaced one `quantum` apart, so however many a
    /// scope queues ahead, at most one of them stands before a prompt another
    /// scope queues later: that prompt waits for one turn per scope, not one
    /// per queued prompt.
    pub(super) fn enqueue(
        &mut self,
        id: &str,
        slot: &PromptSlot,
        created_at: f64,
        board: &HashMap<Arc<str>, Arc<Pending>>,
    ) {
        self.start.retain(|id, _| board.contains_key(id.as_str()));
        self.tails.retain(|_, tail| *tail > created_at);

        let quantum = slot.quantum.as_secs_f64();
        let start = if let Some(tail) = self.tails.get_mut(&slot.scope) {
            let start = tail.max(created_at);
            *tail = start + quantum;
            start
        } else {
            self.tails.insert(slot.scope.clone(), created_at + quantum);
            created_at
        };
        self.start.insert(id.to_owned(), start);
    }

    /// Where the pending `id` stands in line; `fallback` when it was never
    /// placed.
    pub(super) fn start_of(&self, id: &str, fallback: f64) -> f64 {
        self.start.get(id).copied().unwrap_or(fallback)
    }
}

/// The outermost agent scope `cgroup` lies in. A process in a cgroup nested
/// under its scope still counts against the scope, whatever the nested
/// directories are called.
fn scope_root_of(cgroup: &Path) -> Option<PathBuf> {
    cgroup
        .ancestors()
        .filter(|ancestor| scope_owner_pid(ancestor).is_some())
        .last()
        .map(Path::to_path_buf)
}

/// The agent scope of the process `pid`, when it is in one.
pub(super) fn scope_root(pid: u32) -> Option<PathBuf> {
    super::lifecycle::agent_scope_cgroup(pid).and_then(|cgroup| scope_root_of(&cgroup))
}

/// Who `ctx`'s request is counted against: its process's agent scope, else
/// the session policyd verified it belongs to, else its user, else nobody in
/// particular.
pub(super) fn scope_of(ctx: &ResolvedRequestContext) -> ScopeKey {
    if let Some(scope) = ctx.ids.pid().and_then(scope_root) {
        return ScopeKey::Scope(scope);
    }

    if let (Some(session), Some(_package)) = (&ctx.sandbox_session_id, &ctx.package) {
        return ScopeKey::Session(session.as_ref().to_owned());
    }

    ctx.ids.uid().map_or(ScopeKey::Shared, ScopeKey::User)
}
