//! Policy store: the lifecycle of a pending approval.
//!
//! A request no rule decides becomes a pending approval. This module owns
//! the verdict cache, joining an identical prompt or queueing a new one under
//! both caps, waiting for a verdict, settling pendings covered by current
//! rules, answering waiters, and applying decisions.

use std::{
    borrow::Cow,
    collections::HashMap,
    convert::Infallible,
    future::Future,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use agent_sandbox_core::{
    ApprovalScope, ApprovalTarget, DbusRule, DbusTarget, FileAccess, FilesystemRuleKey,
    InodeIdentity, NetworkRuleKey, ResolvedRequestContext, ResourceAccess, ResourceKind, RpcReply,
    ScopeActionReply, SecretTarget, Verdict, VerdictSource, host_pattern_matches,
    remote::{EgressRule, accepts_entry},
    trusted_project_policy_path,
};
use tokio::{sync::oneshot, time};
use uuid::Uuid;

use super::{
    Asks, DecisionContext,
    decisions::DecisionAction,
    lifecycle::CgroupFreezeHold,
    prompt_queue::{PromptSlot, scope_of},
    remote::{PromptKey, RemoteTarget, save_remote},
    state::{PendingBoard, PendingWaiter, SettledVerdict, VerdictKey},
    types::{
        MAX_PENDING_APPROVALS, MAX_WAITERS_PER_PENDING, NetworkPending, Pending, PendingKind,
        PendingRequest, PolicyStore, RuleAsk, VerdictEntry, enforce_verdict_cache_limit,
    },
};
use crate::{
    error::PolicydError,
    wire::{PendingDecision, ScopeWire},
};

/// Blocked reply text of a request that would exceed the pending cap.
pub(super) const TOO_MANY_PENDING: &str = "agent-sandbox: too many pending approvals";

/// Blocked reply text of a request whose sandbox already has the most
/// approval requests in flight it may have.
pub(super) const TOO_MANY_SANDBOX_PENDING: &str =
    "agent-sandbox: too many pending approvals for this sandbox";

pub(super) const DEFAULT_VERDICT_TTL: Duration = Duration::from_secs(2);

/// Why a verdict wait ended without a verdict. `C` is what the wait's cancel
/// signal yields, so a wait with no cancel signal has no cancelled exit.
pub(super) enum VerdictExit<C = Infallible> {
    NoUi,
    ChannelClosed,
    Timeout,
    Cancelled(C),
}

/// Where a waiter landed on the board.
pub(super) struct Joined {
    pub(super) pending: Arc<Pending>,
    /// Whether this waiter queued the pending, which then needs announcing.
    pub(super) queued: bool,
}

/// The cap a request hit instead of landing on the board.
pub(super) enum CapHit {
    Waiters,
    Pendings,
}

/// A decision on one pending approval, as submitted, beside the target it
/// names.
pub(super) struct Decision {
    pub(super) wire: ScopeWire,
    pub(super) scope: ApprovalScope,
    pub(super) action: DecisionAction,
}

/// How a decision on a taken pending ended.
pub(super) enum Decided {
    /// The pending is done with.
    Done(RpcReply),
    /// The decision did not apply, so the pending goes back on the board.
    PutBack(RpcReply),
}

/// Slot + cgroup freeze hold acquired before queuing an interactive prompt.
pub(super) struct PromptGuard {
    pub(super) slot: PromptSlot,
    pub(super) freeze: Option<CgroupFreezeHold>,
}

impl PromptGuard {
    /// Release the cgroup freeze hold and wait for the thaw.
    pub(super) async fn release(self) {
        if let Some(hold) = self.freeze {
            hold.release().await;
        }
    }
}

/// Outcome of a regular approval prompt (`Filesystem`, `Resource`, `Dbus`,
/// `Secret`, `Remote`).
pub(super) enum PromptOutcome {
    Verdict(SettledVerdict),
    Blocked(String),
}

struct PromptMessages {
    prefix: &'static str,
    name: &'static str,
    too_many_waiters: &'static str,
    no_ui: &'static str,
    timed_out: &'static str,
}

const fn prompt_messages(kind: &PendingKind) -> PromptMessages {
    const DEFAULT_NO_UI: &str =
        "agent-sandbox: no standalone policy UI registered (agent-sandbox-ui or auto-spawn)";
    macro_rules! std_msg {
        ($prefix:literal, $name:literal, $no_ui:expr) => {
            PromptMessages {
                prefix: $prefix,
                name: $name,
                too_many_waiters: concat!(
                    "agent-sandbox: too many waiters for one ",
                    $name,
                    " approval"
                ),
                no_ui: $no_ui,
                timed_out: concat!(
                    "agent-sandbox: ",
                    $name,
                    " approval timed out (no response from policy UI)"
                ),
            }
        };
    }
    match kind {
        PendingKind::Filesystem { .. } => std_msg!(
            "fs",
            "filesystem",
            "agent-sandbox: no standalone filesystem policy UI registered (agent-sandbox-ui or \
             auto-spawn)"
        ),
        PendingKind::Resource { .. } => std_msg!(
            "res",
            "resource",
            "agent-sandbox: no standalone resource policy UI registered (agent-sandbox-ui or \
             auto-spawn)"
        ),
        PendingKind::Dbus { .. } => std_msg!("dbus", "D-Bus", DEFAULT_NO_UI),
        PendingKind::Secret { .. } => std_msg!("secret", "secret", DEFAULT_NO_UI),
        PendingKind::Remote { .. } => PromptMessages {
            prefix: "remote",
            name: "remote access",
            too_many_waiters: "too many SSH access requests",
            no_ui: "no SSH approval UI",
            timed_out: "SSH access approval timed out",
        },
    }
}

/// Whether `existing` is the prompt a new request for `kind` in `ctx` joins.
/// `context` is the decision context of `ctx`.
fn same_prompt(
    existing: &Pending,
    kind: &PendingKind,
    ctx: &ResolvedRequestContext,
    context: &DecisionContext,
) -> bool {
    let PendingRequest::Rule {
        ctx: asked_in,
        ask: RuleAsk::Capability(asked),
    } = &existing.request
    else {
        return false;
    };
    let same_session = asked_in.sandbox_session_id == ctx.sandbox_session_id;
    let same_package = asked_in.package == ctx.package;
    macro_rules! eq {
        ($lhs:expr, $rhs:expr, { $($pat:pat => $cond:expr,)+ }) => {
            match ($lhs, $rhs) { $($pat => $cond,)+ _ => false }
        };
    }
    let same_request = eq!(asked, kind, {
        (PendingKind::Filesystem { path: p1, access: a1 }, PendingKind::Filesystem { path: p2, access: a2 }) => p1 == p2 && a1 == a2,
        (PendingKind::Resource { kind: k1, path: p1, access: a1 }, PendingKind::Resource { kind: k2, path: p2, access: a2 }) => k1 == k2 && p1 == p2 && a1 == a2 && same_session,
        (PendingKind::Dbus { target: t1 }, PendingKind::Dbus { target: t2 }) => t1 == t2 && same_session,
        (PendingKind::Secret { request: r1 }, PendingKind::Secret { request: r2 }) => r1 == r2 && same_session && same_package,
        (PendingKind::Remote { key: k1 }, PendingKind::Remote { key: k2 }) => k1.request == k2.request && k1.operation == k2.operation && same_session && same_package,
    });
    same_request && DecisionContext::from(&**asked_in) == *context
}

#[allow(
    clippy::mutable_key_type,
    reason = "VerdictKey ordering and hashing ignore the cached GlobMatcher interior state"
)]
fn aliased_fs_verdict<'k>(
    cache: &HashMap<VerdictKey<'k>, VerdictEntry>,
    context: &DecisionContext<'k>,
    path: &Path,
    access: FileAccess,
) -> Option<Verdict> {
    let identity = InodeIdentity::of_entry(path)?;
    cache.iter().find_map(|(key, entry)| match key {
        VerdictKey::Filesystem {
            context: cached_context,
            path: cached_path,
            access: cached_access,
        } if entry.time.elapsed() < DEFAULT_VERDICT_TTL
            && cached_context == context
            && cached_access.covers(access)
            && InodeIdentity::of_entry(cached_path) == Some(identity) =>
        {
            Some(Verdict {
                allowed: entry.allowed,
                source: entry.source.clone(),
            })
        }
        _ => None,
    })
}

/// Verdict source of a finished decision. Denied verdicts report
/// [`VerdictSource::User`]: the wire codec has no `Scope` encoding for
/// `allowed = false`.
fn decision_source(scope: ApprovalScope, action: DecisionAction) -> VerdictSource {
    if action == DecisionAction::Approve {
        VerdictSource::from(scope)
    } else {
        VerdictSource::User
    }
}

/// The verdict recorded for `key` within the last `ttl`.
#[allow(
    clippy::mutable_key_type,
    reason = "VerdictKey ordering and hashing ignore the cached GlobMatcher interior state"
)]
pub(super) fn cached_verdict<'k>(
    cache: &HashMap<VerdictKey<'k>, VerdictEntry>,
    key: &VerdictKey<'k>,
    ttl: Duration,
) -> Option<Verdict> {
    cache
        .get(key)
        .filter(|entry| entry.time.elapsed() < ttl)
        .map(|entry| Verdict {
            allowed: entry.allowed,
            source: entry.source.clone(),
        })
}

#[allow(
    clippy::mutable_key_type,
    reason = "VerdictKey ordering and hashing ignore the cached GlobMatcher interior state"
)]
pub(super) fn record_verdict(
    cache: &mut HashMap<VerdictKey<'static>, VerdictEntry>,
    key: VerdictKey<'static>,
    verdict: Verdict,
) {
    cache.insert(key, VerdictEntry {
        allowed: verdict.allowed,
        source: verdict.source,
        time: Instant::now(),
    });
    enforce_verdict_cache_limit(cache);
}

/// Send `value` to every sender, moving it into the last one.
pub(super) fn send_each<T: Clone>(mut senders: impl Iterator<Item = oneshot::Sender<T>>, value: T) {
    let Some(mut sender) = senders.next() else {
        return;
    };
    for next in senders {
        let _ = std::mem::replace(&mut sender, next).send(value.clone());
    }
    let _ = sender.send(value);
}

impl PendingBoard {
    /// Queue a pending for `request` under a fresh id. `None` at the pending
    /// cap.
    pub(super) fn create(
        &mut self,
        slot: &PromptSlot,
        id_prefix: &str,
        request: impl FnOnce() -> PendingRequest,
    ) -> Option<Arc<Pending>> {
        if self.pending.len() >= MAX_PENDING_APPROVALS {
            return None;
        }
        let id: Arc<str> = Arc::from(format!("{id_prefix}:{}", Uuid::now_v7().simple()));
        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0.0, |elapsed| elapsed.as_secs_f64());
        let pending = Arc::new(Pending {
            id,
            created_at,
            request: request(),
        });
        self.enqueue(Arc::clone(&pending), slot);
        Some(pending)
    }

    /// Place a new pending on the board and in its scope's line.
    pub(super) fn enqueue(&mut self, pending: Arc<Pending>, slot: &PromptSlot) {
        self.queue
            .enqueue(&pending.id, slot, pending.created_at, &self.pending);
        self.pending.insert(Arc::clone(&pending.id), pending);
        self.changed.send_replace(());
    }

    /// Add `waiter` to the pending `same` selects for `asked`, or to a new one
    /// `make` builds from it.
    pub(super) fn join_or_create<T>(
        &mut self,
        waiter: PendingWaiter,
        slot: &PromptSlot,
        id_prefix: &str,
        asked: T,
        same: impl Fn(&Pending, &T) -> bool,
        make: impl FnOnce(T) -> PendingRequest,
    ) -> Result<Joined, CapHit> {
        let existing = self.pending.values().find(|p| same(p, &asked));

        let Some(pending) = existing.map(Arc::clone) else {
            let pending = self
                .create(slot, id_prefix, || make(asked))
                .ok_or(CapHit::Pendings)?;
            self.waiters.insert(Arc::clone(&pending.id), vec![waiter]);
            return Ok(Joined {
                pending,
                queued: true,
            });
        };
        match self.waiters.get_mut(&pending.id) {
            Some(waiters) if waiters.len() >= MAX_WAITERS_PER_PENDING => {
                return Err(CapHit::Waiters);
            }
            Some(waiters) => waiters.push(waiter),
            None => {
                self.waiters.insert(Arc::clone(&pending.id), vec![waiter]);
            }
        }
        Ok(Joined {
            pending,
            queued: false,
        })
    }

    /// Drop a pending together with its waiters.
    pub(super) fn abandon(&mut self, pending_id: &str) {
        self.take(pending_id);
        self.waiters.remove(pending_id);
    }

    /// Remove closed waiters of `pending_id` and drop the pending with the last
    /// of them.
    pub(super) fn leave_closed(&mut self, pending_id: &str) {
        let Some(senders) = self.waiters.get_mut(pending_id) else {
            return;
        };
        senders.retain(|w| !w.is_closed());
        if senders.is_empty() {
            self.waiters.remove(pending_id);
            self.take(pending_id);
        }
    }

    /// Take `pending_id` off the board and withdraw its UI prompts.
    pub(super) fn take(&mut self, pending_id: &str) -> Option<Arc<Pending>> {
        self.lift(pending_id)
            .inspect(|pending| self.withdraw(Arc::clone(pending)))
    }

    /// Take `pending_id` off the board and leave its UI prompts standing.
    pub(super) fn lift(&mut self, pending_id: &str) -> Option<Arc<Pending>> {
        self.pending
            .remove(pending_id)
            .inspect(|_| self.changed.send_replace(()))
    }

    /// Queue the withdrawal of the UI prompts of a departed pending.
    pub(super) fn withdraw(&mut self, departed: Arc<Pending>) {
        self.departed.push(departed);
        self.departures.notify_one();
    }

    fn put_back(&mut self, pending: Arc<Pending>) {
        self.pending.insert(Arc::clone(&pending.id), pending);
        self.changed.send_replace(());
    }
}

/// Trace a stage of `pending` when it asks for a file.
fn trace_fs(stage: &str, pending: &Pending, ctx: &ResolvedRequestContext) {
    if let PendingRequest::Rule {
        ask: RuleAsk::Capability(PendingKind::Filesystem { path, access }),
        ..
    } = &pending.request
    {
        tracing::info!(
            pending_id = %pending.id,
            path = %path.display(),
            access = ?access,
            sandbox_session_id = ?ctx.sandbox_session_id,
            "{stage}"
        );
    }
}

/// `candidate`, when a decision of `scope` may apply to it in place of the
/// `requested` path.
fn validate_path_target(
    ctx: &ResolvedRequestContext,
    requested: &Path,
    candidate: PathBuf,
    scope: ApprovalScope,
    wire: &ScopeWire,
) -> Result<PathBuf, PolicydError> {
    if candidate == requested {
        return Ok(candidate);
    }
    if scope == ApprovalScope::Once {
        return Err(PolicydError::InvalidDecisionTarget);
    }
    let project_root = wire
        .paths
        .project_root()
        .or_else(|| ctx.paths.project_root());
    let rule = FilesystemRuleKey::new(candidate, FileAccess::Read);
    if rule.matches(requested, FileAccess::Read, project_root) {
        Ok(rule.path)
    } else {
        Err(PolicydError::InvalidDecisionTarget)
    }
}

/// The path a decision applies to: the one it names, checked against the
/// `requested` path, or that path itself.
fn path_target<'a>(
    ctx: &ResolvedRequestContext,
    requested: &'a Path,
    named: Option<PathBuf>,
    scope: ApprovalScope,
    wire: &ScopeWire,
) -> Result<Cow<'a, Path>, PolicydError> {
    named.map_or(Ok(Cow::Borrowed(requested)), |candidate| {
        validate_path_target(ctx, requested, candidate, scope, wire).map(Cow::Owned)
    })
}

/// The rule target a decision names, when it names one of the pending's kind.
macro_rules! pick {
    ($named:expr, $pat:pat $(if $guard:expr)? => $value:expr) => {
        match $named {
            None => None,
            Some($pat) $(if $guard)? => Some($value),
            Some(_) => return Err(PolicydError::InvalidDecisionTarget),
        }
    };
}

fn network_target(
    net: &NetworkPending,
    scope: ApprovalScope,
    named: Option<ApprovalTarget>,
) -> Result<NetworkRuleKey, PolicydError> {
    let host = pick!(named, ApprovalTarget::NetworkHost { host } => host)
        .map_or(Cow::Borrowed(net.host.as_str()), Cow::Owned);
    if !host_pattern_matches(&host, &net.host) || (scope == ApprovalScope::Once && host != net.host)
    {
        return Err(PolicydError::InvalidDecisionTarget);
    }
    Ok(NetworkRuleKey::new(&*host, net.port))
}

/// A validated capability decision: the pending's facts with the rule target
/// chosen for them.
enum DecidedTarget<'a> {
    /// The path is owned when the decision names it.
    Filesystem {
        path: Cow<'a, Path>,
        access: FileAccess,
    },
    /// The path is owned when the decision names it.
    Resource {
        kind: ResourceKind,
        path: Cow<'a, Path>,
        access: ResourceAccess,
    },
    Dbus(Cow<'a, DbusTarget>),
    Secret(SecretTarget),
    Remote {
        key: &'a PromptKey,
        target: RemoteTarget,
    },
}

fn capability_target<'a>(
    ctx: &ResolvedRequestContext,
    kind: &'a PendingKind,
    decision: &Decision,
    named: Option<ApprovalTarget>,
) -> Result<DecidedTarget<'a>, PolicydError> {
    let allow = decision.action == DecisionAction::Approve;
    match kind {
        PendingKind::Filesystem { path, access } => {
            let named = pick!(named, ApprovalTarget::FilesystemPath { path } => path);
            path_target(ctx, path, named, decision.scope, &decision.wire).map(|path| {
                DecidedTarget::Filesystem {
                    path,
                    access: *access,
                }
            })
        }
        PendingKind::Resource {
            kind: rk,
            path,
            access,
        } => {
            let named = pick!(named, ApprovalTarget::ResourcePath { resource_kind, path } if resource_kind == *rk => path);
            path_target(ctx, path, named, decision.scope, &decision.wire).map(|path| {
                DecidedTarget::Resource {
                    kind: *rk,
                    path,
                    access: *access,
                }
            })
        }
        PendingKind::Dbus { target: req } => {
            let target = match pick!(named, ApprovalTarget::Dbus { target } => target) {
                None => Cow::Borrowed(req),
                Some(target) => {
                    let rule = DbusRule::new(target, "");
                    if !rule.matches(req) {
                        return Err(PolicydError::InvalidDecisionTarget);
                    }
                    Cow::Owned(rule.target)
                }
            };
            Ok(DecidedTarget::Dbus(target))
        }
        PendingKind::Secret { request } => {
            let target = pick!(named, ApprovalTarget::Secret { target } => target)
                .unwrap_or_else(|| SecretTarget::exact_for_request(request));
            let ok = if allow {
                target.validate_for_allow()
            } else {
                target.validate()
            }
            .is_ok();
            if target.partition == request.partition
                && ok
                && target.matches(request, ctx.package.is_some())
            {
                Ok(DecidedTarget::Secret(target))
            } else {
                Err(PolicydError::InvalidDecisionTarget)
            }
        }
        PendingKind::Remote { key } => {
            let first = || key.entries.first().cloned();
            let (entry, pattern, egress) = match named {
                None => (first(), None, None),
                Some(ApprovalTarget::RemoteNetwork { entry, rule }) => {
                    (Some(entry), None, Some(rule))
                }
                Some(ApprovalTarget::Http { target }) => {
                    (first(), None, Some(EgressRule::Http(Box::new(target))))
                }
                Some(ApprovalTarget::NetworkHost { host }) => {
                    (first(), None, Some(EgressRule::Host(host)))
                }
                Some(ApprovalTarget::Remote { entry, path }) => (entry, path, None),
                Some(_) => return Err(PolicydError::InvalidDecisionTarget),
            };
            if !accepts_entry(&key.entries, entry.as_deref())
                || pattern
                    .as_deref()
                    .is_some_and(|r| !key.request.access.accepts_rule_path(r))
                || egress
                    .as_ref()
                    .is_some_and(|r| !r.covers_for_action(&key.request.access, allow))
            {
                return Err(PolicydError::InvalidDecisionTarget);
            }
            Ok(DecidedTarget::Remote {
                key,
                target: RemoteTarget {
                    entry,
                    pattern,
                    egress,
                },
            })
        }
    }
}

/// The access suffix of an approval's audit detail.
fn access_tail(action: DecisionAction, access: impl std::fmt::Debug) -> String {
    if action == DecisionAction::Approve {
        format!(" access={access:?}")
    } else {
        String::new()
    }
}

impl PolicyStore {
    /// Wait for the verdict of the queued request `pending_id`.
    ///
    /// # Errors
    /// Returns why the wait ended without a verdict.
    pub(super) async fn wait_for_verdict_or<R: Send, C: Send>(
        &self,
        ctx: &ResolvedRequestContext,
        pending_id: &str,
        rx: oneshot::Receiver<R>,
        cancel: impl Future<Output = C> + Send,
        mut on_ui_poll: impl FnMut(bool) + Send,
    ) -> Result<R, VerdictExit<C>> {
        let ui_deadline = Instant::now() + self.args.approval_timeout.min(Duration::from_mins(1));
        tokio::pin!(rx);
        tokio::pin!(cancel);
        let mut ui_registered = self.ui_registered.subscribe();

        loop {
            let registered = self.has_ui_for_context(ctx).await;
            on_ui_poll(registered);
            if registered {
                break;
            }
            let now = Instant::now();
            if now >= ui_deadline {
                return Err(VerdictExit::NoUi);
            }
            tokio::select! {
                biased;
                _ = ui_registered.changed() => {}
                () = time::sleep(ui_deadline - now) => {}
                verdict = &mut rx => return verdict.map_err(|_| VerdictExit::ChannelClosed),
                cancelled = &mut cancel => return Err(VerdictExit::Cancelled(cancelled)),
            }
        }

        let queued_wait = async {
            let reached_head = async {
                let mut board_changed = self.inner.lock().await.pending.changed.subscribe();
                let mut sessions_changed = self.sandbox_sessions.changed.subscribe();
                while !self.is_queue_head(pending_id).await {
                    tokio::select! {
                        _ = board_changed.changed() => {}
                        _ = sessions_changed.changed() => {}
                    }
                }
            };
            tokio::select! {
                verdict = &mut rx => return Ok(verdict),
                () = reached_head => {}
            }
            time::timeout(self.args.approval_timeout, &mut rx).await
        };

        tokio::select! {
            verdict = queued_wait => match verdict {
                Ok(verdict) => verdict.map_err(|_| VerdictExit::ChannelClosed),
                Err(_) => Err(VerdictExit::Timeout),
            },
            cancelled = &mut cancel => Err(VerdictExit::Cancelled(cancelled)),
        }
    }

    /// [`Self::wait_for_verdict_or`] for a wait nothing cancels.
    pub(super) async fn wait_for_verdict<R: Send>(
        &self,
        ctx: &ResolvedRequestContext,
        pending_id: &str,
        rx: oneshot::Receiver<R>,
    ) -> Result<R, VerdictExit> {
        self.wait_for_verdict_or(ctx, pending_id, rx, std::future::pending(), |_| {})
            .await
    }

    pub(super) async fn prompt_slot(&self, ctx: &ResolvedRequestContext) -> Option<PromptSlot> {
        self.inner
            .lock()
            .await
            .pending
            .queue
            .acquire(scope_of(ctx), self.args.approval_timeout)
    }

    async fn is_queue_head(&self, pending_id: &str) -> bool {
        let sessions = self.sandbox_sessions.snapshot();
        let owner = |p: &Pending| {
            p.sandbox_session_id()
                .and_then(|id| sessions.get(id))
                .map(|reg| reg.owner_uid)
        };
        let inner = self.inner.lock().await;
        let board = &inner.pending;
        let Some(this) = board.pending.get(pending_id) else {
            return true;
        };
        let this_owner = owner(this);
        let pos = |p: &Pending| board.queue.start_of(p.id(), p.created_at());
        let is_head = !board.pending.values().any(|other| {
            pos(other)
                .total_cmp(&pos(this))
                .then_with(|| other.id().cmp(this.id()))
                .is_lt()
                && owner(other) == this_owner
        });
        drop(inner);
        is_head
    }

    /// Drop a pending whose wait ended without a verdict, with its waiters.
    pub(super) async fn abandon_pending(&self, pending_id: &str) {
        self.inner.lock().await.pending.abandon(pending_id);
    }

    /// Push a newly queued pending to the policy UI and spawn one if needed.
    pub(super) async fn announce(&self, pending: &Pending, ctx: &ResolvedRequestContext) {
        self.notify_general_ui(ctx, Self::ui_push(pending)).await;
        self.maybe_spawn_ui(
            || self.has_ui_for_context(ctx),
            ctx.ids.uid(),
            ctx.paths.home(),
            ctx.paths.cwd(),
            ctx.paths.project_root(),
            ctx.sandbox_session_id.as_deref(),
        )
        .await;
    }

    /// Acquire both the per-sandbox prompt slot and the cgroup freeze hold.
    pub(super) async fn acquire_prompt_guard(
        &self,
        ctx: &ResolvedRequestContext,
        approval_name: &str,
    ) -> Result<PromptGuard, String> {
        let Some(slot) = self.prompt_slot(ctx).await else {
            return Err(TOO_MANY_SANDBOX_PENDING.to_owned());
        };
        let freeze = self
            .cgroup_freeze
            .acquire(ctx.ids.pid(), ctx.ids.uid())
            .await
            .map_err(|error| {
                format!(
                    "agent-sandbox: cannot freeze sandbox for {approval_name} approval: {error}"
                )
            })?;
        Ok(PromptGuard { slot, freeze })
    }

    /// Look up a cached verdict for a regular capability prompt.
    pub(super) async fn cached_verdict_for(&self, key: &VerdictKey<'_>) -> Option<Verdict> {
        let inner = self.inner.lock().await;
        cached_verdict(&inner.verdict_cache, key, DEFAULT_VERDICT_TTL).or_else(|| match key {
            VerdictKey::Filesystem {
                context,
                path,
                access,
            } => aliased_fs_verdict(&inner.verdict_cache, context, path, *access),
            _ => None,
        })
    }

    /// Prompt for a regular capability request (`Filesystem`, `Resource`,
    /// `Dbus`, `Secret`, `Remote`) and wait for its verdict.
    pub(super) async fn prompt_verdict(
        &self,
        kind: PendingKind,
        ctx: ResolvedRequestContext,
    ) -> PromptOutcome {
        let msg = prompt_messages(&kind);
        if ctx.paths.project_root().is_some() {
            self.ask_project_files(&ctx, Asks::Any).await;
            if let Some(verdict) = self.capability_verdict(&kind, &ctx).await {
                return PromptOutcome::Verdict(SettledVerdict { verdict });
            }
        }
        let guard = match self.acquire_prompt_guard(&ctx, msg.name).await {
            Ok(guard) => guard,
            Err(message) => return PromptOutcome::Blocked(message),
        };
        let (tx, rx) = oneshot::channel();
        let ctx = Arc::new(ctx);
        let context = DecisionContext::from(&*ctx);
        let joined = self.inner.lock().await.pending.join_or_create(
            PendingWaiter::Verdict(tx),
            &guard.slot,
            msg.prefix,
            kind,
            |existing, kind| same_prompt(existing, kind, &ctx, &context),
            |kind| PendingRequest::Rule {
                ctx: Arc::clone(&ctx),
                ask: RuleAsk::Capability(kind),
            },
        );
        let Joined { pending, queued } = match joined {
            Ok(joined) => joined,
            Err(CapHit::Waiters) => return PromptOutcome::Blocked(msg.too_many_waiters.to_owned()),
            Err(CapHit::Pendings) => return PromptOutcome::Blocked(TOO_MANY_PENDING.to_owned()),
        };

        if queued {
            trace_fs(
                "filesystem approval pending; run agent-sandbox-approve pending or respond in the \
                 policy UI",
                &pending,
                &ctx,
            );
            self.announce(&pending, &ctx).await;
        }

        let mut awaiting_ui_traced = false;
        let waited = self
            .wait_for_verdict_or(
                &ctx,
                &pending.id,
                rx,
                std::future::pending::<Infallible>(),
                |registered| {
                    if registered {
                        trace_fs(
                            "filesystem approval waiting for user decision",
                            &pending,
                            &ctx,
                        );
                    } else if !awaiting_ui_traced {
                        awaiting_ui_traced = true;
                        trace_fs(
                            "filesystem approval waiting for policy UI to register",
                            &pending,
                            &ctx,
                        );
                    }
                },
            )
            .await;

        let outcome = match waited {
            Ok(settled) => PromptOutcome::Verdict(settled),
            Err(VerdictExit::ChannelClosed) => PromptOutcome::Verdict(SettledVerdict {
                verdict: Verdict::denied(VerdictSource::Blocked),
            }),
            Err(exit @ (VerdictExit::NoUi | VerdictExit::Timeout)) => {
                self.inner.lock().await.pending.leave_closed(&pending.id);
                let text = if matches!(exit, VerdictExit::NoUi) {
                    msg.no_ui
                } else {
                    msg.timed_out
                };
                PromptOutcome::Blocked(text.to_owned())
            }
        };

        guard.release().await;
        outcome
    }

    /// Answer every waiter of a regular pending with `verdict` and cache it
    /// when the kind allows caching.
    pub(super) async fn finish_verdict_pending(
        &self,
        pending_id: &str,
        kind: &PendingKind,
        ctx: &ResolvedRequestContext,
        target_path: Option<PathBuf>,
        verdict: Verdict,
    ) {
        let cache_key = match kind {
            PendingKind::Filesystem { path, access } => (!verdict.allowed).then(|| {
                VerdictKey::filesystem(ctx, target_path.as_deref().unwrap_or(path), *access)
            }),
            PendingKind::Resource { kind, path, access } => Some(VerdictKey::resource(
                ctx,
                *kind,
                target_path.as_deref().unwrap_or(path),
                *access,
            )),
            PendingKind::Dbus { target } => Some(VerdictKey::dbus(ctx, target)),
            PendingKind::Secret { request } => Some(VerdictKey::secret(ctx, request)),
            PendingKind::Remote { .. } => None,
        }
        .map(VerdictKey::into_owned);
        let mut inner = self.inner.lock().await;
        let waiters = inner.pending.waiters.remove(pending_id).unwrap_or_default();
        if let Some(key) = cache_key {
            record_verdict(&mut inner.verdict_cache, key, verdict.clone());
        }
        drop(inner);

        let senders = waiters.into_iter().filter_map(|waiter| match waiter {
            PendingWaiter::Verdict(tx) => Some(tx),
            _ => None,
        });
        send_each(senders, SettledVerdict { verdict });
    }

    /// Finish every pending approval that the current declarative and session
    /// rules decide. HTTP and elevation pendings stay queued.
    pub(crate) async fn settle_covered_pendings(&self) {
        let candidates: Vec<Arc<Pending>> = self
            .inner
            .lock()
            .await
            .pending
            .pending
            .values()
            .filter(|p| match &p.request {
                // A port-less network request has no rule that settles it.
                PendingRequest::Rule {
                    ask: RuleAsk::Network(net),
                    ..
                } => net.port != 0,
                PendingRequest::Rule { .. } => true,
                PendingRequest::Http(_)
                | PendingRequest::Elevation { .. }
                | PendingRequest::ProjectFile { .. } => false,
            })
            .map(Arc::clone)
            .collect();

        for pending in candidates {
            let PendingRequest::Rule { ctx, ask } = &pending.request else {
                continue;
            };
            let verdict = match ask {
                RuleAsk::Network(net) => self
                    .allow_verdict(&net.host, net.port, ctx)
                    .await
                    .filter(|v| !v.is_once()),
                RuleAsk::Capability(kind) => self.capability_verdict(kind, ctx).await,
            };
            let Some(verdict) = verdict else { continue };
            if self.inner.lock().await.pending.take(&pending.id).is_none() {
                continue;
            }
            tracing::info!(pending_id = %pending.id, "pending settled by current policy");
            match ask {
                RuleAsk::Network(net) => {
                    let key = VerdictKey::network(ctx, &net.host, net.port);
                    self.finish_network(&pending.id, verdict.allowed, verdict.source, key)
                        .await;
                }
                RuleAsk::Capability(kind) => {
                    self.finish_verdict_pending(&pending.id, kind, ctx, None, verdict)
                        .await;
                }
            }
        }
    }

    /// What current rules decide for a capability request.
    async fn capability_verdict(
        &self,
        kind: &PendingKind,
        ctx: &ResolvedRequestContext,
    ) -> Option<Verdict> {
        match kind {
            PendingKind::Filesystem { path, access } => {
                self.filesystem_allow_source(path, *access, ctx).await
            }
            PendingKind::Resource { kind, path, access } => {
                self.resource_allow_source(*kind, path, *access, ctx).await
            }
            PendingKind::Dbus { target } => self.dbus_decided_verdict(target, ctx).await,
            PendingKind::Secret { request } => self.secret_decided_verdict(request, ctx).await,
            PendingKind::Remote { key } => self.remote_verdict(ctx, key).await,
        }
    }

    pub(super) async fn put_back(&self, pending: Arc<Pending>) {
        self.inner.lock().await.pending.put_back(pending);
    }

    /// Apply an approve or deny decision to the pending it names, then settle
    /// the pendings a scoped decision now covers.
    pub(crate) async fn apply_pending_decision(
        &self,
        decision: PendingDecision,
        action: DecisionAction,
    ) -> RpcReply {
        let scoped = decision.scope != ApprovalScope::Once;
        let reply = self.decide_pending(decision, action).await;
        if scoped {
            self.settle_covered_pendings().await;
        }
        reply
    }

    async fn decide_pending(&self, decision: PendingDecision, action: DecisionAction) -> RpcReply {
        let taken = match self.take_pending_decision(decision).await {
            Ok(taken) => taken,
            Err(err) => return *err,
        };
        let pending = taken.pending;
        let named = taken.target;
        let decision = Decision {
            wire: taken.wire,
            scope: taken.scope,
            action,
        };

        if action == DecisionAction::Approve
            && let Err(error) = self.refuse_save_into_unknown_file(&pending, &decision)
        {
            // The UI closed its prompt on answering: show it again.
            self.put_back(Arc::clone(&pending)).await;
            self.reprompt(&pending).await;
            return PolicydError::from(error).into();
        }

        let id = pending.id.as_ref();
        let decided = match &pending.request {
            PendingRequest::Http(http) => self.decide_http(&pending, http, decision, named).await,
            PendingRequest::Elevation { ctx, argv } => {
                self.decide_elevation(id, ctx, argv, decision, named).await
            }
            PendingRequest::ProjectFile { file, .. } => {
                self.decide_project_file(id, file, decision, named).await
            }
            PendingRequest::Rule {
                ctx,
                ask: RuleAsk::Network(net),
            } => self.decide_network(id, ctx, net, decision, named).await,
            PendingRequest::Rule {
                ctx,
                ask: RuleAsk::Capability(kind),
            } => self.decide_capability(id, ctx, kind, decision, named).await,
        };

        match decided {
            Decided::PutBack(reply) => {
                self.put_back(pending).await;
                reply
            }
            Decided::Done(reply) => {
                let mut inner = self.inner.lock().await;
                if !inner.pending.pending.contains_key(&pending.id) {
                    inner.pending.withdraw(pending);
                }
                reply
            }
        }
    }

    /// Fail an approval that would be saved into a project file the user has
    /// not allowed, before it answers the request.
    fn refuse_save_into_unknown_file(
        &self,
        pending: &Pending,
        decision: &Decision,
    ) -> std::io::Result<()> {
        if !matches!(
            decision.scope,
            ApprovalScope::Project | ApprovalScope::ProjectPackage
        ) || matches!(pending.request, PendingRequest::ProjectFile { .. })
        {
            return Ok(());
        }
        let mut wire = decision.wire.clone();
        if wire.sandbox_session_id.is_none() {
            wire.sandbox_session_id = pending.sandbox_session_id().map(str::to_owned);
        }
        if wire.paths.project_root().is_none() {
            let root = pending.project_root().map(Path::to_path_buf);
            wire.paths = wire.paths.merged_with(None, None, root);
        }
        let package = wire
            .package
            .as_deref()
            .or_else(|| pending.package())
            .filter(|_| decision.scope == ApprovalScope::ProjectPackage);
        let Some(root) = wire.paths.project_root() else {
            return Ok(());
        };
        // Without a valid target the scope itself is refused when applied.
        let path = match package {
            Some(package) => root
                .join(".agent-sandbox/packages")
                .join(format!("{package}.json")),
            None => match trusted_project_policy_path(root) {
                Ok(path) => path,
                Err(_) => return Ok(()),
            },
        };
        Self::blocking(|| self.project_save(&wire, package, &path, true)).map(|_| ())
    }

    async fn decide_network(
        &self,
        pending_id: &str,
        ctx: &ResolvedRequestContext,
        net: &NetworkPending,
        decision: Decision,
        named: Option<ApprovalTarget>,
    ) -> Decided {
        let scope = decision.scope;
        let action = decision.action;
        let key = match network_target(net, scope, named) {
            Ok(key) => key,
            Err(err) => return Decided::PutBack(err.into()),
        };
        // A `once` denial still goes through the scope ladder.
        let once_skips = scope == ApprovalScope::Once && action == DecisionAction::Approve;
        let reply = if once_skips {
            Self::audit(
                action.audit_verb(),
                Some(&key.host),
                Some(key.port),
                scope.as_str(),
            );
            RpcReply::ScopeAction(ScopeActionReply::ok_network(
                key.host.clone(),
                key.port,
                scope,
                None,
            ))
        } else {
            let wire = Self::scope_wire_for_context(decision.wire, ctx);
            self.apply_network_scope(key.host.clone(), key.port, scope, &wire, action)
                .await
        };

        let verdict = if once_skips || reply.scope_succeeded() {
            Verdict {
                allowed: action == DecisionAction::Approve,
                source: decision_source(scope, action),
            }
        } else if action == DecisionAction::Approve {
            Verdict::denied(VerdictSource::Blocked)
        } else {
            return Decided::PutBack(reply);
        };
        let cache_key = VerdictKey::Network {
            context: DecisionContext::from(ctx),
            host: Cow::Owned(key.host),
            port: key.port,
        };
        self.finish_network(pending_id, verdict.allowed, verdict.source, cache_key)
            .await;
        Decided::Done(reply)
    }

    async fn decide_capability(
        &self,
        pending_id: &str,
        ctx: &ResolvedRequestContext,
        kind: &PendingKind,
        decision: Decision,
        named: Option<ApprovalTarget>,
    ) -> Decided {
        let target = match capability_target(ctx, kind, &decision, named) {
            Ok(target) => target,
            Err(err) => return Decided::PutBack(err.into()),
        };
        let scope = decision.scope;
        let action = decision.action;
        let once = scope == ApprovalScope::Once;
        // Waiters asked for the pending's own path, so only a named one is
        // passed on to them.
        let target_path = match &target {
            DecidedTarget::Filesystem {
                path: Cow::Owned(path),
                ..
            }
            | DecidedTarget::Resource {
                path: Cow::Owned(path),
                ..
            } => Some(path.clone()),
            _ => None,
        };

        let reply = match target {
            DecidedTarget::Filesystem { path, access } if once => {
                let detail = format!(
                    "id={pending_id} path={}{}",
                    path.display(),
                    access_tail(action, access)
                );
                Self::audit(action.audit_verb(), None, None, &detail);
                RpcReply::ScopeAction(ScopeActionReply::ok_filesystem(
                    path.into_owned(),
                    access,
                    scope,
                    None,
                ))
            }
            DecidedTarget::Filesystem { path, access } => {
                let wire = self.session_scope_wire(decision.wire, ctx, scope).await;
                self.apply_filesystem_scope(path.into_owned(), access, scope, &wire, action)
                    .await
            }
            DecidedTarget::Resource { kind, path, access } if once => {
                let detail = format!(
                    "id={pending_id} kind={kind:?} path={}{}",
                    path.display(),
                    access_tail(action, access)
                );
                Self::audit(action.audit_verb(), None, None, &detail);
                RpcReply::ScopeAction(ScopeActionReply::ok_resource(
                    kind,
                    path.into_owned(),
                    access,
                    scope,
                    None,
                ))
            }
            DecidedTarget::Resource { kind, path, access } => {
                let wire = self.session_scope_wire(decision.wire, ctx, scope).await;
                self.apply_resource_scope(kind, path.into_owned(), access, scope, &wire, action)
                    .await
            }
            DecidedTarget::Dbus(target) if once => {
                RpcReply::ScopeAction(ScopeActionReply::ok_dbus(target.into_owned(), scope, None))
            }
            DecidedTarget::Dbus(target) => {
                let wire = Self::scope_wire_for_context(decision.wire, ctx);
                self.apply_dbus_scope(target.into_owned(), scope, &wire, action)
                    .await
            }
            DecidedTarget::Secret(target) if once => {
                RpcReply::ScopeAction(ScopeActionReply::ok_secret(target, scope, None))
            }
            DecidedTarget::Secret(target) => {
                let wire = Self::scope_wire_for_context(decision.wire, ctx);
                self.apply_secret_scope(target, scope, &wire, action).await
            }
            DecidedTarget::Remote { key, .. } if once => {
                RpcReply::ScopeAction(ScopeActionReply::Remote {
                    ok: true,
                    remote: key.request.clone(),
                    scope: scope.to_string(),
                    path: None,
                })
            }
            DecidedTarget::Remote { key, target } => {
                self.apply_remote_scope(ctx, key, target, decision).await
            }
        };

        let failed_blocks = matches!(
            kind,
            PendingKind::Filesystem { .. } | PendingKind::Resource { .. }
        );
        let verdict = if once || reply.scope_succeeded() {
            Verdict {
                allowed: action == DecisionAction::Approve,
                source: decision_source(scope, action),
            }
        } else if action == DecisionAction::Approve && failed_blocks {
            Verdict::denied(VerdictSource::Blocked)
        } else {
            return Decided::PutBack(reply);
        };
        self.finish_verdict_pending(pending_id, kind, ctx, target_path, verdict)
            .await;
        Decided::Done(reply)
    }
}

/// Apply a remote decision scope and clear conflicting opposite-bucket session
/// rules.
impl PolicyStore {
    async fn apply_remote_scope(
        &self,
        ctx: &ResolvedRequestContext,
        key: &super::remote::PromptKey,
        mut target: RemoteTarget,
        d: Decision,
    ) -> RpcReply {
        let wire = self.session_scope_wire(d.wire, ctx, d.scope).await;
        let request = &key.request;
        if matches!(
            d.scope,
            ApprovalScope::Global | ApprovalScope::GlobalPackage
        ) {
            target.anchor_global_path(&request.access);
        }
        let session_rule = super::remote::RemoteSessionRule {
            request: request.clone(),
            entry: target.entry.clone(),
            egress: target.egress.clone(),
            pattern: target.pattern.clone(),
        };
        let mut persist = |path: &std::path::Path, home: Option<&std::path::Path>| {
            save_remote(
                path,
                home,
                wire.owner_uid,
                request,
                &target,
                d.action == DecisionAction::Approve,
                wire.comment.as_deref().unwrap_or(d.scope.as_str()),
            )
        };
        match self
            .apply_scope_ladder(
                super::scope::ScopeRun {
                    action: d.action,
                    key: &session_rule,
                    bucket: super::state::SessionState::remote_buckets,
                    hook: super::scope::ScopeHook::None,
                    scope: d.scope,
                    wire: &wire,
                    logs: super::scope::ProjectLogs {
                        project: Some("project SSH policy saved"),
                        package: Some("project package SSH policy saved"),
                    },
                },
                &mut persist,
            )
            .await
        {
            Ok(policy_path) => {
                if d.scope == ApprovalScope::Session
                    && let Some(session_id) = wire.session_id.as_deref()
                {
                    let mut inner = self.inner.lock().await;
                    let clearing_denies = d.action == DecisionAction::Approve;
                    inner.session.remote_buckets().retain_opposite(
                        d.action,
                        session_id,
                        |existing| {
                            !super::remote::session_rule_matches(existing, request, clearing_denies)
                        },
                    );
                }
                RpcReply::ScopeAction(ScopeActionReply::Remote {
                    ok: true,
                    remote: request.clone(),
                    scope: d.scope.to_string(),
                    path: policy_path,
                })
            }
            Err(e) => e.into(),
        }
    }
}
