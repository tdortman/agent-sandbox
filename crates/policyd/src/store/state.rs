//! The policy decision state: one mutex-guarded struct plus the nested
//! state groups behind it.
//!
//! `SessionState` concentrates the deny-wins invariant for the runtime
//! decision buckets: an approve always clears the matching deny key and
//! vice versa, through [`SessionBuckets`].
//!
//! `PendingBoard` concentrates the pending map and unified oneshot waiter
//! table, so a pending id and all of its waiters live and die together.

use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    path::Path,
    sync::Arc,
    time::Instant,
};

use agent_sandbox_core::{
    AttributionToken, CheckReply, DbusTarget, ElevateReply, FileAccess, FilesystemRule,
    FilesystemRuleKey, HttpCheckReply, NetworkFlowKey, NetworkRuleKey, PendingHttpId,
    ProxyRequestId, ProxySessionToken, ResolvedRequestContext, ResourceAccess, ResourceKind,
    ResourceRuleKey, SecretRequest, SecretTarget, Verdict,
};
use tokio::sync::{Notify, oneshot, watch};

use super::{
    ContextKey, DecisionContext, TrustAnswer,
    decisions::DecisionAction,
    lifecycle::CgroupFreezeHold,
    prompt_queue::PromptQueue,
    remote::RemoteSessionRule,
    types::{
        DenyInodeCache, HandedOverUiSession, HttpPendingKey, HttpScopeKey, Pending,
        ProxyCancellation, ProxyFlowState, ProxySessionState, UiClient, UiSessionContext,
        VerdictEntry,
    },
};

/// One check on a trusted proxy session: which session, which request
/// on that session. Named type instead of a tuple key so the pairing is
/// explicit at construction and match sites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProxyCheckId {
    pub(crate) session: ProxySessionToken,
    pub(crate) request: ProxyRequestId,
}

/// One decoded HTTP check waiting for the policy UI.
#[derive(Debug)]
pub struct HttpWaiter {
    pub(crate) request_id: ProxyRequestId,
    pub(crate) proxy_session: ProxySessionToken,
    pub(crate) attribution_token: AttributionToken,
    pub(crate) tx: oneshot::Sender<HttpCheckReply>,
}

/// One transport fallback check waiting for a policy verdict.
#[derive(Debug)]
pub struct NetworkWaiter {
    pub(crate) proxy: Option<ProxyCheckId>,
    pub(crate) tx: oneshot::Sender<CheckReply>,
}

/// Outcome delivered to waiters of a regular approval prompt.
#[derive(Debug, Clone)]
pub struct SettledVerdict {
    pub verdict: Verdict,
}

/// What the decision on an elevation tells the request that waits for it.
#[derive(Debug)]
pub enum ElevationVerdict {
    /// Answer with this reply.
    Refused(ElevateReply),
    /// Approved: the waiting request runs its command, however long that
    /// takes, and answers with the result.
    Run,
}

/// One waiter registered against a queued pending approval.
#[derive(Debug)]
pub enum PendingWaiter {
    Elevation(oneshot::Sender<ElevationVerdict>),
    Network(NetworkWaiter),
    Http(HttpWaiter),
    Verdict(oneshot::Sender<SettledVerdict>),
    Trust(oneshot::Sender<TrustAnswer>),
}

impl PendingWaiter {
    pub fn is_closed(&self) -> bool {
        match self {
            Self::Elevation(tx) => tx.is_closed(),
            Self::Network(w) => w.tx.is_closed(),
            Self::Http(w) => w.tx.is_closed(),
            Self::Verdict(tx) => tx.is_closed(),
            Self::Trust(tx) => tx.is_closed(),
        }
    }
}

/// Unified key for the short-lived verdict cache across all cached kinds:
/// borrowed from a request for a lookup, owned once stored.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum VerdictKey<'a> {
    Network {
        context: DecisionContext<'a>,
        host: Cow<'a, str>,
        port: u16,
    },
    Filesystem {
        context: DecisionContext<'a>,
        path: Cow<'a, Path>,
        access: FileAccess,
    },
    Resource {
        context: DecisionContext<'a>,
        kind: ResourceKind,
        path: Cow<'a, Path>,
        access: ResourceAccess,
    },
    Dbus {
        context: DecisionContext<'a>,
        target: Cow<'a, DbusTarget>,
    },
    Secret {
        context: DecisionContext<'a>,
        request: Cow<'a, SecretRequest>,
    },
    Http(HttpPendingKey<'a>),
}

impl<'a> VerdictKey<'a> {
    pub fn network(ctx: &'a ResolvedRequestContext, host: &'a str, port: u16) -> Self {
        Self::Network {
            context: DecisionContext::from(ctx),
            host: Cow::Borrowed(host),
            port,
        }
    }

    pub fn filesystem(ctx: &'a ResolvedRequestContext, path: &'a Path, access: FileAccess) -> Self {
        Self::Filesystem {
            context: DecisionContext::from(ctx),
            path: Cow::Borrowed(path),
            access,
        }
    }

    pub fn resource(
        ctx: &'a ResolvedRequestContext,
        kind: ResourceKind,
        path: &'a Path,
        access: ResourceAccess,
    ) -> Self {
        Self::Resource {
            context: DecisionContext::from(ctx),
            kind,
            path: Cow::Borrowed(path),
            access,
        }
    }

    pub fn dbus(ctx: &'a ResolvedRequestContext, target: &'a DbusTarget) -> Self {
        Self::Dbus {
            context: DecisionContext::from(ctx),
            target: Cow::Borrowed(target),
        }
    }

    pub fn secret(ctx: &'a ResolvedRequestContext, request: &'a SecretRequest) -> Self {
        Self::Secret {
            context: DecisionContext::from(ctx),
            request: Cow::Borrowed(request),
        }
    }

    /// This key owning everything it holds.
    pub fn into_owned(self) -> VerdictKey<'static> {
        match self {
            Self::Network {
                context,
                host,
                port,
            } => VerdictKey::Network {
                context: context.into_owned(),
                host: Cow::Owned(host.into_owned()),
                port,
            },
            Self::Filesystem {
                context,
                path,
                access,
            } => VerdictKey::Filesystem {
                context: context.into_owned(),
                path: Cow::Owned(path.into_owned()),
                access,
            },
            Self::Resource {
                context,
                kind,
                path,
                access,
            } => VerdictKey::Resource {
                context: context.into_owned(),
                kind,
                path: Cow::Owned(path.into_owned()),
                access,
            },
            Self::Dbus { context, target } => VerdictKey::Dbus {
                context: context.into_owned(),
                target: Cow::Owned(target.into_owned()),
            },
            Self::Secret { context, request } => VerdictKey::Secret {
                context: context.into_owned(),
                request: Cow::Owned(request.into_owned()),
            },
            Self::Http(key) => VerdictKey::Http(key.into_owned()),
        }
    }
}

/// One capability's per-session allow and deny sets, borrowed from
/// [`SessionState`]. The only way to write them keeps the deny-wins
/// invariant: an approve clears the matching deny key and vice versa. The
/// only way to read them answers deny before allow.
pub struct SessionBuckets<'a, K> {
    allow: &'a mut HashMap<String, HashSet<K>>,
    deny: &'a mut HashMap<String, HashSet<K>>,
}

impl<K: Clone + Eq + std::hash::Hash> SessionBuckets<'_, K> {
    /// Insert `key` for `session_id` under `action`, clearing the matching
    /// key from the opposite bucket. Approve wins by removing deny; deny
    /// wins by removing allow.
    pub fn apply(self, action: DecisionAction, session_id: &str, key: &K) {
        let (add, clear) = match action {
            DecisionAction::Approve => (self.allow, self.deny),
            DecisionAction::Deny => (self.deny, self.allow),
        };
        if let Some(bucket) = add.get_mut(session_id) {
            bucket.insert(key.clone());
        } else {
            let mut bucket = HashSet::new();
            bucket.insert(key.clone());
            add.insert(session_id.to_owned(), bucket);
        }
        if let Some(bucket) = clear.get_mut(session_id) {
            bucket.remove(key);
        }
    }

    /// Retain only entries in the opposite bucket of `action` for `session_id`
    /// that satisfy `keep`.
    pub fn retain_opposite(
        self,
        action: DecisionAction,
        session_id: &str,
        mut keep: impl FnMut(&K) -> bool,
    ) {
        let opposite = match action {
            DecisionAction::Approve => self.deny,
            DecisionAction::Deny => self.allow,
        };
        if let Some(bucket) = opposite.get_mut(session_id) {
            bucket.retain(|entry| keep(entry));
        }
    }
}

impl<K> SessionBuckets<'_, K> {
    /// The action the Session runtime decisions of `session_ids` record for
    /// one request. A covering deny entry wins over a covering allow entry.
    #[must_use]
    pub fn decision<'a>(
        &self,
        session_ids: &(impl Iterator<Item = &'a str> + Clone),
        denies: impl Fn(&K) -> bool,
        allows: impl Fn(&K) -> bool,
    ) -> Option<DecisionAction> {
        let any = |buckets: &HashMap<String, HashSet<K>>, covers: &dyn Fn(&K) -> bool| {
            session_ids.clone().any(|id| {
                buckets
                    .get(id)
                    .is_some_and(|bucket| bucket.iter().any(covers))
            })
        };
        if any(self.deny, &denies) {
            Some(DecisionAction::Deny)
        } else if any(self.allow, &allows) {
            Some(DecisionAction::Approve)
        } else {
            None
        }
    }
}

/// The single declaration of the per-session decision buckets. Each entry
/// names the accessor on [`SessionState`], the rule key, and the allow and
/// deny fields (the field names are the handoff file's JSON keys).
macro_rules! with_session_buckets {
    ($callback:ident) => {
        $callback! {
            network_buckets: NetworkRuleKey { allow: session_allow, deny: session_deny },
            sudo_buckets: Vec<String> { allow: session_sudo_allow, deny: session_sudo_deny },
            filesystem_buckets: FilesystemRuleKey { allow: session_filesystem_allow, deny: session_filesystem_deny },
            resource_buckets: ResourceRuleKey { allow: session_resource_allow, deny: session_resource_deny },
            dbus_buckets: DbusTarget { allow: session_dbus_allow, deny: session_dbus_deny },
            secret_buckets: SecretTarget { allow: session_secret_allow, deny: session_secret_deny },
            remote_buckets: RemoteSessionRule { allow: session_remote_allow, deny: session_remote_deny },
            http_buckets: HttpScopeKey { allow: http_session_allow, deny: http_session_deny },
        }
    };
}

pub(super) use with_session_buckets;

macro_rules! session_state {
    ($($accessor:ident: $key:ty { allow: $allow:ident, deny: $deny:ident $(,)? }),* $(,)?) => {
        /// The runtime decision buckets: per-session allow/deny sets and the
        /// once-consumed keys, for every capability.
        #[derive(Default)]
        pub struct SessionState {
            $(
                pub(crate) $allow: HashMap<String, HashSet<$key>>,
                pub(crate) $deny: HashMap<String, HashSet<$key>>,
            )*
            pub(crate) once_allow: HashSet<ContextKey<'static, NetworkRuleKey>>,
            pub(crate) http_once_allow: HashSet<HttpPendingKey<'static>>,
            pub(crate) http_once_deny: HashSet<HttpPendingKey<'static>>,
        }

        impl SessionState {
            $(
                pub(crate) const fn $accessor(&mut self) -> SessionBuckets<'_, $key> {
                    SessionBuckets { allow: &mut self.$allow, deny: &mut self.$deny }
                }
            )*

            /// Drop every per-session decision of `session_id`.
            pub(crate) fn forget_session(&mut self, session_id: &str) {
                $(
                    self.$allow.remove(session_id);
                    self.$deny.remove(session_id);
                )*
            }
        }
    };
}

with_session_buckets!(session_state);

/// The pending approval map plus the unified oneshot waiter table.
#[derive(Default)]
pub struct PendingBoard {
    pub(crate) pending: HashMap<Arc<str>, Arc<Pending>>,
    pub(crate) waiters: HashMap<Arc<str>, Vec<PendingWaiter>>,
    /// Freeze holds of pending elevations. An approval releases its hold
    /// before the command runs, and the request releases any hold left.
    pub(crate) elevation_freezes: HashMap<Arc<str>, CgroupFreezeHold>,
    pub(crate) http_waiters: HashMap<ProxyCheckId, PendingHttpId>,
    /// In-flight counts and queue positions per sandbox scope.
    pub(crate) queue: PromptQueue,
    /// Sent whenever a pending is queued, taken off the board or put back.
    pub(crate) changed: watch::Sender<()>,
    /// Pendings that left the board for good and whose UI prompts are not
    /// yet withdrawn. `departures` holds a permit while this is not empty.
    pub(super) departed: Vec<Arc<Pending>>,
    pub(crate) departures: Arc<Notify>,
}

/// The full decision state behind `PolicyStore::inner`.
#[derive(Default)]
pub struct PolicyDecisionState {
    pub(crate) session: SessionState,
    pub(crate) pending: PendingBoard,
    pub(crate) proxy_cancellations: HashMap<ProxyCheckId, ProxyCancellation>,
    /// Clients that registered understanding `pending_withdrawn` pushes.
    pub(crate) withdrawal_clients: HashSet<u64>,
    pub(crate) ui_clients: HashMap<u64, UiClient>,
    /// Contexts of the sessions of connected UI clients.
    pub(crate) ui_context_by_session: HashMap<String, UiSessionContext>,
    /// UI sessions handed over from the previous daemon that no UI has
    /// resumed yet, keyed by session id.
    pub(crate) handed_over_ui_sessions: HashMap<String, HandedOverUiSession>,
    /// Short-lived verdict cache across all cached capability kinds.
    pub(crate) verdict_cache: HashMap<VerdictKey<'static>, VerdictEntry>,
    pub(crate) sandbox_filesystem_static_allow: HashMap<String, Arc<[FilesystemRule]>>,
    pub(crate) deny_inode_caches: Vec<Arc<DenyInodeCache>>,
    pub(crate) proxy_flows: HashMap<NetworkFlowKey, ProxyFlowState>,
    /// The claimed flow of each attribution token.
    pub(crate) flow_by_token: HashMap<AttributionToken, NetworkFlowKey>,
    /// When expired unclaimed flows were last dropped from `proxy_flows`.
    pub(crate) flows_pruned: Option<Instant>,
    pub(crate) proxy_session: Option<ProxySessionState>,
}
