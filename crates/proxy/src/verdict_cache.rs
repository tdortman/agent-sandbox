//! Short-lived cache of allowed HTTP verdicts, retired by policyd's decision
//! generation.
//!
//! Policyd publishes a generation that changes whenever an answer it gave
//! earlier could come out differently. An allowed reply is kept only for the
//! flow and request it answered, and only while the generation known when the
//! check was sent is still the known one. A hit skips the policyd round trip.
//!
//! The generation is known only between a publication and the loss of the
//! subscription; a new subscription counts as a different generation even
//! when policyd publishes the same value, so no change made while the
//! subscription was down can go unseen.
//!
//! The revocation paths that retract an entry are: a published generation
//! change or the loss of the subscription (everything), the release or rebind
//! of its flow (that flow), and the age limit.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use agent_sandbox_core::{
    AttributionToken, HttpRequest, VerdictSource,
    log_pace::{LogPace, STATS_LOG_INTERVAL},
};

use crate::policy::HttpCheck;

/// How long a stored reply may be served.
// shortcut: bounds a change the decision generation misses (a policy file
// policyd no longer tracks), upgrade when every such change is published.
const MAX_AGE: Duration = Duration::from_secs(5);

/// Replies kept for one flow.
const MAX_PER_FLOW: usize = 64;

/// Replies kept in all.
const MAX_ENTRIES: usize = 4096;

/// A generation as one subscription published it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Generation {
    subscription: u64,
    value: u64,
}

struct Entry {
    /// The normalized request of the allow.
    request: Arc<HttpRequest>,
    generation: Generation,
    stored: Instant,
}

#[derive(Default)]
struct State {
    known: Option<Generation>,
    subscriptions: u64,
    flows: HashMap<AttributionToken, HashMap<HttpRequest, Entry>>,
    entries: usize,
    hits: u64,
    misses: u64,
    stores: u64,
}

/// Allowed HTTP replies by flow and request.
pub struct VerdictCache {
    state: Mutex<State>,
    pace: LogPace,
}

impl Default for VerdictCache {
    fn default() -> Self {
        Self {
            state: Mutex::default(),
            pace: LogPace::every(STATS_LOG_INTERVAL),
        }
    }
}

/// Whether an allow from `source` may be stored: it must not depend on policyd
/// state a generation change would not announce.
///
/// `Scope` replies are left out: policyd also answers from its own 30 s
/// verdict cache with the source of the decision that filled it, and that
/// cache survives the revocation of the rule behind it, so a `Scope` reply
/// does not prove a live rule. `Once` allows are consumed by the check that
/// returns them.
const fn storable(source: &VerdictSource) -> bool {
    matches!(
        source,
        VerdictSource::Policy { .. } | VerdictSource::Static | VerdictSource::Infrastructure
    )
}

impl VerdictCache {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The generation known now.
    pub fn known(&self) -> Option<Generation> {
        self.lock().known
    }

    /// The normalized request `request` was allowed as on the flow of
    /// `token`, while the entry is young and stored under the generation
    /// known now.
    pub fn lookup(
        &self,
        token: &AttributionToken,
        request: &HttpRequest,
    ) -> Option<Arc<HttpRequest>> {
        let mut state = self.lock();
        let reply = state.known.and_then(|known| {
            state
                .flows
                .get(token)?
                .get(request)
                .filter(|entry| entry.generation == known && entry.stored.elapsed() < MAX_AGE)
                .map(|entry| Arc::clone(&entry.request))
        });
        if reply.is_some() {
            state.hits += 1;
        } else {
            state.misses += 1;
        }

        let State {
            hits,
            misses,
            stores,
            entries,
            ..
        } = *state;
        drop(state);

        if self.pace.due() {
            tracing::info!(hits, misses, stores, entries, "HTTP verdict cache");
        }

        reply
    }

    /// Keep the allow `check` gave for `request` when it may be stored and the
    /// generation known before the check was sent (`before`) is still the
    /// known one.
    pub fn store(
        &self,
        token: AttributionToken,
        request: HttpRequest,
        source: &VerdictSource,
        check: &HttpCheck,
        before: Option<Generation>,
    ) {
        let mut state = self.lock();

        let Some(known) = before.filter(|before| state.known == Some(*before)) else {
            return;
        };

        let Some(normalized) = check
            .request
            .as_ref()
            .filter(|_| check.allowed && storable(source))
        else {
            return;
        };

        if state.entries >= MAX_ENTRIES {
            state.sweep();
        }

        let flow_entries = state.flows.get(&token).map_or(0, HashMap::len);

        if state.entries >= MAX_ENTRIES || flow_entries >= MAX_PER_FLOW {
            return;
        }

        let replaced = state
            .flows
            .entry(token)
            .or_default()
            .insert(request, Entry {
                request: Arc::clone(normalized),
                generation: known,
                stored: Instant::now(),
            });

        state.stores += 1;

        if replaced.is_none() {
            state.entries += 1;
        }
    }

    /// Policyd published `value` on the current subscription.
    pub fn publish(&self, value: u64) {
        let mut state = self.lock();
        let generation = Generation {
            subscription: state.subscriptions,
            value,
        };

        if state.known != Some(generation) {
            state.clear();
            state.known = Some(generation);
        }
    }

    /// The subscription ended: nothing is known until the next publication,
    /// which counts as a new generation.
    pub fn lose(&self) {
        let mut state = self.lock();

        state.clear();
        state.known = None;
        state.subscriptions += 1;
    }

    /// The flow of `token` was released, rebound or lost its claim.
    pub fn forget_flow(&self, token: &AttributionToken) {
        let mut state = self.lock();

        if let Some(flow) = state.flows.remove(token) {
            state.entries -= flow.len();
        }
    }
}

impl State {
    fn clear(&mut self) {
        self.flows.clear();
        self.entries = 0;
    }

    /// Drop the entries too old to serve.
    fn sweep(&mut self) {
        self.flows.retain(|_, flow| {
            flow.retain(|_, entry| entry.stored.elapsed() < MAX_AGE);
            !flow.is_empty()
        });
        self.entries = self.flows.values().map(HashMap::len).sum();
    }
}
