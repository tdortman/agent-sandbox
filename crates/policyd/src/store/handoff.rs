//! State a stopping policyd hands to the daemon that replaces it.
//!
//! On `SIGTERM` the daemon writes the trusted proxy's session and flows and
//! every connected policy UI's session with its session-scope decisions to a
//! root-only file. The next daemon reads and deletes the file at startup. The
//! proxy resumes its session with `ResumeProxySession` and keeps its claimed
//! connections; a reconnecting UI that presents its previous session id keeps
//! its session decisions. A daemon that dies without `SIGTERM` writes nothing
//! and its successor starts empty. Pending prompts are not handed over: their
//! clients retry against the new daemon. `restart.rs` restores this file
//! together with the state a crash preserves.

use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    fs,
    hash::Hash,
    io,
    path::Path,
    sync::Arc,
    time::Instant,
};

use agent_sandbox_core::{
    AttributionToken, DbusTarget, FilesystemRuleKey, FlowRegistration, NetworkRuleKey,
    ProxyConnectionId, ProxySessionToken, ResourceRuleKey, SecretTarget,
};
use serde::{Deserialize, Serialize};
use tokio::sync::MutexGuard;
use tracing::{info, warn};

use super::{
    remote::RemoteSessionRule,
    restart::write_atomic,
    state::{PolicyDecisionState, SessionState, with_session_buckets},
    types::{
        FlowClaim, HandedOverUiSession, HttpScopeKey, PolicyStore, ProxyFlowState,
        ProxySessionState, UiSessionContext,
    },
};

/// Handoff file contents. Written from borrows of the decision state and read
/// back as owned values.
#[derive(Default, Serialize, Deserialize)]
struct Handoff<'a> {
    #[serde(default)]
    proxy: Option<ProxyHandoff<'a>>,

    #[serde(default)]
    ui_sessions: Vec<UiSessionHandoff<'a>>,
}

/// The proxy's session token and the flows registered or claimed under it.
#[derive(Serialize, Deserialize)]
struct ProxyHandoff<'a> {
    token: Cow<'a, ProxySessionToken>,
    flows: Vec<FlowHandoff<'a>>,
}

/// One registered flow. Its request context is derived again from the
/// registration, as on registration.
#[derive(Serialize, Deserialize)]
struct FlowHandoff<'a> {
    registration: Cow<'a, FlowRegistration>,
    owner_fd_hint: Option<u32>,
    attribution_token: Option<Cow<'a, AttributionToken>>,
    connection_id: Option<ProxyConnectionId>,
}

/// One UI session: the context it registered with and its decisions.
#[derive(Serialize, Deserialize)]
struct UiSessionHandoff<'a> {
    id: Cow<'a, str>,
    cwd: Option<Cow<'a, Path>>,
    home: Option<Cow<'a, Path>>,
    project_root: Option<Cow<'a, Path>>,
    sandbox_session_id: Option<Cow<'a, str>>,
    owner_uid: Option<u32>,
    decisions: SessionDecisions<'a>,
}

/// Declares [`SessionDecisions`] from the bucket list of
/// [`with_session_buckets`]: one list per allow and deny bucket, named after
/// the [`SessionState`] field, which is the file's JSON key.
macro_rules! session_decisions {
    ($($accessor:ident: $key:ty { allow: $allow:ident, deny: $deny:ident $(,)? }),* $(,)?) => {
        /// One session's entries in every per-session decision bucket.
        #[derive(Default, Serialize, Deserialize)]
        struct SessionDecisions<'a> {
            $(
                #[serde(default)]
                $allow: Vec<Cow<'a, $key>>,
                #[serde(default)]
                $deny: Vec<Cow<'a, $key>>,
            )*
        }

        impl<'a> SessionDecisions<'a> {
            fn of(state: &'a SessionState, session_id: &str) -> Self {
                Self {
                    $(
                        $allow: bucket_entries(&state.$allow, session_id),
                        $deny: bucket_entries(&state.$deny, session_id),
                    )*
                }
            }

            fn restore(self, state: &mut SessionState, session_id: &str) {
                $(
                    restore_bucket(&mut state.$allow, session_id, self.$allow);
                    restore_bucket(&mut state.$deny, session_id, self.$deny);
                )*
            }
        }
    };
}

with_session_buckets!(session_decisions);

fn bucket_entries<'a, K: Clone>(
    bucket: &'a HashMap<String, HashSet<K>>,
    session_id: &str,
) -> Vec<Cow<'a, K>> {
    bucket
        .get(session_id)
        .map_or_default(|keys| keys.iter().map(Cow::Borrowed).collect())
}

fn restore_bucket<K: Clone + Eq + Hash>(
    bucket: &mut HashMap<String, HashSet<K>>,
    session_id: &str,
    keys: Vec<Cow<'_, K>>,
) {
    if !keys.is_empty() {
        bucket.insert(
            session_id.to_owned(),
            keys.into_iter().map(Cow::into_owned).collect(),
        );
    }
}

impl PolicyStore {
    /// Write the handoff for the next daemon to the path [`Self::restore`]
    /// was configured with.
    ///
    /// Returns the decision state lock still held: no request may change the
    /// state after the snapshot, so the caller exits without releasing it.
    ///
    /// # Errors
    ///
    /// Returns the I/O error when restart state is not configured or the file
    /// cannot be written.
    pub async fn write_handoff(&self) -> io::Result<MutexGuard<'_, PolicyDecisionState>> {
        // The lock comes first: it is the only wait a stopping daemon may hit,
        // so the caller can bound the whole handoff with one timeout.
        let inner = self.inner.lock().await;
        let path = self.handoff_path()?;

        let proxy = inner.proxy_session.as_ref().map(|session| ProxyHandoff {
            token: Cow::Borrowed(&session.token),
            flows: inner
                .proxy_flows
                .values()
                .map(|flow| FlowHandoff {
                    registration: Cow::Borrowed(&flow.registration),
                    owner_fd_hint: flow.owner_fd_hint,
                    attribution_token: flow.claim.as_ref().map(|claim| Cow::Borrowed(&claim.token)),
                    connection_id: flow.claim.as_ref().map(|claim| claim.connection_id),
                })
                .collect(),
        });

        let ui_sessions = inner
            .ui_clients
            .values()
            .filter_map(|client| {
                let ctx = inner.ui_context_by_session.get(&client.session_id)?;
                Some(UiSessionHandoff {
                    id: Cow::Borrowed(&client.session_id),
                    cwd: ctx.cwd.as_deref().map(Cow::Borrowed),
                    home: ctx.home.as_deref().map(Cow::Borrowed),
                    project_root: ctx.project_root.as_deref().map(Cow::Borrowed),
                    sandbox_session_id: ctx.sandbox_session_id.as_deref().map(Cow::Borrowed),
                    owner_uid: ctx.owner_uid,
                    decisions: SessionDecisions::of(&inner.session, &client.session_id),
                })
            })
            .collect();

        let handoff =
            serde_json::to_vec(&Handoff { proxy, ui_sessions }).map_err(io::Error::other)?;

        write_atomic(&path, &handoff)?;
        Ok(inner)
    }

    // The file is trusted because it lives in a root-owned directory and is
    // written only by root; sandboxes cannot modify it.
    pub(super) fn restore_handoff_from(&mut self, path: &Path) {
        let Some(handoff) = take_handoff(path) else {
            return;
        };

        let mut restored_flows: Vec<ProxyFlowState> = Vec::new();
        let proxy_session = handoff.proxy.map(|proxy| {
            let now = Instant::now();
            restored_flows = proxy
                .flows
                .into_iter()
                .map(|flow| self.restore_flow(flow, now))
                .collect();

            ProxySessionState {
                token: proxy.token.into_owned(),
                connection_id: None,
            }
        });

        let inner = self.inner.get_mut();
        let ui_sessions = handoff.ui_sessions.len();
        let flows = restored_flows.len();

        if let Some(session) = proxy_session {
            inner.proxy_session = Some(session);
            inner.proxy_flows.extend(
                restored_flows
                    .into_iter()
                    .map(|flow| (*flow.registration.flow(), flow)),
            );
            for (key, flow) in &inner.proxy_flows {
                if let Some(claim) = &flow.claim {
                    inner.flow_by_token.insert(claim.token, *key);
                }
            }
        }

        for session in handoff.ui_sessions {
            let id = session.id.into_owned();
            session.decisions.restore(&mut inner.session, &id);
            inner
                .handed_over_ui_sessions
                .insert(id, HandedOverUiSession {
                    handed_over_at: Instant::now(),
                    context: UiSessionContext {
                        cwd: session.cwd.map(Cow::into_owned),
                        home: session.home.map(Cow::into_owned),
                        project_root: session.project_root.map(Cow::into_owned),
                        sandbox_session_id: session.sandbox_session_id.map(Cow::into_owned),
                        owner_uid: session.owner_uid,
                        client_id: 0,
                    },
                });
        }

        info!(
            ui_sessions,
            flows,
            proxy = inner.proxy_session.is_some(),
            "took over state from the previous policyd"
        );
    }

    /// The flow state `flow` describes. A claim is its token together with its
    /// connection; an entry naming only one of them restores unclaimed.
    fn restore_flow(&self, flow: FlowHandoff<'_>, now: Instant) -> ProxyFlowState {
        let registration = flow.registration.into_owned();
        let claim = flow
            .attribution_token
            .zip(flow.connection_id)
            .map(|(token, connection_id)| FlowClaim {
                token: token.into_owned(),
                connection_id,
            });

        ProxyFlowState {
            owner_fd_hint: flow.owner_fd_hint,
            context: Arc::new(self.flow_context(&registration)),
            registration: Arc::new(registration),
            claim,
            last_check: now,
        }
    }
}

/// Read and delete the handoff, so a later start cannot apply it twice.
fn take_handoff(path: &Path) -> Option<Handoff<'static>> {
    let content = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
        Err(error) => {
            warn!(%error, path = %path.display(), "ignoring unreadable policyd handoff");
            return None;
        }
    };

    if let Err(error) = fs::remove_file(path) {
        warn!(%error, path = %path.display(), "cannot remove policyd handoff; ignoring it");
        return None;
    }

    serde_json::from_str(&content)
        .inspect_err(|error| {
            warn!(%error, path = %path.display(), "ignoring corrupt policyd handoff");
        })
        .ok()
}
