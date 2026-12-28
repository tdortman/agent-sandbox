//! Policy store: UI routing, session management, and push notifications.

use std::{
    borrow::Cow,
    collections::HashMap,
    path::Path,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use agent_sandbox_core::{RequestContext, ResolvedRequestContext, UiPush};
use tokio::{io::AsyncWriteExt, sync::Mutex};
use uuid::Uuid;

use super::{
    lock_unpoisoned,
    state::PolicyDecisionState,
    types::{
        CLIENT_ID, ConnectionBucket, HANDED_OVER_UI_SESSION_TTL, Pending, PendingKind,
        PendingRequest, PolicyStore, RuleAsk, UiClient, UiClientHandle, UiSessionContext,
    },
};

const UI_SPAWN_WAIT: Duration = Duration::from_secs(3);

/// Route used to match a request to the UI client that owns it, borrowed from
/// the facts it routes by.
#[derive(Clone, Copy)]
struct UiRoute<'a> {
    cwd: Option<&'a Path>,
    project_root: Option<&'a Path>,
    sandbox_session_id: Option<&'a str>,
}

impl<'a> From<&'a ResolvedRequestContext> for UiRoute<'a> {
    fn from(ctx: &'a ResolvedRequestContext) -> Self {
        Self {
            cwd: ctx.paths.cwd(),
            project_root: ctx.paths.project_root(),
            sandbox_session_id: ctx.sandbox_session_id.as_deref(),
        }
    }
}

impl<'a> From<&'a Pending> for UiRoute<'a> {
    fn from(pending: &'a Pending) -> Self {
        Self {
            cwd: pending.cwd(),
            project_root: pending.project_root(),
            sandbox_session_id: pending.sandbox_session_id(),
        }
    }
}

impl UiRoute<'_> {
    fn matches(self, ui: &UiSessionContext) -> bool {
        if let Some(route_session) = self.sandbox_session_id {
            return ui.sandbox_session_id.as_deref() == Some(route_session);
        }
        matches!((ui.project_root.as_deref(), self.project_root), (Some(a), Some(b)) if a == b)
            || matches!((ui.cwd.as_deref(), self.cwd), (Some(a), Some(b)) if a == b)
    }
}

struct UiNotificationTarget {
    id: u64,
    writer: Arc<Mutex<super::types::BufferedWriter>>,
    withdrawals: bool,
}

/// Tell the UI clients a pending was prompted on that it left the board.
pub async fn run_withdrawal_pump(store: Arc<PolicyStore>) {
    let departures = Arc::clone(&store.inner.lock().await.pending.departures);
    loop {
        departures.notified().await;
        let departed = std::mem::take(&mut store.inner.lock().await.pending.departed);
        for pending in departed {
            let route = UiRoute::from(&*pending);
            let mut targets = store.ui_notification_targets_for(route).await;
            targets.retain(|target| target.withdrawals);
            if targets.is_empty() {
                continue;
            }
            if targets.len() == 1 {
                let store = Arc::clone(&store);
                let target = targets.remove(0);
                let id = pending.id().to_owned();
                tokio::spawn(async move {
                    let withdrawn = UiPush::PendingWithdrawn {
                        id: Cow::Borrowed(&id),
                    };
                    store.send_push(&withdrawn, &[target]).await;
                });
            } else {
                let withdrawn = UiPush::PendingWithdrawn {
                    id: Cow::Borrowed(pending.id()),
                };
                let Some(line) = encode_push(&withdrawn) else {
                    continue;
                };
                let line: Arc<str> = line.into();
                for target in targets {
                    let store = Arc::clone(&store);
                    let line = Arc::clone(&line);
                    tokio::spawn(async move {
                        store.send_line(&line, &[target]).await;
                    });
                }
            }
        }
    }
}

/// The wire line of `payload`, which is that of the untagged
/// [`agent_sandbox_core::RpcMessage::UiPush`].
fn encode_push(payload: &UiPush<'_>) -> Option<String> {
    serde_json::to_string(payload)
        .map(|mut line| {
            line.push('\n');
            line
        })
        .map_err(|error| tracing::error!(%error, "failed to serialize policyd UI push"))
        .ok()
}

/// Whether `client`'s session is one `route` leads to.
fn routes_to(inner: &PolicyDecisionState, client: &UiClient, route: UiRoute<'_>) -> bool {
    inner
        .ui_context_by_session
        .get(&client.session_id)
        .is_some_and(|ui| route.matches(ui))
}

impl PolicyStore {
    /// The UI sessions whose session-scope decisions apply to `ctx`, borrowed
    /// from the connected clients.
    pub(super) fn deciding_ui_session_ids<'a>(
        ui_clients: &'a HashMap<u64, UiClient>,
        ui_contexts: &'a HashMap<String, UiSessionContext>,
        ctx: &'a ResolvedRequestContext,
    ) -> impl Iterator<Item = &'a str> + Clone {
        let route = UiRoute::from(ctx);
        let require_unscoped = ctx.sandbox_session_id.is_none();
        ui_clients
            .values()
            .filter(move |client| {
                ui_contexts.get(&client.session_id).is_some_and(|ui| {
                    route.matches(ui) && (!require_unscoped || ui.sandbox_session_id.is_none())
                })
            })
            .map(|client| client.session_id.as_str())
    }

    pub(crate) async fn has_ui_for_context(&self, ctx: &ResolvedRequestContext) -> bool {
        self.has_ui_for_route(UiRoute::from(ctx)).await
    }

    async fn has_ui_for_route(&self, route: UiRoute<'_>) -> bool {
        let inner = self.inner.lock().await;
        inner
            .ui_clients
            .values()
            .any(|client| routes_to(&inner, client, route))
    }

    async fn ui_notification_targets_for(&self, route: UiRoute<'_>) -> Vec<UiNotificationTarget> {
        let inner = self.inner.lock().await;
        let mut targets: Vec<_> = inner
            .ui_clients
            .iter()
            .filter(|(_, client)| routes_to(&inner, client, route))
            .map(|(id, c)| UiNotificationTarget {
                id: *id,
                writer: c.writer.clone(),
                withdrawals: inner.withdrawal_clients.contains(id),
            })
            .collect();
        targets.sort_unstable_by_key(|t| t.id);
        drop(inner);
        targets
    }

    /// Bind a UI client to a session and return the session id.
    pub(crate) async fn start_ui_session(
        &self,
        handle: &UiClientHandle,
        peer: crate::server::ClientPeer,
        mut ctx: UiSessionContext,
        resume: Option<&str>,
        withdrawals: bool,
    ) -> String {
        let mut inner = self.inner.lock().await;
        ctx.client_id = handle.id;
        if ctx.owner_uid.is_none() && peer.uid > 0 {
            ctx.owner_uid = Some(peer.uid);
        }
        Self::prune_handed_over_ui_sessions(&mut inner);
        let resumable = resume.filter(|id| {
            inner.handed_over_ui_sessions.get(*id).is_some_and(|h| {
                h.context.owner_uid == ctx.owner_uid
                    && h.context.sandbox_session_id == ctx.sandbox_session_id
            })
        });
        let session_id = if let Some(id) = resumable {
            inner.handed_over_ui_sessions.remove(id);
            id.to_owned()
        } else {
            Uuid::now_v7().simple().to_string()
        };
        inner.ui_clients.insert(handle.id, UiClient {
            session_id: session_id.clone(),
            writer: handle.writer.clone(),
        });
        if withdrawals {
            inner.withdrawal_clients.insert(handle.id);
        }
        inner.ui_context_by_session.insert(session_id.clone(), ctx);
        drop(inner);
        self.decision_generation.bump();
        self.ui_registered.send_replace(());
        session_id
    }

    /// End a policy UI session for the given client and re-route orphaned
    /// pendings.
    pub async fn end_ui_session(&self, client_id: u64) {
        let removed = Self::remove_ui_client_locked(&mut *self.inner.lock().await, client_id);
        if removed {
            self.decision_generation.bump();
            self.reroute_orphaned_pending().await;
        }
    }

    /// Try to reserve a connection slot in `bucket`.
    pub fn try_acquire_connection(&self, bucket: &ConnectionBucket) -> bool {
        if *bucket == ConnectionBucket::Exempt {
            return true;
        }
        let mut connections = lock_unpoisoned(&self.connections);
        match connections.get_mut(bucket) {
            Some(count) if *count >= bucket.limit() => return false,
            Some(count) => *count += 1,
            None => {
                connections.insert(bucket.clone(), 1);
            }
        }
        drop(connections);
        true
    }

    /// Release a previously reserved connection slot in `bucket`.
    pub fn release_connection(&self, bucket: &ConnectionBucket) {
        let mut connections = lock_unpoisoned(&self.connections);
        if let Some(count) = connections.get_mut(bucket) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                connections.remove(bucket);
            }
        }
    }

    fn prune_handed_over_ui_sessions(inner: &mut PolicyDecisionState) {
        let now = Instant::now();
        let session = &mut inner.session;
        inner.handed_over_ui_sessions.retain(|id, handed| {
            let live = now.duration_since(handed.handed_over_at) < HANDED_OVER_UI_SESSION_TTL;
            if !live {
                session.forget_session(id);
            }
            live
        });
    }

    fn remove_ui_client_locked(inner: &mut PolicyDecisionState, client_id: u64) -> bool {
        inner.withdrawal_clients.remove(&client_id);
        inner.ui_clients.remove(&client_id).is_some_and(|client| {
            inner.session.forget_session(&client.session_id);
            inner.ui_context_by_session.remove(&client.session_id);
            Self::prune_handed_over_ui_sessions(inner);
            true
        })
    }

    /// Re-notify pending requests that lost their UI, and spawn a UI when
    /// needed.
    pub(crate) async fn reroute_orphaned_pending(&self) {
        let prompts = self.pending_prompts().await;
        let deadline = tokio::time::Instant::now() + UI_SPAWN_WAIT;
        let mut flush_observed = false;
        for pending in prompts {
            let route = UiRoute::from(&*pending);
            if flush_observed && self.has_ui_for_route(route).await {
                continue;
            }
            self.maybe_spawn_ui(
                || self.has_ui_for_route(route),
                None,
                pending.home(),
                route.cwd,
                route.project_root,
                route.sandbox_session_id,
            )
            .await;
            if self.args.ui_spawn_cmd.is_some() && self.wait_for_ui_for_route(route, deadline).await
            {
                flush_observed = true;
                continue;
            }
            self.notify_ui(route, Self::ui_push(&pending)).await;
        }
    }

    /// The pendings on the board, to be prompted outside the state lock.
    async fn pending_prompts(&self) -> Vec<Arc<Pending>> {
        self.inner
            .lock()
            .await
            .pending
            .pending
            .values()
            .map(Arc::clone)
            .collect()
    }

    async fn wait_for_ui_for_route(
        &self,
        route: UiRoute<'_>,
        deadline: tokio::time::Instant,
    ) -> bool {
        let mut ui_registered = self.ui_registered.subscribe();
        loop {
            if self.has_ui_for_route(route).await {
                return true;
            }
            if tokio::time::timeout_at(deadline, ui_registered.changed())
                .await
                .is_err()
            {
                return false;
            }
        }
    }

    /// The UI push that prompts for a pending, borrowed from it.
    pub(super) fn ui_push(pending: &Pending) -> UiPush<'_> {
        let id = || Cow::Borrowed(pending.id.as_ref());
        let cwd = || pending.cwd().map(Cow::Borrowed);
        let home = || pending.home().map(Cow::Borrowed);
        let project_root = || pending.project_root().map(Cow::Borrowed);
        let sandbox_session_id = || pending.sandbox_session_id().map(Cow::Borrowed);
        let package = || pending.package().map(Cow::Borrowed);
        let (ctx, ask) = match &pending.request {
            PendingRequest::Http(http) => {
                return UiPush::HttpRequest {
                    id: http.pending_id,
                    request: Cow::Borrowed(&http.request),
                    cwd: cwd(),
                    home: home(),
                    project_root: project_root(),
                    sandbox_session_id: sandbox_session_id(),
                    package: package(),
                };
            }
            PendingRequest::Elevation { argv, .. } => {
                return UiPush::ElevationRequest {
                    id: id(),
                    argv: Some(Cow::Borrowed(argv)),
                    cwd: cwd(),
                    home: home(),
                    project_root: project_root(),
                    package: package(),
                };
            }
            PendingRequest::ProjectFile { file, .. } => {
                return UiPush::ProjectPolicyRequest {
                    id: id(),
                    path: Cow::Borrowed(&file.path),
                    listing: Cow::Borrowed(&file.listing),
                    cwd: cwd(),
                    home: home(),
                    project_root: project_root(),
                    sandbox_session_id: sandbox_session_id(),
                    package: package(),
                };
            }
            PendingRequest::Rule { ctx, ask } => (ctx, ask),
        };
        let kind = match ask {
            RuleAsk::Network(net) => {
                return UiPush::NetworkRequest {
                    id: id(),
                    host: Some(Cow::Borrowed(&net.host)),
                    port: Some(net.port),
                    scheme: Some(Cow::Borrowed(&net.scheme)),
                    url: Some(Cow::Borrowed(&net.url)),
                    aliases: Cow::Borrowed(&net.aliases),
                    cwd: cwd(),
                    home: home(),
                    project_root: project_root(),
                    package: package(),
                };
            }
            RuleAsk::Capability(kind) => kind,
        };
        match kind {
            PendingKind::Filesystem { path, access } => UiPush::FilesystemRequest {
                id: id(),
                path: Cow::Borrowed(path),
                access: *access,
                cwd: cwd(),
                home: home(),
                project_root: project_root(),
                package: package(),
            },
            PendingKind::Resource { kind, path, access } => UiPush::ResourceRequest {
                id: id(),
                kind: *kind,
                path: Cow::Borrowed(path),
                access: *access,
                cwd: cwd(),
                home: home(),
                project_root: project_root(),
                package: package(),
            },
            PendingKind::Dbus { target } => UiPush::DbusRequest {
                id: id(),
                target: Cow::Borrowed(target),
                cwd: cwd(),
                home: home(),
                project_root: project_root(),
                sandbox_session_id: sandbox_session_id(),
                package: package(),
            },
            PendingKind::Remote { key } => UiPush::RemoteRequest {
                id: id(),
                request: Cow::Borrowed(&key.request),
                entries: Cow::Borrowed(&key.entries),
                ctx: RequestContext::from(&**ctx),
                package: package(),
            },
            PendingKind::Secret { request } => UiPush::SecretRequest {
                id: id(),
                request: Cow::Borrowed(request),
                cwd: cwd(),
                home: home(),
                project_root: project_root(),
                sandbox_session_id: sandbox_session_id(),
                package: package(),
            },
        }
    }

    /// Create a new UI client handle backed by `writer`, assigning it a fresh
    /// client id.
    pub(crate) fn new_client_handle(
        writer: Arc<Mutex<super::types::BufferedWriter>>,
    ) -> UiClientHandle {
        UiClientHandle {
            id: CLIENT_ID.fetch_add(1, Ordering::Relaxed),
            writer,
        }
    }

    async fn notify_ui(&self, route: UiRoute<'_>, payload: UiPush<'_>) -> bool {
        let targets = self.ui_notification_targets_for(route).await;
        if targets.is_empty() {
            tracing::warn!(
                kind = ?payload,
                "policy push has no matching policy UI; rerouting pending request"
            );
            return false;
        }
        self.send_push(&payload, &targets).await
    }

    async fn send_push(&self, payload: &UiPush<'_>, targets: &[UiNotificationTarget]) -> bool {
        for target in targets {
            let mut w = target.writer.lock().await;
            let buf_writer = &mut *w;
            buf_writer.buf.clear();
            if let Err(error) = serde_json::to_writer(&mut buf_writer.buf, payload) {
                tracing::error!(%error, "failed to serialize policyd UI push");
                return false;
            }
            buf_writer.buf.push(b'\n');
            let sent = buf_writer.half.write_all(&buf_writer.buf).await;
            if buf_writer.buf.capacity() > 64 * 1024 {
                buf_writer.buf.shrink_to(64 * 1024);
            }
            if sent.is_ok() {
                return true;
            }
            drop(w);
            Self::remove_ui_client_locked(&mut *self.inner.lock().await, target.id);
        }
        false
    }

    pub(crate) async fn notify_general_ui(
        &self,
        ctx: &ResolvedRequestContext,
        payload: UiPush<'_>,
    ) {
        if !self.notify_ui(UiRoute::from(ctx), payload).await {
            self.reroute_orphaned_pending().await;
        }
    }

    async fn send_line(&self, line: &str, targets: &[UiNotificationTarget]) -> bool {
        for target in targets {
            let mut w = target.writer.lock().await;
            if w.half.write_all(line.as_bytes()).await.is_ok() {
                return true;
            }
            drop(w);
            Self::remove_ui_client_locked(&mut *self.inner.lock().await, target.id);
        }
        false
    }

    /// Push `pending` to its UI again, after a decision on it did not apply.
    pub(super) async fn reprompt(&self, pending: &Pending) {
        self.notify_ui(UiRoute::from(pending), Self::ui_push(pending))
            .await;
    }

    /// Push every pending request to its matching policy UI again.
    pub async fn flush_pending_to_ui(&self) {
        for pending in self.pending_prompts().await {
            let route = UiRoute::from(&*pending);
            if !self.notify_ui(route, Self::ui_push(&pending)).await {
                self.reroute_orphaned_pending().await;
            }
        }
    }
}
