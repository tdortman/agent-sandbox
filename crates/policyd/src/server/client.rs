//! Per-connection read loop and reply framing.

use std::{sync::Arc, time::Duration};

use agent_sandbox_core::{
    AttributionToken, HttpRequest, ProxyReply, ProxyRequestId, ResolvedRequestContext, RpcReply,
    RpcRequest, parse_rpc_envelope,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixStream, unix::OwnedReadHalf},
    sync::{Mutex, oneshot, watch},
    time,
};

use super::dispatch::SocketRole;
use crate::{
    error::PolicydError,
    server::ClientPeer,
    store::{
        BufferedWriter, ConnectionBucket, FastHttpCheck, FastNetworkCheck, MAX_RPC_LINE_BYTES,
        NetworkCheck, PolicyStore, ProxyCheckId, UiClientHandle,
    },
};

/// How often a heartbeat line is written while policyd is still working on a
/// request whose client opted in. Clients bound their silence tolerance by
/// far more than this.
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);

/// How long one heartbeat write may take before the client is treated as no
/// longer reading.
const HEARTBEAT_WRITE_LIMIT: Duration = Duration::from_secs(2);

/// Capacity a connection keeps for its next request line, so one long line
/// does not stay allocated for as long as the connection lives.
const RETAINED_LINE_CAPACITY: usize = 8 * 1024;

/// A proxy check that missed the inline fast path and needs a spawned task
/// for interactive approval.
enum DeferredProxyCheck {
    Http {
        id: ProxyCheckId,
        attribution_token: AttributionToken,
        request: HttpRequest,
        ctx: Arc<ResolvedRequestContext>,
        cancel_rx: oneshot::Receiver<()>,
    },
    Network {
        id: ProxyCheckId,
        flow: NetworkCheck,
        cancel_rx: oneshot::Receiver<()>,
        aliases: Vec<String>,
    },
}

impl DeferredProxyCheck {
    const fn id(&self) -> ProxyCheckId {
        match self {
            Self::Http { id, .. } | Self::Network { id, .. } => *id,
        }
    }
}

pub async fn handle_client(
    store: Arc<PolicyStore>,
    stream: UnixStream,
    mut role: SocketRole,
) -> std::io::Result<()> {
    let peer = ClientPeer::from_stream(&stream);
    let bucket = ConnectionBucket::for_peer(peer.pid, peer.uid, role == SocketRole::Sandbox);

    if !store.try_acquire_connection(&bucket) {
        let (_reader, writer) = stream.into_split();
        reply(
            &Mutex::new(BufferedWriter::new(writer)),
            &PolicydError::TooManyConnections.into(),
        )
        .await;
        return Ok(());
    }

    let (reader, writer) = stream.into_split();
    let client = PolicyStore::new_client_handle(Arc::new(Mutex::new(BufferedWriter::new(writer))));
    let mut reader = BufReader::new(reader);
    let mut read_error = None;
    let mut active_checks: Option<Arc<Mutex<Vec<ProxyCheckId>>>> = None;
    let mut proxy_session_owner = false;
    let mut line_buffer = Vec::new();

    loop {
        let read = read_line_limited(&mut reader, &mut line_buffer, MAX_RPC_LINE_BYTES).await;
        let line = match read {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(err) if err.kind() == std::io::ErrorKind::FileTooLarge => {
                // The rest of the line would read as further requests, so the
                // connection ends here.
                reply(&client.writer, &PolicydError::RpcLineTooLarge.into()).await;
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::InvalidData => {
                reply(&client.writer, &PolicydError::InvalidJson.into()).await;
                continue;
            }
            Err(err) => {
                read_error = Some(err);
                break;
            }
        };

        if role == SocketRole::Proxy
            && (proxy_session_owner
                || match &active_checks {
                    Some(active) => !active.lock().await.is_empty(),
                    None => false,
                })
        {
            break;
        }

        if line.is_empty() {
            continue;
        }

        let Ok(envelope) = parse_rpc_envelope(line) else {
            reply(&client.writer, &PolicydError::InvalidJson.into()).await;
            continue;
        };

        let heartbeat = envelope.heartbeat.then_some(HEARTBEAT_INTERVAL);
        let req = envelope.request;

        if role == SocketRole::Proxy {
            let deferred = match req {
                RpcRequest::CheckHttp {
                    proxy_session,
                    request_id,
                    attribution_token,
                    request,
                } => {
                    match store
                        .try_fast_check_http(proxy_session, request_id, attribution_token, &request)
                        .await
                    {
                        Ok(FastHttpCheck::Resolved(res)) => {
                            let resp = RpcReply::Proxy(ProxyReply::from_reply(
                                request_id,
                                RpcReply::HttpCheck(res),
                            ));
                            reply(&client.writer, &resp).await;
                            continue;
                        }
                        Err(err) => {
                            let resp =
                                RpcReply::Proxy(ProxyReply::from_reply(request_id, err.into()));
                            reply(&client.writer, &resp).await;
                            continue;
                        }
                        Ok(FastHttpCheck::NeedsPrompt {
                            ctx,
                            cancel_rx,
                            request,
                        }) => Some(DeferredProxyCheck::Http {
                            id: ProxyCheckId {
                                session: proxy_session,
                                request: request_id,
                            },
                            attribution_token,
                            request,
                            ctx,
                            cancel_rx,
                        }),
                    }
                }
                RpcRequest::CheckNetworkFlow {
                    proxy_session,
                    request_id,
                    attribution_token,
                    aliases,
                } => {
                    match store
                        .try_fast_check_network_flow(
                            proxy_session,
                            request_id,
                            attribution_token,
                            &aliases,
                        )
                        .await
                    {
                        Ok(FastNetworkCheck::Resolved(res)) => {
                            let resp = RpcReply::Proxy(ProxyReply::from_reply(
                                request_id,
                                RpcReply::Check(res),
                            ));
                            reply(&client.writer, &resp).await;
                            continue;
                        }
                        Err(err) => {
                            let resp =
                                RpcReply::Proxy(ProxyReply::from_reply(request_id, err.into()));
                            reply(&client.writer, &resp).await;
                            continue;
                        }
                        Ok(FastNetworkCheck::NeedsPrompt { flow, cancel_rx }) => {
                            Some(DeferredProxyCheck::Network {
                                id: ProxyCheckId {
                                    session: proxy_session,
                                    request: request_id,
                                },
                                flow,
                                cancel_rx,
                                aliases: aliases.into_owned_vec(),
                            })
                        }
                    }
                }
                other => {
                    let request_id = proxy_request_id(&other);
                    let is_open_proxy_session = matches!(
                        &other,
                        RpcRequest::OpenProxySession | RpcRequest::ResumeProxySession { .. }
                    );
                    let frozen_cgroups = matches!(other, RpcRequest::SubscribeFrozenCgroups { .. })
                        .then(|| store.cgroup_freeze.watch_frozen());
                    let generation =
                        matches!(other, RpcRequest::SubscribeDecisionGeneration { .. })
                            .then(|| store.decision_generation.subscribe());
                    let is_register = matches!(other, RpcRequest::RegisterUi { .. });
                    let resp = dispatch_enveloped(
                        &store, &client, peer, role, request_id, heartbeat, other,
                    )
                    .await;
                    let register_succeeded = is_register && resp.is_ok();
                    reply(&client.writer, &resp).await;
                    if let Some(frozen_cgroups) = frozen_cgroups
                        && resp.is_ok()
                    {
                        publish_changes(&client.writer, &mut reader, frozen_cgroups, |cgroups| {
                            RpcReply::FrozenCgroups { cgroups }
                        })
                        .await;
                        break;
                    }
                    if let Some(generation) = generation
                        && resp.is_ok()
                    {
                        publish_changes(&client.writer, &mut reader, generation, |generation| {
                            RpcReply::DecisionGeneration { generation }
                        })
                        .await;
                        break;
                    }
                    if is_open_proxy_session && resp.is_ok() {
                        proxy_session_owner = true;
                    }
                    if is_register && register_succeeded {
                        store.settle_covered_pendings().await;
                        store.flush_pending_to_ui().await;
                    }
                    continue;
                }
            };
            if let Some(check) = deferred {
                let checks = active_checks
                    .get_or_insert_with(|| Arc::new(Mutex::new(Vec::new())))
                    .clone();
                spawn_proxy_check(store.clone(), client.clone(), checks, check, heartbeat).await;
                continue;
            }
            continue;
        }

        let request_id = proxy_request_id(&req);
        let is_open_proxy_session = matches!(
            &req,
            RpcRequest::OpenProxySession | RpcRequest::ResumeProxySession { .. }
        );

        // Watching starts before the handler reads the set for its reply, so
        // a change after that read is published.
        let frozen_cgroups = matches!(req, RpcRequest::SubscribeFrozenCgroups { .. })
            .then(|| store.cgroup_freeze.watch_frozen());
        let generation = matches!(req, RpcRequest::SubscribeDecisionGeneration { .. })
            .then(|| store.decision_generation.subscribe());
        let is_register = matches!(req, RpcRequest::RegisterUi { .. });

        let resp =
            dispatch_enveloped(&store, &client, peer, role, request_id, heartbeat, req).await;
        let register_succeeded = is_register && resp.is_ok();
        reply(&client.writer, &resp).await;

        if let Some(frozen_cgroups) = frozen_cgroups
            && resp.is_ok()
        {
            publish_changes(&client.writer, &mut reader, frozen_cgroups, |cgroups| {
                RpcReply::FrozenCgroups { cgroups }
            })
            .await;
            break;
        }

        if let Some(generation) = generation
            && resp.is_ok()
        {
            publish_changes(&client.writer, &mut reader, generation, |generation| {
                RpcReply::DecisionGeneration { generation }
            })
            .await;
            break;
        }

        if role == SocketRole::Proxy && is_open_proxy_session && resp.is_ok() {
            proxy_session_owner = true;
        }

        if (role == SocketRole::Host || role == SocketRole::Sandbox) && register_succeeded {
            role = SocketRole::UiFd;
        }

        if is_register && register_succeeded {
            store.settle_covered_pendings().await;
            store.flush_pending_to_ui().await;
        }
    }

    finish_client(store, client, bucket, role, active_checks, read_error).await
}

async fn finish_client(
    store: Arc<PolicyStore>,
    client: UiClientHandle,
    bucket: ConnectionBucket,
    role: SocketRole,
    active_checks: Option<Arc<Mutex<Vec<ProxyCheckId>>>>,
    read_error: Option<std::io::Error>,
) -> std::io::Result<()> {
    let active_checks = if let Some(active_checks) = active_checks {
        let mut active = active_checks.lock().await;
        std::mem::take(&mut *active)
    } else {
        Vec::new()
    };

    for check in active_checks {
        let _ = store.cancel_check(check.session, check.request).await;
    }

    if role == SocketRole::Proxy {
        store.close_proxy_session(client.id).await;
    }

    store.end_ui_session(client.id).await;
    store.release_connection(&bucket);

    if let Some(err) = read_error {
        return Err(err);
    }

    Ok(())
}

async fn spawn_proxy_check(
    store: Arc<PolicyStore>,
    client: UiClientHandle,
    active_checks: Arc<Mutex<Vec<ProxyCheckId>>>,
    check: DeferredProxyCheck,
    heartbeat: Option<Duration>,
) {
    let id = check.id();
    active_checks.lock().await.push(id);

    tokio::spawn(async move {
        let resp = with_heartbeats(&client.writer, heartbeat, async {
            match check {
                DeferredProxyCheck::Http {
                    id,
                    attribution_token,
                    request,
                    ctx,
                    cancel_rx,
                } => store
                    .finish_prompt_http_check(
                        id.session,
                        id.request,
                        attribution_token,
                        request,
                        ctx,
                        cancel_rx,
                    )
                    .await
                    .map(RpcReply::HttpCheck),
                DeferredProxyCheck::Network {
                    id,
                    flow,
                    cancel_rx,
                    aliases,
                } => store
                    .finish_prompt_network_check(id.session, id.request, flow, cancel_rx, aliases)
                    .await
                    .map(RpcReply::Check),
            }
        })
        .await;

        let resp = match resp {
            Ok(value) => value,
            Err(err) => {
                tracing::warn!(error = %err, "policyd dispatch error");
                err.into()
            }
        };
        let resp = RpcReply::Proxy(ProxyReply::from_reply(id.request, resp));

        // Publish completion with the reply. A sequential client may send its
        // next request as soon as it reads this reply, but cannot overtake
        // removal from the active list. EOF still cancels unfinished checks.
        let mut active = active_checks.lock().await;
        reply(&client.writer, &resp).await;

        if let Some(index) = active.iter().position(|c| *c == id) {
            active.remove(index);
        }
    });
}

const fn proxy_request_id(req: &RpcRequest) -> Option<ProxyRequestId> {
    match req {
        RpcRequest::CheckHttp { request_id, .. }
        | RpcRequest::CheckNetworkFlow { request_id, .. }
        | RpcRequest::CancelCheck { request_id, .. } => Some(*request_id),

        _ => None,
    }
}

async fn dispatch_enveloped(
    store: &Arc<PolicyStore>,
    client: &UiClientHandle,
    peer: ClientPeer,
    role: SocketRole,
    request_id: Option<ProxyRequestId>,
    heartbeat: Option<Duration>,
    req: RpcRequest<'_>,
) -> RpcReply {
    let resp = match with_heartbeats(
        &client.writer,
        heartbeat,
        Box::pin(super::dispatch::dispatch(store, client, peer, role, req)),
    )
    .await
    {
        Ok(value) => value,
        Err(err) => {
            tracing::warn!(error = %err, "policyd dispatch error");
            err.into()
        }
    };
    if role == SocketRole::Proxy
        && let Some(request_id) = request_id
    {
        return RpcReply::Proxy(ProxyReply::from_reply(request_id, resp));
    }
    resp
}

/// Read the next request line into `line`, without its newline. `None` at
/// the end of the stream. No more than `max_bytes` and a newline are read, so
/// a peer that sends none cannot grow the buffer.
async fn read_line_limited<'a>(
    reader: &mut BufReader<OwnedReadHalf>,
    line: &'a mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<Option<&'a str>> {
    line.clear();
    line.shrink_to(RETAINED_LINE_CAPACITY);

    let mut bounded = reader.take(max_bytes as u64 + 1);
    if bounded.read_until(b'\n', line).await? == 0 {
        return Ok(None);
    }

    if line.last() == Some(&b'\n') {
        line.pop();
    }

    if line.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::FileTooLarge,
            "RPC line too large",
        ));
    }

    std::str::from_utf8(line)
        .map(Some)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid UTF-8"))
}

/// Write the watched value to its subscriber after every change, until the
/// subscriber closes the connection or writes to it.
///
/// The subscription is not a request in flight: it carries no heartbeats and
/// has no deadline, however long the value stays the same.
async fn publish_changes<T: Clone>(
    writer: &Mutex<BufferedWriter>,
    reader: &mut BufReader<OwnedReadHalf>,
    mut watched: watch::Receiver<T>,
    publication: impl Fn(T) -> RpcReply,
) {
    loop {
        tokio::select! {
            changed = watched.changed() => {
                if changed.is_err() {
                    return;
                }

                let value = watched.borrow_and_update().clone();
                reply(writer, &publication(value)).await;
            }
            _ = reader.fill_buf() => return,
        }
    }
}

/// Await `work`, writing a heartbeat line every `interval` until it finishes.
/// `None` writes none, which is what a client that did not opt in must get.
///
/// Callers write the reply only after this returns, so no heartbeat can
/// follow it.
async fn with_heartbeats<T>(
    writer: &Mutex<BufferedWriter>,
    interval: Option<Duration>,
    work: impl Future<Output = T>,
) -> T {
    let Some(interval) = interval else {
        return work.await;
    };

    tokio::pin!(work);
    let mut ticker = time::interval_at(time::Instant::now() + interval, interval);
    ticker.set_missed_tick_behavior(time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            output = &mut work => return output,
            _ = ticker.tick() => {
                let beat = write_static(writer, b"{\"type\":\"heartbeat\"}\n");

                // A client that stopped reading must not hold the request
                // back: it gets no further heartbeats, and the request runs
                // to its end.
                if time::timeout(HEARTBEAT_WRITE_LIMIT, beat).await.is_err() {
                    return work.await;
                }
            }
        }
    }
}

/// Write a reply. [`RpcMessage`] is untagged, so a reply serializes the same
/// bare as inside its envelope.
async fn reply(writer: &Mutex<BufferedWriter>, payload: &RpcReply) {
    write_json_line(writer, payload).await;
}

async fn write_static(writer: &Mutex<BufferedWriter>, bytes: &[u8]) {
    let mut w = writer.lock().await;
    if w.half.write_all(bytes).await.is_err() {
        return;
    }
    let _ = w.half.flush().await;
    drop(w);
}

/// Serialize `payload` into the connection's reusable buffer and write it with
/// its trailing newline.
async fn write_json_line(writer: &Mutex<BufferedWriter>, payload: &(impl serde::Serialize + Sync)) {
    let mut w = writer.lock().await;
    let buf_writer = &mut *w;
    buf_writer.buf.clear();
    if let Err(error) = serde_json::to_writer(&mut buf_writer.buf, payload) {
        tracing::error!(%error, "failed to serialize policyd RPC message");
        return;
    }
    buf_writer.buf.push(b'\n');

    let write_res = buf_writer.half.write_all(&buf_writer.buf).await;
    if buf_writer.buf.capacity() > 64 * 1024 {
        buf_writer.buf.shrink_to(64 * 1024);
    }
    if write_res.is_err() {
        return;
    }
    let _ = buf_writer.half.flush().await;
    drop(w);
}
