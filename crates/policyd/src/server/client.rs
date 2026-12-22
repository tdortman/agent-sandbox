//! Per-connection read loop and reply framing.

use std::{borrow::Cow, sync::Arc, time::Duration};

use agent_sandbox_core::{
    Heartbeat, ProxyReply, ProxyRequestId, RpcMessage, RpcReply, RpcRequest, parse_rpc_envelope,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{
        UnixStream,
        unix::{OwnedReadHalf, OwnedWriteHalf},
    },
    sync::{Mutex, watch},
    time,
};

use super::dispatch::SocketRole;
use crate::{
    error::PolicydError,
    server::ClientPeer,
    store::{ConnectionBucket, MAX_RPC_LINE_BYTES, PolicyStore, ProxyCheckId, UiClientHandle},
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

/// A proxy check detached from its request line, so it can run on a task of
/// its own.
struct ProxyCheck {
    id: ProxyCheckId,
    request: RpcRequest<'static>,
}

/// Where one request of a connection runs.
enum Routed<'a> {
    /// A check, on its own task.
    Detached(ProxyCheck),
    /// Any other request, in the read loop.
    Inline(RpcRequest<'a>),
}

fn detach_proxy_check(req: RpcRequest<'_>) -> Routed<'_> {
    match req {
        RpcRequest::CheckHttp {
            proxy_session,
            request_id,
            attribution_token,
            request,
        } => Routed::Detached(ProxyCheck {
            id: ProxyCheckId {
                session: proxy_session,
                request: request_id,
            },
            request: RpcRequest::CheckHttp {
                proxy_session,
                request_id,
                attribution_token,
                request: Cow::Owned(request.into_owned()),
            },
        }),
        RpcRequest::CheckNetworkFlow {
            proxy_session,
            request_id,
            attribution_token,
            aliases,
        } => Routed::Detached(ProxyCheck {
            id: ProxyCheckId {
                session: proxy_session,
                request: request_id,
            },
            request: RpcRequest::CheckNetworkFlow {
                proxy_session,
                request_id,
                attribution_token,
                aliases: Cow::Owned(aliases.into_owned()),
            },
        }),
        other => Routed::Inline(other),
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
            &Mutex::new(writer),
            &PolicydError::TooManyConnections.into(),
        )
        .await;
        return Ok(());
    }

    let (reader, writer) = stream.into_split();
    let client = PolicyStore::new_client_handle(Arc::new(Mutex::new(writer)));
    let mut reader = BufReader::new(reader);
    let mut read_error = None;
    let active_checks: Arc<Mutex<Vec<ProxyCheckId>>> = Arc::new(Mutex::new(Vec::new()));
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
            && (proxy_session_owner || !active_checks.lock().await.is_empty())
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
        let mut req = envelope.request;

        if role == SocketRole::Proxy {
            req = match detach_proxy_check(req) {
                Routed::Detached(check) => {
                    spawn_proxy_check(
                        store.clone(),
                        client.clone(),
                        active_checks.clone(),
                        peer,
                        check,
                        heartbeat,
                    )
                    .await;
                    continue;
                }
                Routed::Inline(req) => req,
            };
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
    active_checks: Arc<Mutex<Vec<ProxyCheckId>>>,
    read_error: Option<std::io::Error>,
) -> std::io::Result<()> {
    let active_checks = {
        let mut active = active_checks.lock().await;
        std::mem::take(&mut *active)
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
    peer: ClientPeer,
    check: ProxyCheck,
    heartbeat: Option<Duration>,
) {
    let ProxyCheck { id, request } = check;
    active_checks.lock().await.push(id);

    tokio::spawn(async move {
        let resp = dispatch_enveloped(
            &store,
            &client,
            peer,
            SocketRole::Proxy,
            Some(id.request),
            heartbeat,
            request,
        )
        .await;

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
    writer: &Mutex<OwnedWriteHalf>,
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
    writer: &Mutex<OwnedWriteHalf>,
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
                let beat = send(writer, &RpcMessage::Heartbeat(Heartbeat::Alive));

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
async fn reply(writer: &Mutex<OwnedWriteHalf>, payload: &RpcReply) {
    write_line(writer, serde_json::to_vec(payload)).await;
}

async fn send(writer: &Mutex<OwnedWriteHalf>, message: &RpcMessage) {
    write_line(writer, serde_json::to_vec(message)).await;
}

/// Write one serialized message and its newline.
async fn write_line(
    writer: &Mutex<OwnedWriteHalf>,
    serialized: Result<Vec<u8>, serde_json::Error>,
) {
    let mut line = match serialized {
        Ok(line) => line,
        Err(error) => {
            tracing::error!(%error, "failed to serialize policyd RPC message");
            return;
        }
    };
    line.push(b'\n');

    let mut w = writer.lock().await;

    if w.write_all(&line).await.is_err() {
        return;
    }

    drop(line);
    let _ = w.flush().await;
    drop(w);
}
