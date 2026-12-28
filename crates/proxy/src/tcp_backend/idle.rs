//! Idle bound for downstream connections.
//!
//! Downstream peers are sandbox processes that policyd freezes while an
//! approval is pending. A wall-clock header read timeout would close the
//! keep-alive connection of a client frozen past it, so the HTTP server runs
//! without one. This bound replaces it: a connection that waits for a request
//! head, idle between requests or part-way through a head, for
//! [`IDLE_BUDGET`] of the owner's unfrozen time is closed. Time with a
//! request in progress, from the service call until its response body is
//! dropped, does not count, and neither does time the owner is frozen.
//! A connection that upgraded (WebSocket) is no longer an HTTP connection and
//! is never closed by this bound.
//!
//! The close is graceful first: the HTTP server is asked to shut the
//! connection down (a GOAWAY for HTTP/2, close-when-idle for HTTP/1), so a
//! request racing the close is refused in a way the client can retry. A
//! connection that is still open after [`IDLE_GRACE`] more idle time
//! (a client that ignores the GOAWAY, a partial request head, a stalled TLS
//! handshake) is dropped.

use std::{
    convert::Infallible,
    future::Future,
    net::SocketAddr,
    path::Path,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use agent_sandbox_core::socket_owner::{LocalTcpSocket, local_tcp_socket};
use rama_core::{
    Service, bytes::Bytes, error::BoxError, graceful::Shutdown, rt::Executor, service::service_fn,
};
use rama_http::{
    Body, Request, Response,
    body::{Frame, SizeHint, StreamingBody},
};
use tokio::{
    io::Interest,
    sync::{oneshot, watch},
};
use tracing::info;

use super::is_websocket_upgrade_response;
use crate::freeze::unfrozen_for;

/// Unfrozen idle time before the graceful close starts.
const IDLE_BUDGET: Duration = Duration::from_secs(30);

/// Further idle time the graceful close gets before the connection is
/// dropped.
const IDLE_GRACE: Duration = Duration::from_secs(5);

/// Request activity of one downstream connection.
#[derive(Debug, Default)]
pub struct ConnectionActivity {
    in_flight: AtomicUsize,
    upgraded: AtomicBool,
    /// Ticks when a request starts or finishes or the connection upgrades.
    changes: watch::Sender<()>,
}

impl ConnectionActivity {
    /// A request entered the service; it stays in progress until the guard
    /// drops.
    #[must_use]
    pub fn begin(self: &Arc<Self>) -> RequestGuard {
        self.in_flight.fetch_add(1, Ordering::Relaxed);
        self.changes.send_replace(());
        RequestGuard {
            activity: Arc::clone(self),
        }
    }

    /// Ends the bound for this connection once `response` upgrades it, and
    /// otherwise keeps the request in progress until the response body is
    /// dropped.
    pub fn track_response(&self, guard: RequestGuard, mut response: Response) -> Response {
        if is_websocket_upgrade_response(&response) {
            self.upgraded.store(true, Ordering::Relaxed);
            self.changes.send_replace(());
            return response;
        }

        let body = std::mem::replace(response.body_mut(), Body::empty());
        *response.body_mut() = Body::new(TrackedBody {
            inner: body,
            guard: Some(guard),
            bounded: response.status().as_u16() >= 200,
        });
        response
    }

    /// Resolves once the connection has waited for a request head for
    /// `budget` of unfrozen time (`owner_cgroup` is `None`: of any time).
    /// Every request that starts or finishes restarts the budget, and it does
    /// not run while a request is in progress. Pends forever for an upgraded
    /// connection.
    ///
    /// The activity is read after the change watch marks its current tick
    /// seen, so a request that starts or finishes later ends the wait.
    pub async fn expired(&self, owner_cgroup: Option<&Path>, budget: Duration) {
        let mut changes = self.changes.subscribe();

        loop {
            changes.borrow_and_update();

            if self.upgraded.load(Ordering::Relaxed) || self.in_flight.load(Ordering::Relaxed) > 0 {
                let _ = changes.changed().await;
                continue;
            }

            tokio::select! {
                () = unfrozen_for(owner_cgroup, budget) => return,
                _ = changes.changed() => {}
            }
        }
    }
}

/// Interval at which [`peer_gone`] looks at the socket again while unread
/// bytes are pending, which keep it readable.
const PEER_POLL: Duration = Duration::from_millis(250);

/// Interval at which [`peer_gone`] re-reads the socket table once the peer
/// has sent a FIN.
const PEER_TABLE_POLL: Duration = Duration::from_millis(500);

/// Resolves once the client behind `socket` is gone: it reset the connection,
/// the connection timed out, or it closed its socket completely. `client` is
/// the address the proxy sees as the peer; `socket` is a second handle on the
/// proxy's end of the connection.
///
/// The HTTP/1 server runs with half-close enabled so a client that shuts
/// down its write side still gets its response. It then stops reading the
/// socket while a request is in progress and notices neither a reset nor a
/// FIN there, so a client that gave up during a pending approval would leave
/// its check and prompt behind, and an approval would then send the request
/// upstream with nobody waiting. This restores the cancellation:
///
/// - a socket error (a reset) ends the wait;
/// - an end of stream is either a half-close or a full close, which only the
///   client's socket tells apart ([`local_tcp_socket`]): an orphan means the
///   client closed it, while a socket a descriptor still owns means the client
///   waits for its response.
pub async fn peer_gone(socket: &tokio::net::TcpStream, client: SocketAddr) {
    let mut probe = [0_u8; 1];

    loop {
        // Readable covers bytes, an end of stream and a reset; the error
        // interest covers a socket error that arrives without either.
        match socket.ready(Interest::READABLE | Interest::ERROR).await {
            Ok(ready) if !ready.is_error() => {}
            _ => return,
        }

        match socket.peek(&mut probe).await {
            Err(_) => return,
            // A FIN: ask the socket table which kind it is.
            Ok(0) => {
                let state = tokio::task::spawn_blocking(move || local_tcp_socket(client))
                    .await
                    .unwrap_or(LocalTcpSocket::Unknown);
                if state == LocalTcpSocket::Closed {
                    return;
                }
                tokio::time::sleep(PEER_TABLE_POLL).await;
            }
            // Bytes the server has not read yet: the client is still sending.
            Ok(_) => tokio::time::sleep(PEER_POLL).await,
        }
    }
}

/// Wrap `service` so every request it serves counts as in progress on
/// `activity` until its response body ends or drops.
pub fn track_requests<S>(
    activity: &Arc<ConnectionActivity>,
    service: S,
) -> impl Service<Request, Output = Response, Error = Infallible> + Clone
where
    S: Service<Request, Output = Response, Error = Infallible>,
{
    let activity = Arc::clone(activity);
    let service = Arc::new(service);

    service_fn(move |request: Request| {
        let guard = activity.begin();
        let activity = Arc::clone(&activity);
        let service = Arc::clone(&service);

        async move {
            let result = service.serve(request).await;
            result.map(|response| activity.track_response(guard, response))
        }
    })
}

/// Run one downstream connection under the idle bound.
///
/// `serve` receives the executor the HTTP server must be built with: its
/// shutdown guard is what turns the idle expiry into the server's graceful
/// close. Returns what `serve` returns, or `Ok` when the bound closed the
/// connection.
///
/// # Errors
/// Whatever the serve future fails with.
pub async fn serve_bounded<F, Fut>(
    activity: &ConnectionActivity,
    owner_cgroup: Option<&Path>,
    serve: F,
) -> Result<(), BoxError>
where
    F: FnOnce(Executor) -> Fut,
    Fut: Future<Output = Result<(), BoxError>>,
{
    // The shutdown signal is the receiver: it fires when `drain` is sent, or
    // when the connection ends and drops it.
    let (drain, drained) = oneshot::channel::<()>();
    let shutdown = Shutdown::new(async move {
        let _ = drained.await;
    });
    let serving = serve(Executor::graceful(shutdown.guard()));
    tokio::pin!(serving);

    tokio::select! {
        result = &mut serving => return result,
        () = activity.expired(owner_cgroup, IDLE_BUDGET) => {}
    }

    info!("closing idle downstream connection gracefully");
    let _ = drain.send(());

    tokio::select! {
        result = &mut serving => result,
        () = activity.expired(owner_cgroup, IDLE_GRACE) => {
            info!("dropped downstream connection that ignored the graceful close");
            Ok(())
        }
    }
}

/// One request in progress on a connection.
#[derive(Debug)]
pub struct RequestGuard {
    activity: Arc<ConnectionActivity>,
}

impl Drop for RequestGuard {
    fn drop(&mut self) {
        self.activity.in_flight.fetch_sub(1, Ordering::Relaxed);
        self.activity.changes.send_replace(());
    }
}

/// A response body that keeps its request in progress until it ends or drops
/// and enforces the per-chunk response size bound for final responses.
struct TrackedBody {
    inner: Body,
    guard: Option<RequestGuard>,
    bounded: bool,
}

impl StreamingBody for TrackedBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let poll = Pin::new(&mut self.inner).poll_frame(context);
        if self.bounded
            && let Poll::Ready(Some(Ok(ref frame))) = poll
            && frame
                .data_ref()
                .is_some_and(|data| data.len() > super::MAX_RESPONSE_CHUNK_BYTES)
        {
            self.guard = None;
            return Poll::Ready(Some(Err(Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "response body chunk exceeds the configured limit",
            )))));
        }
        if matches!(poll, Poll::Ready(None | Some(Err(_)))) {
            self.guard = None;
        }
        poll
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
