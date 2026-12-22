//! JSON-line RPC server over Unix domain sockets.

mod client;
mod dispatch;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
    os::fd::{AsRawFd, OwnedFd},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use agent_sandbox_core::peer_cred_unix;
use nix::sys::socket::{SockType, UnixAddr, getsockname, getsockopt, sockopt};
use tokio::net::{UnixListener, UnixStream};
use tracing::warn;

use crate::store::PolicyStore;

/// Peer process connected to policyd.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ClientPeer {
    pub(crate) pid: u32,
    pub(crate) uid: u32,
    pub(crate) gid: i32,
}

impl ClientPeer {
    #[must_use]
    pub(crate) fn from_stream(stream: &UnixStream) -> Self {
        peer_cred_unix(stream).map_or(Self::unknown(), |cred| Self {
            pid: cred.pid,
            uid: cred.uid,
            gid: cred.gid,
        })
    }

    #[must_use]
    pub(crate) const fn unknown() -> Self {
        Self {
            pid: u32::MAX,
            uid: u32::MAX,
            gid: -1,
        }
    }
}

const STALL_PROBE_INTERVAL: Duration = Duration::from_secs(1);
const STALL_THRESHOLD: Duration = Duration::from_secs(3);
const STALL_REPORT_INTERVAL: Duration = Duration::from_secs(10);

/// Decides when a held state lock is worth a log line: unavailable for longer
/// than [`STALL_THRESHOLD`] and not reported within [`STALL_REPORT_INTERVAL`].
#[derive(Default)]
struct StallTracker {
    held_since: Option<Instant>,
    reported_at: Option<Instant>,
}

impl StallTracker {
    fn observe(&mut self, now: Instant, available: bool) -> Option<Duration> {
        if available {
            *self = Self::default();
            return None;
        }

        let since = *self.held_since.get_or_insert(now);
        let held = now.duration_since(since);

        if held < STALL_THRESHOLD
            || self
                .reported_at
                .is_some_and(|at| now.duration_since(at) < STALL_REPORT_INTERVAL)
        {
            return None;
        }

        self.reported_at = Some(now);
        Some(held)
    }
}

/// Warn while [`PolicyStore`]'s state lock stays unavailable, so a daemon that
/// stops answering requests names the lock instead of going silent. Thread
/// count rides along because a runtime that keeps replacing workers blocked in
/// `block_in_place` shows up there and nowhere else.
async fn watch_state_lock(store: Arc<PolicyStore>) {
    let mut tracker = StallTracker::default();

    loop {
        tokio::time::sleep(STALL_PROBE_INTERVAL).await;

        let available = store.inner.try_lock().is_ok();

        if let Some(held) = tracker.observe(Instant::now(), available) {
            warn!(
                held_secs = held.as_secs(),
                threads = std::fs::read_dir("/proc/self/task").map_or(0, |dir| dir.count()),
                "policyd state lock unavailable; requests cannot be dispatched"
            );
        }
    }
}

/// JSON-line RPC server exposing the policy store over Unix domain sockets.
///
/// Binds the host, sandbox and (optionally) proxy sockets and serves accepted
/// connections until the returned future completes.
pub struct PolicyServer {
    store: Arc<PolicyStore>,
    inherited_sandbox_listener: Option<OwnedFd>,
    inherited_proxy_listener: Option<OwnedFd>,
}

impl PolicyServer {
    /// Construct a policy server around the given store.
    ///
    /// The caller is responsible for invoking [`PolicyServer::run`].
    pub const fn new(store: Arc<PolicyStore>) -> Self {
        Self {
            store,
            inherited_sandbox_listener: None,
            inherited_proxy_listener: None,
        }
    }

    /// Serve the sandbox socket on a listener inherited from the service
    /// manager instead of binding it.
    ///
    /// The socket then outlives this process, so sandboxes connecting during
    /// a policyd restart queue instead of failing. A descriptor that is not a
    /// listening Unix stream socket bound to the configured sandbox socket
    /// path is ignored and the path is bound normally.
    #[must_use]
    pub fn with_inherited_sandbox_listener(mut self, fd: OwnedFd) -> Self {
        self.inherited_sandbox_listener = Some(fd);
        self
    }

    /// Serve the proxy socket on a listener inherited from the service
    /// manager, so the proxy's requests queue across a policyd restart. The
    /// same validation as the sandbox listener applies.
    #[must_use]
    pub fn with_inherited_proxy_listener(mut self, fd: OwnedFd) -> Self {
        self.inherited_proxy_listener = Some(fd);
        self
    }

    fn adopt_inherited_listener(fd: OwnedFd, expected_path: &Path) -> Option<UnixListener> {
        let bound = getsockname::<UnixAddr>(fd.as_raw_fd()).ok()?;
        let is_expected_path = bound.path() == Some(expected_path);
        let is_listening_stream = getsockopt(&fd, sockopt::AcceptConn).ok()?
            && getsockopt(&fd, sockopt::SockType).ok()? == SockType::Stream;

        if !is_expected_path || !is_listening_stream {
            tracing::warn!(
                socket = %expected_path.display(),
                "ignoring inherited socket that is not the expected listening socket"
            );
            return None;
        }

        let listener = std::os::unix::net::UnixListener::from(fd);
        listener.set_nonblocking(true).ok()?;
        UnixListener::from_std(listener).ok()
    }

    fn bind_socket(path: &Path, mode: u32, group: Option<u32>) -> std::io::Result<UnixListener> {
        if path.exists() {
            std::fs::remove_file(path)?;
        }

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let listener = UnixListener::bind(path)?;

        #[cfg(unix)]
        {
            if let Some(group) = group {
                nix::unistd::chown(
                    path,
                    Some(nix::unistd::Uid::from_raw(0)),
                    Some(nix::unistd::Gid::from_raw(group)),
                )
                .map_err(std::io::Error::other)?;
            }
            let mut perms = std::fs::metadata(path)?.permissions();
            perms.set_mode(mode);
            std::fs::set_permissions(path, perms)?;
        }

        Ok(listener)
    }

    async fn accept_loop(
        listener: UnixListener,
        store: Arc<PolicyStore>,
        role: dispatch::SocketRole,
        socket_path: &Path,
    ) {
        tracing::info!(
            role = ?role,
            socket = %socket_path.display(),
            "policyd listening"
        );

        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let store = store.clone();
                    tokio::spawn(async move {
                        if let Err(err) = client::handle_client(store, stream, role).await {
                            tracing::warn!(error = %err, "policyd client error");
                        }
                    });
                }

                Err(err) => {
                    tracing::error!(error = %err, "policyd accept error");
                }
            }
        }
    }

    /// # Errors
    ///
    /// Returns an error if the host and sandbox socket paths are identical, if
    /// socket binding fails (permissions, path length, or filesystem
    /// issues), or if Unix-domain socket setup fails.
    pub async fn run(mut self) -> std::io::Result<()> {
        let args = self.store.args();
        let host_socket_path = args.host_socket.as_path();
        let sandbox_socket_path = args.sandbox_socket.as_path();

        if host_socket_path == sandbox_socket_path {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "host and sandbox policy sockets must differ",
            ));
        }

        tokio::spawn(crate::store::run_session_export_ticker(self.store.clone()));
        tokio::spawn(crate::store::run_withdrawal_pump(self.store.clone()));
        tokio::spawn(watch_state_lock(self.store.clone()));

        let proxy_path = args.proxy_socket.as_deref();
        let proxy_gid = args.proxy_gid;

        if let Some(proxy_path) = proxy_path
            && (proxy_path == host_socket_path || proxy_path == sandbox_socket_path)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "proxy socket must differ from policy sockets",
            ));
        }

        if proxy_path.is_some() && proxy_gid.is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "proxy group is required when proxy socket is enabled",
            ));
        }

        // Host socket: world-accessible like the pre-hardening default. policyd
        // runs as root, so 0600 would mean only root can connect and
        // the desktop user's UI/approve CLI could never register.
        // Sensitive ops still bind to SO_PEERCRED. Sandbox socket: same
        // mode; RPC auth limits it to request ops.
        let take_or_bind = |fd: Option<OwnedFd>, path: &Path, mode, group| {
            fd.and_then(|fd| Self::adopt_inherited_listener(fd, path))
                .map_or_else(|| Self::bind_socket(path, mode, group), Ok)
        };
        let host_listener = Self::bind_socket(host_socket_path, 0o666, None)?;
        let sandbox_listener = take_or_bind(
            self.inherited_sandbox_listener.take(),
            sandbox_socket_path,
            0o666,
            None,
        )?;
        struct ProxyListener<'a> {
            listener: UnixListener,
            path: &'a Path,
        }
        let proxy = match proxy_path {
            Some(path) => {
                let listener =
                    take_or_bind(self.inherited_proxy_listener.take(), path, 0o660, proxy_gid)?;
                Some(ProxyListener { listener, path })
            }
            None => None,
        };
        let proxy_fut = async {
            if let Some(proxy) = proxy {
                Self::accept_loop(
                    proxy.listener,
                    self.store.clone(),
                    dispatch::SocketRole::Proxy,
                    proxy.path,
                )
                .await;
            }
        };

        tokio::join!(
            Self::accept_loop(
                host_listener,
                self.store.clone(),
                dispatch::SocketRole::Host,
                host_socket_path,
            ),
            Self::accept_loop(
                sandbox_listener,
                self.store.clone(),
                dispatch::SocketRole::Sandbox,
                sandbox_socket_path,
            ),
            proxy_fut,
        );

        Ok(())
    }
}
