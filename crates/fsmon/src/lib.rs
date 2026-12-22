//! Shared library of the fanotify-based filesystem monitor binaries.
//!
//! Both binaries talk to policyd through core's single async RPC client
//! ([`agent_sandbox_core::PersistentRpcClient`]). This crate adds the
//! filesystem-specific request shapes: the event-loop check client and the
//! one-shot monitor start. [`permission`] decides the monitor's permission
//! events.

pub mod permission;

use std::{
    borrow::Cow,
    path::{Path, PathBuf},
    time::Duration,
};

use agent_sandbox_core::{
    FileAccess, FilesystemCheckReply, FilesystemMonitorReply, PersistentRpcClient, RequestContext,
    RpcClientError, RpcReply, RpcRequest,
};

/// Per-check RPC timeout.
///
/// A filesystem verdict may wait for user approval, so the timeout is
/// generous. On expiry the in-flight event fails closed (denied).
const CHECK_TIMEOUT: Duration = Duration::from_secs(300);

/// Timeout for the one-shot monitor-start request from fs-arm.
///
/// Policyd spawns the monitor and waits up to 10 seconds for its ready line,
/// so 30 seconds is ample headroom.
const START_TIMEOUT: Duration = Duration::from_secs(30);

/// Async policyd client for the fanotify monitor event loop.
///
/// Wraps core's [`PersistentRpcClient`] for filesystem checks. Any error or
/// unexpected reply fails the in-flight event closed at the caller, and a
/// protocol-level mismatch discards the connection before the next check.
pub struct MonitorClient {
    client: PersistentRpcClient,
}

impl MonitorClient {
    /// Create a client that connects lazily on its first request.
    #[must_use]
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            client: PersistentRpcClient::new(socket_path),
        }
    }

    /// Check one `open()` against policyd.
    ///
    /// # Errors
    /// Returns any core RPC error. An unexpected reply type discards the
    /// connection before returning, so the next check starts on a fresh
    /// socket.
    pub async fn check_filesystem(
        &mut self,
        path: &Path,
        access: FileAccess,
        ctx: RequestContext<'_>,
    ) -> Result<FilesystemCheckReply, RpcClientError> {
        let reply = self
            .client
            .request(
                &RpcRequest::CheckFilesystem {
                    path: Cow::Borrowed(path),
                    access,
                    ctx,
                },
                CHECK_TIMEOUT,
            )
            .await?;

        if let RpcReply::FilesystemCheck(reply) = reply {
            Ok(reply)
        } else {
            self.client.invalidate();

            Err(RpcClientError::UnexpectedReply(
                "expected a filesystem check reply",
            ))
        }
    }
}

/// Send a `StartFilesystemMonitor` request over a peer-validated policy socket
/// and wait for a success reply.
///
/// Used by `agent-sandbox-fs-arm`, which runs inside the sandbox and must not
/// accept a sandbox-resident impostor listener.
///
/// # Errors
/// Returns any core RPC error, or [`RpcClientError::UnexpectedReply`] if
/// policyd does not answer with a `FilesystemMonitor` reply.
pub async fn start_monitor(
    socket_path: &Path,
    ctx: RequestContext<'_>,
) -> Result<FilesystemMonitorReply, RpcClientError> {
    let mut client = PersistentRpcClient::new_trusted(socket_path);

    let reply = client
        .request(&RpcRequest::StartFilesystemMonitor { ctx }, START_TIMEOUT)
        .await?;

    match reply {
        RpcReply::FilesystemMonitor(reply) => Ok(reply),

        _ => Err(RpcClientError::UnexpectedReply(
            "expected a filesystem monitor reply",
        )),
    }
}
