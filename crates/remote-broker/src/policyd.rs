//! Replayable async RPC client for `policyd` with caller `pidfd` liveness
//! checks and sandbox session pinning.

use std::{
    borrow::Cow,
    io,
    os::fd::{AsFd, OwnedFd},
    path::{Path, PathBuf},
    sync::OnceLock,
    time::Duration,
};

use agent_sandbox_core::{
    DnsMapping, RpcReply, RpcRequest, WireStringList,
    remote::{Access, NetworkReview, Operation, RemoteHosts},
    rpc_client::{RpcClientError, RpcConnection},
};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};

use crate::inventory::{denied, invalid_data, timed_out};

/// Maximum retries for replayable RPCs when `policyd` performs a planned
/// restart.
const MAX_RESTART_RETRIES: usize = 30;

/// Maximum time to wait for a connection to `policyd`.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum silence from `policyd` before treating the connection as dead.
/// `policyd` sends heartbeats every 10 s while an interactive prompt waits.
const RPC_READ_TIMEOUT: Duration = Duration::from_secs(45);

/// Verified identity of the sandboxed caller connected to `remote.sock` or
/// `agent.sock`. Holding `pidfd` lets us verify the original process has not
/// exited (preventing PID-reuse re-attribution across sandboxes).
pub struct CallerIdentity {
    /// Connecting process PID from `SO_PEERCRED`.
    pub pid: u32,
    /// `/proc/<pid>/stat` start time ticks captured at accept time.
    pub pid_start_time: Option<u64>,
    pidfd: Option<OwnedFd>,
    sandbox_session_id: OnceLock<String>,
}

impl CallerIdentity {
    /// Create a caller identity from peer PID, optional `SO_PEERPIDFD`, and
    /// `/proc/<pid>/stat` start ticks.
    #[must_use]
    pub fn new(pid: u32, pidfd: Option<OwnedFd>) -> Self {
        Self {
            pid,
            pid_start_time: agent_sandbox_core::socket_owner::process_start_time_ticks(pid),
            pidfd,
            sandbox_session_id: OnceLock::new(),
        }
    }

    /// Whether the original connecting process is still alive (not exited).
    #[must_use]
    pub fn is_alive(&self) -> bool {
        let Some(pidfd) = self.pidfd.as_ref() else {
            return agent_sandbox_core::socket_owner::process_start_time_ticks(self.pid)
                == self.pid_start_time;
        };
        let mut fds = [PollFd::new(pidfd.as_fd(), PollFlags::POLLIN)];
        matches!(poll(&mut fds, PollTimeout::ZERO), Ok(0))
    }

    /// Pin the sandbox session ID returned by `policyd` on the initial lookup.
    pub fn pin_session(&self, session_id: Option<String>) {
        if let Some(id) = session_id {
            let _ = self.sandbox_session_id.set(id);
        }
    }

    /// Return the pinned sandbox session ID, if established.
    #[must_use]
    pub fn pinned_session(&self) -> Option<&str> {
        self.sandbox_session_id.get().map(String::as_str)
    }
}

/// Snapshot of remote policy returned by `policyd`.
#[derive(Debug, Clone)]
pub struct RemotePolicySnapshot {
    /// Concrete remote host entries for this sandbox's effective policy.
    pub remote_hosts: RemoteHosts,
    /// `policyd` decision generation for cache invalidation.
    pub decision_generation: u64,
    /// Whether `/nix/store` reads are globally allowed without overlapping
    /// local store denies.
    pub nix_store_read_allowed: bool,
}

/// What one `RemoteCheck` asks about.
pub struct CheckSubject<'a> {
    /// Trusted aliases for a resolved SSH identity, empty for key use.
    pub destinations: &'a [String],
    /// Operation to admit, absent for SSH key use.
    pub operation: Option<Operation>,
    /// Absent for operation admission.
    pub access: Option<Access>,
    /// Additional deny patterns, never grants.
    pub deny_paths: Vec<Cow<'a, Path>>,
}

/// Outcome of a prompt-free [`PolicydClient::remote_probe`].
pub enum Probe<'a> {
    /// Policy decided without a prompt.
    Decided {
        /// Whether the access is allowed.
        allowed: bool,
        /// Whether the decision may be cached until `decision_generation`
        /// changes.
        cacheable: bool,
    },
    /// Deciding needs a prompt: pass this to
    /// [`PolicydClient::remote_prompt`].
    Miss(PromptCheck<'a>),
}

/// The request of a probe that missed, ready to be asked again with a prompt.
pub struct PromptCheck<'a>(Box<RpcRequest<'a>>);

impl PromptCheck<'_> {
    /// Attach the prompt context of a connection. Other accesses carry none.
    pub fn set_network_review(&mut self, review: NetworkReview) {
        if let RpcRequest::RemoteCheck {
            access: Some(Access::Connect { review: slot, .. }),
            ..
        } = &mut *self.0
        {
            *slot = Some(review);
        }
    }
}

/// Decision returned by `policyd` for a `RemoteCheck`.
struct RemoteDecision {
    /// `Some(true)` allow, `Some(false)` deny, `None` probe miss.
    allowed: Option<bool>,
    /// Whether the decision may be cached until `decision_generation` changes.
    cacheable: bool,
}

fn check_request<'a>(
    caller: &'a CallerIdentity,
    subject: CheckSubject<'a>,
    probe: bool,
) -> RpcRequest<'a> {
    RpcRequest::RemoteCheck {
        pid: caller.pid,
        pid_start_time: caller.pid_start_time,
        sandbox_session_id: caller.pinned_session().map(Cow::Borrowed),
        destinations: WireStringList::from_strings(subject.destinations),
        operation: subject.operation,
        access: subject.access,
        deny_paths: subject.deny_paths,
        probe,
    }
}

/// Async client talking to `policyd`'s host socket.
#[derive(Clone)]
pub struct PolicydClient {
    socket_path: PathBuf,
}

fn rpc_err_to_io(err: RpcClientError) -> io::Error {
    match err {
        RpcClientError::Timeout => io::Error::new(io::ErrorKind::TimedOut, err),
        RpcClientError::Closed => io::Error::new(io::ErrorKind::UnexpectedEof, err),
        RpcClientError::UnexpectedReply(_) | RpcClientError::InvalidJson(_) => invalid_data(err),
        RpcClientError::UntrustedPeer => denied(err),
        RpcClientError::Io(io_err) => io_err,
    }
}

fn reply_err<T>(reply: RpcReply, op: &str) -> io::Result<T> {
    match reply {
        RpcReply::Error(err) => Err(denied(err.error)),
        _ => Err(invalid_data(format!("unexpected policyd reply for {op}"))),
    }
}

impl PolicydClient {
    /// Create a client targeting `socket_path`.
    #[must_use]
    pub const fn new(socket_path: PathBuf) -> Self {
        Self { socket_path }
    }

    /// Send one replayable RPC request via [`RpcConnection`] with heartbeat
    /// support and automatic reconnection across planned `policyd` restarts.
    async fn call_replayable(
        &self,
        caller: &CallerIdentity,
        request: &RpcRequest<'_>,
    ) -> io::Result<RpcReply> {
        let mut last_err = None;
        for attempt in 0..MAX_RESTART_RETRIES {
            if !caller.is_alive() {
                return Err(denied("caller process exited"));
            }
            let conn_res = async {
                let mut conn = tokio::time::timeout(
                    CONNECT_TIMEOUT,
                    RpcConnection::connect(&self.socket_path),
                )
                .await
                .map_err(|_| timed_out("policyd connect timed out"))?
                .map_err(rpc_err_to_io)?;
                conn.request_within(request, RPC_READ_TIMEOUT)
                    .await
                    .map_err(rpc_err_to_io)
            }
            .await;
            match conn_res {
                Ok(reply) => return Ok(reply),
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::BrokenPipe
                            | io::ErrorKind::UnexpectedEof
                            | io::ErrorKind::NotFound
                    ) =>
                {
                    last_err = Some(err);
                    tokio::time::sleep(Duration::from_millis((50 * (attempt + 1) as u64).min(500)))
                        .await;
                }
                Err(err) => return Err(err),
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("policyd unavailable")))
    }

    /// Fetch the caller's effective remote host policy and decision generation.
    ///
    /// # Errors
    /// Returns an I/O error if `policyd` rejects the caller or cannot be
    /// reached.
    pub async fn remote_policy(&self, caller: &CallerIdentity) -> io::Result<RemotePolicySnapshot> {
        let request = RpcRequest::RemotePolicy {
            pid: caller.pid,
            pid_start_time: caller.pid_start_time,
            sandbox_session_id: caller.pinned_session().map(Cow::Borrowed),
        };
        match self.call_replayable(caller, &request).await? {
            RpcReply::RemotePolicy {
                remote_hosts,
                decision_generation,
                sandbox_session_id,
                nix_store_read_allowed,
            } => {
                caller.pin_session(sandbox_session_id);
                Ok(RemotePolicySnapshot {
                    remote_hosts,
                    decision_generation,
                    nix_store_read_allowed,
                })
            }
            other => reply_err(other, "remote_policy"),
        }
    }

    /// Decode a wire-format DNS response observed on the remote host.
    ///
    /// # Errors
    /// Returns an I/O error if `policyd` rejects the request.
    pub async fn remote_dns(
        &self,
        caller: &CallerIdentity,
        packet: &[u8],
    ) -> io::Result<Vec<DnsMapping>> {
        let request = RpcRequest::RemoteDns {
            pid: caller.pid,
            pid_start_time: caller.pid_start_time,
            sandbox_session_id: caller.pinned_session().map(Cow::Borrowed),
            packet: Cow::Borrowed(packet),
        };
        match self.call_replayable(caller, &request).await? {
            RpcReply::RemoteDns { mappings } => Ok(mappings),
            other => reply_err(other, "remote_dns"),
        }
    }

    async fn decide(
        &self,
        caller: &CallerIdentity,
        request: &RpcRequest<'_>,
    ) -> io::Result<RemoteDecision> {
        match self.call_replayable(caller, request).await? {
            RpcReply::RemoteDecision { allowed, cacheable } => {
                Ok(RemoteDecision { allowed, cacheable })
            }
            other => reply_err(other, "remote_check"),
        }
    }

    /// Check remote operation admission or an access inside an operation,
    /// prompting if policy requires it. Returns whether it is allowed.
    ///
    /// # Errors
    /// Returns an I/O error if `policyd` rejects the request or cannot be
    /// reached.
    pub async fn remote_check(
        &self,
        caller: &CallerIdentity,
        subject: CheckSubject<'_>,
    ) -> io::Result<bool> {
        let request = check_request(caller, subject, false);
        let decision = self.decide(caller, &request).await?;
        Ok(decision.allowed == Some(true))
    }

    /// Like [`remote_check`](Self::remote_check), but report a miss instead of
    /// prompting.
    ///
    /// # Errors
    /// Returns an I/O error if `policyd` rejects the request or cannot be
    /// reached.
    pub async fn remote_probe<'a>(
        &self,
        caller: &'a CallerIdentity,
        subject: CheckSubject<'a>,
    ) -> io::Result<Probe<'a>> {
        let request = check_request(caller, subject, true);
        let RemoteDecision { allowed, cacheable } = self.decide(caller, &request).await?;
        Ok(match allowed {
            Some(allowed) => Probe::Decided { allowed, cacheable },
            None => Probe::Miss(PromptCheck(Box::new(request))),
        })
    }

    /// Prompt for the access a probe missed. Returns whether it is allowed.
    ///
    /// # Errors
    /// Returns an I/O error if `policyd` rejects the request or cannot be
    /// reached.
    pub async fn remote_prompt<'a>(
        &self,
        caller: &'a CallerIdentity,
        PromptCheck(mut request): PromptCheck<'a>,
    ) -> io::Result<bool> {
        if let RpcRequest::RemoteCheck {
            sandbox_session_id,
            probe,
            ..
        } = &mut *request
        {
            *probe = false;
            if sandbox_session_id.is_none() {
                *sandbox_session_id = caller.pinned_session().map(Cow::Borrowed);
            }
        }
        let decision = self.decide(caller, &request).await?;
        Ok(decision.allowed == Some(true))
    }
}
