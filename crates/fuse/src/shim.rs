//! The sandbox side: what a `fusermount3` does for a FUSE client, carried out
//! by asking policyd to mount in this sandbox's mount namespace.

use std::{
    borrow::Cow,
    io::{self, Write},
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::net::UnixStream,
    },
    path::{Path, PathBuf},
    time::Duration,
};

use agent_sandbox_core::{HEARTBEAT_FIELD, RequestContext, RpcMessage, RpcReply, RpcRequest};
use agent_sandbox_sysutil::{recv_with_fds, send_fd};
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use rustix::process::getuid;
use thiserror::Error;

/// How long policyd may stay silent before the shim gives up. It heartbeats
/// every ten seconds while a mount waits on an approval prompt.
const SILENCE_LIMIT: Duration = Duration::from_secs(60);

/// Most bytes of replies read before the shim gives up.
const MAX_REPLY_BYTES: usize = 1 << 20;

/// Why the shim failed.
#[derive(Debug, Error)]
pub enum ShimError {
    /// Talking to policyd failed.
    #[error("cannot reach the agent-sandbox policy daemon: {0}")]
    Socket(#[from] io::Error),

    /// The listener on the policy socket runs as the sandbox user.
    #[error("the policy socket is not served by the policy daemon")]
    UntrustedListener,

    /// policyd refused or could not do the request.
    #[error("{0}")]
    Refused(String),

    /// policyd's reply did not match the request.
    #[error("unexpected reply from the agent-sandbox policy daemon")]
    Protocol,
}

/// Where the shim reaches policyd and who it speaks for.
#[derive(Debug, Clone)]
pub struct Endpoint {
    /// The sandbox policy socket.
    pub socket: PathBuf,

    /// The request context: session id, pid and uid.
    pub ctx: RequestContext<'static>,

    /// Refuse a listener running as the calling uid, which would be an
    /// impostor inside the sandbox rather than the root policy daemon.
    pub require_foreign_listener: bool,
}

/// Ask policyd to mount `mountpoint` and hand the `/dev/fuse` descriptor it
/// returns to the FUSE client over `comm_fd`.
///
/// # Errors
/// [`ShimError::Refused`] with policyd's reason when the mount is refused.
pub fn mount(
    endpoint: &Endpoint,
    mountpoint: &Path,
    options: &str,
    comm_fd: BorrowedFd<'_>,
) -> Result<(), ShimError> {
    let fds = call(endpoint, &RpcRequest::FuseMount {
        mountpoint: Cow::Borrowed(mountpoint),
        options: Cow::Borrowed(options),
        ctx: endpoint.ctx.borrowed(),
    })?;
    let fuse_fd = fds.first().ok_or(ShimError::Protocol)?;
    // libfuse and go-fuse both read a message with one descriptor attached.
    Ok(send_fd(comm_fd, &[0], fuse_fd.as_fd())?)
}

/// Ask policyd to unmount `mountpoint`.
///
/// # Errors
/// [`ShimError::Refused`] with policyd's reason when the unmount is refused.
pub fn unmount(endpoint: &Endpoint, mountpoint: &Path, lazy: bool) -> Result<(), ShimError> {
    call(endpoint, &RpcRequest::FuseUnmount {
        mountpoint: Cow::Borrowed(mountpoint),
        lazy,
        ctx: endpoint.ctx.borrowed(),
    })
    .map(drop)
}

/// Block until the FUSE client closes its end of `comm_fd`, then unmount
/// lazily: the `auto_unmount` contract.
///
/// # Errors
/// [`ShimError::Refused`] when the unmount is refused.
pub fn unmount_when_client_exits(
    endpoint: &Endpoint,
    mountpoint: &Path,
    comm_fd: BorrowedFd<'_>,
) -> Result<(), ShimError> {
    let mut buf = [0_u8; 16];
    while matches!(recv_with_fds(comm_fd, &mut buf), Ok(r) if r.len > 0) {}
    unmount(endpoint, mountpoint, true)
}

/// Send one request and read lines until the reply, keeping any descriptor
/// that arrives meanwhile.
fn call(endpoint: &Endpoint, request: &RpcRequest) -> Result<Vec<OwnedFd>, ShimError> {
    let mut stream = UnixStream::connect(&endpoint.socket)?;

    if endpoint.require_foreign_listener {
        let listener = getsockopt(&stream, PeerCredentials).map_err(io::Error::from)?;

        if listener.uid() == getuid().as_raw() {
            return Err(ShimError::UntrustedListener);
        }
    }

    stream.set_read_timeout(Some(SILENCE_LIMIT))?;

    // The mount may wait on a filesystem approval prompt, so ask for
    // heartbeats and bound the silence instead of the whole wait.
    let mut req_buf = serde_json::to_vec(request).map_err(io::Error::from)?;
    let object_end = req_buf.pop();
    debug_assert_eq!(object_end, Some(b'}'));
    req_buf.extend_from_slice(b",\"");
    req_buf.extend_from_slice(HEARTBEAT_FIELD.as_bytes());
    req_buf.extend_from_slice(b"\":true}\n");
    stream.write_all(&req_buf)?;

    let mut pending = Vec::new();
    let mut fds = Vec::new();
    let mut buf = [0_u8; 4096];

    loop {
        let received = recv_with_fds(&stream, &mut buf).map_err(|err| match err.kind() {
            io::ErrorKind::WouldBlock => io::Error::new(
                io::ErrorKind::TimedOut,
                "the policy daemon stopped responding",
            ),
            _ => err,
        })?;

        fds.extend(received.fds);

        if received.len == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }

        pending.extend_from_slice(&buf[..received.len]);

        if pending.len() > MAX_REPLY_BYTES {
            return Err(ShimError::Protocol);
        }

        while let Some(end) = pending.iter().position(|byte| *byte == b'\n') {
            let parsed = {
                let slice = pending[..end].trim_ascii();
                if slice.is_empty() {
                    pending.drain(..=end);
                    continue;
                }
                serde_json::from_slice::<RpcMessage>(slice).map_err(|_| ShimError::Protocol)
            };
            pending.drain(..=end);

            if let RpcMessage::Reply(reply) = parsed? {
                return match reply {
                    RpcReply::Simple(simple) if simple.ok => Ok(fds),
                    RpcReply::Error(error) => Err(ShimError::Refused(error.error.into_owned())),
                    _ => Err(ShimError::Protocol),
                };
            }
        }
    }
}
