//! JSON-line policyd client helpers.

use std::{
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    time::Duration,
};

use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{
        UnixStream,
        unix::{OwnedReadHalf, OwnedWriteHalf},
    },
    time,
};

use crate::rpc::{HEARTBEAT_FIELD, RpcMessage, RpcReply, RpcRequest};

/// Errors returned by the policyd JSON-line RPC client.
///
/// Every variant is terminal for the connection: after any error the caller
/// should treat the socket as unusable rather than retrying on it.
#[derive(Debug, thiserror::Error)]
pub enum RpcClientError {
    /// policyd stayed silent for longer than the configured timeout. While it
    /// works on a request it sends heartbeats, so this means it is gone or
    /// stuck, not merely waiting for a user.
    #[error("policyd RPC timed out")]
    Timeout,

    /// policyd closed the connection before sending a reply.
    #[error("policyd closed connection")]
    Closed,

    /// policyd replied, but with a message that does not match the request.
    #[error("policyd returned an unexpected reply: {0}")]
    UnexpectedReply(&'static str),

    /// The reply line could not be parsed as valid JSON.
    #[error("invalid JSON from policyd")]
    InvalidJson(#[from] serde_json::Error),

    /// An underlying I/O error from the Unix socket.
    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// The connected peer is not a trusted policyd process.
    #[error("policyd socket listener is untrusted")]
    UntrustedPeer,
}

const RETAINED_BUF_CAP: usize = 64 * 1024;

/// Connected policyd session (typestate: socket is open).
pub struct RpcConnection {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
    read_buf: Vec<u8>,
    write_buf: Vec<u8>,
}

impl RpcConnection {
    /// Connect to a policyd Unix socket.
    ///
    /// # Errors
    /// Returns [`RpcClientError::Io`] if the socket cannot be opened.
    pub async fn connect(socket_path: impl AsRef<Path>) -> Result<Self, RpcClientError> {
        Self::connect_inner(socket_path, ListenerTrust::Any).await
    }

    /// Connect to a policyd Unix socket and reject a listener that runs as
    /// our own uid.
    ///
    /// Jail-side policy clients use this so a sandbox-resident impostor
    /// listener (which would answer policy requests itself) is rejected at
    /// connect time, before any request is issued.
    ///
    /// # Errors
    /// Returns [`RpcClientError::UntrustedPeer`] when the listener runs as
    /// the connecting uid, or [`RpcClientError::Io`] if the socket cannot be
    /// opened.
    pub async fn connect_trusted(socket_path: impl AsRef<Path>) -> Result<Self, RpcClientError> {
        Self::connect_inner(socket_path, ListenerTrust::OtherUid).await
    }

    async fn connect_inner(
        socket_path: impl AsRef<Path>,
        trust: ListenerTrust,
    ) -> Result<Self, RpcClientError> {
        let stream = UnixStream::connect(socket_path).await?;

        if matches!(trust, ListenerTrust::OtherUid) && !peer_is_trusted_non_local(&stream) {
            return Err(RpcClientError::UntrustedPeer);
        }

        let (reader, writer) = stream.into_split();

        Ok(Self {
            reader: BufReader::new(reader),
            writer,
            read_buf: Vec::new(),
            write_buf: Vec::new(),
        })
    }

    /// Whether the peer has closed or reset the connection while it sat idle.
    ///
    /// Peeks without consuming or blocking, so unread bytes stay available to
    /// [`read_message`](Self::read_message). Pending data means the peer is
    /// still there.
    fn peer_has_closed(&self) -> bool {
        use nix::{
            errno::Errno,
            sys::socket::{MsgFlags, recv},
        };

        let stream: &UnixStream = self.reader.get_ref().as_ref();
        let mut probe = [0_u8; 1];
        let flags = MsgFlags::MSG_PEEK | MsgFlags::MSG_DONTWAIT;

        match recv(stream.as_raw_fd(), &mut probe, flags) {
            Ok(received) => received == 0,
            Err(Errno::EAGAIN | Errno::EINTR) => false,
            Err(_) => true,
        }
    }

    /// Write a serialized RPC request to the connection.
    ///
    /// The request does not ask for heartbeats; [`request`](Self::request)
    /// and [`request_within`](Self::request_within) do.
    ///
    /// # Errors
    /// Returns [`RpcClientError::InvalidJson`] if serialization fails, or
    /// [`RpcClientError::Io`] if the write fails.
    pub async fn write_request(&mut self, req: &RpcRequest<'_>) -> Result<(), RpcClientError> {
        self.write_buf.clear();
        serde_json::to_writer(&mut self.write_buf, req)?;
        self.write_buf.push(b'\n');
        self.write_buf_line().await
    }

    async fn write_buf_line(&mut self) -> Result<(), RpcClientError> {
        let result = self.writer.write_all(&self.write_buf).await;
        if self.write_buf.capacity() > RETAINED_BUF_CAP {
            self.write_buf.shrink_to(RETAINED_BUF_CAP);
        }
        result?;
        self.writer.flush().await?;
        Ok(())
    }

    /// Read the next message from the connection.
    ///
    /// # Errors
    /// Returns [`RpcClientError::Closed`] if the connection is closed by the
    /// peer, [`RpcClientError::InvalidJson`] if the message is not valid
    /// JSON, or [`RpcClientError::Io`] on I/O errors.
    pub async fn read_message(&mut self) -> Result<RpcMessage, RpcClientError> {
        self.read_buf.clear();
        if self.reader.read_until(b'\n', &mut self.read_buf).await? == 0
            || !self.read_buf.ends_with(b"\n")
        {
            return Err(RpcClientError::Closed);
        }
        let parsed = crate::rpc::decode_rpc_message(self.read_buf.trim_ascii());
        if self.read_buf.capacity() > RETAINED_BUF_CAP {
            self.read_buf.shrink_to(RETAINED_BUF_CAP);
        }
        Ok(parsed?)
    }

    /// Read until a reply arrives, skipping heartbeats and pushes. With
    /// `silence` set, every line restarts that limit.
    async fn read_reply(&mut self, silence: Option<Duration>) -> Result<RpcReply, RpcClientError> {
        loop {
            let message = match silence {
                Some(silence) => time::timeout(silence, self.read_message())
                    .await
                    .map_err(|_| RpcClientError::Timeout)??,
                None => self.read_message().await?,
            };

            if let RpcMessage::Reply(reply) = message {
                return Ok(reply);
            }
        }
    }

    /// Send a request and wait for a reply, without a deadline.
    ///
    /// The request asks policyd for heartbeats, which are never returned.
    ///
    /// # Errors
    /// Returns any error from writing the request or
    /// [`read_message`](Self::read_message).
    pub async fn request(&mut self, req: &RpcRequest<'_>) -> Result<RpcReply, RpcClientError> {
        encode_heartbeat_line(req, &mut self.write_buf)?;
        self.write_buf_line().await?;
        self.read_reply(None).await
    }

    /// Send a request and wait for a reply, giving up once policyd is silent
    /// for `silence`.
    ///
    /// The limit bounds the write and then each gap between lines from
    /// policyd, not the total wait: policyd sends heartbeats while it works,
    /// and each one restarts the limit. Heartbeats are never returned.
    ///
    /// # Errors
    /// Returns [`RpcClientError::Timeout`] when the write or a gap between
    /// lines exceeds `silence`, or any error from [`request`](Self::request).
    pub async fn request_within(
        &mut self,
        req: &RpcRequest<'_>,
        silence: Duration,
    ) -> Result<RpcReply, RpcClientError> {
        encode_heartbeat_line(req, &mut self.write_buf)?;
        time::timeout(silence, self.write_buf_line())
            .await
            .map_err(|_| RpcClientError::Timeout)??;
        self.read_reply(Some(silence)).await
    }
}

/// Write the wire line of `req` into `buf`, asking for heartbeat lines while
/// policyd works.
fn encode_heartbeat_line(req: &RpcRequest<'_>, buf: &mut Vec<u8>) -> Result<(), RpcClientError> {
    buf.clear();
    serde_json::to_writer(&mut *buf, req)?;

    // Every request serializes as a JSON object with its `op` first.
    let object_end = buf.pop();
    debug_assert_eq!(object_end, Some(b'}'));
    buf.extend_from_slice(b",\"");
    buf.extend_from_slice(HEARTBEAT_FIELD.as_bytes());
    buf.extend_from_slice(b"\":true}\n");

    Ok(())
}

/// Whether the listener on a connected Unix socket runs as a host process
/// other than our own uid.
///
/// policyd runs outside the sandbox as a host identity that never equals the
/// sandbox user; a listener answering on the sandbox uid is an impostor
/// planted to answer policy requests itself. A peer-credential read failure
/// is treated as untrusted so the client fails closed.
fn peer_is_trusted_non_local(stream: &UnixStream) -> bool {
    match nix::sys::socket::getsockopt(stream, nix::sys::socket::sockopt::PeerCredentials) {
        Ok(creds) => creds.uid() != nix::unistd::geteuid().as_raw(),
        Err(_) => false,
    }
}

/// Which listeners a connection accepts.
#[derive(Clone, Copy)]
enum ListenerTrust {
    /// Whoever listens on the socket.
    Any,
    /// Only a listener running as another uid than ours.
    OtherUid,
}

/// Persistent sequential policyd client.
///
/// A request uses the current connection, establishing it lazily on the first
/// request. Requests are intentionally sequential (`&mut self`), so a reply
/// can never be attributed to the wrong request. A reused connection whose
/// peer closed it while idle (for example across a policyd restart) is
/// replaced by a fresh one before anything is written, so nothing is sent
/// twice. Any transport, framing, JSON, or timeout failure discards the
/// connection. When policyd closes the connection before replying, a
/// request that [`RpcRequest::is_replayable`] is sent once more on a fresh
/// connection, with a fresh timeout; any other failed request is never
/// replayed, because its bytes may have reached policyd and retrying could
/// duplicate a one-shot approval.
pub struct PersistentRpcClient {
    socket_path: PathBuf,
    /// Open and idle: no reply is outstanding on it.
    connection: Option<RpcConnection>,
    trust: ListenerTrust,
}

impl PersistentRpcClient {
    /// Create a disconnected client that will connect to `socket_path` lazily.
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            connection: None,
            trust: ListenerTrust::Any,
        }
    }

    /// Create a lazy client that rejects a policy socket whose listener runs
    /// as the connecting uid.
    ///
    /// Jail-side enforcement processes (the syscall broker, fs-arm, D-Bus
    /// proxy) use this so a sandbox-resident impostor listener is never used
    /// as the policy authority. The rejection happens on the timed persistent
    /// connection, so a briefly absent policyd still retries lazily instead of
    /// aborting at startup.
    #[must_use]
    pub fn new_trusted(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            trust: ListenerTrust::OtherUid,
            ..Self::new(socket_path)
        }
    }

    /// Discard the current connection after a protocol-level mismatch.
    pub fn invalidate(&mut self) {
        self.connection = None;
    }

    /// Send one request over the persistent connection.
    ///
    /// `timeout` is the longest silence tolerated from policyd, not a bound
    /// on the whole request: it applies to connecting, writing, and each gap
    /// between lines from policyd. While policyd works on a request (for
    /// example a prompt waiting behind another dialog) it sends heartbeats,
    /// each of which restarts the timeout. After an error, or when the
    /// returned future is dropped before it finishes, the next call starts
    /// with a fresh socket.
    ///
    /// # Errors
    /// Returns a policyd RPC or timeout error.
    pub async fn request(
        &mut self,
        req: &RpcRequest<'_>,
        timeout: Duration,
    ) -> Result<RpcReply, RpcClientError> {
        let result = self.exchange(req, timeout).await;

        if matches!(result, Err(RpcClientError::Closed)) && req.is_replayable() {
            return self.exchange(req, timeout).await;
        }

        result
    }

    /// Write `req` and read its reply. The connection is kept only once the
    /// reply is read: one that still owes a reply would answer the next
    /// request with it.
    async fn exchange(
        &mut self,
        req: &RpcRequest<'_>,
        timeout: Duration,
    ) -> Result<RpcReply, RpcClientError> {
        let mut connection = time::timeout(timeout, self.take_connection())
            .await
            .map_err(|_| RpcClientError::Timeout)??;
        let reply = connection.request_within(req, timeout).await?;
        self.connection = Some(connection);
        Ok(reply)
    }

    /// The idle connection, or a new one when there is none or policyd closed
    /// it.
    async fn take_connection(&mut self) -> Result<RpcConnection, RpcClientError> {
        let idle = self
            .connection
            .take()
            .filter(|connection| !connection.peer_has_closed());
        match idle {
            Some(connection) => Ok(connection),
            None => RpcConnection::connect_inner(&self.socket_path, self.trust).await,
        }
    }
}

/// Open a connection, send a request, and wait for a reply.
///
/// `timeout` is the longest silence tolerated from policyd, as for
/// [`PersistentRpcClient::request`].
///
/// # Errors
/// Returns [`RpcClientError::Timeout`] if connecting, writing, or a gap
/// between lines from policyd exceeds `timeout`, or any error from
/// [`RpcConnection::connect`] or [`RpcConnection::request_within`].
pub async fn policy_rpc(
    socket_path: impl AsRef<Path>,
    req: RpcRequest<'_>,
    timeout: Duration,
) -> Result<RpcReply, RpcClientError> {
    let mut conn = time::timeout(timeout, RpcConnection::connect(socket_path))
        .await
        .map_err(|_| RpcClientError::Timeout)??;
    conn.request_within(&req, timeout).await
}
