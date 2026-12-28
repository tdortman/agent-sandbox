//! Unix-socket D-Bus relay with policy checks.

macro_rules! rpc_call {
    ($policy:expr, $req:expr, $timeout:expr, $label:expr, $pat:pat $(if $guard:expr)? => $out:expr) => {
        match $policy.request(&$req, $timeout).await {
            Ok($pat) $(if $guard)? => Some($out),
            Ok(other) => {
                tracing::warn!(reply = %other, "{}: unexpected policyd reply", $label);
                None
            }
            Err(error) => {
                tracing::warn!(%error, "{}: policyd RPC failed; denying", $label);
                None
            }
        }
    };
}

mod raw_socket;
mod secrets;

use std::{
    borrow::Cow,
    collections::HashMap,
    ffi::OsStr,
    fs, io,
    io::{IoSlice, IoSliceMut},
    net::{Ipv4Addr, Ipv6Addr},
    num::NonZeroU32,
    os::{
        fd::AsRawFd as _,
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use agent_sandbox_core::{
    StackBuf, WireDbusFdMetadata, WireDbusTarget, WireStringList, peer_cred_unix, peer_exited,
    policy::{DbusBus, DbusFdMetadata, DbusMessageKind, DbusTarget},
    rpc::{RequestContext, RpcReply, RpcRequest},
    rpc_client::PersistentRpcClient,
};
use futures_util::StreamExt;
use nix::sys::socket::{
    ControlMessageOwned, MsgFlags, UnixCredentials, recvmsg, setsockopt, sockopt,
};
use serde::{Deserialize, Serialize};
use tokio::{
    io::Interest,
    net::{UnixListener, UnixStream},
};
use tracing::{debug, info};
use url::{Host, Url};
use zbus::{
    Connection, Guid, MatchRule, MessageStream,
    connection::Builder,
    message::{Flags, Message, Type},
    wire::{Endian, Structure, Variant, serialized::Context},
};

pub(crate) const DBUS_PATH: &str = "/org/freedesktop/DBus";
pub(crate) const DBUS_IFACE: &str = "org.freedesktop.DBus";
const MONITORING_IFACE: &str = "org.freedesktop.DBus.Monitoring";
pub(crate) const PROPERTIES_IFACE: &str = "org.freedesktop.DBus.Properties";
pub(crate) const ERROR_ACCESS_DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";
/// Longest name the bus accepts, in bytes.
const NAME_BYTES: usize = 255;
// shortcut: a larger body carries no arguments, so a `Properties.Set` of a
// larger value matches no rule that names arguments; decode the leading
// strings alone if that bites.
const ARGUMENT_BODY_BYTES: usize = 4096;
// Longest silence tolerated from policyd for one RPC; policyd heartbeats
// while an approval pends. Still exceeds the default approval wait (up to
// 60 s for a UI to register plus 300 s) for a policyd that predates them.
pub(crate) const POLICY_TIMEOUT: Duration = Duration::from_secs(365);
const BRIDGE_TIMEOUT: Duration = Duration::from_secs(5);
const PORTAL_DESTINATION: &str = "org.freedesktop.portal.Desktop";
const PORTAL_PATH: &str = "/org/freedesktop/portal/desktop";
const OPEN_URI_IFACE: &str = "org.freedesktop.portal.OpenURI";
const OPEN_URI: &str = "OpenURI";

/// Configuration for the D-Bus relay listener.
#[derive(Debug, Clone)]
pub struct RelayConfig {
    /// Unix socket path the relay listens on.
    pub listen: PathBuf,
    /// Upstream D-Bus address to relay to.
    pub upstream_address: String,
    /// Socket path of the policy daemon RPC endpoint.
    pub policy_socket: PathBuf,
    /// Which bus (session/system) the relay handles.
    pub bus: DbusBus,
    /// Request context attributed to the relay's own policy checks.
    pub context: RequestContext<'static>,
    /// File that receives a newline once the listener accepts connections,
    /// so a launcher can wait on it instead of polling for the socket.
    pub ready: Option<PathBuf>,
}

impl RelayConfig {
    /// Create a `RelayConfig`.
    ///
    /// Uses the session bus and a default [`RequestContext`]; override
    /// `bus` and `context` as needed.
    #[must_use]
    pub fn new(
        listen: impl Into<PathBuf>,
        upstream_address: impl Into<String>,
        policy_socket: impl Into<PathBuf>,
    ) -> Self {
        Self {
            listen: listen.into(),
            upstream_address: upstream_address.into(),
            policy_socket: policy_socket.into(),
            bus: DbusBus::Session,
            context: RequestContext::default(),
            ready: None,
        }
    }
}

/// Extract a borrowing policy target from a message and its already-read
/// header for RPC serialization without allocating for signature or naming
/// arguments.
#[must_use]
pub fn wire_target_from_message<'a>(
    message: &'a Message,
    header: &'a zbus::message::Header<'a>,
    bus: DbusBus,
    sig_buf: &'a mut StackBuf<260>,
) -> WireDbusTarget<'a> {
    let kind = match message.message_type() {
        Type::MethodCall => DbusMessageKind::MethodCall,
        Type::MethodReturn => DbusMessageKind::MethodReturn,
        Type::Error => DbusMessageKind::Error,
        Type::Signal => DbusMessageKind::Signal,
    };
    let interface = header.interface().map_or("", |i| i.as_str());
    let member = header.member().map_or("", |m| m.as_str());
    let arguments = if kind == DbusMessageKind::MethodCall {
        naming_arguments_wire(message, naming_argument_count(interface, member))
    } else {
        WireStringList::empty()
    };
    let fd_count = header.unix_fds().unwrap_or(0) as usize;
    let fd_metadata = std::iter::repeat_with(|| WireDbusFdMetadata {
        kind: Cow::Borrowed("unknown"),
        read_only: false,
    })
    .take(fd_count)
    .collect();
    sig_buf.clear();
    let signature = if std::fmt::Write::write_fmt(sig_buf, format_args!("{}", header.signature()))
        .is_ok()
        && let Ok(text) = sig_buf.as_str()
    {
        Cow::Borrowed(text)
    } else {
        Cow::Owned(header.signature().to_string())
    };
    WireDbusTarget {
        bus,
        destination: Cow::Borrowed(header.destination().map_or("", |d| d.as_str())),
        object_path: Cow::Borrowed(header.path().map_or("", |p| p.as_str())),
        interface: Cow::Borrowed(interface),
        member: Cow::Borrowed(member),
        message_kind: kind,
        signature,
        fd_metadata,
        any_fd_metadata: false,
        arguments,
    }
}

fn is_valid_dbus_name(text: &str) -> bool {
    (1..=NAME_BYTES).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b':'))
}

fn naming_arguments_wire(message: &Message, count: usize) -> WireStringList<'_> {
    if count == 0 {
        return WireStringList::empty();
    }
    let data = message.data();
    let context = data.context();
    let full = data.bytes();
    let body_offset = fields_end(full, context).next_multiple_of(8);
    if body_offset > full.len() {
        return WireStringList::empty();
    }
    let bytes = &full[body_offset..];
    if bytes.len() > ARGUMENT_BODY_BYTES {
        return WireStringList::empty();
    }
    let mut cursor = 0_usize;
    let mut list = WireStringList::empty();
    for _ in 0..count {
        let aligned = cursor.next_multiple_of(4);
        let Some(end_len) = aligned.checked_add(4) else {
            return WireStringList::empty();
        };
        if end_len > bytes.len() {
            return WireStringList::empty();
        }
        let len = read_word(bytes, aligned, context) as usize;
        let Some(str_end) = end_len.checked_add(len) else {
            return WireStringList::empty();
        };
        if str_end >= bytes.len() || bytes[str_end] != 0 {
            return WireStringList::empty();
        }
        let Ok(text) = std::str::from_utf8(&bytes[end_len..str_end]) else {
            return WireStringList::empty();
        };
        if !is_valid_dbus_name(text) {
            return WireStringList::empty();
        }
        list.push(Cow::Borrowed(text));
        cursor = str_end + 1;
    }
    list
}

/// Extract the structured policy target from a message.
#[must_use]
pub fn target_from_message(message: &Message, bus: DbusBus) -> DbusTarget {
    let h = message.header();
    let kind = match message.message_type() {
        Type::MethodCall => DbusMessageKind::MethodCall,
        Type::MethodReturn => DbusMessageKind::MethodReturn,
        Type::Error => DbusMessageKind::Error,
        Type::Signal => DbusMessageKind::Signal,
    };
    let interface = h.interface().map_or_default(ToString::to_string);
    let member = h.member().map_or_default(ToString::to_string);
    let arguments = if kind == DbusMessageKind::MethodCall {
        naming_arguments(message, naming_argument_count(&interface, &member))
    } else {
        Vec::new()
    };
    DbusTarget {
        bus,
        destination: h.destination().map_or_default(ToString::to_string),
        object_path: h.path().map_or_default(ToString::to_string),
        interface,
        member,
        message_kind: kind,
        signature: h.signature().to_string(),
        fd_metadata: std::iter::repeat_with(|| DbusFdMetadata {
            kind: "unknown".to_owned(),
            read_only: false,
        })
        .take(h.unix_fds().unwrap_or(0) as usize)
        .collect(),
        any_fd_metadata: false,
        arguments,
    }
}

/// How many leading string arguments of a method name what the call acts
/// on: a bus name, or an interface and a property. Every other argument may
/// be payload and stays in the relay.
fn naming_argument_count(interface: &str, member: &str) -> usize {
    match (interface, member) {
        (
            DBUS_IFACE,
            "StartServiceByName"
            | "GetNameOwner"
            | "NameHasOwner"
            | "ListQueuedOwners"
            | "GetConnectionUnixUser"
            | "GetConnectionUnixProcessID"
            | "GetConnectionCredentials",
        )
        | (PROPERTIES_IFACE, "GetAll") => 1,
        (PROPERTIES_IFACE, "Get" | "Set") => 2,
        _ => 0,
    }
}

/// The first `count` arguments of a message, when each is a D-Bus name.
///
/// Anything else yields none: a target never carries text its sender could
/// shape into a glob or a line of its own in a prompt.
fn naming_arguments(message: &Message, count: usize) -> Vec<String> {
    let body = message.body();
    if count == 0 || body.len() > ARGUMENT_BODY_BYTES {
        return Vec::new();
    }
    let Ok(args) = body.deserialize::<Structure<'_>>() else {
        return Vec::new();
    };
    let fields = args.fields();
    if fields.len() < count {
        return Vec::new();
    }
    let valid = fields.iter().take(count).all(|a| match a {
        // Whether `text` is made of the characters of bus, interface and
        // member names.
        Variant::Str(n) => {
            (1..=NAME_BYTES).contains(&n.len())
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b':'))
        }
        _ => false,
    });
    if !valid {
        return Vec::new();
    }
    let mut names = Vec::with_capacity(count);
    for a in fields.iter().take(count) {
        if let Variant::Str(n) = a {
            names.push(n.to_string());
        }
    }
    names
}

/// Start accepting relay clients until the listener fails.
///
/// # Errors
/// Returns an I/O or D-Bus error if the listener cannot be created or a
/// connection cannot be established.
pub async fn run(config: RelayConfig) -> Result<(), RelayError> {
    if config.listen.exists() {
        tokio::fs::remove_file(&config.listen).await?;
    }
    let listener = UnixListener::bind(&config.listen)?;
    // Every client's bytes then name the process that sent them.
    setsockopt(&listener, sockopt::PassCred, &true).map_err(io::Error::from)?;
    info!(path = %config.listen.display(), "D-Bus relay listening");
    if let Some(ready) = &config.ready {
        fs::write(ready, b"\n")?;
    }
    let config = Arc::new(config);
    loop {
        let (stream, _) = listener.accept().await?;
        let config = Arc::clone(&config);
        tokio::spawn(async move {
            if let Err(error) = handle_client(stream, &config).await {
                debug!(%error, "D-Bus relay client closed");
            }
        });
    }
}

#[derive(Debug, thiserror::Error)]
/// Errors returned by the relay.
pub enum RelayError {
    /// An I/O error occurred.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// A D-Bus error occurred.
    #[error("D-Bus error: {0}")]
    Dbus(#[from] zbus::Error),
    /// A D-Bus message was invalid.
    #[error("invalid D-Bus message: {0}")]
    Message(String),
}

/// The process that sent the client's first byte, which stays queued.
///
/// A sandbox's syscall broker connects on behalf of its programs, so the
/// connection's credentials name the broker, not the caller. `None` when the
/// client closed without sending anything.
async fn sender_pid(socket: &UnixStream) -> io::Result<Option<u32>> {
    socket
        .async_io(Interest::READABLE, || {
            let mut byte = [0u8; 1];
            let mut bytes = [IoSliceMut::new(&mut byte)];
            let mut ancillary = nix::cmsg_space!(UnixCredentials);
            let message = recvmsg::<()>(
                socket.as_raw_fd(),
                &mut bytes,
                Some(&mut ancillary),
                MsgFlags::MSG_PEEK,
            )?;
            Ok(message.cmsgs()?.find_map(|control| match control {
                ControlMessageOwned::ScmCredentials(sender) => u32::try_from(sender.pid()).ok(),
                _ => None,
            }))
        })
        .await
}

async fn handle_client(client_socket: UnixStream, config: &RelayConfig) -> Result<(), RelayError> {
    let creds = peer_cred_unix(&client_socket)
        .ok_or_else(|| RelayError::Message("cannot read D-Bus peer credentials".to_owned()))?;
    let sender = sender_pid(&client_socket).await?;
    setsockopt(&client_socket, sockopt::PassCred, &false).map_err(io::Error::from)?;
    // A terminal opener runs outside the sandbox. Its own working directory
    // is not the project whose policy should govern the request.
    let pid = if config.context.uid == Some(creds.uid)
        && is_unsandboxed_relay_binary(&client_socket, creds.pid)
    {
        std::process::id()
    } else {
        sender.unwrap_or(creds.pid)
    };
    let context = RequestContext {
        pid: Some(pid),
        uid: Some(creds.uid),
        ..config.context.borrowed()
    };

    let client_raw = raw_socket::RawUnixSocket::connected(client_socket);
    let client_writer = client_raw.writer;
    let client_stream = Builder::socket(client_raw.socket)
        .p2p()
        .server(Guid::generate())
        .build_message_stream()
        .await?;
    let upstream_raw = raw_socket::RawUnixSocket::connect_address(&config.upstream_address)
        .await?
        .ok_or_else(|| {
            RelayError::Message("upstream D-Bus address must be a Unix socket".to_owned())
        })?;
    let upstream_writer = upstream_raw.writer;
    let upstream_stream = Builder::socket(upstream_raw.socket)
        .build_message_stream()
        .await?;
    let mut policy = PersistentRpcClient::new_trusted(config.policy_socket.clone());
    relay_loop(
        client_stream,
        client_writer,
        upstream_stream,
        upstream_writer,
        &mut policy,
        config,
        &context,
    )
    .await
}

async fn relay_loop(
    mut client_stream: MessageStream,
    client_writer: raw_socket::SharedUnixWriter,
    mut upstream_stream: MessageStream,
    upstream_writer: raw_socket::SharedUnixWriter,
    policy: &mut PersistentRpcClient,
    config: &RelayConfig,
    context: &RequestContext<'_>,
) -> Result<(), RelayError> {
    let client_conn = Connection::from(&client_stream);
    let upstream_conn = Connection::from(&upstream_stream);
    let upstream_name = upstream_conn
        .unique_name()
        .map(|name| name.as_str())
        .ok_or_else(|| RelayError::Message("upstream has no unique name".into()))?;
    let mut secrets = secrets::SecretsMediator::new(&config.upstream_address, config.bus).await?;
    let mut hello_complete = false;
    let mut calls = PendingCalls::default();

    loop {
        tokio::select! {
            msg = client_stream.next() => {
                let Some(msg) = msg else { return Ok(()); };
                let msg = msg?;
                let h = msg.header();
                let bus_call = bus_method(&h);
                if bus_call == Some("Hello") {
                    let reply = Message::method_return(&h).build(&(upstream_name,))?;
                    client_conn.send(&reply).await?;
                    hello_complete = true;
                } else if matches!(msg.message_type(), Type::MethodReturn | Type::Error) {
                    // Drop unsolicited client replies.
                } else if matches!(bus_call, Some("RequestName" | "BecomeMonitor" | "UpdateActivationEnvironment"))
                    || (bus_call == Some("AddMatch") && !is_scoped_signal_match(&msg))
                {
                    send_dbus_error(&client_conn, &msg, ERROR_ACCESS_DENIED, "blocked by agent-sandbox policy").await?;
                } else {
                    let serial = calls.next_serial();
                    match secrets.handle_client_message(&msg, serial, policy, context).await? {
                        secrets::ClientAction::ForwardWithDestination { destination, serial } => {
                            calls.forwarded(&msg, serial);
                            send_with_destination(&upstream_writer, &msg, &destination, serial).await?;
                            continue;
                        }
                        secrets::ClientAction::ForwardRebuilt(fwd) => {
                            calls.forwarded(&msg, serial);
                            upstream_writer.send_message_raw(&fwd).await?;
                            continue;
                        }
                        secrets::ClientAction::ReplyError { name, detail } => { send_dbus_error(&client_conn, &msg, name, &detail).await?; continue; }
                        secrets::ClientAction::NotSecrets => {}
                    }
                    // Match rules only subscribe this relay's upstream connection;
                    // every delivered signal still passes `policy_check` on the
                    // upstream branch.
                    if !matches!(bus_call, Some("AddMatch" | "RemoveMatch")) && !policy_check(policy, &msg, config.bus, context).await {
                        send_dbus_error(&client_conn, &msg, ERROR_ACCESS_DENIED, "blocked by agent-sandbox policy").await?;
                        continue;
                    }
                    // Bridge before the browser opens: a signed-in user can be
                    // redirected back immediately.
                    if let Some(port) = oauth_redirect_port(&msg)
                        && rpc_call!(policy, RpcRequest::BridgeLoopback { port }, BRIDGE_TIMEOUT, "BridgeLoopback", RpcReply::Simple(s) => s.ok) == Some(true)
                    {
                        info!(port, "bridged OAuth redirect port from host loopback");
                    }
                    calls.forwarded(&msg, serial);
                    send_with_serial(&upstream_writer, &msg, serial).await?;
                }
            }
            // Do not forward upstream messages (including the bus's initial
            // NameAcquired signal) until the client's Hello call has received
            // its MethodReturn.
            msg = upstream_stream.next(), if hello_complete => {
                let Some(msg) = msg else { return Ok(()); };
                let msg = msg?;
                // A reply is matched by the serial the relay gave its call, and
                // handed to the client under the serial the client chose.
                let answered = if matches!(msg.message_type(), Type::MethodReturn | Type::Error) {
                    let Some(client_serial) = calls.answered(&msg) else {
                        debug!("dropping a reply to no pending call");
                        continue;
                    };
                    Some(client_serial)
                } else {
                    None
                };
                let forward = match secrets.handle_upstream_message(&msg).await? {
                    secrets::UpstreamAction::Forward(forward) => forward,
                    secrets::UpstreamAction::Drop => continue,
                    secrets::UpstreamAction::NotSecrets => {
                        if answered.is_none()
                            && (msg.message_type() == Type::MethodCall
                                || !policy_check(policy, &msg, config.bus, context).await)
                        {
                            continue;
                        }
                        Cow::Borrowed(&msg)
                    }
                };
                // Forward raw bytes verbatim via vectored writes: rebuilding a
                // header from parsed types can alter its signature.
                match answered {
                    Some(client_serial) => send_with_reply_serial(&client_writer, &forward, client_serial).await?,
                    None => client_writer.send_message_raw(&forward).await?,
                }
            }
        }
    }
}

/// The client's calls on the bus that await a reply.
///
/// The relay numbers every message it sends upstream itself: serials a client
/// picks may repeat, and a reply is matched to its call by serial alone.
#[derive(Default)]
struct PendingCalls {
    last_serial: u32,
    /// The client's serial of each pending call, by the relay's serial.
    client_serials: HashMap<NonZeroU32, NonZeroU32>,
}

impl PendingCalls {
    /// A serial no pending call holds.
    fn next_serial(&mut self) -> NonZeroU32 {
        loop {
            self.last_serial = self.last_serial.wrapping_add(1);
            if let Some(serial) = NonZeroU32::new(self.last_serial)
                && !self.client_serials.contains_key(&serial)
            {
                return serial;
            }
        }
    }

    /// Note that `message` goes upstream as `serial`.
    fn forwarded(&mut self, message: &Message, serial: NonZeroU32) {
        let primary = message.primary_header();
        if primary.msg_type() == Type::MethodCall
            && !primary.flags().contains(Flags::NO_REPLY_EXPECTED)
        {
            self.client_serials.insert(serial, primary.serial_num());
        }
    }

    /// The client's serial of the call `reply` answers, which stops pending.
    fn answered(&mut self, reply: &Message) -> Option<NonZeroU32> {
        self.client_serials.remove(&reply.header().reply_serial()?)
    }
}

async fn policy_check(
    policy: &mut PersistentRpcClient,
    msg: &Message,
    bus: DbusBus,
    context: &RequestContext<'_>,
) -> bool {
    let header = msg.header();
    let mut sig_buf = StackBuf::<260>::new();
    let req = RpcRequest::CheckDbus {
        target: wire_target_from_message(msg, &header, bus, &mut sig_buf),
        ctx: context.borrowed(),
    };
    rpc_call!(policy, req, POLICY_TIMEOUT, "CheckDbus", RpcReply::DbusCheck(r) => r.ok && r.verdict.allowed).unwrap_or(false)
}

/// Body of `org.freedesktop.portal.OpenURI.OpenURI`.
#[derive(Debug, Serialize, Deserialize, zbus::Type)]
struct OpenUriCall<'a> {
    parent_window: &'a str,
    uri: &'a str,
    #[serde(borrow)]
    options: HashMap<&'a str, Variant<'a>>,
}

/// Open a clicked OAuth link through the session relay of the sandbox
/// launcher running under the terminal's foreground process.
///
/// Returns `false` for other links or when no launcher with a matching relay
/// runs under it.
///
/// # Errors
///
/// Returns an error if the relay cannot forward the request or policy denies
/// it.
pub async fn open_terminal_oauth(foreground: u32, uri: String) -> Result<bool, RelayError> {
    if oauth_url_port(&uri).is_none_or(|p| p < 1024) {
        return Ok(false);
    }
    let Some(stream) = terminal_relay(foreground).await? else {
        return Ok(false);
    };
    Builder::unix_stream(stream.into_std()?)
        .build()
        .await?
        .call_method(
            Some(PORTAL_DESTINATION),
            PORTAL_PATH,
            Some(OPEN_URI_IFACE),
            OPEN_URI,
            &OpenUriCall {
                parent_window: "",
                uri: &uri,
                options: HashMap::new(),
            },
        )
        .await?;
    Ok(true)
}

async fn terminal_relay(foreground: u32) -> io::Result<Option<UnixStream>> {
    let uid = fs::metadata("/proc/self")?.uid();
    if !fs::metadata(format!("/proc/{foreground}")).is_ok_and(|m| m.uid() == uid) {
        return Ok(None);
    }
    let exe = std::env::current_exe()?;
    // The launcher starts its session and system relays as direct children,
    // but an agent host such as `tern acp` may sit between the foreground
    // process and the launcher. The nearest generation holding a session
    // relay wins, which leaves out sandboxes nested inside that session.
    let mut generation = vec![foreground];
    loop {
        let mut children = Vec::new();
        for pid in generation {
            children.extend(child_pids(pid)?);
        }
        if children.is_empty() {
            return Ok(None);
        }
        let mut relay = None;
        for pid in &children {
            // Sessions started before an upgrade keep running the relay from
            // its old store path, so only the executable name is compared.
            if !fs::read_link(format!("/proc/{pid}/exe"))
                .is_ok_and(|p| p.file_name() == exe.file_name())
            {
                continue;
            }
            let Ok(cmdline) = fs::read(format!("/proc/{pid}/cmdline")) else {
                continue;
            };
            let Some(path) = session_relay_path(&cmdline) else {
                continue;
            };
            let stream = UnixStream::connect(path).await?;
            if !peer_cred_unix(&stream).is_some_and(|p| p.pid == *pid && p.uid == uid) {
                return Err(io::Error::other("session relay peer changed"));
            }
            if relay.replace(stream).is_some() {
                return Err(io::Error::other(
                    "multiple session relays for the terminal job",
                ));
            }
        }
        if relay.is_some() {
            return Ok(relay);
        }
        generation = children;
    }
}

/// Children of every thread of `pid`; none once the process is gone.
fn child_pids(pid: u32) -> io::Result<Vec<u32>> {
    let mut out = Vec::new();
    let tasks = match fs::read_dir(format!("/proc/{pid}/task")) {
        Ok(tasks) => tasks,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e),
    };
    for task in tasks {
        match fs::read_to_string(task?.path().join("children")) {
            Ok(list) => out.extend(
                list.split_whitespace()
                    .filter_map(|s| s.parse::<u32>().ok()),
            ),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

/// Whether the peer of `socket` runs this very executable, by device and
/// inode, in this process's mount namespace.
///
/// The executable alone is not proof: a sandboxed process can run the same
/// binary, or hand its connection to one. A sandbox always has its own mount
/// namespace, which a sandboxed process cannot rejoin. The peer must also
/// still be running after its `/proc` entries were read, so a recycled pid
/// is not mistaken for it.
fn is_unsandboxed_relay_binary(socket: &UnixStream, pid: u32) -> bool {
    let same = |self_path: &str, entry: &str| {
        let Some(peer_path) = StackBuf::<32>::try_fmt(format_args!("/proc/{pid}/{entry}")) else {
            return false;
        };
        let (Ok(a), Ok(b)) = (fs::metadata(self_path), fs::metadata(peer_path.as_path())) else {
            return false;
        };
        a.dev() == b.dev() && a.ino() == b.ino()
    };
    same("/proc/self/exe", "exe") && same("/proc/self/ns/mnt", "ns/mnt") && !peer_exited(socket)
}

fn session_relay_path(cmdline: &[u8]) -> Option<&Path> {
    let mut args = cmdline.strip_suffix(&[0])?.split(|b| *b == 0).skip(1);
    let mut listen = None;
    let mut session = false;
    while let (Some(arg), Some(val)) = (args.next(), args.next()) {
        match arg {
            b"--listen" => listen = Some(Path::new(OsStr::from_bytes(val))),
            b"--bus" => session = val == b"session",
            _ => {}
        }
    }
    listen.filter(|p| session && p.is_absolute())
}

/// Loopback port of the OAuth `redirect_uri` in a URL sent to the portal's
/// `OpenURI`. The host browser delivers the authorization code to that port,
/// while the client listens on the sandbox's own loopback.
fn oauth_redirect_port(message: &Message) -> Option<u16> {
    let h = message.header();
    if h.interface()?.as_str() != OPEN_URI_IFACE || h.member()?.as_str() != OPEN_URI {
        return None;
    }
    let body = message.body();
    oauth_url_port(body.deserialize::<OpenUriCall<'_>>().ok()?.uri)
}

fn oauth_url_port(uri: &str) -> Option<u16> {
    let url = Url::parse(uri).ok()?;
    let (_, raw) = url.query_pairs().find(|(k, _)| k == "redirect_uri")?;
    let redir = Url::parse(&raw).ok()?;
    let loopback = match redir.host()? {
        Host::Domain(d) => d == "localhost",
        Host::Ipv4(ip) => ip == Ipv4Addr::LOCALHOST,
        Host::Ipv6(ip) => ip == Ipv6Addr::LOCALHOST,
    };
    (matches!(url.scheme(), "http" | "https") && redir.scheme() == "http" && loopback)
        .then(|| redir.port())
        .flatten()
}

async fn send_dbus_error(
    conn: &Connection,
    msg: &Message,
    err: &str,
    detail: &str,
) -> Result<(), zbus::Error> {
    conn.send(&Message::error(&msg.header(), err).build(&(detail,))?)
        .await
}

/// Accept signal subscriptions narrowed to a sender or interface.
///
/// An accepted rule cannot observe messages addressed to other connections:
/// no rule that names `eavesdrop` passes. The key is looked for in the text,
/// which the bus parses its own way: `dbus-daemon` stops after sixteen keys,
/// so a later `eavesdrop='false'` would not take back an earlier `'true'`.
fn is_scoped_signal_match(message: &Message) -> bool {
    message.body().deserialize::<&str>().is_ok_and(|rule| {
        !rule.contains("eavesdrop")
            && MatchRule::try_from(rule).is_ok_and(|r| {
                r.msg_type() == Some(Type::Signal)
                    && (r.sender().is_some() || r.interface().is_some())
            })
    })
}

/// Member of a call the bus driver may act on.
///
/// The bus dispatches by destination and member: most methods answer on any
/// object path, and a call without an interface reaches whichever interface
/// has the member.
fn bus_method<'a>(h: &'a zbus::message::Header<'_>) -> Option<&'a str> {
    if h.primary().msg_type() == Type::MethodCall
        && h.destination().map(|d| d.as_str()) == Some(DBUS_IFACE)
        && matches!(
            h.interface().map(|i| i.as_str()),
            None | Some(DBUS_IFACE | MONITORING_IFACE)
        )
    {
        h.member().map(|m| m.as_str())
    } else {
        None
    }
}

/// Offset of the serial in the primary header.
const SERIAL_START: usize = 8;
/// Offset of the header fields, after the primary header and the length of
/// their array.
const FIELDS_START: usize = 16;
// Header field codes, by the encoding of the value each carries.
const REPLY_SERIAL_FIELD: u8 = 5;
const DESTINATION_FIELD: u8 = 6;
const SIGNATURE_FIELD: u8 = 8;
const UNIX_FDS_FIELD: u8 = 9;

// The header is edited as bytes because zbus's `Signature` reads `(ss)` and
// `ss` as one type: a header it rebuilds drops the parentheses of a body that
// is a lone struct, such as that of `Item.SetSecret`.

/// Where a header field lies: its code at `start`, its value up to `end`.
struct HeaderField {
    start: usize,
    end: usize,
}

/// The `u32` at `at`, in the byte order of `context`.
fn read_word(bytes: &[u8], at: usize, context: Context) -> u32 {
    let word = [bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]];
    match context.endian() {
        Endian::Little => u32::from_le_bytes(word),
        Endian::Big => u32::from_be_bytes(word),
    }
}

fn word(value: u32, context: Context) -> [u8; 4] {
    match context.endian() {
        Endian::Little => value.to_le_bytes(),
        Endian::Big => value.to_be_bytes(),
    }
}

fn length_word(length: usize, context: Context) -> Result<[u8; 4], RelayError> {
    u32::try_from(length)
        .map(|length| word(length, context))
        .map_err(|_| RelayError::Message("D-Bus header too long".to_owned()))
}

/// Offset just past the header fields.
fn fields_end(bytes: &[u8], context: Context) -> usize {
    FIELDS_START + read_word(bytes, 12, context) as usize
}

/// The header fields of a message zbus has parsed, so they lie where their
/// lengths say.
fn header_fields(bytes: &[u8], context: Context) -> impl Iterator<Item = HeaderField> {
    let fields_end = fields_end(bytes, context);
    let mut next = FIELDS_START;
    std::iter::from_fn(move || {
        let start = next;
        if start >= fields_end {
            return None;
        }
        // A field is its code, the signature of its value (one type), then
        // the value.
        let value = start + 4;
        let end = value
            + match bytes[start] {
                REPLY_SERIAL_FIELD | UNIX_FDS_FIELD => 4,
                SIGNATURE_FIELD => usize::from(bytes[value]) + 2,
                _ => read_word(bytes, value, context) as usize + 5,
            };
        next = end.next_multiple_of(8);
        Some(HeaderField { start, end })
    })
}

/// Forward `message` addressed to `destination` and numbered `serial` using
/// vectored writes so neither the body nor its file descriptors are copied.
async fn send_with_destination(
    writer: &raw_socket::SharedUnixWriter,
    message: &Message,
    destination: &str,
    serial: NonZeroU32,
) -> Result<(), RelayError> {
    let data = message.data();
    let context = data.context();
    let bytes = data.bytes();
    let body_offset = fields_end(bytes, context).next_multiple_of(8);
    let mut stack_buf = [0_u8; 512];
    let mut stack_len = 0_usize;
    let mut heap_header = Vec::new();
    let need = body_offset + destination.len() + 24;
    let use_stack = need <= stack_buf.len();

    if use_stack {
        stack_buf[..FIELDS_START].copy_from_slice(&bytes[..FIELDS_START]);
        stack_buf[SERIAL_START..SERIAL_START + 4].copy_from_slice(&word(serial.get(), context));
        stack_len = FIELDS_START;
        for field in header_fields(bytes, context) {
            if bytes[field.start] != DESTINATION_FIELD {
                stack_len = stack_len.next_multiple_of(8);
                let src = &bytes[field.start..field.end];
                let end = stack_len + src.len();
                stack_buf[stack_len..end].copy_from_slice(src);
                stack_len = end;
            }
        }
        stack_len = stack_len.next_multiple_of(8);
        let len_word = length_word(destination.len(), context)?;
        let prefix = [DESTINATION_FIELD, 1, b's', 0];
        stack_buf[stack_len..stack_len + 4].copy_from_slice(&prefix);
        stack_len += 4;
        stack_buf[stack_len..stack_len + 4].copy_from_slice(&len_word);
        stack_len += 4;
        stack_buf[stack_len..stack_len + destination.len()].copy_from_slice(destination.as_bytes());
        stack_len += destination.len();
        stack_buf[stack_len] = 0;
        stack_len += 1;
        let fields_len = length_word(stack_len - FIELDS_START, context)?;
        stack_buf[12..FIELDS_START].copy_from_slice(&fields_len);
        stack_len = stack_len.next_multiple_of(8);
    } else {
        heap_header.reserve(need);
        heap_header.extend_from_slice(&bytes[..FIELDS_START]);
        heap_header[SERIAL_START..SERIAL_START + 4].copy_from_slice(&word(serial.get(), context));
        for field in header_fields(bytes, context) {
            if bytes[field.start] != DESTINATION_FIELD {
                heap_header.resize(heap_header.len().next_multiple_of(8), 0);
                heap_header.extend_from_slice(&bytes[field.start..field.end]);
            }
        }
        heap_header.resize(heap_header.len().next_multiple_of(8), 0);
        heap_header.extend_from_slice(&[DESTINATION_FIELD, 1, b's', 0]);
        heap_header.extend_from_slice(&length_word(destination.len(), context)?);
        heap_header.extend_from_slice(destination.as_bytes());
        heap_header.push(0);
        let fields_len = length_word(heap_header.len() - FIELDS_START, context)?;
        heap_header[12..FIELDS_START].copy_from_slice(&fields_len);
        heap_header.resize(heap_header.len().next_multiple_of(8), 0);
    }

    let header = if use_stack {
        &stack_buf[..stack_len]
    } else {
        heap_header.as_slice()
    };
    let iov = [IoSlice::new(header), IoSlice::new(&bytes[body_offset..])];
    writer.send_message_iov(&iov, data.fds()).await?;
    Ok(())
}

/// Forward `message` numbered `serial` without copying bytes or duplicating
/// fds.
async fn send_with_serial(
    writer: &raw_socket::SharedUnixWriter,
    message: &Message,
    serial: NonZeroU32,
) -> Result<(), RelayError> {
    let data = message.data();
    let bytes = data.bytes();
    let patched = word(serial.get(), data.context());
    let iov = [
        IoSlice::new(&bytes[..SERIAL_START]),
        IoSlice::new(&patched),
        IoSlice::new(&bytes[SERIAL_START + 4..]),
    ];
    writer.send_message_iov(&iov, data.fds()).await?;
    Ok(())
}

/// Forward `message` with its `REPLY_SERIAL` field rewritten to `reply_serial`
/// without copying bytes or duplicating fds.
async fn send_with_reply_serial(
    writer: &raw_socket::SharedUnixWriter,
    message: &Message,
    reply_serial: NonZeroU32,
) -> Result<(), RelayError> {
    let data = message.data();
    let context = data.context();
    let bytes = data.bytes();
    let field = header_fields(bytes, context)
        .find(|field| bytes[field.start] == REPLY_SERIAL_FIELD)
        .ok_or_else(|| RelayError::Message("reply without a reply serial".to_owned()))?;
    let patched = word(reply_serial.get(), context);
    let iov = [
        IoSlice::new(&bytes[..field.start + 4]),
        IoSlice::new(&patched),
        IoSlice::new(&bytes[field.end..]),
    ];
    writer.send_message_iov(&iov, data.fds()).await?;
    Ok(())
}
