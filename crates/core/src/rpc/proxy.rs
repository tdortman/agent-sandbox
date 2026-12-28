//! Typed capabilities and flow-registration wire values for the proxy socket.

use std::{
    fmt,
    net::IpAddr,
    num::{NonZeroU16, NonZeroU32, NonZeroU64},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{SandboxPaths, hosts::normalize_dns_name, transport::FlowProtocol};

macro_rules! non_zero_u64_id {
    ($(#[$meta:meta])* $name:ident, $err:literal) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(NonZeroU64);

        impl $name {
            /// Constructs a non-zero identifier, rejecting zero.
            ///
            /// # Errors
            ///
            /// Returns an error when `value` is zero.
            pub fn new(value: u64) -> Result<Self, String> {
                NonZeroU64::new(value)
                    .map(Self)
                    .ok_or_else(|| $err.to_owned())
            }

            /// Returns the raw non-zero value.
            #[must_use]
            pub const fn get(self) -> u64 {
                self.0.get()
            }
        }

        impl TryFrom<u64> for $name {
            type Error = String;

            fn try_from(value: u64) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }
    };
}

non_zero_u64_id!(
    /// A non-zero inode number identifying a local socket.
    SocketInode,
    "socket inode must be non-zero"
);

non_zero_u64_id!(
    /// A non-zero `/proc` process start-time tick count.
    ProcessStartTimeTicks,
    "process start time ticks must be non-zero"
);

/// Process identity captured while resolving a socket owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessIdentity {
    pid: NonZeroU32,
    uid: u32,

    #[serde(rename = "process_start_time_ticks")]
    start_time: ProcessStartTimeTicks,
}

impl ProcessIdentity {
    impl_getters! {
        /// Returns the process ID.
        pid(self) -> NonZeroU32 { self.pid }
        /// Returns the user ID.
        uid(self) -> u32 { self.uid }
        /// Returns the `/proc` process start-time tick count used to disambiguate
        /// recycled PIDs.
        process_start_time_ticks(self) -> ProcessStartTimeTicks { self.start_time }
    }

    /// Constructs a [`ProcessIdentity`] from raw values, rejecting a zero `pid`
    /// or `start_time`.
    ///
    /// # Errors
    ///
    /// Returns an error when `pid` or `start_time` is zero.
    pub fn new(pid: u32, uid: u32, start_time: u64) -> Result<Self, String> {
        let pid = NonZeroU32::new(pid).ok_or_else(|| "process pid must be non-zero".to_owned())?;
        let start_time = ProcessStartTimeTicks::new(start_time)?;

        Ok(Self {
            pid,
            uid,
            start_time,
        })
    }

    /// Assembles a [`ProcessIdentity`] from already-validated parts.
    #[must_use]
    pub const fn from_parts(pid: NonZeroU32, uid: u32, start_time: ProcessStartTimeTicks) -> Self {
        Self {
            pid,
            uid,
            start_time,
        }
    }
}

/// Process and socket identity captured before a flow is accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(from = "WireSocketIdentity", into = "WireSocketIdentity")]
pub struct SocketIdentity {
    process: ProcessIdentity,
    inode: SocketInode,
}

impl SocketIdentity {
    impl_getters! {
        /// Returns the owning process ID.
        pid(self) -> NonZeroU32 { self.process.pid() }
        /// Returns the owning user ID.
        uid(self) -> u32 { self.process.uid() }
        /// Returns the owning process's start-time tick count.
        process_start_time_ticks(self) -> ProcessStartTimeTicks { self.process.process_start_time_ticks() }
        /// Returns the socket inode.
        socket_inode(self) -> SocketInode { self.inode }
    }

    /// Assembles a [`SocketIdentity`] from an owning process and a socket
    /// inode.
    #[must_use]
    pub const fn new(process: ProcessIdentity, inode: SocketInode) -> Self {
        Self { process, inode }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSocketIdentity {
    pid: NonZeroU32,
    uid: u32,

    #[serde(rename = "process_start_time_ticks")]
    start_time: ProcessStartTimeTicks,

    socket_inode: SocketInode,
}

impl From<SocketIdentity> for WireSocketIdentity {
    fn from(identity: SocketIdentity) -> Self {
        Self {
            pid: identity.process.pid,
            uid: identity.process.uid,
            start_time: identity.process.start_time,
            socket_inode: identity.inode,
        }
    }
}

impl From<WireSocketIdentity> for SocketIdentity {
    fn from(wire: WireSocketIdentity) -> Self {
        Self {
            process: ProcessIdentity::from_parts(wire.pid, wire.uid, wire.start_time),
            inode: wire.socket_inode,
        }
    }
}

macro_rules! uuid_id {
    (
        $(#[$meta:meta])*
        $name:ident,
        new = $new_fn:expr,
        version = $version:expr,
        label = $label:literal,
        ver_label = $ver_label:literal
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(Uuid);

        impl $name {
            /// Generates a new identifier.
            #[must_use]
            pub fn new() -> Self {
                Self($new_fn())
            }

            /// Parses an identifier from its canonical lowercase hyphenated UUID representation.
            ///
            /// # Errors
            ///
            /// Returns an error when `value` is not the expected canonical UUID version.
            pub fn parse(value: &str) -> Result<Self, String> {
                let uuid = Uuid::parse_str(value)
                    .map_err(|_| concat!("invalid ", $label, " UUID").to_owned())?;

                if value != &*uuid.hyphenated().encode_lower(&mut Uuid::encode_buffer()) {
                    return Err(concat!(
                        $label,
                        " id must be canonical lowercase hyphenated `",
                        $ver_label,
                        "`"
                    )
                    .to_owned());
                }

                if uuid.get_version() != Some($version) {
                    return Err(concat!($label, " id must be `", $ver_label, "`").to_owned());
                }

                Ok(Self(uuid))
            }

            /// Returns the underlying [`Uuid`].
            #[must_use]
            pub const fn uuid(self) -> Uuid {
                self.0
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.hyphenated().fmt(f)
            }
        }

        impl_str_serde!($name, collect = std::convert::identity, de = $name::parse);
    };
}

uuid_id!(
    /// `UUIDv4` identifying a proxy-side connection.
    ProxyConnectionId,
    new = Uuid::new_v4,
    version = uuid::Version::Random,
    label = "proxy connection",
    ver_label = "UUIDv4"
);

uuid_id!(
    /// Canonical lowercase hyphenated `UUIDv7` request identifier.
    ProxyRequestId,
    new = Uuid::now_v7,
    version = uuid::Version::SortRand,
    label = "proxy request",
    ver_label = "UUIDv7"
);

/// Lowercase hex form of a capability token.
struct TokenHex([u8; 32]);

impl fmt::Display for TokenHex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

const fn hex_nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

fn decode_token(value: &str) -> Result<[u8; 32], String> {
    let invalid = || "capability token must be 64 lowercase hex characters".to_owned();
    let (pairs, rest) = value.as_bytes().as_chunks::<2>();
    if pairs.len() != 32 || !rest.is_empty() {
        return Err(invalid());
    }
    let mut bytes = [0_u8; 32];
    for (byte, &[high, low]) in bytes.iter_mut().zip(pairs) {
        let (Some(high), Some(low)) = (hex_nibble(high), hex_nibble(low)) else {
            return Err(invalid());
        };
        *byte = high << 4 | low;
    }
    Ok(bytes)
}

macro_rules! capability_token {
    ($name:ident) => {
        /// A 256-bit capability token transmitted as 64 lowercase hexadecimal
        /// characters. Derived types differ by purpose (e.g. session vs.
        /// attribution).
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; 32]);

        impl $name {
            /// Generates a new random capability token.
            ///
            /// # Errors
            ///
            /// Returns an error when operating-system randomness is unavailable.
            pub fn try_new() -> Result<Self, String> {
                let mut bytes = [0_u8; 32];
                getrandom::fill(&mut bytes).map_err(|error| error.to_string())?;
                Ok(Self(bytes))
            }

            /// Generates a new random capability token.
            ///
            /// # Panics
            ///
            /// Panics if operating-system randomness is unavailable.
            #[must_use]
            pub fn new() -> Self {
                Self::try_new().expect(
                    "operating system randomness must be available for proxy capability tokens",
                )
            }

            /// Parses a capability token from its 64-character lowercase
            /// hexadecimal representation.
            ///
            /// # Errors
            ///
            /// Returns an error when `value` is not a 64-character lowercase
            /// hexadecimal capability token.
            pub fn parse(value: &str) -> Result<Self, String> {
                decode_token(value).map(Self)
            }

            /// Returns the 32 raw token bytes.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }

            /// Constructs a token directly from its 32 raw bytes.
            #[must_use]
            pub const fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter
                    .debug_tuple(stringify!($name))
                    .field(&"<redacted>")
                    .finish()
            }
        }

        impl_str_serde!(
            $name,
            collect = |token: &$name| TokenHex(token.0),
            de = $name::parse
        );
    };
}

capability_token!(ProxySessionToken);
capability_token!(AttributionToken);

/// Complete local/remote tuple used for owner revalidation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkFlowKey {
    /// Transport protocol of the flow.
    pub protocol: FlowProtocol,

    /// Source IP address.
    pub source_ip: IpAddr,

    /// Source port.
    pub source_port: NonZeroU16,

    /// Destination IP address.
    pub destination_ip: IpAddr,

    /// Destination port.
    pub destination_port: NonZeroU16,
}

impl NetworkFlowKey {
    impl_getters! {
        /// Returns the flow protocol.
        protocol(&self) -> FlowProtocol { self.protocol }
        /// Returns the source IP address.
        source_ip(&self) -> IpAddr { self.source_ip }
        /// Returns the source port.
        source_port(&self) -> NonZeroU16 { self.source_port }
        /// Returns the destination IP address.
        destination_ip(&self) -> IpAddr { self.destination_ip }
        /// Returns the destination port.
        destination_port(&self) -> NonZeroU16 { self.destination_port }
    }

    /// Assembles a [`NetworkFlowKey`] from already-validated parts.
    #[must_use]
    pub const fn new(
        protocol: FlowProtocol,
        source_ip: IpAddr,
        source_port: NonZeroU16,
        destination_ip: IpAddr,
        destination_port: NonZeroU16,
    ) -> Self {
        Self {
            protocol,
            source_ip,
            source_port,
            destination_ip,
            destination_port,
        }
    }

    /// Assembles a [`NetworkFlowKey`], rejecting zero endpoint ports.
    ///
    /// # Errors
    ///
    /// Returns an error when either endpoint port is zero.
    pub fn try_new(
        protocol: FlowProtocol,
        source_ip: IpAddr,
        source_port: u16,
        destination_ip: IpAddr,
        destination_port: u16,
    ) -> Result<Self, String> {
        let source_port = NonZeroU16::new(source_port)
            .ok_or_else(|| "source port must be non-zero".to_owned())?;

        let destination_port = NonZeroU16::new(destination_port)
            .ok_or_else(|| "destination port must be non-zero".to_owned())?;

        Ok(Self::new(
            protocol,
            source_ip,
            source_port,
            destination_ip,
            destination_port,
        ))
    }
}

/// Local flow identity used to claim a redirected UDP association.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkFlowSelector {
    /// Transport protocol of the flow.
    pub protocol: FlowProtocol,

    /// Source IP address.
    pub source_ip: IpAddr,

    /// Source port.
    pub source_port: NonZeroU16,

    /// Destination port.
    pub destination_port: NonZeroU16,
}

impl NetworkFlowSelector {
    impl_getters! {
        /// Returns the flow protocol.
        protocol(&self) -> FlowProtocol { self.protocol }
        /// Returns the source IP address.
        source_ip(&self) -> IpAddr { self.source_ip }
        /// Returns the source port.
        source_port(&self) -> NonZeroU16 { self.source_port }
        /// Returns the destination port.
        destination_port(&self) -> NonZeroU16 { self.destination_port }
    }

    /// Assembles a [`NetworkFlowSelector`] from its parts.
    #[must_use]
    pub const fn new(
        protocol: FlowProtocol,
        source_ip: IpAddr,
        source_port: NonZeroU16,
        destination_port: NonZeroU16,
    ) -> Self {
        Self {
            protocol,
            source_ip,
            source_port,
            destination_port,
        }
    }
}

/// Normalized policy host (DNS name or canonical IP literal).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NormalizedPolicyHost(NormalizedPolicyHostValue);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum NormalizedPolicyHostValue {
    Ip(IpAddr),
    Dns(Box<str>),
}

impl NormalizedPolicyHost {
    /// Parses and normalizes a policy host, accepting either a bracketed or
    /// bare IP literal or a DNS hostname.
    ///
    /// # Errors
    ///
    /// Returns an error when `value` is not a valid normalized DNS name or IP
    /// literal.
    pub fn parse(value: &str) -> Result<Self, String> {
        let trimmed = value.trim();
        let bracketed = trimmed.starts_with('[') || trimmed.ends_with(']');
        if bracketed
            && trimmed
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .is_none_or(|inner| inner.contains(['[', ']']))
        {
            return Err("policy host has malformed brackets".to_owned());
        }

        let normalized = crate::hosts::normalize_host_cow(trimmed);

        if normalized.is_empty()
            || normalized.contains(['/', '?', '#', '@'])
            || normalized.starts_with('*')
        {
            return Err("policy host must be a hostname or IP literal".to_owned());
        }

        if let Ok(ip) = normalized.parse::<IpAddr>() {
            return Ok(Self(NormalizedPolicyHostValue::Ip(ip)));
        }

        if bracketed {
            return Err("brackets are only valid around an IP literal".to_owned());
        }

        let dns = normalize_dns_name(&normalized)
            .map_err(|error| format!("invalid policy host: {error}"))?;

        if dns.len() > 253 {
            return Err("policy host exceeds 253 bytes".to_owned());
        }

        for label in dns.split('.') {
            if label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            {
                return Err("policy host contains an invalid DNS label".to_owned());
            }
        }

        Ok(Self(NormalizedPolicyHostValue::Dns(dns.into_boxed_str())))
    }

    /// Returns the IP address when this host is an IP literal, or `None` when
    /// it is a DNS name.
    #[must_use]
    pub const fn ip(&self) -> Option<IpAddr> {
        match &self.0 {
            NormalizedPolicyHostValue::Ip(ip) => Some(*ip),
            NormalizedPolicyHostValue::Dns(_) => None,
        }
    }

    /// Borrow the canonical host text, formatting IP literals into `buf`.
    #[must_use]
    pub fn as_str_into<'a>(&'a self, buf: &'a mut agent_sandbox_sysutil::StackBuf<45>) -> &'a str {
        use std::fmt::Write as _;

        match &self.0 {
            NormalizedPolicyHostValue::Dns(name) => name,
            NormalizedPolicyHostValue::Ip(ip) => {
                buf.clear();
                let _ = write!(buf, "{ip}");
                buf.as_str().unwrap_or("")
            }
        }
    }
}

impl fmt::Display for NormalizedPolicyHost {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            NormalizedPolicyHostValue::Ip(ip) => ip.fmt(formatter),
            NormalizedPolicyHostValue::Dns(name) => formatter.write_str(name),
        }
    }
}

impl_str_serde!(
    NormalizedPolicyHost,
    collect = std::convert::identity,
    de = NormalizedPolicyHost::parse
);

impl std::str::FromStr for NormalizedPolicyHost {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireFlowContext {
    #[serde(default)]
    cwd: Option<PathBuf>,

    #[serde(default)]
    home: Option<PathBuf>,

    #[serde(default)]
    project_root: Option<PathBuf>,

    #[serde(default)]
    sandbox_session_id: Option<String>,
}

/// Wire form of a [`FlowContext`], borrowed from it for serialization.
#[derive(Serialize)]
struct WireFlowContextRef<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    cwd: Option<&'a Path>,

    #[serde(skip_serializing_if = "Option::is_none")]
    home: Option<&'a Path>,

    #[serde(skip_serializing_if = "Option::is_none")]
    project_root: Option<&'a Path>,

    #[serde(skip_serializing_if = "Option::is_none")]
    sandbox_session_id: Option<&'a str>,
}

/// Sandbox paths and session identity associated with a registered flow.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(from = "WireFlowContext")]
pub struct FlowContext {
    /// Paths used to resolve policy scopes for this flow.
    pub paths: SandboxPaths,
    /// Sandbox session identity, when the flow is attributed to a session.
    pub sandbox_session_id: Option<String>,
}

impl FlowContext {
    /// Assembles a [`FlowContext`] from sandbox paths and an optional sandbox
    /// session ID.
    #[must_use]
    pub const fn new(paths: SandboxPaths, sandbox_session_id: Option<String>) -> Self {
        Self {
            paths,
            sandbox_session_id,
        }
    }
}

impl Serialize for FlowContext {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        WireFlowContextRef {
            cwd: self.paths.cwd(),
            home: self.paths.home(),
            project_root: self.paths.project_root(),
            sandbox_session_id: self.sandbox_session_id.as_deref(),
        }
        .serialize(serializer)
    }
}

impl From<WireFlowContext> for FlowContext {
    fn from(wire: WireFlowContext) -> Self {
        Self {
            paths: SandboxPaths::from_wire(wire.cwd, wire.home, wire.project_root),
            sandbox_session_id: wire.sandbox_session_id,
        }
    }
}

/// Trusted proxy registration payload. The server revalidates every field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowRegistration {
    /// The network flow being registered.
    pub flow: NetworkFlowKey,

    /// The identity of the process and socket that owns the flow.
    pub owner: SocketIdentity,

    /// The normalized policy host that approved the flow.
    pub policy_host: NormalizedPolicyHost,

    /// Sandbox paths and session identity associated with the flow.
    pub ctx: FlowContext,
}

impl FlowRegistration {
    impl_getters! {
        /// Returns the registered network flow.
        flow(&self) -> &NetworkFlowKey { &self.flow }
        /// Returns the owning process and socket identity.
        owner(&self) -> SocketIdentity { self.owner }
        /// Returns the normalized policy host.
        policy_host(&self) -> &NormalizedPolicyHost { &self.policy_host }
        /// Returns the flow's sandbox context.
        context(&self) -> &FlowContext { &self.ctx }
    }

    /// Assembles a [`FlowRegistration`] from its parts.
    #[must_use]
    pub const fn new(
        flow: NetworkFlowKey,
        owner: SocketIdentity,
        policy_host: NormalizedPolicyHost,
        ctx: FlowContext,
    ) -> Self {
        Self {
            flow,
            owner,
            policy_host,
            ctx,
        }
    }
}
