//! HTTP/3 extended-session validation and wire helpers.

use std::fmt;

use agent_sandbox_core::{AttributionToken, HttpSessionMetadata};
use bytes::{Buf, Bytes, BytesMut};
use h3::{ext::Protocol, quic::StreamId};

const MAX_CAPSULE_BYTES: usize = 1024 * 1024;
pub const MAX_CONNECT_UDP_PAYLOAD_BYTES: usize = 65_527;
pub(super) const DATAGRAM_CAPSULE_TYPE: u64 = 0;

/// One protocol supported by the approved HTTP/3 session path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionProtocol {
    /// RFC 9220 WebSocket extended CONNECT.
    WebSocket,

    /// WebTransport over HTTP/3.
    WebTransport,

    /// RFC 9298 CONNECT-UDP.
    ConnectUdp,
}

impl SessionProtocol {
    /// Parse the HTTP/3 `:protocol` extension.
    ///
    /// # Errors
    ///
    /// Returns an error for a protocol outside this ticket's session set.
    pub fn from_extension(protocol: Protocol) -> Result<Self, SessionError> {
        Self::from_name(protocol.as_str())
    }

    pub(super) fn from_request(request: &http::Request<()>) -> Result<Option<Self>, SessionError> {
        request
            .extensions()
            .get::<Protocol>()
            .copied()
            .map(Self::from_extension)
            .transpose()
    }

    pub(super) fn is_request(request: &http::Request<()>, expected: Self) -> bool {
        request
            .extensions()
            .get::<Protocol>()
            .is_some_and(|protocol| protocol.as_str() == expected.name())
    }

    pub(super) fn from_name(name: &str) -> Result<Self, SessionError> {
        match name {
            "websocket" => Ok(Self::WebSocket),
            "webtransport" => Ok(Self::WebTransport),
            "connect-udp" => Ok(Self::ConnectUdp),
            _ => Err(SessionError::UnsupportedProtocol),
        }
    }

    pub(super) const fn supported_by_capabilities(
        self,
        extended_connect: bool,
        datagram: bool,
        webtransport: bool,
    ) -> bool {
        extended_connect
            && (!self.needs_datagrams() || datagram)
            && (!matches!(self, Self::WebTransport) || webtransport)
    }

    /// Return the HTTP/3 protocol extension value.
    #[must_use]
    pub const fn extension(self) -> Protocol {
        match self {
            Self::WebSocket => Protocol::WEBSOCKET,
            Self::WebTransport => Protocol::WEB_TRANSPORT,
            Self::ConnectUdp => Protocol::CONNECT_UDP,
        }
    }

    /// Return the policy metadata kind and protocol value.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::WebSocket => "websocket",
            Self::WebTransport => "webtransport",
            Self::ConnectUdp => "connect-udp",
        }
    }

    /// Whether this protocol uses HTTP Datagrams or Capsules.
    #[must_use]
    pub const fn needs_datagrams(self) -> bool {
        matches!(self, Self::WebTransport | Self::ConnectUdp)
    }
}

/// Build the policy metadata for one extended CONNECT request.
///
/// # Errors
///
/// Returns an error when the target is not valid metadata.
pub fn metadata(
    protocol: SessionProtocol,
    target: &str,
) -> Result<HttpSessionMetadata, SessionError> {
    HttpSessionMetadata::new(Some(protocol.name()), Some(protocol.name()), Some(target))
        .map_err(|_| SessionError::InvalidMetadata)
}

/// One approved session identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SessionKey {
    /// The policy-approved origin authority.
    pub origin: String,

    /// The policy-approved session target.
    pub target: String,

    /// The policy-approved protocol.
    pub protocol: SessionProtocol,

    /// The policy attribution that approved the session.
    pub attribution: AttributionToken,
}

/// A validated capsule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capsule {
    /// Capsule type.
    pub kind: u64,

    /// Original wire-encoded capsule bytes (`type || length || payload`).
    pub raw: Bytes,

    /// Capsule payload without the type and length fields.
    pub payload: Bytes,
}

/// Incremental Capsule Protocol decoder.
#[derive(Debug, Default)]
pub struct CapsuleDecoder {
    buffered: BytesMut,
}

impl CapsuleDecoder {
    /// Add one body chunk and append every complete capsule to `capsules`
    /// without allocating a `Vec` per chunk.
    ///
    /// # Errors
    ///
    /// Returns an error when a varint or capsule length is invalid.
    pub fn push_into(
        &mut self,
        mut chunk: Bytes,
        capsules: &mut Vec<Capsule>,
    ) -> Result<(), SessionError> {
        capsules.clear();
        if self.buffered.len().saturating_add(chunk.len()) > MAX_CAPSULE_BYTES {
            return Err(SessionError::CapsuleTooLarge);
        }

        if self.buffered.is_empty() {
            while !chunk.is_empty() {
                let Some(kind) = decode_varint(&chunk)? else {
                    break;
                };
                let Some(length) = decode_varint(&chunk[kind.encoded_len..])? else {
                    break;
                };
                if length.value > MAX_CAPSULE_BYTES as u64 {
                    return Err(SessionError::CapsuleTooLarge);
                }
                let start = kind.encoded_len + length.encoded_len;
                let end = start
                    .checked_add(
                        usize::try_from(length.value).map_err(|_| SessionError::InvalidCapsule)?,
                    )
                    .ok_or(SessionError::InvalidCapsule)?;
                if end > chunk.len() {
                    break;
                }
                let raw = chunk.slice(..end);
                let payload = raw.slice(start..end);
                chunk.advance(end);
                capsules.push(Capsule {
                    kind: kind.value,
                    raw,
                    payload,
                });
            }
            if !chunk.is_empty() {
                self.buffered.extend_from_slice(&chunk);
            }
            return Ok(());
        }

        self.buffered.extend_from_slice(&chunk);

        while !self.buffered.is_empty() {
            let Some(kind) = decode_varint(&self.buffered)? else {
                break;
            };

            let Some(length) = decode_varint(&self.buffered[kind.encoded_len..])? else {
                break;
            };

            if length.value > MAX_CAPSULE_BYTES as u64 {
                return Err(SessionError::CapsuleTooLarge);
            }

            let start = kind.encoded_len + length.encoded_len;

            let end = start
                .checked_add(
                    usize::try_from(length.value).map_err(|_| SessionError::InvalidCapsule)?,
                )
                .ok_or(SessionError::InvalidCapsule)?;

            if end > self.buffered.len() {
                break;
            }

            // Both raw and payload share the receive buffer instead of copying.
            let raw = self.buffered.split_to(end).freeze();
            let payload = raw.slice(start..end);
            capsules.push(Capsule {
                kind: kind.value,
                raw,
                payload,
            });
        }

        Ok(())
    }

    /// Add one body chunk and return every complete capsule.
    ///
    /// # Errors
    ///
    /// Returns an error when a varint or capsule length is invalid.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<Capsule>, SessionError> {
        let mut capsules = Vec::new();
        self.push_into(Bytes::copy_from_slice(chunk), &mut capsules)?;
        Ok(capsules)
    }

    /// Reject a truncated final capsule.
    ///
    /// # Errors
    ///
    /// Returns an error when incomplete bytes remain.
    pub fn finish(self) -> Result<(), SessionError> {
        if self.buffered.is_empty() {
            Ok(())
        } else {
            Err(SessionError::InvalidCapsule)
        }
    }
}

/// Encode one Capsule Protocol message.
#[must_use]
pub fn encode_capsule(kind: u64, payload: &[u8]) -> Bytes {
    let mut encoded =
        Vec::with_capacity(varint_len(kind) + varint_len(payload.len() as u64) + payload.len());

    encode_varint(kind, &mut encoded);
    encode_varint(payload.len() as u64, &mut encoded);
    encoded.extend_from_slice(payload);
    Bytes::from(encoded)
}

/// Encode one payload with a leading QUIC variable-length integer.
fn encode_prefixed(prefix: u64, payload: &[u8]) -> Bytes {
    let mut out = Vec::with_capacity(varint_len(prefix) + payload.len());
    encode_varint(prefix, &mut out);
    out.extend_from_slice(payload);
    Bytes::from(out)
}

/// Decode one bounded payload prefixed by a QUIC variable-length integer.
fn decode_prefixed(
    bytes: &[u8],
    missing_err: SessionError,
    validate: impl FnOnce(u64) -> Result<(), SessionError>,
) -> Result<&[u8], SessionError> {
    let prefix = decode_varint(bytes)?.ok_or(missing_err)?;
    validate(prefix.value)?;
    let payload = &bytes[prefix.encoded_len..];
    if payload.len() > MAX_CONNECT_UDP_PAYLOAD_BYTES {
        return Err(SessionError::DatagramTooLarge);
    }
    Ok(payload)
}

/// Encode one CONNECT-UDP HTTP Datagram payload with context zero.
#[must_use]
pub fn encode_connect_udp_datagram_payload(payload: &[u8]) -> Bytes {
    encode_prefixed(0, payload)
}

/// Decode the payload of a CONNECT-UDP DATAGRAM capsule.
///
/// # Errors
///
/// Returns an error when the context identifier is not zero or the payload
/// exceeds the maximum CONNECT-UDP datagram size.
pub fn decode_connect_udp_datagram(payload: &[u8]) -> Result<&[u8], SessionError> {
    decode_prefixed(payload, SessionError::InvalidCapsule, |ctx| {
        (ctx == 0)
            .then_some(())
            .ok_or(SessionError::InvalidDatagramContext)
    })
}

/// The quarter stream ID that prefixes a stream's HTTP Datagrams.
///
/// # Errors
///
/// Returns an error when the stream is not a client-initiated bidirectional
/// stream.
pub fn quarter_stream_id(stream_id: StreamId) -> Result<u64, SessionError> {
    let id = stream_id.into_inner();
    if !id.is_multiple_of(4) {
        return Err(SessionError::InvalidDatagramContext);
    }
    Ok(id / 4)
}

/// Encode one HTTP Datagram into `slab`, returning a frozen slice sharing the
/// slab's allocation.
///
/// # Errors
///
/// Returns an error when the stream is not a client-initiated bidirectional
/// stream.
pub fn encode_http_datagram_into(
    stream_id: StreamId,
    payload: &[u8],
    slab: &mut BytesMut,
) -> Result<Bytes, SessionError> {
    let prefix = quarter_stream_id(stream_id)?;
    let needed = varint_len(prefix) + payload.len();
    if slab.capacity() < needed {
        slab.reserve(needed.max(8 * 1024));
    }
    encode_varint_mut(prefix, slab);
    slab.extend_from_slice(payload);
    Ok(slab.split_to(needed).freeze())
}

/// Decode one HTTP Datagram and validate its quarter stream ID.
///
/// # Errors
///
/// Returns an error for malformed, oversized, or misdirected datagrams.
pub fn decode_http_datagram(datagram: &[u8], expected: StreamId) -> Result<&[u8], SessionError> {
    decode_prefixed(datagram, SessionError::InvalidDatagramContext, |qid| {
        let stream_id = qid
            .checked_mul(4)
            .and_then(|id| StreamId::try_from(id).ok())
            .ok_or(SessionError::InvalidDatagramContext)?;
        (stream_id == expected)
            .then_some(())
            .ok_or(SessionError::InvalidDatagramContext)
    })
}

/// Errors raised before an approved session reaches an upstream peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionError {
    /// The peer does not support the requested session protocol.
    UnsupportedProtocol,

    /// The policy metadata is malformed.
    InvalidMetadata,

    /// A capsule is malformed or truncated.
    InvalidCapsule,

    /// A capsule exceeds the bounded relay buffer.
    CapsuleTooLarge,

    /// A datagram uses a context for another session.
    InvalidDatagramContext,

    /// A datagram exceeds the maximum payload size.
    DatagramTooLarge,
}

impl fmt::Display for SessionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::UnsupportedProtocol => "unsupported HTTP/3 session protocol",
            Self::InvalidMetadata => "invalid HTTP/3 session metadata",
            Self::InvalidCapsule => "invalid Capsule Protocol message",
            Self::CapsuleTooLarge => "Capsule Protocol buffer exceeds limit",
            Self::InvalidDatagramContext => "invalid HTTP Datagram context",
            Self::DatagramTooLarge => "HTTP Datagram payload exceeds limit",
        })
    }
}

impl std::error::Error for SessionError {}

/// One decoded QUIC variable-length integer with its encoded length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DecodedVarint {
    value: u64,
    encoded_len: usize,
}

fn decode_varint(bytes: &[u8]) -> Result<Option<DecodedVarint>, SessionError> {
    let Some(first) = bytes.first().copied() else {
        return Ok(None);
    };

    let length = 1usize << (first >> 6);

    if bytes.len() < length {
        return Ok(None);
    }

    let mut value = u64::from(first & 0x3F);

    for byte in &bytes[1..length] {
        value = value
            .checked_shl(8)
            .and_then(|value| value.checked_add(u64::from(*byte)))
            .ok_or(SessionError::InvalidCapsule)?;
    }

    Ok(Some(DecodedVarint {
        value,
        encoded_len: length,
    }))
}

fn encode_varint_mut(value: u64, output: &mut BytesMut) {
    match value {
        0..=63 => output.extend_from_slice(&[u8::try_from(value).expect("bounded QUIC varint")]),

        64..=16_383 => {
            let value = u16::try_from(value | 0x4000).expect("bounded QUIC varint");
            output.extend_from_slice(&value.to_be_bytes());
        }

        16_384..=1_073_741_823 => {
            let value = u32::try_from(value | 0x8000_0000).expect("bounded QUIC varint");
            output.extend_from_slice(&value.to_be_bytes());
        }

        _ => {
            let value = value | 0xC000_0000_0000_0000;
            output.extend_from_slice(&value.to_be_bytes());
        }
    }
}

fn encode_varint(value: u64, output: &mut Vec<u8>) {
    match value {
        0..=63 => output.push(u8::try_from(value).expect("bounded QUIC varint")),

        64..=16_383 => {
            let value = u16::try_from(value | 0x4000).expect("bounded QUIC varint");
            output.extend_from_slice(&value.to_be_bytes());
        }

        16_384..=1_073_741_823 => {
            let value = u32::try_from(value | 0x8000_0000).expect("bounded QUIC varint");
            output.extend_from_slice(&value.to_be_bytes());
        }

        _ => {
            let value = value | 0xC000_0000_0000_0000;
            output.extend_from_slice(&value.to_be_bytes());
        }
    }
}

const fn varint_len(value: u64) -> usize {
    match value {
        0..=63 => 1,
        64..=16_383 => 2,
        16_384..=1_073_741_823 => 4,
        _ => 8,
    }
}
