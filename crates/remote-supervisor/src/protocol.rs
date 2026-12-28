//! Zero-copy typed wire protocol between `agent-sandbox-remote-broker` and
//! `agent-sandbox-remote-supervisor` (`--v10`).
//!
//! Raw wire tags exist only in this module: inbound frames decode once into
//! [`BrokerFrameRef`] or [`StartupFrame`], and outbound [`SupervisorFrame`]
//! values borrow their payloads and stream directly onto the wire without
//! copying.

use std::{
    ffi::CString,
    io::{self, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
};

use agent_sandbox_sysutil::{
    StackBuf,
    remote::{MAX_RUNTIME_FRAME, MAX_SAFE_PREFIXES},
};
use nix::sys::signal::Signal;

/// Unambiguous 7-byte magic banner emitted before the first protocol frame so
/// MOTD or `.bashrc` stdout noise can never desynchronize framing.
pub const MAGIC_BANNER: &[u8; 7] = b"ASBX10\0";

/// Maximum payload size accepted on startup command/CA frames.
pub const MAX_STARTUP_FRAME: usize = 128 * 1024;

/// Access mode checked against host policy for a canonical remote path or
/// device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PathAccessKind {
    FileRead = b'r',
    FileWrite = b'w',
    FileReadWrite = b'b',
    FileExecute = b'l',
    DeviceRead = b'R',
    DeviceWrite = b'W',
    DeviceReadWrite = b'B',
}

/// Kind of remote outbound connection reviewed by the broker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ConnectKind {
    Tcp = b'c',
    Udp = b'u',
    TcpDns = b't',
}

/// Multiplexed stream redirection mode announced to the broker on `'v'`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RedirectProtocol {
    /// TCP stream inspected for HTTP(S) or raw TCP classification (`'A'`).
    AutoSniff = b'A',
    /// TCP stream restricted to HTTP(S) (`'P'`).
    HttpOnly = b'P',
    /// UDP stream inspected as QUIC / HTTP/3 (`'Q'`).
    Quic = b'Q',
    /// TCP port 53 stream to a configured DNS resolver (`'D'`).
    TcpDns = b'D',
}

/// Decision returned by the broker in answer to a `review()` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewAnswer {
    Allow,
    Deny,
    AllowCached,
    DenyCached,
    RedirectAutoSniff,
    RedirectHttpOnly,
    RedirectQuic,
}

/// Borrowed stream-layer command sent by the broker during a running session.
#[derive(Debug, Clone, Copy)]
pub enum StreamCommandRef<'a> {
    Connect { id: u16, origin: Option<u16> },
    Close { id: u16 },
    RequestReview { id: u16 },
    Credit { id: u16, delta: u32 },
    Data { id: u16, data: &'a [u8] },
}

/// Borrowed inbound frame decoded from broker -> supervisor stdin.
#[derive(Debug)]
pub enum BrokerFrameRef<'a> {
    Decision(ReviewAnswer),
    Freeze,
    InvalidateCache,
    SafeReadPrefixes(Vec<PathBuf>),
    Signal(Signal),
    StdinData(&'a [u8]),
    Stream(StreamCommandRef<'a>),
}

/// Startup configuration frame before launching the remote command.
#[derive(Debug)]
pub enum StartupFrame {
    TrustCa(Vec<u8>),
    PauseClock,
    SafeReadPrefixes(Vec<PathBuf>),
    Exec(CString),
    Sftp,
}

/// Borrowed outbound frame written directly onto stdout without copying data.
#[derive(Debug, Clone, Copy)]
pub enum SupervisorFrame<'a> {
    Ready {
        home: &'a Path,
    },
    Stdout(&'a [u8]),
    StdinCredit,
    DnsReply(&'a [u8]),
    FreezeAck {
        program: Option<&'a str>,
        hosts_name: Option<&'a str>,
    },
    StreamOpen {
        id: u16,
        protocol: RedirectProtocol,
        endpoint: SocketAddr,
    },
    StreamConnected(u16),
    StreamError(u16),
    StreamClose(u16),
    StreamCredit {
        id: u16,
        delta: u32,
    },
    StreamData {
        id: u16,
        data: &'a [u8],
    },
    ReviewPath {
        kind: PathAccessKind,
        path: &'a Path,
    },
    ReviewConnect {
        kind: ConnectKind,
        endpoint: SocketAddr,
    },
    ReviewProxy {
        id: u16,
    },
}

/// Parse newline-separated absolute paths from a `'K'` frame payload.
#[must_use]
pub fn parse_safe_prefixes(data: &[u8]) -> Vec<PathBuf> {
    let Ok(text) = std::str::from_utf8(data) else {
        return Vec::new();
    };
    text.split('\n')
        .filter(|l| l.starts_with('/'))
        .map(|l| {
            if l.len() > 1 {
                l.trim_end_matches('/')
            } else {
                l
            }
        })
        .filter(|l| !l.is_empty() && *l != "/")
        .take(MAX_SAFE_PREFIXES)
        .map(PathBuf::from)
        .collect()
}

pub fn invalid_data(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Emit the 7-byte startup magic banner on stdout.
///
/// # Errors
/// Returns an I/O error if writing fails.
pub fn write_magic(out: &mut impl Write) -> io::Result<()> {
    out.write_all(MAGIC_BANNER)?;
    out.flush()
}

fn write_parts(out: &mut impl Write, kind: u8, parts: &[&[u8]]) -> io::Result<()> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let len_u32 = u32::try_from(total)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
    let mut header = [kind, 0, 0, 0, 0];
    header[1..5].copy_from_slice(&len_u32.to_be_bytes());
    out.write_all(&header)?;
    for part in parts {
        if !part.is_empty() {
            out.write_all(part)?;
        }
    }
    out.flush()
}

/// Serialize and write one [`SupervisorFrame`] directly to `out` with zero
/// intermediate payload copies.
///
/// # Errors
/// Returns an I/O error if writing fails.
pub fn write_supervisor_frame(out: &mut impl Write, frame: SupervisorFrame<'_>) -> io::Result<()> {
    use SupervisorFrame::*;
    match frame {
        Ready { home } => write_parts(out, b'R', &[home.as_os_str().as_encoded_bytes()]),
        Stdout(bytes) => write_parts(out, b'o', &[bytes]),
        StdinCredit => write_parts(out, b'i', &[]),
        DnsReply(bytes) => write_parts(out, b'D', &[bytes]),
        FreezeAck {
            program: Some(prog),
            hosts_name,
        } => write_parts(out, b'f', &[
            prog.as_bytes(),
            &[0],
            hosts_name.unwrap_or("").as_bytes(),
        ]),
        FreezeAck { program: None, .. } => write_parts(out, b'f', &[]),
        StreamOpen {
            id,
            protocol,
            endpoint,
        } => {
            let [b0, b1] = id.to_be_bytes();
            if let Some(ep) =
                StackBuf::<64>::try_fmt(format_args!("{} {}", endpoint.ip(), endpoint.port()))
            {
                write_parts(out, b'v', &[&[b0, b1, protocol as u8], ep.as_bytes()])
            } else {
                let ep = format!("{} {}", endpoint.ip(), endpoint.port());
                write_parts(out, b'v', &[&[b0, b1, protocol as u8], ep.as_bytes()])
            }
        }
        StreamConnected(id) => write_parts(out, b'j', &[&id.to_be_bytes()]),
        StreamError(id) => write_parts(out, b'e', &[&id.to_be_bytes()]),
        StreamClose(id) => write_parts(out, b'z', &[&id.to_be_bytes()]),
        StreamCredit { id, delta } => {
            write_parts(out, b'a', &[&id.to_be_bytes(), &delta.to_be_bytes()])
        }
        StreamData { id, data } => write_parts(out, b'x', &[&id.to_be_bytes(), data]),
        ReviewPath { kind, path } => {
            write_parts(out, kind as u8, &[path.as_os_str().as_encoded_bytes()])
        }
        ReviewConnect { kind, endpoint } => {
            if let Some(ep) =
                StackBuf::<64>::try_fmt(format_args!("{} {}", endpoint.ip(), endpoint.port()))
            {
                write_parts(out, kind as u8, &[ep.as_bytes()])
            } else {
                let ep = format!("{} {}", endpoint.ip(), endpoint.port());
                write_parts(out, kind as u8, &[ep.as_bytes()])
            }
        }
        ReviewProxy { id } => {
            if let Some(buf) = StackBuf::<16>::try_fmt(format_args!("{id}")) {
                write_parts(out, b'q', &[buf.as_bytes()])
            } else {
                write_parts(out, b'q', &[id.to_string().as_bytes()])
            }
        }
    }
}

fn read_array<const N: usize>(input: &mut impl Read) -> io::Result<[u8; N]> {
    let mut b = [0_u8; N];
    input.read_exact(&mut b)?;
    Ok(b)
}

fn read_u16(input: &mut impl Read) -> io::Result<u16> {
    read_array::<2>(input).map(u16::from_be_bytes)
}

fn read_vec(input: &mut impl Read, len: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0_u8; len];
    if len > 0 {
        input.read_exact(&mut buf)?;
    }
    Ok(buf)
}

fn read_raw_header(input: &mut impl Read, max_len: usize) -> io::Result<RawHeader> {
    let h = read_array::<5>(input)?;
    let len = usize::try_from(u32::from_be_bytes([h[1], h[2], h[3], h[4]]))
        .map_err(|_| invalid_data("invalid length"))?;
    if len > max_len {
        return Err(invalid_data("oversize frame"));
    }
    Ok(RawHeader { kind: h[0], len })
}

struct RawHeader {
    kind: u8,
    len: usize,
}

/// Read and decode one startup frame from broker stdin.
///
/// # Errors
/// Returns an error on EOF, oversize payload, embedded NUL, or invalid frame
/// kind.
pub fn read_startup_frame(input: &mut impl Read) -> io::Result<StartupFrame> {
    let hdr = read_raw_header(input, MAX_STARTUP_FRAME)?;
    let payload = read_vec(input, hdr.len)?;
    if payload.contains(&0) {
        return Err(invalid_data("NUL byte in startup frame"));
    }
    match hdr.kind {
        b'T' => Ok(StartupFrame::TrustCa(payload)),
        b'P' if payload.is_empty() => Ok(StartupFrame::PauseClock),
        b'K' => Ok(StartupFrame::SafeReadPrefixes(parse_safe_prefixes(
            &payload,
        ))),
        b'C' if !payload.is_empty() => Ok(StartupFrame::Exec(
            CString::new(payload).map_err(|_| invalid_data("invalid command"))?,
        )),
        b'S' if payload.is_empty() => Ok(StartupFrame::Sftp),
        _ => Err(invalid_data("unexpected startup frame")),
    }
}

fn read_into<'a>(input: &mut impl Read, buf: &'a mut Vec<u8>, len: usize) -> io::Result<&'a [u8]> {
    buf.clear();
    if len > 0 {
        buf.resize(len, 0);
        input.read_exact(buf)?;
    }
    Ok(buf.as_slice())
}

/// Read and decode one runtime [`BrokerFrameRef`] from broker stdin, reusing
/// `buf` for variable-length payloads.
///
/// # Errors
/// Returns an error on EOF, oversize payload, or invalid protocol frame.
pub fn read_broker_frame_into<'a>(
    input: &mut impl Read,
    buf: &'a mut Vec<u8>,
) -> io::Result<BrokerFrameRef<'a>> {
    use BrokerFrameRef::*;
    use ReviewAnswer::*;
    use StreamCommandRef::*;
    let hdr = read_raw_header(input, MAX_RUNTIME_FRAME)?;
    if hdr.len == 0 {
        return Ok(match hdr.kind {
            b'+' => Decision(Allow),
            b'-' => Decision(Deny),
            b'C' => Decision(AllowCached),
            b'N' => Decision(DenyCached),
            b'A' => Decision(RedirectAutoSniff),
            b'P' => Decision(RedirectHttpOnly),
            b'S' => Decision(RedirectQuic),
            b'f' => Freeze,
            b'I' => InvalidateCache,
            b'K' => SafeReadPrefixes(Vec::new()),
            b'd' => StdinData(&[]),
            _ => return Err(invalid_data("invalid empty broker frame")),
        });
    }

    match hdr.kind {
        b's' if hdr.len == 1 => Ok(Signal(match i32::from(read_array::<1>(input)?[0]) {
            libc::SIGINT => nix::sys::signal::Signal::SIGINT,
            libc::SIGTERM => nix::sys::signal::Signal::SIGTERM,
            libc::SIGHUP => nix::sys::signal::Signal::SIGHUP,
            _ => return Err(invalid_data("unsupported remote signal")),
        })),
        b'j' if matches!(hdr.len, 2 | 4) => Ok(Stream(Connect {
            id: read_u16(input)?,
            origin: (hdr.len == 4).then(|| read_u16(input)).transpose()?,
        })),
        b'z' if hdr.len == 2 => Ok(Stream(Close {
            id: read_u16(input)?,
        })),
        b'q' if hdr.len == 2 => Ok(Stream(RequestReview {
            id: read_u16(input)?,
        })),
        b'a' if hdr.len == 6 => {
            let b = read_array::<6>(input)?;
            Ok(Stream(Credit {
                id: u16::from_be_bytes([b[0], b[1]]),
                delta: u32::from_be_bytes([b[2], b[3], b[4], b[5]]),
            }))
        }
        b'x' if hdr.len >= 2 => {
            let id = read_u16(input)?;
            let data = read_into(input, buf, hdr.len - 2)?;
            Ok(Stream(Data { id, data }))
        }
        b'd' if hdr.len <= 4096 => Ok(StdinData(read_into(input, buf, hdr.len)?)),
        b'K' => Ok(SafeReadPrefixes(parse_safe_prefixes(read_into(
            input, buf, hdr.len,
        )?))),
        _ => Err(invalid_data("invalid broker frame")),
    }
}
