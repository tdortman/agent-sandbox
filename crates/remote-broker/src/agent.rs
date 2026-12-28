//! Hardened SSH agent filter.
//!
//! Answers only `SSH_AGENTC_REQUEST_IDENTITIES (11)` and
//! `SSH_AGENTC_SIGN_REQUEST (13)`. Never lists or signs with custody keys or
//! certificate keys, validates flags and signed payloads (`SSHSIG` and RFC 4252
//! userauth), and re-checks custody after `policyd` approval returns.

use std::{borrow::Cow, collections::BTreeSet, io, sync::Arc, time::Duration};

use agent_sandbox_core::remote::{Access, KeyUse};
use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
use ring::digest::{SHA256, digest};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};
use tracing::debug;

use crate::{
    inventory::{
        BrokerEnv, Inventory, InventoryCache, eof, invalid_data, invalid_input, timed_out,
    },
    policyd::{CallerIdentity, CheckSubject, PolicydClient},
};

const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;

const MAX_AGENT_PACKET: usize = 256 * 1024;
const AGENT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const UPSTREAM_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Compute OpenSSH `SHA256:<base64>` fingerprint of a wire public-key blob.
#[must_use]
pub fn key_fingerprint(blob: &[u8]) -> String {
    let mut out = String::with_capacity(7 + 43);
    out.push_str("SHA256:");
    STANDARD_NO_PAD.encode_string(digest(&SHA256, blob).as_ref(), &mut out);
    out
}

struct WireReader<'a> {
    buf: &'a [u8],
}

impl<'a> WireReader<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    fn read_u8(&mut self) -> Option<u8> {
        let (&byte, rest) = self.buf.split_first()?;
        self.buf = rest;
        Some(byte)
    }

    const fn read_u32(&mut self) -> Option<u32> {
        if self.buf.len() < 4 {
            return None;
        }
        let (head, rest) = self.buf.split_at(4);
        self.buf = rest;
        Some(u32::from_be_bytes([head[0], head[1], head[2], head[3]]))
    }

    fn read_string(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.read_u32()?).ok()?;
        let (head, rest) = self.buf.split_at_checked(len)?;
        self.buf = rest;
        Some(head)
    }

    const fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
}

fn key_algorithm(blob: &[u8]) -> Option<&str> {
    std::str::from_utf8(WireReader::new(blob).read_string()?).ok()
}

/// Classified signing purpose from an `SSH_AGENTC_SIGN_REQUEST` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignaturePurpose {
    /// RFC 4252 SSH user authentication.
    UserAuth,
    /// OpenSSH `SSHSIG` signature in a validated printable namespace.
    SshSig {
        /// Signing namespace (e.g. `"git"`).
        namespace: String,
    },
}

/// Parse and strictly validate the signed payload of an
/// `SSH_AGENTC_SIGN_REQUEST` against `key_blob`.
///
/// # Errors
/// Returns a static error description if the payload is malformed, has
/// trailing bytes, uses an incompatible algorithm, or has control characters in
/// its `SSHSIG` namespace.
pub fn parse_signature_purpose(
    key_blob: &[u8],
    payload: &[u8],
) -> Result<SignaturePurpose, &'static str> {
    let key_type = key_algorithm(key_blob).ok_or("invalid key blob")?;
    if key_type.contains("-cert-") {
        return Err("certificate keys are not permitted");
    }

    if let Some(rest) = payload.strip_prefix(b"SSHSIG") {
        let mut r = WireReader::new(rest);
        let ns_bytes = r.read_string().ok_or("missing SSHSIG namespace")?;
        if ns_bytes.is_empty() || ns_bytes.len() > 255 {
            return Err("invalid SSHSIG namespace length");
        }
        if ns_bytes.iter().any(|&b| !(0x20..=0x7E).contains(&b)) {
            return Err("non-printable character in SSHSIG namespace");
        }
        let namespace = std::str::from_utf8(ns_bytes)
            .map_err(|_| "invalid UTF-8 SSHSIG namespace")?
            .to_owned();
        if !r.read_string().ok_or("missing SSHSIG reserved")?.is_empty() {
            return Err("non-empty SSHSIG reserved field");
        }
        let expected_len = match r.read_string().ok_or("missing SSHSIG hash algorithm")? {
            b"sha256" => 32,
            b"sha512" => 64,
            _ => return Err("unsupported SSHSIG hash algorithm"),
        };
        let hash = r.read_string().ok_or("missing SSHSIG hash")?;
        if hash.len() != expected_len || !r.is_empty() {
            return Err("malformed SSHSIG hash or trailing bytes");
        }
        return Ok(SignaturePurpose::SshSig { namespace });
    }

    let mut r = WireReader::new(payload);
    if r.read_string().ok_or("missing session id")?.is_empty() {
        return Err("empty session id");
    }
    if r.read_u8() != Some(50) {
        return Err("unsupported SSH signature payload");
    }
    let user = r.read_string().ok_or("missing userauth username")?;
    let service = r.read_string().ok_or("missing userauth service")?;
    let method = r.read_string().ok_or("missing userauth method")?;
    let has_sig = r.read_u8();
    let sig_alg = std::str::from_utf8(r.read_string().ok_or("missing userauth algorithm")?)
        .map_err(|_| "invalid userauth algorithm")?;
    let signed_key = r.read_string().ok_or("missing userauth public key")?;
    // OpenSSH 8.9 and later append the server's host key when both sides can
    // bind the signature to it. The filter never learns which destination a
    // signature is for (policy names only the key and agent extensions are
    // refused), so the host key is checked for form alone.
    let host_key_ok = match method {
        b"publickey" => true,
        b"publickey-hostbound-v00@openssh.com" => r.read_string().and_then(key_algorithm).is_some(),
        _ => false,
    };
    let alg_ok = if key_type == "ssh-rsa" {
        matches!(sig_alg, "ssh-rsa" | "rsa-sha2-256" | "rsa-sha2-512")
    } else {
        key_type == sig_alg
    };
    if user.is_empty()
        || service != b"ssh-connection"
        || !host_key_ok
        || has_sig != Some(1)
        || !alg_ok
        || signed_key != key_blob
        || !r.is_empty()
    {
        return Err("malformed userauth signing payload");
    }
    Ok(SignaturePurpose::UserAuth)
}

async fn read_packet_into(
    stream: &mut UnixStream,
    timeout: Duration,
    buf: &mut Vec<u8>,
) -> io::Result<bool> {
    let mut header = [0_u8; 4];
    match tokio::time::timeout(timeout, stream.read_exact(&mut header)).await {
        Ok(Ok(_)) => {}
        Ok(Err(err)) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
        Ok(Err(err)) => return Err(err),
        Err(_) => return Ok(false),
    }
    let len = usize::try_from(u32::from_be_bytes(header))
        .map_err(|_| invalid_data("invalid agent packet length"))?;
    if len == 0 || len > MAX_AGENT_PACKET {
        return Err(invalid_data("agent packet out of bounds"));
    }
    buf.resize(len, 0);
    tokio::time::timeout(timeout, stream.read_exact(buf))
        .await
        .map_err(|_| timed_out("agent packet read timed out"))??;
    Ok(true)
}

async fn write_packet(stream: &mut UnixStream, body: &[u8]) -> io::Result<()> {
    let len = u32::try_from(body.len()).map_err(|_| invalid_input("oversize agent packet"))?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(body).await
}

async fn upstream_exchange(agent_sock: &str, request: &[u8]) -> io::Result<Vec<u8>> {
    let mut upstream = tokio::time::timeout(UPSTREAM_IO_TIMEOUT, UnixStream::connect(agent_sock))
        .await
        .map_err(|_| timed_out("upstream ssh-agent connect timed out"))??;
    tokio::time::timeout(UPSTREAM_IO_TIMEOUT, write_packet(&mut upstream, request))
        .await
        .map_err(|_| timed_out("upstream ssh-agent write timed out"))??;
    let mut body = Vec::new();
    if !read_packet_into(&mut upstream, UPSTREAM_IO_TIMEOUT, &mut body).await? {
        return Err(eof("upstream ssh-agent closed"));
    }
    Ok(body)
}

struct VisibleIdentity<'a> {
    blob: &'a [u8],
    comment: &'a [u8],
}

/// The upstream agent's identities answer, empty when it cannot be listed.
async fn list_identities(inventory: &Inventory) -> Vec<u8> {
    let Some(agent_sock) = inventory.filter_agent.as_deref() else {
        return Vec::new();
    };
    upstream_exchange(agent_sock, &[SSH_AGENTC_REQUEST_IDENTITIES])
        .await
        .unwrap_or_default()
}

/// Identities in an upstream answer that are neither certificates nor custody
/// keys.
fn visible_identities<'a>(
    answer: &'a [u8],
    custody: &BTreeSet<String>,
) -> Vec<VisibleIdentity<'a>> {
    let mut r = WireReader::new(answer);
    if r.read_u8() != Some(SSH_AGENT_IDENTITIES_ANSWER) {
        return Vec::new();
    }
    let Some(count) = r.read_u32() else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(count.min(64) as usize);
    for _ in 0..count.min(4096) {
        let (Some(blob), Some(comment)) = (r.read_string(), r.read_string()) else {
            break;
        };
        if key_algorithm(blob).is_none_or(|alg| alg.contains("-cert-")) {
            continue;
        }
        if !custody.contains(&key_fingerprint(blob)) {
            out.push(VisibleIdentity { blob, comment });
        }
    }
    out
}

fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&u32::try_from(bytes.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn encode_identities_answer(identities: &[VisibleIdentity<'_>]) -> Vec<u8> {
    let size = 1
        + 4
        + identities
            .iter()
            .map(|id| 4 + id.blob.len() + 4 + id.comment.len())
            .sum::<usize>();
    let mut out = Vec::with_capacity(size);
    out.push(SSH_AGENT_IDENTITIES_ANSWER);
    out.extend_from_slice(
        &u32::try_from(identities.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    for id in identities {
        push_bytes(&mut out, id.blob);
        push_bytes(&mut out, id.comment);
    }
    out
}

async fn resolve_caller_inventory(
    env: &BrokerEnv,
    policyd: &PolicydClient,
    cache: &InventoryCache,
    caller: &CallerIdentity,
) -> io::Result<Arc<Inventory>> {
    let snapshot = policyd.remote_policy(caller).await?;
    let groups = snapshot.remote_hosts.into_keys().map(Cow::Owned).collect();
    cache.resolve(env, groups).await
}

fn find_visible_identity(
    answer: &[u8],
    custody: &BTreeSet<String>,
    target_blob: &[u8],
) -> Option<String> {
    let mut r = WireReader::new(answer);
    if r.read_u8() != Some(SSH_AGENT_IDENTITIES_ANSWER) {
        return None;
    }
    let count = r.read_u32()?;
    for _ in 0..count.min(4096) {
        let (Some(blob), Some(_comment)) = (r.read_string(), r.read_string()) else {
            break;
        };
        if blob != target_blob {
            continue;
        }
        if key_algorithm(blob).is_none_or(|alg| alg.contains("-cert-")) {
            return None;
        }
        let fingerprint = key_fingerprint(blob);
        return (!custody.contains(&fingerprint)).then_some(fingerprint);
    }
    None
}

/// Serve one sandboxed client connection on `agent.sock`.
pub async fn serve_agent_connection(
    mut stream: UnixStream,
    caller: CallerIdentity,
    env: &BrokerEnv,
    policyd: &PolicydClient,
    inventory_cache: &InventoryCache,
) {
    let mut packet = Vec::new();
    loop {
        if packet.capacity() > 64 * 1024 {
            packet.shrink_to(64 * 1024);
        }
        match read_packet_into(&mut stream, AGENT_IDLE_TIMEOUT, &mut packet).await {
            Ok(true) => {}
            Ok(false) => return,
            Err(err) => {
                debug!(%err, pid = caller.pid, "agent client read error");
                return;
            }
        }
        if !caller.is_alive() {
            return;
        }
        let reply: Cow<'static, [u8]> = match packet[0] {
            SSH_AGENTC_REQUEST_IDENTITIES if packet.len() == 1 => {
                match resolve_caller_inventory(env, policyd, inventory_cache, &caller).await {
                    Ok(inv) => {
                        let answer = list_identities(&inv).await;
                        Cow::Owned(encode_identities_answer(&visible_identities(
                            &answer, &inv.keys,
                        )))
                    }
                    Err(_) => Cow::Borrowed(&[SSH_AGENT_FAILURE]),
                }
            }
            SSH_AGENTC_SIGN_REQUEST => {
                try_sign_request(&packet, &caller, env, policyd, inventory_cache)
                    .await
                    .map_or(Cow::Borrowed(&[SSH_AGENT_FAILURE]), Cow::Owned)
            }
            _ => Cow::Borrowed(&[SSH_AGENT_FAILURE]),
        };
        if write_packet(&mut stream, &reply).await.is_err() {
            return;
        }
    }
}

async fn try_sign_request(
    packet: &[u8],
    caller: &CallerIdentity,
    env: &BrokerEnv,
    policyd: &PolicydClient,
    inventory_cache: &InventoryCache,
) -> Option<Vec<u8>> {
    let mut r = WireReader::new(&packet[1..]);
    let key_blob = r.read_string()?;
    let data = r.read_string()?;
    // Valid `SSH_AGENTC_SIGN_REQUEST` flag bits: 0, `RSA_SHA2_256 (2)`,
    // `RSA_SHA2_512 (4)`.
    let flags = r.read_u32()?;
    if !r.is_empty() || !matches!(flags, 0 | 2 | 4) {
        return None;
    }
    let purpose = parse_signature_purpose(key_blob, data).ok()?;
    let inv_before = resolve_caller_inventory(env, policyd, inventory_cache, caller)
        .await
        .ok()?;
    let answer = list_identities(&inv_before).await;
    let fingerprint = find_visible_identity(&answer, &inv_before.keys, key_blob)?;

    let namespace = match purpose {
        SignaturePurpose::UserAuth => None,
        SignaturePurpose::SshSig { namespace } => Some(namespace),
    };
    let subject = CheckSubject {
        destinations: &[],
        operation: None,
        access: Some(Access::Key {
            key: KeyUse {
                fingerprint: fingerprint.clone(),
                namespace,
            },
        }),
        deny_paths: Vec::new(),
    };
    let allowed = policyd.remote_check(caller, subject).await.ok()?;
    if !allowed || !caller.is_alive() {
        return None;
    }

    // Re-check custody AFTER interactive approval returns to close the TOCTOU
    // window where a remote host using this key was added while prompting.
    let inv_after = resolve_caller_inventory(env, policyd, inventory_cache, caller)
        .await
        .ok()?;
    if inv_after.keys.contains(&fingerprint) {
        return None;
    }
    upstream_exchange(inv_after.filter_agent.as_deref()?, packet)
        .await
        .ok()
}
