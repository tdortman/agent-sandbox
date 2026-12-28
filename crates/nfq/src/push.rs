//! DNS-forwarder push-socket listener.
//!
//! Receives frames of `{"ip","host","ttl"}` JSON lines (one frame per DNS
//! answer) from the DNS forwarder and inserts them into the in-memory cache.
//! The socket is optional: if it does not exist or cannot be bound, the daemon
//! falls back to the on-disk cache.

use std::{
    io::{self, IoSliceMut},
    net::IpAddr,
    os::unix::{fs::PermissionsExt, io::AsRawFd, net::UnixDatagram},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use agent_sandbox_core::{
    DEFAULT_MAX_TTL, DnsCache, hosts::is_displayable_hostname, log_pace::LogPace,
    network_revocation::NetworkPolicyRevocation,
};
use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg, setsockopt, sockopt::PassCred};
use tracing::{info, warn};

use crate::{
    flow::{NfqState, retire_network_grants},
    verdict_cache::MapVerdictCache,
};

/// Background thread that consumes frames of `{"ip","host","ttl"}` lines from
/// the DNS forwarder's push socket and inserts them into the in-memory cache.
/// The socket is optional: if `push_socket` does not exist or cannot be bound,
/// the daemon falls back to the on-disk cache only.
pub fn spawn_push_socket_listener(push_socket: &Path, trusted_uid: u32, state: &NfqState) {
    if !push_socket.exists()
        && let Some(parent) = push_socket.parent()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    // Remove any stale socket file so bind succeeds. The forwarder is a
    // client and does not own the socket file, so we always unlink before
    // binding.
    let _ = std::fs::remove_file(push_socket);

    let listener = match UnixDatagram::bind(push_socket) {
        Ok(s) => s,
        Err(err) => {
            warn!(socket = %push_socket.display(), error = %err, "push socket bind failed");
            return;
        }
    };
    if let Err(err) = std::fs::set_permissions(push_socket, std::fs::Permissions::from_mode(0o600))
    {
        warn!(socket = %push_socket.display(), error = %err, "push socket chmod failed");
    }
    if let Err(err) = setsockopt(&listener, PassCred, &true) {
        warn!(socket = %push_socket.display(), error = %err, "push socket SO_PASSCRED failed");
        return;
    }

    info!(socket = %push_socket.display(), trusted_uid, "push socket listener bound");
    let cache = Arc::clone(&state.dns_cache);
    let revocation = state.network_revocation.clone();
    let verdicts = state.verdict_cache.clone();

    std::thread::Builder::new()
        .name("dns-push-listener".to_string())
        .spawn(move || {
            // Larger than the forwarder's frame limit.
            let mut buf = [0u8; 8192];
            let warnings = LogPace::every(Duration::from_secs(10));
            loop {
                let receipt = match recv_datagram_with_creds(&listener, &mut buf) {
                    Ok(receipt) => receipt,
                    Err(error) => {
                        if warnings.due() {
                            warn!(%error, "push socket receive failed");
                        }
                        continue;
                    }
                };
                if receipt.uid != trusted_uid {
                    warn!(
                        peer_uid = receipt.uid,
                        peer_pid = receipt.pid,
                        trusted_uid,
                        "push socket rejected untrusted peer"
                    );
                    continue;
                }
                let frame = match std::str::from_utf8(&buf[..receipt.len]) {
                    Ok(s) => s,
                    Err(error) => {
                        if warnings.due() {
                            warn!(%error, "push socket non-utf8 frame");
                        }
                        continue;
                    }
                };
                if let Err(error) = apply_push_mappings(
                    &cache,
                    revocation.as_deref(),
                    verdicts.as_deref(),
                    frame,
                    &warnings,
                ) && warnings.due()
                {
                    warn!(%error, "DNS push mappings not applied");
                }
            }
        })
        .expect("spawn push socket listener");
}

/// Bytes received on the push socket with the sender's credentials.
struct DatagramReceipt {
    len: usize,
    pid: u32,
    uid: u32,
}

fn recv_datagram_with_creds(sock: &UnixDatagram, buf: &mut [u8]) -> io::Result<DatagramReceipt> {
    let mut cmsg = [0u8; 128];
    let mut iov = [IoSliceMut::new(buf)];
    let msg: nix::sys::socket::RecvMsg<'_, '_, ()> = recvmsg(
        sock.as_raw_fd(),
        &mut iov,
        Some(&mut cmsg),
        MsgFlags::empty(),
    )
    .map_err(io::Error::from)?;
    msg.cmsgs()?
        .find_map(|cmsg| match cmsg {
            ControlMessageOwned::ScmCredentials(cred) => Some(DatagramReceipt {
                len: msg.bytes,
                pid: u32::try_from(cred.pid()).unwrap_or(u32::MAX),
                uid: cred.uid(),
            }),
            _ => None,
        })
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "push socket frame missing SCM_CREDENTIALS",
            )
        })
}

/// Apply the validated mappings of one frame to the in-memory DNS cache
/// using two borrowing passes so no `Vec` or `String` is allocated per frame.
fn apply_push_mappings(
    cache: &Arc<Mutex<DnsCache>>,
    revocation: Option<&NetworkPolicyRevocation>,
    verdicts: Option<&MapVerdictCache>,
    frame: &str,
    warnings: &LogPace,
) -> io::Result<()> {
    let mut cache = cache
        .lock()
        .map_err(|_| io::Error::other("DNS cache lock poisoned"))?;
    let mut any_changed = false;
    let mut any_valid = false;

    for line in frame
        .split(['\n', '\r', '\0'])
        .filter(|line| !line.is_empty())
    {
        let Ok(entry) = serde_json::from_str::<PushMapping<'_>>(line) else {
            if warnings.due() {
                warn!(line, "push socket malformed JSON");
            }
            continue;
        };
        if entry.ip.parse::<IpAddr>().is_err() {
            continue;
        }
        let host = agent_sandbox_core::normalize_host_cow(&entry.host);
        if !is_displayable_hostname(&host) {
            continue;
        }
        any_valid = true;
        // A mapping whose name is already the newest live one for its address
        // moves no approval and leaves the chosen name alone: it only refreshes
        // the expiry, so the cached verdicts stay.
        if cache.live_names(&entry.ip).next().map(|n| n.host) != Some(host.as_ref()) {
            any_changed = true;
        }
    }

    if !any_valid {
        return Ok(());
    }
    if any_changed {
        retire_network_grants(revocation, verdicts)?;
    }

    for line in frame
        .split(['\n', '\r', '\0'])
        .filter(|line| !line.is_empty())
    {
        let Ok(entry) = serde_json::from_str::<PushMapping<'_>>(line) else {
            continue;
        };
        if entry.ip.parse::<IpAddr>().is_err() {
            continue;
        }
        let host = agent_sandbox_core::normalize_host_cow(&entry.host);
        if !is_displayable_hostname(&host) {
            continue;
        }
        cache.remember_ephemeral(&entry.ip, &host, entry.ttl.min(DEFAULT_MAX_TTL));
    }
    drop(cache);
    Ok(())
}

#[derive(serde::Deserialize)]
struct PushMapping<'a> {
    #[serde(borrow)]
    ip: std::borrow::Cow<'a, str>,
    #[serde(borrow)]
    host: std::borrow::Cow<'a, str>,
    #[serde(default)]
    ttl: u32,
}
