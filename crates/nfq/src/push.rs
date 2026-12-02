//! DNS-forwarder push-socket listener.
//!
//! Receives frames of `{"ip","host","ttl"}` JSON lines (one frame per DNS
//! answer) from the DNS forwarder and inserts them into the in-memory cache.
//! The socket is optional: if it does not exist or cannot be bound, the daemon
//! falls back to the on-disk cache.

use std::{
    net::IpAddr,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use agent_sandbox_core::{
    DEFAULT_MAX_TTL, DnsCache,
    hosts::{is_displayable_hostname, normalize_host},
    network_revocation::NetworkPolicyRevocation,
};
use tracing::{info, warn};

use crate::{flow::NfqState, verdict_cache::VerdictCache};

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

    let listener = match std::os::unix::net::UnixDatagram::bind(push_socket) {
        Ok(s) => s,
        Err(err) => {
            warn!(socket = %push_socket.display(), error = %err, "push socket bind failed");
            return;
        }
    };

    if let Err(err) = restrict_push_socket_permissions(push_socket) {
        warn!(socket = %push_socket.display(), error = %err, "push socket chmod failed");
    }

    if let Err(err) = enable_passcred(&listener) {
        warn!(socket = %push_socket.display(), error = %err, "push socket SO_PASSCRED failed");
        return;
    }

    info!(socket = %push_socket.display(), trusted_uid, "push socket listener bound");
    let cache = Arc::clone(&state.dns_cache);
    let revocation = state.network_revocation.clone();
    let verdicts = state.verdict_cache.cache().cloned();

    std::thread::Builder::new()
        .name("dns-push-listener".to_string())
        .spawn(move || {
            // Larger than the forwarder's frame limit.
            let mut buf = [0u8; 8192];

            let mut warnings = WarnLimiter::default();

            loop {
                let DatagramReceipt { len: n, cred } =
                    match recv_datagram_with_creds(&listener, &mut buf) {
                        Ok(receipt) => receipt,
                        Err(error) => {
                            if warnings.ready() {
                                warn!(%error, "push socket receive failed");
                            }

                            continue;
                        }
                    };

                if cred.uid != trusted_uid {
                    warn!(
                        peer_uid = cred.uid,
                        peer_pid = cred.pid,
                        trusted_uid,
                        "push socket rejected untrusted peer"
                    );

                    continue;
                }

                let frame = match std::str::from_utf8(&buf[..n]) {
                    Ok(s) => s,
                    Err(error) => {
                        if warnings.ready() {
                            warn!(%error, "push socket non-utf8 frame");
                        }

                        continue;
                    }
                };

                let mut entries = Vec::new();

                for line in frame
                    .split(['\n', '\r', '\0'])
                    .filter(|line| !line.is_empty())
                {
                    match serde_json::from_str::<PushMapping>(line) {
                        Ok(entry) => entries.push(entry),
                        Err(_) if warnings.ready() => warn!(line, "push socket malformed JSON"),
                        Err(_) => {}
                    }
                }

                if let Err(error) = apply_push_mappings(
                    &cache,
                    revocation.as_deref(),
                    verdicts.as_deref(),
                    &entries,
                ) && warnings.ready()
                {
                    warn!(%error, "DNS push mappings not applied");
                }
            }
        })
        .expect("spawn push socket listener");
}

/// Admits one warning per interval so a persistent failure on the push socket
/// cannot flood the log.
#[derive(Default)]
struct WarnLimiter {
    last: Option<Instant>,
}

impl WarnLimiter {
    const INTERVAL: Duration = Duration::from_secs(10);

    fn ready(&mut self) -> bool {
        let now = Instant::now();

        if self
            .last
            .is_some_and(|last| now.duration_since(last) < Self::INTERVAL)
        {
            return false;
        }

        self.last = Some(now);
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UnixPeerCred {
    pid: u32,
    uid: u32,
    gid: u32,
}

/// Bytes received on the push socket with the sender's credentials.
struct DatagramReceipt {
    len: usize,
    cred: UnixPeerCred,
}

fn restrict_push_socket_permissions(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

fn enable_passcred(sock: &std::os::unix::net::UnixDatagram) -> std::io::Result<()> {
    use nix::sys::socket::{setsockopt, sockopt::PassCred};

    setsockopt(sock, PassCred, &true).map_err(std::io::Error::from)
}

fn recv_datagram_with_creds(
    sock: &std::os::unix::net::UnixDatagram,
    buf: &mut [u8],
) -> std::io::Result<DatagramReceipt> {
    use std::{io::IoSliceMut, os::unix::io::AsRawFd};

    use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg};

    let mut cmsg = [0u8; 128];
    let mut iov = [IoSliceMut::new(buf)];

    let msg: nix::sys::socket::RecvMsg<'_, '_, ()> = recvmsg(
        sock.as_raw_fd(),
        &mut iov,
        Some(&mut cmsg),
        MsgFlags::empty(),
    )
    .map_err(std::io::Error::from)?;

    let cred = msg
        .cmsgs()?
        .find_map(|cmsg| match cmsg {
            ControlMessageOwned::ScmCredentials(cred) => Some(UnixPeerCred {
                pid: u32::try_from(cred.pid()).unwrap_or(u32::MAX),
                uid: cred.uid(),
                gid: cred.gid(),
            }),
            _ => None,
        })
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "push socket frame missing SCM_CREDENTIALS",
            )
        })?;

    Ok(DatagramReceipt {
        len: msg.bytes,
        cred,
    })
}

/// Apply the validated mappings of one frame to the in-memory DNS cache.
fn apply_push_mappings<V: VerdictCache>(
    cache: &Arc<std::sync::Mutex<DnsCache>>,
    revocation: Option<&NetworkPolicyRevocation>,
    verdicts: Option<&V>,
    entries: &[PushMapping],
) -> std::io::Result<()> {
    // Reject a malformed mapping before it retires verdicts: only a real
    // address and a plain hostname can change what a flow is judged as.
    let valid = || {
        entries.iter().filter(|entry| {
            entry.ip.parse::<IpAddr>().is_ok()
                && is_displayable_hostname(&normalize_host(&entry.host))
        })
    };

    let mut cache = cache
        .lock()
        .map_err(|_| std::io::Error::other("DNS cache lock poisoned"))?;

    // A mapping whose name is already the newest live one for its address
    // moves no approval and leaves the chosen name alone: it only refreshes
    // the expiry, so the cached verdicts stay.
    let changes_names = valid().any(|entry| {
        cache.lookup(&entry.ip).as_deref() != Some(normalize_host(&entry.host).as_str())
    });

    if changes_names {
        if let Some(guard) = revocation {
            guard.revoke()?;
        }
        // A pushed mapping can move an approval to another address, so cached
        // destination verdicts retire with the grants. A verdict that cannot
        // be retired would outlive the mapping it was decided for, so the
        // mappings are not applied.
        if let Some(verdicts) = verdicts {
            verdicts.invalidate()?;
        }
    }

    for entry in valid() {
        cache.remember_ephemeral(&entry.ip, &entry.host, entry.ttl.min(DEFAULT_MAX_TTL));
    }

    drop(cache);
    Ok(())
}

#[derive(serde::Deserialize)]
struct PushMapping {
    ip: String,
    host: String,

    #[serde(default)]
    ttl: u32,
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use agent_sandbox_core::verdict_map::DestKey;

    use super::*;
    use crate::flow::tests::state_for_tests;

    #[derive(Default)]
    struct CountingVerdictCache {
        invalidations: AtomicUsize,
    }

    impl VerdictCache for CountingVerdictCache {
        fn cached_verdict(&self, _key: &DestKey) -> Option<u8> {
            None
        }

        fn generation(&self) -> u32 {
            1
        }

        fn publish_verdict(&self, _key: &DestKey, _verdict: u8, _generation: u32) {}

        fn clear_verdict(&self, _key: &DestKey) {}

        fn invalidate(&self) -> std::io::Result<()> {
            self.invalidations.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    fn mapping(ip: &str, host: &str) -> PushMapping {
        PushMapping {
            ip: ip.into(),
            host: host.into(),
            ttl: 300,
        }
    }

    #[test]
    fn only_mappings_that_change_a_name_retire_cached_verdicts() {
        let state = state_for_tests();
        let verdicts = CountingVerdictCache::default();
        let apply = |entries: &[PushMapping]| {
            apply_push_mappings(&state.dns_cache, None, Some(&verdicts), entries)
                .expect("apply mappings");
            verdicts.invalidations.load(Ordering::SeqCst)
        };

        // A whole answer retires the cache once, not once per record.
        let answer = [
            mapping("192.0.2.1", "a.example"),
            mapping("192.0.2.2", "a.example"),
            mapping("2001:db8::1", "a.example"),
        ];

        assert_eq!(apply(&answer), 1);
        // The same answer again changes nothing.
        assert_eq!(apply(&answer), 1);
        assert_eq!(apply(&[mapping("192.0.2.1", "A.example.")]), 1);

        // A second name on a shared address becomes the chosen one.
        assert_eq!(apply(&[mapping("192.0.2.1", "b.example")]), 2);
        // The first name is no longer the newest, so repeating it reorders.
        assert_eq!(apply(&[mapping("192.0.2.1", "a.example")]), 3);
        assert_eq!(apply(&[mapping("192.0.2.1", "a.example")]), 3);

        let names = state
            .dns_cache
            .lock()
            .expect("lock dns cache")
            .names("192.0.2.1");
        assert_eq!(names[0].host, "a.example");
    }

    #[test]
    fn push_mapping_applies_to_cache() {
        let state = state_for_tests();

        let entry = PushMapping {
            ip: "93.184.216.34".to_string(),
            host: "example.com".to_string(),
            ttl: 300,
        };

        apply_push_mappings(
            &state.dns_cache,
            None,
            None::<&crate::verdict_cache::MapVerdictCache>,
            &[entry],
        )
        .expect("apply mapping");

        assert_eq!(
            state
                .dns_cache
                .lock()
                .expect("lock dns cache")
                .lookup("93.184.216.34")
                .as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn listener_applies_every_line_of_one_frame() {
        use std::os::unix::fs::MetadataExt;

        let socket_path = std::env::temp_dir().join(format!(
            "agent-sandbox-nfq-push-frame-{}.sock",
            std::process::id()
        ));

        let state = state_for_tests();
        let uid = std::fs::metadata("/proc/self").expect("own uid").uid();
        spawn_push_socket_listener(&socket_path, uid, &state);

        std::os::unix::net::UnixDatagram::unbound()
            .expect("unbound sender")
            .send_to(
                b"{\"ip\":\"192.0.2.1\",\"host\":\"a.example\",\"ttl\":60}\nnot json\n{\"ip\":\"192.0.2.2\",\"host\":\"b.example\",\"ttl\":60}\n",
                &socket_path,
            )
            .expect("send frame");

        let lookup = |ip: &str| state.dns_cache.lock().expect("lock dns cache").lookup(ip);
        let deadline = Instant::now() + Duration::from_secs(5);

        while lookup("192.0.2.2").is_none() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }

        assert_eq!(lookup("192.0.2.1").as_deref(), Some("a.example"));
        assert_eq!(lookup("192.0.2.2").as_deref(), Some("b.example"));
        let _ = std::fs::remove_file(socket_path);
    }

    #[test]
    fn push_mapping_with_a_hostile_name_or_address_is_not_applied() {
        let state = state_for_tests();

        let hostile = [
            PushMapping {
                ip: "93.184.216.34".into(),
                host: "bad host.example".into(),
                ttl: 300,
            },
            PushMapping {
                ip: "93.184.216.34".into(),
                host: "a#b.example".into(),
                ttl: 300,
            },
            PushMapping {
                ip: "93.184.216.34".into(),
                host: "10.9.9.9".into(),
                ttl: 300,
            },
            PushMapping {
                ip: "not-an-ip".into(),
                host: "example.com".into(),
                ttl: 300,
            },
        ];

        for entry in &hostile {
            apply_push_mappings(
                &state.dns_cache,
                None,
                None::<&crate::verdict_cache::MapVerdictCache>,
                std::slice::from_ref(entry),
            )
            .expect("apply mapping");
        }

        let cache = state.dns_cache.lock().expect("lock dns cache");
        let shared = cache.names("93.184.216.34");
        let invalid = cache.names("not-an-ip");
        drop(cache);
        assert_eq!(shared, Vec::new());
        assert_eq!(invalid, Vec::new());
    }

    #[test]
    fn push_socket_rejects_untrusted_peer_uid() {
        use std::{
            os::unix::fs::PermissionsExt,
            time::{SystemTime, UNIX_EPOCH},
        };

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());

        let socket_path = std::env::temp_dir().join(format!(
            "agent-sandbox-nfq-push-{}-{stamp}.sock",
            std::process::id()
        ));

        let _ = std::fs::remove_file(&socket_path);
        let listener = std::os::unix::net::UnixDatagram::bind(&socket_path).expect("bind listener");

        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod push socket");

        enable_passcred(&listener).expect("SO_PASSCRED");
        let state = state_for_tests();
        let cache = Arc::clone(&state.dns_cache);
        let listener_path = socket_path.clone();

        let listener_thread = std::thread::spawn(move || {
            let mut buf = [0_u8; 512];

            let Ok(DatagramReceipt { len: n, cred }) =
                recv_datagram_with_creds(&listener, &mut buf)
            else {
                return false;
            };

            if cred.uid != 0 {
                return false;
            }

            let line = std::str::from_utf8(&buf[..n]).expect("utf8");
            let entry: PushMapping = serde_json::from_str(line.trim()).expect("json");
            apply_push_mappings(
                &cache,
                None,
                None::<&crate::verdict_cache::MapVerdictCache>,
                &[entry],
            )
            .expect("apply mapping");
            true
        });

        let sender = std::os::unix::net::UnixDatagram::unbound().expect("unbound sender");

        sender
            .send_to(
                br#"{"ip":"1.2.3.4","host":"evil.com","ttl":60}"#,
                &listener_path,
            )
            .expect("send push frame");

        let accepted = listener_thread.join().expect("listener thread");
        assert!(!accepted, "untrusted peer uid must not apply push mappings");

        assert!(
            state
                .dns_cache
                .lock()
                .expect("lock dns cache")
                .lookup("1.2.3.4")
                .is_none()
        );

        let _ = std::fs::remove_file(socket_path);
    }
}
