//! Pinned verdict cache between nfq and the in-kernel destination gate, plus
//! policyd's decision-generation subscription.
//!
//! The daemon publishes policyd's replayable destination verdicts into the
//! `verdicts` map and consults them before the next RPC for the same
//! (namespace, sandbox cgroup, protocol, IP, port). Sandboxes share one
//! namespace but merge different policy layers, so an entry is only ever
//! replayed to the cgroup it was decided for. Entries carry the namespace
//! generation they were published under; a generation mismatch is a miss, so
//! revocation retires every entry with one map write instead of a scan.
//!
//! Policyd also publishes a value that changes whenever an answer it gave
//! earlier could come out differently. nfq replays an allow from the verdict
//! cache only while it holds that value: every publication that differs from
//! the known one, and the loss of the subscription, retire every cached
//! verdict.

use std::{
    io,
    os::{fd::AsFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use agent_sandbox_core::{
    RpcConnection, RpcMessage, RpcReply, RpcRequest, SocketIdentity, process_cgroup_path,
    socket_owner::process_start_time_ticks,
    verdict_map::{DestKey, NamespaceState, VERDICT_PROTO_TCP, VERDICT_PROTO_UDP, VerdictMap},
};
use tracing::{debug, info, warn};

use crate::{
    args::Cli,
    flow::NfqState,
    packet::{PacketMeta, TransportProtocol},
};

/// Wait before the first resubscription, doubled up to the maximum while
/// policyd stays unreachable.
const RESUBSCRIBE_BACKOFF_MIN: Duration = Duration::from_millis(200);
const RESUBSCRIBE_BACKOFF_MAX: Duration = Duration::from_secs(5);

/// Pinned-map verdict cache for one namespace.
#[derive(Debug)]
pub struct MapVerdictCache {
    map: Mutex<VerdictMap>,
    pub(crate) netns: u64,
    pub(crate) proxy_uid: u32,
}

impl MapVerdictCache {
    /// Open the pinned maps and publish the initial namespace state, under a
    /// generation no earlier entry carries.
    ///
    /// The pinned maps outlive the daemon, so entries published before a
    /// restart are still in them, stamped with generations up to the one the
    /// map last held. The new generation is the next one: none of those
    /// entries matches it, so a restarted daemon starts with no usable entry.
    ///
    /// # Errors
    /// Returns an error when the pins are missing or unreadable, or when the
    /// initial state cannot be published.
    pub fn open(directory: &Path, netns: u64, proxy_uid: u32) -> io::Result<Self> {
        let mut map = VerdictMap::open(directory)?;
        let generation = map
            .state(netns)?
            .map_or(1, |state| state.generation.wrapping_add(1).max(1));
        map.set_state(netns, NamespaceState {
            generation,
            proxy_uid,
            reserved: 0,
        })?;
        Ok(Self {
            map: Mutex::new(map),
            netns,
            proxy_uid,
        })
    }

    pub fn generation(&self) -> u32 {
        self.map.lock().map_or(0, |map| map.generation())
    }

    pub fn cached_verdict(&self, key: &DestKey) -> Option<u8> {
        let map = self.map.lock().ok()?;
        match map.lookup(key) {
            Ok(Some(value)) if value.generation == map.generation() => Some(value.verdict),
            Ok(_) => None,
            Err(error) => {
                debug!(%error, "verdict cache lookup failed; consulting policyd");
                None
            }
        }
    }

    pub fn publish_verdict(&self, key: &DestKey, verdict: u8, generation: u32) {
        let Ok(map) = self.map.lock() else {
            warn!("verdict cache lock poisoned; skipping publish");
            return;
        };
        // `invalidate` bumps the generation under this same lock, so a
        // mismatch here means the decision predates an invalidation.
        if map.generation() != generation {
            debug!("verdict cache invalidated while deciding; skipping publish");
            return;
        }
        if let Err(error) = map.publish(key, verdict) {
            warn!(%error, "verdict cache publish failed");
        }
    }

    pub fn clear_verdict(&self, key: &DestKey) {
        let Ok(map) = self.map.lock() else {
            warn!("verdict cache lock poisoned; skipping clear");
            return;
        };
        if let Err(error) = map.remove(key) {
            debug!(%error, "verdict cache clear failed");
        }
    }

    /// Retire every entry for this namespace by bumping the generation, so
    /// published entries go inert without a scan. Connects made meanwhile
    /// proceed: they meet the old entries or none.
    pub fn invalidate(&self) -> io::Result<()> {
        self.map
            .lock()
            .map_err(|_| io::Error::other("verdict cache lock poisoned"))?
            .invalidate(self.netns)
            .map(|_| ())
    }
}

/// Cgroup of the process that owns a flow, read from `/proc/<pid>/cgroup`.
///
/// The read is only trusted when the process still carries the start time the
/// owner snapshot captured: once the pid is reused, the path would name an
/// unrelated process's cgroup. The check runs after the read so a reuse in
/// between cannot slip through. `None` when the owner has no readable cgroup
/// or is no longer the process the snapshot saw.
#[must_use]
pub fn owner_cgroup_path(owner: SocketIdentity) -> Option<PathBuf> {
    let pid = owner.pid().get();
    let path = process_cgroup_path(pid)?;
    (process_start_time_ticks(pid) == Some(owner.process_start_time_ticks().get())).then_some(path)
}

/// Cgroup id of the sandbox whose cgroup directory is `path` (from
/// [`owner_cgroup_path`]): the directory's inode number, which is what
/// `bpf_get_current_cgroup_id` reports in the kernel gate. The kernel reports
/// the cgroup, so a sandboxed process cannot choose another sandbox's id.
/// `None` when the directory cannot be read.
#[must_use]
pub fn cgroup_dir_id(path: &Path) -> Option<u64> {
    std::fs::metadata(path).ok().map(|metadata| metadata.ino())
}

/// Map key for one transport destination as one sandbox cgroup reaches it.
#[must_use]
pub fn dest_key(netns: u64, cgroup_id: u64, meta: PacketMeta) -> DestKey {
    let proto = match meta.protocol {
        TransportProtocol::Tcp => VERDICT_PROTO_TCP,
        TransportProtocol::Udp => VERDICT_PROTO_UDP,
    };
    DestKey::new(netns, cgroup_id, proto, meta.dst_ip, meta.dst_port)
}

/// Open the verdict cache for this daemon, or explain once why it stays off.
///
/// Any failure to open the cache degrades to `None`: the daemon consults
/// policyd for every flow, exactly as without the flag.
pub fn open_verdict_cache(cli: &Cli) -> Option<Arc<MapVerdictCache>> {
    let Some(directory) = cli.verdict_map.as_deref() else {
        info!(
            "verdict cache unavailable: no verdict map directory; consulting policyd for every \
             flow"
        );
        return None;
    };
    let Some(proxy_uid) = cli.proxy_uid else {
        info!("verdict cache unavailable: no proxy uid; consulting policyd for every flow");
        return None;
    };
    // The daemon runs inside the sandbox namespace, so a throwaway socket
    // carries that namespace's cookie.
    let netns = match std::net::UdpSocket::bind("127.0.0.1:0")
        .and_then(|socket| agent_sandbox_sysutil::netns_cookie(socket.as_fd()))
    {
        Ok(netns) => netns,
        Err(error) => {
            info!(%error, "verdict cache unavailable: cannot read namespace cookie");
            return None;
        }
    };
    match MapVerdictCache::open(directory, netns, proxy_uid) {
        Ok(cache) => {
            info!(netns, proxy_uid, "verdict cache enabled");
            Some(Arc::new(cache))
        }
        Err(error) => {
            info!(%error, "verdict cache unavailable: cannot open verdict maps");
            None
        }
    }
}

/// Keep `state`'s known generation equal to what policyd publishes on a
/// subscription of its own, for as long as nfq runs.
///
/// When the subscription ends the generation becomes unknown and the verdict
/// cache is retired; the subscription is retried with backoff.
pub async fn follow_decision_generation(state: Arc<NfqState>, socket: PathBuf) -> ! {
    let mut backoff = RESUBSCRIBE_BACKOFF_MIN;
    loop {
        if read_publications(&state, &socket).await {
            backoff = RESUBSCRIBE_BACKOFF_MIN;
        }
        state.lose_decision_generation();
        warn!("decision generation subscription ended; resubscribing");
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(RESUBSCRIBE_BACKOFF_MAX);
    }
}

/// Apply each generation policyd publishes on one subscription until it ends.
async fn read_publications(state: &NfqState, socket: &Path) -> bool {
    let Ok(mut connection) = RpcConnection::connect(socket).await else {
        return false;
    };
    if connection
        .write_request(&RpcRequest::SubscribeDecisionGeneration {
            proxy_session: None,
        })
        .await
        .is_err()
    {
        return false;
    }
    let mut published = false;
    loop {
        match connection.read_message().await {
            Ok(RpcMessage::Reply(RpcReply::DecisionGeneration { generation })) => {
                if let Err(error) = state.adopt_decision_generation(generation) {
                    warn!(%error, "cannot retire cached verdicts for a new decision generation");
                    return published;
                }
                published = true;
            }
            // An older policyd answers the subscription with an error.
            Ok(RpcMessage::Reply(reply)) => {
                debug!(?reply, "policyd does not publish a decision generation");
                return published;
            }
            Err(_) => return published,
            Ok(_) => {}
        }
    }
}
