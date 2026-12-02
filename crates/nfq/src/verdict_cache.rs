//! Pinned verdict cache between nfq and the in-kernel destination gate.
//!
//! The daemon publishes policyd's replayable destination verdicts into the
//! `verdicts` map and consults them before the next RPC for the same
//! (namespace, sandbox cgroup, protocol, IP, port). Sandboxes share one
//! namespace but merge different policy layers, so an entry is only ever
//! replayed to the cgroup it was decided for. Entries carry the namespace
//! generation they were published under; a generation mismatch is a miss, so
//! revocation retires every entry with one map write instead of a scan.

use std::{
    io,
    os::{fd::AsFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use agent_sandbox_core::{
    SocketIdentity, process_cgroup_path,
    socket_owner::process_start_time_ticks,
    verdict_map::{DestKey, NamespaceState, VERDICT_PROTO_TCP, VERDICT_PROTO_UDP, VerdictMap},
};
use tracing::{debug, info, warn};

use crate::{
    args::Cli,
    packet::{PacketMeta, TransportProtocol},
};

/// Read the current network namespace cookie from a throwaway socket.
///
/// The daemon runs inside the sandbox namespace, so a socket it creates
/// there carries that namespace's cookie.
fn current_netns_cookie() -> io::Result<u64> {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
    agent_sandbox_sysutil::netns_cookie(socket.as_fd())
}

/// Destination verdicts the daemon may consult and publish.
///
/// The trait keeps the packet path testable without pinned kernel maps: the
/// production implementation wraps [`VerdictMap`], tests inject a fake.
pub trait VerdictCache: Send + Sync {
    /// Cached verdict for `key` when its generation is still current, or
    /// `None` on a miss, a stale generation, or a read failure.
    fn cached_verdict(&self, key: &DestKey) -> Option<u8>;

    /// Namespace generation entries are currently published under. A handler
    /// captures it before deciding and hands it back to
    /// [`Self::publish_verdict`].
    fn generation(&self) -> u32;

    /// Publish one decision under the current generation, unless `generation`
    /// (captured before the decision started) is no longer current: an
    /// invalidation in between means the decision may describe a mapping that
    /// has since been replaced. Failures are logged inside and never
    /// propagate to the packet loop.
    fn publish_verdict(&self, key: &DestKey, verdict: u8, generation: u32);

    /// Drop one cached decision. Used when policyd returns a fresh approval
    /// the cache refuses to publish, so a stale deny cannot shadow it.
    fn clear_verdict(&self, key: &DestKey);

    /// Retire every entry for this namespace: block new flows, bump the
    /// generation so published entries go inert without a scan, then unblock
    /// once the new state is published.
    ///
    /// # Errors
    /// Returns an error when entries could not be retired; callers must not
    /// act on state that relies on the retirement.
    fn invalidate(&self) -> io::Result<()>;
}

/// Production [`VerdictCache`] over the pinned maps for one namespace.
#[derive(Debug)]
pub struct MapVerdictCache {
    map: Mutex<VerdictMap>,
    netns: u64,
}

/// State a reopened cache publishes for its namespace.
///
/// The pinned maps outlive the daemon, so entries published before a restart
/// are still in them, stamped with generations up to the one the map last
/// held. The new generation is the next one: none of those entries matches it,
/// so a restarted daemon starts with no usable entry.
fn reopened_state(previous: Option<NamespaceState>, proxy_uid: u32) -> NamespaceState {
    let generation = previous.map_or(1, |state| state.generation.wrapping_add(1).max(1));

    NamespaceState {
        generation,
        blocked: 0,
        proxy_uid,
        reserved: 0,
    }
}

impl MapVerdictCache {
    /// Open the pinned maps and publish the initial namespace state, under a
    /// generation no earlier entry carries.
    ///
    /// # Errors
    /// Returns an error when the pins are missing or unreadable, or when the
    /// initial state cannot be published.
    pub fn open(directory: &Path, netns: u64, proxy_uid: u32) -> io::Result<Self> {
        let mut map = VerdictMap::open(directory)?;
        let state = reopened_state(map.state(netns)?, proxy_uid);
        map.set_state(netns, state)?;
        Ok(Self {
            map: Mutex::new(map),
            netns,
        })
    }
}

impl VerdictCache for MapVerdictCache {
    fn generation(&self) -> u32 {
        self.map.lock().map_or(0, |map| map.generation())
    }

    fn cached_verdict(&self, key: &DestKey) -> Option<u8> {
        let Ok(map) = self.map.lock() else {
            return None;
        };
        match map.lookup(key) {
            Ok(Some(value)) if value.generation == map.generation() => Some(value.verdict),
            Ok(_) => None,
            Err(error) => {
                debug!(%error, "verdict cache lookup failed; consulting policyd");
                None
            }
        }
    }

    fn publish_verdict(&self, key: &DestKey, verdict: u8, generation: u32) {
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

    fn clear_verdict(&self, key: &DestKey) {
        let Ok(map) = self.map.lock() else {
            warn!("verdict cache lock poisoned; skipping clear");
            return;
        };
        if let Err(error) = map.remove(key) {
            debug!(%error, "verdict cache clear failed");
        }
    }

    fn invalidate(&self) -> io::Result<()> {
        let mut map = self
            .map
            .lock()
            .map_err(|_| io::Error::other("verdict cache lock poisoned"))?;
        BlockedNamespace::enter(&mut map, self.netns)?
            .bump()?
            .reopen();
        Ok(())
    }
}

/// A namespace whose new flows the kernel gate is blocking.
///
/// Dropping it unblocks the namespace, so every early return after the block
/// reopens the gate instead of leaving the kernel wedged.
struct BlockedNamespace<'a> {
    map: &'a mut VerdictMap,
    netns: u64,
}

impl<'a> BlockedNamespace<'a> {
    /// Block new flows for `netns`.
    fn enter(map: &'a mut VerdictMap, netns: u64) -> io::Result<Self> {
        map.set_blocked(netns, true)?;
        Ok(Self { map, netns })
    }

    /// Bump the generation so every published entry goes inert. On failure
    /// the error is returned and dropping `self` unblocks the namespace.
    fn bump(self) -> io::Result<BumpedNamespace<'a>> {
        self.map.invalidate(self.netns)?;
        Ok(BumpedNamespace(self))
    }
}

impl Drop for BlockedNamespace<'_> {
    fn drop(&mut self) {
        if let Err(error) = self.map.set_blocked(self.netns, false) {
            warn!(%error, "verdict cache unblock failed");
        }
    }
}

/// A blocked namespace whose generation has been bumped.
struct BumpedNamespace<'a>(BlockedNamespace<'a>);

impl BumpedNamespace<'_> {
    /// Unblock new flows now that the new generation is published.
    fn reopen(self) {
        drop(self.0);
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

/// Verdict cache state for this daemon.
///
/// Any failure to open the cache degrades to [`Self::Disabled`]: the daemon
/// consults policyd for every flow, exactly as without the flag.
#[derive(Clone)]
pub enum VerdictCacheHandle<V: VerdictCache = MapVerdictCache> {
    /// No cache: every flow consults policyd.
    Disabled,
    /// Pinned-map cache opened for one namespace and proxy uid.
    Enabled {
        /// Pinned-map verdict cache.
        cache: Arc<V>,
        /// Namespace cookie the cache was opened for.
        netns: u64,
        /// Proxy uid the cache was opened for.
        proxy_uid: u32,
    },
}

impl<V: VerdictCache> VerdictCacheHandle<V> {
    /// The cache itself, when enabled.
    #[must_use]
    pub const fn cache(&self) -> Option<&Arc<V>> {
        match self {
            Self::Disabled => None,
            Self::Enabled { cache, .. } => Some(cache),
        }
    }
}

/// Open the verdict cache for this daemon, or explain once why it stays off.
pub fn open_verdict_cache(cli: &Cli) -> VerdictCacheHandle {
    let Some(directory) = cli.verdict_map.as_deref() else {
        info!(
            "verdict cache unavailable: no verdict map directory; consulting policyd for every \
             flow"
        );
        return VerdictCacheHandle::Disabled;
    };
    let Some(proxy_uid) = cli.proxy_uid else {
        info!("verdict cache unavailable: no proxy uid; consulting policyd for every flow");
        return VerdictCacheHandle::Disabled;
    };
    let netns = match current_netns_cookie() {
        Ok(netns) => netns,
        Err(error) => {
            info!(%error, "verdict cache unavailable: cannot read namespace cookie");
            return VerdictCacheHandle::Disabled;
        }
    };
    match MapVerdictCache::open(directory, netns, proxy_uid) {
        Ok(cache) => {
            info!(netns, proxy_uid, "verdict cache enabled");
            VerdictCacheHandle::Enabled {
                cache: Arc::new(cache),
                netns,
                proxy_uid,
            }
        }
        Err(error) => {
            info!(%error, "verdict cache unavailable: cannot open verdict maps");
            VerdictCacheHandle::Disabled
        }
    }
}

#[cfg(test)]
mod tests {
    use agent_sandbox_core::{ProcessIdentity, SocketInode};

    use super::*;

    fn own_identity(start_time_ticks: u64) -> SocketIdentity {
        SocketIdentity::new(
            ProcessIdentity::new(std::process::id(), 0, start_time_ticks)
                .expect("non-zero pid and start time"),
            SocketInode::new(1).expect("non-zero inode"),
        )
    }

    #[test]
    fn reopened_cache_starts_a_generation_no_earlier_entry_carries() {
        let previous = NamespaceState {
            generation: 7,
            blocked: 1,
            proxy_uid: 5,
            reserved: 0,
        };

        let reopened = reopened_state(Some(previous), 9);
        assert_eq!(reopened.generation, 8);
        assert_eq!(reopened.blocked, 0, "a reopened namespace accepts flows");
        assert_eq!(reopened.proxy_uid, 9);
        assert_eq!(reopened_state(None, 9).generation, 1);
        assert_eq!(
            reopened_state(Some(NamespaceState::open(u32::MAX, 0)), 9).generation,
            1,
            "the counter wraps past zero, which marks an unset state"
        );
    }

    #[test]
    fn owner_cgroup_is_only_read_for_the_process_the_snapshot_saw() {
        let start = process_start_time_ticks(std::process::id()).expect("own start time");

        assert!(
            owner_cgroup_path(own_identity(start)).is_some(),
            "the process the snapshot saw yields its cgroup"
        );
        assert_eq!(
            owner_cgroup_path(own_identity(start + 1)),
            None,
            "a pid whose start time differs from the snapshot has been reused and must not key a \
             verdict"
        );
    }
}
