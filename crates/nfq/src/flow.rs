//! Flow handling: policy-boundary classification, the approved-flow fast
//! path, proxy flow registration, and the per-packet verdict decision.

use std::{
    collections::HashMap,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        mpsc::{self, SyncSender, TrySendError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use agent_sandbox_core::{
    APPROVED_BINDINGS_PATH, ApprovedBindings, DEFAULT_CACHE_PATH, DEFAULT_MAX_TTL, DnsCache,
    FlowContext, FlowOwner, FlowRegistration, NetworkFlowKey, NetworkOwnership,
    NormalizedPolicyHost, OwnerResolution, OwnerSnapshot, SandboxPaths, SocketIdentity,
    VerdictSource, is_quic_initial, lookup_dns_names, mappings_from_response,
    network_revocation::NetworkPolicyRevocation,
    replayable_destination_verdict,
    socket_owner::KernelOwnerResolver,
    verdict_map::{DestKey, VERDICT_ALLOW},
};
use nfq_updated::{Message, Verdict};
use tracing::{debug, info, warn};

use crate::{
    args::Cli,
    attribution,
    decision_generation::DecisionGeneration,
    owner, packet, policy,
    policy::TransportCheck,
    verdict_cache::{
        MapVerdictCache, VerdictCache, VerdictCacheHandle, cgroup_dir_id, open_verdict_cache,
        owner_cgroup_path,
    },
};

/// Packet mark used by the transparent proxy's local routing table.
const PROXY_MARK: u32 = 51820;

const _: () = assert!(
    policy::REJECT_MARK != PROXY_MARK,
    "a rejected packet must never steer to the proxy"
);

/// How long a registered proxy flow stays on the verdict fast path.
///
/// QUIC sends its opening burst of datagrams before the first packet's
/// registration RPC can confirm the conntrack entry, so the burst would
/// otherwise queue behind the serialised verdict loop.
const APPROVED_FLOW_TTL: Duration = Duration::from_secs(30);

/// Upper bound for the approved-flow fast path.
const MAX_APPROVED_FLOWS: usize = 4096;

struct ApprovedFlow {
    owner: SocketIdentity,
    inserted: Instant,
}

impl ApprovedFlow {
    /// Whether the registration is still inside the fast-path window.
    fn is_live(&self) -> bool {
        self.inserted.elapsed() < APPROVED_FLOW_TTL
    }
}

/// Outcome of offering a registered flow to the bounded fast path.
enum Remembered {
    Stored,
    /// The table is full or unavailable; the flow must not be accepted.
    Refused,
}

/// How a policy-boundary packet is handled.
enum FlowRoute {
    /// Proxy-owned flow already registered: accept without RPCs.
    ProxyApproved,
    /// Proxy-owned flow that must register with policyd first.
    ProxyRegister,
    /// Checked synchronously against the transport policy.
    Direct,
}

/// Shutdown handle for the approved-bindings persistence thread.
struct BindingsWriter {
    sender: SyncSender<()>,
    worker: JoinHandle<()>,
}

/// How approved-binding changes reach disk.
enum BindingsPersistence {
    /// A background thread coalesces saves; dropped state drains it.
    Async(BindingsWriter),
    /// Every change is saved on the caller's thread.
    Sync,
}

/// The cache and policyd generations in force when a decision started.
#[derive(Clone, Copy)]
pub struct DecisionEpoch {
    cache_generation: u32,
    decision_generation: Option<u64>,
}

pub struct NfqState<V: VerdictCache = MapVerdictCache> {
    pub(crate) dns_cache: Arc<std::sync::Mutex<DnsCache>>,
    pub(crate) network_revocation: Option<Arc<NetworkPolicyRevocation>>,
    pub(crate) verdict_cache: VerdictCacheHandle<V>,
    /// Policyd's decision generation, which gates every cached allow.
    pub(crate) decision_generation: DecisionGeneration,
    /// When the first cached allow decided for a DNS name outlives that
    /// name's mapping. Expiry of a mapping retires nothing by itself, so the
    /// cache is retired once this passes.
    named_allow_deadline: Mutex<Option<Instant>>,
    attribution: Arc<Mutex<attribution::SessionAttribution>>,
    pub(crate) approved_bindings: Arc<std::sync::Mutex<ApprovedBindings>>,
    approved_bindings_persistence: BindingsPersistence,
    approved_flows: Arc<std::sync::Mutex<HashMap<NetworkFlowKey, ApprovedFlow>>>,
    cache_path: PathBuf,
    dns_server_ip: IpAddr,
    ownership: NetworkOwnership,
    kernel_owner: Option<KernelOwnerResolver>,
    /// Owner every flow resolves to instead of a procfs lookup, so tests of
    /// the packet path do not read the machine's socket tables.
    #[cfg(test)]
    fixed_owner: Option<OwnerResolution<OwnerSnapshot>>,
}

impl<V: VerdictCache> Drop for NfqState<V> {
    fn drop(&mut self) {
        let BindingsPersistence::Async(writer) = std::mem::replace(
            &mut self.approved_bindings_persistence,
            BindingsPersistence::Sync,
        ) else {
            return;
        };

        drop(writer.sender);
        if writer.worker.join().is_err()
            && let Ok(bindings) = self.approved_bindings.lock()
        {
            let _ = bindings.save();
        }
    }
}

impl NfqState {
    pub(crate) fn new(cli: &Cli) -> Self {
        // Memory-only cache for sniffed DNS-response mappings. Wrapped in a
        // Mutex so the push-socket listener thread can insert without
        // contending with the NFQUEUE recv loop.
        let dns_cache = DnsCache::new(None::<PathBuf>, DEFAULT_MAX_TTL);

        // Cache path for on-demand disk reloads from the DNS forwarder.
        let cache_path = std::env::var_os("AGENT_SANDBOX_DNS_CACHE")
            .map_or_else(|| PathBuf::from(DEFAULT_CACHE_PATH), PathBuf::from);

        let approved_bindings_path = std::env::var("AGENT_SANDBOX_APPROVED_BINDINGS")
            .map_or_else(|_| PathBuf::from(APPROVED_BINDINGS_PATH), PathBuf::from);

        let approved_bindings = ApprovedBindings::load(&approved_bindings_path);

        let verdict_cache = open_verdict_cache(cli);

        let mut state = Self {
            verdict_cache,
            decision_generation: DecisionGeneration::default(),
            named_allow_deadline: Mutex::default(),
            dns_cache: Arc::new(std::sync::Mutex::new(dns_cache)),
            approved_bindings: Arc::new(std::sync::Mutex::new(approved_bindings)),
            network_revocation: None,
            approved_bindings_persistence: BindingsPersistence::Sync,
            approved_flows: Arc::new(std::sync::Mutex::new(HashMap::new())),
            cache_path,
            attribution: Arc::new(Mutex::new(attribution::SessionAttribution::load(
                attribution::SESSION_ATTRIBUTION_PATH,
            ))),
            dns_server_ip: cli.dns_server_ip,
            ownership: NetworkOwnership {
                proxy_mode: cli.proxy_mode,
                udp_proxy_ports: cli
                    .udp_proxy_ports
                    .split(',')
                    .filter_map(|port| port.trim().parse::<u16>().ok())
                    .collect(),
            },
            kernel_owner: cli.owner_iterator.as_ref().and_then(|directory| {
                match KernelOwnerResolver::open(directory) {
                    Ok(mut resolver) => {
                        if let Some(pins) = &cli.owner_hints {
                            match resolver.enable_hints(pins) {
                                Ok(()) => info!("kernel ownership hints enabled"),
                                Err(error) => warn!(%error, "kernel ownership hints unavailable; using iterator"),
                            }
                        }
                        info!(path = %directory.display(), "kernel socket ownership enabled");
                        Some(resolver)
                    }
                    Err(error) => {
                        warn!(%error, "kernel socket ownership unavailable; using procfs");
                        None
                    }
                }
            }),
            #[cfg(test)]
            fixed_owner: None,
        };
        state.start_approved_bindings_writer();
        state
    }
}

impl<V: VerdictCache> NfqState<V> {
    #[cfg(test)]
    pub(crate) fn with_verdict_cache<U: VerdictCache>(
        mut self,
        verdict_cache: VerdictCacheHandle<U>,
    ) -> NfqState<U> {
        let persistence = std::mem::replace(
            &mut self.approved_bindings_persistence,
            BindingsPersistence::Sync,
        );
        NfqState {
            dns_cache: Arc::clone(&self.dns_cache),
            network_revocation: self.network_revocation.clone(),
            verdict_cache,
            decision_generation: std::mem::take(&mut self.decision_generation),
            named_allow_deadline: std::mem::take(&mut self.named_allow_deadline),
            attribution: Arc::clone(&self.attribution),
            approved_bindings: Arc::clone(&self.approved_bindings),
            approved_bindings_persistence: persistence,
            approved_flows: Arc::clone(&self.approved_flows),
            cache_path: self.cache_path.clone(),
            dns_server_ip: self.dns_server_ip,
            ownership: self.ownership.clone(),
            kernel_owner: self.kernel_owner.take(),
            #[cfg(test)]
            fixed_owner: self.fixed_owner,
        }
    }

    /// The socket owner of a queued packet's source endpoint.
    fn resolve_owner(&self, meta: packet::PacketMeta) -> OwnerResolution<OwnerSnapshot> {
        #[cfg(test)]
        if let Some(fixed) = self.fixed_owner {
            return fixed;
        }

        owner::owner_resolution(
            self.kernel_owner.as_ref(),
            meta.protocol,
            if meta.protocol == packet::TransportProtocol::Tcp {
                agent_sandbox_core::SocketTuple::new(
                    meta.src_ip,
                    meta.src_port,
                    meta.dst_ip,
                    meta.dst_port,
                )
            } else {
                agent_sandbox_core::SocketTuple::from_local(meta.src_ip, meta.src_port)
            },
        )
    }

    pub(crate) fn enable_network_revocation(
        &mut self,
        path: &std::path::Path,
    ) -> std::io::Result<()> {
        let guard = NetworkPolicyRevocation::open(path)?;
        let has_attribution = !self
            .attribution
            .lock()
            .map_err(|_| std::io::Error::other("hostname attribution lock poisoned"))?
            .is_empty();
        let has_disk_cache = match std::fs::symlink_metadata(&self.cache_path) {
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error),
        };
        // ponytail: existing aliases disable the file-only snapshot; compile
        // hostname attribution before admitting these contexts.
        if has_attribution || has_disk_cache {
            guard.revoke()?;
        }
        if let Some(previous) = &self.network_revocation {
            previous.revoke()?;
        }
        self.network_revocation = Some(Arc::new(guard));
        // The same event retires cached destination verdicts: block new flows,
        // bump the generation so every published entry goes inert without a
        // scan, then unblock once the new state is published.
        self.invalidate_verdict_cache()?;
        Ok(())
    }

    /// Record one policyd answer in the verdict cache when it is replayable
    /// and the cache generation in `epoch` (captured before the decision
    /// started) is still current. A fresh approval the cache
    /// refuses to publish still clears that destination, so a stale deny
    /// cannot shadow the approval.
    ///
    /// An allow is published only while policyd's decision generation is
    /// known and still equals the one in `epoch`, captured before the check
    /// was sent: a change since then may have retracted the grant the answer
    /// rests on. Policyd's generation changes whenever an answer could come
    /// out differently, and a change retires the whole cache
    /// ([`Self::adopt_decision_generation`]), which is what retracts a
    /// published allow. A denial keeps the cache-generation rule alone.
    ///
    /// `key` is scoped to the deciding sandbox's cgroup, so the entry never
    /// answers another sandbox. It is still not scoped to a name: an answer
    /// decided for one name must not stand for another name on the same IP,
    /// so while several names map to the destination nothing is published and
    /// the entry is cleared.
    pub(crate) fn publish_transport_verdict(
        &self,
        key: &DestKey,
        allowed: bool,
        source: Option<&VerdictSource>,
        hostname: &str,
        dst_ip: &str,
        epoch: DecisionEpoch,
    ) {
        let VerdictCacheHandle::Enabled { cache, .. } = &self.verdict_cache else {
            return;
        };

        if hostname != dst_ip && self.ip_is_shared(dst_ip) {
            cache.clear_verdict(key);
            return;
        }

        let verdict = replayable_destination_verdict(allowed, source).filter(|verdict| {
            *verdict != VERDICT_ALLOW
                || self.allow_publishable(epoch.decision_generation, hostname, dst_ip)
        });

        match verdict {
            Some(verdict) => cache.publish_verdict(key, verdict, epoch.cache_generation),
            None if allowed && source.is_some() => cache.clear_verdict(key),
            None => {}
        }
    }

    /// The generations a decision about to start must still find unchanged
    /// when its answer arrives.
    pub(crate) fn decision_epoch(&self) -> DecisionEpoch {
        DecisionEpoch {
            cache_generation: match &self.verdict_cache {
                VerdictCacheHandle::Enabled { cache, .. } => cache.generation(),
                _ => 0,
            },
            decision_generation: self.decision_generation.known(),
        }
    }

    /// Whether an allow decided for `hostname` may be published, given the
    /// generation `known` when its check was sent. Registers when a published
    /// allow for a DNS name stops being valid.
    fn allow_publishable(&self, known: Option<u64>, hostname: &str, dst_ip: &str) -> bool {
        if known.is_none() || self.decision_generation.known() != known {
            return false;
        }

        if hostname == dst_ip {
            return true;
        }

        // A name that is not live in the DNS cache cannot be bounded.
        let Some(remaining) = self.dns_cache.lock().ok().and_then(|cache| {
            cache
                .names(dst_ip)
                .into_iter()
                .find(|name| name.host == hostname)
                .map(|name| name.remaining_ttl)
        }) else {
            return false;
        };

        // The reported lifetime is rounded up to a second; one second less
        // stays within the mapping.
        let until = Instant::now() + Duration::from_secs(u64::from(remaining.saturating_sub(1)));
        let mut deadline = self
            .named_allow_deadline
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *deadline = Some(deadline.map_or(until, |current| current.min(until)));
        true
    }

    /// Whether a cached allow may be used now: policyd's generation is known
    /// and no cached allow for a DNS name has outlived its mapping. Retires
    /// the cache when one has.
    pub(crate) fn cached_allow_usable(&self) -> bool {
        if self.decision_generation.known().is_none() {
            return false;
        }

        // The lock spans the retirement, so an allow registered meanwhile
        // keeps its deadline.
        let mut deadline = self
            .named_allow_deadline
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if deadline.is_some_and(|until| until <= Instant::now()) {
            match self.invalidate_verdict_cache() {
                Ok(()) => *deadline = None,
                Err(error) => {
                    warn!(%error, "cannot retire cached allows for an expired DNS mapping");
                }
            }

            return false;
        }

        drop(deadline);
        true
    }

    /// Adopt a decision generation policyd published. A value other than the
    /// known one retires every cached verdict.
    ///
    /// The value is known before the cache is retired, so an allow decided
    /// under the previous value that is published meanwhile is retired with
    /// the rest.
    ///
    /// # Errors
    /// Returns an error when the cache could not be retired; the generation
    /// is then unknown, and no allow is published or replayed.
    pub(crate) fn adopt_decision_generation(&self, generation: u64) -> std::io::Result<()> {
        if self.decision_generation.replace(Some(generation)) == Some(generation) {
            return Ok(());
        }

        self.invalidate_verdict_cache().inspect_err(|_| {
            self.decision_generation.replace(None);
        })?;

        info!("decision generation changed; cached verdicts retired");
        Ok(())
    }

    /// The subscription to policyd's decision generation ended: nothing
    /// retracts a published allow any more, so the generation is unknown and
    /// the cache is retired. A failed retirement is repeated by the next
    /// [`Self::adopt_decision_generation`], which always follows an unknown
    /// generation.
    pub(crate) fn lose_decision_generation(&self) {
        self.decision_generation.replace(None);

        if let Err(error) = self.invalidate_verdict_cache() {
            warn!(%error, "cannot retire cached verdicts after losing the decision generation");
        }
    }

    /// Retire every cached destination verdict for this namespace.
    ///
    /// # Errors
    /// Returns an error when the cache could not retire its entries. Callers
    /// must not apply a mapping change that relies on the retirement.
    pub(crate) fn invalidate_verdict_cache(&self) -> std::io::Result<()> {
        if let VerdictCacheHandle::Enabled {
            cache,
            netns,
            proxy_uid,
        } = &self.verdict_cache
        {
            debug!(
                netns = *netns,
                proxy_uid = *proxy_uid,
                "retiring cached destination verdicts"
            );
            cache.invalidate()?;
        }

        Ok(())
    }

    fn start_approved_bindings_writer(&mut self) {
        let (sender, receiver) = mpsc::sync_channel(1);
        let approved_bindings = Arc::clone(&self.approved_bindings);
        let Ok(worker) = thread::Builder::new()
            .name("agent-sandbox-nfq-bindings".to_string())
            .spawn(move || {
                while receiver.recv().is_ok() {
                    // ponytail: O(n) snapshot; use incremental persistence for
                    // large hint tables.
                    let snapshot = match approved_bindings.lock() {
                        Ok(bindings) => bindings.clone(),
                        Err(_) => continue,
                    };
                    let _ = snapshot.save();
                }
            })
        else {
            return;
        };

        self.approved_bindings_persistence =
            BindingsPersistence::Async(BindingsWriter { sender, worker });
    }

    pub(crate) fn notify_approved_bindings(&self) {
        let save_synchronously = match &self.approved_bindings_persistence {
            BindingsPersistence::Sync => true,
            BindingsPersistence::Async(writer) => match writer.sender.try_send(()) {
                Ok(()) | Err(TrySendError::Full(())) => false,
                Err(TrySendError::Disconnected(())) => true,
            },
        };

        if save_synchronously && let Ok(bindings) = self.approved_bindings.lock() {
            let _ = bindings.save();
        }
    }

    fn remember_attribution(&self, session_id: &str, ip: &str, hostname: &str, ttl: u32) {
        if let Err(error) =
            attribution::remember_shared(&self.attribution, session_id, ip, hostname, ttl)
        {
            warn!(
                session_id,
                ip,
                hostname,
                error = %error,
                "failed to persist session hostname attribution"
            );
        }
    }

    /// Other live names mapped to `ip` besides `chosen`, most recent first.
    /// They tell the user the chosen name is one of several for a shared IP.
    pub(crate) fn other_names_for_ip(&self, ip: &str, chosen: &str) -> Vec<String> {
        let Ok(cache) = self.dns_cache.lock() else {
            return Vec::new();
        };

        cache
            .names(ip)
            .into_iter()
            .map(|name| name.host)
            .filter(|host| host != chosen)
            .collect()
    }

    /// Whether more than one live name maps to `ip`, so a verdict decided for
    /// one name could be replayed for another.
    fn ip_is_shared(&self, ip: &str) -> bool {
        self.dns_cache
            .lock()
            .is_ok_and(|cache| cache.names(ip).len() > 1)
    }

    /// Resolve an IP to the one hostname policy judges a raw flow under.
    ///
    /// `session_id` is the owner's cgroup path (see `owner_scope`), never a
    /// value the sandbox chose. The name this session most recently resolved
    /// for the IP wins while its record is live; otherwise the most recently
    /// resolved name overall.
    /// The in-memory cache comes first. On miss, reloads from disk, the DNS
    /// forwarder has already written the mapping by the time the SYN arrives
    /// because the app cannot connect until DNS resolution completes. Returns
    /// the raw IP if the cache still has no entry (no PTR fallback).
    pub(crate) fn resolve_host_for_session(&self, ip: &str, session_id: Option<&str>) -> String {
        if let Some(session_id) = session_id
            && let Ok(attribution) = self.attribution.lock()
            && let Some(host) = attribution.lookup(session_id, ip)
        {
            return host.to_owned();
        }

        let cached = self
            .dns_cache
            .lock()
            .ok()
            .and_then(|cache| cache.names(ip).into_iter().next());

        if let Some(name) = cached {
            if let Some(session_id) = session_id {
                self.remember_attribution(session_id, ip, &name.host, name.remaining_ttl);
            }

            return name.host;
        }

        let names = lookup_dns_names(ip, Some(&self.cache_path));

        let Some(newest) = names.first().cloned() else {
            return ip.to_string();
        };

        // The cache lock spans retirement and insertion: a concurrent
        // decision reads the mapping under the same lock, so it cannot
        // publish a verdict for the old mapping after the retirement and
        // before the new name is visible.
        let Ok(mut cache) = self.dns_cache.lock() else {
            return newest.host;
        };

        if let Some(guard) = &self.network_revocation
            && let Err(error) = guard.revoke()
        {
            // Use the observed hostname for this request, but do not retain
            // attribution that could outlive the watched disk cache.
            warn!(%error, "cannot revoke network grants before retaining disk DNS mapping");
            return newest.host;
        }
        // A new hostname mapping can move an approval to another address, so
        // cached destination verdicts retire with the grants. Without that
        // retirement the mapping is not retained.
        if let Err(error) = self.invalidate_verdict_cache() {
            warn!(%error, "cannot retire cached destination verdicts before retaining disk DNS mapping");
            return newest.host;
        }

        for name in names.iter().rev() {
            cache.remember_ephemeral(ip, &name.host, name.remaining_ttl);
        }

        drop(cache);

        if let Some(session_id) = session_id {
            self.remember_attribution(session_id, ip, &newest.host, newest.remaining_ttl);
        }

        newest.host
    }
}

/// Set the packet mark the kernel rules act on for this verdict.
///
/// Rejected packets gain [`policy::REJECT_MARK`]: the verdict re-runs the
/// queueing chain, whose first rules reject marked packets, so only this
/// packet fails fast and no other flow to the same destination is affected.
///
/// Accepted packets of registered flows gain the proxy mark so reinjection
/// routes them locally to the proxy. Everything else keeps its arrival
/// mark: direct flows arrive unmarked (loopback and DNS never queue, and
/// the UDP intercept marks nothing up front), while dropped packets keep
/// whatever mark they arrived with.
///
/// Note the visibility limit the proxy mark relies on: an accept verdict
/// continues at the next hook, so its mark is invisible to later rules in
/// the same chain and only takes effect at later hooks (NAT, routing).
/// Kernel-side steering that must work per-packet (established UDP)
/// therefore keys off conntrack state set by nftables rules, never off
/// verdict marks. A repeat verdict re-evaluates the chain from its first
/// rule, which is why the reject mark is visible to the reject rules.
pub fn apply_verdict_mark(
    state: &NfqState,
    message: &mut Message,
    verdict: Verdict,
    meta: Option<packet::PacketMeta>,
) {
    if let Some(mark) = verdict_mark_for(state, verdict, meta) {
        message.set_nfmark(mark);
    }
}

/// The mark a verdict sets on its packet, or no change: the reject mark for a
/// rejected packet, the proxy mark for an accepted packet of a registered
/// flow.
fn verdict_mark_for(
    state: &NfqState,
    verdict: Verdict,
    meta: Option<packet::PacketMeta>,
) -> Option<u32> {
    if verdict == policy::REJECT_VERDICT {
        return Some(policy::REJECT_MARK);
    }

    if verdict != Verdict::Accept {
        return None;
    }

    // Reuse the metadata parsed by handle_packet; do not re-parse the payload.
    let meta = meta?;

    let registered = flow_key_for_mark(meta).is_some_and(|flow| {
        state
            .approved_flows
            .lock()
            .is_ok_and(|flows| flows.get(&flow).is_some_and(ApprovedFlow::is_live))
    });

    registered.then_some(PROXY_MARK)
}

/// The approved-flow key for a parsed packet, if its tuple is well-typed.
fn flow_key_for_mark(meta: packet::PacketMeta) -> Option<NetworkFlowKey> {
    NetworkFlowKey::try_new(
        meta.protocol,
        meta.src_ip,
        meta.src_port,
        meta.dst_ip,
        meta.dst_port,
    )
    .ok()
}

/// Whether this flow was registered recently and can skip the verdict RPCs.
///
/// The cache covers the QUIC opening burst: every datagram of a flow is a
/// policy boundary, but only the first one needs the owner snapshot and the
/// policyd registration round trip.
fn is_approved_flow(
    state: &NfqState<impl VerdictCache>,
    meta: packet::PacketMeta,
    owner: Option<SocketIdentity>,
) -> bool {
    let Some(owner) = owner else {
        return false;
    };

    let Some(flow) = flow_key_for_mark(meta) else {
        return false;
    };

    state.approved_flows.lock().is_ok_and(|flows| {
        flows
            .get(&flow)
            .is_some_and(|approved| approved.owner == owner && approved.is_live())
    })
}

/// Remember a registered flow on the verdict fast path, pruning expired
/// entries so the cache stays bounded.
fn remember_approved_flow(
    state: &NfqState<impl VerdictCache>,
    key: NetworkFlowKey,
    owner: SocketIdentity,
) -> Remembered {
    let Ok(mut flows) = state.approved_flows.lock() else {
        return Remembered::Refused;
    };

    flows.retain(|_, approved| approved.is_live());

    if flows.len() >= MAX_APPROVED_FLOWS {
        return Remembered::Refused;
    }

    flows.insert(key, ApprovedFlow {
        owner,
        inserted: Instant::now(),
    });
    Remembered::Stored
}

/// Route one policy-boundary packet.
///
/// The intercept port steers UDP to the proxy listeners, but the payload
/// decides: only a QUIC handshake opener registers for the HTTP/3 backend.
/// Anything else (DTLS, `WireGuard`, game traffic on the same port) is checked
/// directly. Already approved flows skip the sniff: post-handshake 1-RTT
/// datagrams use short headers that never look like openers, and QUIC's
/// opening burst arrives before the first verdict can confirm the conntrack
/// entry.
fn flow_route(
    state: &NfqState<impl VerdictCache>,
    meta: packet::PacketMeta,
    payload: &[u8],
    owner: Option<SocketIdentity>,
) -> FlowRoute {
    let proxy_owned = matches!(
        state.ownership.flow_owner(
            meta.protocol,
            policy::policy_destination(meta.dst_ip),
            meta.dst_port
        ),
        FlowOwner::ProxyBackend
    );
    if !proxy_owned {
        return FlowRoute::Direct;
    }
    if is_approved_flow(state, meta, owner) {
        return FlowRoute::ProxyApproved;
    }
    if meta.protocol == packet::TransportProtocol::Udp
        && !packet::udp_payload(payload, &meta).is_some_and(is_quic_initial)
    {
        return FlowRoute::Direct;
    }
    FlowRoute::ProxyRegister
}

/// The key per-sandbox DNS name attribution is stored under: the cgroup of
/// the flow's owner process. The kernel reports it and each sandbox has its
/// own agent scope, so a sandbox cannot attribute names to another one, as it
/// could with a key read from its own environment. A reused pid yields no
/// key.
fn owner_scope(owner: SocketIdentity) -> Option<String> {
    owner_cgroup_path(owner).map(|path| path.to_string_lossy().into_owned())
}

fn register_proxy_flow(
    state: &NfqState<impl VerdictCache>,
    meta: packet::PacketMeta,
    owner: Option<OwnerSnapshot>,
    register: &mut (impl FnMut(FlowRegistration, Option<u32>) -> std::io::Result<bool> + ?Sized),
) -> Verdict {
    let Some(owner) = owner else {
        warn!(
            src = %meta.src_ip,
            port = meta.src_port,
            protocol = meta.protocol.as_str(),
            "proxy flow has no unique socket owner"
        );

        return Verdict::Drop;
    };

    let scope = owner_scope(owner.identity());
    let dst_ip = meta.dst_ip.to_string();
    let hostname = state.resolve_host_for_session(&dst_ip, scope.as_deref());

    let Ok(policy_host) = NormalizedPolicyHost::parse(&hostname) else {
        warn!(host = %hostname, "dropping proxy flow with invalid policy host");
        return Verdict::Drop;
    };

    let protocol = meta.protocol;

    let Ok(flow) = NetworkFlowKey::try_new(
        protocol,
        meta.src_ip,
        meta.src_port,
        meta.dst_ip,
        meta.dst_port,
    ) else {
        warn!(
            src = %meta.src_ip,
            src_port = meta.src_port,
            dst = %meta.dst_ip,
            dst_port = meta.dst_port,
            "proxy flow has an invalid typed tuple"
        );

        return Verdict::Drop;
    };

    let registration = FlowRegistration::new(
        flow.clone(),
        owner.identity(),
        policy_host,
        FlowContext::new(SandboxPaths::default(), None),
    );

    match register(registration, Some(owner.fd_number())) {
        // A registration joins the bounded fast path, whose entry is what
        // routes its packets to the proxy; a flow that cannot be marked must
        // not be accepted unrouted.
        Ok(true) => match remember_approved_flow(state, flow, owner.identity()) {
            Remembered::Stored => {
                debug!(
                    protocol = meta.protocol.as_str(),
                    src = %meta.src_ip,
                    src_port = meta.src_port,
                    dst = %meta.dst_ip,
                    dst_port = meta.dst_port,
                    "registered proxy flow"
                );
                Verdict::Accept
            }
            Remembered::Refused => {
                warn!("dropping proxy flow because the approval cache is full");
                Verdict::Drop
            }
        },

        Ok(false) => {
            warn!("policyd rejected proxy flow registration");
            Verdict::Drop
        }

        Err(error) => {
            warn!(%error, "proxy flow registration failed");
            Verdict::Drop
        }
    }
}

/// Verdict for one queued packet with the metadata parsed to reach it.
///
/// Callers reuse `meta` for side effects (such as the proxy nfmark) without
/// re-parsing the payload.
pub struct PacketOutcome {
    /// NFQUEUE verdict for the packet.
    pub verdict: Verdict,
    /// Parsed packet metadata, or `None` when the payload was unparseable.
    pub meta: Option<packet::PacketMeta>,
}

/// Core packet handling logic, parameterized over policy and proxy
/// registration.
///
/// Seam for unit testing: inject a mock `check` to verify policy is consulted.
/// Returns the verdict and the parsed packet metadata, so callers can apply
/// side effects (such as the proxy nfmark) without re-parsing the payload.
pub fn handle_packet_payload_with_registration<V: VerdictCache>(
    state: &NfqState<V>,
    payload: &[u8],
    check: &mut impl FnMut(policy::CheckDestinationArgs<'_>) -> policy::DestinationVerdict,
    register: Option<&mut dyn FnMut(FlowRegistration, Option<u32>) -> std::io::Result<bool>>,
) -> PacketOutcome {
    // Try IPv4 first, then IPv6.
    let meta = packet::parse_ipv4(payload).or_else(|| packet::parse_ipv6(payload));

    let Some(meta) = meta else {
        warn!("dropping unparseable queued packet");
        return PacketOutcome {
            verdict: Verdict::Drop,
            meta: None,
        };
    };

    // UDP DNS responses: cache hostname mappings from the response and accept
    // only when the source is the configured forwarder. Responses from any
    // other source fall through to the policy-boundary path. A forged UDP/53
    // response from a non-forwarder source must not poison the IP->hostname
    // cache.
    if meta.protocol == packet::TransportProtocol::Udp
        && meta.src_port == 53
        && meta.src_ip == state.dns_server_ip
        && let Some(udp_data) = packet::udp_payload(payload, &meta)
    {
        let mappings = mappings_from_response(udp_data);

        if !mappings.is_empty() {
            // The cache lock spans retirement and insertion so a concurrent
            // decision cannot publish a verdict for the old mapping between
            // them.
            let Ok(mut cache) = state.dns_cache.lock() else {
                warn!("DNS cache lock poisoned; dropping DNS reply");
                return PacketOutcome {
                    verdict: Verdict::Drop,
                    meta: Some(meta),
                };
            };

            if let Some(guard) = &state.network_revocation
                && let Err(error) = guard.revoke()
            {
                warn!(%error, "cannot revoke network grants before DNS reply");
                return PacketOutcome {
                    verdict: Verdict::Drop,
                    meta: Some(meta),
                };
            }
            // Fresh DNS answers retire cached destination verdicts with the
            // grants they were decided under. A verdict that cannot be
            // retired would outlive the mapping it was decided for, so the
            // answer is dropped and the client retries.
            if let Err(error) = state.invalidate_verdict_cache() {
                warn!(%error, "cannot retire cached destination verdicts before DNS reply");
                return PacketOutcome {
                    verdict: Verdict::Drop,
                    meta: Some(meta),
                };
            }

            for m in &mappings {
                cache.remember_ephemeral(&m.ip, &m.hostname, m.ttl.min(DEFAULT_MAX_TTL));
            }

            drop(cache);

            debug!(count = mappings.len(), "cached DNS response mappings");
        }

        return PacketOutcome {
            verdict: Verdict::Accept,
            meta: Some(meta),
        };
    }

    if policy::is_bypass_traffic(meta.dst_ip, meta.dst_port, state.dns_server_ip) {
        debug!(ip = %meta.dst_ip, port = meta.dst_port, "bypass policy");
        return PacketOutcome {
            verdict: Verdict::Accept,
            meta: Some(meta),
        };
    }

    debug!(
        protocol = meta.protocol.as_str(),
        src = %meta.src_ip,
        src_port = meta.src_port,
        dst = %meta.dst_ip,
        dst_port = meta.dst_port,
        policy_boundary = meta.is_policy_boundary(),
        "inspected policy packet"
    );

    if !meta.is_policy_boundary() {
        return PacketOutcome {
            verdict: Verdict::Accept,
            meta: Some(meta),
        };
    }

    // Loopback traffic never traverses the transparent proxy route. Proxy-mode
    // flows are registered and accepted here so the proxy can decode them and
    // enforce HTTP policy per request. All other destinations stay on the
    // ordinary kernel route and are checked synchronously below.

    let source_owner = match state.resolve_owner(meta) {
        OwnerResolution::Unique(owner) => Some(owner),
        OwnerResolution::Missing => None,
        OwnerResolution::Ambiguous => {
            warn!(src = %meta.src_ip, port = meta.src_port, "rejecting ambiguous socket ownership");
            return PacketOutcome {
                verdict: policy::REJECT_VERDICT,
                meta: Some(meta),
            };
        }
    };
    let src_pid = source_owner.map(OwnerSnapshot::pid_value);

    // Loopback traffic never traverses the transparent proxy route. Proxy-mode
    // flows are registered and accepted here so the proxy can decode them and
    // enforce HTTP policy per request. All other destinations stay on the
    // ordinary kernel route and are checked synchronously below.
    match flow_route(
        state,
        meta,
        payload,
        source_owner.map(OwnerSnapshot::identity),
    ) {
        FlowRoute::ProxyApproved => {
            return PacketOutcome {
                verdict: Verdict::Accept,
                meta: Some(meta),
            };
        }
        FlowRoute::ProxyRegister => {
            let Some(register) = register else {
                warn!("proxy mode has no registration RPC handler");
                return PacketOutcome {
                    verdict: Verdict::Drop,
                    meta: Some(meta),
                };
            };

            // Proxy-owned flows are classified by decoded HTTP requests. The
            // initial HTTP/3 packet must not use network.direct, or HTTP/3
            // would need a second transport policy rule before reaching HTTP
            // policy.
            let verdict = register_proxy_flow(state, meta, source_owner, register);
            return PacketOutcome {
                verdict,
                meta: Some(meta),
            };
        }
        FlowRoute::Direct => {}
    }

    let owner_identity = source_owner.map(OwnerSnapshot::identity);
    // One cgroup read per packet; the scope string is only borrowed from it.
    let cgroup_path = owner_identity.and_then(owner_cgroup_path);
    let cgroup_id = cgroup_path.as_deref().and_then(cgroup_dir_id);
    let scope = cgroup_path.as_deref().map(Path::to_string_lossy);
    let allowed =
        match policy::transport_check(state, meta, src_pid, scope.as_deref(), cgroup_id, check) {
            TransportCheck::Rejected(verdict) => {
                return PacketOutcome {
                    verdict,
                    meta: Some(meta),
                };
            }
            TransportCheck::Allowed(destination) => destination,
        };

    debug!(
        protocol = meta.protocol.as_str(),
        host = %allowed.hostname,
        dst = %allowed.dst_ip,
        port = meta.dst_port,
        "accept"
    );

    PacketOutcome {
        verdict: Verdict::Accept,
        meta: Some(meta),
    }
}

/// Production wrapper: calls `policy::check_destination` via the tokio runtime.
pub fn handle_packet(
    state: &NfqState,
    policy_client: &mut agent_sandbox_core::PersistentRpcClient,
    timeout: Duration,
    message: &nfq_updated::Message,
    runtime: &tokio::runtime::Handle,
) -> PacketOutcome {
    let payload = message.get_payload();
    // These callbacks run sequentially and share one policy connection.
    let policy_client = std::cell::RefCell::new(policy_client);

    let mut check = |args: policy::CheckDestinationArgs<'_>| {
        runtime.block_on(policy::check_destination(
            &mut policy_client.borrow_mut(),
            args,
            timeout,
        ))
    };

    let mut register = |registration: FlowRegistration, owner_fd_hint: Option<u32>| {
        runtime.block_on(policy::register_network_flow(
            &mut policy_client.borrow_mut(),
            registration,
            owner_fd_hint,
            timeout,
        ))
    };

    handle_packet_payload_with_registration(state, payload, &mut check, Some(&mut register))
}

#[cfg(test)]
pub mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        path::{Path, PathBuf},
        time::Duration,
    };

    use agent_sandbox_core::FlowProtocol;
    use clap::Parser;
    use hickory_proto::{
        op::{Message, MessageType, OpCode, Query},
        rr::{Name, RData, Record, RecordType, rdata::A},
    };

    use super::*;

    pub const DNS_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(169, 254, 100, 1));

    /// Policyd-style allow from the static policy layers for injected checks.
    pub fn policy_allow() -> policy::DestinationVerdict {
        policy::DestinationVerdict::allowed(agent_sandbox_core::VerdictSource::policy())
    }

    /// Policyd-style deny for injected checks.
    pub fn policy_deny() -> policy::DestinationVerdict {
        policy::DestinationVerdict::denied(agent_sandbox_core::VerdictSource::policy())
    }

    pub fn state_for_tests() -> NfqState {
        state_for_tests_with_attribution_path(None)
    }

    fn state_for_tests_with_attribution_path(attribution_path: Option<&Path>) -> NfqState {
        let mut approved_bindings_path = std::env::temp_dir();

        approved_bindings_path.push(format!(
            "agent-sandbox-nfq-bindings-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));

        let attribution = attribution_path.map_or_else(
            attribution::SessionAttribution::new,
            attribution::SessionAttribution::load,
        );

        NfqState {
            dns_cache: Arc::new(std::sync::Mutex::new(DnsCache::new(
                None::<PathBuf>,
                DEFAULT_MAX_TTL,
            ))),
            attribution: Arc::new(Mutex::new(attribution)),
            approved_bindings: Arc::new(std::sync::Mutex::new(ApprovedBindings::load(
                &approved_bindings_path,
            ))),
            network_revocation: None,
            verdict_cache: VerdictCacheHandle::Disabled,
            decision_generation: DecisionGeneration::default(),
            named_allow_deadline: Mutex::default(),
            approved_bindings_persistence: BindingsPersistence::Sync,
            approved_flows: Arc::new(std::sync::Mutex::new(HashMap::new())),
            cache_path: PathBuf::from(DEFAULT_CACHE_PATH),
            dns_server_ip: DNS_IP,
            kernel_owner: None,
            fixed_owner: None,
            ownership: NetworkOwnership {
                proxy_mode: false,
                udp_proxy_ports: vec![443],
            },
        }
    }

    #[test]
    fn approved_binding_writer_drains_on_state_drop() {
        let path = std::env::temp_dir().join(format!(
            "agent-sandbox-nfq-drain-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut state = state_for_tests();
        state.approved_bindings = Arc::new(std::sync::Mutex::new(ApprovedBindings::load(&path)));
        state.start_approved_bindings_writer();
        assert!(matches!(
            state.approved_bindings_persistence,
            BindingsPersistence::Async(_)
        ));

        for index in 0..64 {
            let ip = format!("192.0.2.{}", index + 1);
            let host = format!("host-{index}.example");
            {
                let mut bindings = state.approved_bindings.lock().expect("lock bindings");
                bindings.record(&host, &ip);
            }
            state.notify_approved_bindings();
        }

        drop(state);

        let persisted = ApprovedBindings::load(&path);
        for index in 0..64 {
            let ip = format!("192.0.2.{}", index + 1);
            let host = format!("host-{index}.example");
            assert_eq!(persisted.aliases(&ip), vec![host]);
        }
        std::fs::remove_file(path).expect("remove test bindings");
    }

    #[test]
    fn udp_proxy_ports_are_configurable() {
        let state = NfqState::new(&Cli::parse_from([
            "nfq",
            "--proxy-mode",
            "--udp-proxy-ports",
            "443,4444",
        ]));

        assert_eq!(
            state.ownership.flow_owner(
                packet::TransportProtocol::Udp,
                "93.184.216.34".parse().expect("public IP"),
                4444
            ),
            FlowOwner::ProxyBackend
        );
        assert_eq!(
            state.ownership.flow_owner(
                packet::TransportProtocol::Udp,
                "93.184.216.34".parse().expect("public IP"),
                8443
            ),
            FlowOwner::DirectPolicy
        );
    }

    #[test]
    fn loopback_tcp_syn_invokes_policy_check() {
        let state = state_for_tests();

        state
            .dns_cache
            .lock()
            .expect("lock dns cache")
            .remember_ephemeral("127.0.0.1", "localhost", 300);

        let pkt = build_loopback_tcp_syn_packet();
        let call_count = std::cell::Cell::new(0u32);

        let mut check = |_args: policy::CheckDestinationArgs<'_>| {
            call_count.set(call_count.get() + 1);
            policy_allow()
        };

        let PacketOutcome { verdict: v, .. } =
            handle_packet_payload_with_registration(&state, &pkt, &mut check, None);

        assert_eq!(v, Verdict::Accept);

        assert_eq!(
            call_count.get(),
            1,
            "loopback must go through policy check, not bypass"
        );
    }

    #[test]
    fn proxy_mode_host_localhost_handoff_is_checked_as_localhost() {
        let mut state = state_for_tests();
        state.ownership.proxy_mode = true;
        let mut pkt = build_loopback_tcp_syn_packet();
        pkt[16..20].copy_from_slice(&[127, 0, 0, 2]);
        let checked = std::cell::RefCell::new(Vec::new());

        let mut check = |args: policy::CheckDestinationArgs<'_>| {
            checked.borrow_mut().push(args.dst_ip.to_owned());
            policy_allow()
        };

        let mut register = |_flow: FlowRegistration, _owner_fd_hint: Option<u32>| {
            panic!("host localhost flows must not register for the proxy")
        };

        let PacketOutcome { verdict, .. } =
            handle_packet_payload_with_registration(&state, &pkt, &mut check, Some(&mut register));

        assert_eq!(verdict, Verdict::Accept);
        assert_eq!(checked.into_inner(), ["127.0.0.1"]);
    }

    #[test]
    fn proxy_mode_drops_tcp_flow_with_mismatched_destination() {
        let listener =
            std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind listener");

        let listener_addr = listener.local_addr().expect("listener address");
        let client = std::net::TcpStream::connect(listener_addr).expect("connect client");
        let (_server, _) = listener.accept().expect("accept client");
        let client_addr = client.local_addr().expect("client address");
        let mut state = state_for_tests();
        state.ownership.proxy_mode = true;

        state
            .dns_cache
            .lock()
            .expect("lock dns cache")
            .remember_ephemeral("93.184.216.34", "example.test", DEFAULT_MAX_TTL);

        let mut packet = build_loopback_tcp_syn_packet();

        packet[12..16].copy_from_slice(
            &client_addr
                .ip()
                .to_string()
                .parse::<Ipv4Addr>()
                .expect("IPv4 client")
                .octets(),
        );

        packet[16..20].copy_from_slice(&[93, 184, 216, 34]);
        packet[20..22].copy_from_slice(&client_addr.port().to_be_bytes());
        packet[22..24].copy_from_slice(&443_u16.to_be_bytes());
        let check_count = std::cell::Cell::new(0_u32);

        let mut check = |_args: policy::CheckDestinationArgs<'_>| {
            check_count.set(check_count.get() + 1);
            policy_allow()
        };

        let registration = std::cell::RefCell::new(None);

        let mut register = |flow: FlowRegistration, owner_fd_hint: Option<u32>| {
            assert_eq!(
                check_count.get(),
                0,
                "proxy registration must precede transport fallback checks"
            );

            *registration.borrow_mut() = Some((flow, owner_fd_hint));
            Ok(true)
        };

        let PacketOutcome { verdict, .. } = handle_packet_payload_with_registration(
            &state,
            &packet,
            &mut check,
            Some(&mut register),
        );

        assert_eq!(verdict, Verdict::Drop);
        assert_eq!(check_count.get(), 0);
        assert!(
            registration.into_inner().is_none(),
            "a socket with a different destination cannot authorize proxy registration"
        );
    }
    #[test]
    fn proxy_mode_tcp_registers_any_port_without_transport_check() {
        // Ports do not identify protocols: a SYN to a non-service port must
        // take the proxy registration path, never the direct transport check.
        let listener =
            std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind listener");

        let listener_addr = listener.local_addr().expect("listener address");
        let client = std::net::TcpStream::connect(listener_addr).expect("connect client");
        let (_server, _) = listener.accept().expect("accept client");
        let client_addr = client.local_addr().expect("client address");
        let mut state = state_for_tests();
        state.ownership.proxy_mode = true;

        state
            .dns_cache
            .lock()
            .expect("lock dns cache")
            .remember_ephemeral("93.184.216.34", "example.test", DEFAULT_MAX_TTL);

        let mut packet = build_loopback_tcp_syn_packet();

        packet[12..16].copy_from_slice(
            &client_addr
                .ip()
                .to_string()
                .parse::<Ipv4Addr>()
                .expect("IPv4 client")
                .octets(),
        );

        packet[16..20].copy_from_slice(&[93, 184, 216, 34]);
        packet[20..22].copy_from_slice(&client_addr.port().to_be_bytes());
        packet[22..24].copy_from_slice(&9443_u16.to_be_bytes());
        let check_count = std::cell::Cell::new(0_u32);

        let mut check = |_args: policy::CheckDestinationArgs<'_>| {
            check_count.set(check_count.get() + 1);
            policy_allow()
        };

        let mut register = |_flow: FlowRegistration, _owner_fd_hint: Option<u32>| Ok(true);

        let PacketOutcome { verdict, meta } = handle_packet_payload_with_registration(
            &state,
            &packet,
            &mut check,
            Some(&mut register),
        );

        // No socket owns 93.184.216.34:9443, so registration fails closed;
        // the point is the transport check never ran.
        assert_eq!(verdict, Verdict::Drop);
        assert!(
            verdict_mark_for(&state, verdict, meta).is_none(),
            "unaccepted packets keep their arrival mark"
        );
    }

    #[test]
    fn a_denied_flow_is_rejected_by_mark_not_by_shared_state() {
        let state = state_for_tests();
        let packet = build_loopback_tcp_syn_packet();
        let mut check = |_args: policy::CheckDestinationArgs<'_>| policy_deny();

        let PacketOutcome { verdict, meta } =
            handle_packet_payload_with_registration(&state, &packet, &mut check, None);

        assert_eq!(verdict, policy::REJECT_VERDICT);
        assert_eq!(
            verdict_mark_for(&state, verdict, meta),
            Some(policy::REJECT_MARK),
            "the rejected packet carries the reject mark through its repeat"
        );
    }

    #[test]
    fn only_the_reject_verdict_carries_the_reject_mark() {
        let state = state_for_tests();

        for verdict in [Verdict::Accept, Verdict::Drop] {
            assert_ne!(
                verdict_mark_for(&state, verdict, None),
                Some(policy::REJECT_MARK)
            );
        }
    }

    #[test]
    fn proxy_mark_follows_registration() {
        let mut state = state_for_tests();
        state.ownership.proxy_mode = true;

        state
            .dns_cache
            .lock()
            .expect("lock dns cache")
            .remember_ephemeral("93.184.216.34", "example.test", DEFAULT_MAX_TTL);

        // A direct flow (loopback transport check) arrives unmarked and
        // stays that way: nothing pre-marks it, and the verdict adds no
        // mark for unregistered flows.
        let direct = build_loopback_tcp_syn_packet();
        let mut check = |_args: policy::CheckDestinationArgs<'_>| policy_allow();
        let PacketOutcome { verdict, meta } =
            handle_packet_payload_with_registration(&state, &direct, &mut check, None);

        assert_eq!(verdict, Verdict::Accept);
        assert_eq!(
            verdict_mark_for(&state, verdict, meta),
            None,
            "direct flows arrive unmarked and stay that way"
        );

        // A registered proxy flow keeps the mark for local rerouting.
        let client_addr = CLIENT_ADDR;
        pin_owner(&mut state);
        let mut packet = build_quic_initial_packet();

        packet[12..16].copy_from_slice(
            &client_addr
                .ip()
                .to_string()
                .parse::<Ipv4Addr>()
                .expect("IPv4 client")
                .octets(),
        );
        packet[20..22].copy_from_slice(&client_addr.port().to_be_bytes());

        let mut register = |_flow: FlowRegistration, _owner_fd_hint: Option<u32>| Ok(true);
        let PacketOutcome { verdict, meta } = handle_packet_payload_with_registration(
            &state,
            &packet,
            &mut check,
            Some(&mut register),
        );

        assert_eq!(verdict, Verdict::Accept);
        assert_eq!(
            verdict_mark_for(&state, verdict, meta),
            Some(PROXY_MARK),
            "registered flows must keep the proxy mark"
        );
    }

    /// Source address of the flows whose owner [`pin_owner`] fixes.
    const CLIENT_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40000);

    /// Make every flow of `state` resolve to one real owner snapshot, and
    /// return it.
    ///
    /// The snapshot comes from an exact socket-diag query for a loopback TCP
    /// connection of this process plus a scan of this process's own
    /// descriptors. UDP flows are not looked up in procfs: `/proc/net/udp`
    /// is not a consistent snapshot, so a socket opened or closed elsewhere
    /// in the namespace while it is read can hide a live socket's line.
    fn pin_owner(state: &mut NfqState) -> OwnerSnapshot {
        let listener =
            std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind listener");
        let listener_addr = listener.local_addr().expect("listener address");
        let client = std::net::TcpStream::connect(listener_addr).expect("connect client");
        let (_server, _) = listener.accept().expect("accept client");
        let client_addr = client.local_addr().expect("client address");

        let OwnerResolution::Unique(owner) = owner::owner_resolution(
            None,
            packet::TransportProtocol::Tcp,
            agent_sandbox_core::SocketTuple::new(
                client_addr.ip(),
                client_addr.port(),
                listener_addr.ip(),
                listener_addr.port(),
            ),
        ) else {
            panic!("this process must own its loopback client socket");
        };

        state.fixed_owner = Some(OwnerResolution::Unique(owner));
        owner
    }

    fn build_quic_initial_packet() -> Vec<u8> {
        let mut packet = build_udp_data_packet(443);
        // Minimal QUIC Initial: long header, version 1, 4-byte DCID, empty
        // SCID.
        let quic = [
            0xC0, 0x00, 0x00, 0x00, 0x01, 0x04, 0xAA, 0xBB, 0xCC, 0xDD, 0x00,
        ];
        let udp_len = 8 + quic.len();
        let total_len = 20 + udp_len;
        packet.truncate(28);
        packet.extend_from_slice(&quic);
        packet[2..4].copy_from_slice(
            &u16::try_from(total_len)
                .expect("packet length")
                .to_be_bytes(),
        );
        packet[24..26].copy_from_slice(&u16::try_from(udp_len).expect("udp length").to_be_bytes());
        packet
    }

    #[test]
    fn proxy_mode_non_quic_udp_falls_through_to_transport_check() {
        // Port 443 does not imply QUIC: a plain datagram takes the direct
        // policy path even on the intercept port.
        let mut state = state_for_tests();
        state.ownership.proxy_mode = true;

        state
            .dns_cache
            .lock()
            .expect("lock dns cache")
            .remember_ephemeral("93.184.216.34", "example.test", DEFAULT_MAX_TTL);

        let packet = build_udp_data_packet(443);
        let check_count = std::cell::Cell::new(0_u32);
        let mut check = |_args: policy::CheckDestinationArgs<'_>| {
            check_count.set(check_count.get() + 1);
            policy_allow()
        };
        let registration_count = std::cell::Cell::new(0_u32);
        let mut register = |_: FlowRegistration, _: Option<u32>| {
            registration_count.set(registration_count.get() + 1);
            Ok(true)
        };

        let PacketOutcome { verdict, .. } = handle_packet_payload_with_registration(
            &state,
            &packet,
            &mut check,
            Some(&mut register),
        );

        assert_eq!(verdict, Verdict::Accept);
        assert_eq!(
            check_count.get(),
            1,
            "non-QUIC datagrams need a direct transport decision"
        );
        assert_eq!(
            registration_count.get(),
            0,
            "non-QUIC datagrams must not register for the proxy"
        );
    }

    #[test]
    fn proxy_mode_quic_initial_registers_without_transport_check() {
        let client_addr = CLIENT_ADDR;
        let mut state = state_for_tests();
        state.ownership.proxy_mode = true;
        pin_owner(&mut state);

        state
            .dns_cache
            .lock()
            .expect("lock dns cache")
            .remember_ephemeral("93.184.216.34", "example.test", DEFAULT_MAX_TTL);

        let mut packet = build_quic_initial_packet();
        packet[12..16].copy_from_slice(
            &client_addr
                .ip()
                .to_string()
                .parse::<Ipv4Addr>()
                .expect("IPv4 client")
                .octets(),
        );
        packet[20..22].copy_from_slice(&client_addr.port().to_be_bytes());

        let check_count = std::cell::Cell::new(0_u32);
        let mut check = |_args: policy::CheckDestinationArgs<'_>| {
            check_count.set(check_count.get() + 1);
            policy_deny()
        };
        let registration_count = std::cell::Cell::new(0_u32);
        let mut register = |_: FlowRegistration, _: Option<u32>| {
            registration_count.set(registration_count.get() + 1);
            Ok(true)
        };

        for _ in 0..2 {
            let PacketOutcome { verdict, .. } = handle_packet_payload_with_registration(
                &state,
                &packet,
                &mut check,
                Some(&mut register),
            );
            assert_eq!(verdict, Verdict::Accept);
        }

        assert_eq!(
            check_count.get(),
            0,
            "QUIC openers must reach decoded HTTP policy without network.direct"
        );
        assert_eq!(
            registration_count.get(),
            1,
            "the opening burst registers once, then rides the fast path"
        );
    }

    #[test]
    fn proxy_mode_udp_flow_registers_without_transport_check() {
        let client_addr = CLIENT_ADDR;
        let mut state = state_for_tests();
        state.ownership.proxy_mode = true;
        let expected_owner = pin_owner(&mut state);

        state
            .dns_cache
            .lock()
            .expect("lock dns cache")
            .remember_ephemeral("93.184.216.34", "example.test", DEFAULT_MAX_TTL);

        let mut packet = build_quic_initial_packet();

        packet[12..16].copy_from_slice(
            &client_addr
                .ip()
                .to_string()
                .parse::<Ipv4Addr>()
                .expect("IPv4 client")
                .octets(),
        );

        packet[20..22].copy_from_slice(&client_addr.port().to_be_bytes());
        let check_count = std::cell::Cell::new(0_u32);

        let mut check = |_args: policy::CheckDestinationArgs<'_>| {
            check_count.set(check_count.get() + 1);
            policy_deny()
        };

        let registration = std::cell::RefCell::new(None);

        let mut register = |flow: FlowRegistration, owner_fd_hint: Option<u32>| {
            assert_eq!(
                check_count.get(),
                0,
                "UDP proxy registration must bypass the transport check"
            );

            *registration.borrow_mut() = Some((flow, owner_fd_hint));
            Ok(true)
        };

        let PacketOutcome { verdict, .. } = handle_packet_payload_with_registration(
            &state,
            &packet,
            &mut check,
            Some(&mut register),
        );

        assert_eq!(verdict, Verdict::Accept);
        assert_eq!(
            check_count.get(),
            0,
            "HTTP/3 must reach decoded HTTP policy without network.direct"
        );

        let (registration, owner_fd_hint) = registration
            .into_inner()
            .expect("UDP proxy flow must register before HTTP policy");

        assert_eq!(owner_fd_hint, Some(expected_owner.fd_number()));

        assert_eq!(registration.flow.protocol, FlowProtocol::Udp);
        assert_eq!(registration.flow.source_ip, client_addr.ip());
        assert_eq!(
            registration.flow.destination_ip,
            "93.184.216.34".parse::<Ipv4Addr>().expect("valid IPv4")
        );
    }

    #[test]
    fn proxy_mode_udp_flow_without_owner_drops_before_transport_check() {
        let source_ip = Ipv4Addr::new(192, 0, 2, 1);
        let source_port: u16 = 49152;
        let mut state = state_for_tests();
        state.ownership.proxy_mode = true;
        state.fixed_owner = Some(OwnerResolution::Missing);

        state
            .dns_cache
            .lock()
            .expect("lock dns cache")
            .remember_ephemeral("93.184.216.34", "example.test", DEFAULT_MAX_TTL);

        let mut packet = build_quic_initial_packet();
        packet[12..16].copy_from_slice(&source_ip.octets());
        packet[20..22].copy_from_slice(&source_port.to_be_bytes());

        let check_count = std::cell::Cell::new(0_u32);
        let mut check = |_args: policy::CheckDestinationArgs<'_>| {
            check_count.set(check_count.get() + 1);
            policy_allow()
        };

        let registration_count = std::cell::Cell::new(0_u32);
        let mut register = |_: FlowRegistration, _: Option<u32>| {
            registration_count.set(registration_count.get() + 1);
            Ok(true)
        };

        let PacketOutcome { verdict, .. } = handle_packet_payload_with_registration(
            &state,
            &packet,
            &mut check,
            Some(&mut register),
        );

        assert_eq!(verdict, Verdict::Drop);
        assert_eq!(
            check_count.get(),
            0,
            "unowned HTTP/3 flows must not use network.direct"
        );
        assert_eq!(registration_count.get(), 0);
    }

    /// What a transport check was told about a flow's owner.
    #[derive(Debug, PartialEq, Eq)]
    struct CheckedFlow {
        src_pid: Option<u32>,
        may_prompt: bool,
    }

    #[test]
    fn a_packet_without_a_socket_owner_is_checked_without_a_prompt() {
        let mut state = state_for_tests();
        state.fixed_owner = Some(OwnerResolution::Missing);
        let packet = build_udp_data_packet(443);
        let checked = std::cell::RefCell::new(Vec::new());

        let mut check = |args: policy::CheckDestinationArgs<'_>| {
            checked.borrow_mut().push(CheckedFlow {
                src_pid: args.src_pid,
                may_prompt: args.may_prompt,
            });
            policy_allow()
        };

        let PacketOutcome { verdict, .. } =
            handle_packet_payload_with_registration(&state, &packet, &mut check, None);

        assert_eq!(verdict, Verdict::Accept, "a rule that allows still passes");
        assert_eq!(
            checked.into_inner(),
            [CheckedFlow {
                src_pid: None,
                may_prompt: false,
            }],
            "the ownerless packet was judged once and may not raise a prompt"
        );
    }

    #[test]
    fn a_packet_with_a_socket_owner_may_raise_a_prompt() {
        let mut state = state_for_tests();
        let owner = pin_owner(&mut state);
        let packet = build_udp_data_packet(443);
        let checked = std::cell::RefCell::new(Vec::new());

        let mut check = |args: policy::CheckDestinationArgs<'_>| {
            checked.borrow_mut().push(CheckedFlow {
                src_pid: args.src_pid,
                may_prompt: args.may_prompt,
            });
            policy_allow()
        };

        handle_packet_payload_with_registration(&state, &packet, &mut check, None);

        assert_eq!(
            checked.into_inner(),
            [CheckedFlow {
                src_pid: Some(owner.pid_value()),
                may_prompt: true,
            }],
            "an owned flow keeps its prompt"
        );
    }

    #[test]
    fn proxy_mode_udp_flow_fast_path_skips_verdict_rpcs() {
        let client_addr = CLIENT_ADDR;
        let mut state = state_for_tests();
        state.ownership.proxy_mode = true;
        pin_owner(&mut state);

        state
            .dns_cache
            .lock()
            .expect("lock dns cache")
            .remember_ephemeral("93.184.216.34", "example.test", DEFAULT_MAX_TTL);

        let mut packet = build_quic_initial_packet();

        packet[12..16].copy_from_slice(
            &client_addr
                .ip()
                .to_string()
                .parse::<Ipv4Addr>()
                .expect("IPv4 client")
                .octets(),
        );

        packet[20..22].copy_from_slice(&client_addr.port().to_be_bytes());
        let check_count = std::cell::Cell::new(0_u32);
        let registration_count = std::cell::Cell::new(0_u32);

        let mut check = |_args: policy::CheckDestinationArgs<'_>| {
            check_count.set(check_count.get() + 1);
            policy_allow()
        };

        let mut register = |_: FlowRegistration, _: Option<u32>| {
            registration_count.set(registration_count.get() + 1);
            Ok(true)
        };

        // First packet of the flow: registration without a transport check.
        let PacketOutcome { verdict: first, .. } = handle_packet_payload_with_registration(
            &state,
            &packet,
            &mut check,
            Some(&mut register),
        );

        assert_eq!(first, Verdict::Accept);
        assert_eq!(check_count.get(), 0);
        assert_eq!(registration_count.get(), 1);

        // QUIC opening burst: the same flow skips both callbacks on the fast
        // path.
        let PacketOutcome {
            verdict: second, ..
        } = handle_packet_payload_with_registration(
            &state,
            &packet,
            &mut check,
            Some(&mut register),
        );

        assert_eq!(second, Verdict::Accept);
        assert_eq!(check_count.get(), 0);
        assert_eq!(registration_count.get(), 1);
    }

    #[test]
    fn proxy_mode_udp_flow_registration_denial_drops() {
        let client_addr = CLIENT_ADDR;
        let mut state = state_for_tests();
        state.ownership.proxy_mode = true;
        pin_owner(&mut state);

        state
            .dns_cache
            .lock()
            .expect("lock dns cache")
            .remember_ephemeral("93.184.216.34", "denied.test", DEFAULT_MAX_TTL);

        let mut packet = build_quic_initial_packet();

        packet[12..16].copy_from_slice(
            &client_addr
                .ip()
                .to_string()
                .parse::<Ipv4Addr>()
                .expect("IPv4 client")
                .octets(),
        );

        packet[20..22].copy_from_slice(&client_addr.port().to_be_bytes());
        let check_count = std::cell::Cell::new(0_u32);
        let registration_count = std::cell::Cell::new(0_u32);

        let mut check = |_args: policy::CheckDestinationArgs<'_>| {
            check_count.set(check_count.get() + 1);
            policy_deny()
        };

        let mut register = |_: FlowRegistration, _: Option<u32>| {
            registration_count.set(registration_count.get() + 1);
            Ok(false)
        };

        let PacketOutcome { verdict, .. } = handle_packet_payload_with_registration(
            &state,
            &packet,
            &mut check,
            Some(&mut register),
        );

        assert_eq!(verdict, Verdict::Drop);
        assert_eq!(
            check_count.get(),
            0,
            "HTTP/3 registration denial must not run network.direct"
        );
        assert_eq!(
            registration_count.get(),
            1,
            "denied HTTP/3 flow must be rejected by registration"
        );

        assert!(
            state
                .approved_flows
                .lock()
                .expect("lock approved flows")
                .is_empty(),
            "denied UDP proxy flow must not enter the approved-flow fast path"
        );
    }

    /// Offer one QUIC opener from [`CLIENT_ADDR`] to the full packet path of a
    /// proxy-mode `state` whose owner is pinned, with policyd accepting the
    /// registration.
    fn register_quic_flow(state: &NfqState) -> PacketOutcome {
        state
            .dns_cache
            .lock()
            .expect("lock dns cache")
            .remember_ephemeral("93.184.216.34", "example.test", DEFAULT_MAX_TTL);

        let mut packet = build_quic_initial_packet();
        packet[12..16].copy_from_slice(&Ipv4Addr::LOCALHOST.octets());
        packet[20..22].copy_from_slice(&CLIENT_ADDR.port().to_be_bytes());

        let mut check = |_args: policy::CheckDestinationArgs<'_>| policy_deny();
        let mut register = |_: FlowRegistration, _: Option<u32>| Ok(true);

        handle_packet_payload_with_registration(state, &packet, &mut check, Some(&mut register))
    }

    #[test]
    fn proxy_flow_is_dropped_when_the_approval_cache_is_full() {
        let mut state = state_for_tests();
        state.ownership.proxy_mode = true;
        let owner = pin_owner(&mut state);

        {
            let mut flows = state.approved_flows.lock().expect("lock approved flows");
            for port in 1..=MAX_APPROVED_FLOWS {
                let flow = NetworkFlowKey::try_new(
                    FlowProtocol::Udp,
                    Ipv4Addr::new(192, 0, 2, 1).into(),
                    port.try_into().expect("test port fits"),
                    Ipv4Addr::new(198, 51, 100, 1).into(),
                    443,
                )
                .expect("valid test flow");
                flows.insert(flow, ApprovedFlow {
                    owner: owner.identity(),
                    inserted: Instant::now(),
                });
            }
        }

        assert_eq!(
            register_quic_flow(&state).verdict,
            Verdict::Drop,
            "an accepted registration without a route mark must fail closed"
        );
    }

    #[test]
    fn proxy_flow_is_admitted_while_the_approval_cache_has_room() {
        let mut state = state_for_tests();
        state.ownership.proxy_mode = true;
        pin_owner(&mut state);

        let PacketOutcome { verdict, meta } = register_quic_flow(&state);

        assert_eq!(verdict, Verdict::Accept);
        assert_eq!(
            verdict_mark_for(&state, verdict, meta),
            Some(PROXY_MARK),
            "an admitted flow routes to the proxy"
        );
    }

    #[test]
    fn proxy_mode_checks_loopback_transport_without_proxy_registration() {
        let state = {
            let mut state = state_for_tests();
            state.ownership.proxy_mode = true;
            state
                .dns_cache
                .lock()
                .expect("lock dns cache")
                .remember_ephemeral("127.0.0.1", "localhost", DEFAULT_MAX_TTL);
            state
        };

        let packet = build_loopback_tcp_syn_packet();
        let check_count = std::cell::Cell::new(0_u32);

        let mut check = |_args: policy::CheckDestinationArgs<'_>| {
            check_count.set(check_count.get() + 1);
            policy_deny()
        };

        let registration_count = std::cell::Cell::new(0_u32);

        let mut register = |_: FlowRegistration, _: Option<u32>| {
            registration_count.set(registration_count.get() + 1);
            Ok(true)
        };

        let PacketOutcome { verdict, .. } = handle_packet_payload_with_registration(
            &state,
            &packet,
            &mut check,
            Some(&mut register),
        );

        assert_eq!(verdict, policy::REJECT_VERDICT);

        assert_eq!(
            check_count.get(),
            1,
            "proxy mode must check loopback transport"
        );

        assert_eq!(
            registration_count.get(),
            0,
            "loopback must not register for proxy interception"
        );
    }

    #[test]
    fn loopback_ipv6_tcp_syn_invokes_policy_check() {
        let state = state_for_tests();

        state
            .dns_cache
            .lock()
            .expect("lock dns cache")
            .remember_ephemeral("::1", "localhost", 300);

        let pkt = build_ipv6_loopback_tcp_syn_packet();
        let call_count = std::cell::Cell::new(0u32);

        let mut check = |_args: policy::CheckDestinationArgs<'_>| {
            call_count.set(call_count.get() + 1);
            policy_allow()
        };

        let PacketOutcome { verdict: v, .. } =
            handle_packet_payload_with_registration(&state, &pkt, &mut check, None);

        assert_eq!(v, Verdict::Accept);

        assert_eq!(
            call_count.get(),
            1,
            "loopback IPv6 must go through policy check, not bypass"
        );
    }

    #[test]
    fn proxy_mode_checks_ipv6_loopback_transport_without_proxy_registration() {
        let mut state = state_for_tests();
        state.ownership.proxy_mode = true;

        state
            .dns_cache
            .lock()
            .expect("lock dns cache")
            .remember_ephemeral("::1", "localhost", DEFAULT_MAX_TTL);

        let packet = build_ipv6_loopback_tcp_syn_packet();
        let check_count = std::cell::Cell::new(0_u32);

        let mut check = |_args: policy::CheckDestinationArgs<'_>| {
            check_count.set(check_count.get() + 1);
            policy_deny()
        };

        let registration_count = std::cell::Cell::new(0_u32);

        let mut register = |_: FlowRegistration, _: Option<u32>| {
            registration_count.set(registration_count.get() + 1);
            Ok(true)
        };

        let PacketOutcome { verdict, .. } = handle_packet_payload_with_registration(
            &state,
            &packet,
            &mut check,
            Some(&mut register),
        );

        assert_eq!(verdict, policy::REJECT_VERDICT);

        assert_eq!(
            check_count.get(),
            1,
            "proxy mode must check IPv6 loopback transport"
        );

        assert_eq!(
            registration_count.get(),
            0,
            "IPv6 loopback must not register for proxy interception"
        );
    }

    #[test]
    fn repeated_destination_always_consults_policy() {
        let state = state_for_tests();

        state
            .dns_cache
            .lock()
            .expect("lock dns cache")
            .remember_ephemeral("93.184.216.34", "example.com", 300);

        let pkt = build_udp_data_packet(443);
        let call_count = std::cell::Cell::new(0u32);

        let mut check = |_args: policy::CheckDestinationArgs<'_>| {
            call_count.set(call_count.get() + 1);
            policy_allow()
        };

        // First check: policy consulted.
        let PacketOutcome { verdict: v1, .. } =
            handle_packet_payload_with_registration(&state, &pkt, &mut check, None);

        assert_eq!(v1, Verdict::Accept);
        assert_eq!(call_count.get(), 1);

        // Second check: policy consulted again (verdict cache disarmed here).
        let PacketOutcome { verdict: v2, .. } =
            handle_packet_payload_with_registration(&state, &pkt, &mut check, None);

        assert_eq!(v2, Verdict::Accept);
        assert_eq!(call_count.get(), 2);
    }

    fn build_dns_response_packet(src_ip: [u8; 4]) -> Vec<u8> {
        let name = Name::from_ascii("example.com.").expect("valid name");
        let mut message = Message::new(0x1234, MessageType::Response, OpCode::Query);

        message
            .add_query(Query::query(name.clone(), RecordType::A))
            .add_answer(Record::from_rdata(
                name,
                60,
                RData::A(A::new(93, 184, 216, 34)),
            ));

        let dns_payload = message.to_vec().expect("encode DNS response");
        let udp_len = 8 + dns_payload.len();
        let total_len = 20 + udp_len;
        let mut pkt = vec![0_u8; total_len];
        pkt[0] = 0x45;

        pkt[2..4].copy_from_slice(
            &u16::try_from(total_len)
                .expect("packet length")
                .to_be_bytes(),
        );

        pkt[9] = 17; // UDP
        pkt[12..16].copy_from_slice(&src_ip); // src_ip
        pkt[16..20].copy_from_slice(&[10, 0, 0, 1]); // dst_ip
        pkt[20..22].copy_from_slice(&53_u16.to_be_bytes()); // src_port=53 (DNS response)
        pkt[22..24].copy_from_slice(&53000_u16.to_be_bytes()); // dst_port
        pkt[24..26].copy_from_slice(&u16::try_from(udp_len).expect("udp length").to_be_bytes());
        pkt[28..].copy_from_slice(&dns_payload);
        pkt
    }

    fn build_dns_query_packet(dst_ip: [u8; 4]) -> Vec<u8> {
        let name = Name::from_ascii("example.com.").expect("valid name");
        let mut message = Message::new(1, MessageType::Query, OpCode::Query);
        message.metadata.recursion_desired = true;
        message.add_query(Query::query(name, RecordType::A));
        let dns_payload = message.to_vec().expect("encode DNS query");
        let udp_len = 8 + dns_payload.len();
        let total_len = 20 + udp_len;
        let mut pkt = vec![0_u8; total_len];
        pkt[0] = 0x45;

        pkt[2..4].copy_from_slice(
            &u16::try_from(total_len)
                .expect("packet length")
                .to_be_bytes(),
        );

        pkt[9] = 17; // UDP
        pkt[12..16].copy_from_slice(&[10, 0, 0, 2]); // src_ip
        pkt[16..20].copy_from_slice(&dst_ip); // dst_ip
        pkt[20..22].copy_from_slice(&43000_u16.to_be_bytes()); // src_port
        pkt[22..24].copy_from_slice(&53_u16.to_be_bytes()); // dst_port=53 (DNS query)
        pkt[24..26].copy_from_slice(&u16::try_from(udp_len).expect("udp length").to_be_bytes());
        pkt[28..].copy_from_slice(&dns_payload);
        pkt
    }

    pub fn build_udp_data_packet(dst_port: u16) -> Vec<u8> {
        let payload = b"hello";
        let udp_len = 8 + payload.len();
        let total_len = 20 + udp_len;
        let mut pkt = vec![0_u8; total_len];
        pkt[0] = 0x45;

        pkt[2..4].copy_from_slice(
            &u16::try_from(total_len)
                .expect("packet length")
                .to_be_bytes(),
        );

        pkt[9] = 17; // UDP
        pkt[12..16].copy_from_slice(&[10, 0, 0, 2]);
        pkt[16..20].copy_from_slice(&[93, 184, 216, 34]);
        pkt[20..22].copy_from_slice(&50000_u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..26].copy_from_slice(&u16::try_from(udp_len).expect("udp length").to_be_bytes());
        pkt[28..28 + payload.len()].copy_from_slice(payload);
        pkt
    }

    fn build_loopback_tcp_syn_packet() -> Vec<u8> {
        let total_len: u16 = 40; // 20 IP + 20 TCP
        let mut pkt = vec![0_u8; usize::from(total_len)];
        pkt[0] = 0x45; // IPv4, IHL=5
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[10, 0, 0, 2]); // src_ip
        pkt[16..20].copy_from_slice(&[127, 0, 0, 1]); // dst_ip = loopback
        pkt[20..22].copy_from_slice(&50000_u16.to_be_bytes()); // src_port
        pkt[22..24].copy_from_slice(&80_u16.to_be_bytes()); // dst_port
        pkt[32] = 0x50; // data offset = 5 (20 bytes) << 4
        pkt[33] = 0x02; // SYN flag
        pkt
    }

    fn build_ipv6_loopback_tcp_syn_packet() -> Vec<u8> {
        // IPv6 header (40 bytes) + TCP header (20 bytes) = 60 bytes
        let total_len: u16 = 60;

        let mut pkt = vec![0_u8; usize::from(total_len)];
        pkt[0] = 0x60; // IPv6, version=6, traffic class=0, flow label=0

        // payload length: TCP header 20 bytes
        pkt[4..6].copy_from_slice(&20_u16.to_be_bytes());

        pkt[6] = 6; // next header = TCP
        pkt[7] = 64; // hop limit

        // src_ip = ::1 (loopback)
        pkt[8..24].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

        // dst_ip = ::1 (loopback)
        pkt[24..40].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

        pkt[40..42].copy_from_slice(&50001_u16.to_be_bytes()); // src_port
        pkt[42..44].copy_from_slice(&443_u16.to_be_bytes()); // dst_port
        pkt[52] = 0x50; // data offset = 5
        pkt[53] = 0x02; // SYN flag
        pkt
    }

    #[test]
    fn dns_response_caches_hostname_mapping() {
        let state = state_for_tests();
        let pkt = build_dns_response_packet([169, 254, 100, 1]);
        let meta = packet::parse_ipv4(&pkt).expect("parse IPv4");
        assert_eq!(meta.protocol, packet::TransportProtocol::Udp);
        assert_eq!(meta.src_port, 53);
        let udp_data = packet::udp_payload(&pkt, &meta).expect("udp payload");
        let mappings = mappings_from_response(udp_data);
        assert_eq!(mappings.len(), 1);

        for m in &mappings {
            state
                .dns_cache
                .lock()
                .expect("lock dns cache")
                .remember_ephemeral(&m.ip, &m.hostname, m.ttl.min(DEFAULT_MAX_TTL));
        }

        // Verify the IP is now cached to the hostname.
        let cached = state
            .dns_cache
            .lock()
            .expect("lock dns cache")
            .lookup("93.184.216.34");

        assert_eq!(cached.as_deref(), Some("example.com"));
    }

    #[test]
    fn large_dns_response_over_128_bytes_still_maps_ip_to_hostname() {
        let name = Name::from_ascii("example.com.").expect("valid name");
        let mut message = Message::new(0x1234, MessageType::Response, OpCode::Query);
        message.add_query(Query::query(name.clone(), RecordType::A));

        let ips: [[u8; 4]; 10] = [
            [93, 184, 216, 34],
            [93, 184, 216, 35],
            [93, 184, 216, 36],
            [93, 184, 216, 37],
            [93, 184, 216, 38],
            [93, 184, 216, 39],
            [93, 184, 216, 40],
            [93, 184, 216, 41],
            [93, 184, 216, 42],
            [93, 184, 216, 43],
        ];

        for &ip in &ips {
            message.add_answer(Record::from_rdata(
                name.clone(),
                60,
                RData::A(A::new(ip[0], ip[1], ip[2], ip[3])),
            ));
        }

        let dns_payload = message.to_vec().expect("encode DNS response");

        assert!(
            dns_payload.len() > 128,
            "DNS payload ({} bytes) must exceed 128 for this test",
            dns_payload.len()
        );

        let udp_len = 8 + dns_payload.len();
        let total_len = 20 + udp_len;
        let mut pkt = vec![0_u8; total_len];
        pkt[0] = 0x45;

        pkt[2..4].copy_from_slice(
            &u16::try_from(total_len)
                .expect("packet length")
                .to_be_bytes(),
        );

        pkt[9] = 17; // UDP
        pkt[12..16].copy_from_slice(&[169, 254, 100, 1]); // src_ip
        pkt[16..20].copy_from_slice(&[10, 0, 0, 1]); // dst_ip
        pkt[20..22].copy_from_slice(&53_u16.to_be_bytes()); // src_port=53 (DNS response)
        pkt[22..24].copy_from_slice(&53000_u16.to_be_bytes()); // dst_port
        pkt[24..26].copy_from_slice(&u16::try_from(udp_len).expect("udp length").to_be_bytes());
        pkt[28..].copy_from_slice(&dns_payload);
        let meta = packet::parse_ipv4(&pkt).expect("parse IPv4");
        assert_eq!(meta.src_port, 53);
        let udp_data = packet::udp_payload(&pkt, &meta).expect("udp payload");
        let mappings = mappings_from_response(udp_data);
        assert_eq!(mappings.len(), ips.len());

        for m in &mappings {
            assert_eq!(m.hostname, "example.com");
        }
    }

    #[test]
    fn dns_dst_port_53_is_parseable_as_dns_query() {
        let pkt = build_dns_query_packet([8, 8, 8, 8]);
        let meta = packet::parse_ipv4(&pkt).expect("parse IPv4");
        assert_eq!(meta.protocol, packet::TransportProtocol::Udp);
        assert_eq!(meta.dst_port, 53);
        assert!(meta.is_policy_boundary());
    }

    #[test]
    fn non_dns_udp_has_no_cached_mapping() {
        let state = state_for_tests();
        let _pkt = build_udp_data_packet(443);

        assert!(
            state
                .dns_cache
                .lock()
                .expect("lock dns cache")
                .lookup("93.184.216.34")
                .is_none()
        );
    }

    #[test]
    fn resolve_host_cache_miss_returns_raw_ip_no_ptr() {
        let state = state_for_tests();
        let result = state.resolve_host_for_session("93.184.216.34", None);
        assert_eq!(result, "93.184.216.34");
    }

    #[test]
    fn resolve_host_uses_in_memory_cache() {
        let state = state_for_tests();

        state
            .dns_cache
            .lock()
            .expect("lock dns cache")
            .remember_ephemeral("93.184.216.34", "example.com", 300);

        let result = state.resolve_host_for_session("93.184.216.34", None);
        assert_eq!(result, "example.com");
    }

    #[test]
    fn resolve_host_uses_forwarder_cache_file() {
        let mut path = std::env::temp_dir();

        path.push(format!(
            "agent-sandbox-nfq-dns-cache-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));

        let mut writer = DnsCache::new(Some(&path), DEFAULT_MAX_TTL);
        writer.remember("104.20.23.154", "example.com", 300);
        let mut state = state_for_tests();
        state.cache_path = path.clone();
        let result = state.resolve_host_for_session("104.20.23.154", None);
        assert_eq!(result, "example.com");

        assert_eq!(
            state
                .dns_cache
                .lock()
                .expect("lock dns cache")
                .lookup("104.20.23.154")
                .as_deref(),
            Some("example.com")
        );

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn session_keeps_its_own_name_while_a_newer_name_is_mapped_to_the_ip() {
        let state = state_for_tests();

        state
            .dns_cache
            .lock()
            .expect("lock dns cache")
            .remember_ephemeral("104.20.23.154", "mine.example", 300);

        assert_eq!(
            state.resolve_host_for_session("104.20.23.154", Some("session-a")),
            "mine.example"
        );

        state
            .dns_cache
            .lock()
            .expect("lock dns cache")
            .remember_ephemeral("104.20.23.154", "newer.example", 300);

        assert_eq!(
            state.resolve_host_for_session("104.20.23.154", Some("session-a")),
            "mine.example"
        );

        assert_eq!(
            state.resolve_host_for_session("104.20.23.154", Some("session-b")),
            "newer.example"
        );

        assert_eq!(
            state.resolve_host_for_session("104.20.23.154", None),
            "newer.example"
        );

        assert_eq!(state.other_names_for_ip("104.20.23.154", "mine.example"), [
            "newer.example"
        ]);
    }

    #[test]
    fn expired_session_attribution_no_longer_wins() {
        let state = state_for_tests();
        state.remember_attribution("session-a", "104.20.23.154", "old.example", 1);

        state
            .dns_cache
            .lock()
            .expect("lock dns cache")
            .remember_ephemeral("104.20.23.154", "current.example", 300);

        assert_eq!(
            state.resolve_host_for_session("104.20.23.154", Some("session-a")),
            "old.example"
        );

        std::thread::sleep(Duration::from_millis(1_100));

        assert_eq!(
            state.resolve_host_for_session("104.20.23.154", Some("session-a")),
            "current.example"
        );
    }

    #[test]
    fn disk_hit_is_reinserted_with_its_remaining_ttl() {
        let path = std::env::temp_dir().join(format!(
            "agent-sandbox-nfq-dns-ttl-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));

        let mut writer = DnsCache::new(Some(&path), DEFAULT_MAX_TTL);
        writer.remember("104.20.23.154", "short.example", 30);
        let mut state = state_for_tests();
        state.cache_path = path.clone();

        assert_eq!(
            state.resolve_host_for_session("104.20.23.154", Some("session-a")),
            "short.example"
        );

        let remembered = state
            .dns_cache
            .lock()
            .expect("lock dns cache")
            .names("104.20.23.154");

        assert!(remembered[0].remaining_ttl <= 30);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn resolve_host_uses_persisted_attribution_after_nfqueue_restart() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();

        let attribution_path = std::env::temp_dir().join(format!(
            "agent-sandbox-nfq-restart-attribution-{}-{stamp}.json",
            std::process::id()
        ));

        let mut writer = attribution::SessionAttribution::load(&attribution_path);

        writer
            .remember("session-a", "93.184.216.34", "example.com", 300)
            .expect("persist attribution");

        let restarted = state_for_tests_with_attribution_path(Some(&attribution_path));

        assert_eq!(
            restarted.resolve_host_for_session("93.184.216.34", Some("session-a")),
            "example.com"
        );

        assert_eq!(
            restarted.resolve_host_for_session("93.184.216.34", Some("session-b")),
            "93.184.216.34"
        );

        std::fs::remove_file(attribution_path).expect("remove attribution state");
    }

    #[test]
    fn forged_dns_response_from_wrong_src_ip_does_not_cache_mapping() {
        let state = state_for_tests();
        let pkt = build_dns_response_packet([10, 0, 0, 2]);
        let call_count = std::cell::Cell::new(0u32);

        let mut check = |_args: policy::CheckDestinationArgs<'_>| {
            call_count.set(call_count.get() + 1);
            policy_allow()
        };

        let PacketOutcome { verdict: v, .. } =
            handle_packet_payload_with_registration(&state, &pkt, &mut check, None);

        assert_eq!(v, Verdict::Accept);

        assert_eq!(
            call_count.get(),
            1,
            "forged DNS response must invoke the policy check"
        );

        assert!(
            state
                .dns_cache
                .lock()
                .expect("lock dns cache")
                .lookup("93.184.216.34")
                .is_none(),
            "forged DNS response must not populate the cache"
        );
    }

    #[test]
    fn dns_response_from_forwarder_caches_mapping() {
        let state = state_for_tests();
        let pkt = build_dns_response_packet([169, 254, 100, 1]);
        let call_count = std::cell::Cell::new(0u32);

        let mut check = |_args: policy::CheckDestinationArgs<'_>| {
            call_count.set(call_count.get() + 1);
            policy_allow()
        };

        let PacketOutcome { verdict: v, .. } =
            handle_packet_payload_with_registration(&state, &pkt, &mut check, None);

        assert_eq!(v, Verdict::Accept);

        assert_eq!(
            call_count.get(),
            0,
            "legitimate forwarder response must not invoke policy check"
        );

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
    fn udp_53_to_non_forwarder_invokes_policy_check() {
        let state = state_for_tests();
        let pkt = build_dns_query_packet([8, 8, 8, 8]);
        let call_count = std::cell::Cell::new(0u32);

        let mut check = |_args: policy::CheckDestinationArgs<'_>| {
            call_count.set(call_count.get() + 1);
            policy_allow()
        };

        let PacketOutcome { verdict: v, .. } =
            handle_packet_payload_with_registration(&state, &pkt, &mut check, None);

        assert_eq!(v, Verdict::Accept);

        assert_eq!(
            call_count.get(),
            1,
            "UDP/53 to non-forwarder must invoke policy check"
        );
    }

    #[test]
    fn udp_53_to_forwarder_bypasses_policy_check() {
        let state = state_for_tests();
        let pkt = build_dns_query_packet([169, 254, 100, 1]);
        let call_count = std::cell::Cell::new(0u32);

        let mut check = |_args: policy::CheckDestinationArgs<'_>| {
            call_count.set(call_count.get() + 1);
            policy_allow()
        };

        let PacketOutcome { verdict: v, .. } =
            handle_packet_payload_with_registration(&state, &pkt, &mut check, None);

        assert_eq!(v, Verdict::Accept);

        assert_eq!(
            call_count.get(),
            0,
            "UDP/53 to forwarder must bypass policy check"
        );
    }

    #[test]
    fn loopback_udp_53_invokes_policy_check() {
        let state = state_for_tests();
        let pkt = build_dns_query_packet([127, 0, 0, 1]);
        let call_count = std::cell::Cell::new(0u32);

        let mut check = |_args: policy::CheckDestinationArgs<'_>| {
            call_count.set(call_count.get() + 1);
            policy_allow()
        };

        let PacketOutcome { verdict: v, .. } =
            handle_packet_payload_with_registration(&state, &pkt, &mut check, None);

        assert_eq!(v, Verdict::Accept);

        assert_eq!(
            call_count.get(),
            1,
            "UDP/53 to loopback must invoke policy check"
        );
    }
}
