//! Flow handling: policy-boundary classification, the approved-flow fast
//! path, proxy flow registration, and the per-packet verdict decision.

use std::{
    collections::HashMap,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError,
        mpsc::{self, SyncSender, TrySendError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use agent_sandbox_core::{
    APPROVED_BINDINGS_PATH, ApprovedBindings, DEFAULT_CACHE_PATH, DEFAULT_MAX_TTL, DnsCache,
    FlowContext, FlowOwner, FlowRegistration, NetworkFlowKey, NetworkOwnership,
    NormalizedPolicyHost, OwnerResolution, OwnerSnapshot, PersistentRpcClient, SandboxPaths,
    SocketIdentity, SocketProtocol, SocketTuple, VerdictSource, for_each_mapping_in_response,
    is_quic_initial, lookup_dns_names,
    network_revocation::NetworkPolicyRevocation,
    replayable_destination_verdict, resolve_owner_snapshot,
    socket_owner::KernelOwnerResolver,
    verdict_map::{DestKey, VERDICT_ALLOW},
};
use nfq_updated::{Message, Verdict};
use tracing::{debug, info, warn};

use crate::{
    args::Cli,
    attribution, packet, policy,
    verdict_cache::{MapVerdictCache, open_verdict_cache, with_owner_cgroup_path},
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
/// Procfs socket tables are read in several `read` calls and are not a
/// snapshot: a socket opened or closed elsewhere in the namespace between two
/// calls can make the table skip a live socket's line. A flow whose socket
/// owner is not found is dropped, so a single torn read would drop a
/// legitimate flow. The owner is declared missing only after this many
/// consecutive misses; an ambiguous or unique answer is final.
const MISSING_OWNER_ATTEMPTS: u32 = 4;

struct ApprovedFlow {
    owner: SocketIdentity,
    inserted: Instant,
}

impl ApprovedFlow {
    fn is_live(&self) -> bool {
        self.inserted.elapsed() < APPROVED_FLOW_TTL
    }
}

/// Shutdown handle for the background approved-bindings persistence thread.
struct BindingsWriter {
    sender: SyncSender<()>,
    worker: JoinHandle<()>,
}

/// The cache and policyd generations in force when a decision started.
#[derive(Clone, Copy)]
pub struct DecisionEpoch {
    cache_generation: u32,
    decision_generation: Option<u64>,
}

pub struct NfqState {
    pub(crate) dns_cache: Arc<Mutex<DnsCache>>,
    pub(crate) network_revocation: Option<Arc<NetworkPolicyRevocation>>,
    pub(crate) verdict_cache: Option<Arc<MapVerdictCache>>,
    /// Policyd's decision generation, which gates every cached allow.
    /// `None` until the first publication, and again after subscription loss.
    decision_generation: Mutex<Option<u64>>,
    /// When the first cached allow decided for a DNS name outlives that
    /// name's mapping. Expiry of a mapping retires nothing by itself, so the
    /// cache is retired once this passes.
    named_allow_deadline: Mutex<Option<Instant>>,
    attribution: Mutex<attribution::SessionAttribution>,
    pub(crate) approved_bindings: Arc<Mutex<ApprovedBindings>>,
    approved_bindings_writer: Option<BindingsWriter>,
    approved_flows: Mutex<HashMap<NetworkFlowKey, ApprovedFlow>>,
    cache_path: PathBuf,
    dns_server_ip: IpAddr,
    ownership: NetworkOwnership,
    kernel_owner: Option<KernelOwnerResolver>,
}

impl Drop for NfqState {
    fn drop(&mut self) {
        let Some(writer) = self.approved_bindings_writer.take() else {
            return;
        };
        drop(writer.sender);
        if writer.worker.join().is_err() {
            let _ = ApprovedBindings::save_shared(&self.approved_bindings);
        }
    }
}

impl NfqState {
    pub(crate) fn new(cli: &Cli) -> Self {
        let cache_path = std::env::var_os("AGENT_SANDBOX_DNS_CACHE")
            .map_or_else(|| PathBuf::from(DEFAULT_CACHE_PATH), PathBuf::from);
        let bindings_path = std::env::var("AGENT_SANDBOX_APPROVED_BINDINGS")
            .map_or_else(|_| PathBuf::from(APPROVED_BINDINGS_PATH), PathBuf::from);
        let approved_bindings = Arc::new(Mutex::new(ApprovedBindings::load(&bindings_path)));
        let (sender, receiver) = mpsc::sync_channel(1);
        let writer_bindings = Arc::clone(&approved_bindings);
        let approved_bindings_writer = thread::Builder::new()
            .name("agent-sandbox-nfq-bindings".to_string())
            .spawn(move || {
                while receiver.recv().is_ok() {
                    let _ = ApprovedBindings::save_shared(&writer_bindings);
                }
            })
            .ok()
            .map(|worker| BindingsWriter { sender, worker });
        let kernel_owner = cli.owner_iterator.as_ref().and_then(|directory| {
            match KernelOwnerResolver::open(directory) {
                Ok(mut resolver) => {
                    if let Some(pins) = &cli.owner_hints {
                        match resolver.enable_hints(pins) {
                            Ok(()) => info!("kernel ownership hints enabled"),
                            Err(error) => {
                                warn!(%error, "kernel ownership hints unavailable; using iterator");
                            }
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
        });
        Self {
            verdict_cache: open_verdict_cache(cli),
            decision_generation: Mutex::default(),
            named_allow_deadline: Mutex::default(),
            dns_cache: Arc::new(Mutex::new(DnsCache::new(None::<PathBuf>, DEFAULT_MAX_TTL))),
            approved_bindings,
            network_revocation: None,
            approved_bindings_writer,
            approved_flows: Mutex::default(),
            cache_path,
            attribution: Mutex::new(attribution::SessionAttribution::load(PathBuf::from(
                attribution::SESSION_ATTRIBUTION_PATH,
            ))),
            dns_server_ip: cli.dns_server_ip,
            ownership: NetworkOwnership {
                proxy_mode: cli.proxy_mode,
                udp_proxy_ports: cli
                    .udp_proxy_ports
                    .split(',')
                    .filter_map(|port| port.trim().parse().ok())
                    .collect(),
            },
            kernel_owner,
        }
    }

    fn decision_gen(&self) -> std::sync::MutexGuard<'_, Option<u64>> {
        self.decision_generation
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn known_decision_generation(&self) -> Option<u64> {
        *self.decision_gen()
    }

    fn replace_decision_generation(&self, generation: Option<u64>) -> Option<u64> {
        std::mem::replace(&mut *self.decision_gen(), generation)
    }

    /// Find the checked process/socket snapshot matching the packet's source
    /// endpoint, preserving ambiguous ownership for fail-closed enforcement.
    fn resolve_owner(&self, meta: packet::PacketMeta) -> OwnerResolution<OwnerSnapshot> {
        let (protocol, tuple) = match meta.protocol {
            packet::TransportProtocol::Tcp => (
                SocketProtocol::Tcp,
                SocketTuple::new(meta.src_ip, meta.src_port, meta.dst_ip, meta.dst_port),
            ),
            packet::TransportProtocol::Udp => (
                SocketProtocol::Udp,
                SocketTuple::from_local(meta.src_ip, meta.src_port),
            ),
        };
        if let Some(kernel) = &self.kernel_owner {
            match kernel.resolve(protocol, tuple) {
                Ok(owner) => {
                    debug!("kernel owner query completed");
                    return owner;
                }
                Err(error) => {
                    debug!(%error, "kernel owner query failed; resolving through procfs");
                }
            }
        }
        for _ in 0..MISSING_OWNER_ATTEMPTS {
            match resolve_owner_snapshot(protocol, tuple) {
                OwnerResolution::Missing => {}
                found => return found,
            }
        }
        OwnerResolution::Missing
    }

    /// Guard network grants with the revocation map at `path`. Consumes the
    /// state, so a daemon that asked for the guard cannot run without it.
    pub(crate) fn with_network_revocation(mut self, path: &Path) -> std::io::Result<Self> {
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
        self.network_revocation = Some(Arc::new(guard));
        // The same event retires cached destination verdicts.
        self.invalidate_verdict_cache()?;
        Ok(self)
    }

    /// Record one policyd answer in the verdict cache when it is replayable
    /// and the cache generation in `epoch` (captured before the decision
    /// started) is still current. A fresh approval the cache refuses to
    /// publish still clears that destination, so a stale deny cannot shadow it.
    ///
    /// An allow is published only while policyd's decision generation is
    /// known and unchanged from `epoch`. `key` is scoped to the deciding
    /// sandbox's cgroup, not to a name: while several names map to the
    /// destination nothing is published and the entry is cleared.
    pub(crate) fn publish_transport_verdict(
        &self,
        key: &DestKey,
        allowed: bool,
        source: Option<&VerdictSource>,
        hostname: &str,
        dst_ip: &str,
        epoch: DecisionEpoch,
    ) {
        let Some(cache) = &self.verdict_cache else {
            return;
        };
        if hostname != dst_ip
            && self
                .dns_cache
                .lock()
                .is_ok_and(|c| c.live_names(dst_ip).nth(1).is_some())
        {
            cache.clear_verdict(key);
            return;
        }
        let verdict = replayable_destination_verdict(allowed, source).filter(|v| {
            *v != VERDICT_ALLOW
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
            cache_generation: self.verdict_cache.as_ref().map_or(0, |c| c.generation()),
            decision_generation: self.known_decision_generation(),
        }
    }

    /// Whether an allow decided for `hostname` may be published, given the
    /// generation `known` when its check was sent. Registers when a published
    /// allow for a DNS name stops being valid.
    fn allow_publishable(&self, known: Option<u64>, hostname: &str, dst_ip: &str) -> bool {
        if known.is_none() || self.known_decision_generation() != known {
            return false;
        }
        if hostname == dst_ip {
            return true;
        }
        // A name that is not live in the DNS cache cannot be bounded.
        let Some(remaining) = self.dns_cache.lock().ok().and_then(|cache| {
            cache
                .live_names(dst_ip)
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
            .unwrap_or_else(PoisonError::into_inner);
        *deadline = Some(deadline.map_or(until, |current| current.min(until)));
        true
    }

    /// Whether a cached allow may be used now: policyd's generation is known
    /// and no cached allow for a DNS name has outlived its mapping. Retires
    /// the cache when one has.
    pub(crate) fn cached_allow_usable(&self) -> bool {
        if self.known_decision_generation().is_none() {
            return false;
        }
        // The lock spans the retirement, so an allow registered meanwhile
        // keeps its deadline.
        let mut deadline = self
            .named_allow_deadline
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if deadline.is_some_and(|until| until <= Instant::now()) {
            match self.invalidate_verdict_cache() {
                Ok(()) => *deadline = None,
                Err(error) => {
                    warn!(%error, "cannot retire cached allows for an expired DNS mapping");
                }
            }
            drop(deadline);
            return false;
        }
        drop(deadline);
        true
    }

    /// Adopt a decision generation policyd published. A value other than the
    /// known one retires every cached verdict before releasing callers.
    ///
    /// # Errors
    /// Returns an error when the cache could not be retired; the generation
    /// is then unknown, and no allow is published or replayed.
    pub(crate) fn adopt_decision_generation(&self, generation: u64) -> std::io::Result<()> {
        if self.replace_decision_generation(Some(generation)) == Some(generation) {
            return Ok(());
        }
        self.invalidate_verdict_cache().inspect_err(|_| {
            self.replace_decision_generation(None);
        })?;
        info!("decision generation changed; cached verdicts retired");
        Ok(())
    }

    /// The subscription to policyd's decision generation ended: mark the
    /// generation unknown and retire the cache.
    pub(crate) fn lose_decision_generation(&self) {
        self.replace_decision_generation(None);
        if let Err(error) = self.invalidate_verdict_cache() {
            warn!(%error, "cannot retire cached verdicts after losing the decision generation");
        }
    }

    /// Retire every cached destination verdict for this namespace.
    pub(crate) fn invalidate_verdict_cache(&self) -> std::io::Result<()> {
        if let Some(cache) = &self.verdict_cache {
            debug!(
                netns = cache.netns,
                proxy_uid = cache.proxy_uid,
                "retiring cached destination verdicts"
            );
            cache.invalidate()?;
        }
        Ok(())
    }

    fn retire_network_grants(&self) -> std::io::Result<()> {
        retire_network_grants(
            self.network_revocation.as_deref(),
            self.verdict_cache.as_deref(),
        )
    }

    pub(crate) fn notify_approved_bindings(&self) {
        let save_sync = self.approved_bindings_writer.as_ref().is_none_or(|writer| {
            matches!(
                writer.sender.try_send(()),
                Err(TrySendError::Disconnected(()))
            )
        });
        if save_sync && let Ok(bindings) = self.approved_bindings.lock() {
            let _ = bindings.save();
        }
    }

    fn remember_attribution(&self, session_id: &str, ip: &str, hostname: &str, ttl: u32) {
        if let Err(error) =
            attribution::remember_shared(&self.attribution, session_id, ip, hostname, ttl)
        {
            warn!(session_id, ip, hostname, error = %error, "failed to persist session hostname attribution");
        }
    }

    /// Other live names mapped to `ip` besides `chosen`, most recent first.
    /// They tell the user the chosen name is one of several for a shared IP.
    pub(crate) fn other_names_for_ip(&self, ip: &str, chosen: &str) -> Vec<String> {
        self.dns_cache.lock().map_or_else(
            |_| Vec::new(),
            |cache| {
                cache
                    .live_names(ip)
                    .map(|name| name.host)
                    .filter(|&host| host != chosen)
                    .map(str::to_owned)
                    .collect()
            },
        )
    }

    /// Resolve an IP to the one hostname policy judges a raw flow under.
    ///
    /// `session_id` is the owner's cgroup path, never a value the sandbox
    /// chose. The session's most recent mapping wins while live; otherwise
    /// the in-memory cache, then disk reload, then the raw IP (no PTR
    /// fallback).
    pub(crate) fn resolve_host_for_session(&self, ip: &str, session_id: Option<&str>) -> String {
        if let Some(session_id) = session_id
            && let Ok(attribution) = self.attribution.lock()
            && let Some(host) = attribution.lookup(session_id, ip)
        {
            return host.to_owned();
        }
        let cached = self.dns_cache.lock().ok().and_then(|cache| {
            cache
                .live_names(ip)
                .next()
                .map(agent_sandbox_core::CachedName::from)
        });
        let (host, ttl) = if let Some(name) = cached {
            (name.host, Some(name.remaining_ttl))
        } else {
            let mut names = lookup_dns_names(ip, Some(&self.cache_path)).into_iter();
            let Some(newest) = names.next() else {
                return ip.to_owned();
            };
            // The cache lock spans retirement and insertion so a concurrent
            // decision cannot publish a verdict for the old mapping.
            let Ok(mut cache) = self.dns_cache.lock() else {
                return newest.host;
            };
            if let Err(error) = self.retire_network_grants() {
                warn!(%error, "cannot retire network grants and cached verdicts before retaining disk DNS mapping");
                return newest.host;
            }
            for name in names.rev() {
                cache.remember_ephemeral(ip, &name.host, name.remaining_ttl);
            }
            cache.remember_ephemeral(ip, &newest.host, newest.remaining_ttl);
            (newest.host, Some(newest.remaining_ttl))
        };
        if let (Some(session_id), Some(ttl)) = (session_id, ttl) {
            self.remember_attribution(session_id, ip, &host, ttl);
        }
        host
    }
}

/// Revoke file-only network grants and retire cached destination verdicts
/// together so neither can outlive a changed DNS mapping.
pub fn retire_network_grants(
    revocation: Option<&NetworkPolicyRevocation>,
    verdicts: Option<&MapVerdictCache>,
) -> std::io::Result<()> {
    if let Some(guard) = revocation {
        guard.revoke()?;
    }
    if let Some(verdicts) = verdicts {
        verdicts.invalidate()?;
    }
    Ok(())
}

fn flow_key(meta: packet::PacketMeta) -> Option<NetworkFlowKey> {
    NetworkFlowKey::try_new(
        meta.protocol,
        meta.src_ip,
        meta.src_port,
        meta.dst_ip,
        meta.dst_port,
    )
    .ok()
}

/// Remember a registered flow on the verdict fast path, pruning expired
/// entries so the cache stays bounded. Returns `false` if full or unavailable.
fn remember_approved_flow(state: &NfqState, key: NetworkFlowKey, owner: SocketIdentity) -> bool {
    let Ok(mut flows) = state.approved_flows.lock() else {
        return false;
    };
    flows.retain(|_, approved| approved.is_live());
    if flows.len() >= MAX_APPROVED_FLOWS {
        return false;
    }
    flows.insert(key, ApprovedFlow {
        owner,
        inserted: Instant::now(),
    });
    true
}

fn register_proxy_flow(
    state: &NfqState,
    meta: packet::PacketMeta,
    owner: Option<OwnerSnapshot>,
    policy_client: &mut PersistentRpcClient,
    timeout: Duration,
    runtime: &tokio::runtime::Handle,
) -> Verdict {
    let Some(owner) = owner else {
        warn!(src = %meta.src_ip, port = meta.src_port, protocol = meta.protocol.as_str(), "proxy flow has no unique socket owner");
        return Verdict::Drop;
    };
    let scope =
        with_owner_cgroup_path(owner.identity(), |path| path.to_string_lossy().into_owned());
    let dst_ip_buf = agent_sandbox_core::StackBuf::<46>::try_fmt(format_args!("{}", meta.dst_ip));
    let owned_ip;
    let dst_ip = if let Some(buf) = &dst_ip_buf
        && let Ok(s) = buf.as_str()
    {
        s
    } else {
        owned_ip = meta.dst_ip.to_string();
        owned_ip.as_str()
    };
    let hostname = state.resolve_host_for_session(dst_ip, scope.as_deref());
    let Ok(policy_host) = NormalizedPolicyHost::parse(&hostname) else {
        warn!(host = %hostname, "dropping proxy flow with invalid policy host");
        return Verdict::Drop;
    };
    let Some(flow) = flow_key(meta) else {
        warn!(src = %meta.src_ip, src_port = meta.src_port, dst = %meta.dst_ip, dst_port = meta.dst_port, "proxy flow has an invalid typed tuple");
        return Verdict::Drop;
    };
    let registration = FlowRegistration::new(
        flow,
        owner.identity(),
        policy_host,
        FlowContext::new(SandboxPaths::default(), None),
    );
    match runtime.block_on(policy::register_network_flow(
        policy_client,
        registration,
        Some(owner.fd_number()),
        timeout,
    )) {
        // A registration joins the bounded fast path, whose entry is what
        // routes its packets to the proxy; a flow that cannot be marked must
        // not be accepted unrouted.
        Ok(true) if remember_approved_flow(state, flow, owner.identity()) => {
            debug!(protocol = meta.protocol.as_str(), src = %meta.src_ip, src_port = meta.src_port, dst = %meta.dst_ip, dst_port = meta.dst_port, "registered proxy flow");
            Verdict::Accept
        }
        Ok(true) => {
            warn!("dropping proxy flow because the approval cache is full");
            Verdict::Drop
        }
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

/// Core packet handling logic: parses IP/TCP/UDP metadata, updates DNS cache
/// from forwarder replies, registers proxy-owned flows, or runs the transport
/// policy check, then sets the packet mark and verdict on `message`.
///
/// Rejected packets gain [`policy::REJECT_MARK`]: the repeat verdict re-runs
/// the queueing chain, whose first rules reject marked packets, so only this
/// packet fails fast. Accepted packets of registered flows gain `PROXY_MARK`
/// so reinjection routes them locally to the proxy; an accept verdict continues
/// at the next hook, so its mark only takes effect at later hooks (NAT,
/// routing). Everything else keeps its arrival mark.
pub fn handle_packet(
    state: &NfqState,
    policy_client: &mut PersistentRpcClient,
    timeout: Duration,
    message: &mut Message,
    runtime: &tokio::runtime::Handle,
) {
    let payload = message.get_payload();
    let Some(meta) = packet::parse_ipv4(payload).or_else(|| packet::parse_ipv6(payload)) else {
        warn!("dropping unparseable queued packet");
        message.set_verdict(Verdict::Drop);
        return;
    };
    let verdict = 'verdict: {
        // UDP DNS responses from the configured forwarder only: a forged UDP/53
        // response from another source must not poison the IP->hostname cache.
        if meta.protocol == packet::TransportProtocol::Udp
            && meta.src_port == 53
            && meta.src_ip == state.dns_server_ip
            && let Some(udp_data) = packet::udp_payload(payload, &meta)
        {
            let mut mapping_count = 0usize;
            for_each_mapping_in_response(udp_data, |_, _, _| mapping_count += 1);
            if mapping_count > 0 {
                // The cache lock spans retirement and insertion so a concurrent
                // decision cannot publish a verdict for the old mapping.
                let Ok(mut cache) = state.dns_cache.lock() else {
                    warn!("DNS cache lock poisoned; dropping DNS reply");
                    break 'verdict Verdict::Drop;
                };
                if let Err(error) = state.retire_network_grants() {
                    warn!(%error, "cannot retire network grants and cached verdicts before DNS reply");
                    break 'verdict Verdict::Drop;
                }
                for_each_mapping_in_response(udp_data, |ip, hostname, ttl| {
                    cache.remember_ephemeral_ip(ip, hostname, ttl.min(DEFAULT_MAX_TTL));
                });
                debug!(count = mapping_count, "cached DNS response mappings");
            }
            break 'verdict Verdict::Accept;
        }
        if policy::is_bypass_traffic(meta.dst_ip, meta.dst_port, state.dns_server_ip) {
            debug!(ip = %meta.dst_ip, port = meta.dst_port, "bypass policy");
            break 'verdict Verdict::Accept;
        }
        let boundary = meta.is_policy_boundary();
        debug!(
            protocol = meta.protocol.as_str(),
            src = %meta.src_ip,
            src_port = meta.src_port,
            dst = %meta.dst_ip,
            dst_port = meta.dst_port,
            policy_boundary = boundary,
            "inspected policy packet"
        );
        if !boundary {
            break 'verdict Verdict::Accept;
        }
        let source_owner = match state.resolve_owner(meta) {
            OwnerResolution::Unique(owner) => Some(owner),
            OwnerResolution::Missing => None,
            OwnerResolution::Ambiguous => {
                warn!(src = %meta.src_ip, port = meta.src_port, "rejecting ambiguous socket ownership");
                break 'verdict policy::REJECT_VERDICT;
            }
        };
        let owner_identity = source_owner.map(OwnerSnapshot::identity);
        // Proxy-owned flows are decoded by the transparent proxy and checked
        // per HTTP request. Already approved flows skip the QUIC sniff
        // (covering the opening burst before conntrack confirms); non-QUIC UDP
        // on the intercept port falls through to the direct transport check.
        let proxy_owned = matches!(
            state.ownership.flow_owner(
                meta.protocol,
                policy::policy_destination(meta.dst_ip),
                meta.dst_port,
            ),
            FlowOwner::ProxyBackend
        );
        if proxy_owned {
            if owner_identity.is_some_and(|owner| {
                flow_key(meta).is_some_and(|flow| {
                    state.approved_flows.lock().is_ok_and(|flows| {
                        flows
                            .get(&flow)
                            .is_some_and(|a| a.owner == owner && a.is_live())
                    })
                })
            }) {
                break 'verdict Verdict::Accept;
            }
            if meta.protocol != packet::TransportProtocol::Udp
                || packet::udp_payload(payload, &meta).is_some_and(is_quic_initial)
            {
                break 'verdict register_proxy_flow(
                    state,
                    meta,
                    source_owner,
                    policy_client,
                    timeout,
                    runtime,
                );
            }
        }
        if policy::transport_check(state, meta, source_owner, policy_client, timeout, runtime) {
            Verdict::Accept
        } else {
            policy::REJECT_VERDICT
        }
    };
    let mark = if verdict == policy::REJECT_VERDICT {
        Some(policy::REJECT_MARK)
    } else if verdict == Verdict::Accept {
        flow_key(meta)
            .filter(|flow| {
                state
                    .approved_flows
                    .lock()
                    .is_ok_and(|flows| flows.get(flow).is_some_and(ApprovedFlow::is_live))
            })
            .map(|_| PROXY_MARK)
    } else {
        None
    };
    if let Some(mark) = mark {
        message.set_nfmark(mark);
    }
    message.set_verdict(verdict);
}
