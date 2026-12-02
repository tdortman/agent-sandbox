//! Persistent policy RPCs, sequential within each NFQUEUE worker. Failed
//! requests are never replayed.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use agent_sandbox_core::{
    FlowRegistration, PersistentRpcClient, RequestContext, RpcReply, RpcRequest, VerdictSource,
    attach_check_aliases, daemon_context,
    hosts::sanitize_aliases,
    log_pace::{LogPace, STATS_LOG_INTERVAL},
    verdict_map::VERDICT_DENY,
};
use nfq_updated::Verdict;
use tracing::{info, warn};

use crate::{
    flow::NfqState,
    packet,
    packet::TransportProtocol,
    verdict_cache::{VerdictCache, VerdictCacheHandle, dest_key},
};

/// Inputs for a single policy check, grouped to keep the call signature small.
pub struct CheckDestinationArgs<'a> {
    pub hostname: &'a str,
    pub dst_ip: &'a str,
    pub dst_port: u16,
    pub protocol: TransportProtocol,
    pub src_pid: Option<u32>,
    pub aliases: &'a [String],
    /// Whether policyd may raise an approval prompt for this flow. A flow
    /// whose socket owner could not be found has no process and no session
    /// behind it, so nobody could answer a prompt: rules alone decide it.
    pub may_prompt: bool,
}

/// Outcome of one policyd transport decision, keeping the source so the
/// verdict cache can tell replayable static verdicts from consumable
/// approvals.
pub struct DestinationVerdict {
    /// Whether policyd allowed the destination.
    pub allowed: bool,
    /// Source reported by policyd, or `None` when the denial is a local
    /// fail-closed (malformed reply) rather than a policyd decision.
    pub source: Option<VerdictSource>,
}

impl DestinationVerdict {
    /// Allowed verdict with the given source.
    #[must_use]
    pub const fn allowed(source: VerdictSource) -> Self {
        Self {
            allowed: true,
            source: Some(source),
        }
    }

    /// Denied verdict with the given source.
    #[must_use]
    pub const fn denied(source: VerdictSource) -> Self {
        Self {
            allowed: false,
            source: Some(source),
        }
    }

    /// Local fail-closed deny: never published, as it records a transient
    /// error rather than a decision.
    #[must_use]
    pub const fn fail_closed() -> Self {
        Self {
            allowed: false,
            source: None,
        }
    }
}

/// Check whether a destination is allowed by policy.
///
/// `hostname` should be pre-resolved by the caller (DNS cache or PTR).
/// Blocks until policyd responds (which may wait for user approval).
pub async fn check_destination(
    client: &mut PersistentRpcClient,
    args: CheckDestinationArgs<'_>,
    timeout: Duration,
) -> DestinationVerdict {
    let ctx = daemon_context(args.src_pid);
    let scheme = args.protocol.as_str();
    let hostname = args.hostname.to_string();
    let dst_port = args.dst_port;
    // The prompt URL names the destination address; the policy host chosen
    // from DNS travels in `host`, so the prompt can show both.
    let url = args.dst_ip.parse::<IpAddr>().map_or_else(
        |_| format!("{scheme}://{}:{dst_port}", args.dst_ip),
        |ip| format!("{scheme}://{}", SocketAddr::new(ip, dst_port)),
    );

    let req = RpcRequest::Check {
        host: Some(hostname.clone()),
        connect_host: Some(args.dst_ip.to_string()),
        port: Some(args.dst_port),
        scheme: scheme.to_string(),
        url: attach_check_aliases(Some(url), args.aliases),
        ctx: RequestContext::from(&ctx),
        may_prompt: args.may_prompt,
    };

    let result = client.request(req, timeout).await;
    let Ok(resp) = result.inspect_err(|error| {
        warn!(
            host = %hostname,
            port = dst_port,
            %error,
            "destination check failed; failing closed"
        );
    }) else {
        return DestinationVerdict::fail_closed();
    };

    if let RpcReply::Check(check) = resp {
        if check.verdict.allowed {
            DestinationVerdict::allowed(check.verdict.source)
        } else {
            DestinationVerdict::denied(check.verdict.source)
        }
    } else {
        client.invalidate();
        DestinationVerdict::fail_closed()
    }
}

/// Register one owner-identified flow with policyd before proxy forwarding.
///
/// Asks policyd to validate the typed owner snapshot and stores the flow for
/// the transparent proxy to claim later. Any malformed reply is an RPC failure
/// and must be treated as a failed registration by callers.
pub async fn register_network_flow(
    client: &mut PersistentRpcClient,
    registration: FlowRegistration,
    owner_fd_hint: Option<u32>,
    timeout: Duration,
) -> std::io::Result<bool> {
    let response = client
        .request(
            RpcRequest::RegisterNetworkFlow {
                registration,
                owner_fd_hint,
            },
            timeout,
        )
        .await
        .map_err(|error| std::io::Error::other(error.to_string()))?;

    match response {
        RpcReply::Simple(reply) => Ok(reply.ok),

        RpcReply::Error(error) => {
            client.invalidate();
            Err(std::io::Error::other(error.error))
        }

        _ => {
            client.invalidate();
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "policyd returned an unexpected reply for RegisterNetworkFlow",
            ))
        }
    }
}

/// Whether a packet to the given destination should bypass policy checks
/// entirely.
pub fn is_bypass_traffic(dst_ip: IpAddr, dst_port: u16, dns_server_ip: IpAddr) -> bool {
    // DNS forwarder traffic on port 53 only
    dst_ip == dns_server_ip && dst_port == 53
}

/// The destination policy judges. The loopback bridge readdresses host-bound
/// localhost flows to the handoff addresses `127.0.0.2` and `::2` (see
/// `loopback/redirect.bpf.c`); policy sees the localhost the client dialled.
#[must_use]
pub const fn policy_destination(dst_ip: IpAddr) -> IpAddr {
    const HANDOFF_V4: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
    const HANDOFF_V6: Ipv6Addr = Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 2);

    match dst_ip {
        IpAddr::V4(HANDOFF_V4) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(HANDOFF_V6) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        other => other,
    }
}

/// Verdict that fails one packet fast: the kernel re-runs the queueing chain,
/// and its first rules reject packets carrying [`REJECT_MARK`] (TCP reset, or
/// ICMP unreachable for UDP). The caller sets the mark on the same verdict, so
/// the rejection applies to this packet only and no state is shared with other
/// flows.
pub const REJECT_VERDICT: Verdict = Verdict::Repeat;

/// Packet mark the nftables reject rules match. Must equal `rejectMark` in
/// `nix/modules/nixos/agent-sandbox/network.nix`.
pub const REJECT_MARK: u32 = 51821;

pub struct AllowedDestination {
    pub(crate) hostname: String,
    pub(crate) dst_ip: String,
}

/// Result of a transport policy check for one packet.
pub enum TransportCheck {
    Rejected(Verdict),
    Allowed(AllowedDestination),
}

/// Destination check counters. Relaxed atomics: every destination check
/// bumps them and logs them from that same path.
struct Stats {
    checks: AtomicU64,
    cached_allows: AtomicU64,
    cached_denies: AtomicU64,
    policyd_checks: AtomicU64,
    pace: LogPace,
}

static STATS: Stats = Stats {
    checks: AtomicU64::new(0),
    cached_allows: AtomicU64::new(0),
    cached_denies: AtomicU64::new(0),
    policyd_checks: AtomicU64::new(0),
    pace: LogPace::every(STATS_LOG_INTERVAL),
};

impl Stats {
    /// Count one destination check answered from `answer`.
    fn count(&self, answer: &AtomicU64) {
        self.checks.fetch_add(1, Ordering::Relaxed);
        answer.fetch_add(1, Ordering::Relaxed);

        if self.pace.due() {
            info!(
                checks = self.checks.load(Ordering::Relaxed),
                cached_allows = self.cached_allows.load(Ordering::Relaxed),
                cached_denies = self.cached_denies.load(Ordering::Relaxed),
                policyd_checks = self.policyd_checks.load(Ordering::Relaxed),
                "destination checks",
            );
        }
    }
}

/// Run the destination policy check for one packet and apply its side
/// effects.
///
/// Approved destinations are recorded in the on-disk bindings cache so later
/// packets resolve faster. When the verdict cache holds a current entry for
/// this destination as reached from the owner's cgroup (`cgroup_id`), its
/// verdict is reused without consulting policyd; a miss behaves exactly as
/// without the cache. A flow whose owner cgroup is unknown never reads or
/// writes the cache.
pub fn transport_check<V: VerdictCache>(
    state: &NfqState<V>,
    meta: packet::PacketMeta,
    src_pid: Option<u32>,
    scope: Option<&str>,
    cgroup_id: Option<u64>,
    check: &mut impl FnMut(CheckDestinationArgs<'_>) -> DestinationVerdict,
) -> TransportCheck {
    let epoch = state.decision_epoch();
    let dst_ip = policy_destination(meta.dst_ip).to_string();
    // A flow whose owner cgroup is unknown has no key: a verdict not tied to
    // one sandbox could answer another.
    let key = match &state.verdict_cache {
        VerdictCacheHandle::Enabled { netns, .. } => {
            cgroup_id.map(|cgroup_id| dest_key(*netns, cgroup_id, meta))
        }
        _ => None,
    };

    let cached = key.as_ref().and_then(|key| match &state.verdict_cache {
        VerdictCacheHandle::Enabled { cache, .. } => cache.cached_verdict(key),
        _ => None,
    });

    // An allow is replayed only while policyd's generation is known.
    if let Some(cached) =
        cached.filter(|cached| *cached == VERDICT_DENY || state.cached_allow_usable())
    {
        if cached == VERDICT_DENY {
            STATS.count(&STATS.cached_denies);
            info!(
                protocol = meta.protocol.as_str(),
                dst = %dst_ip,
                port = meta.dst_port,
                "reject (policy cache)"
            );

            // Same fail-fast verdict the RPC path produces below.
            return TransportCheck::Rejected(REJECT_VERDICT);
        }

        STATS.count(&STATS.cached_allows);
        info!(
            protocol = meta.protocol.as_str(),
            dst = %dst_ip,
            port = meta.dst_port,
            "accept (policy cache)"
        );
        return TransportCheck::Allowed(AllowedDestination {
            hostname: dst_ip.clone(),
            dst_ip,
        });
    }

    let hostname = state.resolve_host_for_session(&dst_ip, scope);

    // Names this IP is also known by: the host chosen above is a best guess
    // on a shared IP, and the prompt says so.
    let mut aliases = state.other_names_for_ip(&dst_ip, &hostname);

    if let Ok(bindings) = state.approved_bindings.lock() {
        for alias in bindings.aliases(&dst_ip) {
            if alias != hostname && !aliases.contains(&alias) {
                aliases.push(alias);
            }
        }
    }

    // Only plain hostnames, at most a handful: the prompt shows these.
    let aliases = sanitize_aliases(aliases);

    STATS.count(&STATS.policyd_checks);
    let result = check(CheckDestinationArgs {
        hostname: &hostname,
        dst_ip: &dst_ip,
        dst_port: meta.dst_port,
        protocol: meta.protocol,
        src_pid,
        may_prompt: src_pid.is_some(),
        aliases: &aliases,
    });

    let (allowed, source) = (result.allowed, result.source);

    if let Some(key) = &key {
        state.publish_transport_verdict(key, allowed, source.as_ref(), &hostname, &dst_ip, epoch);
    }

    if !allowed {
        info!(
            protocol = meta.protocol.as_str(),
            host = %hostname,
            dst = %dst_ip,
            port = meta.dst_port,
            "reject (policy)"
        );

        // The client fails fast instead of hanging, without touching any
        // other flow to the same destination.
        return TransportCheck::Rejected(REJECT_VERDICT);
    }

    if let Ok(mut bindings) = state.approved_bindings.lock() {
        bindings.record(&hostname, &dst_ip);
    }

    state.notify_approved_bindings();
    TransportCheck::Allowed(AllowedDestination { hostname, dst_ip })
}

#[cfg(test)]
mod tests {
    use std::{
        cell::Cell,
        collections::HashMap,
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        sync::Arc,
    };

    use agent_sandbox_core::{
        ApprovalScope, RpcReply, VerdictSource,
        verdict_map::{DestKey, VERDICT_ALLOW, VERDICT_DENY},
    };

    use super::*;
    use crate::{
        decision_generation::fake_policyd::FakePolicyd,
        flow::{
            PacketOutcome, handle_packet_payload_with_registration,
            tests::{DNS_IP, build_udp_data_packet, policy_allow, policy_deny, state_for_tests},
        },
        verdict_cache::{VerdictCache, VerdictCacheHandle, dest_key},
    };

    /// Network namespace cookie the injected cache is keyed by. The value is
    /// arbitrary: the fake cache never reaches a kernel map.
    const TEST_NETNS: u64 = 4242;

    /// Cgroup id of the sandbox the test flows belong to. The value is
    /// arbitrary: the fake cache never reads a cgroup filesystem.
    const TEST_CGROUP: u64 = 77;

    /// Cgroup id of a second sandbox sharing the same namespace.
    const OTHER_CGROUP: u64 = 78;

    /// Key the fake cache replays: namespace cookie, cgroup, protocol,
    /// address, port.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    struct FakeKey {
        netns_cookie: u64,
        cgroup_id: u64,
        proto: u8,
        ip: [u8; 16],
        port: u16,
    }

    /// Cached verdict and the generation it was published under.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct FakeEntry {
        verdict: u8,
        generation: u32,
    }

    /// In-memory [`VerdictCache`] for decision-contract tests: no kernel maps.
    #[derive(Debug)]
    struct FakeVerdictCache {
        generation: std::sync::Mutex<u32>,
        entries: std::sync::Mutex<HashMap<FakeKey, FakeEntry>>,
    }

    impl FakeVerdictCache {
        fn with_generation(generation: u32) -> Self {
            Self {
                generation: std::sync::Mutex::new(generation),
                entries: std::sync::Mutex::new(HashMap::new()),
            }
        }

        fn fake_key(key: &DestKey) -> FakeKey {
            FakeKey {
                netns_cookie: key.netns_cookie,
                cgroup_id: key.cgroup_id,
                proto: key.proto,
                ip: key.ip,
                port: key.port(),
            }
        }

        fn insert(&self, key: &DestKey, verdict: u8, generation: u32) {
            self.entries.lock().expect("lock fake entries").insert(
                Self::fake_key(key),
                FakeEntry {
                    verdict,
                    generation,
                },
            );
        }

        fn get(&self, key: &DestKey) -> Option<FakeEntry> {
            self.entries
                .lock()
                .expect("lock fake entries")
                .get(&Self::fake_key(key))
                .copied()
        }
    }

    impl VerdictCache for FakeVerdictCache {
        fn cached_verdict(&self, key: &DestKey) -> Option<u8> {
            let generation = *self.generation.lock().expect("lock fake generation");
            self.get(key)
                .filter(|entry| entry.generation == generation)
                .map(|entry| entry.verdict)
        }

        fn generation(&self) -> u32 {
            *self.generation.lock().expect("lock fake generation")
        }

        fn publish_verdict(&self, key: &DestKey, verdict: u8, generation: u32) {
            let current = self.generation.lock().expect("lock fake generation");
            if *current == generation {
                self.insert(key, verdict, generation);
            }
            drop(current);
        }

        fn clear_verdict(&self, key: &DestKey) {
            self.entries
                .lock()
                .expect("lock fake entries")
                .remove(&Self::fake_key(key));
        }

        fn invalidate(&self) -> std::io::Result<()> {
            let mut generation = self.generation.lock().expect("lock fake generation");
            *generation = generation.wrapping_add(1);
            drop(generation);
            Ok(())
        }
    }

    fn tcp_meta(dst_ip: IpAddr, dst_port: u16) -> packet::PacketMeta {
        packet::PacketMeta {
            src_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            dst_ip,
            src_port: 54321,
            dst_port,
            protocol: packet::TransportProtocol::Tcp,
            tcp_syn: true,
            transport_offset: 20,
        }
    }

    fn example_meta() -> packet::PacketMeta {
        tcp_meta(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443)
    }

    fn state_with_cache(cache: Arc<FakeVerdictCache>) -> NfqState<FakeVerdictCache> {
        let state = state_for_tests().with_verdict_cache(VerdictCacheHandle::Enabled {
            cache,
            netns: TEST_NETNS,
            proxy_uid: 0,
        });
        // Resolve the test destination to itself so allow-publishability never
        // depends on the machine's on-disk DNS cache.
        state
            .dns_cache
            .lock()
            .expect("lock dns cache")
            .remember_ephemeral("93.184.216.34", "93.184.216.34", 300);
        // Policyd's decision generation is known unless a test says otherwise.
        state.decision_generation.replace(Some(1));
        state
    }

    #[test]
    fn verdict_cache_hit_skips_policyd_rpc() {
        let cache = Arc::new(FakeVerdictCache::with_generation(1));
        let state = state_with_cache(Arc::clone(&cache));
        let meta = example_meta();
        cache.insert(&dest_key(TEST_NETNS, TEST_CGROUP, meta), VERDICT_ALLOW, 1);

        let calls = Cell::new(0_u32);
        let mut check = |_: CheckDestinationArgs<'_>| {
            calls.set(calls.get() + 1);
            policy_allow()
        };

        let outcome = transport_check(&state, meta, None, None, Some(TEST_CGROUP), &mut check);
        assert!(
            matches!(outcome, TransportCheck::Allowed(_)),
            "cache hit must return the cached allow"
        );
        assert_eq!(calls.get(), 0, "cache hit must skip the policyd RPC");
    }

    #[test]
    fn verdict_cache_miss_calls_policyd_and_publishes_literal_allow() {
        let cache = Arc::new(FakeVerdictCache::with_generation(1));
        let state = state_with_cache(Arc::clone(&cache));
        let meta = example_meta();

        let calls = Cell::new(0_u32);
        let mut check = |_: CheckDestinationArgs<'_>| {
            calls.set(calls.get() + 1);
            policy_allow()
        };

        let outcome = transport_check(&state, meta, None, None, Some(TEST_CGROUP), &mut check);
        assert!(
            matches!(outcome, TransportCheck::Allowed(_)),
            "cache miss must return the policyd verdict"
        );
        assert_eq!(calls.get(), 1, "cache miss must consult policyd");
        assert_eq!(
            cache.get(&dest_key(TEST_NETNS, TEST_CGROUP, meta)),
            Some(FakeEntry {
                verdict: VERDICT_ALLOW,
                generation: 1
            }),
            "IP-literal static allow must be published under the current generation"
        );
    }

    #[test]
    fn verdict_decided_across_an_invalidation_is_not_published() {
        let cache = Arc::new(FakeVerdictCache::with_generation(1));
        let state = state_with_cache(Arc::clone(&cache));
        let meta = example_meta();

        // A DNS update invalidates the cache while this handler waits on
        // policyd.
        let mut check = |_: CheckDestinationArgs<'_>| {
            cache.invalidate().expect("invalidate fake cache");
            policy_allow()
        };

        let outcome = transport_check(&state, meta, None, None, Some(TEST_CGROUP), &mut check);
        assert!(
            matches!(outcome, TransportCheck::Allowed(_)),
            "the packet still gets the verdict policyd returned"
        );
        assert_eq!(
            cache.get(&dest_key(TEST_NETNS, TEST_CGROUP, meta)),
            None,
            "a decision that began before the invalidation must not be published"
        );
    }

    #[test]
    fn verdict_cache_generation_mismatch_is_miss() {
        let cache = Arc::new(FakeVerdictCache::with_generation(2));
        let state = state_with_cache(Arc::clone(&cache));
        let meta = example_meta();
        cache.insert(&dest_key(TEST_NETNS, TEST_CGROUP, meta), VERDICT_ALLOW, 1);

        let calls = Cell::new(0_u32);
        let mut check = |_: CheckDestinationArgs<'_>| {
            calls.set(calls.get() + 1);
            policy_deny()
        };

        let outcome = transport_check(&state, meta, None, None, Some(TEST_CGROUP), &mut check);
        assert!(
            matches!(outcome, TransportCheck::Rejected(_)),
            "stale entry must not shadow the fresh policyd verdict"
        );
        assert_eq!(calls.get(), 1, "stale entry must consult policyd");
        assert_eq!(
            cache.get(&dest_key(TEST_NETNS, TEST_CGROUP, meta)),
            Some(FakeEntry {
                verdict: VERDICT_DENY,
                generation: 2
            }),
            "fresh denial must replace the stale entry under the new generation"
        );
    }

    #[test]
    fn verdict_cache_deny_hit_rejects_without_rpc() {
        let cache = Arc::new(FakeVerdictCache::with_generation(1));
        let state = state_with_cache(Arc::clone(&cache));

        let meta = example_meta();
        cache.insert(&dest_key(TEST_NETNS, TEST_CGROUP, meta), VERDICT_DENY, 1);

        let calls = Cell::new(0_u32);
        let mut check = |_: CheckDestinationArgs<'_>| {
            calls.set(calls.get() + 1);
            policy_allow()
        };

        let outcome = transport_check(&state, meta, None, None, Some(TEST_CGROUP), &mut check);
        assert!(
            matches!(outcome, TransportCheck::Rejected(Verdict::Repeat)),
            "deny hit must produce the reject verdict"
        );
        assert_eq!(calls.get(), 0, "deny hit must skip the policyd RPC");
    }

    #[test]
    fn verdict_cache_once_allow_is_not_published() {
        let cache = Arc::new(FakeVerdictCache::with_generation(1));
        let state = state_with_cache(Arc::clone(&cache));
        let meta = example_meta();

        let mut check = |_: CheckDestinationArgs<'_>| {
            DestinationVerdict::allowed(VerdictSource::Scope(ApprovalScope::Once))
        };

        let outcome = transport_check(&state, meta, None, None, Some(TEST_CGROUP), &mut check);
        assert!(
            matches!(outcome, TransportCheck::Allowed(_)),
            "one-time approval must still allow this flow"
        );
        assert_eq!(
            cache.get(&dest_key(TEST_NETNS, TEST_CGROUP, meta)),
            None,
            "consumable approval must never become a replayable entry"
        );
    }

    #[test]
    fn verdict_cache_fresh_approval_clears_stale_deny() {
        let cache = Arc::new(FakeVerdictCache::with_generation(2));
        let state = state_with_cache(Arc::clone(&cache));
        let meta = example_meta();
        cache.insert(&dest_key(TEST_NETNS, TEST_CGROUP, meta), VERDICT_DENY, 1);

        let calls = Cell::new(0_u32);
        let mut check = |_: CheckDestinationArgs<'_>| {
            calls.set(calls.get() + 1);
            DestinationVerdict::allowed(VerdictSource::Scope(ApprovalScope::Session))
        };

        let outcome = transport_check(&state, meta, None, None, Some(TEST_CGROUP), &mut check);
        assert!(
            matches!(outcome, TransportCheck::Allowed(_)),
            "fresh approval must allow this flow"
        );
        assert_eq!(calls.get(), 1, "stale entry must consult policyd");
        assert_eq!(
            cache.get(&dest_key(TEST_NETNS, TEST_CGROUP, meta)),
            None,
            "unpublishable approval must erase the stale deny it supersedes"
        );
    }

    #[test]
    fn verdict_cache_rpc_error_leaves_cache_untouched() {
        let cache = Arc::new(FakeVerdictCache::with_generation(1));
        let state = state_with_cache(Arc::clone(&cache));
        let meta = example_meta();
        cache.insert(&dest_key(TEST_NETNS, TEST_CGROUP, meta), VERDICT_DENY, 0);

        let mut check = |_: CheckDestinationArgs<'_>| DestinationVerdict::fail_closed();

        let outcome = transport_check(&state, meta, None, None, Some(TEST_CGROUP), &mut check);
        assert!(
            matches!(outcome, TransportCheck::Rejected(_)),
            "RPC error must fail closed"
        );
        assert_eq!(
            cache.get(&dest_key(TEST_NETNS, TEST_CGROUP, meta)),
            Some(FakeEntry {
                verdict: VERDICT_DENY,
                generation: 0
            }),
            "transient error must neither publish nor clear"
        );
    }

    #[test]
    fn verdict_published_for_one_cgroup_is_not_served_to_another() {
        let cache = Arc::new(FakeVerdictCache::with_generation(1));
        let state = state_with_cache(Arc::clone(&cache));

        let meta = example_meta();
        cache.insert(&dest_key(TEST_NETNS, TEST_CGROUP, meta), VERDICT_ALLOW, 1);

        let calls = Cell::new(0_u32);
        let mut check = |_: CheckDestinationArgs<'_>| {
            calls.set(calls.get() + 1);
            policy_deny()
        };

        let first = transport_check(&state, meta, None, None, Some(TEST_CGROUP), &mut check);
        assert!(matches!(first, TransportCheck::Allowed(_)));
        assert_eq!(calls.get(), 0, "the deciding sandbox is served from cache");

        let other = transport_check(&state, meta, None, None, Some(OTHER_CGROUP), &mut check);
        assert!(
            matches!(other, TransportCheck::Rejected(_)),
            "another sandbox must get its own policy answer, not the cached allow"
        );
        assert_eq!(calls.get(), 1, "another sandbox consults policyd");
        assert_eq!(
            cache.get(&dest_key(TEST_NETNS, TEST_CGROUP, meta)),
            Some(FakeEntry {
                verdict: VERDICT_ALLOW,
                generation: 1
            }),
            "another sandbox's decision must not touch the first sandbox's entry"
        );
    }

    #[test]
    fn cached_deny_for_one_cgroup_does_not_reject_another() {
        let cache = Arc::new(FakeVerdictCache::with_generation(1));
        let state = state_with_cache(Arc::clone(&cache));
        let meta = example_meta();
        cache.insert(&dest_key(TEST_NETNS, TEST_CGROUP, meta), VERDICT_DENY, 1);

        let calls = Cell::new(0_u32);
        let mut check = |_: CheckDestinationArgs<'_>| {
            calls.set(calls.get() + 1);
            policy_allow()
        };

        let outcome = transport_check(&state, meta, None, None, Some(OTHER_CGROUP), &mut check);
        assert!(matches!(outcome, TransportCheck::Allowed(_)));
        assert_eq!(
            calls.get(),
            1,
            "another sandbox's deny must not be replayed"
        );
    }

    #[test]
    fn flow_without_owner_cgroup_neither_reads_nor_publishes() {
        let cache = Arc::new(FakeVerdictCache::with_generation(1));
        let state = state_with_cache(Arc::clone(&cache));
        let meta = example_meta();
        cache.insert(&dest_key(TEST_NETNS, TEST_CGROUP, meta), VERDICT_ALLOW, 1);

        let calls = Cell::new(0_u32);
        let mut check = |_: CheckDestinationArgs<'_>| {
            calls.set(calls.get() + 1);
            policy_allow()
        };

        let outcome = transport_check(&state, meta, None, None, None, &mut check);
        assert!(matches!(outcome, TransportCheck::Allowed(_)));
        assert_eq!(
            calls.get(),
            1,
            "an unknown owner is never served from cache"
        );

        let other_meta = tcp_meta(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35)), 443);
        transport_check(&state, other_meta, None, None, None, &mut check);
        assert_eq!(
            cache.entries.lock().expect("lock fake entries").len(),
            1,
            "an unknown owner never publishes: only the seeded entry remains"
        );
    }

    /// What the packet path answered for one flow, and how often policyd was
    /// asked.
    struct Flows<'a> {
        state: &'a NfqState<FakeVerdictCache>,
        asked: Cell<u32>,
    }

    impl<'a> Flows<'a> {
        const fn new(state: &'a NfqState<FakeVerdictCache>) -> Self {
            Self {
                state,
                asked: Cell::new(0),
            }
        }

        /// One flow to the test destination that policyd answers with `answer`.
        fn flow(&self, answer: fn() -> DestinationVerdict) -> bool {
            let mut check = |_: CheckDestinationArgs<'_>| {
                self.asked.set(self.asked.get() + 1);
                answer()
            };

            matches!(
                transport_check(
                    self.state,
                    example_meta(),
                    None,
                    None,
                    Some(TEST_CGROUP),
                    &mut check
                ),
                TransportCheck::Allowed(_)
            )
        }
    }

    fn name_the_destination(state: &NfqState<FakeVerdictCache>, ttl: u32) {
        state
            .dns_cache
            .lock()
            .expect("lock dns cache")
            .remember_ephemeral("93.184.216.34", "api.example", ttl);
    }

    async fn until(condition: impl Fn() -> bool) {
        for _ in 0..500 {
            if condition() {
                return;
            }

            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        panic!("condition not reached");
    }

    /// A state that follows a fake policyd, with its verdict cache.
    struct Following {
        state: Arc<NfqState<FakeVerdictCache>>,
        cache: Arc<FakeVerdictCache>,
        policyd: FakePolicyd,
    }

    /// A state for the named destination that follows a fake policyd, whose
    /// generation is unknown until the test publishes one.
    fn following_state(name: &str) -> Following {
        let cache = Arc::new(FakeVerdictCache::with_generation(1));
        let state = state_with_cache(Arc::clone(&cache));
        state.decision_generation.replace(None);
        name_the_destination(&state, 300);
        let policyd = FakePolicyd::start(name);
        let state = Arc::new(state);
        let followed = Arc::clone(&state);
        let socket = policyd.path().to_path_buf();
        tokio::spawn(async move { crate::decision_generation::follow(followed, socket).await });
        Following {
            state,
            cache,
            policyd,
        }
    }

    /// The verdict a flow would be served from the cache.
    fn published(cache: &FakeVerdictCache) -> Option<u8> {
        cache.cached_verdict(&dest_key(TEST_NETNS, TEST_CGROUP, example_meta()))
    }

    #[tokio::test]
    async fn named_policy_allow_is_checked_once_and_replayed() {
        let Following {
            state,
            cache,
            policyd,
        } = following_state("replay");
        policyd.publish(1);
        until(|| state.decision_generation.known() == Some(1)).await;

        let flows = Flows::new(&state);
        assert!(flows.flow(policy_allow));
        assert!(flows.flow(policy_allow));
        assert_eq!(flows.asked.get(), 1, "the second flow is replayed");
        assert_eq!(published(&cache), Some(VERDICT_ALLOW));
    }

    #[tokio::test]
    async fn generation_push_makes_the_next_flow_ask_again_and_a_deny_holds() {
        let Following {
            state,
            cache,
            policyd,
        } = following_state("push");
        policyd.publish(1);
        until(|| state.decision_generation.known() == Some(1)).await;

        let flows = Flows::new(&state);
        assert!(flows.flow(policy_allow));

        // The policy lost the allow.
        policyd.publish(2);
        until(|| state.decision_generation.known() == Some(2)).await;
        assert_eq!(published(&cache), None, "the push retired the allow");

        assert!(!flows.flow(policy_deny));
        assert!(!flows.flow(policy_allow), "the denial replays");
        assert_eq!(flows.asked.get(), 2);
        assert_eq!(published(&cache), Some(VERDICT_DENY));
    }

    #[tokio::test]
    async fn republishing_the_known_generation_keeps_the_cache() {
        let Following {
            state,
            cache,
            policyd,
        } = following_state("same");
        policyd.publish(1);
        until(|| state.decision_generation.known() == Some(1)).await;

        let flows = Flows::new(&state);
        assert!(flows.flow(policy_allow));
        let generation = cache.generation();

        policyd.publish(1);
        policyd.publish(3);
        until(|| state.decision_generation.known() == Some(3)).await;
        assert_eq!(
            cache.generation(),
            generation + 1,
            "only the differing value retires the cache"
        );
    }

    #[tokio::test]
    async fn dropped_subscription_stops_allow_replay_until_it_is_back() {
        let Following {
            state,
            cache,
            policyd,
        } = following_state("drop");
        policyd.publish(1);
        until(|| state.decision_generation.known() == Some(1)).await;

        let flows = Flows::new(&state);
        assert!(flows.flow(policy_allow));
        assert_eq!(flows.asked.get(), 1);

        policyd.hang_up();
        until(|| state.decision_generation.known().is_none()).await;
        assert_eq!(published(&cache), None, "the loss retired the allow");

        assert!(flows.flow(policy_allow));
        assert!(flows.flow(policy_allow));
        assert_eq!(flows.asked.get(), 3, "nothing replays while it is down");
        assert_eq!(published(&cache), None);

        // The same value again: the subscription was lost, so it is new.
        until(|| policyd.subscriptions() == 2).await;
        policyd.publish(1);
        until(|| state.decision_generation.known() == Some(1)).await;

        assert!(flows.flow(policy_allow));
        assert!(flows.flow(policy_allow));
        assert_eq!(flows.asked.get(), 4);
    }

    #[tokio::test]
    async fn policyd_that_publishes_no_generation_never_replays_an_allow() {
        let Following {
            state,
            cache,
            policyd,
        } = following_state("old");
        policyd.reply(RpcReply::Error(agent_sandbox_core::ErrorReply::new(
            "policyd publishes no decision generation",
        )));
        until(|| policyd.subscriptions() == 2).await;

        let flows = Flows::new(&state);
        assert!(flows.flow(policy_allow));
        assert!(flows.flow(policy_allow));
        assert_eq!(flows.asked.get(), 2);
        assert_eq!(state.decision_generation.known(), None);
        assert_eq!(published(&cache), None);
    }

    #[test]
    fn session_scope_allow_is_never_replayed() {
        let cache = Arc::new(FakeVerdictCache::with_generation(1));
        let state = state_with_cache(Arc::clone(&cache));
        name_the_destination(&state, 300);
        let flows = Flows::new(&state);

        let answers: [fn() -> DestinationVerdict; 2] = [
            || DestinationVerdict::allowed(VerdictSource::Scope(ApprovalScope::Once)),
            || DestinationVerdict::allowed(VerdictSource::Scope(ApprovalScope::Session)),
        ];

        for answer in answers {
            assert!(flows.flow(answer));
            assert!(flows.flow(answer));
        }

        assert_eq!(flows.asked.get(), 4);
        assert_eq!(published(&cache), None);
    }

    #[test]
    fn answer_arriving_after_a_push_is_not_stored() {
        let cache = Arc::new(FakeVerdictCache::with_generation(1));
        let state = state_with_cache(Arc::clone(&cache));
        name_the_destination(&state, 300);

        // The push lands while policyd decides: the answer may rest on the
        // grant it retracted.
        let mut check = |_: CheckDestinationArgs<'_>| {
            state.adopt_decision_generation(2).expect("adopt");
            policy_allow()
        };

        let outcome = transport_check(
            &state,
            example_meta(),
            None,
            None,
            Some(TEST_CGROUP),
            &mut check,
        );
        assert!(matches!(outcome, TransportCheck::Allowed(_)));
        assert_eq!(published(&cache), None);
    }

    #[test]
    fn allow_is_not_stored_when_the_known_generation_changed_since_the_check_was_sent() {
        // The cache generation alone would accept this answer: the change is
        // recorded but the cache is not yet retired.
        let cache = Arc::new(FakeVerdictCache::with_generation(1));
        let state = state_with_cache(Arc::clone(&cache));
        name_the_destination(&state, 300);

        let mut check = |_: CheckDestinationArgs<'_>| {
            state.decision_generation.replace(Some(2));
            policy_allow()
        };

        transport_check(
            &state,
            example_meta(),
            None,
            None,
            Some(TEST_CGROUP),
            &mut check,
        );
        assert_eq!(published(&cache), None);
    }

    #[test]
    fn unknown_generation_publishes_no_allow_and_replays_none() {
        let cache = Arc::new(FakeVerdictCache::with_generation(1));
        let state = state_with_cache(Arc::clone(&cache));
        state.decision_generation.replace(None);
        let flows = Flows::new(&state);

        assert!(flows.flow(policy_allow));
        assert_eq!(published(&cache), None);

        // An allow already in the cache is not used either.
        cache.insert(
            &dest_key(TEST_NETNS, TEST_CGROUP, example_meta()),
            VERDICT_ALLOW,
            1,
        );
        assert!(flows.flow(policy_allow));
        assert_eq!(flows.asked.get(), 2);

        // A denial keeps its rule: it is published and replayed.
        assert!(!flows.flow(policy_deny));
        assert!(!flows.flow(policy_allow));
        assert_eq!(flows.asked.get(), 3);
        assert_eq!(published(&cache), Some(VERDICT_DENY));
    }

    #[test]
    fn named_allow_does_not_outlive_its_dns_mapping() {
        let cache = Arc::new(FakeVerdictCache::with_generation(1));
        let state = state_with_cache(Arc::clone(&cache));
        name_the_destination(&state, 2);
        let flows = Flows::new(&state);

        assert!(flows.flow(policy_allow));
        assert_eq!(published(&cache), Some(VERDICT_ALLOW));

        // The record expires; nothing pushes. A client that now dials the
        // bare address is judged as the address, not as the expired name.
        std::thread::sleep(Duration::from_millis(2100));
        assert!(!flows.flow(policy_deny));
        assert_eq!(flows.asked.get(), 2, "the expired name's allow is gone");
    }

    #[test]
    fn allow_for_a_name_missing_from_the_dns_cache_is_not_stored() {
        let cache = Arc::new(FakeVerdictCache::with_generation(1));
        let state = state_with_cache(Arc::clone(&cache));
        let key = dest_key(TEST_NETNS, TEST_CGROUP, example_meta());

        state.publish_transport_verdict(
            &key,
            true,
            Some(&VerdictSource::policy()),
            "gone.example",
            "93.184.216.34",
            state.decision_epoch(),
        );
        assert_eq!(cache.get(&key), None);
    }

    #[test]
    fn loopback_127_0_0_1_is_policy_bound() {
        assert!(!is_bypass_traffic(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            80,
            DNS_IP
        ));
    }

    #[test]
    fn loopback_any_port_is_policy_bound() {
        assert!(!is_bypass_traffic(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            8080,
            DNS_IP
        ));
    }

    #[test]
    fn loopback_range_127_255_255_255_is_policy_bound() {
        assert!(!is_bypass_traffic(
            IpAddr::V4(Ipv4Addr::new(127, 255, 255, 255)),
            53,
            DNS_IP
        ));
    }

    #[test]
    fn loopback_ipv6_is_policy_bound() {
        assert!(!is_bypass_traffic(
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            80,
            DNS_IP
        ));
    }

    #[test]
    fn bypass_dns_server_port_53() {
        assert!(is_bypass_traffic(DNS_IP, 53, DNS_IP));
    }

    #[test]
    fn no_bypass_dns_server_non_dns_port() {
        assert!(!is_bypass_traffic(DNS_IP, 443, DNS_IP));
    }

    #[test]
    fn no_bypass_regular_traffic() {
        assert!(!is_bypass_traffic(
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            443,
            DNS_IP
        ));

        assert!(!is_bypass_traffic(
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            53,
            DNS_IP
        ));
    }

    #[test]
    fn no_bypass_different_dns_ip() {
        let other_dns = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        assert!(is_bypass_traffic(other_dns, 53, other_dns));
        assert!(!is_bypass_traffic(other_dns, 53, DNS_IP));
    }

    #[test]
    fn no_bypass_non_loopback() {
        assert!(!is_bypass_traffic(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            22,
            DNS_IP
        ));
    }

    #[test]
    fn approved_binding_aliases_passed_to_policy_check() {
        let state = state_for_tests();

        {
            let mut bindings = state.approved_bindings.lock().expect("lock bindings");
            bindings.record("chatgpt.com", "93.184.216.34");
        }

        let pkt = build_udp_data_packet(443);
        let aliases_seen = std::cell::RefCell::new(Vec::<String>::new());

        let mut check = |args: CheckDestinationArgs<'_>| {
            *aliases_seen.borrow_mut() = args.aliases.to_vec();
            policy_allow()
        };

        let PacketOutcome { verdict: v, .. } =
            handle_packet_payload_with_registration(&state, &pkt, &mut check, None);
        assert_eq!(v, Verdict::Accept);

        assert_eq!(
            aliases_seen.borrow().as_slice(),
            &["chatgpt.com".to_string()],
            "approved bindings aliases should be passed to policy check"
        );
    }

    #[test]
    fn successful_accept_records_approved_binding() {
        let state = state_for_tests();

        state
            .dns_cache
            .lock()
            .expect("lock dns cache")
            .remember_ephemeral("93.184.216.34", "example.com", 300);

        let pkt = build_udp_data_packet(443);
        let mut check = |_: CheckDestinationArgs<'_>| policy_allow();
        let PacketOutcome { verdict: v, .. } =
            handle_packet_payload_with_registration(&state, &pkt, &mut check, None);
        assert_eq!(v, Verdict::Accept);

        let aliases = state
            .approved_bindings
            .lock()
            .expect("lock bindings")
            .aliases("93.184.216.34");

        assert_eq!(aliases, vec!["example.com".to_string()]);
    }

    #[test]
    fn verdict_decided_for_one_name_is_not_replayed_for_another_name_on_the_ip() {
        let cache = Arc::new(FakeVerdictCache::with_generation(1));
        let state = state_with_cache(Arc::clone(&cache));

        let meta = example_meta();

        {
            let mut dns = state.dns_cache.lock().expect("lock dns cache");
            dns.remember_ephemeral("93.184.216.34", "a.example", 300);
            dns.remember_ephemeral("93.184.216.34", "b.example", 300);
        }

        let calls = Cell::new(0_u32);
        let mut check = |_: CheckDestinationArgs<'_>| {
            calls.set(calls.get() + 1);
            policy_deny()
        };

        transport_check(&state, meta, None, None, Some(TEST_CGROUP), &mut check);
        transport_check(&state, meta, None, None, Some(TEST_CGROUP), &mut check);

        assert_eq!(
            calls.get(),
            2,
            "a denial decided for one name must not stand for the IP's other names"
        );
        assert_eq!(cache.get(&dest_key(TEST_NETNS, TEST_CGROUP, meta)), None);
    }

    #[test]
    fn verdict_for_the_only_name_on_an_ip_is_still_replayed() {
        let cache = Arc::new(FakeVerdictCache::with_generation(1));
        let state = state_with_cache(Arc::clone(&cache));

        let meta = example_meta();

        state
            .dns_cache
            .lock()
            .expect("lock dns cache")
            .remember_ephemeral("93.184.216.34", "only.example", 300);

        let calls = Cell::new(0_u32);
        let mut check = |_: CheckDestinationArgs<'_>| {
            calls.set(calls.get() + 1);
            policy_deny()
        };

        transport_check(&state, meta, None, None, Some(TEST_CGROUP), &mut check);
        transport_check(&state, meta, None, None, Some(TEST_CGROUP), &mut check);

        assert_eq!(
            calls.get(),
            1,
            "an unambiguous denial replays from the cache"
        );
    }

    #[test]
    fn other_names_mapped_to_the_ip_are_passed_as_aliases() {
        let state = state_for_tests();

        {
            let mut dns = state.dns_cache.lock().expect("lock dns cache");
            dns.remember_ephemeral("93.184.216.34", "a.example", 300);
            dns.remember_ephemeral("93.184.216.34", "b.example", 300);
        }

        let pkt = build_udp_data_packet(443);
        let hostname_seen = std::cell::RefCell::new(String::new());
        let aliases_seen = std::cell::RefCell::new(Vec::<String>::new());

        let mut check = |args: CheckDestinationArgs<'_>| {
            *hostname_seen.borrow_mut() = args.hostname.to_string();
            *aliases_seen.borrow_mut() = args.aliases.to_vec();
            policy_allow()
        };

        handle_packet_payload_with_registration(&state, &pkt, &mut check, None);

        assert_eq!(hostname_seen.into_inner(), "b.example");
        assert_eq!(aliases_seen.into_inner(), ["a.example".to_string()]);
    }

    #[test]
    fn aliases_are_plain_hostnames_and_bounded() {
        use agent_sandbox_core::hosts::{MAX_ALIASES, is_displayable_hostname};

        let state = state_for_tests();

        let mut dns = state.dns_cache.lock().expect("lock dns cache");
        dns.remember_ephemeral("93.184.216.34", "evil name?.example", 300);

        for index in 0..20 {
            dns.remember_ephemeral("93.184.216.34", &format!("n{index}.example"), 300);
        }
        drop(dns);

        let pkt = build_udp_data_packet(443);
        let hostname_seen = std::cell::RefCell::new(String::new());
        let aliases_seen = std::cell::RefCell::new(Vec::<String>::new());

        let mut check = |args: CheckDestinationArgs<'_>| {
            *hostname_seen.borrow_mut() = args.hostname.to_string();
            *aliases_seen.borrow_mut() = args.aliases.to_vec();
            policy_allow()
        };

        handle_packet_payload_with_registration(&state, &pkt, &mut check, None);

        let aliases = aliases_seen.into_inner();
        assert_eq!(hostname_seen.into_inner(), "n19.example");
        assert_eq!(aliases.len(), MAX_ALIASES);
        assert!(aliases.iter().all(|alias| is_displayable_hostname(alias)));
    }
}
