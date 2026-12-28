//! Persistent policy RPCs, sequential within each NFQUEUE worker. Failed
//! requests are never replayed.

use std::{
    borrow::Cow,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use agent_sandbox_core::{
    FlowRegistration, OwnerSnapshot, PersistentRpcClient, RequestContext, RpcReply, RpcRequest,
    WireStringList, daemon_context,
    hosts::sanitize_aliases,
    log_pace::{LogPace, STATS_LOG_INTERVAL},
    verdict_map::VERDICT_DENY,
};
use nfq_updated::Verdict;
use tracing::{debug, info, warn};

use crate::{
    flow::NfqState,
    packet,
    verdict_cache::{cgroup_dir_id, dest_key, with_owner_cgroup_path},
};

/// Verdict that fails one packet fast: the kernel re-runs the queueing chain,
/// and its first rules reject packets carrying [`REJECT_MARK`] (TCP reset, or
/// ICMP unreachable for UDP). The caller sets the mark on the same verdict, so
/// the rejection applies to this packet only and no state is shared with other
/// flows.
pub const REJECT_VERDICT: Verdict = Verdict::Repeat;

/// Packet mark the nftables reject rules match. Must equal `rejectMark` in
/// `nix/modules/nixos/agent-sandbox/network.nix`.
pub const REJECT_MARK: u32 = 51821;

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
            &RpcRequest::RegisterNetworkFlow {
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
/// entirely (DNS forwarder traffic on port 53 only).
pub fn is_bypass_traffic(dst_ip: IpAddr, dst_port: u16, dns_server_ip: IpAddr) -> bool {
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

/// Run the destination policy check for one packet and apply its side effects.
/// Returns `true` when accepted, `false` when rejected with [`REJECT_VERDICT`].
///
/// Approved destinations are recorded in the on-disk bindings cache so later
/// packets resolve faster. When the verdict cache holds a current entry for
/// this destination as reached from the owner's cgroup, its verdict is reused
/// without consulting policyd. A flow whose owner cgroup is unknown never
/// reads or writes the cache.
pub fn transport_check(
    state: &NfqState,
    meta: packet::PacketMeta,
    owner: Option<OwnerSnapshot>,
    client: &mut PersistentRpcClient,
    timeout: Duration,
    runtime: &tokio::runtime::Handle,
) -> bool {
    // One cgroup read per packet; the scope string is only computed after a
    // verdict-cache miss.
    let cgroup_info = owner
        .map(OwnerSnapshot::identity)
        .and_then(|id| with_owner_cgroup_path(id, cgroup_dir_id));
    let cgroup_id = cgroup_info.flatten();
    let src_pid = owner.map(OwnerSnapshot::pid_value);
    let epoch = state.decision_epoch();
    let dst_ip = policy_destination(meta.dst_ip);
    // A flow whose owner cgroup is unknown has no key: a verdict not tied to
    // one sandbox could answer another.
    let key = state
        .verdict_cache
        .as_ref()
        .and_then(|cache| cgroup_id.map(|id| dest_key(cache.netns, id, meta)));
    let cached = key
        .as_ref()
        .zip(state.verdict_cache.as_ref())
        .and_then(|(key, cache)| cache.cached_verdict(key));

    // An allow is replayed only while policyd's generation is known.
    if let Some(cached) =
        cached.filter(|cached| *cached == VERDICT_DENY || state.cached_allow_usable())
    {
        if cached == VERDICT_DENY {
            STATS.count(&STATS.cached_denies);
            info!(protocol = meta.protocol.as_str(), dst = %dst_ip, port = meta.dst_port, "reject (policy cache)");
            // Same fail-fast verdict the RPC path produces below.
            return false;
        }
        STATS.count(&STATS.cached_allows);
        info!(protocol = meta.protocol.as_str(), dst = %dst_ip, port = meta.dst_port, "accept (policy cache)");
        debug!(protocol = meta.protocol.as_str(), host = %dst_ip, dst = %dst_ip, port = meta.dst_port, "accept");
        return true;
    }

    let scope = owner
        .map(OwnerSnapshot::identity)
        .and_then(|id| with_owner_cgroup_path(id, |path| path.to_string_lossy().into_owned()));
    let destination = SocketAddr::new(dst_ip, meta.dst_port);
    let dst_ip_buf = agent_sandbox_core::StackBuf::<46>::try_fmt(format_args!("{dst_ip}"));
    let owned_ip;
    let dst_ip = if let Some(buf) = &dst_ip_buf
        && let Ok(s) = buf.as_str()
    {
        s
    } else {
        owned_ip = dst_ip.to_string();
        owned_ip.as_str()
    };
    let hostname = state.resolve_host_for_session(dst_ip, scope.as_deref());
    // Names this IP is also known by: the host chosen above is a best guess
    // on a shared IP, and the prompt says so.
    let mut aliases = state.other_names_for_ip(dst_ip, &hostname);
    if aliases.len() < agent_sandbox_core::hosts::MAX_ALIASES
        && let Ok(bindings) = state.approved_bindings.lock()
    {
        for alias in bindings.aliases(dst_ip) {
            if aliases.len() >= agent_sandbox_core::hosts::MAX_ALIASES {
                break;
            }
            if alias != hostname
                && agent_sandbox_core::hosts::is_displayable_hostname(alias)
                && !aliases.iter().any(|known| known == alias)
            {
                aliases.push(alias.to_owned());
            }
        }
    }
    // Only plain hostnames, at most a handful: the prompt shows these.
    let sanitized = if aliases.is_empty() {
        Vec::new()
    } else {
        sanitize_aliases(aliases)
    };
    let aliases = WireStringList::from_strings(&sanitized);

    STATS.count(&STATS.policyd_checks);
    let scheme = meta.protocol.as_str();
    let url_buf =
        agent_sandbox_core::StackBuf::<64>::try_fmt(format_args!("{scheme}://{destination}"));
    let url = if let Some(buf) = &url_buf
        && let Ok(s) = buf.as_str()
    {
        Some(Cow::Borrowed(s))
    } else {
        Some(Cow::Owned(format!("{scheme}://{destination}")))
    };
    // The prompt URL names the destination address; the policy host chosen
    // from DNS travels in `host`, so the prompt can show both.
    let req = RpcRequest::Check {
        host: Some(Cow::Borrowed(&hostname)),
        connect_host: Some(Cow::Borrowed(dst_ip)),
        port: Some(meta.dst_port),
        scheme: Cow::Borrowed(scheme),
        url,
        aliases,
        ctx: RequestContext::from(daemon_context(src_pid)),
        // A flow whose socket owner could not be found has no process or
        // session behind it, so rules alone decide it.
        may_prompt: src_pid.is_some(),
    };
    let (allowed, source) = match runtime.block_on(client.request(&req, timeout)) {
        Ok(RpcReply::Check(check)) => (check.verdict.allowed, Some(check.verdict.source)),
        Ok(_) => {
            client.invalidate();
            (false, None)
        }
        Err(error) => {
            warn!(host = %hostname, port = meta.dst_port, %error, "destination check failed; failing closed");
            (false, None)
        }
    };
    if let Some(key) = &key {
        state.publish_transport_verdict(key, allowed, source.as_ref(), &hostname, dst_ip, epoch);
    }
    if !allowed {
        info!(protocol = scheme, host = %hostname, dst = %dst_ip, port = meta.dst_port, "reject (policy)");
        // The client fails fast instead of hanging, without touching any
        // other flow to the same destination.
        return false;
    }
    if let Ok(mut bindings) = state.approved_bindings.lock() {
        bindings.record(&hostname, dst_ip);
    }
    state.notify_approved_bindings();
    debug!(protocol = scheme, host = %hostname, dst = %dst_ip, port = meta.dst_port, "accept");
    true
}
