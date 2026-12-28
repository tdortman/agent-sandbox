//! Native task capture, source observation, and file-policy compilation.
//! Callers establish source authority, runtime eligibility, and mount isolation
//! before publishing network grants.

mod observation;
mod source;

use std::{
    io,
    os::fd::{AsFd, AsRawFd},
    path::Path,
};

use aya::{
    maps::{Array, HashMap, Map, MapData, MapType},
    programs::ProgramInfo,
};
pub use observation::ObservedNetworkSources;

use crate::internal::{
    check_map_layout, clk_tck, find_program_map, for_each_program_map, ns_to_clock_ticks,
    peer_pidfd_exited, read_u32_ne, read_u64_ne,
};

fn read_array_map<const N: usize>(
    map: MapData,
    fresh_err: &str,
) -> io::Result<Array<MapData, [u8; N]>>
where
    [u8; N]: aya::Pod,
{
    let array = Array::<_, [u8; N]>::try_from(Map::Array(map)).map_err(io::Error::other)?;
    if array.get(&0, 0).map_err(io::Error::other)? != [0; N] {
        return Err(io::Error::other(fresh_err));
    }
    Ok(array)
}

fn require_program(
    program: &Path,
    expected_type: u32,
    expected_name: &[u8],
    err: &str,
) -> io::Result<ProgramInfo> {
    let info = ProgramInfo::from_pin(program).map_err(io::Error::other)?;
    if info.program_type() as u32 != expected_type || info.name() != expected_name {
        return Err(io::Error::other(err));
    }
    Ok(info)
}
/// Kernel-captured facts used to select a task's policy sources.
#[derive(Debug, Clone, serde::Serialize)]
pub struct CapturedNetworkContext {
    /// Target thread-group leader in the initial PID namespace.
    pub pid: u32,
    /// Kernel task start time in boot-time nanoseconds.
    pub start_ns: u64,
    /// Kernel executable incarnation counter.
    pub exec_id: u64,
    /// Kernel-captured parent process whose lifetime the transport checks.
    pub parent_pid: u32,
    /// Parent start time in boot-time nanoseconds.
    pub parent_start_ns: u64,
    /// Parent start time in procfs clock ticks for registration comparison.
    pub parent_start_ticks: u64,
    /// Parent executable incarnation counter.
    pub parent_exec_id: u64,
    /// Real, effective, saved, and filesystem UIDs captured by the kernel.
    pub uids: [u32; 4],
    /// Exact environment bytes, or empty when capture was unavailable.
    pub environment: Vec<u8>,
    /// Explicit path claims parsed from these captured bytes, without live
    /// process, publisher-environment, or persisted-session fallbacks.
    pub path_claims: crate::ProcContext,
    /// Session claim from the captured environment; package attribution still
    /// requires the policy daemon's authenticated registration.
    pub session_claim: Option<String>,
}
/// Require the initial PID namespace.
///
/// Kernel captures resolve numeric PIDs in the caller's namespace, so any
/// other namespace would misattribute the capture. Fail closed when the
/// comparison itself is unavailable.
///
/// # Errors
/// Returns an error outside the initial PID namespace or when either
/// namespace identity cannot be read.
pub fn require_initial_pid_namespace() -> io::Result<()> {
    if std::fs::read_link("/proc/self/ns/pid")? != std::fs::read_link("/proc/1/ns/pid")? {
        return Err(io::Error::other(
            "network snapshot requires the initial PID namespace",
        ));
    }
    Ok(())
}

/// Capture `pid` using a trusted publisher's pinned `init_controller` program.
///
/// The kernel supplies the identity and bytes; callers must derive policy from
/// this snapshot and establish source freshness before publishing any grant.
///
/// # Errors
/// Returns an error for incompatible or used maps, a failed capture, or an
/// invalid kernel response. A failed capture requires a fresh snapshot object.
pub fn capture_network_context(program: &Path, pid: u32) -> io::Result<CapturedNetworkContext> {
    require_initial_pid_namespace()?;
    if pid == 0 || i32::try_from(pid).is_err() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid target PID",
        ));
    }
    let info = require_program(
        program,
        31,
        b"init_controller",
        "invalid network snapshot program",
    )?;
    let program_fd = info.fd().map_err(io::Error::other)?;
    let mut controller = None;
    let mut environment = None;
    let mut credentials = None;
    let mut parent = None;
    for_each_program_map(&info, |_, data, name| {
        let (slot, map_type, value_size) = match name {
            b"controller" => (&mut controller, MapType::Hash, 24),
            b"environment" => (&mut environment, MapType::Array, 8208),
            b"credentials" => (&mut credentials, MapType::Array, 16),
            b"parent_identity" => (&mut parent, MapType::Array, 24),
            _ => return Ok(()),
        };
        if slot.is_some() {
            return Err(io::Error::other("invalid network snapshot map layout"));
        }
        check_map_layout(
            &data,
            map_type,
            4,
            value_size,
            Some(1),
            "invalid network snapshot map layout",
        )?;
        *slot = Some(data);
        Ok(())
    })?;
    let mut controller =
        Map::HashMap(controller.ok_or_else(|| io::Error::other("missing controller map"))?);
    let environments = read_array_map::<8208>(
        environment.ok_or_else(|| io::Error::other("missing environment map"))?,
        "network snapshot environment is not fresh",
    )?;
    let credentials = read_array_map::<16>(
        credentials.ok_or_else(|| io::Error::other("missing credentials map"))?,
        "network snapshot credentials are not fresh",
    )?;
    let parent = read_array_map::<24>(
        parent.ok_or_else(|| io::Error::other("missing parent identity map"))?,
        "network snapshot parent is not fresh",
    )?;
    let mut identities =
        HashMap::<_, u32, [u8; 24]>::try_from(&mut controller).map_err(io::Error::other)?;
    let mut request = [0; 24];
    request[16..20].copy_from_slice(&pid.to_ne_bytes());
    identities
        .insert(&0, &request, 1)
        .map_err(io::Error::other)?; // BPF_NOEXIST

    if agent_sandbox_sysutil::bpf_run_syscall_program(program_fd.as_fd())? != 0 {
        return Err(io::Error::other("kernel rejected network context capture"));
    }
    let identity = identities.get(&0, 0).map_err(io::Error::other)?;
    let environment = environments.get(&0, 0).map_err(io::Error::other)?;
    let cred_bytes = credentials.get(&0, 0).map_err(io::Error::other)?;
    let mut uids = [0; 4];
    for (uid, bytes) in uids.iter_mut().zip(cred_bytes.as_chunks::<4>().0) {
        *uid = u32::from_ne_bytes(*bytes);
    }
    struct CapturedIdentity {
        start_ns: u64,
        exec_id: u64,
        pid: u32,
    }
    let read_identity = |bytes: &[u8],
                         expected_pid: Option<u32>,
                         msg: &'static str|
     -> io::Result<CapturedIdentity> {
        let invalid = || io::Error::other(msg);
        let start_ns = read_u64_ne(bytes, 0).ok_or_else(invalid)?;
        let exec_id = read_u64_ne(bytes, 8).ok_or_else(invalid)?;
        let captured_pid = read_u32_ne(bytes, 16).ok_or_else(invalid)?;
        if start_ns == 0
            || captured_pid == 0
            || i32::try_from(captured_pid).is_err()
            || expected_pid.is_some_and(|p| captured_pid != p)
            || bytes[20..] != [0; 4]
        {
            return Err(invalid());
        }
        Ok(CapturedIdentity {
            start_ns,
            exec_id,
            pid: captured_pid,
        })
    };
    let CapturedIdentity {
        start_ns, exec_id, ..
    } = read_identity(&identity, Some(pid), "invalid captured network context")?;
    let length = read_u64_ne(&environment, 8)
        .ok_or_else(|| io::Error::other("invalid captured network context"))?;
    if length > 8192 {
        return Err(io::Error::other("invalid captured network context"));
    }
    let parent = parent.get(&0, 0).map_err(io::Error::other)?;
    let CapturedIdentity {
        start_ns: parent_start_ns,
        exec_id: parent_exec_id,
        pid: parent_pid,
    } = read_identity(&parent, None, "invalid captured parent identity")?;
    let parent_start_ticks = ns_to_clock_ticks(parent_start_ns, clk_tck()?)?;
    let environment =
        environment[16..16 + usize::try_from(length).map_err(io::Error::other)?].to_vec();
    let mut parsed =
        crate::context::parse_environ_where(&environment, crate::context::is_context_env_key);
    let path_claims = crate::context::context_path_claims(&mut parsed);
    let session_claim = parsed
        .remove("AGENT_SANDBOX_SESSION_ID")
        .filter(|value| !value.is_empty());
    Ok(CapturedNetworkContext {
        pid,
        start_ns,
        exec_id,
        parent_pid,
        parent_start_ns,
        parent_start_ticks,
        parent_exec_id,
        uids,
        environment,
        path_claims,
        session_claim,
    })
}

/// Capture the connected NSS peer with a trusted pinned `init_nss` program.
///
/// Start observing the socket path before connecting, and retain that
/// observation through grant publication. This proves process lifetime and
/// namespace only; callers must separately establish the resolver
/// implementation and file sources. The sibling `transport_policy` pin must
/// share this authority map, which capture freezes before returning.
///
/// # Errors
/// Refuses dead peers, incompatible or reused maps, and failed kernel capture.
/// The caller must run in the initial PID namespace, as with target capture.
pub fn capture_nss_peer(program: &Path, peer: &std::os::unix::net::UnixStream) -> io::Result<u32> {
    require_initial_pid_namespace()?;
    use nix::sys::socket::{getsockopt, sockopt};

    // SO_PEERPIDFD names the socket's original peer even after numeric PID
    // reuse.
    let peer_pidfd = getsockopt(peer, sockopt::PeerPidfd)?;
    let credentials = getsockopt(peer, sockopt::PeerCredentials)?;
    let pid = u32::try_from(credentials.pid()).map_err(io::Error::other)?;
    if pid == 0 {
        return Err(io::Error::other("NSS peer is outside the PID namespace"));
    }
    let info = require_program(program, 31, b"init_nss", "invalid NSS snapshot program")?;
    let program_fd = info.fd().map_err(io::Error::other)?;
    let authority = find_program_map(
        &info,
        b"nss_authority",
        MapType::Array,
        4,
        40,
        1,
        "invalid NSS snapshot map layout",
        "missing NSS authority map",
    )?;
    let authority_id = authority.info().map_err(io::Error::other)?.id();
    let transport = require_program(
        &program.with_file_name("transport_policy"),
        18,
        b"transport_polic",
        "NSS authority is not bound to the transport",
    )?;
    if !transport
        .map_ids()
        .map_err(io::Error::other)?
        .unwrap_or_default()
        .contains(&authority_id)
    {
        return Err(io::Error::other(
            "NSS authority is not bound to the transport",
        ));
    }
    let authority_fd = authority.fd().as_fd().try_clone_to_owned()?;
    let mut authority = read_array_map::<40>(authority, "NSS snapshot is not fresh")?;
    let mut request = [0; 40];
    request[16..20].copy_from_slice(&pid.to_ne_bytes());
    authority.set(0, &request, 0).map_err(io::Error::other)?;
    if agent_sandbox_sysutil::bpf_run_syscall_program(program_fd.as_fd())? != 0 {
        return Err(io::Error::other("kernel rejected NSS capture"));
    }
    let saved = authority.get(&0, 0).map_err(io::Error::other)?;
    if saved[..8] == [0; 8]
        || saved[16..20] != pid.to_ne_bytes()
        || saved[20..24] != [0; 4]
        || saved[24..32] == [0; 8]
    {
        return Err(io::Error::other("invalid captured NSS identity"));
    }
    if peer_pidfd_exited(peer_pidfd.as_fd())? {
        return Err(io::Error::other("NSS peer exited during capture"));
    }
    agent_sandbox_sysutil::bpf_freeze_map(authority_fd.as_fd())?;
    Ok(pid)
}

/// Compile eligible literal IPv4 TCP endpoints from six observed policy layers.
///
/// Layer order is global, package base, package home, home, project, package
/// project. Callers must bind the sources to the captured context and exclude
/// runtime approvals and hostname attribution before publishing these grants.
///
/// # Errors
/// Returns an error for more than 1024 endpoints or invalid policy bytes.
pub fn compile_file_network_grants(
    layers: &[Option<&str>; 6],
    endpoints: &[std::net::SocketAddrV4],
) -> io::Result<Vec<std::net::SocketAddrV4>> {
    if endpoints.len() > 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "too many endpoints",
        ));
    }
    let layers = layers
        .iter()
        .map(|data| {
            data.map_or_else(
                || Ok(std::sync::Arc::default()),
                crate::merge_policy::parse_policy,
            )
        })
        .collect::<io::Result<Vec<_>>>()?;
    let policy = crate::merge_layers(&layers);
    Ok(endpoints
        .iter()
        .copied()
        .filter(|endpoint| {
            let ip = std::net::IpAddr::from(*endpoint.ip());
            let port = endpoint.port();
            let matches = |rule: &crate::NetworkRule| {
                rule.port == port && crate::hosts::host_pattern_matches_ip(&rule.host, ip)
            };
            !policy.network.direct.deny.iter().any(matches)
                && policy.network.direct.allow.iter().any(matches)
        })
        .collect())
}

/// Open the transport rule map from a pinned `transport_policy` program.
///
/// The returned descriptor refers to the outer cgroup-keyed hash-of-maps the
/// transport program consults. Callers retain it across the observation so a
/// pin swap before publication cannot redirect the installed rules.
///
/// # Errors
/// Returns an error for an incompatible program or rule-map layout.
pub fn open_policy_map(program: &Path) -> io::Result<std::os::fd::OwnedFd> {
    let info = ProgramInfo::from_pin(program).map_err(io::Error::other)?;
    let data = find_program_map(
        &info,
        b"policy",
        MapType::HashOfMaps,
        8,
        4,
        1024,
        "invalid transport rule map layout",
        "missing transport rule map",
    )?;
    data.fd()
        .as_fd()
        .try_clone_to_owned()
        .map_err(io::Error::other)
}

/// Install compiled grants as kernel rules for one cgroup.
///
/// Builds a frozen inner map of endpoint rules bound to `controller` and
/// inserts it into the outer `policy` map under `cgroup`, mirroring the
/// transport program's lookup. The epoch must already be published: with no
/// outer entry the transport denies, so any error below stays fail-closed.
/// `controller` is the 24-byte kernel identity (`start_ns`, `exec_id`, `pid`,
/// pad) from the capturing observation.
///
/// # Errors
/// Returns an error for more than 1024 grants or any failed map operation.
/// A failure installs nothing reachable: the inner map is dropped uninserted.
pub fn publish_file_network_grants(
    policy: std::os::fd::BorrowedFd<'_>,
    cgroup: u64,
    controller: &[u8; 24],
    grants: &[std::net::SocketAddrV4],
) -> io::Result<()> {
    if grants.len() > 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "too many endpoints",
        ));
    }
    const HASH: u32 = 1;
    let inner = agent_sandbox_sysutil::bpf_create_map(HASH, 8, 32, 1024)?;
    for grant in grants {
        let mut key = [0_u8; 8];
        key[..4].copy_from_slice(&grant.ip().octets());
        // `struct endpoint.port` is __u32 holding the network-order port.
        key[4..6].copy_from_slice(&grant.port().to_be_bytes());
        let mut rule = [0_u8; 32];
        rule[..24].copy_from_slice(controller);
        rule[24..28].copy_from_slice(&1_u32.to_ne_bytes());
        agent_sandbox_sysutil::bpf_map_update(inner.as_fd(), &key, &rule, 0)?;
    }
    agent_sandbox_sysutil::bpf_freeze_map(inner.as_fd())?;
    agent_sandbox_sysutil::bpf_map_update(
        policy,
        &cgroup.to_ne_bytes(),
        &inner.as_raw_fd().to_ne_bytes(),
        0,
    )
}

/// Select a unique passwd home when NSS returns a successful files lookup.
///
/// These bytes must belong to the resolver's observed source graph. This parser
/// does not establish that graph, the resolver implementation, or its lifetime.
///
/// # Errors
/// Refuses non-files-first NSS, action overrides, ambiguous or malformed passwd
/// entries, missing users, and nonabsolute homes. Unsupported input stays on
/// userspace enforcement.
pub fn file_passwd_home<'a>(nsswitch: &str, passwd: &'a str, uid: u32) -> io::Result<&'a Path> {
    let unsupported = || io::Error::other("unsupported NSS passwd source");
    if !nsswitch.is_ascii()
        || nsswitch.len() > 1 << 20
        || passwd.len() > 1 << 20
        || nsswitch.contains(['\0', '\r', '\\'])
        || passwd.contains(['\0', '\r'])
    {
        return Err(unsupported());
    }
    let mut configured = false;
    for line in nsswitch.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        let (database, services) = line.split_once(':').ok_or_else(unsupported)?;
        // glibc stops the database name at whitespace, even without a colon.
        // Do not ignore a malformed line that it could treat as an override.
        let database = database.trim();
        if database.is_empty()
            || !database
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
        {
            return Err(unsupported());
        }
        if database != "passwd" {
            continue;
        }
        if configured {
            return Err(unsupported());
        }
        configured = true;
        let mut services = services.split_ascii_whitespace();
        // ponytail: accept the default SUCCESS=return only; parse action
        // clauses when a deployment actually needs them.
        if services.next() != Some("files")
            || !services.all(|service| {
                service
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
            })
        {
            return Err(unsupported());
        }
    }
    if !configured {
        return Err(unsupported());
    }
    let mut home = None;
    for line in passwd
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let mut fields = line.split(':');
        let Some(name) = fields.next() else {
            return Err(unsupported());
        };
        let _passwd = fields.next();
        let Some(uid_field) = fields.next() else {
            return Err(unsupported());
        };
        let Some(gid_field) = fields.next() else {
            return Err(unsupported());
        };
        let _gecos = fields.next();
        let Some(home_field) = fields.next() else {
            return Err(unsupported());
        };
        let Some(_shell) = fields.next() else {
            return Err(unsupported());
        };
        if fields.next().is_some()
            || name.is_empty()
            || name.starts_with(['+', '-'])
            || name.bytes().any(|c| c.is_ascii_whitespace())
        {
            return Err(unsupported());
        }
        let decimal = |field: &str| -> io::Result<u32> {
            if field.is_empty() || !field.bytes().all(|c| c.is_ascii_digit()) {
                return Err(unsupported());
            }
            field.parse().map_err(|_| unsupported())
        };
        let entry_uid = decimal(uid_field)?;
        decimal(gid_field)?;
        if entry_uid != uid {
            continue;
        }
        let path = Path::new(home_field);
        if home.is_some() || !path.is_absolute() {
            return Err(unsupported());
        }
        home = Some(path);
    }
    home.ok_or_else(unsupported)
}
