//! Broker custody IPC and single-flight custody cache.

use std::{
    borrow::Cow,
    collections::HashMap,
    io::{self, Read, Write},
    net::IpAddr,
    os::unix::{fs::MetadataExt, net::UnixStream},
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};

use agent_sandbox_core::{
    FileAccess, FilesystemRule, NetworkRule, Policy, ResolvedRequestContext, ResourceAccess,
    ResourceKind, ResourceRule, SocketAccess, hosts::canonicalize_ip, normalize_host_cow,
};
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use serde::Deserialize;

use crate::store::lock_unpoisoned;

/// Host veth gateway IP that `network.nix` DNATs to host `127.0.0.1` on every
/// port other than 53. Denied alongside any loopback custody route.
const HOST_LOOPBACK_GATEWAY: &str = "169.254.100.1";

/// Maximum lifetime of a cached broker custody inventory when no SSH config
/// file has changed on disk.
const CUSTODY_CACHE_TTL: Duration = Duration::from_secs(10);

/// Maximum number of cached `(uid, destinations)` custody inventories.
const CUSTODY_CACHE_CAP: usize = 64;

#[derive(Deserialize)]
struct Inventory {
    paths: Vec<PathBuf>,
    configs: Vec<PathBuf>,
    routes: Vec<NetworkRule>,
    #[serde(default)]
    keys: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}

impl FileStamp {
    fn of(path: &Path) -> io::Result<Option<Self>> {
        match std::fs::metadata(path) {
            Ok(meta) => Ok(Some(Self {
                dev: meta.dev(),
                ino: meta.ino(),
                size: meta.size(),
                mtime: meta.mtime(),
                mtime_nsec: meta.mtime_nsec(),
                ctime: meta.ctime(),
                ctime_nsec: meta.ctime_nsec(),
            })),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }
}

struct WatchedStamp {
    path: PathBuf,
    stamp: Option<FileStamp>,
}

impl WatchedStamp {
    fn capture(path: PathBuf) -> Option<Self> {
        let stamp = FileStamp::of(&path).ok()?;
        Some(Self { path, stamp })
    }

    fn is_current(&self) -> bool {
        FileStamp::of(&self.path).is_ok_and(|current| current == self.stamp)
    }
}

/// What selects a custody inventory. A lookup key borrows the destinations
/// from the merged policy; only a stored key owns them.
#[derive(Clone, PartialEq, Eq, Hash)]
struct CustodyCacheKey<'a> {
    uid: u32,
    destinations: Vec<Cow<'a, str>>,
}

impl CustodyCacheKey<'_> {
    fn into_owned(self) -> CustodyCacheKey<'static> {
        CustodyCacheKey {
            uid: self.uid,
            destinations: self
                .destinations
                .into_iter()
                .map(|destination| Cow::Owned(destination.into_owned()))
                .collect(),
        }
    }
}

struct CachedInventory {
    fetched_at: Instant,
    stamps: Vec<WatchedStamp>,
    inventory: Arc<Inventory>,
}

impl CachedInventory {
    fn is_current(&self) -> bool {
        self.fetched_at.elapsed() < CUSTODY_CACHE_TTL
            && self.stamps.iter().all(WatchedStamp::is_current)
    }
}

#[derive(Default)]
struct CustodyCacheState {
    entries: HashMap<CustodyCacheKey<'static>, CachedInventory>,
    inflight: HashMap<CustodyCacheKey<'static>, Arc<Mutex<()>>>,
}

static CUSTODY_CACHE: LazyLock<Mutex<CustodyCacheState>> = LazyLock::new(Mutex::default);

fn escape_literal_path(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if !agent_sandbox_core::contains_glob_syntax(&text) {
        return path.to_path_buf();
    }
    let mut escaped = String::with_capacity(text.len() + 8);
    for ch in text.chars() {
        if matches!(ch, '*' | '?' | '[' | ']' | '{' | '}' | '\\') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    PathBuf::from(escaped)
}

fn fetch_inventory(uid: u32, destinations: &[Cow<'_, str>]) -> io::Result<Inventory> {
    let root = PathBuf::from(format!("/run/user/{uid}/agent-sandbox-ssh"));
    let mut socket = UnixStream::connect(root.join("remote.sock"))?;
    if getsockopt(&socket, PeerCredentials)?.uid() != uid {
        return Err(io::Error::other("wrong SSH broker uid"));
    }
    let timeout = Some(Duration::from_secs(10));
    socket.set_read_timeout(timeout)?;
    socket.set_write_timeout(timeout)?;
    serde_json::to_writer(&socket, destinations)?;
    socket.write_all(b"\n")?;
    serde_json::from_reader(socket.take(1 << 20)).map_err(io::Error::from)
}

fn watched_config_stamps(home: Option<&Path>, configs: &[PathBuf]) -> Vec<WatchedStamp> {
    let mut paths: Vec<PathBuf> = configs.to_vec();
    if let Some(home) = home {
        let ssh_dir = home.join(".ssh");
        paths.push(ssh_dir.join("config"));
        paths.push(ssh_dir);
    }
    for config in configs {
        if let Some(parent) = config.parent() {
            paths.push(parent.to_path_buf());
        }
    }
    paths.sort();
    paths.dedup();
    paths
        .into_iter()
        .filter_map(WatchedStamp::capture)
        .collect()
}

fn cached_inventory(
    lookup: CustodyCacheKey<'_>,
    home: Option<&Path>,
) -> io::Result<Arc<Inventory>> {
    let key: CustodyCacheKey<'static>;
    let flight = {
        let mut state = lock_unpoisoned(&CUSTODY_CACHE);
        if let Some(entry) = state.entries.get(&lookup)
            && entry.is_current()
        {
            return Ok(Arc::clone(&entry.inventory));
        }
        key = lookup.into_owned();
        Arc::clone(
            state
                .inflight
                .entry(key.clone())
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        )
    };

    // Single-flight: only one caller fetches custody per `(uid, destinations)`
    // while siblings wait for the refreshed cache entry.
    let _guard = lock_unpoisoned(&flight);
    if let Some(entry) = lock_unpoisoned(&CUSTODY_CACHE).entries.get(&key)
        && entry.is_current()
    {
        return Ok(Arc::clone(&entry.inventory));
    }

    let inventory = Arc::new(fetch_inventory(key.uid, &key.destinations)?);
    let stamps = watched_config_stamps(home, &inventory.configs);

    let mut state = lock_unpoisoned(&CUSTODY_CACHE);
    if state.entries.len() >= CUSTODY_CACHE_CAP {
        state.entries.clear();
    }
    if Arc::strong_count(&flight) <= 2 {
        state.inflight.remove(&key);
    }
    state.entries.insert(key, CachedInventory {
        fetched_at: Instant::now(),
        stamps,
        inventory: Arc::clone(&inventory),
    });
    drop(state);
    Ok(inventory)
}

/// Only the user service runs `ssh -G`. Its reply can add denies, never grants.
pub fn apply_custody(
    uid: u32,
    all_layers_valid: bool,
    ctx: &ResolvedRequestContext,
    policy: &mut Policy,
) -> io::Result<()> {
    if !all_layers_valid {
        return Err(io::Error::other(
            "cannot establish SSH custody with an invalid policy layer",
        ));
    }

    let mut destinations: Vec<Cow<'_, str>> =
        policy.remote_destinations().map(Cow::Borrowed).collect();
    destinations.sort();
    destinations.dedup();

    let inventory = cached_inventory(CustodyCacheKey { uid, destinations }, ctx.paths.home())?;
    let root = PathBuf::from(format!("/run/user/{uid}/agent-sandbox-ssh"));

    for route in &inventory.routes {
        if route.port == 0 {
            return Err(io::Error::other("invalid custody route port"));
        }
        let host = normalize_host_cow(&route.host);
        if host.is_empty() {
            return Err(io::Error::other("invalid custody route host"));
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            let canonical = canonicalize_ip(ip);
            let mut push = |h: String, comment: &str| {
                policy
                    .network
                    .direct
                    .deny
                    .push(NetworkRule::new(h, route.port, comment));
            };
            push(canonical.to_string(), "SSH credential custody");
            if canonical.is_loopback() {
                push(
                    HOST_LOOPBACK_GATEWAY.to_owned(),
                    "SSH credential custody (host loopback gateway)",
                );
                push("127.0.0.1".to_owned(), "SSH credential custody");
                push("::1".to_owned(), "SSH credential custody");
            }
        } else {
            policy.network.direct.deny.push(NetworkRule::new(
                host,
                route.port,
                "SSH credential custody",
            ));
        }
    }

    for path in &inventory.paths {
        if !path.is_absolute() {
            return Err(io::Error::other("invalid custody path"));
        }
        let escaped = escape_literal_path(path);
        policy.filesystem.deny.push(FilesystemRule::new(
            &escaped,
            FileAccess::All,
            "SSH credential custody",
        ));
        policy.resources.deny.push(ResourceRule::new(
            ResourceKind::UnixSocket,
            escaped,
            ResourceAccess::Socket(SocketAccess::All),
            "SSH credential custody",
        ));
    }

    // Protect default Kerberos credential caches even when KRB5CCNAME is unset.
    for krb_pattern in [
        format!("/tmp/krb5cc_{uid}"),
        format!("/tmp/krb5cc_{uid}_*"),
        format!("/run/user/{uid}/krb5cc/**"),
    ] {
        policy.filesystem.deny.push(FilesystemRule::new(
            krb_pattern,
            FileAccess::All,
            "Kerberos credential custody",
        ));
    }

    // Protect ~/.ssh and every Include config + parent directory from writes,
    // drop-ins, or directory renames.
    let ssh_dir = ctx.paths.home().map(|home| home.join(".ssh"));
    let ssh_config = ssh_dir.as_ref().map(|dir| dir.join("config"));
    let mut config_write_denies: Vec<&Path> = Vec::new();
    for path in &inventory.configs {
        if !path.is_absolute() {
            return Err(io::Error::other("invalid SSH configuration path"));
        }
        if let Some(parent) = path.parent()
            && parent != Path::new("/")
            && parent != Path::new("/etc")
            && ctx.paths.home().is_none_or(|home| parent != home)
        {
            config_write_denies.push(parent);
        }
        config_write_denies.push(path);
    }
    config_write_denies.extend(ssh_dir.as_deref());
    config_write_denies.extend(ssh_config.as_deref());
    config_write_denies.push(&root);
    config_write_denies.sort();
    config_write_denies.dedup();

    for path in config_write_denies {
        policy.filesystem.deny.push(FilesystemRule::new(
            escape_literal_path(path),
            FileAccess::Write,
            "SSH configuration",
        ));
    }

    policy.custody_keys.extend(inventory.keys.iter().cloned());

    for name in ["remote.sock", "agent.sock"] {
        policy.resources.allow.push(ResourceRule::new(
            ResourceKind::UnixSocket,
            root.join(name),
            ResourceAccess::Socket(SocketAccess::Connect),
            "SSH front",
        ));
    }
    Ok(())
}
