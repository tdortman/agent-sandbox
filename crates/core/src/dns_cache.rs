//! Shared IP→hostname cache populated by the DNS forwarder.

use std::{
    borrow::Cow,
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{LazyLock, Mutex, PoisonError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

use crate::hosts::{is_displayable_hostname, normalize_host};

pub(crate) fn unix_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |duration| duration.as_secs_f64())
}

pub(crate) fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let data = serde_json::to_vec(value)?;
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    std::fs::rename(tmp, path)?;
    Ok(())
}

pub(crate) fn evict_oldest<K: Eq + std::hash::Hash, V>(
    map: &mut HashMap<K, V>,
    max_entries: usize,
    timestamp: impl Fn(&V) -> Instant,
) {
    while map.len() > max_entries {
        let Some(oldest) = map.values().map(&timestamp).min() else {
            break;
        };

        // Removes the first entry that old without copying its key.
        map.extract_if(|_, value| timestamp(value) == oldest).next();
    }
}

/// Default on-disk DNS cache location: `/run/agent-sandbox/dns-cache.json`.
pub const DEFAULT_CACHE_PATH: &str = "/run/agent-sandbox/dns-cache.json";

/// Default maximum TTL (in seconds) for cached hostname entries.
pub const DEFAULT_MAX_TTL: u32 = 600;

/// Bump when the on-disk layout changes; a file with another version reads as
/// empty.
const CACHE_VERSION: u32 = 2;

/// Names remembered per IP; the least recently remembered is dropped first.
const MAX_NAMES_PER_IP: usize = 16;

/// Names the persisted file keeps in total; the soonest-expiring go first.
/// Bounds the file, which every `persist` rewrites, against a client
/// resolving names for many addresses.
const MAX_PERSISTED_NAMES: usize = 8192;

#[derive(Debug, Serialize, Deserialize)]
struct CacheFile<'a> {
    version: u32,
    /// Names per IP, least recently remembered first.
    entries: HashMap<Cow<'a, str>, Vec<CacheEntry<'a>>>,
}

#[derive(Debug, Serialize, Deserialize)]
struct CacheEntry<'a> {
    host: Cow<'a, str>,
    expires: f64,
}

fn read_cache_file(path: &Path) -> Option<CacheFile<'static>> {
    let raw = std::fs::read_to_string(path).ok()?;
    let file: CacheFile<'static> = serde_json::from_str(&raw).ok()?;
    (file.version == CACHE_VERSION).then_some(file)
}

/// Trim a persisted snapshot to [`MAX_NAMES_PER_IP`] names per IP (the least
/// recently remembered go first) and [`MAX_PERSISTED_NAMES`] names overall
/// (the soonest-expiring go first).
fn bound_snapshot(entries: &mut HashMap<Cow<'_, str>, Vec<CacheEntry<'_>>>) {
    for names in entries.values_mut() {
        let excess = names.len().saturating_sub(MAX_NAMES_PER_IP);
        names.drain(..excess);
    }

    let total: usize = entries.values().map(Vec::len).sum();
    let excess = total.saturating_sub(MAX_PERSISTED_NAMES);

    if excess == 0 {
        return;
    }

    let mut expiries: Vec<f64> = entries
        .values()
        .flatten()
        .map(|entry| entry.expires)
        .collect();

    expiries.sort_by(f64::total_cmp);
    let cutoff = expiries[excess - 1];

    entries.retain(|_, names| {
        names.retain(|entry| entry.expires > cutoff);
        !names.is_empty()
    });
}

struct LiveCacheEntry {
    host: String,
    expires: Instant,
}

/// One hostname currently mapped to an IP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedName {
    /// Normalized hostname.
    pub host: String,

    /// Seconds until the mapping expires, at least one.
    pub remaining_ttl: u32,
}

/// A [`CachedName`] borrowed from the cache that holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CachedNameRef<'a> {
    /// Normalized hostname.
    pub host: &'a str,

    /// Seconds until the mapping expires, at least one.
    pub remaining_ttl: u32,
}

impl From<CachedNameRef<'_>> for CachedName {
    fn from(name: CachedNameRef<'_>) -> Self {
        Self {
            host: name.host.to_owned(),
            remaining_ttl: name.remaining_ttl,
        }
    }
}

impl LiveCacheEntry {
    fn cached_name(&self, now: Instant) -> CachedNameRef<'_> {
        let remaining = self.expires.saturating_duration_since(now).as_secs();

        CachedNameRef {
            host: &self.host,
            remaining_ttl: u32::try_from(remaining).unwrap_or(u32::MAX).max(1),
        }
    }
}

/// In-memory IP→hostname cache, optionally persisted to a JSON file.
///
/// Entries expire after at most `max_ttl` seconds. When a path is configured
/// the cache persists on writes (via [`persist`](Self::persist)) and can be
/// reloaded from disk with [`reload`](Self::reload).
pub struct DnsCache {
    path: Option<PathBuf>,
    max_ttl: u32,
    /// Names per IP, least recently remembered first.
    entries: HashMap<String, Vec<LiveCacheEntry>>,
}

impl DnsCache {
    /// Create an empty cache with the given persistence path and max TTL.
    ///
    /// `path` of `None` disables persistence; `max_ttl` is clamped to at least
    /// one second.
    pub fn new(path: Option<impl AsRef<Path>>, max_ttl: u32) -> Self {
        Self {
            path: path.map(|p| p.as_ref().to_path_buf()),
            max_ttl: max_ttl.max(1),
            entries: HashMap::new(),
        }
    }

    /// Remember a hostname mapping in memory only: never writes to disk.
    pub fn remember_ephemeral(&mut self, ip: &str, hostname: &str, ttl: u32) {
        self.insert_entry(ip, hostname, ttl);
    }

    /// Shared validation, normalization, and insertion logic.
    ///
    /// Every name keeps its own expiry; remembering a name again refreshes it
    /// and makes it the most recent one for `ip`.
    fn insert_entry(&mut self, ip: &str, hostname: &str, ttl: u32) {
        let host = normalize_host(hostname);

        // The name came from a DNS question a sandbox chose: it must be a
        // plain hostname before it can reach a rule match or a prompt.
        if host.is_empty() || host == ip || !is_displayable_hostname(&host) {
            return;
        }

        let ttl = ttl.clamp(1, self.max_ttl);
        let now = Instant::now();
        self.prune_expired(now);

        let entry = LiveCacheEntry {
            host,
            expires: now + Duration::from_secs(u64::from(ttl)),
        };

        match self.entries.get_mut(ip) {
            Some(names) => {
                names.retain(|known| known.host != entry.host);

                if names.len() >= MAX_NAMES_PER_IP {
                    names.remove(0);
                }

                names.push(entry);
            }

            None => {
                self.entries.insert(ip.to_owned(), vec![entry]);
            }
        }

        evict_oldest(&mut self.entries, 4096, |names| {
            names.iter().map(|entry| entry.expires).max().unwrap_or(now)
        });
    }

    fn prune_expired(&mut self, now: Instant) {
        self.entries.retain(|_, names| {
            names.retain(|entry| entry.expires > now);
            !names.is_empty()
        });
    }

    /// Look up the most recently remembered live hostname for `ip`.
    ///
    /// Returns `None` when `ip` is unknown or all its names have expired.
    #[must_use]
    pub fn lookup(&self, ip: &str) -> Option<String> {
        self.live_names(ip).next().map(|name| name.host.to_owned())
    }

    /// Every live hostname mapped to `ip`, most recently remembered first.
    #[must_use]
    pub fn names(&self, ip: &str) -> Vec<CachedName> {
        self.live_names(ip).map(CachedName::from).collect()
    }

    /// Every live hostname mapped to `ip`, most recently remembered first,
    /// borrowed from the cache.
    pub fn live_names<'a>(&'a self, ip: &str) -> impl Iterator<Item = CachedNameRef<'a>> + use<'a> {
        let now = Instant::now();

        self.entries
            .get(ip)
            .into_iter()
            .flatten()
            .rev()
            .filter(move |entry| entry.expires > now)
            .map(move |entry| entry.cached_name(now))
    }

    /// Write every live entry to the cache file, merged with the unexpired
    /// entries already on disk. A cache without a path writes nothing.
    ///
    /// Callers that insert several mappings with
    /// [`remember_ephemeral`](Self::remember_ephemeral) call this once
    /// afterwards instead of paying one write per mapping.
    ///
    /// # Errors
    /// Returns the I/O error from reading-merging or writing the file.
    pub fn persist(&self) -> std::io::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };

        let now = Instant::now();
        let wall_now = unix_now();
        let mut entries: HashMap<Cow<'_, str>, Vec<CacheEntry<'_>>> = HashMap::new();

        // Merge existing unexpired disk entries so a writer with a partial
        // in-memory view does not drop unrelated mappings. Disk names this
        // cache also holds are superseded by the live ones appended below.
        if let Some(file) = read_cache_file(path) {
            for (ip, items) in file.entries {
                let live = self.entries.get(&*ip);

                let kept: Vec<CacheEntry<'_>> = items
                    .into_iter()
                    .filter(|item| {
                        item.expires > wall_now
                            && is_displayable_hostname(&item.host)
                            && !live.is_some_and(|names| {
                                names.iter().any(|entry| entry.host == item.host)
                            })
                    })
                    .collect();

                if !kept.is_empty() {
                    entries.insert(ip, kept);
                }
            }
        }

        for (ip, names) in &self.entries {
            let mut live = names.iter().filter(|entry| entry.expires > now).peekable();

            if live.peek().is_none() {
                continue;
            }

            entries
                .entry(Cow::Borrowed(ip.as_str()))
                .or_default()
                .extend(live.map(|entry| CacheEntry {
                    host: Cow::Borrowed(&entry.host),
                    expires: wall_now + entry.expires.duration_since(now).as_secs_f64(),
                }));
        }

        bound_snapshot(&mut entries);

        let snapshot = CacheFile {
            version: CACHE_VERSION,
            entries,
        };

        write_json_atomic(path, &snapshot)
    }

    /// Reload entries from disk, replacing the in-memory cache.
    ///
    /// A missing, unparseable, or differently versioned file leaves the cache
    /// unchanged.
    pub fn reload(&mut self) {
        let Some(file) = self.path.as_deref().and_then(read_cache_file) else {
            return;
        };

        let now = unix_now();
        self.entries.clear();

        for (ip, items) in file.entries {
            let names: Vec<LiveCacheEntry> = items
                .into_iter()
                .filter(|item| item.expires > now && is_displayable_hostname(&item.host))
                .map(|item| LiveCacheEntry {
                    host: item.host.into_owned(),
                    expires: Instant::now() + Duration::from_secs_f64(item.expires - now),
                })
                .collect();

            if !names.is_empty() {
                self.entries.insert(ip.into_owned(), names);
            }
        }
    }
}

struct LoadedFile {
    stamp: crate::internal::FileVersion,
    cache: DnsCache,
}

/// Parsed cache files by path, so a lookup parses the file only after it
/// changed. shortcut: one entry per distinct path is never dropped; production
/// uses a single path.
static LOADED_FILES: LazyLock<Mutex<HashMap<PathBuf, LoadedFile>>> = LazyLock::new(Mutex::default);

/// Run `read` on the parsed cache file (from `cache_path`, the
/// `AGENT_SANDBOX_DNS_CACHE` environment variable, or the default path).
///
/// The file is parsed again only when it changed since the previous read of
/// the same path. A missing file yields `None`.
fn with_loaded_cache<R>(cache_path: Option<&Path>, read: impl FnOnce(&DnsCache) -> R) -> Option<R> {
    let path = match cache_path {
        Some(path) => Cow::Borrowed(path),
        None => std::env::var_os("AGENT_SANDBOX_DNS_CACHE").map_or_else(
            || Cow::Borrowed(Path::new(DEFAULT_CACHE_PATH)),
            |value| Cow::Owned(PathBuf::from(value)),
        ),
    };

    let mut files = LOADED_FILES.lock().unwrap_or_else(PoisonError::into_inner);

    // The stamp is read before the file, so a write in between leaves an
    // older stamp on newer content and the next read reloads.
    let Ok(Some(stamp)) = crate::internal::FileVersion::of(&path) else {
        files.remove(&*path);
        return None;
    };

    if let Some(loaded) = files.get(&*path)
        && loaded.stamp == stamp
    {
        return Some(read(&loaded.cache));
    }

    let mut cache = DnsCache::new(Some(&path), DEFAULT_MAX_TTL);
    cache.reload();
    let result = read(&cache);
    files.insert(path.into_owned(), LoadedFile { stamp, cache });
    drop(files);
    Some(result)
}

/// One-shot lookup: load the DNS cache (from `cache_path`, the
/// `AGENT_SANDBOX_DNS_CACHE` environment variable, or the default path) and
/// return every live hostname for `ip`, most recently remembered first.
///
/// The file is parsed again only when it changed since the previous lookup of
/// the same path; a missing file reads as empty.
pub fn lookup_dns_names(ip: &str, cache_path: Option<&Path>) -> Vec<CachedName> {
    with_loaded_cache(cache_path, |cache| cache.names(ip)).unwrap_or_default()
}

/// The most recently remembered live hostname for `ip`, as
/// [`lookup_dns_names`] would list it first.
pub(crate) fn lookup_dns_name(ip: &str, cache_path: Option<&Path>) -> Option<CachedName> {
    with_loaded_cache(cache_path, |cache| {
        cache.live_names(ip).next().map(CachedName::from)
    })
    .flatten()
}
