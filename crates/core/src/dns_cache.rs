//! Shared IP→hostname cache populated by the DNS forwarder.

use std::{
    collections::HashMap,
    os::unix::fs::MetadataExt,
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

pub(crate) fn evict_oldest<K: Clone + Eq + std::hash::Hash, V>(
    map: &mut HashMap<K, V>,
    max_entries: usize,
    timestamp: impl Fn(&V) -> Instant,
) {
    while map.len() > max_entries {
        let Some(oldest_key) = map
            .iter()
            .min_by_key(|(_, value)| timestamp(value))
            .map(|(key, _)| key.clone())
        else {
            break;
        };

        map.remove(&oldest_key);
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
/// Bounds the file, which every `remember` rewrites, against a client
/// resolving names for many addresses.
const MAX_PERSISTED_NAMES: usize = 8192;

#[derive(Debug, Serialize, Deserialize)]
struct CacheFile {
    version: u32,
    /// Names per IP, least recently remembered first.
    entries: HashMap<String, Vec<CacheEntry>>,
}

#[derive(Debug, Serialize, Deserialize)]
struct CacheEntry {
    host: String,
    expires: f64,
}

/// Trim a persisted snapshot to [`MAX_NAMES_PER_IP`] names per IP (the least
/// recently remembered go first) and [`MAX_PERSISTED_NAMES`] names overall
/// (the soonest-expiring go first).
fn bound_snapshot(entries: &mut HashMap<String, Vec<CacheEntry>>) {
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

impl LiveCacheEntry {
    fn cached_name(&self, now: Instant) -> CachedName {
        let remaining = self.expires.saturating_duration_since(now).as_secs();

        CachedName {
            host: self.host.clone(),
            remaining_ttl: u32::try_from(remaining).unwrap_or(u32::MAX).max(1),
        }
    }
}

/// In-memory IP→hostname cache, optionally persisted to a JSON file.
///
/// Entries expire after at most `max_ttl` seconds. When a path is configured
/// the cache persists on writes (via [`remember`](Self::remember)) and can be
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

    /// Remember a hostname mapping and persist it to disk when a path is set.
    ///
    /// Persistence failures are silently ignored: the in-memory entry still
    /// serves lookups until it expires.
    pub fn remember(&mut self, ip: &str, hostname: &str, ttl: u32) {
        self.insert_entry(ip, hostname, ttl);

        if self.path.is_some() {
            let _ = self.persist();
        }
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

        let names = self.entries.entry(ip.to_string()).or_default();
        names.retain(|entry| entry.host != host);

        if names.len() >= MAX_NAMES_PER_IP {
            names.remove(0);
        }

        names.push(LiveCacheEntry {
            host,
            expires: now + Duration::from_secs(u64::from(ttl)),
        });

        evict_oldest(&mut self.entries, 4096, |names| {
            names
                .iter()
                .map(|entry| entry.expires)
                .max()
                .unwrap_or_else(Instant::now)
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
        self.names(ip).into_iter().next().map(|name| name.host)
    }

    /// Every live hostname mapped to `ip`, most recently remembered first.
    #[must_use]
    pub fn names(&self, ip: &str) -> Vec<CachedName> {
        let now = Instant::now();

        self.entries.get(ip).map_or_else(Vec::new, |names| {
            names
                .iter()
                .rev()
                .filter(|entry| entry.expires > now)
                .map(|entry| entry.cached_name(now))
                .collect()
        })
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
        let mut entries: HashMap<String, Vec<CacheEntry>> = HashMap::new();

        // Merge existing unexpired disk entries so a writer with a partial
        // in-memory view does not drop unrelated mappings. Disk names this
        // cache also holds are superseded by the live ones appended below.
        if let Ok(raw) = std::fs::read_to_string(path)
            && let Ok(file) = serde_json::from_str::<CacheFile>(&raw)
            && file.version == CACHE_VERSION
        {
            for (ip, items) in file.entries {
                let live = self.entries.get(&ip);

                let kept: Vec<CacheEntry> = items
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
            for entry in names.iter().filter(|entry| entry.expires > now) {
                let remaining = entry.expires.duration_since(now).as_secs_f64();

                entries.entry(ip.clone()).or_default().push(CacheEntry {
                    host: entry.host.clone(),
                    expires: wall_now + remaining,
                });
            }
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
        let Some(path) = &self.path else {
            return;
        };

        let Ok(raw) = std::fs::read_to_string(path) else {
            return;
        };

        let Ok(file) = serde_json::from_str::<CacheFile>(&raw) else {
            return;
        };

        if file.version != CACHE_VERSION {
            return;
        }

        let now = unix_now();
        self.entries.clear();

        for (ip, items) in file.entries {
            let names: Vec<LiveCacheEntry> = items
                .into_iter()
                .filter(|item| item.expires > now && is_displayable_hostname(&item.host))
                .map(|item| LiveCacheEntry {
                    host: item.host,
                    expires: Instant::now() + Duration::from_secs_f64(item.expires - now),
                })
                .collect();

            if !names.is_empty() {
                self.entries.insert(ip, names);
            }
        }
    }
}

/// What identifies one version of the cache file: the writer replaces it
/// atomically, so a new write changes the inode, and the kernel's
/// fine-grained timestamps separate writes that follow a stat.
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    inode: u64,
    modified: SystemTime,
    len: u64,
}

impl FileStamp {
    fn of(path: &Path) -> Option<Self> {
        let metadata = std::fs::metadata(path).ok()?;

        Some(Self {
            inode: metadata.ino(),
            modified: metadata.modified().ok()?,
            len: metadata.len(),
        })
    }
}

struct LoadedFile {
    stamp: FileStamp,
    cache: DnsCache,
}

/// Parsed cache files by path, so a lookup parses the file only after it
/// changed. shortcut: one entry per distinct path is never dropped; production
/// uses a single path.
static LOADED_FILES: LazyLock<Mutex<HashMap<PathBuf, LoadedFile>>> = LazyLock::new(Mutex::default);

/// One-shot lookup: load the DNS cache (from `cache_path`, the
/// `AGENT_SANDBOX_DNS_CACHE` environment variable, or the default path) and
/// return every live hostname for `ip`, most recently remembered first.
///
/// The file is parsed again only when it changed since the previous lookup of
/// the same path; a missing file reads as empty.
pub fn lookup_dns_names(ip: &str, cache_path: Option<&Path>) -> Vec<CachedName> {
    let path = cache_path
        .map(std::path::Path::to_path_buf)
        .or_else(|| {
            std::env::var("AGENT_SANDBOX_DNS_CACHE")
                .ok()
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CACHE_PATH));

    let mut files = LOADED_FILES.lock().unwrap_or_else(PoisonError::into_inner);

    // The stamp is read before the file, so a write in between leaves an
    // older stamp on newer content and the next lookup reloads.
    let Some(stamp) = FileStamp::of(&path) else {
        files.remove(&path);
        return Vec::new();
    };

    if let Some(loaded) = files.get(&path)
        && loaded.stamp == stamp
    {
        return loaded.cache.names(ip);
    }

    let mut cache = DnsCache::new(Some(&path), DEFAULT_MAX_TTL);
    cache.reload();
    let names = cache.names(ip);
    files.insert(path, LoadedFile { stamp, cache });
    names
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, time::Duration};

    use super::{
        CacheEntry, CacheFile, DnsCache, MAX_NAMES_PER_IP, MAX_PERSISTED_NAMES, bound_snapshot,
        lookup_dns_names, unix_now,
    };

    #[test]
    fn persisted_cache_uses_wall_clock_expiry() {
        let dir = tempfile::tempdir().expect("create temp dir for dns cache test");
        let path = dir.path().join("dns-cache.json");
        let before = unix_now();
        let mut cache = DnsCache::new(Some(&path), 300);
        cache.remember("104.18.32.47", "example.com", 60);
        let raw = std::fs::read_to_string(&path).expect("read persisted dns cache file");
        let file: CacheFile = serde_json::from_str(&raw).expect("parse persisted dns cache json");

        let entry = file
            .entries
            .get("104.18.32.47")
            .and_then(|names| names.first())
            .expect("cache file should contain 104.18.32.47 entry");

        assert_eq!(entry.host, "example.com");
        assert!(entry.expires > before + 1.0);
    }

    #[test]
    fn lookup_reads_hostname_from_persisted_cache() {
        let dir = tempfile::tempdir().expect("create temp dir for dns cache test");
        let path = dir.path().join("dns-cache.json");
        let mut writer = DnsCache::new(Some(&path), 300);
        writer.remember("104.18.32.47", "Example.COM.", 60);
        let mut reader = DnsCache::new(Some(&path), 300);
        reader.reload();

        assert_eq!(
            reader.lookup("104.18.32.47"),
            Some("example.com".to_string())
        );
    }

    #[test]
    fn reload_picks_up_new_entries_without_recreating_cache() {
        let dir = tempfile::tempdir().expect("create temp dir for dns cache test");
        let path = dir.path().join("dns-cache.json");
        let mut writer = DnsCache::new(Some(&path), 300);
        writer.remember("10.0.0.1", "first.example", 60);
        let mut reader = DnsCache::new(Some(&path), 300);
        reader.reload();
        assert_eq!(reader.lookup("10.0.0.1"), Some("first.example".to_string()));
        assert!(reader.lookup("10.0.0.2").is_none());
        writer.remember("10.0.0.2", "second.example", 60);
        reader.reload();
        assert_eq!(reader.lookup("10.0.0.1"), Some("first.example".to_string()));

        assert_eq!(
            reader.lookup("10.0.0.2"),
            Some("second.example".to_string())
        );
    }

    #[test]
    fn lookup_without_reload_returns_none_for_disk_only_entries() {
        let dir = tempfile::tempdir().expect("create temp dir for dns cache test");
        let path = dir.path().join("dns-cache.json");
        let mut writer = DnsCache::new(Some(&path), 300);
        writer.remember("10.0.0.3", "disk-only.example", 60);
        let reader = DnsCache::new(Some(&path), 300);

        // Without reload(), lookup() only sees in-memory entries.
        assert!(reader.lookup("10.0.0.3").is_none());
    }

    #[test]
    fn remember_ephemeral_does_not_touch_disk() {
        let dir = tempfile::tempdir().expect("create temp dir for dns cache test");
        let path = dir.path().join("dns-cache.json");
        let mut cache = DnsCache::new(Some(&path), 300);
        assert!(!path.exists());
        cache.remember_ephemeral("10.0.0.1", "ephemeral.example", 60);

        // Memory-only: no file should exist.
        assert!(!path.exists(), "ephemeral remember created a cache file");

        // The mapping IS usable from this instance.
        assert_eq!(
            cache.lookup("10.0.0.1"),
            Some("ephemeral.example".to_string())
        );

        // A second instance cannot see it (never persisted).
        let mut reader = DnsCache::new(Some(&path), 300);

        reader.reload();
        assert!(reader.lookup("10.0.0.1").is_none());
    }

    #[test]
    fn two_writers_preserve_both_mappings() {
        let dir = tempfile::tempdir().expect("create temp dir for dns cache test");
        let path = dir.path().join("dns-cache.json");

        // Writer A knows about IP 1.
        let mut writer_a = DnsCache::new(Some(&path), 300);

        writer_a.remember("192.168.1.1", "host-a.example", 60);

        // Writer B knows only about IP 2.  Without merge, its persist would
        // drop the host-a mapping.
        let mut writer_b = DnsCache::new(Some(&path), 300);

        writer_b.reload();
        writer_b.remember("192.168.1.2", "host-b.example", 60);

        // Both mappings survive on disk.
        let raw = std::fs::read_to_string(&path).expect("read persisted dns cache file");

        let file: CacheFile = serde_json::from_str(&raw).expect("parse persisted dns cache json");
        assert_eq!(file.entries.len(), 2, "expected both IPs in cache file");

        assert_eq!(
            file.entries
                .get("192.168.1.1")
                .and_then(|names| names.first())
                .map(|e| &*e.host),
            Some("host-a.example")
        );

        assert_eq!(
            file.entries
                .get("192.168.1.2")
                .and_then(|names| names.first())
                .map(|e| &*e.host),
            Some("host-b.example")
        );
    }

    #[test]
    fn expired_entries_removed_on_next_insert() {
        let mut cache = DnsCache::new(None::<std::path::PathBuf>, 1);
        cache.remember_ephemeral("10.0.0.1", "first.example", 1);
        cache.remember_ephemeral("10.0.0.2", "second.example", 1);
        assert_eq!(cache.entries.len(), 2);
        std::thread::sleep(Duration::from_millis(1_100));
        cache.remember_ephemeral("10.0.0.3", "third.example", 1);
        assert_eq!(cache.entries.len(), 1);
        assert!(cache.lookup("10.0.0.3").is_some());
    }

    #[test]
    fn two_names_for_one_ip_are_both_kept_most_recent_first() {
        let mut cache = DnsCache::new(None::<std::path::PathBuf>, 300);
        cache.remember_ephemeral("203.0.113.7", "first.example", 60);
        cache.remember_ephemeral("203.0.113.7", "second.example", 300);

        let names = cache.names("203.0.113.7");
        let hosts: Vec<&str> = names.iter().map(|name| name.host.as_str()).collect();
        assert_eq!(hosts, ["second.example", "first.example"]);
        assert!(names[0].remaining_ttl > 60, "each name keeps its own TTL");
        assert!(names[1].remaining_ttl <= 60);
        assert_eq!(
            cache.lookup("203.0.113.7"),
            Some("second.example".to_string())
        );

        cache.remember_ephemeral("203.0.113.7", "first.example", 60);
        assert_eq!(
            cache.lookup("203.0.113.7"),
            Some("first.example".to_string())
        );
    }

    #[test]
    fn expired_name_is_dropped_while_other_name_survives() {
        let mut cache = DnsCache::new(None::<std::path::PathBuf>, 300);
        cache.remember_ephemeral("203.0.113.7", "short.example", 1);
        cache.remember_ephemeral("203.0.113.7", "long.example", 300);
        std::thread::sleep(Duration::from_millis(1_100));

        let hosts: Vec<String> = cache
            .names("203.0.113.7")
            .into_iter()
            .map(|name| name.host)
            .collect();

        assert_eq!(hosts, ["long.example"]);
    }

    #[test]
    fn persisted_names_survive_reload_in_order() {
        let dir = tempfile::tempdir().expect("create temp dir for dns cache test");
        let path = dir.path().join("dns-cache.json");
        let mut writer = DnsCache::new(Some(&path), 300);
        writer.remember("203.0.113.7", "first.example", 60);
        writer.remember("203.0.113.7", "second.example", 60);

        let mut other_writer = DnsCache::new(Some(&path), 300);
        other_writer.remember("203.0.113.7", "third.example", 60);

        let mut reader = DnsCache::new(Some(&path), 300);
        reader.reload();
        let hosts: Vec<String> = reader
            .names("203.0.113.7")
            .into_iter()
            .map(|name| name.host)
            .collect();

        assert_eq!(hosts, ["third.example", "second.example", "first.example"]);
    }

    #[test]
    fn old_format_file_reads_as_empty() {
        let dir = tempfile::tempdir().expect("create temp dir for dns cache test");
        let path = dir.path().join("dns-cache.json");
        let expires = unix_now() + 60.0;
        std::fs::write(
            &path,
            format!(
                r#"{{"version":1,"entries":{{"203.0.113.7":{{"host":"old.example","expires":{expires}}}}}}}"#
            ),
        )
        .expect("write old-format cache");

        let mut reader = DnsCache::new(Some(&path), 300);
        reader.reload();
        assert!(reader.lookup("203.0.113.7").is_none());

        reader.remember("203.0.113.7", "new.example", 60);
        assert_eq!(
            reader.lookup("203.0.113.7"),
            Some("new.example".to_string())
        );
    }

    #[test]
    fn lookup_reparses_the_file_only_after_it_changed() {
        let dir = tempfile::tempdir().expect("create temp dir for dns cache test");
        let path = dir.path().join("dns-cache.json");
        let mut writer = DnsCache::new(Some(&path), 300);
        writer.remember("10.0.0.1", "first.example", 60);

        let names = |ip| lookup_dns_names(ip, Some(&path));
        assert_eq!(names("10.0.0.1")[0].host, "first.example");

        // Same inode, length and mtime: nothing marks this file as changed.
        let modified = std::fs::metadata(&path)
            .and_then(|metadata| metadata.modified())
            .expect("cache file mtime");
        let raw = std::fs::read_to_string(&path).expect("read cache file");
        std::fs::write(&path, raw.replace("first.example", "other.example"))
            .expect("rewrite cache file in place");
        std::fs::File::options()
            .write(true)
            .open(&path)
            .and_then(|file| file.set_modified(modified))
            .expect("restore mtime");
        assert_eq!(names("10.0.0.1")[0].host, "first.example");

        // An atomic rewrite changes the file's identity and is read again.
        writer.remember("10.0.0.2", "second.example", 60);
        assert_eq!(names("10.0.0.2")[0].host, "second.example");
        std::fs::remove_file(&path).expect("remove cache file");
        assert_eq!(names("10.0.0.2"), Vec::new());
    }

    #[test]
    fn names_that_are_not_plain_hostnames_are_not_remembered() {
        let mut cache = DnsCache::new(None::<std::path::PathBuf>, 300);

        for name in [
            "bad host.example",
            "good.example?.evil.example",
            "a#b.example",
            "x\\032y.example",
            "10.1.2.3",
            "line\nbreak.example",
        ] {
            cache.remember_ephemeral("203.0.113.7", name, 60);
        }

        cache.remember_ephemeral("203.0.113.7", &format!("{}.example", "a".repeat(64)), 60);
        assert_eq!(cache.names("203.0.113.7"), Vec::new());

        cache.remember_ephemeral("203.0.113.7", "fine.example", 60);
        assert_eq!(
            cache.lookup("203.0.113.7"),
            Some("fine.example".to_string())
        );
    }

    #[test]
    fn persisted_file_stays_bounded_per_ip_and_overall() {
        let dir = tempfile::tempdir().expect("create temp dir for dns cache test");
        let path = dir.path().join("dns-cache.json");

        // Many names for one address: memory keeps 16, and the disk merge
        // must not accumulate the ones memory dropped.
        let mut writer = DnsCache::new(Some(&path), 300);
        for index in 0..(MAX_NAMES_PER_IP * 3) {
            writer.remember("203.0.113.7", &format!("n{index}.example"), 60);
        }

        let mut entries = HashMap::new();
        let overfull = u32::try_from(MAX_PERSISTED_NAMES).expect("bound fits u32") + 100;
        for index in 0..overfull {
            entries.insert(format!("10.0.{}.{}", index / 256, index % 256), vec![
                CacheEntry {
                    host: format!("h{index}.example"),
                    expires: unix_now() + 1.0 + f64::from(index),
                },
            ]);
        }

        bound_snapshot(&mut entries);
        assert_eq!(entries.len(), MAX_PERSISTED_NAMES);
        assert!(
            !entries.contains_key("10.0.0.0"),
            "soonest-expiring is dropped first"
        );

        let mut reader = DnsCache::new(Some(&path), 300);
        reader.reload();
        assert_eq!(reader.names("203.0.113.7").len(), MAX_NAMES_PER_IP);
    }
}
