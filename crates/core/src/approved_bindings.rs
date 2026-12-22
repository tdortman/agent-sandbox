//! Long-lived IP→hostname attribution hints from prior user approvals.
//!
//! Shown in prompts next to the names the DNS cache currently maps to the same
//! IP, so the user sees every name the destination may belong to. Policy
//! resolution must not consult this table.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};

use crate::{
    dns_cache::{evict_oldest, unix_now, write_json_atomic},
    hosts::{is_displayable_hostname, normalize_host},
};

/// Default on-disk approved-bindings location:
/// `/run/agent-sandbox/approved-bindings.json`.
pub const APPROVED_BINDINGS_PATH: &str = "/run/agent-sandbox/approved-bindings.json";

/// How long (in seconds) an approved binding is retained before it expires.
pub const APPROVED_BINDINGS_TTL_SECS: u64 = 30 * 24 * 60 * 60;

const FILE_VERSION: u32 = 1;
const MAX_ALIASES_PER_IP: usize = 16;

/// Addresses the table keeps; the one whose newest binding is oldest goes
/// first. Bounds memory and the file under `/run` against flows to many
/// addresses under one approved name.
const MAX_IPS: usize = 4096;

#[derive(Debug, Serialize, Deserialize)]
struct BindingsFile {
    version: u32,
    entries: HashMap<String, IpBindingEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct IpBindingEntry {
    hosts: HashMap<String, f64>,
}

#[derive(Clone)]
struct LiveIpBindings {
    hosts: HashMap<String, Instant>,
}

/// Long-lived IP→hostname attribution table persisted to a JSON file.
///
/// Used only for UI display when the DNS cache has expired; policy resolution
/// must not consult this table.
#[derive(Clone)]
pub struct ApprovedBindings {
    path: PathBuf,
    entries: HashMap<String, LiveIpBindings>,
}

impl ApprovedBindings {
    /// Load approved bindings from `path`, merging any existing entries.
    ///
    /// A missing or unreadable file yields an empty table rather than an error.
    pub fn load(path: impl AsRef<Path>) -> Self {
        let path = path.as_ref().to_path_buf();

        let mut bindings = Self {
            path,
            entries: HashMap::new(),
        };

        bindings.reload_from_disk();
        bindings
    }

    fn reload_from_disk(&mut self) {
        let Ok(raw) = std::fs::read_to_string(&self.path) else {
            return;
        };

        let Ok(file) = serde_json::from_str::<BindingsFile>(&raw) else {
            return;
        };

        if file.version != FILE_VERSION {
            return;
        }

        let wall_now = unix_now();
        let live_now = Instant::now();
        self.entries.clear();

        for (ip, item) in file.entries {
            let mut hosts = HashMap::new();

            for (host, expires) in item.hosts {
                if expires <= wall_now || !is_displayable_hostname(&host) {
                    continue;
                }

                let remaining = expires - wall_now;
                hosts.insert(host, live_now + Duration::from_secs_f64(remaining));
            }

            if !hosts.is_empty() {
                self.entries.insert(ip, LiveIpBindings { hosts });
            }
        }
    }

    /// Hostnames previously approved for `ip`, for UI attribution only.
    ///
    /// An IP can be shared by unrelated names, so these are other names the IP
    /// has been seen under, not names the current flow is known to be for.
    #[must_use]
    pub fn aliases<'a>(&'a self, ip: &str) -> Vec<&'a str> {
        let now = Instant::now();

        let Some(entry) = self.entries.get(ip) else {
            return Vec::new();
        };

        let mut aliases: Vec<_> = entry
            .hosts
            .iter()
            .filter(|(_, expires)| **expires > now)
            .map(|(host, _)| host.as_str())
            .filter(|host| !host.is_empty() && *host != ip)
            .collect();

        aliases.sort_unstable();
        aliases
    }

    /// Remember that `host` was approved for `ip`.
    pub fn record(&mut self, host: &str, ip: &str) {
        let host = normalize_host(host);

        if host.is_empty() || host == ip || !is_displayable_hostname(&host) {
            return;
        }

        let now = Instant::now();
        self.prune_expired(now);

        let expires = now + Duration::from_secs(APPROVED_BINDINGS_TTL_SECS);

        if let Some(entry) = self.entries.get_mut(ip) {
            entry.hosts.insert(host, expires);
        } else {
            let hosts = HashMap::from([(host, expires)]);
            self.entries.insert(ip.to_owned(), LiveIpBindings { hosts });
        }

        self.enforce_limits(ip);

        evict_oldest(&mut self.entries, MAX_IPS, |entry| {
            entry.hosts.values().max().copied().unwrap_or(now)
        });
    }

    fn prune_expired(&mut self, now: Instant) {
        self.entries.retain(|_, entry| {
            entry.hosts.retain(|_, expires| *expires > now);
            !entry.hosts.is_empty()
        });
    }

    fn enforce_limits(&mut self, ip: &str) {
        let Some(entry) = self.entries.get_mut(ip) else {
            return;
        };

        evict_oldest(&mut entry.hosts, MAX_ALIASES_PER_IP, |expires| *expires);
    }

    /// Save bindings to the JSON cache file at `self.path`.
    ///
    /// # Errors
    ///
    /// Returns `Err` if the parent directory cannot be created, the data cannot
    /// be serialized to JSON, or the atomic write (temp file + rename)
    /// fails.
    pub fn save(&self) -> std::io::Result<()> {
        self.snapshot().save(&self.path)
    }

    /// Snapshot under the lock, then merge and write without blocking lookups.
    ///
    /// # Errors
    /// Returns a lock error or the same errors as [`Self::save`].
    pub fn save_shared(shared: &std::sync::Mutex<Self>) -> std::io::Result<()> {
        let bindings = shared
            .lock()
            .map_err(|_| std::io::Error::other("approved bindings lock poisoned"))?;
        let snapshot = bindings.snapshot();
        let path = bindings.path.clone();
        drop(bindings);
        snapshot.save(&path)
    }

    fn snapshot(&self) -> BindingsFile {
        let now = Instant::now();
        let wall_now = unix_now();
        let mut entries = HashMap::with_capacity(self.entries.len());

        for (ip, entry) in &self.entries {
            let mut hosts = HashMap::with_capacity(entry.hosts.len());

            for (host, expires) in &entry.hosts {
                if *expires <= now {
                    continue;
                }

                let remaining = expires.duration_since(now).as_secs_f64();
                hosts.insert(host.clone(), wall_now + remaining);
            }

            if !hosts.is_empty() {
                entries.insert(ip.clone(), IpBindingEntry { hosts });
            }
        }

        BindingsFile {
            version: FILE_VERSION,
            entries,
        }
    }
}

impl BindingsFile {
    fn save(mut self, path: &Path) -> std::io::Result<()> {
        if let Ok(raw) = std::fs::read_to_string(path)
            && let Ok(file) = serde_json::from_str::<Self>(&raw)
        {
            let wall_now = unix_now();

            for (ip, mut item) in file.entries {
                item.hosts.retain(|_, expires| *expires > wall_now);
                if item.hosts.is_empty() {
                    continue;
                }

                match self.entries.entry(ip) {
                    std::collections::hash_map::Entry::Occupied(mut slot) => {
                        for (host, expires) in item.hosts {
                            slot.get_mut().hosts.entry(host).or_insert(expires);
                        }
                    }
                    std::collections::hash_map::Entry::Vacant(slot) => {
                        slot.insert(item);
                    }
                }
            }
        }

        bound_entries(&mut self.entries);
        write_json_atomic(path, &self)
    }
}

/// Trim a snapshot to [`MAX_ALIASES_PER_IP`] hosts per address and
/// [`MAX_IPS`] addresses; the soonest-expiring go first.
fn bound_entries(entries: &mut HashMap<String, IpBindingEntry>) {
    for entry in entries.values_mut() {
        if entry.hosts.len() > MAX_ALIASES_PER_IP {
            let mut expiries: Vec<f64> = entry.hosts.values().copied().collect();
            expiries.sort_by(f64::total_cmp);
            let cutoff = expiries[expiries.len() - MAX_ALIASES_PER_IP - 1];
            entry.hosts.retain(|_, expires| *expires > cutoff);
        }
    }

    if entries.len() > MAX_IPS {
        let mut newest: Vec<f64> = entries
            .values()
            .map(|entry| entry.hosts.values().copied().fold(0.0, f64::max))
            .collect();

        newest.sort_by(f64::total_cmp);
        let cutoff = newest[newest.len() - MAX_IPS - 1];
        entries.retain(|_, entry| entry.hosts.values().copied().fold(0.0, f64::max) > cutoff);
    }
}
