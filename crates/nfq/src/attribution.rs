//! Session-scoped hostname attribution persisted across NFQUEUE restarts.
//!
//! A session is keyed by the agent scope cgroup path of the sandbox's
//! processes, which the kernel reports; a key taken from a process
//! environment would let one sandbox attribute names to another.

use std::{
    collections::BTreeMap,
    io,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use agent_sandbox_core::hosts::is_displayable_hostname;
use serde::{Deserialize, Serialize};

pub const SESSION_ATTRIBUTION_PATH: &str = "/run/agent-sandbox/session-attribution.json";
const FILE_VERSION: u32 = 3;
/// Mappings kept in total. Bounds memory, the file under `/run` and the
/// cost of rewriting it on every new mapping; a mapping beyond the bound is
/// simply not retained, so the flow is judged under the shared cache's newest
/// name instead.
const MAX_ENTRIES: usize = 4096;
/// Mappings one session may hold, so a single sandbox cannot use up the
/// table for the others.
const MAX_ENTRIES_PER_SESSION: usize = 512;
/// Longest session key retained; a key is a cgroup path.
const MAX_SESSION_ID_LEN: usize = 256;

// Session then IP, so lookups borrow both keys and snapshots are already
// sorted.
type Sessions = BTreeMap<String, BTreeMap<String, AttributedHost>>;

#[derive(Debug, Deserialize, Serialize)]
struct AttributionFile<S> {
    version: u32,
    entries: Vec<AttributionEntry<S>>,
}

#[derive(Debug, Deserialize, Serialize)]
struct AttributionEntry<S> {
    session_id: S,
    ip: S,
    hostname: S,
    /// Unix seconds after which the mapping no longer attributes.
    expires: f64,
}

#[derive(Debug)]
struct AttributedHost {
    hostname: String,
    expires: f64,
}

fn unix_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// Session-scoped retention of hostname mappings attributed to sandbox
/// connections. Each mapping expires with the DNS record it came from.
struct AttributionWriter {
    path: PathBuf,
    tmp_path: PathBuf,
    buf: Vec<u8>,
}

struct StreamingEntries<'a>(&'a Sessions);

impl Serialize for StreamingEntries<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq as _;
        let mut seq = serializer.serialize_seq(None)?;
        for (session_id, session) in self.0 {
            for (ip, host) in session {
                seq.serialize_element(&AttributionEntry {
                    session_id,
                    ip,
                    hostname: &host.hostname,
                    expires: host.expires,
                })?;
            }
        }
        seq.end()
    }
}

#[derive(Serialize)]
struct StreamingAttributionFile<'a> {
    version: u32,
    entries: StreamingEntries<'a>,
}

#[derive(Debug)]
pub struct SessionAttribution {
    entries: Sessions,
    /// A change is not yet on disk; the next remember retries the write.
    dirty: bool,
    /// The file the map persists to, its temp sibling, and a reusable JSON
    /// buffer. Its lock orders writes made outside the map's own lock, so an
    /// older snapshot never replaces a newer one.
    file: Arc<Mutex<AttributionWriter>>,
}

impl std::fmt::Debug for AttributionWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.path.fmt(f)
    }
}

impl SessionAttribution {
    /// Load attribution state from `path`; malformed, missing, and old-version
    /// files are treated as an empty map so network operation can continue.
    pub fn load(path: PathBuf) -> Self {
        let entries = std::fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<AttributionFile<String>>(&raw).ok())
            .filter(|file| file.version == FILE_VERSION)
            .and_then(|file| {
                let mut entries = Sessions::new();
                let mut count = 0;
                for entry in file.entries {
                    if !is_displayable_hostname(&entry.hostname) {
                        continue;
                    }
                    count += 1;
                    let host = AttributedHost {
                        hostname: entry.hostname,
                        expires: entry.expires,
                    };
                    if count > MAX_ENTRIES
                        || entries
                            .entry(entry.session_id)
                            .or_default()
                            .insert(entry.ip, host)
                            .is_some()
                    {
                        return None;
                    }
                }
                prune_expired(&mut entries, unix_now());
                Some(entries)
            })
            .unwrap_or_default();
        let tmp_path = path.with_extension("tmp");
        Self {
            entries,
            dirty: false,
            file: Arc::new(Mutex::new(AttributionWriter {
                path,
                tmp_path,
                buf: Vec::new(),
            })),
        }
    }

    /// Record the mapping in memory, marking the map dirty when it changed.
    fn update(&mut self, now: f64, session_id: &str, ip: &str, hostname: &str, ttl: u32) {
        if session_id.len() > MAX_SESSION_ID_LEN || !is_displayable_hostname(hostname) {
            return;
        }
        let expires = now + f64::from(ttl);
        let count = prune_expired(&mut self.entries, now);
        let session = match self.entries.get_mut(session_id) {
            Some(session) => session,
            None if count >= MAX_ENTRIES => return,
            None => self.entries.entry(session_id.to_owned()).or_default(),
        };
        if let Some(existing) = session.get_mut(ip) {
            if existing.hostname != hostname {
                hostname.clone_into(&mut existing.hostname);
            } else if expires <= existing.expires + 1.0 {
                return;
            }
            existing.expires = expires;
        } else {
            if count >= MAX_ENTRIES || session.len() >= MAX_ENTRIES_PER_SESSION {
                return;
            }
            session.insert(ip.to_owned(), AttributedHost {
                hostname: hostname.to_owned(),
                expires,
            });
        }
        self.dirty = true;
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The hostname this session last resolved for `ip`, while its record is
    /// still live.
    pub fn lookup(&self, session_id: &str, ip: &str) -> Option<&str> {
        let now = unix_now();
        self.entries
            .get(session_id)?
            .get(ip)
            .filter(|host| host.expires > now)
            .map(|host| host.hostname.as_str())
    }

    /// Serialize the map into `buf` when it has unwritten changes, marking it
    /// clean: the caller must write the result, and mark the map dirty again
    /// if that fails.
    fn write_snapshot(&mut self, buf: &mut Vec<u8>) -> io::Result<bool> {
        if !self.dirty {
            return Ok(false);
        }
        buf.clear();
        serde_json::to_writer(buf, &StreamingAttributionFile {
            version: FILE_VERSION,
            entries: StreamingEntries(&self.entries),
        })
        .map_err(io::Error::other)?;
        self.dirty = false;
        Ok(true)
    }
}

fn prune_expired(entries: &mut Sessions, now: f64) -> usize {
    let mut count = 0;
    entries.retain(|_, session| {
        session.retain(|_, host| host.expires > now);
        count += session.len();
        !session.is_empty()
    });
    count
}

/// Remember a mapping in `attribution` and persist a changed map without
/// holding the map's lock during the file write, so lookups of unrelated
/// flows are not stalled behind it.
///
/// Writers queue on one lock of their own and each takes its snapshot only
/// once it holds it, so the file always receives the newest state and a
/// concurrent writer finds nothing left to write.
///
/// # Errors
/// Returns the write error; the map stays dirty and the next remember retries.
pub fn remember_shared(
    attribution: &Mutex<SessionAttribution>,
    session_id: &str,
    ip: &str,
    hostname: &str,
    ttl: u32,
) -> io::Result<()> {
    let poisoned = || io::Error::other("hostname attribution lock poisoned");
    let file = {
        let mut map = attribution.lock().map_err(|_| poisoned())?;
        map.update(unix_now(), session_id, ip, hostname, ttl);
        if !map.dirty {
            return Ok(());
        }
        Arc::clone(&map.file)
    };
    let mut writer = file
        .lock()
        .map_err(|_| io::Error::other("attribution writer lock poisoned"))?;
    let wrote = attribution
        .lock()
        .map_err(|_| poisoned())?
        .write_snapshot(&mut writer.buf)?;
    if !wrote {
        return Ok(());
    }
    let result = (|| {
        if let Some(parent) = writer.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&writer.tmp_path, &writer.buf)?;
        std::fs::rename(&writer.tmp_path, &writer.path)
    })();
    if writer.buf.capacity() > 64 * 1024 {
        writer.buf.shrink_to(64 * 1024);
    }
    drop(writer);
    result.inspect_err(|_| {
        if let Ok(mut map) = attribution.lock() {
            map.dirty = true;
        }
    })
}
