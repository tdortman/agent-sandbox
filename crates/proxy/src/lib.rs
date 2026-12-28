//! The transparent agent-sandbox HTTP proxy.
//!
//! The proxy terminates downstream HTTP/1.x and HTTP/2 (TCP) and HTTP/3
//! (QUIC) connections, claims each intercepted flow with policyd, and
//! relays approved requests through separately controlled upstream
//! connections. Policy decisions are made by the policyd service over the
//! [`policy`] RPC client; certificate and ECH issuance are handled by the
//! [`cert`] and [`ech_state`] modules; [`alt_svc`] tracks validated
//! `Alt-Svc` mappings; [`semantic`] owns protocol-independent request and
//! response values shared by both backends.

/// Install `ring` as the process-level rustls crypto provider.
///
/// Compiling both the `ring` and `aws_lc_rs` rustls features stops rustls
/// from inferring a provider from crate features, while rama's TLS builders
/// still ask for the process-level default. Every rustls config in this crate
/// selects `ring` explicitly, so the default keeps rama aligned with them.
pub fn install_process_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

pub mod alt_svc;
pub mod cert;
pub mod ech_state;
pub mod http3;
pub mod policy;
pub mod readahead;
pub mod remote;
pub mod semantic;
pub mod tcp_backend;
pub mod verdict_cache;

/// Concurrent downstream connection caps.
///
/// Every downstream connection (TCP of any protocol, QUIC association) holds
/// a file descriptor, buffers and often an upstream connection for as long as
/// it lives, and the sandbox that opened it decides how long that is: a
/// trickled request body, a stalled response or a request left in progress
/// keeps a connection open indefinitely. Each owner (the cgroup of the
/// process that opened the flow) therefore gets a fixed number of concurrent
/// connections, and connections without an owner share one bucket of the same
/// kind. A connection over the cap is refused, and the refusal is logged at
/// most once per owner per interval.
pub mod conn_limit {
    use std::{
        collections::HashMap,
        path::Path,
        sync::{Arc, Mutex, PoisonError},
        time::{Duration, Instant},
    };

    use tokio::sync::{OwnedSemaphorePermit, Semaphore};
    use tracing::warn;

    /// Concurrent downstream connections one sandbox may hold. Real agents keep
    /// tens; a build or a crawler with hundreds of parallel fetches still fits.
    pub const MAX_CONNECTIONS_PER_OWNER: u32 = 256;

    /// Concurrent downstream connections shared by every flow without an owner.
    pub const MAX_UNATTRIBUTED_CONNECTIONS: u32 = 256;

    /// Shortest time between two logged refusals for one owner.
    const REFUSAL_LOG_INTERVAL: Duration = Duration::from_secs(30);

    /// The caps and the live connection counts of one proxy.
    #[derive(Debug, Clone)]
    pub struct ConnectionLimits {
        per_owner: usize,
        unattributed: usize,
        slots: Arc<Mutex<Slots>>,
    }

    #[derive(Debug, Default)]
    struct Slots {
        owners: HashMap<Arc<Path>, Slot>,
        /// The bucket shared by every flow without an owner.
        unattributed: Option<Slot>,
    }

    #[derive(Debug)]
    struct Slot {
        permits: Arc<Semaphore>,
        last_logged: Option<Instant>,
        refused_since_logged: u64,
    }

    impl Slot {
        fn new(limit: usize) -> Self {
            Self {
                permits: Arc::new(Semaphore::new(limit)),
                last_logged: None,
                refused_since_logged: 0,
            }
        }

        /// Idle once only the table holds its semaphore and its refusal log
        /// interval has passed.
        fn is_idle(&self, now: Instant) -> bool {
            Arc::strong_count(&self.permits) == 1
                && self
                    .last_logged
                    .is_none_or(|logged| now.duration_since(logged) >= REFUSAL_LOG_INTERVAL)
        }

        fn admit(
            &mut self,
            owner: Option<&Path>,
            limit: usize,
            now: Instant,
        ) -> Option<ConnectionPermit> {
            if let Ok(permit) = Arc::clone(&self.permits).try_acquire_owned() {
                return Some(ConnectionPermit { _permit: permit });
            }

            self.refused_since_logged += 1;
            let due = self
                .last_logged
                .is_none_or(|logged| now.duration_since(logged) >= REFUSAL_LOG_INTERVAL);
            if due {
                warn!(
                    owner = ?owner,
                    limit,
                    refused = self.refused_since_logged,
                    "refusing downstream connection: the sandbox is at its concurrent connection cap"
                );
                self.last_logged = Some(now);
                self.refused_since_logged = 0;
            }

            None
        }
    }

    /// One admitted downstream connection; the slot frees when this drops.
    #[derive(Debug)]
    pub struct ConnectionPermit {
        _permit: OwnedSemaphorePermit,
    }

    impl ConnectionLimits {
        /// Caps of `per_owner` connections for every owner and `unattributed`
        /// for all flows without one.
        #[must_use]
        pub fn new(per_owner: usize, unattributed: usize) -> Self {
            Self {
                per_owner,
                unattributed,
                slots: Arc::default(),
            }
        }

        /// Admit one connection of `owner`, or `None` when its cap is reached.
        /// A refusal is logged at most once per owner per interval.
        #[must_use]
        pub fn admit(&self, owner: Option<&Arc<Path>>) -> Option<ConnectionPermit> {
            let now = Instant::now();
            let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);

            slots.owners.retain(|_, slot| !slot.is_idle(now));
            slots.unattributed.take_if(|slot| slot.is_idle(now));

            let Some(path) = owner else {
                let limit = self.unattributed;
                return slots
                    .unattributed
                    .get_or_insert_with(|| Slot::new(limit))
                    .admit(None, limit, now);
            };
            let limit = self.per_owner;
            // Only an owner's first connection stores its path in the table.
            let slot = match slots.owners.get_mut(path) {
                Some(slot) => slot,
                None => slots
                    .owners
                    .entry(Arc::clone(path))
                    .or_insert_with(|| Slot::new(limit)),
            };
            slot.admit(Some(path), limit, now)
        }
    }

    #[cfg(test)]
    mod tests {
        use std::{path::Path, sync::Arc};

        use super::ConnectionLimits;

        #[test]
        fn caps_each_owner_and_the_unattributed_bucket_and_frees_slots() {
            let limits = ConnectionLimits::new(1, 2);
            let owner: Arc<Path> = Arc::from(Path::new("/cgroup/a.scope"));
            let other: Arc<Path> = Arc::from(Path::new("/cgroup/b.scope"));

            let held = limits.admit(Some(&owner));
            assert!(held.is_some());
            assert!(limits.admit(Some(&owner)).is_none());
            assert!(limits.admit(Some(&other)).is_some());

            let unattributed = [limits.admit(None), limits.admit(None)];
            assert!(unattributed.iter().all(Option::is_some));
            assert!(limits.admit(None).is_none());

            drop(held);
            assert!(limits.admit(Some(&owner)).is_some());
        }
    }
}

/// Freezer state of a flow owner's cgroup.
///
/// Policyd freezes the whole sandbox while an approval is pending. Frozen
/// processes run no userspace code, so a deadline that waits on the client
/// must not count the time the owner spends frozen.
pub mod freeze {
    use std::{
        collections::BTreeSet,
        path::{Path, PathBuf},
        sync::LazyLock,
        time::Duration,
    };

    use tokio::{sync::watch, time::Instant};

    /// The cgroups policyd holds frozen, as it last published them. Without a
    /// subscriber it stays empty, which counts every owner as running.
    static FROZEN: LazyLock<watch::Sender<BTreeSet<PathBuf>>> =
        LazyLock::new(|| watch::Sender::new(BTreeSet::new()));

    /// Replace the set of frozen cgroups with policyd's latest publication.
    pub fn publish_frozen_cgroups(cgroups: BTreeSet<PathBuf>) {
        FROZEN.send_if_modified(|current| {
            let changed = *current != cgroups;

            if changed {
                *current = cgroups;
            }

            changed
        });
    }

    fn holds(frozen: &BTreeSet<PathBuf>, cgroup: &Path) -> bool {
        cgroup.ancestors().any(|dir| frozen.contains(dir))
    }

    /// A view of the frozen set that reports its changes.
    pub struct FreezeWatch {
        frozen: watch::Receiver<BTreeSet<PathBuf>>,
    }

    impl FreezeWatch {
        /// A view that has seen the set as of now.
        #[must_use]
        pub fn new() -> Self {
            Self {
                frozen: FROZEN.subscribe(),
            }
        }

        /// Whether a freeze is requested on the cgroup or an ancestor as of
        /// now. It also marks that set as seen, so a
        /// [`changed`](Self::changed) after it resolves for every change since
        /// the read and never for the set read here.
        pub fn frozen(&mut self, cgroup: &Path) -> bool {
            holds(&self.frozen.borrow_and_update(), cgroup)
        }

        /// Resolves once the frozen set changed since the last
        /// [`frozen`](Self::frozen) read.
        pub async fn changed(&mut self) {
            // The set lives in a static, so its sender never goes away.
            let _ = self.frozen.changed().await;
        }
    }

    impl Default for FreezeWatch {
        fn default() -> Self {
            Self::new()
        }
    }

    /// Resolves once `owner_cgroup` has run for `budget`.
    ///
    /// Time the owner spends frozen does not count; `None` counts all time.
    /// While the owner is thawed this sleeps out what is left, and while it is
    /// frozen it waits for the set to change.
    pub async fn unfrozen_for(owner_cgroup: Option<&Path>, budget: Duration) {
        let Some(owner) = owner_cgroup else {
            tokio::time::sleep(budget).await;
            return;
        };
        let mut freeze = FreezeWatch::new();
        let mut remaining = budget;

        loop {
            if freeze.frozen(owner) {
                freeze.changed().await;
                continue;
            }

            let thawed_at = Instant::now();

            tokio::select! {
                () = tokio::time::sleep(remaining) => return,
                () = freeze.changed() => remaining = remaining.saturating_sub(thawed_at.elapsed()),
            }
        }
    }

    /// Mark `cgroup` (or a synthetic remote-session freeze key) frozen or
    /// running.
    pub fn set_remote_frozen(key: &Path, frozen: bool) {
        FROZEN.send_modify(|set| {
            if frozen {
                set.insert(key.to_path_buf());
            } else {
                set.remove(key);
            }
        });
    }
}

/// Client identities scoped to exact upstream HTTPS origins.
pub mod upstream_tls {
    use std::{
        collections::HashMap,
        path::{Path, PathBuf},
        sync::Arc,
    };

    use rama_core::error::{BoxError, BoxErrorExt};
    use rustls::{
        client::ResolvesClientCert,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
        sign::{CertifiedKey, SingleCertAndKey},
    };
    use serde::Deserialize;

    /// Client credentials loaded once at startup and shared by both upstream
    /// backends.
    #[derive(Default)]
    pub struct UpstreamClientIdentities {
        identities: HashMap<String, Arc<dyn ResolvesClientCert>>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ClientIdentityFiles {
        origin: String,
        certificate: PathBuf,
        private_key: PathBuf,
    }

    impl UpstreamClientIdentities {
        /// Load a JSON array of origins and PEM certificate/private-key paths.
        /// Relative paths are resolved against the JSON file's directory.
        ///
        /// # Errors
        ///
        /// Rejects invalid or duplicate origins, unreadable files, and
        /// certificates whose keys are invalid or do not match. Origins must
        /// use HTTPS and must not contain credentials, wildcards, paths,
        /// queries, or fragments.
        pub fn load(path: &Path) -> Result<Self, BoxError> {
            let entries: Vec<ClientIdentityFiles> = serde_json::from_slice(&std::fs::read(path)?)?;
            let directory = path.parent().unwrap_or_else(|| Path::new("."));
            let provider = rustls::crypto::ring::default_provider();
            let mut identities = HashMap::new();
            for entry in entries {
                let parsed = url::Url::parse(&entry.origin)?;
                if parsed.scheme() != "https"
                    || entry.origin.contains('*')
                    || parsed.port_or_known_default() == Some(0)
                {
                    return Err(BoxError::from_static_str(
                        "mTLS identities require an exact HTTPS origin with a nonzero port",
                    ));
                }
                let origin = crate::tcp_backend::canonical_http10_origin(&entry.origin)?;
                if identities.contains_key(&origin) {
                    return Err(BoxError::from(format!("duplicate mTLS origin: {origin}")));
                }
                let certificate = directory.join(&entry.certificate);
                let private_key = directory.join(&entry.private_key);
                let chain =
                    CertificateDer::pem_file_iter(&certificate)?.collect::<Result<Vec<_>, _>>()?;
                let key = PrivateKeyDer::from_pem_file(&private_key)?;
                let certified = CertifiedKey::from_der(chain, key, &provider)?;
                let resolver: Arc<dyn ResolvesClientCert> =
                    Arc::new(SingleCertAndKey::from(certified));
                identities.insert(origin, resolver);
            }
            Ok(Self { identities })
        }

        pub(crate) fn is_empty(&self) -> bool {
            self.identities.is_empty()
        }

        pub(crate) fn resolver(
            &self,
            origin: &str,
        ) -> Result<Option<Arc<dyn ResolvesClientCert>>, BoxError> {
            let origin = crate::tcp_backend::canonical_http10_origin(origin)?;
            Ok(self.identities.get(&origin).cloned())
        }
    }
}
