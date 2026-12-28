use std::{
    borrow::Cow,
    collections::{BTreeSet, HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
};

use agent_sandbox_core::{
    FileAccess, FilesystemRule, FilesystemRuleKey, FilesystemSection, InodeIdentity,
    NetworkRuleKey, Policy, ResolvedRequestContext, ResourceAccess, ResourceKind, SocketAccess,
    Verdict, contains_glob_syntax, discover_git_project_root, expanded_policy_path,
    host_pattern_matches, normalize_host_cow, rpc::RpcReply, with_canonical_memo,
};

use super::{
    ContextKey,
    types::{DenyFingerprint, DenyInodeCache, FileAccessMask, PolicyDecisionState, PolicyStore},
};

/// Upper bound on files indexed by the deny inode cache across all deny
/// rules. Keeps a deny rule on a huge tree (e.g. a btrfs snapshot dir with
/// millions of files) from consuming unbounded memory and blocking checks.
const MAX_DENY_INODE_ENTRIES: usize = 100_000;

/// Deny inode caches kept, most recently used first, so contexts whose deny
/// rules differ can alternate without rebuilding each other's cache.
const DENY_INODE_CACHES: usize = 4;

/// Host-managed runtime paths under `/run/agent-sandbox` are infrastructure,
/// not agent actions. Fanotify must allow them without loading merged policy.
pub(super) fn is_sandbox_infrastructure_path(path: &Path) -> bool {
    path.starts_with("/run/agent-sandbox")
}

impl PolicyStore {
    /// Whether a once approval decided for the context of `ctx` waits for
    /// this destination; `consume` spends it. Another sandbox's check neither
    /// sees nor spends it.
    pub(crate) async fn once_allowed(
        &self,
        host: &str,
        port: u16,
        ctx: &ResolvedRequestContext,
        consume: bool,
    ) -> bool {
        let mut inner = self.inner.lock().await;
        // Almost every check finds no once approval waiting: build no key then.
        if inner.session.once_allow.is_empty() {
            return false;
        }
        let key = ContextKey::new(ctx, NetworkRuleKey::new(host, port));

        if !inner.session.once_allow.contains(&key) {
            return false;
        }
        if consume {
            inner.session.once_allow.retain(|held| *held != key);
            self.decision_generation.bump();
        }
        drop(inner);
        true
    }

    pub(crate) fn policy_denied(
        &self,
        host: &str,
        port: u16,
        ctx: &ResolvedRequestContext,
    ) -> bool {
        self.policy_denied_normalized(&normalize_host_cow(host), port, ctx)
    }

    /// Check whether a merged policy denies `host:port` without re-fetching
    /// the policy snapshot or allocating a normalized copy.
    pub(crate) fn policy_denied_in(
        merged: &agent_sandbox_core::Policy,
        host: &str,
        port: u16,
    ) -> bool {
        let host = normalize_host_cow(host);
        merged.custody_failed
            || merged
                .network
                .direct
                .deny
                .iter()
                .any(|rule| host_pattern_matches(&rule.host, &host) && rule.port == port)
    }

    /// [`Self::policy_denied`] for a `host` that `normalize_host_cow` already
    /// returned.
    pub(crate) fn policy_denied_normalized(
        &self,
        host: &str,
        port: u16,
        ctx: &ResolvedRequestContext,
    ) -> bool {
        let merged = self.merged_for_worker(ctx);

        merged.custody_failed
            || merged
                .network
                .direct
                .deny
                .iter()
                .any(|rule| host_pattern_matches(&rule.host, host) && rule.port == port)
    }

    /// Compute the policy/session allow-or-deny verdict for a network
    /// `host:port` request, without consuming a one-time approval.
    ///
    /// Returns `None` when neither a deny rule nor an approved allow covers
    /// the request (so the caller should prompt for approval).
    pub async fn allow_verdict(
        &self,
        host: &str,
        port: u16,
        ctx: &ResolvedRequestContext,
    ) -> Option<Verdict> {
        self.network_verdict(host, port, ctx, false).await
    }
}

/// Candidate project roots for matching project-relative allow rules without
/// allocating a `Vec` for at most two roots.
pub(super) struct AllowRoots<'a> {
    primary: Option<Cow<'a, Path>>,
    secondary: Option<PathBuf>,
}

impl AllowRoots<'_> {
    pub(super) const fn is_empty(&self) -> bool {
        self.primary.is_none() && self.secondary.is_none()
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &Path> {
        self.primary
            .as_deref()
            .into_iter()
            .chain(self.secondary.as_deref())
    }
}

/// Candidate project roots for matching project-relative allow rules.
///
/// Includes the resolved sandbox context root and, when the requested path lies
/// inside a Git work tree, that repository's root so `./.git` still matches
/// `.git/objects` after `cd` into another repo or a stale launcher root.
pub(super) fn project_roots_for_allow<'a>(
    ctx_root: Option<&'a Path>,
    path: &Path,
) -> AllowRoots<'a> {
    let primary = ctx_root
        .filter(|root| !root.as_os_str().is_empty())
        .map(Cow::Borrowed);
    let secondary = discover_git_project_root(path).filter(|git_root| {
        !git_root.as_os_str().is_empty() && primary.as_deref() != Some(git_root.as_path())
    });

    AllowRoots { primary, secondary }
}

pub(super) fn filesystem_rules_match_allow(
    rules: &[FilesystemRule],
    path: &Path,
    access: FileAccess,
    ctx_root: Option<&Path>,
) -> bool {
    with_canonical_memo(|| {
        let roots = project_roots_for_allow(ctx_root, path);

        if roots.is_empty() {
            return rules.iter().any(|rule| rule.matches(path, access, None));
        }

        roots.iter().any(|root| {
            rules
                .iter()
                .any(|rule| rule.matches(path, access, Some(root)))
        })
    })
}

/// The filesystem rules in force while SSH credential custody cannot be
/// established: nothing is allowed.
pub(super) fn custody_unavailable() -> FilesystemSection {
    FilesystemSection {
        allow: Vec::new(),
        deny: vec![FilesystemRule::new(
            "/",
            FileAccess::All,
            "SSH custody unavailable",
        )],
    }
}

impl PolicyStore {
    /// Merged filesystem rules plus the inodes the hard-link deny defense
    /// protects, so a privileged monitor can answer every other hard-linked
    /// file without a per-open check.
    pub(crate) async fn filesystem_snapshot(&self, ctx: &ResolvedRequestContext) -> RpcReply {
        let merged = self.merged_for_worker(ctx);
        if merged.custody_failed {
            // Short-circuit before building the deny inode cache so custody
            // failures never walk `/` up to 100k inodes.
            return RpcReply::FilesystemSnapshot {
                denied_inodes: std::collections::HashSet::new(),
                filesystem: custody_unavailable(),
            };
        }
        let denied_inodes = self
            .with_matching_deny_inode_cache(
                &merged,
                ctx.paths.home(),
                ctx.paths.project_root(),
                |cache| cache.inodes.keys().copied().collect(),
            )
            .await;
        let mut filesystem = Cow::Borrowed(&merged.filesystem);
        self.append_session_filesystem(&mut filesystem, &*self.inner.lock().await, ctx);

        RpcReply::FilesystemSnapshot {
            denied_inodes,
            filesystem: filesystem.into_owned(),
        }
    }

    /// Append the Session runtime filesystem decisions that cover `ctx` to
    /// `filesystem`: approvals as allow rules, denials as deny rules, in a
    /// fixed order so unchanged decisions export unchanged bytes.
    ///
    /// A gate that answers from the result answers every open of its sandbox
    /// instance, so the decisions are included only when policyd routes each
    /// of those opens to the same approval UI sessions as `ctx`. They route
    /// by sandbox session once a request resolves to one, so `ctx` must name
    /// one, and every process of the sandbox must resolve to it: the session
    /// is registered by its launcher and is the only launcher-registered one
    /// in its agent scope, which attributes a process that left the
    /// launcher's process tree. Hard-link matches of session approvals are
    /// not replicated: opens that rely on one keep asking policyd.
    pub(super) fn append_session_filesystem(
        &self,
        filesystem: &mut Cow<'_, FilesystemSection>,
        inner: &PolicyDecisionState,
        ctx: &ResolvedRequestContext,
    ) {
        let Some(session_id) = ctx.sandbox_session_id.as_deref() else {
            return;
        };

        if !self.session_owns_its_scope(session_id) {
            return;
        }

        let session_ids =
            Self::deciding_ui_session_ids(&inner.ui_clients, &inner.ui_context_by_session, ctx);
        let decided = |buckets: &HashMap<String, HashSet<FilesystemRuleKey>>| -> BTreeSet<_> {
            session_ids
                .clone()
                .filter_map(|id| buckets.get(id))
                .flatten()
                .map(|entry| FilesystemRule::new(entry.path.clone(), entry.access, ""))
                .collect()
        };

        let allow = decided(&inner.session.session_filesystem_allow);
        let deny = decided(&inner.session.session_filesystem_deny);
        if allow.is_empty() && deny.is_empty() {
            return;
        }

        let filesystem = filesystem.to_mut();
        filesystem.allow.extend(allow);
        filesystem.deny.extend(deny);
    }

    /// Whether `session_id` is launcher-registered with an agent scope no
    /// other launcher-registered session shares.
    fn session_owns_its_scope(&self, session_id: &str) -> bool {
        self.with_registrations(|sessions| {
            let Some(cgroup) = sessions
                .get(session_id)
                .filter(|registration| registration.launcher_pid().is_some())
                .and_then(|registration| registration.cgroup.as_ref())
            else {
                return false;
            };

            !sessions.iter().any(|(id, other)| {
                id != session_id
                    && other.launcher_pid().is_some()
                    && other.cgroup.as_ref() == Some(cgroup)
            })
        })
    }

    pub(crate) async fn static_filesystem_allowed(
        &self,
        path: &Path,
        access: FileAccess,
        ctx: &ResolvedRequestContext,
    ) -> bool {
        // Static allows are recorded for sandbox sessions only.
        let Some(session_id) = ctx.sandbox_session_id.as_deref() else {
            return false;
        };
        let project_root = ctx.paths.project_root();
        let inner = self.inner.lock().await;

        inner
            .sandbox_filesystem_static_allow
            .get(session_id)
            .is_some_and(|rules| {
                with_canonical_memo(|| {
                    rules
                        .iter()
                        .any(|rule| rule.matches(path, access, project_root))
                })
            })
    }

    pub(crate) async fn store_sandbox_static_allow(
        &self,
        session_id: &str,
        rules: Vec<FilesystemRule>,
    ) {
        if rules.is_empty() {
            return;
        }

        let rules: Arc<[FilesystemRule]> = rules.into();
        self.persist_static_allow(session_id, Arc::clone(&rules));

        self.inner
            .lock()
            .await
            .sandbox_filesystem_static_allow
            .insert(session_id.to_owned(), rules);
    }

    /// Check `cache` against the concrete deny rules of `merged` without
    /// allocating a fingerprint vector or path copies when paths are canonical.
    pub(super) fn fingerprint_matches(
        cache: &DenyInodeCache,
        merged: &Policy,
        home: Option<&Path>,
        project_root: Option<&Path>,
    ) -> bool {
        let fs_rules = merged
            .filesystem
            .deny
            .iter()
            .map(|r| (r.path.as_path(), r.access));
        let res_rules = merged
            .resources
            .deny
            .iter()
            .map(|r| (r.path.as_path(), FileAccess::All));

        let mut expected = cache.fingerprint.iter();
        for (path, access) in fs_rules.chain(res_rules) {
            let expanded = expanded_policy_path(path, home, project_root);
            if contains_glob_syntax(&expanded.to_string_lossy()) {
                continue;
            }
            let Some(entry) = expected.next() else {
                return false;
            };
            if entry.access != access || entry.path.as_path() != expanded.as_ref() {
                return false;
            }
            let mtime = std::fs::metadata(expanded.as_ref())
                .and_then(|m| m.modified())
                .ok();
            if entry.mtime != mtime {
                return false;
            }
        }
        expected.next().is_none()
    }

    /// Snapshot the up-to-4 cached deny inode tables without holding `inner`
    /// across disk stats.
    pub(super) async fn snapshot_deny_inode_caches(
        &self,
    ) -> [Option<Arc<DenyInodeCache>>; DENY_INODE_CACHES] {
        let inner = self.inner.lock().await;
        let mut out: [Option<Arc<DenyInodeCache>>; DENY_INODE_CACHES] = Default::default();
        for (slot, cache) in out.iter_mut().zip(inner.deny_inode_caches.iter()) {
            *slot = Some(Arc::clone(cache));
        }
        drop(inner);
        out
    }

    /// Find a cached deny inode table matching `merged`, checking in place
    /// inside `Self::blocking` and rebuilding only on a miss.
    pub(super) async fn with_matching_deny_inode_cache<T>(
        &self,
        merged: &Policy,
        home: Option<&Path>,
        project_root: Option<&Path>,
        f: impl FnOnce(&DenyInodeCache) -> T,
    ) -> T {
        let caches = self.snapshot_deny_inode_caches().await;
        let hit = Self::blocking(|| {
            caches.iter().enumerate().find_map(|(index, cache)| {
                let cache = cache.as_ref()?;
                Self::fingerprint_matches(cache, merged, home, project_root)
                    .then(|| (index, Arc::clone(cache)))
            })
        });

        if let Some((position, cache)) = hit {
            if position > 0 {
                let mut inner = self.inner.lock().await;
                if let Some(live_pos) = inner
                    .deny_inode_caches
                    .iter()
                    .position(|entry| Arc::ptr_eq(entry, &cache))
                    && live_pos > 0
                {
                    inner.deny_inode_caches[..=live_pos].rotate_right(1);
                }
            }
            return f(&cache);
        }

        let fingerprint = Self::blocking(|| Self::deny_fingerprint(merged, home, project_root));
        self.with_deny_inode_cache(fingerprint, f).await
    }

    /// Run `f` on the deny inode cache built for `fingerprint`. Rebuilds run
    /// under the single-flight guard, which `f` also holds, so a concurrent
    /// rebuild for another sandbox cannot swap the cache underneath it.
    pub(super) async fn with_deny_inode_cache<T>(
        &self,
        fingerprint: Vec<DenyFingerprint>,
        f: impl FnOnce(&DenyInodeCache) -> T,
    ) -> T {
        let _rebuild_guard = self.deny_inode_rebuild.lock().await;

        let cached = {
            let mut inner = self.inner.lock().await;
            let hit = inner
                .deny_inode_caches
                .iter()
                .position(|cache| !Self::fingerprint_changed(cache, &fingerprint));

            if let Some(position) = hit {
                inner.deny_inode_caches[..=position].rotate_right(1);
            }

            inner
                .deny_inode_caches
                .first()
                .filter(|_| hit.is_some())
                .map(Arc::clone)
        };

        if let Some(cache) = cached {
            return f(&cache);
        }

        // The walk can hit disk for a long time; keep it off the
        // async runtime so other requests stay responsive.
        let rebuilt =
            match tokio::task::spawn_blocking(move || Self::rebuild_deny_inode_cache(fingerprint))
                .await
            {
                Ok(new_cache) => {
                    let arc = Arc::new(new_cache);
                    let mut inner = self.inner.lock().await;
                    inner.deny_inode_caches.insert(0, Arc::clone(&arc));
                    inner.deny_inode_caches.truncate(DENY_INODE_CACHES);
                    drop(inner);
                    Some(arc)
                }

                Err(err) => {
                    tracing::error!(error = %err, "deny inode cache rebuild panicked");
                    None
                }
            };

        if let Some(cache) = rebuilt {
            f(&cache)
        } else {
            f(&DenyInodeCache::default())
        }
    }

    /// Compute a fingerprint for the deny rules: one `DenyFingerprint` per
    /// concrete (non-glob) deny rule path in deterministic rule order. When
    /// this changes the inode cache must be rebuilt.
    pub(super) fn deny_fingerprint(
        merged: &Policy,
        home: Option<&Path>,
        project_root: Option<&Path>,
    ) -> Vec<DenyFingerprint> {
        let fs_rules = merged
            .filesystem
            .deny
            .iter()
            .map(|r| (r.path.as_path(), r.access));
        let res_rules = merged
            .resources
            .deny
            .iter()
            .map(|r| (r.path.as_path(), FileAccess::All));

        fs_rules
            .chain(res_rules)
            .filter_map(|(path, access)| {
                let expanded = expanded_policy_path(path, home, project_root);
                if contains_glob_syntax(&expanded.to_string_lossy()) {
                    return None;
                }
                let mtime = std::fs::metadata(expanded.as_ref())
                    .and_then(|m| m.modified())
                    .ok();
                Some(DenyFingerprint {
                    path: expanded.into_owned(),
                    access,
                    mtime,
                })
            })
            .collect()
    }

    fn fingerprint_changed(cache: &DenyInodeCache, fingerprint: &[DenyFingerprint]) -> bool {
        cache.fingerprint.len() != fingerprint.len()
            || cache
                .fingerprint
                .iter()
                .zip(fingerprint.iter())
                .any(|(a, b)| a != b)
    }

    /// Rebuild the inode cache from deny rules. Stats each deny rule path:
    /// concrete files are cached directly, directories are walked recursively
    /// so hardlinks to files inside a denied directory are caught by inode
    /// comparison regardless of the path the tracee used.
    fn rebuild_deny_inode_cache(fingerprint: Vec<DenyFingerprint>) -> DenyInodeCache {
        let mut inodes: HashMap<InodeIdentity, FileAccessMask> = HashMap::new();
        let mut budget = MAX_DENY_INODE_ENTRIES;

        for entry in &fingerprint {
            let Ok(meta) = std::fs::metadata(&entry.path) else {
                continue;
            };

            if meta.is_dir() {
                // One visited set per rule: a directory reached through
                // another rule's symlink must still be walked when this rule
                // carries a different access level, or the narrower deny would
                // be lost. Cycles within one rule's reachable tree terminate
                // because the set is shared across that rule's recursion.
                let mut visited_dirs: HashSet<InodeIdentity> = HashSet::new();

                if !Self::walk_dir_inodes(
                    &entry.path,
                    entry.access,
                    &mut inodes,
                    &mut visited_dirs,
                    &mut budget,
                ) {
                    tracing::warn!(
                        path = %entry.path.display(),
                        limit = MAX_DENY_INODE_ENTRIES,
                        "deny directory too large for inode hardlink defense; walk truncated \
                         (path-based deny rules still apply)"
                    );
                }
            } else {
                inodes
                    .entry(InodeIdentity::from_metadata(&meta))
                    .or_default()
                    .insert(entry.access);
            }
        }

        DenyInodeCache {
            inodes,
            fingerprint,
        }
    }

    /// Recursively index files under a denied directory. Decrements `budget`
    /// per cached file; returns `false` when the budget is exhausted and the
    /// walk was abandoned (deny rules on huge trees, e.g. snapshot
    /// directories, would otherwise consume unbounded time and memory).
    ///
    /// Symlinks are followed: a member that is a symlink to a regular file is
    /// indexed by its resolved target inode, and a member that is a symlink to
    /// a directory recurses into that target. `visited_dirs` holds the inode
    /// identity of every followed directory so a symlink cycle (`link -> .` or
    /// `link -> ..`) terminates and aliases to the same real directory are
    /// walked once.
    fn walk_dir_inodes(
        dir: &Path,
        access: FileAccess,
        inodes: &mut HashMap<InodeIdentity, FileAccessMask>,
        visited_dirs: &mut HashSet<InodeIdentity>,
        budget: &mut usize,
    ) -> bool {
        // The followed target of `dir`: `read_dir` and recursion below follow
        // a symlinked directory, so key the visit on the real directory's
        // inode. This both terminates cycles and dedups aliases.
        let Some(identity) = InodeIdentity::from_path(dir) else {
            return true;
        };

        if !visited_dirs.insert(identity) {
            return true;
        }

        let Ok(entries) = std::fs::read_dir(dir) else {
            return true;
        };

        for entry in entries.flatten() {
            if *budget == 0 {
                return false;
            }

            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            let entry_path = entry.path();
            if file_type.is_dir() {
                if !Self::walk_dir_inodes(&entry_path, access, inodes, visited_dirs, budget) {
                    return false;
                }
                continue;
            }
            let Ok(meta) = std::fs::metadata(&entry_path) else {
                continue;
            };
            if meta.is_dir() {
                if !Self::walk_dir_inodes(&entry_path, access, inodes, visited_dirs, budget) {
                    return false;
                }
                continue;
            }

            *budget -= 1;

            inodes
                .entry(InodeIdentity::from_metadata(&meta))
                .or_default()
                .insert(access);
        }

        true
    }

    /// Check if a request is denied by inode comparison: whether `identity`
    /// matches any deny rule target, including files inside denied
    /// directories. Only denies if the deny rule's access covers the
    /// requested access.
    pub(super) fn is_denied_by_inode(
        identity: InodeIdentity,
        access: FileAccess,
        cache: &DenyInodeCache,
    ) -> bool {
        cache
            .inodes
            .get(&identity)
            .is_some_and(|mask| mask.covers(access))
    }
}

fn is_protected_abstract_socket(path: &str) -> bool {
    [
        "@abstract:/tmp/dbus-",
        "@abstract:/org/freedesktop/DBus",
        "@abstract:/org/freedesktop/systemd1",
        "@abstract:org.freedesktop.DBus",
        "@abstract:org.freedesktop.systemd1",
    ]
    .iter()
    .any(|prefix| path.starts_with(prefix))
}

fn is_protected_host_ipc_socket(kind: ResourceKind, path: &Path, access: ResourceAccess) -> bool {
    if kind != ResourceKind::UnixSocket
        || !matches!(
            access,
            ResourceAccess::Socket(SocketAccess::Connect | SocketAccess::Send | SocketAccess::All)
        )
    {
        return false;
    }

    let path_string = path.to_string_lossy();

    if is_protected_abstract_socket(&path_string) {
        return true;
    }

    if path == Path::new("/run/dbus")
        || path.starts_with("/run/dbus/")
        || path == Path::new("/run/systemd")
        || path.starts_with("/run/systemd/")
    {
        return true;
    }

    let mut components = path.components();

    matches!(
        (
            components.next(),
            components.next(),
            components.next(),
            components.next(),
            components.next(),
        ),
        (
            Some(std::path::Component::RootDir),
            Some(std::path::Component::Normal(run)),
            Some(std::path::Component::Normal(user)),
            Some(std::path::Component::Normal(uid)),
            Some(std::path::Component::Normal(area)),
        ) if run == "run"
            && user == "user"
            && uid.to_string_lossy().chars().all(|c| c.is_ascii_digit())
            && (area == "bus" || area == "systemd")
    )
}

impl PolicyStore {
    /// Whether `merged` denies a resource request, by rule or by inode.
    pub(super) async fn resource_denied_by(
        &self,
        merged: &Policy,
        kind: ResourceKind,
        path: &Path,
        access: ResourceAccess,
        ctx: &ResolvedRequestContext,
    ) -> bool {
        if merged.custody_failed {
            return true;
        }
        let project_root = ctx.paths.project_root();
        let home = ctx.paths.home();

        if is_protected_host_ipc_socket(kind, path, access) {
            return true;
        }

        let path_match = merged
            .resources
            .deny
            .iter()
            .any(|rule| rule.matches(kind, path, access, project_root));

        if path_match {
            return true;
        }

        // Hardlink defense: check if the request path's inode matches any
        // resource deny rule target.
        let identity = InodeIdentity::from_path(path);
        self.with_matching_deny_inode_cache(merged, home, project_root, |cache| {
            identity.is_some_and(|id| Self::is_denied_by_inode(id, FileAccess::All, cache))
        })
        .await
    }
}
