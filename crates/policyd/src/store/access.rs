use std::{
    borrow::Cow,
    collections::{BTreeSet, HashMap, HashSet},
    path::Path,
    sync::Arc,
};

use agent_sandbox_core::{
    FileAccess, FilesystemRule, FilesystemRuleKey, FilesystemSection, InodeIdentity,
    NetworkRuleKey, Policy, ResolvedRequestContext, ResourceAccess, ResourceKind, SocketAccess,
    Verdict, contains_glob_syntax, discover_git_project_root, expand_policy_path,
    host_pattern_matches, normalize_directory_traverse_access, normalize_host, rpc::RpcReply,
    with_canonical_memo,
};

use super::{
    ContextKey,
    types::{DenyCacheEntry, DenyFingerprint, DenyInodeCache, PolicyDecisionState, PolicyStore},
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
        self.policy_denied_normalized(&normalize_host(host), port, ctx)
    }

    /// [`Self::policy_denied`] for a `host` that [`normalize_host`] already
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

/// Candidate project roots for matching project-relative allow rules.
///
/// Includes the resolved sandbox context root and, when the requested path lies
/// inside a Git work tree, that repository's root so `./.git` still matches
/// `.git/objects` after `cd` into another repo or a stale launcher root.
pub(super) fn project_roots_for_allow<'a>(
    ctx_root: Option<&'a Path>,
    path: &Path,
) -> Vec<Cow<'a, Path>> {
    let mut roots: Vec<Cow<'a, Path>> = Vec::new();

    let mut push = |root: Cow<'a, Path>| {
        if !root.as_os_str().is_empty() && !roots.contains(&root) {
            roots.push(root);
        }
    };

    if let Some(pr) = ctx_root {
        push(Cow::Borrowed(pr));
    }

    if let Some(git_root) = discover_git_project_root(path) {
        push(Cow::Owned(git_root));
    }

    roots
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
                .any(|rule| rule.matches(path, access, Some(&**root)))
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
        let fingerprint = Self::blocking(|| {
            Self::deny_fingerprint(&merged, ctx.paths.home(), ctx.paths.project_root())
        });
        let denied_inodes = self
            .with_deny_inode_cache(fingerprint, |cache| cache.inodes.keys().copied().collect())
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
                .iter()
                .filter_map(|id| buckets.get(*id))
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

    pub(crate) async fn filesystem_policy_denied(
        &self,
        path: &Path,
        access: FileAccess,
        ctx: &ResolvedRequestContext,
    ) -> bool {
        let access = normalize_directory_traverse_access(path, access);
        let project_root = ctx.paths.project_root();
        let merged = self.merged_for_worker(ctx);
        let home = ctx.paths.home();

        let path_match = merged
            .filesystem
            .deny
            .iter()
            .any(|rule| rule.matches(path, access, project_root));

        if path_match {
            return true;
        }

        let fingerprint = Self::deny_fingerprint(&merged, home, project_root);
        self.deny_inode_denied(InodeIdentity::of_entry(path), access, fingerprint)
            .await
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

    /// Whether the file `identity` names is one a deny rule of `fingerprint`
    /// covers.
    pub(super) async fn deny_inode_denied(
        &self,
        identity: Option<InodeIdentity>,
        access: FileAccess,
        fingerprint: Vec<DenyFingerprint>,
    ) -> bool {
        self.with_deny_inode_cache(fingerprint, |cache| {
            identity.is_some_and(|identity| Self::is_denied_by_inode(identity, access, cache))
        })
        .await
    }

    /// Run `f` on the deny inode cache built for `fingerprint`. Rebuilds run
    /// under the single-flight guard, which `f` also holds, so a concurrent
    /// rebuild for another sandbox cannot swap the cache underneath it.
    async fn with_deny_inode_cache<T>(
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

            drop(inner);
            hit.is_some()
        };

        if !cached {
            // The walk can hit disk for a long time; keep it off the
            // async runtime so other requests stay responsive.
            match tokio::task::spawn_blocking(move || Self::rebuild_deny_inode_cache(fingerprint))
                .await
            {
                Ok(new_cache) => {
                    let mut inner = self.inner.lock().await;
                    inner.deny_inode_caches.insert(0, new_cache);
                    inner.deny_inode_caches.truncate(DENY_INODE_CACHES);
                }

                Err(err) => {
                    tracing::error!(error = %err, "deny inode cache rebuild panicked");
                }
            }
        }

        let inner = self.inner.lock().await;
        match inner.deny_inode_caches.first() {
            Some(cache) => f(cache),
            None => f(&DenyInodeCache::default()),
        }
    }

    /// Compute a fingerprint for the deny rules: one `DenyFingerprint` per
    /// concrete (non-glob) deny rule path. When this changes the inode
    /// cache must be rebuilt.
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

        let mut fps: Vec<DenyFingerprint> = fs_rules
            .chain(res_rules)
            .filter_map(|(path, access)| {
                let expanded = expand_policy_path(path, home, project_root);
                if contains_glob_syntax(&expanded.to_string_lossy()) {
                    return None;
                }
                let mtime = std::fs::metadata(&expanded).and_then(|m| m.modified()).ok();
                Some(DenyFingerprint {
                    path: expanded,
                    access,
                    mtime,
                })
            })
            .collect();

        fps.sort_by(|a, b| a.path.cmp(&b.path));
        fps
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
        let mut inodes: HashMap<InodeIdentity, Vec<DenyCacheEntry>> = HashMap::new();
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
            } else if let Some(identity) = InodeIdentity::from_path(&entry.path) {
                inodes.entry(identity).or_default().push(DenyCacheEntry {
                    path: entry.path.clone(),
                    access: entry.access,
                });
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
        inodes: &mut HashMap<InodeIdentity, Vec<DenyCacheEntry>>,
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
            if file_type.is_dir()
                || (std::fs::metadata(&entry_path).is_ok_and(|meta| meta.is_dir()))
            {
                if !Self::walk_dir_inodes(&entry_path, access, inodes, visited_dirs, budget) {
                    return false;
                }
                continue;
            }
            if std::fs::metadata(&entry_path).is_err() {
                continue;
            }

            *budget -= 1;

            if let Some(identity) = InodeIdentity::from_path(&entry_path) {
                inodes.entry(identity).or_default().push(DenyCacheEntry {
                    path: entry_path,
                    access,
                });
            }
        }

        true
    }

    /// Check if a request is denied by inode comparison: whether `identity`
    /// matches any deny rule target, including files inside denied
    /// directories. Only denies if the deny rule's access covers the
    /// requested access.
    fn is_denied_by_inode(
        identity: InodeIdentity,
        access: FileAccess,
        cache: &DenyInodeCache,
    ) -> bool {
        cache
            .inodes
            .get(&identity)
            .is_some_and(|entries| entries.iter().any(|e| e.access.covers(access)))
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
    pub(crate) async fn resource_policy_denied(
        &self,
        kind: ResourceKind,
        path: &Path,
        access: ResourceAccess,
        ctx: &ResolvedRequestContext,
    ) -> bool {
        self.resource_denied_by(&self.merged_for_worker(ctx), kind, path, access, ctx)
            .await
    }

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
        let fingerprint = Self::deny_fingerprint(merged, home, project_root);

        self.deny_inode_denied(InodeIdentity::from_path(path), FileAccess::All, fingerprint)
            .await
    }
}
