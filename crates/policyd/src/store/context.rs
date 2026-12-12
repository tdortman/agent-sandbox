//! Policy store: context.

use std::{
    collections::HashMap,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError, atomic::Ordering},
    time::Instant,
};

use agent_sandbox_core::{
    FileAccess, FilesystemRule, Policy, ProcessIds, ResolvedRequestContext, SandboxPaths,
    home_from_uid, merge_layers,
    merge_policy::{POLICY_CACHE_TTL, PolicyStamp, load_policy_stamped},
    remote::Operation,
    resolve_policy_write_path, trusted_project_policy_path,
};

use super::{
    attribution::{HostProcfs, PeerRequest, ProcFacts, attribute_peer, attribute_trusted},
    lifecycle::agent_scope_cgroup,
    types::PolicyStore,
};
use crate::{
    error::PolicydError,
    store::types::{SandboxSessionRegistration, TrustedPeer},
};

/// Nix store paths that hold copies of policy files: project policy
/// directories, user policy directories (e.g. a dotfiles flake source), and
/// copied git histories that contain either.
const STORE_POLICY_COPY_GLOBS: [&str; 3] = [
    "/nix/store/**/.agent-sandbox{,/**}",
    "/nix/store/**/agent-sandbox/{policy.json,packages,packages/**}",
    "/nix/store/*/.git{,/**}",
];

/// Distinct contexts whose merged policy is kept before the cache is cleared.
const MERGED_CACHE_CAP: usize = 64;

/// What selects the layer files of a merged policy.
#[derive(PartialEq, Eq, Hash)]
struct MergedKey {
    uid: Option<u32>,
    home: Option<PathBuf>,
    project_root: Option<PathBuf>,
    package: Option<String>,
}

/// A layer file and the stamp of the load its merge used.
struct LayerStamp {
    path: PathBuf,
    stamp: PolicyStamp,
}

/// A merged policy with the layer files it was built from.
struct MergedEntry {
    /// When the layer sources were resolved.
    built: Instant,
    layers: Vec<LayerStamp>,
    merged: Arc<Policy>,
}

/// A merge and the stamps of its layers, `None` when a layer cannot be
/// stamped, so no copy of the merge stays current.
struct StampedMerge {
    merged: Policy,
    layers: Option<Vec<LayerStamp>>,
}

/// Merged policies by context. An entry is served only while it is exactly
/// what a fresh merge would return: every layer file has the version its
/// load saw and [`agent_sandbox_core::load_policy`] would still reuse that
/// load, and the sources are no older than the load cache's own bound.
#[derive(Default)]
pub(super) struct MergedPolicyCache {
    entries: Mutex<HashMap<MergedKey, Arc<MergedEntry>>>,
}

impl MergedPolicyCache {
    fn current(&self, key: &MergedKey) -> Option<Arc<Policy>> {
        let entry = self
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
            .cloned()?;

        (entry.built.elapsed() < POLICY_CACHE_TTL
            && entry
                .layers
                .iter()
                .all(|layer| layer.stamp.is_current(&layer.path)))
        .then(|| Arc::clone(&entry.merged))
    }

    /// Keep `entry` for `key`. Returns whether an earlier merge for `key`
    /// may have differed: it did, or it was dropped with a full cache.
    fn store(&self, key: MergedKey, entry: MergedEntry) -> bool {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let cleared = entries.len() >= MERGED_CACHE_CAP;

        if cleared {
            entries.clear();
        }

        let merged = Arc::clone(&entry.merged);

        cleared
            || entries
                .insert(key, Arc::new(entry))
                .is_some_and(|previous| previous.merged != merged)
    }
}

/// How long a user's passwd home is reused. The home selects the user's
/// trusted policy file, so it is bounded like the policy files themselves.
const HOME_CACHE_TTL: std::time::Duration = POLICY_CACHE_TTL;

/// A passwd home and when it was read.
struct HomeEntry {
    read: Instant,
    home: Option<PathBuf>,
}

/// Passwd homes by uid.
#[derive(Default)]
pub(super) struct HomeCache {
    homes: Mutex<HashMap<u32, HomeEntry>>,
}

/// Sessions without a launcher that one agent scope may have registered
/// through its own requests. A sandbox names its session id on the wire, so
/// without a bound every fresh id would register a session, revoke every
/// sandbox's network grants and grow the persisted registry.
const MAX_UNBOUND_SESSIONS_PER_SCOPE: usize = 8;

/// The same bound across all scopes, for requests whose process is in no
/// agent scope.
const MAX_UNBOUND_SESSIONS: usize = 1024;

/// Whether a request from `cgroup` may still register a session of its own.
fn unbound_session_room(
    sessions: &std::collections::HashMap<String, SandboxSessionRegistration>,
    cgroup: Option<&PathBuf>,
) -> bool {
    let unbound = || {
        sessions
            .values()
            .filter(|reg| matches!(reg.launcher, crate::store::types::LauncherBinding::Unbound))
    };

    unbound().count() < MAX_UNBOUND_SESSIONS
        && (cgroup.is_none()
            || unbound()
                .filter(|reg| reg.cgroup.as_ref() == cgroup)
                .count()
                < MAX_UNBOUND_SESSIONS_PER_SCOPE)
}

fn atomic_write_text(path: &Path, content: &str) -> std::io::Result<()> {
    let target = resolve_policy_write_path(path, None)?;

    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let tmp = target.with_file_name(format!(
        "{}.tmp",
        target
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("agent-sandbox-export")
    ));

    std::fs::write(&tmp, content)?;
    std::fs::rename(&tmp, &target)?;
    Ok(())
}

/// The three per-package policy sources for one package: the base file from
/// `--package-declarative`, the home extension, and the project file.
#[derive(Default)]
struct PackageLayerPaths {
    base: Option<PathBuf>,
    home_extension: Option<PathBuf>,
    project: Option<PathBuf>,
}

/// Sandbox peer identity that passes the launcher binding check: the real
/// parent (launcher) pid and the test process (peer) pid.
#[cfg(test)]
struct LauncherPair {
    launcher: u32,
    peer: u32,
}

impl PolicyStore {
    /// Record the sandbox peer behind `sandbox_session_id`: adopt the
    /// sandbox's top process as the root of a launcher-registered session, or
    /// register an unbound session for an unknown id. The top process is the
    /// launcher's child the peer descends from (or is), so the root outlives
    /// a short-lived helper that happens to reach policyd first and every
    /// later process of the sandbox descends from it. The launcher itself
    /// never adopts. The project root of a session comes from its launcher
    /// alone; nothing the peer's own environment says selects or narrows it.
    pub(crate) fn note_sandbox_peer(
        &self,
        peer: TrustedPeer,
        sandbox_session_id: &str,
    ) -> std::io::Result<()> {
        if peer.pid == 0 || peer.uid == 0 {
            return Ok(());
        }

        // A registered session changes only when a descendant of its
        // launcher adopts it. Every other request of a registered session
        // finds nothing to record, so it neither rewrites the registrations
        // nor the state file.
        if let Some(reg) = self.sandbox_sessions.snapshot().get(sandbox_session_id) {
            let adoptable = matches!(
                (reg.root, reg.launcher),
                (
                    crate::store::types::RootAdoption::Unadopted,
                    crate::store::types::LauncherBinding::Bound { pid, .. },
                ) if sandbox_top_process(pid, peer.pid).is_some()
            );

            if !adoptable {
                return Ok(());
            }
        }

        let cgroup = agent_scope_cgroup(peer.pid);

        self.update_registry(|sessions| {
            if let Some(reg) = sessions.get_mut(sandbox_session_id) {
                // Only the launcher's descendants may adopt a registered
                // session.
                let top = match (reg.root, reg.launcher) {
                    (
                        crate::store::types::RootAdoption::Unadopted,
                        crate::store::types::LauncherBinding::Bound { pid, .. },
                    ) => sandbox_top_process(pid, peer.pid),
                    _ => None,
                };

                if let Some(top) = top {
                    self.revoke_network_grants()?;
                    reg.root = crate::store::types::RootAdoption::Adopted { pid: top };
                    reg.cgroup = agent_scope_cgroup(top);
                }
            } else if unbound_session_room(sessions, cgroup.as_ref()) {
                self.revoke_network_grants()?;
                sessions.insert(sandbox_session_id.to_string(), SandboxSessionRegistration {
                    root: crate::store::types::RootAdoption::Adopted { pid: peer.pid },
                    owner_uid: peer.uid,
                    project_root: PathBuf::new(),
                    package: None,
                    launcher: crate::store::types::LauncherBinding::Unbound,
                    cgroup,
                    export_reader: None,
                });
            }
            Ok(())
        })
    }

    /// Register a sandbox session's package identity.
    ///
    /// Inserts the registration when the session is unknown, and otherwise
    /// updates the owner uid, package and project root while keeping the
    /// observed root pid. A project root that is not absolute is dropped.
    /// The package is immutable per session:
    /// once a registration carries a package, a different package is
    /// rejected with [`PolicydError::PackageImmutable`] and the stored
    /// registration is left unchanged.
    ///
    /// The registration is bound to the launcher: `launcher_pid` (the
    /// wrapper script's `$$`) must equal the real parent of the RPC peer
    /// (`peer_pid`, read from `/proc/<peer_pid>/stat`). This stops a
    /// same-uid attacker in another sandbox from pre-registering a guessed
    /// session id and later being adopted as that session's root.
    ///
    /// # Errors
    ///
    /// Returns [`PolicydError::InvalidPackageName`] when the package name is
    /// empty, contains a `/`, contains a `..` component, or contains control
    /// characters; returns [`PolicydError::PackageImmutable`] when the
    /// session already has a different package; returns
    /// [`PolicydError::InvalidLauncherPid`] when `launcher_pid` is 0 or does
    /// not match the peer's real parent.
    pub(crate) fn register_sandbox_at(
        &self,
        session_id: &str,
        package: &str,
        owner_uid: u32,
        launcher_pid: u32,
        peer_pid: u32,
        project_root: PathBuf,
    ) -> Result<(), PolicydError> {
        validate_package_name(package)?;

        // A root that is not absolute names no project.
        let project_root = if project_root.is_absolute() {
            project_root
        } else {
            PathBuf::new()
        };

        if launcher_pid == 0 {
            return Err(PolicydError::InvalidLauncherPid);
        }

        let launcher_start_ticks =
            agent_sandbox_core::socket_owner::process_start_time_ticks(launcher_pid)
                .filter(|ticks| *ticks > 0)
                .ok_or(PolicydError::InvalidLauncherPid)?;
        let parent_pid = read_proc_ppid(peer_pid).ok_or(PolicydError::InvalidLauncherPid)?;

        if parent_pid != launcher_pid
            || agent_sandbox_core::socket_owner::process_start_time_ticks(launcher_pid)
                != Some(launcher_start_ticks)
        {
            return Err(PolicydError::InvalidLauncherPid);
        }

        let new_launcher = crate::store::types::LauncherBinding::Bound {
            pid: launcher_pid,
            start_ticks: launcher_start_ticks,
        };
        self.update_registry(|sessions| {
            if let Some(reg) = sessions.get_mut(session_id) {
                if let Some(existing) = &reg.package
                    && existing != package
                {
                    return Err(PolicydError::PackageImmutable);
                }
                let launcher_changed = reg.launcher != new_launcher;
                if reg.package.as_deref() != Some(package)
                    || reg.owner_uid != owner_uid
                    || reg.project_root != project_root
                    || launcher_changed
                {
                    self.revoke_network_grants()?;
                }
                if launcher_changed {
                    // The reader belongs to the sandbox the previous launcher
                    // ran.
                    reg.export_reader = None;
                }
                reg.package = Some(package.to_string());
                reg.owner_uid = owner_uid;
                reg.project_root = project_root;
                reg.launcher = new_launcher;
            } else {
                self.revoke_network_grants()?;
                sessions.insert(session_id.to_string(), SandboxSessionRegistration {
                    root: crate::store::types::RootAdoption::Unadopted,
                    owner_uid,
                    project_root,
                    package: Some(package.to_string()),
                    launcher: new_launcher,
                    cgroup: agent_scope_cgroup(launcher_pid),
                    export_reader: None,
                });
            }

            Ok(())
        })
    }

    /// [`Self::register_sandbox_at`] for a launcher that names no project.
    #[cfg(test)]
    pub(crate) fn register_sandbox(
        &self,
        session_id: &str,
        package: &str,
        owner_uid: u32,
        launcher_pid: u32,
        peer_pid: u32,
    ) -> Result<(), PolicydError> {
        self.register_sandbox_at(
            session_id,
            package,
            owner_uid,
            launcher_pid,
            peer_pid,
            PathBuf::new(),
        )
    }

    /// Resolve an incoming RPC [`ResolvedRequestContext`] into a fully
    /// attributed [`ResolvedRequestContext`]. For a caller that has not
    /// been sanitized upstream this is the policy entry point: when a
    /// `peer` is present the context is re-resolved from the verified
    /// `peer` (see [`Self::resolve_from_peer`]); without a peer the
    /// incoming paths are treated as trusted and only missing fields are
    /// enriched from the wire ids and session id.
    pub fn resolve_context_with_peer(
        &self,
        ctx: &ResolvedRequestContext,
        peer: Option<TrustedPeer>,
    ) -> ResolvedRequestContext {
        let Some(peer) = peer else {
            return self.resolve_trusted_context(&ResolvedRequestContext::new(
                ctx.paths.clone(),
                ctx.ids,
                ctx.sandbox_session_id.clone(),
            ));
        };

        self.resolve_from_peer(ctx, peer)
    }

    /// [`Self::resolve_context_with_peer`] for a peer on a host-side socket.
    ///
    /// Host and inherited-UI-fd peers are not sandboxed, and the sandbox cannot
    /// reach those sockets. A UI or approver there names the session it acts
    /// for, which it cannot show by process ancestry, so its claim is kept and
    /// the handlers check the session's owner against the peer. The claim only
    /// routes and scopes the host-side request; no sandbox request ever
    /// resolves through here.
    pub(crate) fn resolve_host_context(
        &self,
        ctx: &ResolvedRequestContext,
        peer: TrustedPeer,
    ) -> ResolvedRequestContext {
        let mut resolved = self.resolve_context_with_peer(ctx, Some(peer));

        if resolved.sandbox_session_id.is_none() {
            resolved
                .sandbox_session_id
                .clone_from(&ctx.sandbox_session_id);
        }

        resolved
    }

    pub(crate) fn resolve_dbus_proxy_context(
        &self,
        ctx: &ResolvedRequestContext,
        peer: TrustedPeer,
    ) -> ResolvedRequestContext {
        if peer.uid == 0 {
            return self.resolve_trusted_context(ctx);
        }

        let sandbox_session_id = ctx.sandbox_session_id.clone().filter(|id| {
            self.with_registrations(|sessions| {
                sessions
                    .get(id)
                    .is_none_or(|reg| reg.owner_uid == 0 || reg.owner_uid == peer.uid)
            })
        });

        // A non-root peer may only supply PIDs owned by its own uid; otherwise
        // policyd (running as root) could read another user's `/proc/<pid>`
        // environment or cwd.
        let mut pid = ctx.ids.pid().filter(|&pid| {
            ctx.ids.uid().is_none_or(|uid| uid == peer.uid)
                && std::fs::metadata(format!("/proc/{pid}"))
                    .is_ok_and(|meta| meta.uid() == peer.uid)
        });
        if pid == Some(peer.pid) {
            // The relay originated the request for a terminal click. Use the
            // registered sandbox process for policy paths and approval scope.
            pid = sandbox_session_id
                .as_deref()
                .and_then(|id| {
                    self.with_registrations(|sessions| {
                        let registration = sessions.get(id)?;
                        (registration.owner_uid == peer.uid)
                            .then(|| registration.root.pid())
                            .flatten()
                    })
                })
                .or(pid);
        }

        let ids = ProcessIds::from_options(pid, Some(peer.uid));

        let mut resolved = self.resolve_trusted_context(&ResolvedRequestContext::new(
            SandboxPaths::default(),
            ids,
            sandbox_session_id,
        ));

        // Guard against a same-uid process carrying another user's session id
        // in its environment, and fall back to the registered `project_root`
        // when the child's environment was scrubbed or no PID was supplied.
        if let Some(session_id) = resolved.sandbox_session_id.clone() {
            enum SessionCheck {
                Foreign,
                Owned { project_root: Option<PathBuf> },
                Unregistered,
            }

            let check = self.with_registrations(|sessions| match sessions.get(&session_id) {
                Some(reg) if reg.owner_uid != 0 && reg.owner_uid != peer.uid => {
                    SessionCheck::Foreign
                }
                Some(reg) => SessionCheck::Owned {
                    project_root: (!reg.project_root.as_os_str().is_empty())
                        .then(|| reg.project_root.clone()),
                },
                None => SessionCheck::Unregistered,
            });

            match check {
                SessionCheck::Foreign => {
                    resolved.sandbox_session_id = None;
                    resolved.package = None;
                }
                SessionCheck::Owned {
                    project_root: Some(registered_root),
                } if resolved.paths.project_root().is_none() => {
                    resolved.paths = SandboxPaths::from_wire(
                        resolved.paths.cwd_path(),
                        resolved.paths.home_path(),
                        Some(registered_root),
                    );
                }
                SessionCheck::Owned { .. } | SessionCheck::Unregistered => {}
            }
        }

        resolved
    }

    /// Re-resolve a context that was already sanitized upstream by
    /// [`Self::resolve_from_peer`]. Internal store methods invoke this without
    /// a peer. The incoming paths are trusted and only missing fields are
    /// enriched from the verified pid and uid. This must never be reached with
    /// attacker-supplied wire paths. Those are overwritten at the dispatch
    /// boundary before any handler runs.
    ///
    /// Callers are policyd-side or host-side trusted (root helpers, internal
    /// store methods). A context that names a process is attributed from that
    /// process (see [`attribute_trusted`]). The session and project are never
    /// taken from the process environment, which the sandbox controls: the
    /// project root is the attributed session's registered root, and a
    /// process no session claims is judged under no project.
    pub(crate) fn resolve_trusted_context(
        &self,
        ctx: &ResolvedRequestContext,
    ) -> ResolvedRequestContext {
        let uid = ctx.ids.uid();
        let pid = ctx.ids.pid();
        let procs = HostProcfs::default();

        let attribution = self.with_registrations(|sessions| {
            attribute_trusted(&procs, sessions, ctx.sandbox_session_id.clone(), pid, uid)
        });

        // The root filesystem monitor sends a tracee PID but no UID. Its
        // snapshot needs the same custody denies as the registered launcher.
        let uid = uid.or_else(|| {
            attribution
                .session_id
                .as_deref()
                .and_then(|id| self.session_owner_uid(id))
        });
        let mut cwd = ctx.paths.cwd_path();
        let mut home = ctx.paths.home_path();
        let mut project_root = ctx.paths.project_root_path();
        let passwd_home = uid.and_then(|u| self.home_for_uid(u));

        if let Some(pid) = pid {
            // The paths of a context that names a process may have been read
            // from that process, so the passwd home wins and an attributed
            // session's registered project root wins over any claimed one.
            home = passwd_home.or(home);

            let registered_root = attribution
                .evidence
                .and(attribution.session_id.as_deref())
                .and_then(|id| {
                    self.with_registrations(|sessions| {
                        sessions.get(id).map(|reg| reg.project_root.clone())
                    })
                })
                .filter(|root| !root.as_os_str().is_empty());

            project_root = registered_root.or_else(|| attribution.evidence.and(project_root));
            cwd = cwd.or_else(|| procs.paths(pid, uid).cwd);
        } else {
            home = home.or(passwd_home);
        }

        ResolvedRequestContext {
            paths: SandboxPaths::from_wire(cwd, home, project_root),
            ids: ProcessIds::from_options(pid, uid),
            sandbox_session_id: attribution.session_id,
            package: attribution.package,
        }
    }

    fn resolve_from_peer(
        &self,
        ctx: &ResolvedRequestContext,
        peer: TrustedPeer,
    ) -> ResolvedRequestContext {
        // Host-side helpers (fsmon, syscall-broker) connect to the sandbox
        // socket as root. Their wire ctx was populated at spawn time (or
        // carries the tracee pid); peer-based home/cwd would be wrong
        // and breaks UI spawn.
        if peer.uid == 0 {
            return self.resolve_trusted_context(&ResolvedRequestContext::new(
                ctx.paths.clone(),
                ctx.ids,
                ctx.sandbox_session_id.clone(),
            ));
        }

        let procs = HostProcfs::default();

        let resolved = self.with_registrations(|sessions| {
            attribute_peer(&procs, sessions, &PeerRequest {
                wire_session_id: ctx.sandbox_session_id.as_deref(),
                wire_pid: ctx.ids.pid(),
                peer,
            })
        });

        // Never trust wire home/cwd/project_root from sandbox peers: a
        // compromised agent can forge them on the sandbox socket. Use the
        // peer uid's passwd home and launcher env vars from /proc instead.
        let home = self.home_for_uid(peer.uid);

        ResolvedRequestContext {
            paths: SandboxPaths::from_wire(resolved.paths.cwd, home, resolved.paths.project_root),
            ids: ProcessIds::from_options(resolved.verified_pid, Some(peer.uid)),
            sandbox_session_id: resolved.attribution.session_id,
            package: resolved.attribution.package,
        }
    }

    /// The passwd home of `uid`, reread once [`HOME_CACHE_TTL`] has passed.
    fn home_for_uid(&self, uid: u32) -> Option<PathBuf> {
        let mut homes = self
            .home_cache
            .homes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        if let Some(entry) = homes.get(&uid)
            && entry.read.elapsed() < HOME_CACHE_TTL
        {
            return entry.home.clone();
        }

        let home = home_from_uid(Some(uid)).map(PathBuf::from);
        homes.insert(uid, HomeEntry {
            read: Instant::now(),
            home: home.clone(),
        });
        home
    }

    /// Merge every policy layer visible to this request.
    ///
    /// Layer order, lowest priority first:
    /// 1. `self.args.declarative` (NixOS configuration).
    /// 2. The per-package base file (`--package-declarative NAME=PATH`) and the
    ///    home extension file `~/.config/agent-sandbox/packages/<name>.json`
    ///    for an attributed session.
    /// 3. `~/.config/agent-sandbox/policy.json` (trusted user policy).
    /// 4. The trusted per-project policy file under
    ///    `<project_root>/.agent-sandbox/policy.json`
    /// 5. The package-specific project file
    ///    `<project_root>/.agent-sandbox/packages/<name>.json`
    ///
    /// Layers are merged with deny-wins semantics: any non-empty `deny`
    /// rule shadows the corresponding `allow` rule across the merged set.
    ///
    /// The result is reused for the same home, project root and package while
    /// every layer file is the version [`agent_sandbox_core::load_policy`]
    /// would return and [`POLICY_CACHE_TTL`] has not passed since the sources
    /// were resolved.
    pub fn merged_for(&self, ctx: &ResolvedRequestContext) -> Arc<Policy> {
        let key = MergedKey {
            uid: ctx.ids.uid(),
            home: ctx.paths.home_path(),
            project_root: ctx.paths.project_root_path(),
            package: ctx.package.clone(),
        };

        if let Some(merged) = self.merged_cache.current(&key) {
            return merged;
        }

        let StampedMerge { merged, layers } =
            agent_sandbox_core::with_canonical_memo(|| self.merge_file_layers(ctx));
        let merged = Arc::new(merged);

        // A context whose layers resolve to other files than before (a
        // retargeted project policy link) merges differently without any
        // file changing, so the merge itself is compared.
        if let Some(layers) = layers
            && self.merged_cache.store(key, MergedEntry {
                built: Instant::now(),
                layers,
                merged: Arc::clone(&merged),
            })
        {
            self.decision_generation.bump();
        }

        merged
    }

    /// Move the decision generation when a policy file changed since the
    /// last call: earlier answers rested on the old rules.
    fn publish_policy_changes(&self) {
        let changes = agent_sandbox_core::merge_policy::policy_changes();
        if self.policy_changes_seen.swap(changes, Ordering::SeqCst) != changes {
            self.decision_generation.bump();
        }
    }

    /// Look at every loaded policy file and move the decision generation
    /// when one changed, so an edit retires what subscribers cached even
    /// when no request reads the file.
    pub(crate) fn observe_policy_files(&self) {
        agent_sandbox_core::merge_policy::observe_policy_files();
        self.publish_policy_changes();
    }

    fn merge_file_layers(&self, ctx: &ResolvedRequestContext) -> StampedMerge {
        let home_path = ctx.paths.home();
        let project_root_path = ctx.paths.project_root();

        let sources = self.file_policy_sources(ctx);
        let mut stamps = Some(Vec::new());
        let layers: Vec<_> = sources
            .iter()
            .enumerate()
            .filter_map(|(index, path)| {
                path.as_ref().map(|path| {
                    let mut loaded = load_policy_stamped(
                        path,
                        home_path,
                        if index >= 4 { project_root_path } else { None },
                    );

                    match (loaded.stamp, stamps.as_mut()) {
                        (Some(stamp), Some(stamps)) => stamps.push(LayerStamp {
                            path: path.clone(),
                            stamp,
                        }),
                        _ => stamps = None,
                    }

                    if index < 4 {
                        for (name, host) in &mut loaded.policy.remote_hosts {
                            if host.workspace.take().is_some() || host.has_workspace_rules() {
                                tracing::error!(
                                    path = %path.display(), name,
                                    "blocking SSH destination: workspace and ./ rules require project policy"
                                );
                                host.deny.extend([Operation::Exec, Operation::Sftp]);
                            }
                        }
                    }

                    self.warn_legacy_secrets_dbus_rules(path, &loaded.policy);
                    loaded.policy
                })
            })
            .collect();

        self.publish_policy_changes();

        let mut merged = merge_layers(&layers);

        if super::remote::enabled()
            && let Some(uid) = ctx.ids.uid()
            && let Err(error) = super::remote::apply_custody(uid, &sources, ctx, &mut merged)
        {
            tracing::error!(%error, uid, "cannot establish SSH credential custody");
            merged.custody_failed = true;
            merged.filesystem.deny.push(FilesystemRule::new(
                "/",
                FileAccess::All,
                "SSH custody unavailable",
            ));
        }

        // Implicit deny-all for trusted policy files. Hides the policy from
        // the sandboxed agent so it cannot learn pre-approved paths and
        // craft bypasses. The DenyInodeCache fingerprints these by inode,
        // so hardlinks and symlink targets at any path are caught.
        for path in [0, 3, 1, 2, 5]
            .into_iter()
            .filter_map(|index| sources[index].clone())
        {
            merged.filesystem.deny.push(FilesystemRule {
                path,
                access: FileAccess::All,
                comment: Some("trusted policy file".into()),
            });
        }

        if let Some(root) = project_root_path
            && let Ok(trusted) = trusted_project_policy_path(root)
        {
            merged.filesystem.deny.push(FilesystemRule {
                path: trusted,
                access: FileAccess::All,
                comment: Some("trusted policy file".into()),
            });
        }

        // The daemon's merged exports and Nix store copies of policy files
        // (flake sources of a dotfiles or project repo, including their git
        // history) expose the same rules. Store paths are globs: they are
        // never walked into the inode cache.
        let exports = [Some(&self.args.export_json), self.args.export_nix.as_ref()];
        let store_copies = STORE_POLICY_COPY_GLOBS.iter().map(PathBuf::from);
        let session_exports = self.session_export_dir();
        for path in exports
            .into_iter()
            .flatten()
            .cloned()
            .chain(store_copies)
            .chain(session_exports)
        {
            merged.filesystem.deny.push(FilesystemRule {
                path,
                access: FileAccess::All,
                comment: Some("trusted policy file".into()),
            });
        }

        StampedMerge {
            merged,
            layers: stamps,
        }
    }

    fn warn_legacy_secrets_dbus_rules(&self, path: &Path, policy: &Policy) {
        const SECRETS_DESTINATION: &str = "org.freedesktop.secrets";

        let has_legacy_rule = policy
            .dbus
            .allow
            .iter()
            .chain(&policy.dbus.deny)
            .any(|rule| rule.target.destination == SECRETS_DESTINATION);

        if !has_legacy_rule {
            return;
        }

        let should_warn = self
            .warned_legacy_secrets_dbus_paths
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(path.to_path_buf());

        if should_warn {
            tracing::warn!(
                path = %path.display(),
                "policy file contains legacy dbus rule for org.freedesktop.secrets; \
                 Secret Service access is governed exclusively by the secrets section"
            );
        }
    }

    /// Select file-policy candidates from an already resolved request context.
    ///
    /// Order is global, package base, package home, home, project, package
    /// project. Package attribution must come from the daemon's context
    /// resolver. Entries 4 and 5 must also pass project-root containment when
    /// read; selecting paths does not establish snapshot freshness.
    #[must_use]
    pub fn file_policy_sources(&self, ctx: &ResolvedRequestContext) -> [Option<PathBuf>; 6] {
        let home = ctx.paths.home();
        let project = ctx.paths.project_root();
        let package_layers = ctx
            .package
            .as_deref()
            .filter(|name| validate_package_name(name).is_ok())
            .map_or_default(|name| self.package_layer_paths(name, home, project));
        [
            Some(self.args.declarative.clone()),
            package_layers.base,
            package_layers.home_extension,
            home.map(|home| home.join(".config/agent-sandbox/policy.json")),
            home.and(project)
                .and_then(|root| trusted_project_policy_path(root).ok()),
            package_layers.project,
        ]
    }

    /// Observe and compile the file layers selected by this daemon.
    ///
    /// The context must already be resolved by the daemon. Additional sources
    /// include the DNS cache and any other files that can revoke eligibility.
    /// Watch-only paths retain socket identities without reading policy bytes.
    /// The caller retains the returned observation through the grant lifetime
    /// and establishes runtime, registration, and mount validity before
    /// publish.
    ///
    /// # Errors
    /// Refuses failed observation, changing project roots, and invalid policy
    /// documents. An error leaves the request on normal userspace enforcement.
    pub fn observe_file_network_grants(
        &self,
        pins: &Path,
        cgroup: u64,
        ctx: &ResolvedRequestContext,
        endpoints: &[std::net::SocketAddrV4],
        additional_sources: &[&Path],
        watch_only: &[&Path],
    ) -> std::io::Result<crate::store::ObservedNetworkGrants> {
        use agent_sandbox_core::network_snapshot::{
            ObservedNetworkSources, compile_file_network_grants,
        };

        let sources = self.file_policy_candidates(ctx);
        let root = ctx
            .paths
            .project_root()
            .map(Path::canonicalize)
            .transpose()?;
        let paths: Vec<_> = sources
            .iter()
            .filter_map(Option::as_deref)
            .chain(additional_sources.iter().copied())
            .collect();
        let observed =
            ObservedNetworkSources::capture_with_watches(pins, cgroup, &paths, watch_only)?;
        if ctx
            .paths
            .project_root()
            .map(Path::canonicalize)
            .transpose()?
            != root
        {
            return Err(std::io::Error::other(
                "project root changed during observation",
            ));
        }
        let mut layers = std::array::from_fn(|_| None);
        let mut position = 0;
        for (index, source) in sources.iter().enumerate() {
            if source.is_none() {
                continue;
            }
            let contained = index < 4
                || root.as_ref().is_some_and(|root| {
                    (index != 4 || (root != Path::new("/") && root.file_name().is_some()))
                        && observed
                            .resolved_path(position)
                            .is_some_and(|path| path.starts_with(root))
                });
            if contained {
                layers[index].clone_from(&observed.documents[position]);
            }
            position += 1;
        }
        // The kernel fast path cannot see the broker's dynamic SSH routes.
        let grants = if super::remote::enabled() {
            Vec::new()
        } else {
            compile_file_network_grants(&layers, endpoints)?
        };
        Ok(crate::store::ObservedNetworkGrants { observed, grants })
    }

    fn file_policy_candidates(&self, ctx: &ResolvedRequestContext) -> [Option<PathBuf>; 6] {
        let mut sources = self.file_policy_sources(ctx);
        // Watch the logical path even when its current target escapes the
        // project. Retargeting it can introduce a deny into the next merge.
        sources[4] = ctx
            .paths
            .home()
            .and_then(|_| ctx.paths.project_root())
            .map(|root| root.join(".agent-sandbox/policy.json"));
        sources
    }

    /// Paths of the three per-package policy sources for `package`.
    ///
    /// The base comes from the `--package-declarative` args map and the
    /// extension and project files are derived from the resolved home and
    /// project root.
    fn package_layer_paths(
        &self,
        package: &str,
        home_path: Option<&Path>,
        project_root_path: Option<&Path>,
    ) -> PackageLayerPaths {
        let base = self
            .args
            .package_declarative
            .iter()
            .find(|entry| entry.name == package)
            .map(|entry| entry.path.clone());

        let home_extension = home_path.map(|home| {
            home.join(".config")
                .join("agent-sandbox")
                .join("packages")
                .join(format!("{package}.json"))
        });

        let project = project_root_path.map(|root| {
            root.join(".agent-sandbox")
                .join("packages")
                .join(format!("{package}.json"))
        });

        PackageLayerPaths {
            base,
            home_extension,
            project,
        }
    }

    /// Load merged policy from async handlers without blocking the Tokio
    /// runtime.
    pub(crate) fn merged_for_worker(&self, ctx: &ResolvedRequestContext) -> Arc<Policy> {
        Self::blocking(|| self.merged_for(ctx))
    }

    /// Run filesystem-heavy policy work from async handlers without blocking
    /// the Tokio runtime.
    pub(crate) fn blocking<T>(f: impl FnOnce() -> T) -> T {
        if tokio::runtime::Handle::try_current()
            .is_ok_and(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
        {
            tokio::task::block_in_place(f)
        } else {
            f()
        }
    }

    /// Export merged policy to JSON and optionally Nix-format files, and
    /// bring every live session's filesystem export up to date.
    ///
    /// # Errors
    ///
    /// Returns `io::Error` if policy files cannot be written (serialization,
    /// directory creation, or file write failures).
    pub fn export_policy_files(&self, paths: SandboxPaths) -> std::io::Result<()> {
        let ctx = ResolvedRequestContext {
            paths,
            ids: ProcessIds::default(),
            sandbox_session_id: None,
            package: None,
        };

        let merged = self.merged_for(&ctx);

        atomic_write_text(
            &self.args.export_json,
            &(serde_json::to_string_pretty(&*merged)? + "\n"),
        )?;

        if let Some(nix_path) = &self.args.export_nix {
            let mut lines = vec![
                "# Generated by agent-sandbox-policyd.".to_string(),
                "{".to_string(),
                "  network.direct.allow = [".to_string(),
            ];

            for rule in &merged.network.direct.allow {
                let host = rule.host.replace('"', "\\\"");

                lines.push(format!(
                    "    {{ host = \"{host}\"; port = {}; }}",
                    rule.port
                ));
            }

            lines.push("  ];".to_string());
            lines.push("  network.direct.deny = [".to_string());

            for rule in &merged.network.direct.deny {
                let host = rule.host.replace('"', "\\\"");

                lines.push(format!(
                    "    {{ host = \"{host}\"; port = {}; }}",
                    rule.port
                ));
            }

            lines.extend(["  ];".to_string(), "}".to_string(), String::new()]);
            atomic_write_text(nix_path, &lines.join("\n"))?;
        }

        self.export_session_filesystems();

        Ok(())
    }
}

fn validate_package_name(package: &str) -> Result<(), PolicydError> {
    if package.is_empty() {
        return Err(PolicydError::InvalidPackageName(
            "package name must not be empty".into(),
        ));
    }

    if package.contains('/') {
        return Err(PolicydError::InvalidPackageName(format!(
            "{package:?} must not contain '/'"
        )));
    }

    if package.split('/').any(|component| component == "..") {
        return Err(PolicydError::InvalidPackageName(format!(
            "{package:?} must not contain a '..' component"
        )));
    }

    if package.chars().any(char::is_control) {
        return Err(PolicydError::InvalidPackageName(format!(
            "{package:?} must not contain control characters"
        )));
    }

    Ok(())
}

/// The launcher's child that `pid` descends from or is: the top process of
/// the sandbox the launcher started. `None` when `pid` is the launcher or not
/// below it.
fn sandbox_top_process(launcher: u32, pid: u32) -> Option<u32> {
    let mut current = pid;

    for _ in 0..256 {
        if current <= 1 || current == launcher {
            return None;
        }

        let parent = read_proc_ppid(current)?;

        if parent == launcher {
            return Some(current);
        }

        current = parent;
    }

    None
}

/// Read a process's real parent pid from `/proc/<pid>/stat`.
///
/// The comm field (parenthesised, may contain spaces) is skipped by taking
/// everything after the last `)`. The state field is then skipped, and the
/// next field is the parent pid.
pub(super) fn read_proc_ppid(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let end = stat.rfind(')')?;
    let mut fields = stat[end + 1..].split_whitespace();
    fields.next()?;
    fields.next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use agent_sandbox_core::SudoRule;

    use super::*;
    use crate::store::test_store;

    /// Launcher pair that passes the launcher binding check: the test
    /// process is the peer and its real parent is the launcher.
    fn launcher_pair() -> LauncherPair {
        let peer = std::process::id();
        let launcher = read_proc_ppid(peer).expect("parent of the test process");
        LauncherPair { launcher, peer }
    }

    /// A repeated merge for one context is served from memory while no layer
    /// file changed, and a rewritten layer is merged afresh at once.
    #[test]
    fn merged_policy_is_reused_until_a_layer_file_changes() {
        let tmp = tempfile::tempdir().expect("create tempdir");
        let declarative = tmp.path().join("policy.json");
        let store = PolicyStore::new(crate::store::test_args(
            tmp.path().join("host.sock"),
            tmp.path().join("sandbox.sock"),
            declarative.clone(),
            tmp.path().join("export.json"),
            Duration::from_secs(30),
            true,
        ));
        let ctx = ResolvedRequestContext::new(SandboxPaths::default(), ProcessIds::default(), None);
        let allows = |merged: &Policy, path: &str| {
            merged
                .filesystem
                .allow
                .iter()
                .any(|rule| rule.path == Path::new(path))
        };

        std::fs::write(
            &declarative,
            r#"{"filesystem":{"allow":[{"path":"/srv/a","access":"read"}]}}"#,
        )
        .expect("write policy");
        let first = store.merged_for(&ctx);
        assert!(Arc::ptr_eq(&first, &store.merged_for(&ctx)));
        assert!(allows(&first, "/srv/a"));

        std::fs::write(
            &declarative,
            r#"{"filesystem":{"allow":[{"path":"/srv/b","access":"read"}]}}"#,
        )
        .expect("rewrite policy");
        let second = store.merged_for(&ctx);
        assert!(!Arc::ptr_eq(&first, &second));
        assert!(allows(&second, "/srv/b") && !allows(&second, "/srv/a"));
    }

    #[test]
    fn atomic_write_text_preserves_symlink() {
        let tmp = tempfile::tempdir().expect("create tempdir");
        let real_dir = tmp.path().join("dotfiles/home/dot_config/agent-sandbox");
        let link_dir = tmp.path().join("home/.config/agent-sandbox");
        std::fs::create_dir_all(&real_dir).expect("create real dir");
        std::fs::create_dir_all(&link_dir).expect("create link dir");
        let real = real_dir.join("policy.json");
        let link = link_dir.join("policy.json");
        std::os::unix::fs::symlink(&real, &link).expect("create symlink");

        atomic_write_text(
            &link, "{}
",
        )
        .expect("write policy via symlink");

        assert!(link.is_symlink());

        assert_eq!(
            std::fs::read_to_string(real).expect("read policy file"),
            "{}\n"
        );
    }

    #[test]
    fn sandbox_peer_ignores_forged_wire_paths() {
        let store = test_store();
        let uid = nix::unistd::getuid().as_raw();
        let real_home = home_from_uid(Some(uid)).map(PathBuf::from);

        let wire = ResolvedRequestContext {
            paths: SandboxPaths::from_wire(
                Some(PathBuf::from("/attacker/cwd")),
                Some(PathBuf::from("/attacker/home")),
                Some(PathBuf::from("/attacker/project")),
            ),
            ids: ProcessIds::from_options(Some(0), Some(uid)),
            sandbox_session_id: None,
            package: None,
        };

        let resolved = store.resolve_context_with_peer(&wire, Some(TrustedPeer { pid: 0, uid }));
        assert_eq!(resolved.paths.home_path(), real_home);

        assert_ne!(
            resolved.paths.home_path(),
            Some(PathBuf::from("/attacker/home"))
        );

        assert_ne!(
            resolved.paths.project_root_path(),
            Some(PathBuf::from("/attacker/project"))
        );
    }

    #[test]
    fn root_helper_preserves_wire_paths_from_fsmon() {
        let store = test_store();

        let wire = ResolvedRequestContext {
            paths: SandboxPaths::from_wire(
                Some(PathBuf::from("/home/user")),
                Some(PathBuf::from("/home/user")),
                Some(PathBuf::from("/home/user/project")),
            ),
            ids: ProcessIds::from_options(None, None),
            sandbox_session_id: Some("sandbox-session".into()),
            package: None,
        };

        let resolved = store.resolve_context_with_peer(
            &wire,
            Some(TrustedPeer {
                pid: 42_000,
                uid: 0,
            }),
        );

        assert_eq!(
            resolved.paths.home_path(),
            Some(PathBuf::from("/home/user"))
        );

        assert_eq!(resolved.paths.cwd_path(), Some(PathBuf::from("/home/user")));

        assert_eq!(
            resolved.paths.project_root_path(),
            Some(PathBuf::from("/home/user/project"))
        );

        assert_eq!(
            resolved.sandbox_session_id.as_deref(),
            Some("sandbox-session")
        );
    }

    #[test]
    fn env_stripped_descendant_adopts_session_by_ancestry() {
        let store = test_store();
        let uid = nix::unistd::getuid().as_raw();
        let LauncherPair {
            launcher: launcher_pid,
            peer: peer_pid,
        } = launcher_pair();

        store
            .register_sandbox("sandbox-desc", "codex", uid, launcher_pid, peer_pid)
            .expect("register sandbox");

        // The requesting pid descends from the registered launcher but its
        // environment carries no AGENT_SANDBOX_SESSION_ID, like an agent's
        // tool child spawned with a whitelisted env.
        let mut child = std::process::Command::new("sleep")
            .arg("5")
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .spawn()
            .expect("spawn env-stripped child");

        let resolved = store.resolve_trusted_context(&ResolvedRequestContext::new(
            SandboxPaths::default(),
            ProcessIds::new(child.id(), uid),
            None,
        ));

        assert_eq!(resolved.sandbox_session_id.as_deref(), Some("sandbox-desc"));
        assert_eq!(resolved.package.as_deref(), Some("codex"));
        let _ = child.kill();
        let _ = child.wait();
    }

    fn registration_anchored_at(
        pid: u32,
        uid: u32,
        project_root: &str,
        package: &str,
    ) -> SandboxSessionRegistration {
        SandboxSessionRegistration {
            root: crate::store::types::RootAdoption::Adopted { pid },
            owner_uid: uid,
            project_root: PathBuf::from(project_root),
            package: Some(package.into()),
            launcher: crate::store::types::LauncherBinding::Bound {
                pid,
                start_ticks: 1,
            },
            cgroup: None,
            export_reader: None,
        }
    }

    fn sleeping_tool(session: &str, project_root: &str) -> std::process::Child {
        std::process::Command::new("sleep")
            .arg("5")
            .env("AGENT_SANDBOX_SESSION_ID", session)
            .env("AGENT_SANDBOX_PROJECT_ROOT", project_root)
            .spawn()
            .expect("spawn tool")
    }

    #[test]
    fn forged_environment_does_not_select_another_session_or_project() {
        let store = test_store();
        let uid = nix::unistd::getuid().as_raw();
        let mut victim = sleeping_tool("unused", "/work/unused");
        let LauncherPair { launcher, peer } = launcher_pair();

        store
            .register_sandbox("real", "codex", uid, launcher, peer)
            .expect("register sandbox");

        store.sandbox_sessions.update(|sessions| {
            sessions.get_mut("real").expect("real session").project_root =
                PathBuf::from("/work/real");
            sessions.insert(
                "victim".into(),
                registration_anchored_at(victim.id(), uid, "/work/victim", "other"),
            );
        });

        // The tool descends from the real session's launcher and carries the
        // victim session's id and project root in its environment and on
        // the wire.
        let mut tool = sleeping_tool("victim", "/work/victim");

        let resolved = store.resolve_trusted_context(&ResolvedRequestContext::new(
            SandboxPaths::from_wire(None, None, Some(PathBuf::from("/work/victim"))),
            ProcessIds::new(tool.id(), uid),
            Some("victim".into()),
        ));

        let _ = tool.kill();
        let _ = tool.wait();
        let _ = victim.kill();
        let _ = victim.wait();

        assert_eq!(resolved.sandbox_session_id.as_deref(), Some("real"));
        assert_eq!(resolved.package.as_deref(), Some("codex"));
        assert_eq!(resolved.paths.project_root(), Some(Path::new("/work/real")));
    }

    #[test]
    fn forged_environment_without_an_adoptable_session_selects_no_project() {
        let store = test_store();
        let uid = nix::unistd::getuid().as_raw();
        let mut victim = sleeping_tool("unused", "/work/unused");

        store.sandbox_sessions.update(|sessions| {
            sessions.insert(
                "victim".into(),
                registration_anchored_at(victim.id(), uid, "/work/victim", "other"),
            );
        });

        // Nothing registers the tool's own tree, so only its claims name the
        // victim's session and project.
        let mut tool = sleeping_tool("victim", "/work/victim");

        let resolved = store.resolve_trusted_context(&ResolvedRequestContext::new(
            SandboxPaths::from_wire(None, None, Some(PathBuf::from("/work/victim"))),
            ProcessIds::new(tool.id(), uid),
            Some("victim".into()),
        ));

        let _ = tool.kill();
        let _ = tool.wait();
        let _ = victim.kill();
        let _ = victim.wait();

        assert_eq!(resolved.sandbox_session_id, None);
        assert_eq!(resolved.package, None);
        assert_eq!(resolved.paths.project_root(), None);
    }

    fn registered_project_root(store: &PolicyStore, session: &str) -> PathBuf {
        store
            .sandbox_sessions
            .snapshot()
            .get(session)
            .expect("registration")
            .project_root
            .clone()
    }

    #[test]
    fn registration_stores_the_launcher_project_root() {
        let store = test_store();
        let LauncherPair { launcher, peer } = launcher_pair();

        store
            .register_sandbox_at(
                "rooted",
                "omp",
                1000,
                launcher,
                peer,
                "/work/project".into(),
            )
            .expect("register sandbox");

        assert_eq!(
            registered_project_root(&store, "rooted"),
            PathBuf::from("/work/project")
        );

        // An empty or relative root names no project.
        for (index, root) in ["", "work/project"].into_iter().enumerate() {
            let session = format!("unrooted-{index}");
            store
                .register_sandbox_at(&session, "omp", 1000, launcher, peer, root.into())
                .expect("register sandbox");

            assert_eq!(registered_project_root(&store, &session), PathBuf::new());
        }

        // Registering again replaces the root with the launcher's.
        store
            .register_sandbox_at("rooted", "omp", 1000, launcher, peer, "/work/other".into())
            .expect("register sandbox again");

        assert_eq!(
            registered_project_root(&store, "rooted"),
            PathBuf::from("/work/other")
        );
    }

    #[test]
    fn sandbox_peer_environment_never_sets_or_narrows_the_project_root() {
        let store = test_store();
        let uid = nix::unistd::getuid().as_raw();
        let LauncherPair { launcher, peer } = launcher_pair();

        store
            .register_sandbox_at("rooted", "omp", uid, launcher, peer, "/work/project".into())
            .expect("register sandbox");

        store
            .register_sandbox_at("bare", "omp", uid, launcher, peer, PathBuf::new())
            .expect("register sandbox");

        // A launcher descendant adopted as the root claims a narrower
        // project, and a peer of an unknown session claims one too.
        let mut tool = sleeping_tool("rooted", "/work/project/sub");

        for session in ["rooted", "bare", "unbound"] {
            store
                .note_sandbox_peer(
                    TrustedPeer {
                        pid: tool.id(),
                        uid,
                    },
                    session,
                )
                .expect("record sandbox peer");
        }

        let _ = tool.kill();
        let _ = tool.wait();

        assert_eq!(
            registered_project_root(&store, "rooted"),
            PathBuf::from("/work/project")
        );
        assert_eq!(registered_project_root(&store, "bare"), PathBuf::new());
        assert_eq!(registered_project_root(&store, "unbound"), PathBuf::new());
    }

    /// The context fsmon sends for an event: the paths and session id policyd
    /// gave it at spawn, the opener's host tid, and no uid; the connection is
    /// root's.
    fn fsmon_event(tid: u32, session: &str) -> ResolvedRequestContext {
        ResolvedRequestContext::new(
            SandboxPaths::from_wire(
                Some("/work/real".into()),
                Some("/home/real".into()),
                Some("/work/real".into()),
            ),
            ProcessIds::from_options(Some(tid), None),
            Some(session.into()),
        )
    }

    #[test]
    fn fsmon_event_is_attributed_by_the_openers_ancestry() {
        let store = test_store();
        let uid = nix::unistd::getuid().as_raw();
        let LauncherPair { launcher, peer } = launcher_pair();

        store
            .register_sandbox_at("real", "codex", uid, launcher, peer, "/work/real".into())
            .expect("register sandbox");

        store
            .note_sandbox_peer(TrustedPeer { pid: peer, uid }, "real")
            .expect("adopt the root");

        let mut tool = sleeping_tool("victim", "/work/victim");
        let root_peer = TrustedPeer { pid: 1, uid: 0 };

        // The opener descends from the session root.
        let own = store.resolve_context_with_peer(&fsmon_event(tool.id(), "real"), Some(root_peer));

        assert_eq!(own.sandbox_session_id.as_deref(), Some("real"));
        assert_eq!(own.package.as_deref(), Some("codex"));
        assert_eq!(own.paths.project_root(), Some(Path::new("/work/real")));

        // An opener outside the session adopts nothing, whatever the event
        // names.
        let outsider = store.resolve_context_with_peer(&fsmon_event(1, "real"), Some(root_peer));

        assert_eq!(outsider.package, None);

        let _ = tool.kill();
        let _ = tool.wait();
    }

    #[test]
    fn restart_keeps_the_registered_project_for_running_sandboxes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = crate::store::RestartPaths {
            state: dir.path().join("sandbox-state.json"),
            handoff: dir.path().join("policyd-handoff.json"),
        };
        let uid = nix::unistd::getuid().as_raw();
        let LauncherPair { launcher, peer } = launcher_pair();

        let mut first = test_store();
        first.restore_from(paths.clone());

        first
            .register_sandbox_at("real", "codex", uid, launcher, peer, "/work/real".into())
            .expect("register sandbox");

        first
            .note_sandbox_peer(TrustedPeer { pid: peer, uid }, "real")
            .expect("adopt the root");

        drop(first);

        // The restarted daemon attributes the running sandbox's requests as
        // before: an fsmon event of a descendant of the root, and the root's
        // own request over the sandbox socket.
        let mut second = test_store();
        second.restore_from(paths);

        let mut tool = sleeping_tool("victim", "/work/victim");

        let event = second.resolve_context_with_peer(
            &fsmon_event(tool.id(), "real"),
            Some(TrustedPeer { pid: 1, uid: 0 }),
        );

        let _ = tool.kill();
        let _ = tool.wait();

        assert_eq!(event.sandbox_session_id.as_deref(), Some("real"));
        assert_eq!(event.package.as_deref(), Some("codex"));
        assert_eq!(event.paths.project_root(), Some(Path::new("/work/real")));

        let own = second.resolve_context_with_peer(
            &ResolvedRequestContext::new(
                SandboxPaths::default(),
                ProcessIds::from_options(Some(peer), Some(uid)),
                Some("real".into()),
            ),
            Some(TrustedPeer { pid: peer, uid }),
        );

        assert_eq!(own.package.as_deref(), Some("codex"));
        assert_eq!(own.paths.project_root(), Some(Path::new("/work/real")));
    }

    /// What a context resolved for a peer that claims a session carries.
    #[derive(Debug, PartialEq, Eq)]
    struct Claimed {
        session: Option<String>,

        /// Whether the context may use the approval recorded for "victim".
        uses_victim_approval: bool,
    }

    async fn claimed_session_grants(
        store: &PolicyStore,
        peer: TrustedPeer,
        session: &str,
    ) -> Claimed {
        let resolved = store.resolve_context_with_peer(
            &ResolvedRequestContext::new(
                SandboxPaths::default(),
                ProcessIds::from_options(Some(peer.pid), Some(peer.uid)),
                Some(session.into()),
            ),
            Some(peer),
        );

        let allowed = store
            .static_filesystem_allowed(Path::new("/victim/file"), FileAccess::Read, &resolved)
            .await;

        Claimed {
            session: resolved.sandbox_session_id,
            uses_victim_approval: allowed,
        }
    }

    #[tokio::test]
    async fn peer_claiming_another_session_gets_neither_its_id_nor_its_approvals() {
        let store = test_store();
        let uid = nix::unistd::getuid().as_raw();
        let LauncherPair { launcher, peer } = launcher_pair();
        let mut victim = sleeping_tool("unused", "/work/unused");

        // The victim session is anchored at its own process and holds a
        // session-scoped approval.
        store.sandbox_sessions.update(|sessions| {
            sessions.insert(
                "victim".into(),
                registration_anchored_at(victim.id(), uid, "/work/victim", "other"),
            );
        });

        store
            .store_sandbox_static_allow(
                &ResolvedRequestContext::new(
                    SandboxPaths::default(),
                    ProcessIds::default(),
                    Some("victim".into()),
                ),
                vec![FilesystemRule::new(
                    "/victim/**",
                    FileAccess::All,
                    "session approval",
                )],
            )
            .await;

        // The attacker is a member of another sandbox session of its own.
        store
            .register_sandbox_at("mine", "codex", uid, launcher, peer, "/work/mine".into())
            .expect("register sandbox");

        store
            .note_sandbox_peer(TrustedPeer { pid: peer, uid }, "mine")
            .expect("adopt the root");

        let attacker = TrustedPeer { pid: peer, uid };

        assert_eq!(
            claimed_session_grants(&store, attacker, "mine").await,
            Claimed {
                session: Some("mine".into()),
                uses_victim_approval: false
            },
            "a session the peer stands in is carried, without the victim's approvals"
        );

        assert_eq!(
            claimed_session_grants(&store, attacker, "victim").await,
            Claimed {
                session: None,
                uses_victim_approval: false
            },
            "another registered session's id is dropped"
        );

        assert_eq!(
            claimed_session_grants(&store, attacker, "never-registered").await,
            Claimed {
                session: None,
                uses_victim_approval: false
            },
            "an unregistered id is dropped"
        );

        // The victim's own process is held to its approvals.
        let own = store.resolve_context_with_peer(
            &ResolvedRequestContext::new(
                SandboxPaths::default(),
                ProcessIds::from_options(Some(victim.id()), Some(uid)),
                Some("victim".into()),
            ),
            Some(TrustedPeer { pid: 1, uid: 0 }),
        );

        assert_eq!(own.sandbox_session_id.as_deref(), Some("victim"));
        assert!(
            store
                .static_filesystem_allowed(Path::new("/victim/file"), FileAccess::Read, &own)
                .await
        );

        let _ = victim.kill();
        let _ = victim.wait();
    }

    #[test]
    fn host_peer_keeps_the_session_it_names() {
        let store = test_store();
        let uid = nix::unistd::getuid().as_raw();

        store.sandbox_sessions.update(|sessions| {
            sessions.insert(
                "owned".into(),
                registration_anchored_at(1, uid, "/work/owned", "codex"),
            );
        });

        let claim = |session: &str| {
            store
                .resolve_host_context(
                    &ResolvedRequestContext::new(
                        SandboxPaths::default(),
                        ProcessIds::default(),
                        Some(session.into()),
                    ),
                    TrustedPeer { pid: 1, uid },
                )
                .sandbox_session_id
        };

        assert_eq!(claim("owned").as_deref(), Some("owned"));
        assert_eq!(
            claim("not-yet-registered").as_deref(),
            Some("not-yet-registered")
        );
    }

    #[test]
    fn root_is_the_sandbox_top_process_not_the_first_helper_to_ask() {
        let store = test_store();
        let uid = nix::unistd::getuid().as_raw();
        let LauncherPair { launcher, peer } = launcher_pair();

        store
            .register_sandbox_at("s", "codex", uid, launcher, peer, "/work/real".into())
            .expect("register sandbox");

        // The launcher never adopts itself.
        store
            .note_sandbox_peer(TrustedPeer { pid: launcher, uid }, "s")
            .expect("launcher request");

        assert_eq!(
            store
                .sandbox_sessions
                .snapshot()
                .get("s")
                .map(|reg| reg.root),
            Some(crate::store::types::RootAdoption::Unadopted)
        );

        // A short-lived helper deep in the sandbox is the first to ask.
        let mut helper = sleeping_tool("s", "/work/real");

        store
            .note_sandbox_peer(
                TrustedPeer {
                    pid: helper.id(),
                    uid,
                },
                "s",
            )
            .expect("helper request");

        let _ = helper.kill();
        let _ = helper.wait();

        assert_eq!(
            store
                .sandbox_sessions
                .snapshot()
                .get("s")
                .map(|reg| reg.root),
            Some(crate::store::types::RootAdoption::Adopted { pid: peer }),
            "the root is the launcher's child, not the helper"
        );

        // A sibling asking after the helper exited keeps session and package.
        let mut sibling = sleeping_tool("s", "/work/real");

        let resolved = store.resolve_context_with_peer(
            &ResolvedRequestContext::new(
                SandboxPaths::default(),
                ProcessIds::from_options(Some(sibling.id()), Some(uid)),
                Some("s".into()),
            ),
            Some(TrustedPeer {
                pid: sibling.id(),
                uid,
            }),
        );

        let _ = sibling.kill();
        let _ = sibling.wait();

        assert_eq!(resolved.sandbox_session_id.as_deref(), Some("s"));
        assert_eq!(resolved.package.as_deref(), Some("codex"));
        assert_eq!(resolved.paths.project_root(), Some(Path::new("/work/real")));
    }

    #[test]
    fn foreign_uid_descendant_does_not_adopt_session() {
        let store = test_store();
        let uid = nix::unistd::getuid().as_raw();
        let LauncherPair {
            launcher: launcher_pid,
            peer: peer_pid,
        } = launcher_pair();
        let foreign_uid = uid.wrapping_add(1).max(1);

        store
            .register_sandbox("sandbox-uid", "codex", uid, launcher_pid, peer_pid)
            .expect("register sandbox");

        let resolved = store.resolve_trusted_context(&ResolvedRequestContext::new(
            SandboxPaths::default(),
            ProcessIds::new(peer_pid, foreign_uid),
            None,
        ));

        assert_eq!(resolved.sandbox_session_id, None);
    }

    #[test]
    fn wire_tracee_pid_preferred_over_broker_peer() {
        let store = test_store();
        let pid = std::process::id();

        let parent = std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|stat| {
                let end = stat.rfind(')')?;
                let mut fields = stat[end + 1..].split_whitespace();
                fields.next()?;
                fields.next()?.parse().ok()
            })
            .expect("parent pid");

        let wire = ResolvedRequestContext {
            paths: SandboxPaths::default(),
            ids: ProcessIds::from_options(Some(pid), Some(1000)),
            sandbox_session_id: None,
            package: None,
        };

        let resolved = store.resolve_context_with_peer(
            &wire,
            Some(TrustedPeer {
                pid: parent,
                uid: 1000,
            }),
        );

        assert_eq!(resolved.ids.pid(), Some(pid));
    }

    #[test]
    fn broker_peer_above_adopted_root_is_attributed() {
        // The syscall broker is the parent of the session root (the fs-arm
        // entry process). Under a pid namespace the wire tracee pid is
        // jail-local, so the broker's host peer pid is used for
        // verification, and the descendant check alone would reject it.
        let store = test_store();

        let uid = nix::unistd::getuid().as_raw();
        let root_pid = std::process::id();
        let broker_pid = read_proc_ppid(root_pid).expect("parent of the test process");
        let launcher_pid = read_proc_ppid(broker_pid).expect("grandparent of the test process");

        store.sandbox_sessions.update(|sessions| {
            sessions.insert("broker-session".into(), SandboxSessionRegistration {
                root: crate::store::types::RootAdoption::Adopted { pid: root_pid },
                owner_uid: uid,
                project_root: PathBuf::from("/work/project"),
                package: Some("codex".into()),
                launcher: crate::store::types::LauncherBinding::Bound {
                    pid: launcher_pid,
                    start_ticks: agent_sandbox_core::socket_owner::process_start_time_ticks(
                        launcher_pid,
                    )
                    .expect("launcher start time"),
                },
                cgroup: None,
                export_reader: None,
            });
        });

        // The wire pid is a jail-local tracee pid (unresolvable from the
        // host); the peer is the broker, an ancestor of the adopted root
        // that descends from the recorded launcher.
        let wire = ResolvedRequestContext {
            paths: SandboxPaths::default(),
            ids: ProcessIds::from_options(Some(2_147_483_647), None),
            sandbox_session_id: Some("broker-session".into()),
            package: None,
        };

        let resolved = store.resolve_context_with_peer(
            &wire,
            Some(TrustedPeer {
                pid: broker_pid,
                uid,
            }),
        );

        assert_eq!(
            resolved.package.as_deref(),
            Some("codex"),
            "the broker must be attributed to its session"
        );
    }

    #[test]
    fn broker_tracee_beside_root_is_attributed() {
        // The broker's CheckResource carries the tracee pid, which descends
        // from the broker but lives beside the adopted root (the fs-arm)
        // rather than under it. The verification must use the authenticated
        // peer's host pid, not the tracee pid.
        let store = test_store();

        let uid = nix::unistd::getuid().as_raw();
        let root_pid = std::process::id();
        let peer_pid = read_proc_ppid(root_pid).expect("parent of the test process");
        let launcher_pid = read_proc_ppid(peer_pid).expect("grandparent of the test process");

        store.sandbox_sessions.update(|sessions| {
            sessions.insert("broker-tracee-session".into(), SandboxSessionRegistration {
                root: crate::store::types::RootAdoption::Adopted { pid: root_pid },
                owner_uid: uid,
                project_root: PathBuf::from("/work/project"),
                package: Some("codex".into()),
                launcher: crate::store::types::LauncherBinding::Bound {
                    pid: launcher_pid,
                    start_ticks: agent_sandbox_core::socket_owner::process_start_time_ticks(
                        launcher_pid,
                    )
                    .expect("launcher start time"),
                },
                cgroup: None,
                export_reader: None,
            });
        });

        // The wire tracee pid is the peer itself (a descendant of the peer,
        // but not of the adopted root).
        let wire = ResolvedRequestContext {
            paths: SandboxPaths::default(),
            ids: ProcessIds::from_options(Some(peer_pid), None),
            sandbox_session_id: Some("broker-tracee-session".into()),
            package: None,
        };

        let resolved =
            store.resolve_context_with_peer(&wire, Some(TrustedPeer { pid: peer_pid, uid }));

        assert_eq!(
            resolved.package.as_deref(),
            Some("codex"),
            "the broker's tracee must be attributed to its session"
        );

        // The tracee carries no AGENT_SANDBOX_PROJECT_ROOT under /work/project
        // (a scrubbed-env tool such as a Python kernel); it must still get the
        // session's project policy layer.
        assert_eq!(
            resolved.paths.project_root(),
            Some(Path::new("/work/project")),
            "a tracee without a project root claim must use the registered root"
        );
    }

    #[tokio::test]
    async fn declarative_policy_is_denied_to_sandbox_requests() {
        let store = test_store();

        let ctx = ResolvedRequestContext {
            paths: SandboxPaths::new("/home/user/project", "/home/user", "/home/user/project"),
            ids: ProcessIds::default(),
            sandbox_session_id: None,
            package: None,
        };

        assert!(
            store
                .filesystem_policy_denied(
                    Path::new("/tmp/declarative.json"),
                    FileAccess::Read,
                    &ctx,
                )
                .await,
            "sandbox reads of declarative policy must be denied"
        );
    }

    #[test]
    fn forged_home_does_not_load_policy_from_attacker_path() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let real_home = tmp.path().join("home/user");
        let evil = tmp.path().join("evil");
        std::fs::create_dir_all(real_home.join(".config/agent-sandbox")).expect("real config");
        std::fs::create_dir_all(evil.join(".config/agent-sandbox")).expect("evil config");

        std::fs::write(
            real_home.join(".config/agent-sandbox/policy.json"),
            r#"{"network":{"direct":{"allow":[],"deny":[]},"http":{"allow":[],"deny":[]}},"sudo":{"allow":[],"deny":[]},"filesystem":{"allow":[],"deny":[]},"resources":{"allow":[],"deny":[]}}"#,
        )
        .expect("real policy");

        std::fs::write(
            evil.join(".config/agent-sandbox/policy.json"),
            serde_json::to_string(&Policy {
                sudo: agent_sandbox_core::SudoSection {
                    allow: vec![SudoRule::new(vec!["id".into()], "evil")],
                    deny: vec![],
                },
                ..Policy::default()
            })
            .expect("serialize"),
        )
        .expect("evil policy");

        let store = test_store();
        let uid = nix::unistd::getuid().as_raw();

        let forged = ResolvedRequestContext {
            paths: SandboxPaths::from_wire(Some(evil.clone()), Some(evil.clone()), Some(evil)),
            ids: ProcessIds::from_options(Some(0), Some(uid)),
            sandbox_session_id: None,
            package: None,
        };

        let resolved = store.resolve_context_with_peer(&forged, Some(TrustedPeer { pid: 0, uid }));
        let merged = store.merged_for(&resolved);

        assert!(
            merged.sudo.allow.is_empty(),
            "forged home must not load attacker sudo allow rules"
        );
    }

    #[test]
    fn register_sandbox_stores_package_and_owner() {
        let store = test_store();
        let LauncherPair { launcher, peer } = launcher_pair();

        store
            .register_sandbox("sandbox-a", "omp", 1000, launcher, peer)
            .expect("register sandbox");

        let sessions = store.sandbox_sessions.snapshot();

        let reg = sessions
            .get("sandbox-a")
            .expect("registration must exist after register_sandbox");

        assert_eq!(reg.package.as_deref(), Some("omp"));
        assert_eq!(reg.owner_uid, 1000);
        drop(sessions);
    }

    #[test]
    fn register_sandbox_stores_launcher_pid() {
        let store = test_store();
        let LauncherPair { launcher, peer } = launcher_pair();

        store
            .register_sandbox("sandbox-a", "omp", 1000, launcher, peer)
            .expect("register sandbox");

        let sessions = store.sandbox_sessions.snapshot();

        let reg = sessions
            .get("sandbox-a")
            .expect("registration must exist after register_sandbox");

        assert_eq!(
            reg.launcher.pid(),
            Some(launcher),
            "registration must record the verified launcher pid"
        );

        drop(sessions);
    }

    #[test]
    fn register_sandbox_rejects_mismatched_launcher_pid() {
        let store = test_store();
        let LauncherPair { launcher, peer } = launcher_pair();
        let zero = store.register_sandbox("sandbox-a", "omp", 1000, 0, peer);

        assert!(
            matches!(zero, Err(PolicydError::InvalidLauncherPid)),
            "launcher pid 0 must be rejected, got: {zero:?}"
        );

        let wrong =
            store.register_sandbox("sandbox-a", "omp", 1000, launcher.wrapping_add(1), peer);

        assert!(
            matches!(wrong, Err(PolicydError::InvalidLauncherPid)),
            "a launcher pid that is not the peer's real parent must be rejected, got: {wrong:?}"
        );

        let missing_peer = store.register_sandbox("sandbox-a", "omp", 1000, launcher, u32::MAX);

        assert!(
            matches!(missing_peer, Err(PolicydError::InvalidLauncherPid)),
            "a peer pid without a /proc entry must be rejected, got: {missing_peer:?}"
        );

        assert!(
            store.sandbox_sessions.snapshot().get("sandbox-a").is_none(),
            "rejected registrations must not create a session"
        );
    }

    #[test]
    fn note_sandbox_peer_adopts_only_launcher_descendants() {
        let store = test_store();
        let LauncherPair { launcher, peer } = launcher_pair();

        store
            .register_sandbox("sandbox-a", "omp", 1000, launcher, peer)
            .expect("register sandbox");

        // A peer that is not a descendant of the launcher (init, pid 1)
        // must not be adopted as the root of a pre-registered session.
        store
            .note_sandbox_peer(TrustedPeer { pid: 1, uid: 1000 }, "sandbox-a")
            .expect("record sandbox peer");

        let sessions = store.sandbox_sessions.snapshot();

        let reg = sessions.get("sandbox-a").expect("registration exists");

        assert_eq!(
            reg.root,
            crate::store::types::RootAdoption::Unadopted,
            "a non-descendant peer must not claim a pre-registered session's root"
        );

        drop(sessions);

        // A real descendant adopts the launcher's child it descends from, here
        // the test process, as root.
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn a child of the test process");

        let child_pid = child.id();

        store
            .note_sandbox_peer(
                TrustedPeer {
                    pid: child_pid,
                    uid: 1000,
                },
                "sandbox-a",
            )
            .expect("record sandbox peer");

        let sessions = store.sandbox_sessions.snapshot();

        let reg = sessions.get("sandbox-a").expect("registration exists");

        assert_eq!(
            reg.root.pid(),
            Some(peer),
            "a descendant of the launcher must adopt the launcher's child as the session root"
        );

        drop(sessions);
        child.kill().expect("kill child");
        let _ = child.wait();
    }

    #[test]
    fn register_sandbox_rejects_different_package() {
        let store = test_store();
        let LauncherPair { launcher, peer } = launcher_pair();

        store
            .register_sandbox("sandbox-a", "omp", 1000, launcher, peer)
            .expect("first registration");

        let result = store.register_sandbox("sandbox-a", "other", 1000, launcher, peer);

        assert!(
            matches!(result, Err(PolicydError::PackageImmutable)),
            "second registration with a different package must be rejected, got: {result:?}"
        );

        let sessions = store.sandbox_sessions.snapshot();

        let reg = sessions.get("sandbox-a").expect("registration exists");

        assert_eq!(
            reg.package.as_deref(),
            Some("omp"),
            "stored package must be unchanged after rejected re-registration"
        );

        drop(sessions);
    }

    #[test]
    fn register_sandbox_same_package_re_registers() {
        let store = test_store();
        let LauncherPair { launcher, peer } = launcher_pair();

        store
            .register_sandbox("sandbox-a", "omp", 1000, launcher, peer)
            .expect("first registration");

        store
            .register_sandbox("sandbox-a", "omp", 2000, launcher, peer)
            .expect("same-package re-registration must succeed");

        let sessions = store.sandbox_sessions.snapshot();

        let reg = sessions.get("sandbox-a").expect("registration exists");
        assert_eq!(reg.package.as_deref(), Some("omp"));
        assert_eq!(reg.owner_uid, 2000);
        drop(sessions);
    }

    #[test]
    fn register_sandbox_rejects_invalid_package_names() {
        let store = test_store();
        let LauncherPair { launcher, peer } = launcher_pair();

        for package in ["", "a/b", "..", "a/../b", "bad\nname"] {
            let result = store.register_sandbox("sandbox-a", package, 1000, launcher, peer);

            assert!(
                matches!(result, Err(PolicydError::InvalidPackageName(_))),
                "package name {package:?} must be rejected, got: {result:?}"
            );
        }

        assert!(
            store.sandbox_sessions.snapshot().get("sandbox-a").is_none(),
            "rejected registrations must not create a session"
        );
    }

    #[test]
    fn note_sandbox_peer_preserves_package_and_adopts_root() {
        let store = test_store();
        let LauncherPair {
            launcher,
            peer: pid,
        } = launcher_pair();

        store
            .register_sandbox("sandbox-a", "omp", 1000, launcher, pid)
            .expect("register sandbox");

        store
            .note_sandbox_peer(TrustedPeer { pid, uid: 1000 }, "sandbox-a")
            .expect("record sandbox peer");

        let sessions = store.sandbox_sessions.snapshot();

        let reg = sessions.get("sandbox-a").expect("registration exists");

        assert_eq!(
            reg.package.as_deref(),
            Some("omp"),
            "note_sandbox_peer must not clobber the registered package"
        );

        assert_eq!(
            reg.root.pid(),
            Some(pid),
            "note_sandbox_peer must adopt the first sandbox peer as the session root"
        );

        drop(sessions);
    }

    fn package_store(
        dir: &tempfile::TempDir,
        packages: Vec<crate::store::PackageDeclarative>,
    ) -> PolicyStore {
        let mut args = crate::store::test_args(
            dir.path().join("test.sock"),
            dir.path().join("test-sandbox.sock"),
            dir.path().join("declarative.json"),
            dir.path().join("export.json"),
            Duration::from_secs(30),
            true,
        );

        args.package_declarative = packages;

        PolicyStore::new(args)
    }

    fn write_fs_policy(path: &Path, allow: &[&str], deny: &[&str]) {
        let policy = Policy {
            filesystem: agent_sandbox_core::FilesystemSection {
                allow: allow
                    .iter()
                    .map(|p| FilesystemRule::new(p, FileAccess::Read, "test"))
                    .collect(),
                deny: deny
                    .iter()
                    .map(|p| FilesystemRule::new(p, FileAccess::Read, "test"))
                    .collect(),
            },
            ..Default::default()
        };

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create policy dir");
        }

        std::fs::write(
            path,
            serde_json::to_string(&policy).expect("serialize policy"),
        )
        .expect("write policy");
    }

    fn omp_context(
        home: PathBuf,
        project: PathBuf,
        package: Option<&str>,
    ) -> ResolvedRequestContext {
        ResolvedRequestContext {
            paths: SandboxPaths::from_wire(Some(project.clone()), Some(home), Some(project)),
            ids: ProcessIds::default(),
            sandbox_session_id: Some("s1".into()),
            package: package.map(str::to_string),
        }
    }

    fn fs_allowed(merged: &Policy, path: &str) -> bool {
        merged
            .filesystem
            .allow
            .iter()
            .any(|r| r.path == Path::new(path) && r.access == FileAccess::Read)
    }

    fn fs_denied(merged: &Policy, path: &str) -> bool {
        merged
            .filesystem
            .deny
            .iter()
            .any(|r| r.path == Path::new(path))
    }

    #[test]
    fn attributed_session_merges_home_extension_allow() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let project = dir.path().join("repo");
        let base = dir.path().join("omp-base.json");
        write_fs_policy(&dir.path().join("declarative.json"), &[], &[]);
        write_fs_policy(&base, &["/granted/base"], &[]);

        write_fs_policy(
            &home.join(".config/agent-sandbox/packages/omp.json"),
            &["/granted/home-ext"],
            &[],
        );

        let store = package_store(&dir, vec![crate::store::PackageDeclarative {
            name: "omp".to_string(),
            path: base,
        }]);
        let merged = store.merged_for(&omp_context(home, project, Some("omp")));

        assert!(
            fs_allowed(&merged, "/granted/base"),
            "package base file must load for an attributed session"
        );

        assert!(
            fs_allowed(&merged, "/granted/home-ext"),
            "home extension file must load for an attributed session"
        );
    }

    #[test]
    fn package_merge_order_and_deny_wins() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let project = dir.path().join("repo");

        // Layer order, lowest priority first: declarative, package base,
        // package home extension, user, project shared, package project.
        // Deny-wins: any deny shadows the matching allow from any layer.
        write_fs_policy(&dir.path().join("declarative.json"), &[], &["/d-global"]);

        let base = dir.path().join("omp-base.json");
        write_fs_policy(&base, &["/d-global", "/granted/base"], &["/d-package"]);

        write_fs_policy(
            &home.join(".config/agent-sandbox/packages/omp.json"),
            &["/d-global", "/d-package", "/granted/ext"],
            &["/d-user"],
        );

        write_fs_policy(
            &home.join(".config/agent-sandbox/policy.json"),
            &["/d-user", "/granted/user"],
            &["/d-project"],
        );

        write_fs_policy(
            &project.join(".agent-sandbox/policy.json"),
            &["/d-project", "/granted/project"],
            &[],
        );

        write_fs_policy(
            &project.join(".agent-sandbox/packages/omp.json"),
            &["/granted/pkg-project"],
            &[],
        );

        let store = package_store(&dir, vec![crate::store::PackageDeclarative {
            name: "omp".to_string(),
            path: base,
        }]);
        let merged = store.merged_for(&omp_context(home, project, Some("omp")));

        // Declarative deny shadows the package allow from the base and the
        // extension files: an extension file cannot override a NixOS-declared
        // deny.
        assert!(fs_denied(&merged, "/d-global"));

        assert!(!fs_allowed(&merged, "/d-global"));

        // Package deny shadows the user allow.
        assert!(fs_denied(&merged, "/d-package"));

        assert!(!fs_allowed(&merged, "/d-package"));

        // User deny shadows the project allow.
        assert!(fs_denied(&merged, "/d-user"));

        assert!(!fs_allowed(&merged, "/d-user"));
        assert!(fs_denied(&merged, "/d-project"));
        assert!(!fs_allowed(&merged, "/d-project"));

        // Non-conflicting allows from every layer survive in order.
        assert!(fs_allowed(&merged, "/granted/base"));

        assert!(fs_allowed(&merged, "/granted/ext"));
        assert!(fs_allowed(&merged, "/granted/user"));
        assert!(fs_allowed(&merged, "/granted/project"));
        assert!(fs_allowed(&merged, "/granted/pkg-project"));
    }

    #[test]
    fn package_project_file_applies_only_to_matching_package() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let project = dir.path().join("repo");
        write_fs_policy(&dir.path().join("declarative.json"), &[], &[]);

        write_fs_policy(
            &project.join(".agent-sandbox/packages/omp.json"),
            &["/omp-only"],
            &[],
        );

        write_fs_policy(
            &project.join(".agent-sandbox/packages/codex.json"),
            &["/codex-only"],
            &[],
        );

        let store = package_store(&dir, vec![crate::store::PackageDeclarative {
            name: "omp".to_string(),
            path: dir.path().join("omp-base.json"),
        }]);
        let omp = store.merged_for(&omp_context(home.clone(), project.clone(), Some("omp")));
        assert!(fs_allowed(&omp, "/omp-only"));
        assert!(!fs_allowed(&omp, "/codex-only"));
        let codex = store.merged_for(&omp_context(home, project, Some("codex")));

        assert!(
            !fs_allowed(&codex, "/omp-only"),
            "a different package in the same project must not see the omp project file"
        );
    }

    const WORKSPACE_POLICY: &str = r#"{"remote_hosts":{"worker":{"workspace":"~/repo"}}}"#;
    const RELATIVE_POLICY: &str = r#"{"remote_hosts":{"worker":{"filesystem":{"deny":[{"path":"./private","access":"all"}]}}}}"#;

    fn write_text(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().expect("policy parent")).expect("create policy dir");
        std::fs::write(path, text).expect("write policy");
    }

    #[test]
    fn project_and_project_package_layers_keep_remote_workspaces() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let project = dir.path().join("repo");
        std::fs::create_dir_all(&home).expect("create home");
        write_fs_policy(&dir.path().join("declarative.json"), &[], &[]);
        write_text(
            &project.join(".agent-sandbox/policy.json"),
            WORKSPACE_POLICY,
        );
        write_text(
            &project.join(".agent-sandbox/packages/omp.json"),
            RELATIVE_POLICY,
        );

        let store = package_store(&dir, Vec::new());
        let merged = store.merged_for(&omp_context(home, project, Some("omp")));

        assert!(!merged.custody_failed);
        assert!(!fs_denied(&merged, "/"));
        let host = merged
            .remote_host(&["worker".into()])
            .expect("a workspace resolves the ./ rule");
        assert_eq!(host.workspace.as_deref(), Some(Path::new("~/repo")));
        assert_eq!(host.filesystem.deny[0].path, Path::new("./private"));
    }

    #[test]
    fn global_layers_with_remote_workspaces_fail_closed() {
        for layer in ["declarative", "package base", "package home", "user"] {
            for document in [WORKSPACE_POLICY, RELATIVE_POLICY] {
                let dir = tempfile::tempdir().expect("tempdir");
                let home = dir.path().join("home");
                let project = dir.path().join("repo");
                let base = dir.path().join("omp-base.json");
                std::fs::create_dir_all(&project).expect("create project");
                write_fs_policy(&dir.path().join("declarative.json"), &[], &[]);
                write_fs_policy(&base, &[], &[]);
                let refused = match layer {
                    "declarative" => dir.path().join("declarative.json"),
                    "package base" => base.clone(),
                    "package home" => home.join(".config/agent-sandbox/packages/omp.json"),
                    _ => home.join(".config/agent-sandbox/policy.json"),
                };
                write_text(&refused, document);

                let store = package_store(&dir, vec![crate::store::PackageDeclarative {
                    name: "omp".to_string(),
                    path: base,
                }]);
                let merged = store.merged_for(&omp_context(home, project, Some("omp")));

                assert!(!fs_denied(&merged, "/"), "{layer}: {document}");
                let host = &merged.remote_hosts["worker"];
                assert!(host.workspace.is_none());
                assert!(
                    host.deny.contains(&Operation::Exec) && host.deny.contains(&Operation::Sftp)
                );
            }
        }
    }

    #[test]
    fn remote_workspaces_are_isolated_by_project() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let project_a = dir.path().join("repo-a");
        let project_b = dir.path().join("repo-b");
        std::fs::create_dir_all(&home).expect("create home");
        write_fs_policy(&dir.path().join("declarative.json"), &[], &[]);
        write_text(
            &project_a.join(".agent-sandbox/policy.json"),
            WORKSPACE_POLICY,
        );
        write_text(
            &project_b.join(".agent-sandbox/policy.json"),
            r#"{"remote_hosts":{"worker":{"workspace":"/srv/b"}}}"#,
        );
        let store = package_store(&dir, Vec::new());
        let workspace = |project: &Path| {
            let merged = store.merged_for(&omp_context(home.clone(), project.to_path_buf(), None));
            assert!(!merged.custody_failed);
            merged
                .remote_hosts
                .get("worker")
                .and_then(|host| host.workspace.clone())
        };

        assert_eq!(workspace(&project_a), Some("~/repo".into()));
        assert_eq!(workspace(&project_b), Some("/srv/b".into()));

        assert_eq!(workspace(&project_a), Some("~/repo".into()));
    }

    #[test]
    fn unattributed_session_sees_no_package_layer() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let project = dir.path().join("repo");
        let base = dir.path().join("omp-base.json");
        write_fs_policy(&dir.path().join("declarative.json"), &[], &[]);
        write_fs_policy(&base, &["/granted/base"], &[]);

        write_fs_policy(
            &home.join(".config/agent-sandbox/packages/omp.json"),
            &["/granted/home-ext"],
            &[],
        );

        let store = package_store(&dir, vec![crate::store::PackageDeclarative {
            name: "omp".to_string(),
            path: base.clone(),
        }]);
        let ctx = omp_context(home, project, None);
        let sources = store.file_policy_sources(&ctx);
        assert!([1, 2, 5].into_iter().all(|index| sources[index].is_none()));
        let merged = store.merged_for(&ctx);

        assert!(
            !fs_allowed(&merged, "/granted/base"),
            "unattributed session must not load the package base file"
        );

        assert!(
            !fs_allowed(&merged, "/granted/home-ext"),
            "unattributed session must not load the home extension file"
        );

        assert!(
            !merged
                .filesystem
                .deny
                .iter()
                .any(|r| r.path == base || r.path.ends_with("packages/omp.json")),
            "unattributed session must not inherit package policy file denies"
        );
    }

    #[test]
    fn selected_project_sources_still_require_containment() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let project = dir.path().join("project");
        std::fs::create_dir_all(&home).expect("home");
        std::fs::create_dir_all(project.join(".agent-sandbox/packages")).expect("project");
        let external = dir.path().join("external.json");
        write_fs_policy(&external, &["/escaped-grant"], &[]);
        let project_file = project.join(".agent-sandbox/policy.json");
        let package_file = project.join(".agent-sandbox/packages/omp.json");
        std::os::unix::fs::symlink(&external, &project_file).expect("project symlink");
        std::os::unix::fs::symlink(&external, &package_file).expect("package symlink");
        let store = package_store(&dir, Vec::new());
        let ctx = omp_context(home, project, Some("omp"));
        let sources = store.file_policy_sources(&ctx);
        assert!(sources[4].is_none());
        assert_eq!(sources[5].as_ref(), Some(&package_file));
        let candidates = store.file_policy_candidates(&ctx);
        assert_eq!(candidates[4].as_ref(), Some(&project_file));
        assert_eq!(candidates[5].as_ref(), Some(&package_file));
        let merged = store.merged_for(&ctx);
        assert!(!fs_allowed(&merged, "/escaped-grant"));
        assert!(
            merged
                .filesystem
                .deny
                .iter()
                .any(|rule| rule.path == package_file)
        );
    }

    #[tokio::test]
    async fn implicit_deny_list_covers_package_policy_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let project = dir.path().join("repo");
        let base = dir.path().join("omp-base.json");
        let ext = home.join(".config/agent-sandbox/packages/omp.json");
        let pkg_project = project.join(".agent-sandbox/packages/omp.json");
        write_fs_policy(&dir.path().join("declarative.json"), &[], &[]);
        write_fs_policy(&base, &[], &[]);
        write_fs_policy(&ext, &[], &[]);
        write_fs_policy(&pkg_project, &[], &[]);
        let store = package_store(&dir, vec![crate::store::PackageDeclarative {
            name: "omp".to_string(),
            path: base.clone(),
        }]);
        let ctx = omp_context(home, project, Some("omp"));
        let merged = store.merged_for(&ctx);

        let denied: Vec<&Path> = merged
            .filesystem
            .deny
            .iter()
            .filter(|r| r.comment.as_deref() == Some("trusted policy file"))
            .map(|r| r.path.as_path())
            .collect();

        for path in [base.as_path(), ext.as_path(), pkg_project.as_path()] {
            assert!(
                denied.contains(&path),
                "package policy file {path:?} must be implicitly denied"
            );
        }

        assert!(
            store
                .filesystem_policy_denied(&base, FileAccess::Read, &ctx)
                .await,
            "sandbox reads of the package base file must be denied"
        );
    }

    #[test]
    fn package_file_change_refreshes_merged_policy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let project = dir.path().join("repo");
        let ext = home.join(".config/agent-sandbox/packages/omp.json");
        write_fs_policy(&dir.path().join("declarative.json"), &[], &[]);
        write_fs_policy(&ext, &["/granted/v1"], &[]);
        let store = package_store(&dir, Vec::new());
        let ctx = omp_context(home, project, Some("omp"));
        assert!(fs_allowed(&store.merged_for(&ctx), "/granted/v1"));
        write_fs_policy(&ext, &["/granted/v2"], &[]);
        let file = std::fs::File::open(&ext).expect("open extension file");

        file.set_modified(std::time::SystemTime::now() + Duration::from_secs(2))
            .expect("bump extension mtime");

        drop(file);
        let merged = store.merged_for(&ctx);

        assert!(
            fs_allowed(&merged, "/granted/v2"),
            "merged policy must reflect the updated extension file"
        );

        assert!(!fs_allowed(&merged, "/granted/v1"));
    }

    #[test]
    fn forged_session_id_does_not_inherit_package_policy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().join("omp-base.json");
        write_fs_policy(&dir.path().join("declarative.json"), &[], &[]);
        write_fs_policy(&base, &["/granted/base"], &[]);
        let store = package_store(&dir, vec![crate::store::PackageDeclarative {
            name: "omp".to_string(),
            path: base,
        }]);
        let LauncherPair {
            launcher,
            peer: owner_pid,
        } = launcher_pair();

        store
            .register_sandbox("s1", "omp", 1000, launcher, owner_pid)
            .expect("register sandbox");

        store
            .note_sandbox_peer(
                TrustedPeer {
                    pid: owner_pid,
                    uid: 1000,
                },
                "s1",
            )
            .expect("record sandbox peer");

        let parent_pid = std::fs::read_to_string(format!("/proc/{owner_pid}/stat"))
            .ok()
            .and_then(|stat| {
                let end = stat.rfind(')')?;
                let mut fields = stat[end + 1..].split_whitespace();
                fields.next()?;
                fields.next()?.parse().ok()
            })
            .expect("parent pid");

        // Positive control: the owner peer (session root, matching uid)
        // gets the package layer.
        let legit = store.resolve_context_with_peer(
            &ResolvedRequestContext {
                paths: SandboxPaths::default(),
                ids: ProcessIds::from_options(Some(owner_pid), Some(1000)),
                sandbox_session_id: Some("s1".into()),
                package: None,
            },
            Some(TrustedPeer {
                pid: owner_pid,
                uid: 1000,
            }),
        );

        assert_eq!(legit.package.as_deref(), Some("omp"));
        assert!(fs_allowed(&store.merged_for(&legit), "/granted/base"));

        // Forged: a different uid claims session "s1" from a pid that is
        // not inside the session root's subtree. The wire session id alone
        // must not grant the package.
        let forged = store.resolve_context_with_peer(
            &ResolvedRequestContext {
                paths: SandboxPaths::default(),
                ids: ProcessIds::from_options(Some(parent_pid), Some(2000)),
                sandbox_session_id: Some("s1".into()),
                package: None,
            },
            Some(TrustedPeer {
                pid: parent_pid,
                uid: 2000,
            }),
        );

        assert_eq!(
            forged.package, None,
            "a forged session id from a different uid must not inherit the package"
        );

        assert!(!fs_allowed(&store.merged_for(&forged), "/granted/base"));

        // Forged: the owning uid, but the pid is not the session root or a
        // descendant of it.
        let wrong_pid = store.resolve_context_with_peer(
            &ResolvedRequestContext {
                paths: SandboxPaths::default(),
                ids: ProcessIds::from_options(Some(parent_pid), Some(1000)),
                sandbox_session_id: Some("s1".into()),
                package: None,
            },
            Some(TrustedPeer {
                pid: parent_pid,
                uid: 1000,
            }),
        );

        assert_eq!(
            wrong_pid.package, None,
            "a same-uid peer outside the session root subtree must not get the package"
        );

        assert!(!fs_allowed(&store.merged_for(&wrong_pid), "/granted/base"));

        // Forged: the owning uid with the root's pid echoed as the wire pid
        // by the launcher itself (a root ancestor outside the sandbox). The
        // launcher must not be able to claim the package either.
        let launcher_forged = store.resolve_context_with_peer(
            &ResolvedRequestContext {
                paths: SandboxPaths::default(),
                ids: ProcessIds::from_options(Some(owner_pid), Some(1000)),
                sandbox_session_id: Some("s1".into()),
                package: None,
            },
            Some(TrustedPeer {
                pid: parent_pid,
                uid: 1000,
            }),
        );

        assert_eq!(
            launcher_forged.package, None,
            "the launcher echoing the root's pid must not get the package"
        );
    }

    #[test]
    fn a_scope_registers_only_a_bounded_number_of_sessions_of_its_own() {
        let registration = |cgroup: &str| SandboxSessionRegistration {
            root: crate::store::types::RootAdoption::Unadopted,
            owner_uid: 1000,
            project_root: PathBuf::new(),
            package: None,
            launcher: crate::store::types::LauncherBinding::Unbound,
            cgroup: Some(PathBuf::from(cgroup)),
            export_reader: None,
        };

        let mut sessions = std::collections::HashMap::new();

        for index in 0..MAX_UNBOUND_SESSIONS_PER_SCOPE {
            sessions.insert(format!("rogue-{index}"), registration("/scope/rogue"));
        }

        assert!(!unbound_session_room(
            &sessions,
            Some(&PathBuf::from("/scope/rogue"))
        ));
        assert!(unbound_session_room(
            &sessions,
            Some(&PathBuf::from("/scope/victim"))
        ));
    }
}
