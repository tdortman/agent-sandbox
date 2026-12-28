//! Policy store: context.

use std::{
    borrow::Cow,
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

use agent_sandbox_core::{
    FileAccess, FilesystemRule, Policy, ProcessIds, RequestContext, ResolvedRequestContext,
    SandboxPaths, home_from_uid, merge_layers,
    merge_policy::{POLICY_CACHE_TTL, PolicyStamp, load_policy_stamped},
    process_cwd,
    remote::Operation,
    resolve_policy_write_path, trusted_project_policy_path,
};

use super::{
    attribution::{HostProcfs, PeerRequest, attribute_peer, attribute_trusted},
    lifecycle::agent_scope_cgroup,
    lock_unpoisoned, proc_uid,
    project_trust::Withheld,
    trusted_policy,
    types::{PolicyStore, SandboxSessionRegistration, TrustedPeer},
    write_atomic_file,
};
use crate::error::PolicydError;

/// Nix store paths that hold copies of policy files: project policy
/// directories, user policy directories (e.g. a dotfiles flake source), and
/// copied git histories that contain either.
const STORE_POLICY_COPY_GLOBS: [&str; 3] = [
    "/nix/store/**/.agent-sandbox{,/**}",
    "/nix/store/**/agent-sandbox/{policy.json,packages,packages/**}",
    "/nix/store/*/.git{,/**}",
];

static STORE_POLICY_COPY_PATHS: OnceLock<[PathBuf; 3]> = OnceLock::new();

fn store_policy_copy_paths() -> &'static [PathBuf; 3] {
    STORE_POLICY_COPY_PATHS.get_or_init(|| STORE_POLICY_COPY_GLOBS.map(PathBuf::from))
}

/// Distinct contexts whose merged policy is kept before the cache is cleared.
const MERGED_CACHE_CAP: usize = 64;

/// Paths a caller claims for itself, borrowed from whoever holds them.
#[derive(Clone, Copy, Default)]
pub(super) struct ClaimedPaths<'a> {
    pub(super) cwd: Option<&'a Path>,
    pub(super) home: Option<&'a Path>,
    pub(super) project_root: Option<&'a Path>,
}

impl<'a> From<&'a RequestContext<'_>> for ClaimedPaths<'a> {
    fn from(ctx: &'a RequestContext<'_>) -> Self {
        let claimed = |path: Option<&'a Path>| path.filter(|path| !path.as_os_str().is_empty());
        Self {
            cwd: claimed(ctx.cwd.as_deref()),
            home: claimed(ctx.home.as_deref()),
            project_root: claimed(ctx.project_root.as_deref()),
        }
    }
}

impl<'a> From<&'a SandboxPaths> for ClaimedPaths<'a> {
    fn from(paths: &'a SandboxPaths) -> Self {
        Self {
            cwd: paths.cwd(),
            home: paths.home(),
            project_root: paths.project_root(),
        }
    }
}

/// What selects the layer files of a merged policy. A lookup key borrows
/// from the request context; only a stored key owns its data.
#[derive(PartialEq, Eq, Hash)]
struct MergedKey<'a> {
    uid: Option<u32>,
    home: Option<Cow<'a, Path>>,
    project_root: Option<Cow<'a, Path>>,
    package: Option<Cow<'a, str>>,
}

impl MergedKey<'_> {
    fn into_owned(self) -> MergedKey<'static> {
        MergedKey {
            uid: self.uid,
            home: self.home.map(|path| Cow::Owned(path.into_owned())),
            project_root: self.project_root.map(|path| Cow::Owned(path.into_owned())),
            package: self.package.map(|package| Cow::Owned(package.into_owned())),
        }
    }
}

/// A layer file and the stamp of the load its merge used.
struct LayerStamp {
    path: PathBuf,
    stamp: PolicyStamp,
}

/// Pre-compiled HTTP rule stored alongside a cached merged policy.
pub(super) struct CompiledHttpRule {
    pub(super) target: Arc<agent_sandbox_core::HttpRuleTarget>,
    pub(super) comment: Option<Arc<str>>,
}

fn compile_http_rules(rules: &[agent_sandbox_core::HttpRule]) -> Box<[CompiledHttpRule]> {
    rules
        .iter()
        .filter_map(|rule| {
            let target = rule.target().ok()?;
            Some(CompiledHttpRule {
                target,
                comment: rule.comment.as_deref().map(Arc::from),
            })
        })
        .collect()
}

/// A merged policy with the layer files it was built from.
pub(super) struct MergedEntry {
    /// When the layer sources were resolved.
    built: Instant,
    layers: Vec<LayerStamp>,
    pub(super) merged: Arc<Policy>,
    pub(super) http_allow: Box<[CompiledHttpRule]>,
    pub(super) http_deny: Box<[CompiledHttpRule]>,
}

impl MergedEntry {
    fn new(built: Instant, layers: Vec<LayerStamp>, merged: Arc<Policy>) -> Self {
        let http_allow = compile_http_rules(&merged.network.http.allow);
        let http_deny = compile_http_rules(&merged.network.http.deny);
        Self {
            built,
            layers,
            merged,
            http_allow,
            http_deny,
        }
    }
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
    entries: Mutex<HashMap<MergedKey<'static>, Arc<MergedEntry>>>,
    cleared: AtomicU64,
}

impl MergedPolicyCache {
    fn current(&self, key: &MergedKey<'_>) -> Option<Arc<MergedEntry>> {
        let entry = lock_unpoisoned(&self.entries).get(key).cloned()?;

        (entry.built.elapsed() < POLICY_CACHE_TTL
            && entry
                .layers
                .iter()
                .all(|layer| layer.stamp.is_current(&layer.path)))
        .then_some(entry)
    }

    /// Forget every merge: something no layer stamp shows changed.
    pub(super) fn clear(&self) {
        let mut entries = lock_unpoisoned(&self.entries);
        self.cleared.fetch_add(1, Ordering::SeqCst);
        entries.clear();
    }

    /// How often the cache was forgotten. A merge started before the latest
    /// time is not kept.
    fn epoch(&self) -> u64 {
        self.cleared.load(Ordering::SeqCst)
    }

    /// Keep `entry` for `key`. Returns whether an earlier merge for `key`
    /// may have differed: it did, or it was dropped with a full cache.
    fn store(&self, epoch: u64, key: MergedKey<'static>, entry: Arc<MergedEntry>) -> bool {
        let mut entries = lock_unpoisoned(&self.entries);
        if self.epoch() != epoch {
            return true;
        }
        let cleared = entries.len() >= MERGED_CACHE_CAP;

        if cleared {
            entries.clear();
        }

        let merged = Arc::clone(&entry.merged);

        cleared
            || entries
                .insert(key, entry)
                .is_some_and(|previous| previous.merged != merged)
    }
}

/// How long a user's passwd home is reused. The home selects the user's
/// trusted policy file, so it is bounded like the policy files themselves.
const HOME_CACHE_TTL: std::time::Duration = POLICY_CACHE_TTL;

/// A passwd home and when it was read.
struct HomeEntry {
    read: Instant,
    home: Option<Arc<Path>>,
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
    let unbound = || sessions.values().filter(|reg| reg.launcher_pid == 0);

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
    write_atomic_file(&target, content.as_bytes(), 0o644, &tmp, false)
}

/// The three per-package policy sources for one package: the base file from
/// `--package-declarative`, the home extension, and the project file.
#[derive(Default)]
struct PackageLayerPaths {
    base: Option<PathBuf>,
    home_extension: Option<PathBuf>,
    project: Option<PathBuf>,
}

/// What the registration of a D-Bus proxy request's session says about it.
enum RegisteredClaim {
    /// The session belongs to another user.
    Foreign,
    /// The registered project root of a request that resolved to none.
    Root(PathBuf),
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
            let adoptable = reg.root_pid == 0
                && reg.launcher_pid != 0
                && sandbox_top_process(reg.launcher_pid, peer.pid).is_some();

            if !adoptable {
                return Ok(());
            }
        }

        let cgroup = agent_scope_cgroup(peer.pid);

        self.update_registry(|sessions| {
            if let Some(reg) = sessions.get_mut(sandbox_session_id) {
                // Only the launcher's descendants may adopt a registered
                // session.
                let top = (reg.root_pid == 0 && reg.launcher_pid != 0)
                    .then(|| sandbox_top_process(reg.launcher_pid, peer.pid))
                    .flatten();

                if let Some(top) = top {
                    self.revoke_network_grants()?;
                    reg.root_pid = top;
                    reg.cgroup = agent_scope_cgroup(top);
                }
            } else if unbound_session_room(sessions, cgroup.as_ref()) {
                self.revoke_network_grants()?;
                sessions.insert(sandbox_session_id.to_string(), SandboxSessionRegistration {
                    root_pid: peer.pid,
                    owner_uid: peer.uid,
                    project_root: PathBuf::new(),
                    package: None,
                    launcher_pid: 0,
                    launcher_start_ticks: 0,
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
        package: String,
        owner_uid: u32,
        launcher_pid: u32,
        peer_pid: u32,
        project_root: PathBuf,
    ) -> Result<(), PolicydError> {
        validate_package_name(&package)?;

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

        self.update_registry(|sessions| {
            if let Some(reg) = sessions.get_mut(session_id) {
                if reg
                    .package
                    .as_ref()
                    .is_some_and(|existing| *existing != package)
                {
                    return Err(PolicydError::PackageImmutable);
                }
                let launcher_changed = reg.launcher_pid != launcher_pid
                    || reg.launcher_start_ticks != launcher_start_ticks;
                if reg.package.as_ref() != Some(&package)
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
                reg.package = Some(package);
                reg.owner_uid = owner_uid;
                reg.project_root = project_root;
                reg.launcher_pid = launcher_pid;
                reg.launcher_start_ticks = launcher_start_ticks;
            } else {
                self.revoke_network_grants()?;
                sessions.insert(session_id.to_string(), SandboxSessionRegistration {
                    root_pid: 0,
                    owner_uid,
                    project_root,
                    package: Some(package),
                    launcher_pid,
                    launcher_start_ticks,
                    cgroup: agent_scope_cgroup(launcher_pid),
                    export_reader: None,
                });
            }

            Ok(())
        })
    }

    /// Remove a sandbox registration if a subsequent startup check (such as
    /// remote-host custody establishment) fails.
    pub(crate) fn unregister_sandbox(&self, session_id: &str) {
        let _ = self.update_registry(|sessions| {
            sessions.remove(session_id);
            Ok::<(), PolicydError>(())
        });
    }

    /// [`Self::resolve_from_peer`] for a peer on a host-side socket.
    ///
    /// Host and inherited-UI-fd peers are not sandboxed, and the sandbox cannot
    /// reach those sockets. A UI or approver there names the session it acts
    /// for, which it cannot show by process ancestry, so its claim is kept and
    /// the handlers check the session's owner against the peer. The claim only
    /// routes and scopes the host-side request; no sandbox request ever
    /// resolves through here.
    pub(crate) fn resolve_host_context(
        &self,
        ctx: &RequestContext<'_>,
        peer: TrustedPeer,
    ) -> ResolvedRequestContext {
        let mut resolved = self.resolve_from_peer(ctx, peer);

        if resolved.sandbox_session_id.is_none() {
            resolved.sandbox_session_id = ctx.sandbox_session_id.as_deref().map(Arc::from);
        }

        resolved
    }

    pub(crate) fn resolve_dbus_proxy_context(
        &self,
        ctx: &RequestContext<'_>,
        peer: TrustedPeer,
    ) -> ResolvedRequestContext {
        if peer.uid == 0 {
            return self.resolve_trusted_context(
                ClaimedPaths::from(ctx),
                ctx.ids(),
                ctx.sandbox_session_id.as_deref(),
            );
        }

        let sandbox_session_id = ctx.sandbox_session_id.as_deref().filter(|id| {
            self.with_registrations(|sessions| {
                sessions
                    .get(*id)
                    .is_none_or(|reg| reg.owner_uid == 0 || reg.owner_uid == peer.uid)
            })
        });

        // A non-root peer may only supply PIDs owned by its own uid; otherwise
        // policyd (running as root) could read another user's `/proc/<pid>`
        // environment or cwd.
        let ids = ctx.ids();
        let mut pid = ids.pid().filter(|&pid| {
            ids.uid().is_none_or(|uid| uid == peer.uid) && proc_uid(pid) == Some(peer.uid)
        });
        if pid == Some(peer.pid) {
            // The relay originated the request for a terminal click. Use the
            // registered sandbox process for policy paths and approval scope.
            pid = sandbox_session_id
                .and_then(|id| {
                    self.with_registrations(|sessions| {
                        let registration = sessions.get(id)?;
                        (registration.owner_uid == peer.uid)
                            .then(|| registration.root_pid())
                            .flatten()
                    })
                })
                .or(pid);
        }

        let mut resolved = self.resolve_trusted_context(
            ClaimedPaths::default(),
            ProcessIds::from_options(pid, Some(peer.uid)),
            sandbox_session_id,
        );

        // Guard against a same-uid process carrying another user's session id
        // in its environment, and fall back to the registered `project_root`
        // when the child's environment was scrubbed or no PID was supplied.
        let rootless = resolved.paths.project_root().is_none();
        let registered = resolved.sandbox_session_id.as_deref().and_then(|id| {
            self.with_registrations(|sessions| {
                let reg = sessions.get(id)?;
                if reg.owner_uid != 0 && reg.owner_uid != peer.uid {
                    Some(RegisteredClaim::Foreign)
                } else {
                    (rootless && !reg.project_root.as_os_str().is_empty())
                        .then(|| RegisteredClaim::Root(reg.project_root.clone()))
                }
            })
        });
        match registered {
            Some(RegisteredClaim::Foreign) => {
                resolved.sandbox_session_id = None;
                resolved.package = None;
            }
            Some(RegisteredClaim::Root(root)) => {
                resolved.paths = resolved.paths.merged_with(None, None, Some(root));
            }
            None => {}
        }

        resolved
    }

    /// Resolve a context whose paths the caller is trusted to claim. Internal
    /// store methods invoke this without a peer. The claimed paths are trusted
    /// and only missing fields are enriched from the verified pid and uid. This
    /// must never be reached with attacker-supplied wire paths: a sandbox
    /// peer's are never read (see [`Self::resolve_from_peer`]).
    ///
    /// Callers are policyd-side or host-side trusted (root helpers, internal
    /// store methods). A context that names a process is attributed from that
    /// process (see [`attribute_trusted`]). The session and project are never
    /// taken from the process environment, which the sandbox controls: the
    /// project root is the attributed session's registered root, and a
    /// process no session claims is judged under no project.
    pub(super) fn resolve_trusted_context(
        &self,
        claimed: ClaimedPaths<'_>,
        ids: ProcessIds,
        claim: Option<&str>,
    ) -> ResolvedRequestContext {
        let uid = ids.uid();
        let pid = ids.pid();
        let procs = HostProcfs::default();

        let attribution = self
            .with_registrations(|sessions| attribute_trusted(&procs, sessions, claim, pid, uid));

        // The root filesystem monitor sends a tracee PID but no UID. Its
        // snapshot needs the same custody denies as the registered launcher;
        // fall back to procfs UID when the PID is not yet attributed to a
        // session so custody is never silently skipped.
        let uid = uid
            .or_else(|| {
                attribution
                    .session_id
                    .as_deref()
                    .and_then(|id| self.session_owner_uid(id))
            })
            .or_else(|| pid.and_then(proc_uid));
        let passwd_home = uid.and_then(|u| self.home_for_uid(u));

        let paths = if let Some(pid) = pid {
            // The paths of a context that names a process may have been read
            // from that process, so the passwd home wins and an attributed
            // session's registered project root wins over any claimed one.
            let home = passwd_home.or_else(|| claimed.home.map(Arc::from));

            let registered_root = attribution
                .evidence
                .and(attribution.session_id.as_deref())
                .and_then(|id| {
                    self.with_registrations(|sessions| {
                        sessions
                            .get(id)
                            .map(|reg| &reg.project_root)
                            .filter(|root| !root.as_os_str().is_empty())
                            .cloned()
                    })
                });

            let project_root = registered_root
                .or_else(|| {
                    attribution
                        .evidence
                        .and_then(|_| claimed.project_root.map(Path::to_path_buf))
                })
                .map(|p| Arc::from(p.into_boxed_path()));
            // A claimed directory is the one the sandbox was launched in, so
            // it stands only for a process that cannot be read.
            let cwd = process_cwd(pid)
                .or_else(|| claimed.cwd.map(Path::to_path_buf))
                .map(|p| Arc::from(p.into_boxed_path()));
            SandboxPaths::from_shared(cwd, home, project_root)
        } else {
            SandboxPaths::from_shared(
                claimed.cwd.map(Arc::from),
                claimed.home.map(Arc::from).or(passwd_home),
                claimed.project_root.map(Arc::from),
            )
        };

        ResolvedRequestContext {
            paths,
            ids: ProcessIds::from_options(pid, uid),
            sandbox_session_id: attribution.session_id.map(Arc::from),
            package: attribution.package.map(Arc::from),
        }
    }

    /// Resolve the context a request carried on the wire for a socket `peer`.
    ///
    /// A sandbox peer's claimed paths are never read: they are replaced by
    /// what its uid and process show. Only a root peer's claim is kept.
    pub(crate) fn resolve_from_peer(
        &self,
        ctx: &RequestContext<'_>,
        peer: TrustedPeer,
    ) -> ResolvedRequestContext {
        // Host-side helpers (fsmon, syscall-broker) connect to the sandbox
        // socket as root. Their wire ctx was populated at spawn time (or
        // carries the tracee pid); peer-based home/cwd would be wrong
        // and breaks UI spawn.
        if peer.uid == 0 {
            return self.resolve_trusted_context(
                ClaimedPaths::from(ctx),
                ctx.ids(),
                ctx.sandbox_session_id.as_deref(),
            );
        }

        let procs = HostProcfs::default();

        let resolved = self.with_registrations(|sessions| {
            attribute_peer(&procs, sessions, &PeerRequest {
                wire_session_id: ctx.sandbox_session_id.as_deref(),
                wire_pid: ctx.ids().pid(),
                peer,
            })
        });

        // Never trust wire home/cwd/project_root from sandbox peers: a
        // compromised agent can forge them on the sandbox socket. Use the
        // peer uid's passwd home and launcher env vars from /proc instead.
        let home = self.home_for_uid(peer.uid);

        ResolvedRequestContext {
            paths: SandboxPaths::from_shared(
                resolved.paths.cwd.map(|p| Arc::from(p.into_boxed_path())),
                home,
                resolved
                    .paths
                    .project_root
                    .map(|p| Arc::from(p.into_boxed_path())),
            ),
            ids: ProcessIds::from_options(resolved.verified_pid, Some(peer.uid)),
            sandbox_session_id: resolved.attribution.session_id.map(Arc::from),
            package: resolved.attribution.package.map(Arc::from),
        }
    }

    /// The passwd home of `uid`, reread once [`HOME_CACHE_TTL`] has passed.
    fn home_for_uid(&self, uid: u32) -> Option<Arc<Path>> {
        let mut homes = lock_unpoisoned(&self.home_cache.homes);

        if let Some(entry) = homes.get(&uid)
            && entry.read.elapsed() < HOME_CACHE_TTL
        {
            return entry.home.clone();
        }

        let home: Option<Arc<Path>> = home_from_uid(Some(uid)).map(|s| Arc::from(Path::new(&s)));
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
    /// The allow rules of a project layer count only once its user has
    /// allowed the file (see [`Self::withhold_unknown_layer`]), and a sudo
    /// allow rule only once confirmed (see
    /// [`Self::retain_confirmed_sudo_rules`]).
    ///
    /// The result is reused for the same home, project root and package while
    /// every layer file is the version [`agent_sandbox_core::load_policy`]
    /// would return and [`POLICY_CACHE_TTL`] has not passed since the sources
    /// were resolved.
    pub fn merged_for(&self, ctx: &ResolvedRequestContext) -> Arc<Policy> {
        Arc::clone(&self.merged_entry_for(ctx).merged)
    }

    pub(super) fn merged_entry_for(&self, ctx: &ResolvedRequestContext) -> Arc<MergedEntry> {
        let key = MergedKey {
            uid: ctx.ids.uid(),
            home: ctx.paths.home().map(Cow::Borrowed),
            project_root: ctx.paths.project_root().map(Cow::Borrowed),
            package: ctx.package.as_deref().map(Cow::Borrowed),
        };

        if let Some(entry) = self.merged_cache.current(&key) {
            return entry;
        }

        let epoch = self.merged_cache.epoch();
        let StampedMerge { merged, layers } =
            agent_sandbox_core::with_canonical_memo(|| self.merge_file_layers(ctx));
        let merged = Arc::new(merged);

        // A context whose layers resolve to other files than before (a
        // retargeted project policy link) merges differently without any
        // file changing, so the merge itself is compared.
        if let Some(layers) = layers {
            let entry = Arc::new(MergedEntry::new(Instant::now(), layers, merged));
            if self
                .merged_cache
                .store(epoch, key.into_owned(), Arc::clone(&entry))
            {
                self.decision_generation.bump();
            }
            return entry;
        }

        Arc::new(MergedEntry::new(Instant::now(), Vec::new(), merged))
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

        let mut sources = self.file_policy_sources(ctx);
        let mut stamps = Some(Vec::new());
        let mut all_layers_valid = true;
        let mut withheld = Withheld::default();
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

                    // The two project layers: the project file and the
                    // project package file.
                    let package = ctx.package.as_deref().filter(|_| index == 5);
                    if index >= 4 {
                        self.withhold_unknown_layer(
                            ctx,
                            package,
                            path,
                            &mut loaded,
                            &mut withheld,
                        );
                    }

                    if !loaded.valid {
                        all_layers_valid = false;
                    }

                    match (loaded.stamp, stamps.as_mut()) {
                        (Some(stamp), Some(stamps)) => stamps.push(LayerStamp {
                            path: path.clone(),
                            stamp,
                        }),
                        _ => stamps = None,
                    }

                    // Only a layer that names a workspace is copied to be
                    // rewritten; every other one stays shared with the cache.
                    if index < 4
                        && loaded.policy.remote_hosts.values().any(|host| {
                            host.workspace.is_some() || host.has_workspace_rules()
                        })
                    {
                        for (name, host) in &mut Arc::make_mut(&mut loaded.policy).remote_hosts {
                            if host.workspace.take().is_some() || host.has_workspace_rules() {
                                tracing::error!(
                                    path = %path.display(), name,
                                    "blocking SSH destination: workspace and ./ rules require project policy"
                                );
                                host.deny.extend([Operation::Exec, Operation::Sftp]);
                            }
                        }
                    }

                    if index >= 4 {
                        self.retain_confirmed_sudo_rules(ctx, package, &mut loaded.policy);
                    }

                    self.warn_legacy_secrets_dbus_rules(path, &loaded.policy);
                    loaded.policy
                })
            })
            .collect();

        self.publish_policy_changes();

        let mut merged = std::sync::Arc::unwrap_or_clone(merge_layers(&layers));
        withheld.apply_denies(&mut merged);

        if super::remote::enabled() {
            if let Some(uid) = ctx.ids.uid() {
                let custody_only = withheld.add_custody_entries(&mut merged);
                if let Err(error) =
                    super::remote::apply_custody(uid, all_layers_valid, ctx, &mut merged)
                {
                    tracing::error!(%error, uid, "cannot establish SSH credential custody");
                    merged.custody_failed = true;
                }
                for entry in custody_only {
                    merged.remote_hosts.remove(entry);
                }
            } else if ctx.ids.pid().is_some() {
                tracing::error!(
                    pid = ctx.ids.pid(),
                    "cannot establish SSH credential custody: caller UID unknown"
                );
                merged.custody_failed = true;
            }
        }

        let trusted_root = project_root_path.and_then(|r| trusted_project_policy_path(r).ok());
        let exports = [self.args.export_json.clone()];
        let store_copies = store_policy_copy_paths().iter().cloned();
        let session_exports = self.session_export_dir().map(Path::to_path_buf);
        let policy_files: Vec<PathBuf> = [0, 3, 1, 2, 5]
            .into_iter()
            .filter_map(|i| sources[i].take())
            .chain(trusted_root)
            .collect();
        merged
            .filesystem
            .deny
            .extend(trusted_policy::write_denies(home_path, &policy_files));
        for path in policy_files
            .into_iter()
            .chain(exports)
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

        let should_warn = {
            let mut warned = lock_unpoisoned(&self.warned_legacy_secrets_dbus_paths);
            !warned.contains(path) && warned.insert(path.to_path_buf())
        };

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
                layers[index] = observed.documents[position].as_deref();
            }
            position += 1;
        }
        // The kernel fast path cannot see the broker's dynamic SSH routes.
        // Nor can it withhold the allows of a file that is not yet known.
        let grants = if super::remote::enabled() || self.has_unallowed_layer(ctx, layers)? {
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
            let mut path = PathBuf::with_capacity(
                home.as_os_str().len()
                    + "/.config/agent-sandbox/packages/".len()
                    + package.len()
                    + 5,
            );
            path.push(home);
            path.push(".config/agent-sandbox/packages");
            let mut file = path.into_os_string();
            file.push("/");
            file.push(package);
            file.push(".json");
            PathBuf::from(file)
        });

        let project = project_root_path.map(|root| {
            let mut path = PathBuf::with_capacity(
                root.as_os_str().len() + "/.agent-sandbox/packages/".len() + package.len() + 5,
            );
            path.push(root);
            path.push(".agent-sandbox/packages");
            let mut file = path.into_os_string();
            file.push("/");
            file.push(package);
            file.push(".json");
            PathBuf::from(file)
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

    /// Load cached merged policy entry (including pre-compiled HTTP rules)
    /// from async handlers without blocking the Tokio runtime.
    pub(super) fn merged_entry_for_worker(&self, ctx: &ResolvedRequestContext) -> Arc<MergedEntry> {
        Self::blocking(|| self.merged_entry_for(ctx))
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

        let mut json = agent_sandbox_core::merge_policy::policy_json(&merged)?;
        json.push('\n');
        atomic_write_text(&self.args.export_json, &json)?;

        self.export_session_filesystems();

        Ok(())
    }
}

fn validate_package_name(package: &str) -> Result<(), PolicydError> {
    let reason = if package.is_empty() {
        "package name must not be empty".into()
    } else if package.contains('/') {
        format!("{package:?} must not contain '/'")
    } else if package == ".." {
        format!("{package:?} must not contain a '..' component")
    } else if package.chars().any(char::is_control) {
        format!("{package:?} must not contain control characters")
    } else {
        return Ok(());
    };
    Err(PolicydError::InvalidPackageName(reason))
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
    let path_buf = agent_sandbox_core::StackBuf::<32>::try_fmt(format_args!("/proc/{pid}/stat"))?;
    let mut raw = [0_u8; 512];
    let owned;
    let stat = if let Some(len) =
        agent_sandbox_core::read_small_file_into(path_buf.as_path(), &mut raw).ok()?
    {
        std::str::from_utf8(&raw[..len]).ok()?
    } else {
        owned = std::fs::read_to_string(path_buf.as_path()).ok()?;
        owned.as_str()
    };
    let end = stat.rfind(')')?;
    let mut fields = stat[end + 1..].split_whitespace();
    fields.next()?;
    fields.next()?.parse().ok()
}
