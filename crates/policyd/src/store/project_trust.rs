//! Which project policy files their user allowed on this machine.
//!
//! A project policy file can arrive without the user writing it (a checkout,
//! a copied tree), so its allow rules take effect only once the file is
//! known: the user allowed it at this project root and package layer, or
//! allowed a file with the same content. Its deny rules always apply. A
//! `sudo.allow` rule gives root and is confirmed apart, rule by rule. All of
//! this is policyd's own root-only state, never part of a project.

use std::{
    collections::{BTreeSet, HashSet},
    io::{self, Read as _},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use agent_sandbox_core::{
    ApprovalScope, Policy, ResolvedRequestContext, SudoRule, contains_glob_syntax,
    merge_policy::{LoadedPolicy, load_policy_stamped, load_policy_strict, parse_policy},
    remote::{Operation, RemoteHost},
    resolve_policy_write_path,
};
use serde::{Deserialize, Serialize};

use super::{PolicyStore, lock_unpoisoned, prompt_queue::ScopeKey, write_atomic_file};
use crate::wire::ScopeWire;

/// Sessions' refusals kept before they are forgotten and asked again.
const MAX_DECLINED: usize = 4096;

/// SHA-256 of a policy file's bytes.
pub(super) type Digest = [u8; 32];

/// One project layer of one user.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(super) struct FileKey {
    pub(super) uid: u32,
    /// Canonical project root.
    pub(super) project_root: PathBuf,
    /// The package of a project package file, `None` for the project policy
    /// file.
    pub(super) package: Option<String>,
}

/// A layer the user allowed.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct KnownFile {
    #[serde(flatten)]
    key: FileKey,
    /// The content the user was shown, `None` for a file policyd wrote.
    sha256: Option<Digest>,
}

/// One confirmed `sudo.allow` rule. A rule edited, or found in another
/// checkout, is a different one.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SudoConfirmation {
    #[serde(flatten)]
    key: FileKey,
    argv: Vec<String>,
}

#[derive(Default, Serialize, Deserialize)]
struct TrustState {
    files: Vec<KnownFile>,
    sudo: Vec<SudoConfirmation>,
}

impl TrustState {
    /// Whether the layer was allowed, or written by policyd, at its place.
    fn knows(&self, key: &FileKey) -> bool {
        self.files.iter().any(|file| file.key == *key)
    }

    /// Whether this user allowed the same content in the same kind of layer.
    fn knows_content(&self, key: &FileKey, sha256: &Digest) -> bool {
        self.files.iter().any(|file| {
            file.key.uid == key.uid
                && file.key.package == key.package
                && file.sha256.as_ref() == Some(sha256)
        })
    }

    /// Returns whether the state changed.
    fn add_file(&mut self, key: &FileKey, sha256: Option<Digest>) -> bool {
        let file = KnownFile {
            key: key.clone(),
            sha256,
        };
        let new = !self.files.contains(&file);
        if new {
            self.files.push(file);
        }
        new
    }

    /// Add or withdraw a confirmation. Returns whether the state changed.
    fn set_sudo(&mut self, key: &FileKey, argv: &[String], confirmed: bool) -> bool {
        let held = self
            .sudo
            .iter()
            .position(|held| held.key == *key && held.argv == argv);
        match held {
            None if confirmed => self.sudo.push(SudoConfirmation {
                key: key.clone(),
                argv: argv.to_vec(),
            }),
            Some(at) if !confirmed => {
                self.sudo.swap_remove(at);
            }
            _ => return false,
        }
        true
    }
}

/// A refusal to use a layer, which holds for one sandbox session.
#[derive(PartialEq, Eq, Hash)]
struct Declined {
    session: ScopeKey,
    file: FileKey,
}

/// The trust state file and what this daemon run remembers about it.
pub(super) struct ProjectTrust {
    path: PathBuf,
    /// Held across the read and the write of one change.
    write: Mutex<()>,
    declined: Mutex<HashSet<Declined>>,
    /// Layers whose withheld rules were logged.
    reported: Mutex<HashSet<FileKey>>,
}

impl ProjectTrust {
    /// The state kept in the directory of `export_json`, policyd's state
    /// directory.
    pub(super) fn beside(export_json: &Path) -> Self {
        Self {
            path: export_json.with_file_name("project-trust.json"),
            write: Mutex::new(()),
            declined: Mutex::default(),
            reported: Mutex::default(),
        }
    }

    fn read(&self) -> io::Result<TrustState> {
        match std::fs::read(&self.path) {
            Ok(content) => serde_json::from_slice(&content)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(TrustState::default()),
            Err(error) => Err(error),
        }
    }

    /// The state, or one that knows nothing when it cannot be read.
    fn load(&self) -> TrustState {
        self.read().unwrap_or_else(|error| {
            tracing::warn!(%error, "cannot read project trust; no project file is known");
            TrustState::default()
        })
    }

    /// Apply `change`, writing the state when it reports a difference. A
    /// corrupt file, which knows nothing, is replaced.
    fn update(&self, change: impl FnOnce(&mut TrustState) -> bool) -> io::Result<()> {
        let _write = lock_unpoisoned(&self.write);
        let mut state = match self.read() {
            Ok(state) => state,
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                tracing::warn!(%error, path = %self.path.display(), "replacing corrupt project trust");
                TrustState::default()
            }
            Err(error) => return Err(error),
        };

        if !change(&mut state) {
            return Ok(());
        }

        write_atomic_file(
            &self.path,
            &serde_json::to_vec(&state)?,
            0o600,
            &self.path.with_extension("json.tmp"),
            true,
        )
    }

    pub(super) fn knows(&self, key: &FileKey) -> bool {
        self.load().knows(key)
    }

    pub(super) fn knows_content(&self, key: &FileKey, sha256: &Digest) -> bool {
        self.load().knows_content(key, sha256)
    }

    /// Record the user's approval of the content shown to them, confirming
    /// the sudo rules it held.
    pub(super) fn allow(&self, key: &FileKey, sha256: Digest, sudo: &[SudoRule]) -> io::Result<()> {
        self.update(|state| {
            let mut changed = state.add_file(key, Some(sha256));
            for rule in sudo {
                changed |= state.set_sudo(key, &rule.argv, true);
            }
            changed
        })
    }

    pub(super) fn decline(&self, session: ScopeKey, file: FileKey) {
        let mut declined = lock_unpoisoned(&self.declined);
        // shortcut: forget every refusal at the cap, which asks again; evict
        // by age if sandboxes ever reach it.
        if declined.len() >= MAX_DECLINED {
            declined.clear();
        }
        declined.insert(Declined { session, file });
    }

    pub(super) fn is_declined(&self, session: &ScopeKey, file: &FileKey) -> bool {
        lock_unpoisoned(&self.declined)
            .iter()
            .any(|held| held.session == *session && held.file == *file)
    }
}

/// The bytes of a project policy file inside `root`, as the policy loader
/// reads them.
pub(super) fn read_project_file(path: &Path, root: &Path) -> io::Result<String> {
    let path = resolve_policy_write_path(path, Some(root))?;
    if !std::fs::metadata(&path)?.is_file() {
        return Err(io::Error::other("policy is not a regular file"));
    }
    let mut text = String::new();
    // Larger files than the parser accepts fail to parse.
    std::fs::File::open(&path)?
        .take(2 << 20)
        .read_to_string(&mut text)?;
    Ok(text)
}

pub(super) fn digest(text: &str) -> Digest {
    let mut sha256 = [0; 32];
    sha256.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, text.as_bytes()).as_ref());
    sha256
}

fn is_concrete(entry: &str) -> bool {
    !contains_glob_syntax(entry)
}

const fn has_host_allows(host: &RemoteHost) -> bool {
    !(host.filesystem.allow.is_empty()
        && host.resources.allow.is_empty()
        && host.network.direct.allow.is_empty()
        && host.network.http.allow.is_empty())
}

const fn has_host_denies(host: &RemoteHost) -> bool {
    !(host.deny.is_empty()
        && host.group_deny.is_empty()
        && host.filesystem.deny.is_empty()
        && host.resources.deny.is_empty()
        && host.network.direct.deny.is_empty()
        && host.network.http.deny.is_empty())
}

/// Whether `policy` permits anything. A remote host entry that names its
/// destination admits commands on it even without an allow rule.
pub(super) fn has_grants(policy: &Policy) -> bool {
    !(policy.network.direct.allow.is_empty()
        && policy.network.http.allow.is_empty()
        && policy.sudo.allow.is_empty()
        && policy.filesystem.allow.is_empty()
        && policy.resources.allow.is_empty()
        && policy.dbus.allow.is_empty()
        && policy.secrets.allow.is_empty()
        && policy.ssh_keys.allow.is_empty())
        || policy
            .remote_hosts
            .iter()
            .any(|(entry, host)| is_concrete(entry) || has_host_allows(host))
}

/// A remote host entry of a withheld layer that still denies something.
struct HeldHost {
    entry: String,
    denies: RemoteHost,
}

/// What withheld layers still contribute to a merge beyond their deny rules.
#[derive(Default)]
pub(super) struct Withheld {
    hosts: Vec<HeldHost>,
    /// Destinations the layers name, whose credentials stay in custody.
    pub(super) destinations: BTreeSet<String>,
}

impl Withheld {
    /// Take every allow out of `policy`, keeping its denies.
    fn strip(&mut self, policy: &mut Policy) {
        policy.network.direct.allow.clear();
        policy.network.http.allow.clear();
        policy.sudo.allow.clear();
        policy.filesystem.allow.clear();
        policy.resources.allow.clear();
        policy.dbus.allow.clear();
        policy.secrets.allow.clear();
        policy.ssh_keys.allow.clear();

        for (entry, mut host) in std::mem::take(&mut policy.remote_hosts) {
            if is_concrete(&entry) {
                self.destinations
                    .extend(entry.split(' ').map(str::to_owned));
            }
            if !has_host_denies(&host) {
                continue;
            }
            host.filesystem.allow.clear();
            host.resources.allow.clear();
            host.network.direct.allow.clear();
            host.network.http.allow.clear();
            // The workspace only matters to the `./` denies it anchors.
            if !host
                .filesystem
                .deny
                .iter()
                .any(|rule| rule.path.starts_with("."))
            {
                host.workspace = None;
            }
            self.hosts.push(HeldHost {
                entry,
                denies: host,
            });
        }
    }

    /// Add the withheld host denies to `merged` without admitting any
    /// destination it does not already admit.
    pub(super) fn apply_denies(&self, merged: &mut Policy) {
        for held in &self.hosts {
            let entry = if is_concrete(&held.entry) {
                let admitted: Vec<&str> = held
                    .entry
                    .split(' ')
                    .filter(|name| merged.remote_destinations().any(|known| known == *name))
                    .collect();
                if admitted.is_empty() {
                    continue;
                }
                admitted.join(" ")
            } else {
                held.entry.clone()
            };
            merged
                .remote_hosts
                .entry(entry)
                .or_default()
                .merge(&held.denies);
        }
    }

    /// Give every withheld destination that `merged` does not name an entry
    /// that refuses every operation, so custody covers it. Returns the
    /// entries added, to be removed again once custody is established.
    pub(super) fn add_custody_entries<'a>(&'a self, merged: &mut Policy) -> Vec<&'a str> {
        let added: Vec<&str> = self
            .destinations
            .iter()
            .map(String::as_str)
            .filter(|name| !merged.remote_destinations().any(|known| known == *name))
            .filter(|name| !merged.remote_hosts.contains_key(*name))
            .collect();
        for name in &added {
            merged.remote_hosts.insert((*name).to_owned(), RemoteHost {
                deny: vec![Operation::Exec, Operation::Sftp],
                ..RemoteHost::default()
            });
        }
        added
    }
}

/// The key of a project layer for the user of `ctx`.
pub(super) fn layer_key(ctx: &ResolvedRequestContext, package: Option<&str>) -> Option<FileKey> {
    Some(FileKey {
        uid: ctx.ids.uid()?,
        project_root: ctx.paths.project_root()?.canonicalize().ok()?,
        package: package.map(str::to_owned),
    })
}

impl PolicyStore {
    /// Strip the allows of a project layer whose user has not allowed the
    /// file it was loaded from. `package` names the layer as in
    /// [`FileKey::package`].
    pub(super) fn withhold_unknown_layer(
        &self,
        ctx: &ResolvedRequestContext,
        package: Option<&str>,
        path: &Path,
        loaded: &mut LoadedPolicy,
        withheld: &mut Withheld,
    ) {
        if !has_grants(&loaded.policy) {
            return;
        }
        let key = layer_key(ctx, package);
        if let Some(key) = &key
            && self.is_known_layer(ctx, key, path, loaded)
        {
            return;
        }
        if let Some(key) = key
            && lock_unpoisoned(&self.project_trust.reported).insert(key)
        {
            if self.args.interactive_approval {
                tracing::warn!(
                    path = %path.display(),
                    "project policy allow rules are off until the file is allowed: answer the \
                     prompt in agent-sandbox-ui or with `agent-sandbox-approve pending`"
                );
            } else {
                tracing::warn!(
                    path = %path.display(),
                    "project policy allow rules are off and interactive approval is disabled: \
                     enable agent-sandbox.policy.interactiveApproval to be asked, or copy the \
                     rules into ~/.config/agent-sandbox/policy.json"
                );
            }
        }
        withheld.strip(Arc::make_mut(&mut loaded.policy));
    }

    /// Whether the layer is known at its place, or becomes known there
    /// because its user allowed the same content elsewhere. `loaded` is
    /// reloaded until it is the policy of the content that was compared.
    fn is_known_layer(
        &self,
        ctx: &ResolvedRequestContext,
        key: &FileKey,
        path: &Path,
        loaded: &mut LoadedPolicy,
    ) -> bool {
        if self.project_trust.knows(key) {
            return true;
        }
        for _ in 0..3 {
            let Ok(text) = read_project_file(path, &key.project_root) else {
                return false;
            };
            if loaded.stamp.is_some_and(|stamp| stamp.is_current(path)) {
                let sha256 = digest(&text);
                if !self.project_trust.knows_content(key, &sha256) {
                    return false;
                }
                // Later edits of the file at this place apply too.
                if let Err(error) = self
                    .project_trust
                    .update(|state| state.add_file(key, Some(sha256)))
                {
                    tracing::warn!(%error, path = %path.display(), "cannot record a known project file");
                }
                return true;
            }
            *loaded = load_policy_stamped(path, ctx.paths.home(), Some(&key.project_root));
        }
        false
    }

    /// Whether a project layer in `documents`, the file layers in merge
    /// order, has allows its user has not allowed at this place.
    pub(super) fn has_unallowed_layer<'a>(
        &self,
        ctx: &ResolvedRequestContext,
        documents: impl IntoIterator<Item = Option<&'a str>>,
    ) -> io::Result<bool> {
        for (index, document) in documents.into_iter().enumerate().skip(4) {
            let Some(document) = document else { continue };
            if !has_grants(&*parse_policy(document)?) {
                continue;
            }
            let package = ctx.package.as_deref().filter(|_| index == 5);
            if !layer_key(ctx, package).is_some_and(|key| self.project_trust.knows(&key)) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Drop from a project layer the sudo allow rules its user has not
    /// confirmed, so their commands still prompt. Unreadable or corrupt state
    /// confirms nothing.
    pub(super) fn retain_confirmed_sudo_rules(
        &self,
        ctx: &ResolvedRequestContext,
        package: Option<&str>,
        policy: &mut Arc<Policy>,
    ) {
        if policy.sudo.allow.is_empty() {
            return;
        }

        let confirmed = self.project_trust.load().sudo;
        let key = layer_key(ctx, package);
        let is_confirmed = |rule: &SudoRule| {
            confirmed
                .iter()
                .any(|held| Some(&held.key) == key.as_ref() && held.argv == rule.argv)
        };

        if !policy.sudo.allow.iter().all(is_confirmed) {
            Arc::make_mut(policy).sudo.allow.retain(is_confirmed);
        }
    }

    /// Record a project-scoped elevation decision of `uid`: an approval
    /// confirms the rule `argv`, a denial withdraws its confirmation. Other
    /// scopes write no project file and record nothing.
    pub(super) fn record_sudo_confirmation(
        &self,
        scope: ApprovalScope,
        wire: &ScopeWire,
        uid: Option<u32>,
        argv: &[String],
        confirmed: bool,
    ) -> io::Result<()> {
        let package = match scope {
            ApprovalScope::Project => None,
            ApprovalScope::ProjectPackage => wire.package.clone(),
            _ => return Ok(()),
        };
        let (Some(uid), Some(root)) = (uid, wire.paths.project_root()) else {
            return Ok(());
        };
        let key = FileKey {
            uid,
            project_root: root.canonicalize()?,
            package,
        };

        self.project_trust
            .update(|state| state.set_sudo(&key, argv, confirmed))?;
        // No layer file need change for the merge to differ.
        self.merged_cache.clear();
        Ok(())
    }

    /// Check a rule about to be saved into the project file at `path`.
    /// Returns the layer to record as known after the write: one policyd
    /// creates, or one that held no allow before.
    ///
    /// # Errors
    /// Refuses an allow rule for a file whose own allow rules the user has
    /// not allowed, which saving must not turn on.
    pub(super) fn project_save(
        &self,
        wire: &ScopeWire,
        package: Option<&str>,
        path: &Path,
        allow: bool,
    ) -> io::Result<Option<FileKey>> {
        let uid = wire
            .sandbox_session_id
            .as_deref()
            .and_then(|id| self.session_owner_uid(id))
            .or(wire.owner_uid);
        let (Some(uid), Some(root)) = (uid, wire.paths.project_root()) else {
            return Ok(None);
        };
        let key = FileKey {
            uid,
            project_root: root.canonicalize()?,
            package: package.map(str::to_owned),
        };
        if self.project_trust.knows(&key) {
            return Ok(None);
        }
        let grants = match load_policy_strict(path, Some(&key.project_root)) {
            Ok(policy) => policy.is_some_and(|policy| has_grants(&policy)),
            Err(error) if allow => return Err(error),
            Err(_) => return Ok(None),
        };
        if !grants {
            return Ok(Some(key));
        }
        if allow {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "project policy {} has not been allowed, and saving into it would turn on its \
                     other rules: choose another scope, or allow the file when a new session asks",
                    path.display()
                ),
            ));
        }
        Ok(None)
    }

    /// Record a layer [`Self::project_save`] returned.
    pub(super) fn record_saved_layer(&self, key: &FileKey) -> io::Result<()> {
        self.project_trust
            .update(|state| state.add_file(key, None))?;
        self.merged_cache.clear();
        Ok(())
    }
}
