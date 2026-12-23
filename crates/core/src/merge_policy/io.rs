//! Load and atomically write policy JSON on disk.

use std::{
    borrow::Cow,
    collections::HashMap,
    io::{Read as _, Write as _},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use super::document::{ParsedDocument, parse_document};
use crate::{
    error::ProjectPolicyError,
    hosts::NetworkSortKey,
    http::HttpRule,
    internal::FileVersion,
    policy::{
        FilesystemRuleKey, Policy, ResourceRuleKey, contract_home_path, expanded_policy_path,
        home_contraction,
    },
};

/// Maximum on-disk policy JSON size policyd/core will load.
pub const MAX_POLICY_JSON_BYTES: usize = 1 << 20;

/// Maximum total allow+deny rules per policy section aggregate.
pub const MAX_POLICY_RULES: usize = 8192;

pub(super) fn policy_rule_count(policy: &Policy) -> usize {
    policy.network.direct.len()
        + policy.network.http.len()
        + policy.sudo.len()
        + policy.filesystem.len()
        + policy.resources.len()
        + policy.secrets.len()
        + policy.ssh_keys.allow.len()
        + policy.ssh_keys.deny.len()
        + policy
            .remote_hosts
            .iter()
            .map(|(names, host)| names.split_ascii_whitespace().count() + host.rule_count())
            .sum::<usize>()
}

/// How long a loaded policy file is reused while the file is unchanged.
///
/// Bounds how long a retargeted symlink inside a rule path goes unnoticed; an
/// edit or atomic replacement of the file invalidates the entry at once.
pub const POLICY_CACHE_TTL: Duration = Duration::from_secs(2);

/// Distinct `load_policy` arguments cached before the cache is cleared.
const POLICY_CACHE_CAP: usize = 256;

/// Arguments of one `load_policy` call, borrowed to look the cache up.
#[derive(PartialEq, Eq, Hash)]
struct PolicyCacheKey<'a> {
    path: Cow<'a, Path>,
    home: Option<Cow<'a, Path>>,
    project_root: Option<Cow<'a, Path>>,
}

impl PolicyCacheKey<'_> {
    fn into_owned(self) -> PolicyCacheKey<'static> {
        let owned = |path: Cow<'_, Path>| Cow::Owned(path.into_owned());

        PolicyCacheKey {
            path: owned(self.path),
            home: self.home.map(owned),
            project_root: self.project_root.map(owned),
        }
    }
}

/// Identity and version of the file a policy path resolves to.
type PolicyFileVersion = FileVersion;

struct CachedPolicy {
    version: Option<PolicyFileVersion>,
    loaded: Instant,
    policy: Arc<Policy>,
    valid: bool,
}

static POLICY_CACHE: LazyLock<Mutex<HashMap<PolicyCacheKey<'static>, CachedPolicy>>> =
    LazyLock::new(Mutex::default);

static POLICY_CHANGES: AtomicU64 = AtomicU64::new(0);

/// How many [`load_policy`] loads, in this process, found a policy file
/// changed.
///
/// A load counts when it finds another file version than its cached copy, a
/// reparse that came out different, or a full cache it has to clear (the
/// dropped copies can no longer show a change). The first load of a file
/// does not count: no earlier load returned anything else for it. The count
/// moves only after the new policy is what later loads return, so a reader
/// that sees it move and then loads sees the change.
#[must_use]
pub fn policy_changes() -> u64 {
    POLICY_CHANGES.load(Ordering::SeqCst)
}

/// Count the cached policy files whose version changed on disk.
///
/// Their cached copies are dropped. A caller that polls this sees an edit in
/// [`policy_changes`] without any load reading the file.
pub fn observe_policy_files() {
    let Ok(mut cache) = POLICY_CACHE.lock() else {
        return;
    };
    let before = cache.len();

    cache.retain(|key, cached| {
        PolicyFileVersion::of(&key.path).is_ok_and(|version| version == cached.version)
    });

    if cache.len() != before {
        POLICY_CHANGES.fetch_add(1, Ordering::SeqCst);
    }
}

/// When and as which file version a policy was loaded, so a holder of the
/// policy can tell whether [`load_policy`] would still return it.
#[derive(Clone, Copy)]
pub struct PolicyStamp {
    version: Option<PolicyFileVersion>,
    loaded: Instant,
}

impl PolicyStamp {
    /// Whether [`load_policy`] for `path` would still return the policy this
    /// stamp came with: the file keeps its identity, size and timestamps and
    /// the load is younger than [`POLICY_CACHE_TTL`]. Costs one `stat`.
    #[must_use]
    pub fn is_current(&self, path: &Path) -> bool {
        self.loaded.elapsed() < POLICY_CACHE_TTL
            && PolicyFileVersion::of(path).is_ok_and(|version| version == self.version)
    }
}

/// A loaded policy and the stamp of its load.
pub struct LoadedPolicy {
    /// What [`load_policy`] returns.
    pub policy: Arc<Policy>,

    /// `None` when the file cannot be stat'ed: every such load reads the file
    /// again, so no copy of the policy stays current.
    pub stamp: Option<PolicyStamp>,

    /// Whether the file was absent or parsed strictly without schema/I/O
    /// errors. `false` means a corrupt or unreadable file fell back to empty.
    pub valid: bool,
}

/// [`load_policy`] for a path, with the stamp of the load.
///
/// Parsing and path expansion are reused for [`POLICY_CACHE_TTL`] while the
/// file the path resolves to keeps its identity, size, and timestamps.
#[must_use]
pub fn load_policy_stamped(
    path: &Path,
    home: Option<&Path>,
    project_root: Option<&Path>,
) -> LoadedPolicy {
    let Ok(version) = PolicyFileVersion::of(path) else {
        let uncached = load_policy_uncached(path, home, project_root);
        POLICY_CHANGES.fetch_add(1, Ordering::SeqCst);
        if let Some(error) = &uncached.error {
            warn_unclean(path, error);
        }
        return LoadedPolicy {
            policy: uncached.policy,
            stamp: None,
            valid: uncached.error.is_none(),
        };
    };
    let key = PolicyCacheKey {
        path: Cow::Borrowed(path),
        home: home.map(Cow::Borrowed),
        project_root: project_root.map(Cow::Borrowed),
    };

    if let Ok(cache) = POLICY_CACHE.lock() {
        // The map is covariant in its key, so a borrowed key finds owned ones.
        let cache: &HashMap<PolicyCacheKey<'_>, CachedPolicy> = &cache;

        if let Some(cached) = cache.get(&key)
            && cached.version == version
            && cached.loaded.elapsed() < POLICY_CACHE_TTL
        {
            let stamp = PolicyStamp {
                version,
                loaded: cached.loaded,
            };
            return LoadedPolicy {
                policy: Arc::clone(&cached.policy),
                stamp: Some(stamp),
                valid: cached.valid,
            };
        }
    }

    let uncached = load_policy_uncached(path, home, project_root);
    let valid = uncached.error.is_none();
    let loaded = Instant::now();
    let changed = if let Ok(mut cache) = POLICY_CACHE.lock() {
        let cleared = cache.len() >= POLICY_CACHE_CAP;
        if cleared {
            cache.clear();
        }
        let previous = cache.insert(key.into_owned(), CachedPolicy {
            version,
            loaded,
            policy: Arc::clone(&uncached.policy),
            valid,
        });
        // Once for each version of the file, not for every reload of it.
        if let Some(error) = &uncached.error
            && previous
                .as_ref()
                .is_none_or(|previous| previous.version != version)
        {
            warn_unclean(path, error);
        }
        cleared
            || previous.is_some_and(|previous| {
                previous.version != version
                    || previous.policy != uncached.policy
                    || previous.valid != valid
            })
    } else {
        true
    };
    if changed {
        POLICY_CHANGES.fetch_add(1, Ordering::SeqCst);
    }
    LoadedPolicy {
        policy: uncached.policy,
        stamp: Some(PolicyStamp { version, loaded }),
        valid,
    }
}

#[must_use]
/// Load the merged policy for a path, applying all layered policy files.
///
/// Reads the default system policy and any per-user/per-project policy under
/// `home`/`project_root`, merges them with deny-wins semantics, and expands
/// `~` paths against `home`. A file that does not load cleanly gives only what
/// loads of it.
///
/// See [`load_policy_stamped`] for how long a load is reused.
pub fn load_policy(path: &Path, home: Option<&Path>, project_root: Option<&Path>) -> Policy {
    Arc::unwrap_or_clone(load_policy_stamped(path, home, project_root).policy)
}

struct UncachedPolicy {
    policy: Arc<Policy>,
    /// Why the file did not load cleanly; `None` when it did.
    error: Option<Arc<str>>,
}

fn load_policy_uncached(
    path: &Path,
    home: Option<&Path>,
    project_root: Option<&Path>,
) -> UncachedPolicy {
    let (mut policy, error) = match load_document(path, project_root) {
        Ok(Some(document)) => (Arc::unwrap_or_clone(document.policy), document.rejected),
        Ok(None) => (Policy::default(), None),
        Err(error) => (Policy::default(), Some(error.to_string().into())),
    };
    expand_policy_paths(&mut policy, home, project_root);
    UncachedPolicy {
        policy: Arc::new(policy),
        error,
    }
}

fn warn_unclean(path: &Path, error: &str) {
    tracing::warn!(
        path = %path.display(),
        error,
        "policy file did not load cleanly; what does not load is not enforced"
    );
}

/// Load a layer without path expansion or accepting a file that does not load
/// cleanly.
///
/// # Errors
/// Returns read and validation errors so a missing deny cannot grant access.
pub fn load_policy_strict(
    path: &Path,
    project_root: Option<&Path>,
) -> std::io::Result<Option<Policy>> {
    let Some(document) = load_document(path, project_root)? else {
        return Ok(None);
    };
    match document.rejected {
        Some(reason) => Err(crate::internal::invalid_data(reason.to_string())),
        None => Ok(Some(Arc::unwrap_or_clone(document.policy))),
    }
}

/// What loads of the policy file at `path`, or `None` when there is none.
fn load_document(
    path: &Path,
    project_root: Option<&Path>,
) -> std::io::Result<Option<ParsedDocument>> {
    if let Some(root) = project_root
        && let Ok(canonical_path) = path.canonicalize()
        && let Ok(canonical_root) = root.canonicalize()
        && !canonical_path.starts_with(&canonical_root)
    {
        return Ok(None);
    }

    let read_path = resolve_policy_write_path(path, project_root)?;

    let meta = match std::fs::metadata(&read_path) {
        Ok(meta) if meta.is_file() => meta,
        Ok(_) => return Err(std::io::Error::other("policy is not a regular file")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };

    if meta.len() > MAX_POLICY_JSON_BYTES as u64 {
        return Err(crate::internal::invalid_data(
            "policy JSON exceeds the maximum size",
        ));
    }

    let mut data = String::new();

    std::fs::File::open(&read_path)?
        .take((MAX_POLICY_JSON_BYTES + 1) as u64)
        .read_to_string(&mut data)?;

    let document = parse_document(&data)?;
    if document.rejected.is_none() {
        maybe_migrate_policy_file(&read_path, &data);
    }
    Ok(Some(document))
}

fn is_nix_store_path(path: &Path) -> bool {
    path.starts_with("/nix/store")
}

/// Best-effort on-load upgrade of legacy HTTP rules to `{url, port}` form.
///
/// Never alters the returned in-memory policy: failures only skip the rewrite
/// and emit a warning. Skips immutable `/nix/store` files, invalid documents,
/// files with any malformed HTTP rule, and files needing no change. The target
/// is re-read just before `rename`; a mismatch with the observed bytes skips
/// the write. A concurrent writer can still slip between that recheck and
/// `rename`, so the check narrows but does not eliminate the race.
fn maybe_migrate_policy_file(read_path: &Path, original_data: &str) {
    if is_nix_store_path(read_path) {
        return;
    }

    // Every policy check reloads its layers; re-scanning unchanged bytes for
    // legacy rules costs more than the rest of the load.
    static CHECKED: LazyLock<Mutex<HashMap<PathBuf, String>>> = LazyLock::new(Mutex::default);

    if let Ok(mut checked) = CHECKED.lock() {
        if checked
            .get(read_path)
            .is_some_and(|data| data == original_data)
        {
            return;
        }

        checked.insert(read_path.to_path_buf(), original_data.to_owned());
    }

    let Some(migrated) = compute_migrated_policy_bytes(original_data) else {
        return;
    };

    if migrated.len() > MAX_POLICY_JSON_BYTES {
        return;
    }

    if let Err(error) =
        commit_bytes_atomically(read_path, &migrated, Some(original_data.as_bytes()))
    {
        tracing::warn!(path = %read_path.display(), %error, "policy HTTP migration write failed");
    }
}

/// Byte offset and serialized JSON text to splice into an existing policy file.
struct PortInsertion {
    offset: usize,
    text: String,
}

/// File ownership captured before staging an atomic replacement.
struct FileOwner {
    uid: u32,
    gid: u32,
}

/// Insert missing HTTP ports without changing any existing JSON bytes.
/// Invalid rules prevent the entire rewrite. Borrowed raw values identify
/// insertion points without reserializing strings, numbers, or object keys.
fn compute_migrated_policy_bytes(data: &str) -> Option<Vec<u8>> {
    type Object<'a> = HashMap<String, &'a serde_json::value::RawValue>;
    let root: Object<'_> = serde_json::from_str(data).ok()?;
    let network: Object<'_> = serde_json::from_str(root.get("network")?.get()).ok()?;
    let http: Object<'_> = serde_json::from_str(network.get("http")?.get()).ok()?;
    let mut insertions: Vec<PortInsertion> = Vec::new();

    for section in ["allow", "deny"] {
        let Some(rules) = http.get(section) else {
            continue;
        };
        if rules.get() == "null" {
            continue;
        }
        let rules: Vec<&serde_json::value::RawValue> = serde_json::from_str(rules.get()).ok()?;
        for rule in rules {
            let parsed: HttpRule = serde_json::from_str(rule.get()).ok()?;
            parsed.target().ok()?;
            let fields: Object<'_> = serde_json::from_str(rule.get()).ok()?;
            if fields.contains_key("port") {
                continue;
            }
            let url = fields.get("url")?.get();
            let url_start = url.as_ptr() as usize - rule.get().as_ptr() as usize;
            let prefix = &rule.get()[..url_start];
            // Copy the URL member's colon spacing and the object's indentation.
            let colon = &prefix[prefix.rfind('"')? + 1..];
            let first_key = rule.get().find('"')?;
            let spacing = &rule.get()[1..first_key];
            let insertion = format!(",{spacing}\"port\"{colon}{}", parsed.port);
            let offset = url.as_ptr() as usize - data.as_ptr() as usize + url.len();
            insertions.push(PortInsertion {
                offset,
                text: insertion,
            });
        }
    }
    if insertions.is_empty() {
        return None;
    }
    insertions.sort_unstable_by_key(|entry| entry.offset);
    let added_bytes: usize = insertions.iter().map(|entry| entry.text.len()).sum();
    let mut migrated = Vec::with_capacity(data.len() + added_bytes);
    let mut start = 0;
    for entry in insertions {
        migrated.extend_from_slice(&data.as_bytes()[start..entry.offset]);
        migrated.extend_from_slice(entry.text.as_bytes());
        start = entry.offset;
    }
    migrated.extend_from_slice(&data.as_bytes()[start..]);
    Some(migrated)
}

/// Stage `bytes` in a unique temp file and replace `target` (if `expected` is
/// `None`, or when current bytes still equal `expected`).
///
/// The temp name is unique (`O_CREAT|O_EXCL`) so a predictable
/// `<name>.tmp` symlink planted in an untrusted directory cannot redirect a
/// privileged write. Original mode and ownership are applied before `rename`;
/// the parent directory must already exist.
fn commit_bytes_atomically(
    target: &Path,
    bytes: &[u8],
    expected: Option<&[u8]>,
) -> std::io::Result<bool> {
    let tmp = stage_bytes_atomically(target, bytes)?;
    if let Some(expected) = expected
        && std::fs::read(target)? != expected
    {
        return Ok(false);
    }
    tmp.persist(target)
        .map(|_| true)
        .map_err(|error| error.error)
}

fn stage_bytes_atomically(target: &Path, bytes: &[u8]) -> std::io::Result<tempfile::NamedTempFile> {
    let parent = target.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "policy path has no parent directory",
        )
    })?;
    let original = std::fs::metadata(target).ok();
    let original_mode = original.as_ref().map(|meta| meta.mode() & 0o7777);
    let original_owner = original.as_ref().map(|meta| FileOwner {
        uid: meta.uid(),
        gid: meta.gid(),
    });

    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    if let Some(owner) = original_owner {
        let staged = tmp.as_file().metadata()?;
        if staged.uid() != owner.uid || staged.gid() != owner.gid {
            nix::unistd::fchown(
                tmp.as_file(),
                Some(nix::unistd::Uid::from_raw(owner.uid)),
                Some(nix::unistd::Gid::from_raw(owner.gid)),
            )
            .map_err(std::io::Error::from)?;
        }
    }
    if let Some(mode) = original_mode {
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(mode))?;
    }
    tmp.as_file_mut().write_all(bytes)?;
    tmp.as_file().sync_all()?;
    Ok(tmp)
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct HttpRuleSortKey {
    url: String,
    methods: Vec<String>,
}

fn http_rule_sort_key(rule: &HttpRule) -> HttpRuleSortKey {
    let url = rule
        .target()
        .map_or_else(|_| rule.url.clone(), |target| target.url.to_string());

    HttpRuleSortKey {
        url,
        methods: rule.methods.clone(),
    }
}

fn sorted_policy(mut out: Policy, home: Option<&Path>) -> Policy {
    let fs_key = |rule: &crate::FilesystemRule, home: Option<&Path>| {
        FilesystemRuleKey::new(contract_home_path(&rule.path, home), rule.access)
    };
    let res_key = |rule: &crate::ResourceRule, home: Option<&Path>| {
        ResourceRuleKey::new(rule.kind, contract_home_path(&rule.path, home), rule.access)
    };
    out.network
        .direct
        .sort_by_key(|rule| NetworkSortKey::new(&rule.host, rule.port));
    out.network.http.sort_by_key(http_rule_sort_key);
    out.sudo.allow.sort_by(|a, b| a.argv.cmp(&b.argv));
    out.sudo.deny.sort_by(|a, b| a.argv.cmp(&b.argv));
    out.filesystem.sort_by_key(|rule| fs_key(rule, home));
    out.resources.sort_by_key(|rule| res_key(rule, home));
    out.secrets.allow.sort();
    out.secrets.deny.sort();

    for host in out.remote_hosts.values_mut() {
        host.deny.sort();
        host.deny.dedup();
        host.group_deny.sort();
        host.group_deny.dedup();
        host.filesystem.sort_dedup_by_key(|rule| fs_key(rule, None));
        host.resources.sort_dedup_by_key(|rule| res_key(rule, None));
        host.network
            .direct
            .sort_dedup_by_key(|rule| NetworkSortKey::new(&rule.host, rule.port));
        host.network.http.sort_dedup_by_key(http_rule_sort_key);
    }
    out.ssh_keys.allow.sort();
    out.ssh_keys.allow.dedup();
    out.ssh_keys.deny.sort();
    out.ssh_keys.deny.dedup();

    out
}

/// Replace each filesystem and resource rule path `map` returns a new path
/// for.
fn transform_policy_paths(policy: &mut Policy, map: impl Fn(&Path) -> Option<PathBuf>) {
    for rule in policy.filesystem.iter_all_mut() {
        if let Some(path) = map(&rule.path) {
            rule.path = path;
        }
    }

    for rule in policy.resources.iter_all_mut() {
        if let Some(path) = map(&rule.path) {
            rule.path = path;
        }
    }
}

fn expand_policy_paths(policy: &mut Policy, home: Option<&Path>, project_root: Option<&Path>) {
    transform_policy_paths(policy, |path| {
        match expanded_policy_path(path, home, project_root) {
            Cow::Borrowed(_) => None,
            Cow::Owned(path) => Some(path),
        }
    });
}

/// Resolve the policy write path, verifying symlink containment.
///
/// # Errors
///
/// Returns an error if canonicalization or stat operations fail, or if the
/// resolved path (or symlink target) escapes `expected_root`.
pub fn resolve_policy_write_path(
    path: &Path,
    expected_root: Option<&Path>,
) -> std::io::Result<PathBuf> {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Ok(path.to_path_buf());
    };

    let (candidate, err_msg) = if meta.file_type().is_symlink() {
        let link_target = std::fs::read_link(path)?;
        let resolved = if link_target.is_absolute() {
            link_target
        } else {
            path.parent()
                .unwrap_or_else(|| Path::new(""))
                .join(link_target)
        };
        (
            resolved.canonicalize().unwrap_or(resolved),
            "policy symlink target escapes expected root",
        )
    } else if expected_root.is_some() {
        (path.canonicalize()?, "policy path escapes expected root")
    } else {
        return Ok(path.to_path_buf());
    };

    if let Some(root) = expected_root
        && !candidate.starts_with(root.canonicalize()?)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            err_msg,
        ));
    }

    Ok(candidate)
}

#[must_use]
fn resolve_owner_uid(path: &Path, home: Option<&Path>, uid: Option<u32>) -> Option<u32> {
    if let Some(uid) = uid.filter(|u| *u > 0) {
        return Some(uid);
    }

    if let Some(home) = home
        && let Ok(meta) = std::fs::metadata(home)
    {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let u = meta.uid();
            if u > 0 {
                return Some(u);
            }
        }
    }

    if let Ok(resolved) = path.canonicalize() {
        let mut components = resolved.components().skip(1);

        if components.next().is_some_and(|c| c.as_os_str() == "home")
            && let Some(user) = components.next()
            && let Ok(Some(pw)) = nix::unistd::User::from_name(&user.as_os_str().to_string_lossy())
        {
            return Some(pw.uid.as_raw());
        }
    }

    None
}

fn policy_chown_paths(target: &Path) -> Vec<PathBuf> {
    let Ok(target) = resolve_policy_write_path(target, None) else {
        return Vec::new();
    };

    let mut paths = Vec::with_capacity(2);

    if let Some(parent) = target.parent() {
        paths.push(parent.to_path_buf());
    }

    paths.push(target);
    paths
}

/// Recursively change ownership of a policy path's files to `uid`.
///
/// Best-effort: ownership errors are ignored.
pub fn chown_policy_path(path: &Path, uid: u32) {
    if uid == 0 {
        return;
    }

    let Ok(Some(pw)) = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)) else {
        return;
    };

    let gid = pw.gid;

    for entry in policy_chown_paths(path) {
        if !entry.exists() {
            continue;
        }

        let _ = nix::unistd::chown(&entry, Some(nix::unistd::Uid::from_raw(uid)), Some(gid));
    }
}

/// Atomically write policy data to disk.
///
/// # Errors
///
/// Returns an error if the policy path cannot be resolved, directory creation
/// fails, JSON serialization fails, the temporary file cannot be written or
/// renamed into place, or filesystem metadata operations fail.
pub fn atomic_write_policy(
    path: &Path,
    mut data: Policy,
    home: Option<&Path>,
    owner_uid: Option<u32>,
    project_root: Option<&Path>,
) -> std::io::Result<()> {
    let target = resolve_policy_write_path(path, project_root)?;
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
    }
    transform_policy_paths(&mut data, |path| home_contraction(path, home));
    let json = policy_json(&sorted_policy(data, home))? + "\n";
    if json.len() > MAX_POLICY_JSON_BYTES {
        return Err(crate::internal::invalid_data(
            "policy JSON exceeds the maximum size",
        ));
    }
    commit_bytes_atomically(&target, json.as_bytes(), None)?;

    if let Some(uid) = resolve_owner_uid(path, home, owner_uid) {
        chown_policy_path(path, uid);
    }

    Ok(())
}

/// Serialize `policy` to compact JSON, with one rule per line for flat rule
/// sections and indented JSON for multi-field D-Bus and secret rules.
///
/// # Errors
///
/// Returns an error if the policy cannot be serialized.
pub fn policy_json(policy: &Policy) -> serde_json::Result<String> {
    let mut json = String::new();
    json.push_str("{\n  \"network\": {\n    \"direct\": {\n");
    push_rule_section(
        &mut json,
        6,
        &policy.network.direct.allow,
        &policy.network.direct.deny,
    )?;
    json.push_str("\n    },\n    \"http\": {\n");
    push_rule_section(
        &mut json,
        6,
        &policy.network.http.allow,
        &policy.network.http.deny,
    )?;
    json.push_str("\n    }\n  },\n  \"sudo\": {\n");
    push_rule_section(&mut json, 4, &policy.sudo.allow, &policy.sudo.deny)?;
    json.push_str("\n  },\n  \"filesystem\": {\n");
    push_rule_section(
        &mut json,
        4,
        &policy.filesystem.allow,
        &policy.filesystem.deny,
    )?;
    json.push_str("\n  },\n  \"resources\": {\n");
    push_rule_section(
        &mut json,
        4,
        &policy.resources.allow,
        &policy.resources.deny,
    )?;
    json.push_str("\n  }");

    if !policy.dbus.is_empty() {
        json.push_str(",\n  \"dbus\": {\n");
        push_pretty_rules(&mut json, "allow", &policy.dbus.allow)?;
        json.push_str(",\n");
        push_pretty_rules(&mut json, "deny", &policy.dbus.deny)?;
        json.push_str("\n  }");
    }

    if !policy.secrets.is_empty() {
        json.push_str(",\n  \"secrets\": {\n");
        push_pretty_rules(&mut json, "allow", &policy.secrets.allow)?;
        json.push_str(",\n");
        push_pretty_rules(&mut json, "deny", &policy.secrets.deny)?;
        json.push_str("\n  }");
    }

    if !policy.remote_hosts.is_empty() {
        push_remote_hosts(&mut json, &policy.remote_hosts)?;
    }

    if !policy.ssh_keys.is_empty() {
        json.push_str(",\n  \"ssh_keys\": {\n");
        push_rule_section(&mut json, 4, &policy.ssh_keys.allow, &policy.ssh_keys.deny)?;
        json.push_str("\n  }");
    }

    json.push_str("\n}");
    Ok(json)
}

fn push_indent(out: &mut String, spaces: usize) {
    for _ in 0..spaces {
        out.push(' ');
    }
}

fn push_rule_section<T: serde::Serialize>(
    out: &mut String,
    indent: usize,
    allow: &[T],
    deny: &[T],
) -> serde_json::Result<()> {
    push_rules(out, indent, "allow", allow)?;
    out.push_str(",\n");
    push_rules(out, indent, "deny", deny)
}

fn push_rules<T: serde::Serialize>(
    out: &mut String,
    indent: usize,
    name: &str,
    rules: &[T],
) -> serde_json::Result<()> {
    push_indent(out, indent);
    out.push('"');
    out.push_str(name);
    out.push_str("\": ");

    if rules.is_empty() {
        out.push_str("[]");
        return Ok(());
    }

    out.push_str("[\n");

    for (index, rule) in rules.iter().enumerate() {
        push_indent(out, indent + 2);
        push_spaced_json(out, &serde_json::to_string(rule)?);

        if index + 1 != rules.len() {
            out.push(',');
        }

        out.push('\n');
    }

    push_indent(out, indent);
    out.push(']');
    Ok(())
}

fn push_pretty_rules<T: serde::Serialize>(
    out: &mut String,
    name: &str,
    rules: &[T],
) -> serde_json::Result<()> {
    out.push_str("    \"");
    out.push_str(name);
    out.push_str("\": ");

    if rules.is_empty() {
        out.push_str("[]");
        return Ok(());
    }

    out.push_str("[\n");

    for (index, rule) in rules.iter().enumerate() {
        push_indented_pretty_json(out, &serde_json::to_string_pretty(rule)?, 6);

        if index + 1 != rules.len() {
            out.push(',');
        }

        out.push('\n');
    }

    out.push_str("    ]");
    Ok(())
}

fn push_indented_pretty_json(out: &mut String, json: &str, base_indent: usize) {
    for (index, line) in json.lines().enumerate() {
        if index != 0 {
            out.push('\n');
        }
        push_indent(out, base_indent);
        out.push_str(line);
    }
}

fn push_remote_hosts(
    out: &mut String,
    hosts: &crate::remote::RemoteHosts,
) -> serde_json::Result<()> {
    out.push_str(",\n  \"remote_hosts\": {\n");
    for (index, (name, host)) in hosts.iter().enumerate() {
        out.push_str("    ");
        out.push_str(&serde_json::to_string(name)?);
        out.push_str(": {\n");
        if let Some(workspace) = &host.workspace {
            out.push_str("      \"workspace\": ");
            out.push_str(&serde_json::to_string(workspace)?);
            out.push_str(",\n");
        }
        out.push_str("      \"deny\": ");
        push_spaced_json(out, &serde_json::to_string(&host.deny)?);
        out.push_str(",\n      \"filesystem\": {\n");
        push_rule_section(out, 8, &host.filesystem.allow, &host.filesystem.deny)?;
        out.push_str("\n      },\n      \"resources\": {\n");
        push_rule_section(out, 8, &host.resources.allow, &host.resources.deny)?;
        out.push_str("\n      },\n      \"network\": {\n        \"direct\": {\n");
        push_rule_section(
            out,
            10,
            &host.network.direct.allow,
            &host.network.direct.deny,
        )?;
        out.push_str("\n        },\n        \"http\": {\n");
        push_rule_section(out, 10, &host.network.http.allow, &host.network.http.deny)?;
        out.push_str("\n        }\n      },\n      \"group_deny\": ");
        push_spaced_json(out, &serde_json::to_string(&host.group_deny)?);
        out.push_str("\n    }");
        if index + 1 != hosts.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  }");
    Ok(())
}

fn push_spaced_json(out: &mut String, compact: &str) {
    let mut in_string = false;
    let mut escaped = false;

    for c in compact.chars() {
        if in_string {
            out.push(c);

            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }

            continue;
        }

        match c {
            '"' => {
                in_string = true;
                out.push(c);
            }

            '{' => out.push_str("{ "),
            '}' => out.push_str(" }"),
            ':' => out.push_str(": "),
            ',' => out.push_str(", "),
            _ => out.push(c),
        }
    }
}

/// Cached inputs for explicit valid `project_root` handling and home inference.
#[derive(Debug, Clone, Default)]
pub struct ProjectPolicyContext {
    home: Option<PathBuf>,
    cwd: Option<PathBuf>,
    project_root: Option<PathBuf>,
}

impl ProjectPolicyContext {
    /// Build a policy context from optional home, cwd, and `project_root`
    /// paths.
    ///
    /// Each provided path is canonicalized (when possible); uncanonicalizable
    /// inputs are discarded.
    #[must_use]
    pub fn new(home: Option<&Path>, cwd: Option<&Path>, project_root: Option<&Path>) -> Self {
        Self {
            home: home.and_then(canonicalize),
            cwd: cwd.and_then(canonicalize),
            project_root: project_root.and_then(canonicalize),
        }
    }

    /// The resolved home directory hint.
    ///
    /// Prefers the explicit `home`, falling back to inferring a home from the
    /// project root, then the cwd.
    #[must_use]
    pub fn home_hint(&self) -> Option<String> {
        self.home
            .as_deref()
            .map(|path| path.to_string_lossy().into_owned())
            .or_else(|| infer_home([self.project_root.as_deref(), self.cwd.as_deref()]))
    }

    /// Return the validated project root, if any (not `/`, has a file name).
    #[must_use]
    pub fn project_root(&self) -> Option<&Path> {
        self.project_root
            .as_deref()
            .filter(|path| is_valid_project_root(path))
    }
}

fn canonicalize(path: &Path) -> Option<PathBuf> {
    path.canonicalize().ok()
}

fn infer_home<'a>(paths: impl IntoIterator<Item = Option<&'a Path>>) -> Option<String> {
    paths.into_iter().flatten().find_map(infer_home_from_path)
}

fn infer_home_from_path(path: &Path) -> Option<String> {
    let parts: Vec<_> = path
        .canonicalize()
        .ok()?
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();

    for (idx, part) in parts.iter().enumerate().take(parts.len().saturating_sub(1)) {
        if part != "home" {
            continue;
        }

        let user = parts.get(idx + 1)?;

        if user.is_empty() {
            continue;
        }

        let candidate = parts.iter().take(idx + 2).collect::<PathBuf>();

        if candidate.is_dir() {
            return Some(candidate.to_string_lossy().into_owned());
        }
    }

    None
}

fn is_valid_project_root(path: &Path) -> bool {
    path != Path::new("/") && path.file_name().is_some()
}

/// Build the path to the trusted per-project policy file inside the project:
/// `<canonical project_root>/.agent-sandbox/policy.json`.
///
/// The returned path is canonicalised and verified to be a descendant of the
/// canonical project root, defeating symlink-escape attacks.
///
/// # Errors
///
/// Returns an error if `project_root` cannot be canonicalized, is not a valid
/// project root (`/` or lacking a file name), or the canonicalized policy path
/// escapes `project_root`.
pub fn trusted_project_policy_path(project_root: &Path) -> Result<PathBuf, ProjectPolicyError> {
    let canonical_root =
        project_root
            .canonicalize()
            .map_err(|_| ProjectPolicyError::InvalidProjectRoot {
                path: project_root.to_path_buf(),
            })?;

    if !is_valid_project_root(&canonical_root) {
        return Err(ProjectPolicyError::InvalidProjectRoot {
            path: canonical_root,
        });
    }

    let policy_path = canonical_root.join(".agent-sandbox").join("policy.json");

    // If the policy file exists, canonicalize and verify containment.
    if let Ok(canonical_policy) = policy_path.canonicalize() {
        if !canonical_policy.starts_with(&canonical_root) {
            return Err(ProjectPolicyError::InvalidProjectRoot {
                path: canonical_policy,
            });
        }

        return Ok(canonical_policy);
    }

    // File does not exist yet — the constructed path cannot be a symlink
    // escape.
    Ok(policy_path)
}
