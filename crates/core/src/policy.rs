//! On-disk policy document (`network` / `sudo` / `filesystem` allow and deny
//! rules).
//!
//! Paths can be absolute (`/foo`), home-relative (`~/foo`), or project-relative
//! (`./foo`). Paths containing glob syntax are compiled with [`globset`].

use std::{
    borrow::Cow,
    cell::{LazyCell, RefCell},
    collections::HashMap,
    path::{Component, Path, PathBuf},
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};

use globset::GlobMatcher;
use serde::{Deserialize, Serialize};

use crate::{
    hosts::{NetworkRuleKey, compile_glob, glob_matches},
    http::HttpRule,
};

/// Access mode for a filesystem path rule or request.
///
/// Level semantics follow Unix file access and are classified by fanotify /
/// `open(2)` flag bits (see [`open_flags_to_file_access`]).
///
/// [`open_flags_to_file_access`]: fn@open_flags_to_file_access
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum FileAccess {
    #[default]
    /// Read access.
    ///
    /// When observed via fanotify, directory traversal is normalized to this
    /// by [`normalize_directory_traverse_access`].
    ///
    /// [`normalize_directory_traverse_access`]: fn@normalize_directory_traverse_access
    Read,

    /// Write access.
    ///
    /// Includes truncation and creation semantics, so `creat(2)` classifies
    /// as write-equivalent even when the passed access flags are read-only.
    Write,

    /// Read and write access.
    ReadWrite,

    /// Execute access.
    Execute,

    /// All access levels.
    All,
}

impl_as_str_display!(FileAccess, ResourceKind, ResourceAccess);

impl FileAccess {
    /// Return the stable wire / policy-file name of this access level.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::ReadWrite => "read_write",
            Self::Execute => "execute",
            Self::All => "all",
        }
    }

    /// Whether this access level covers the requested access.
    #[must_use]
    pub fn covers(self, requested: Self) -> bool {
        match self {
            Self::All => true,
            Self::ReadWrite => matches!(requested, Self::Read | Self::Write | Self::ReadWrite),
            Self::Write => matches!(requested, Self::Write | Self::ReadWrite),
            _ => self == requested,
        }
    }

    /// Whether `self` covers every access level that `other` covers.
    ///
    /// Used by merge to decide whether a deny rule fully shadows an allow
    /// rule. `Write` does NOT supersede `ReadWrite` because `ReadWrite`
    /// covers `Read` while `Write` does not.
    #[must_use]
    pub const fn access_superset(self, other: Self) -> bool {
        matches!(
            (self, other),
            (Self::All, _)
                | (Self::ReadWrite, Self::Read | Self::Write | Self::ReadWrite)
                | (Self::Read, Self::Read)
                | (Self::Write, Self::Write)
                | (Self::Execute, Self::Execute)
        )
    }

    /// Smallest access that conservatively represents both observations.
    ///
    /// This is stricter than [`Self::union`]: combining an observed read with
    /// an observed `read_write` must stay `read_write`, not collapse to
    /// `write` through policy coverage semantics.
    #[must_use]
    pub fn combine_observed(self, other: Self) -> Self {
        match (self, other) {
            (a, b) if a == b => a,
            (Self::All, _) | (_, Self::All) => Self::All,
            (Self::ReadWrite, _)
            | (_, Self::ReadWrite)
            | (Self::Read, Self::Write)
            | (Self::Write, Self::Read) => Self::ReadWrite,
            _ => Self::All,
        }
    }

    /// Smallest policy access that covers both access levels.
    #[must_use]
    pub fn union(self, other: Self) -> Self {
        if self.covers(other) {
            self
        } else if other.covers(self) {
            other
        } else if matches!(
            (self, other),
            (Self::Read, Self::Write) | (Self::Write, Self::Read)
        ) {
            Self::ReadWrite
        } else {
            Self::All
        }
    }
}

/// Map directory `FAN_OPEN_EXEC_PERM` (traverse) to [`FileAccess::Read`].
///
/// Fanotify reports search permission as execute; recursive glob rules (e.g.
/// `./.git/**`, `./crates`) must still cover `ls` / `opendir`.
#[must_use]
pub fn normalize_directory_traverse_access(path: &Path, access: FileAccess) -> FileAccess {
    if access == FileAccess::Execute && std::fs::metadata(path).is_ok_and(|meta| meta.is_dir()) {
        FileAccess::Read
    } else {
        access
    }
}

/// Map `open(2)`/`openat(2)` flag bits to [`FileAccess`].
///
/// Uses `O_ACCMODE` per `fcntl(2)`, but creation/truncation still count as
/// write semantics even when the access mode bits alone say read-only.
/// `creat(2)` is therefore naturally classified as write-equivalent.
#[must_use]
pub fn open_flags_to_file_access(flags: i32) -> FileAccess {
    let access = match flags & libc::O_ACCMODE {
        libc::O_RDONLY => FileAccess::Read,
        libc::O_WRONLY => FileAccess::Write,
        _ => FileAccess::ReadWrite,
    };

    if flags & (libc::O_CREAT | libc::O_TRUNC) != 0 {
        access.combine_observed(FileAccess::Write)
    } else {
        access
    }
}

/// Identity of a filesystem rule: a path plus the access level it applies to.
///
/// Used as the hash key that deduplicates and aggregates [`FilesystemRule`]s
/// (e.g. merging an observed access with a matching rule).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FilesystemRuleKey {
    /// Path the rule applies to.
    pub path: PathBuf,

    /// Access level the rule grants or denies.
    pub access: FileAccess,
}

impl FilesystemRuleKey {
    /// Construct a new key from an explicit path and access level.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>, access: FileAccess) -> Self {
        Self {
            path: path.into(),
            access,
        }
    }

    /// Derive the key from a [`FilesystemRule`], trimming trailing slashes from
    /// its path so equivalent path spellings share one key.
    #[must_use]
    pub fn from_rule(rule: &FilesystemRule) -> Self {
        Self::new(
            rule.path.to_string_lossy().trim_end_matches('/'),
            rule.access,
        )
    }

    /// Whether a rule with this path and access matches the given path and
    /// access request, as [`FilesystemRule::matches`] does, without building
    /// a rule.
    #[must_use]
    pub fn matches(&self, path: &Path, access: FileAccess, project_root: Option<&Path>) -> bool {
        self.access.covers(access)
            && rule_path_matches(&self.path, path, project_root, RequestAlias::Entry)
    }
}

/// Compiled path matching strategy: literal prefix or glob pattern.
enum CompiledPath {
    /// Literal path used for exact/descendant prefix matching.
    Prefix(PathBuf),

    /// Compiled glob matcher.
    Glob(Arc<GlobMatcher>),
}

fn expand_match_path<'a>(
    path: &'a Path,
    project_root: Option<&Path>,
    canonicalize: bool,
) -> Cow<'a, Path> {
    if canonicalize {
        return expanded_policy_path(path, None, project_root);
    }

    project_root
        .and_then(|root| project_expansion(path, root))
        .map_or(Cow::Borrowed(path), Cow::Owned)
}

impl CompiledPath {
    /// Compile a policy path into a matcher.
    ///
    /// Paths containing glob syntax become a `Glob`; otherwise they are
    /// treated as literal `Prefix` paths.
    fn compile(path: &Path, project_root: Option<&Path>) -> Result<Self, globset::Error> {
        Self::compile_with_aliases(path, project_root, true)
    }

    fn compile_raw(path: &Path, project_root: Option<&Path>) -> Result<Self, globset::Error> {
        Self::compile_with_aliases(path, project_root, false)
    }

    fn compile_with_aliases(
        path: &Path,
        project_root: Option<&Path>,
        canonicalize: bool,
    ) -> Result<Self, globset::Error> {
        let expanded = expand_match_path(path, project_root, canonicalize);
        let expanded_str = expanded.to_string_lossy();

        if contains_glob_syntax(&expanded_str) {
            let glob = compile_glob(&expanded_str)?;
            Ok(Self::Glob(glob))
        } else {
            Ok(Self::Prefix(normalize_rule_path(&expanded).into_owned()))
        }
    }
}

/// Return whether a path contains glob syntax supported by policy matching.
#[must_use]
pub fn contains_glob_syntax(value: &str) -> bool {
    value.contains(['*', '?', '[', '{', '\\'])
}

fn prefix_matches(rule_path: &Path, requested: &Path, require_directory_boundary: bool) -> bool {
    if rule_path == Path::new("/") {
        return requested.starts_with("/");
    }

    if rule_path == requested {
        return true;
    }

    let Ok(rest) = requested.strip_prefix(rule_path) else {
        return false;
    };

    !require_directory_boundary || rest.starts_with("/")
}

fn compiled_matches(
    compiled: &CompiledPath,
    requested: &Path,
    require_directory_boundary: bool,
) -> bool {
    match compiled {
        CompiledPath::Prefix(rule_path) => {
            prefix_matches(rule_path, requested, require_directory_boundary)
        }

        CompiledPath::Glob(matcher) => matcher.is_match(requested),
    }
}

/// How long a rule path's compiled forms, including its resolved symlink
/// aliases, are reused before the rule path is resolved again.
const RULE_PATH_CACHE_TTL: Duration = Duration::from_secs(2);

/// Distinct rule paths cached before the cache is cleared.
const RULE_PATH_CACHE_CAP: usize = 16_384;

/// A rule path compiled as written and through its symlink aliases, for one
/// project root.
struct CompiledRulePath {
    project_root: Option<PathBuf>,
    compiled: Instant,
    raw: Option<CompiledPath>,
    alias: Option<CompiledPath>,
}

/// Compilations per rule path, one for each project root the path was
/// compiled against. Keyed by the rule path alone so a lookup borrows it.
static RULE_PATH_CACHE: LazyLock<Mutex<HashMap<PathBuf, Vec<Arc<CompiledRulePath>>>>> =
    LazyLock::new(Mutex::default);

/// Compile `rule_path` both ways, reusing a compilation younger than
/// [`RULE_PATH_CACHE_TTL`]. Resolving every rule's aliases on every request
/// dominated policy evaluation; a stale alias keeps the target the rule had
/// when it was resolved.
fn compiled_rule_path(rule_path: &Path, project_root: Option<&Path>) -> Arc<CompiledRulePath> {
    if let Ok(cache) = RULE_PATH_CACHE.lock()
        && let Some(cached) = cache.get(rule_path).and_then(|forms| {
            forms.iter().find(|form| {
                form.project_root.as_deref() == project_root
                    && form.compiled.elapsed() < RULE_PATH_CACHE_TTL
            })
        })
    {
        return Arc::clone(cached);
    }

    let compiled = Arc::new(CompiledRulePath {
        project_root: project_root.map(Path::to_path_buf),
        compiled: Instant::now(),
        raw: CompiledPath::compile_raw(rule_path, project_root).ok(),
        alias: CompiledPath::compile(rule_path, project_root).ok(),
    });
    if let Ok(mut cache) = RULE_PATH_CACHE.lock() {
        if cache.len() >= RULE_PATH_CACHE_CAP {
            cache.clear();
        }

        let forms = cache.entry(rule_path.to_path_buf()).or_default();

        // Replaces this project root's form and drops any that expired.
        forms.retain(|form| {
            form.project_root.as_deref() != project_root
                && form.compiled.elapsed() < RULE_PATH_CACHE_TTL
        });
        forms.push(Arc::clone(&compiled));
    }
    compiled
}

/// How a request path is resolved when no rule form matches it as written.
#[derive(Clone, Copy)]
enum RequestAlias {
    /// A filesystem request names the directory entry an operation acts on:
    /// see [`entry_path`].
    Entry,
    /// A resource is reached through its final symlink too.
    Target,
}

/// `path` with every symlink of its parent directory resolved and its final
/// name kept, so a final symlink is never followed. A path that is not plain
/// (relative, or with `..`) is resolved whole.
fn entry_path<'a>(path: &'a Path, project_root: Option<&Path>) -> Cow<'a, Path> {
    let project_expanded = project_root.and_then(|root| project_expansion(path, root));
    let expanded = project_expanded.as_deref().unwrap_or(path);

    let Some(PlainPath { parent, name }) = PlainPath::split(expanded) else {
        return expanded_policy_path(path, None, project_root);
    };

    let resolved = with_canonical(parent, |canonical| {
        canonical
            .filter(|canonical| canonical.as_os_str() != parent.as_os_str())
            .map(|canonical| canonical.join(name))
    });

    match resolved {
        Some(entry) => Cow::Owned(entry),
        None => project_expanded.map_or(Cow::Borrowed(path), Cow::Owned),
    }
}

/// Whether `rule_path` matches `requested` as written, through the rule's
/// symlink aliases, or through the request's.
///
/// Rule aliases are those of [`compiled_rule_path`]; the request is resolved
/// live as `alias` says, and only when both rule forms missed it as written. A
/// malformed glob saved as a rule (user-typed, free-form) cannot match.
fn rule_path_matches_normalized(
    rule_path: &Path,
    requested: &Path,
    normalized: &Path,
    project_root: Option<&Path>,
    alias: RequestAlias,
) -> bool {
    let hits = |compiled: &Option<CompiledPath>, path: &Path| {
        compiled
            .as_ref()
            .is_some_and(|compiled| compiled_matches(compiled, path, false))
    };

    let rule = compiled_rule_path(rule_path, project_root);

    if hits(&rule.raw, normalized) || hits(&rule.alias, normalized) {
        return true;
    }

    // Symlink alias fallback: e.g. /var/run → /run. Falls back to the raw
    // path if canonicalization fails (socket deleted between checks).
    let resolved = match alias {
        RequestAlias::Entry => entry_path(requested, project_root),
        RequestAlias::Target => expanded_policy_path(requested, None, project_root),
    };

    if &*resolved == requested {
        return false;
    }

    let resolved = normalize_rule_path(&resolved);
    hits(&rule.raw, &resolved) || hits(&rule.alias, &resolved)
}

fn rule_path_matches(
    rule_path: &Path,
    requested: &Path,
    project_root: Option<&Path>,
    alias: RequestAlias,
) -> bool {
    let normalized = normalize_rule_path(requested);
    rule_path_matches_normalized(rule_path, requested, &normalized, project_root, alias)
}

/// One allow or deny rule for a filesystem path.
///
/// `path` may be absolute (`/foo`), home-relative (`~/foo`),
/// project-relative (`./foo`), or a glob pattern. The rule matches
/// when its path matches the requested path and its `access` covers the
/// requested access.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemRule {
    /// Path the rule applies to.
    ///
    /// May contain glob syntax; see [`contains_glob_syntax`].
    pub path: PathBuf,

    /// Access level the rule grants or denies.
    pub access: FileAccess,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional human-readable annotation attached to the rule.
    pub comment: Option<Arc<str>>,
}

impl FilesystemRule {
    /// Construct a new rule from a path, access level, and comment.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>, access: FileAccess, comment: impl Into<Arc<str>>) -> Self {
        Self {
            path: path.into(),
            access,
            comment: Some(comment.into()),
        }
    }

    /// A rule for exactly the entry `path`, nothing below it. `path` is
    /// matched literally.
    #[must_use]
    pub fn exact_entry(path: &str, access: FileAccess, comment: impl Into<Arc<str>>) -> Self {
        // The empty alternation makes the path a glob, which matches whole
        // paths only; the backslash is the one metacharacter `escape` keeps.
        let literal = globset::escape(&path.replace('\\', r"\\"));
        Self::new(format!("{literal}{{,}}"), access, comment)
    }

    /// Whether this rule's path matches the requested path (exact, descendant,
    /// or glob).
    ///
    /// A rule whose `self.path` is a malformed glob pattern (e.g. an unclosed
    /// `[`) is treated as non-matching rather than panicking. Such rules
    /// can arise when a user types a free-form path into the approval text
    /// field.
    #[must_use]
    pub fn path_matches(&self, requested: &Path, project_root: Option<&Path>) -> bool {
        rule_path_matches(&self.path, requested, project_root, RequestAlias::Entry)
    }

    /// Whether this rule matches the given path and access request.
    #[must_use]
    pub fn matches(&self, path: &Path, access: FileAccess, project_root: Option<&Path>) -> bool {
        self.access.covers(access) && self.path_matches(path, project_root)
    }
}

fn normalize_rule_path(path: &Path) -> Cow<'_, Path> {
    fn trimmed(s: &str) -> &str {
        let trimmed = s.trim_end_matches('/');

        if trimmed.is_empty() { "/" } else { trimmed }
    }

    match path.to_string_lossy() {
        Cow::Borrowed(s) => Cow::Borrowed(Path::new(trimmed(s))),
        Cow::Owned(s) => Cow::Owned(PathBuf::from(trimmed(&s))),
    }
}

/// [`normalize_rule_path`], keeping an owned path that is already normalized.
fn normalize_rule_path_cow(path: Cow<'_, Path>) -> Cow<'_, Path> {
    match path {
        Cow::Borrowed(path) => normalize_rule_path(path),
        Cow::Owned(path) => {
            let normalized = normalize_rule_path(&path);

            if normalized.as_os_str() == path.as_os_str() {
                Cow::Owned(path)
            } else {
                Cow::Owned(normalized.into_owned())
            }
        }
    }
}

/// Convert an absolute path under `home` to the `~/...` shorthand.
/// Paths outside `home` are returned unchanged.  `home` itself maps to `~`.
#[must_use]
pub fn contract_home_path(path: &Path, home: Option<&Path>) -> PathBuf {
    home_contraction(path, home).unwrap_or_else(|| path.to_path_buf())
}

/// [`contract_home_path`], or `None` when `path` stays as it is.
pub(crate) fn home_contraction(path: &Path, home: Option<&Path>) -> Option<PathBuf> {
    let home = home?;
    let s = path.to_string_lossy();
    let trimmed = s.trim_end_matches('/');
    let home_str = home.to_string_lossy();
    let home_trimmed = home_str.trim_end_matches('/');

    if trimmed.is_empty() || home_trimmed.is_empty() {
        return None;
    }

    if trimmed == home_trimmed {
        return Some(PathBuf::from("~"));
    }

    let stripped = trimmed.strip_prefix(home_trimmed)?.strip_prefix('/')?;
    Some(PathBuf::from(format!("~/{stripped}")))
}

/// Convert an absolute path under `project_root` to the `./...` shorthand.
/// Paths outside `project_root` are returned unchanged.
#[must_use]
pub fn contract_project_path(path: &Path, project_root: Option<&Path>) -> PathBuf {
    let Some(project_root) = project_root.filter(|root| !root.as_os_str().is_empty()) else {
        return path.to_path_buf();
    };

    let canonical_path = path.canonicalize().map_or(Cow::Borrowed(path), Cow::Owned);

    let canonical_root = project_root
        .canonicalize()
        .map_or(Cow::Borrowed(project_root), Cow::Owned);

    let Ok(relative) = canonical_path.strip_prefix(&canonical_root) else {
        return path.to_path_buf();
    };

    if relative.as_os_str().is_empty() {
        return PathBuf::from(".");
    }

    PathBuf::from(".").join(relative)
}

/// Expand a `~/...` path to an absolute path under `home`.  Paths that do not
/// start with `~/` are returned unchanged.  When `home` is `None`, `~/` paths
/// are kept as-is (matching will then fail closed).
#[must_use]
pub fn expand_home_path(path: &Path, home: Option<&Path>) -> PathBuf {
    home_expansion(path, home).unwrap_or_else(|| path.to_path_buf())
}

fn expand_shorthand(path: &Path, base_path: &Path, bare: &str, prefix: &str) -> Option<PathBuf> {
    let s = path.to_string_lossy();
    let base = base_path.to_string_lossy();
    let base = base.trim_end_matches('/');

    if s == bare {
        return Some(PathBuf::from(base));
    }

    let rest = s.strip_prefix(prefix)?;
    Some(PathBuf::from(format!("{base}/{rest}")))
}

/// [`expand_home_path`], or `None` when `path` stays as it is.
fn home_expansion(path: &Path, home: Option<&Path>) -> Option<PathBuf> {
    let home = home?;
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix("~/")
        && rest.split('/').any(|part| part == "..")
    {
        return None;
    }

    let expanded = expand_shorthand(path, home, "~", "~/")?;
    if s == "~" {
        return Some(expanded);
    }

    if let Some(home_canon) = canonicalize_live(home) {
        return match canonicalize_live(&expanded) {
            Some(canonical) if canonical.starts_with(&home_canon) => Some(canonical),
            Some(_) => None,
            None => Some(expanded),
        };
    }

    Some(expanded)
}

/// Expand a `./...` path to an absolute path under `project_root`.
///
/// Returns `None` when `path` does not start with `./` and is not `.`, so it
/// stays as it is (matching will then fail closed without a project root).
fn project_expansion(path: &Path, project_root: &Path) -> Option<PathBuf> {
    expand_shorthand(path, project_root, ".", "./")
}

/// Apply home (`~/`), project-relative (`./`), then symlink canonicalization
/// in order.
///
/// Symlinks are resolved so that a rule stored as `/run/nscd/socket`
/// matches a request for `/var/run/nscd/socket`. Falls back to the expanded
/// path if canonicalization fails (e.g. the file does not exist yet).
#[must_use]
pub fn expand_policy_path(
    path: &Path,
    home: Option<&Path>,
    project_root: Option<&Path>,
) -> PathBuf {
    expanded_policy_path(path, home, project_root).into_owned()
}

/// [`expand_policy_path`], borrowing `path` when the result is spelled the
/// same.
#[must_use]
pub fn expanded_policy_path<'a>(
    path: &'a Path,
    home: Option<&Path>,
    project_root: Option<&Path>,
) -> Cow<'a, Path> {
    let home_expanded = home_expansion(path, home);
    let after_home = home_expanded.as_deref().unwrap_or(path);
    let project_expanded = project_root.and_then(|root| project_expansion(after_home, root));
    let expanded = project_expanded.as_deref().unwrap_or(after_home);
    let s = expanded.to_string_lossy();

    // Only canonicalize absolute literal paths. Glob patterns are left as-is
    // since canonicalize would fail on them.
    if s.starts_with('/') && !contains_glob_syntax(&s) {
        let canonical = with_canonical(expanded, |canonical| {
            canonical.map(|canonical| {
                if canonical.as_os_str() == path.as_os_str() {
                    Cow::Borrowed(path)
                } else {
                    Cow::Owned(canonical.into_owned())
                }
            })
        });

        if let Some(canonical) = canonical {
            return canonical;
        }
    }

    project_expanded
        .or(home_expanded)
        .map_or(Cow::Borrowed(path), Cow::Owned)
}

struct CanonicalMemo {
    active: bool,
    entries: HashMap<PathBuf, Option<PathBuf>>,
}

thread_local! {
    static CANONICAL_MEMO: RefCell<CanonicalMemo> = RefCell::new(CanonicalMemo {
        active: false,
        entries: HashMap::new(),
    });
}

/// Run `f` with symlink resolution in policy path expansion and matching
/// memoized per path prefix.
///
/// Evaluating one request resolves hundreds of rule paths that share most of
/// their components; resolving each prefix once turns thousands of
/// `readlink` calls into one `lstat` per distinct path. Results live only
/// for the duration of `f`, so aliases stay as live as one policy
/// evaluation. Nested calls share the outermost memo.
pub fn with_canonical_memo<T>(f: impl FnOnce() -> T) -> T {
    /// Guard for one `with_canonical_memo` call. Only the call that installed
    /// the memo owns it and clears it on exit, including on unwind.
    enum Scope {
        Owner,
        Nested,
    }

    impl Drop for Scope {
        fn drop(&mut self) {
            if matches!(self, Self::Owner) {
                CANONICAL_MEMO.with(|memo| {
                    let mut memo = memo.borrow_mut();
                    memo.active = false;
                    memo.entries.clear();
                    if memo.entries.capacity() > 256 {
                        memo.entries.shrink_to(256);
                    }
                });
            }
        }
    }

    let _scope = CANONICAL_MEMO.with(|memo| {
        let mut memo = memo.borrow_mut();

        if memo.active {
            return Scope::Nested;
        }

        memo.active = true;
        memo.entries.clear();
        Scope::Owner
    });

    f()
}

/// [`std::fs::canonicalize`], memoized inside [`with_canonical_memo`].
fn canonicalize_live(path: &Path) -> Option<PathBuf> {
    with_canonical(path, |canonical| canonical.map(Cow::into_owned))
}

/// Hand `read` the result of [`canonicalize_live`] without copying it out of
/// the memo. `read` must not resolve another path.
fn with_canonical<R>(path: &Path, read: impl FnOnce(Option<Cow<'_, Path>>) -> R) -> R {
    CANONICAL_MEMO.with(|memo| {
        let mut memo = memo.borrow_mut();
        if memo.active {
            read(memoized_canonicalize(&mut memo.entries, path).map(Cow::Borrowed))
        } else {
            read(match agent_sandbox_sysutil::is_canonical_path(path) {
                Ok(true) => Some(Cow::Borrowed(path)),
                Err(error)
                    if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) =>
                {
                    None
                }
                Ok(false) | Err(_) => std::fs::canonicalize(path).ok().map(Cow::Owned),
            })
        }
    })
}

/// An absolute path without `..` components split into its parent directory
/// and final name.
struct PlainPath<'a> {
    parent: &'a Path,
    name: &'a std::ffi::OsStr,
}

impl<'a> PlainPath<'a> {
    fn split(path: &'a Path) -> Option<Self> {
        let plain = path.is_absolute()
            && path
                .components()
                .all(|c| matches!(c, Component::RootDir | Component::Normal(_)));

        if !plain {
            return None;
        }

        Some(Self {
            parent: path.parent()?,
            name: path.file_name()?,
        })
    }
}

fn memoized_canonicalize<'m>(
    memo: &'m mut HashMap<PathBuf, Option<PathBuf>>,
    path: &Path,
) -> Option<&'m Path> {
    // Looked up again after a hit: the borrow checker cannot return the first
    // lookup and still insert on a miss.
    if !memo.contains_key(path) {
        // A plain path resolves as its resolved parent plus one `lstat`;
        // anything else takes the full walk.
        let resolved = match PlainPath::split(path) {
            Some(PlainPath { parent, name }) => memoized_canonicalize(memo, parent)
                .map(|parent| parent.join(name))
                .and_then(|joined| {
                    if std::fs::symlink_metadata(&joined)
                        .ok()?
                        .file_type()
                        .is_symlink()
                    {
                        std::fs::canonicalize(&joined).ok()
                    } else {
                        Some(joined)
                    }
                }),

            None => std::fs::canonicalize(path).ok(),
        };

        memo.insert(path.to_path_buf(), resolved);
    }

    memo.get(path)?.as_deref()
}

/// Build the ordered list of filesystem paths to present as approval targets.
///
/// Returns the exact path first, then parent directories walking upward.
/// For paths under `home`, stops after including the home directory itself.
/// For non-home paths, stops after including `/`.
/// No duplicates are returned.
#[must_use]
pub fn filesystem_approval_paths(path: &Path, home: Option<&Path>) -> Vec<PathBuf> {
    let path_str = path.to_string_lossy();
    let norm = path_str.trim_end_matches('/');

    if norm.is_empty() {
        return vec![PathBuf::from("/")];
    }

    let home_str = home.map(Path::to_string_lossy);
    let home_trimmed = home_str.as_deref().map(|h| h.trim_end_matches('/'));
    let mut result = Vec::new();

    for ancestor in Path::new(norm).ancestors() {
        if ancestor.as_os_str().is_empty() {
            break;
        }

        result.push(ancestor.to_path_buf());

        if home_trimmed.is_some_and(|home| ancestor.to_str() == Some(home)) {
            break;
        }
    }

    result
}

/// Ordered lists of allow and deny rules for a policy section.
///
/// When a request matches, deny rules take precedence over allow rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, bound(deserialize = "T: Deserialize<'de>"))]
pub struct RuleSection<T> {
    #[serde(default = "Vec::new")]
    /// Allow rules.
    pub allow: Vec<T>,

    #[serde(default = "Vec::new")]
    /// Deny rules.
    pub deny: Vec<T>,
}

impl<T> Default for RuleSection<T> {
    fn default() -> Self {
        Self {
            allow: Vec::new(),
            deny: Vec::new(),
        }
    }
}

impl<T> RuleSection<T> {
    /// Total number of allow and deny rules in this section.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.allow.len() + self.deny.len()
    }

    /// Whether both allow and deny lists are empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.allow.is_empty() && self.deny.is_empty()
    }

    /// Iterate over all allow and deny rules in this section.
    pub fn iter_all(&self) -> impl Iterator<Item = &T> {
        self.allow.iter().chain(&self.deny)
    }

    /// Mutably iterate over all allow and deny rules in this section.
    pub fn iter_all_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.allow.iter_mut().chain(&mut self.deny)
    }

    /// Sort both allow and deny lists using `key`, computed once per rule.
    pub fn sort_by_key<K: Ord>(&mut self, mut key: impl FnMut(&T) -> K) {
        self.allow.sort_by_cached_key(&mut key);
        self.deny.sort_by_cached_key(key);
    }

    /// Sort and deduplicate both allow and deny lists using `key`.
    pub fn sort_dedup_by_key<K: Ord>(&mut self, key: impl FnMut(&T) -> K)
    where
        T: PartialEq,
    {
        self.sort_by_key(key);
        self.allow.dedup();
        self.deny.dedup();
    }

    /// Append rules from `other` that are not already present.
    pub fn extend_unique(&mut self, other: &Self)
    where
        T: Clone + PartialEq,
    {
        crate::internal::extend_unique(&mut self.allow, &other.allow);
        crate::internal::extend_unique(&mut self.deny, &other.deny);
    }
}

/// The `filesystem` policy section: ordered lists of allow and deny
/// [`FilesystemRule`]s.
pub type FilesystemSection = RuleSection<FilesystemRule>;

/// Kind of capability-granting resource gated by the seccomp broker.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    #[default]
    /// A Unix-domain socket accessed by `connect(2)` / `sendto(2)`.
    UnixSocket,

    /// A device node opened by the broker.
    Device,
}

impl ResourceKind {
    /// Return the stable wire / policy-file name of this resource kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnixSocket => "unix_socket",
            Self::Device => "device",
        }
    }
}

/// Access mode for a Unix-domain socket resource.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SocketAccess {
    #[default]
    /// `connect(2)` to the socket.
    Connect,

    /// `sendto(2)`/`sendmsg(2)` on the socket.
    Send,

    /// Both connecting and sending.
    All,
}

/// Access mode for a broker-opened device resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeviceAccess {
    /// Open the device read-only.
    Read,

    /// Open the device write-only.
    Write,

    /// Open the device read-write.
    ReadWrite,
}

/// Access mode for a capability-granting resource.
///
/// Serialization remains flat for policy files and RPC compatibility:
/// `connect`, `send`, `all`, `open_read`, `open_write`, and `open_read_write`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResourceAccess {
    /// Access to a Unix-domain socket resource.
    Socket(SocketAccess),

    /// Access to a device node opened by the broker.
    Device(DeviceAccess),
}

impl Default for ResourceAccess {
    fn default() -> Self {
        Self::Socket(SocketAccess::Connect)
    }
}

impl ResourceAccess {
    /// Return the flat wire / policy-file name of this access.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Socket(SocketAccess::Connect) => "connect",
            Self::Socket(SocketAccess::Send) => "send",
            Self::Socket(SocketAccess::All) => "all",
            Self::Device(DeviceAccess::Read) => "open_read",
            Self::Device(DeviceAccess::Write) => "open_write",
            Self::Device(DeviceAccess::ReadWrite) => "open_read_write",
        }
    }

    /// Return the [`ResourceKind`] this access applies to.
    #[must_use]
    pub const fn kind(self) -> ResourceKind {
        match self {
            Self::Socket(_) => ResourceKind::UnixSocket,
            Self::Device(_) => ResourceKind::Device,
        }
    }

    /// Whether this access level covers the requested access.
    #[must_use]
    pub const fn covers(self, requested: Self) -> bool {
        matches!(
            (self, requested),
            (Self::Socket(SocketAccess::All), Self::Socket(_))
                | (
                    Self::Socket(SocketAccess::Connect),
                    Self::Socket(SocketAccess::Connect)
                )
                | (
                    Self::Socket(SocketAccess::Send),
                    Self::Socket(SocketAccess::Send)
                )
                | (Self::Device(DeviceAccess::ReadWrite), Self::Device(_))
                | (
                    Self::Device(DeviceAccess::Read),
                    Self::Device(DeviceAccess::Read)
                )
                | (
                    Self::Device(DeviceAccess::Write),
                    Self::Device(DeviceAccess::Write)
                )
        )
    }

    /// Smallest policy access that covers both access levels, or `None` if
    /// the two accesses are incompatible.
    #[must_use]
    pub const fn union(self, other: Self) -> Option<Self> {
        if self.covers(other) {
            Some(self)
        } else if other.covers(self) {
            Some(other)
        } else {
            match (self, other) {
                (Self::Socket(SocketAccess::Connect), Self::Socket(SocketAccess::Send))
                | (Self::Socket(SocketAccess::Send), Self::Socket(SocketAccess::Connect)) => {
                    Some(Self::Socket(SocketAccess::All))
                }

                (Self::Device(DeviceAccess::Read), Self::Device(DeviceAccess::Write))
                | (Self::Device(DeviceAccess::Write), Self::Device(DeviceAccess::Read)) => {
                    Some(Self::Device(DeviceAccess::ReadWrite))
                }

                _ => None,
            }
        }
    }
}

impl_str_serde!(
    ResourceAccess,
    ser = |access: &ResourceAccess| access.as_str(),
    de = |value: &str| match value {
        "connect" => Ok(ResourceAccess::Socket(SocketAccess::Connect)),
        "send" => Ok(ResourceAccess::Socket(SocketAccess::Send)),
        "all" => Ok(ResourceAccess::Socket(SocketAccess::All)),
        "open_read" => Ok(ResourceAccess::Device(DeviceAccess::Read)),
        "open_write" => Ok(ResourceAccess::Device(DeviceAccess::Write)),
        "open_read_write" => Ok(ResourceAccess::Device(DeviceAccess::ReadWrite)),
        _ => Err(format!("invalid resource access {value:?}")),
    }
);

/// Identity of a resource rule: the resource kind, path, and access level.
///
/// Acts as the hash key that deduplicates and aggregates [`ResourceRule`]s.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ResourceRuleKey {
    /// Kind of resource the rule applies to.
    pub kind: ResourceKind,

    /// Path of the resource the rule applies to.
    pub path: PathBuf,

    /// Access level the rule grants or denies.
    pub access: ResourceAccess,
}

impl ResourceRuleKey {
    /// Construct a new key from an explicit kind, path, and access level.
    #[must_use]
    pub fn new(kind: ResourceKind, path: impl Into<PathBuf>, access: ResourceAccess) -> Self {
        Self {
            kind,
            path: path.into(),
            access,
        }
    }

    /// Derive the key from a [`ResourceRule`], trimming trailing slashes from
    /// its path so equivalent path spellings share one key.
    #[must_use]
    pub fn from_rule(rule: &ResourceRule) -> Self {
        Self::new(
            rule.kind,
            rule.path.to_string_lossy().trim_end_matches('/'),
            rule.access,
        )
    }

    /// Whether a rule with this kind, path, and access matches the given
    /// kind, path, and access request, as [`ResourceRule::matches`] does,
    /// without building a rule.
    #[must_use]
    pub fn matches(
        &self,
        kind: ResourceKind,
        path: &Path,
        access: ResourceAccess,
        project_root: Option<&Path>,
    ) -> bool {
        self.kind == kind
            && self.access.kind() == self.kind
            && rule_path_matches(&self.path, path, project_root, RequestAlias::Target)
            && self.access.covers(access)
    }
}

/// One allow or deny rule for a capability-granting resource.
///
/// `path` may be absolute, home-relative (`~/foo`), project-relative
/// (`./foo`), or a glob pattern. The rule matches when the resource kind and
/// path match and `access` covers the requested access.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResourceRule {
    /// Kind of resource the rule applies to.
    pub kind: ResourceKind,

    /// Path of the resource the rule applies to.
    ///
    /// May contain glob syntax; see [`contains_glob_syntax`].
    pub path: PathBuf,

    /// Access level the rule grants or denies.
    pub access: ResourceAccess,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional human-readable annotation attached to the rule.
    pub comment: Option<Arc<str>>,
}

impl ResourceRule {
    /// Construct a new rule from a kind, path, access level, and comment.
    #[must_use]
    pub fn new(
        kind: ResourceKind,
        path: impl Into<PathBuf>,
        access: ResourceAccess,
        comment: impl Into<Arc<str>>,
    ) -> Self {
        Self {
            kind,
            path: path.into(),
            access,
            comment: Some(comment.into()),
        }
    }

    /// Whether this rule's path matches the requested path (exact, descendant,
    /// or glob).
    ///
    /// A rule whose `self.path` is a malformed glob pattern (e.g. an unclosed
    /// `[`) is treated as non-matching rather than panicking. Such rules
    /// can arise when a user types a free-form path into the approval text
    /// field.
    #[must_use]
    pub fn path_matches(&self, requested: &Path, project_root: Option<&Path>) -> bool {
        rule_path_matches(&self.path, requested, project_root, RequestAlias::Target)
    }

    /// Whether this rule matches the given kind, path, and access request.
    #[must_use]
    pub fn matches(
        &self,
        kind: ResourceKind,
        path: &Path,
        access: ResourceAccess,
        project_root: Option<&Path>,
    ) -> bool {
        self.kind == kind
            && self.access.kind() == self.kind
            && self.path_matches(path, project_root)
            && self.access.covers(access)
    }
}

/// The `resources` policy section: ordered lists of allow and deny
/// [`ResourceRule`]s that gate Unix-domain-socket and device resources.
pub type ResourceSection = RuleSection<ResourceRule>;

/// D-Bus bus selected by a relay target.
#[derive(
    Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[serde(rename_all = "snake_case")]
pub enum DbusBus {
    #[default]
    /// The per-user session bus.
    Session,

    /// The machine-wide system bus.
    System,
}

/// D-Bus message kind visible to the policy relay.
#[derive(
    Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[serde(rename_all = "snake_case")]
pub enum DbusMessageKind {
    #[default]
    /// A method call from one peer to another.
    MethodCall,

    /// The reply to a method call.
    MethodReturn,

    /// An error reply to a method call.
    Error,

    /// A broadcast signal emitted by a peer.
    Signal,
}

/// Opaque metadata for one file descriptor carried by a D-Bus message.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DbusFdMetadata {
    #[serde(default)]
    /// Kind of file descriptor (e.g. an fd name) attached to the message.
    pub kind: String,

    #[serde(default)]
    /// Whether the descriptor grants read-only access.
    pub read_only: bool,
}

/// Structured identity of a D-Bus message.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DbusTarget {
    /// Bus the message traverses.
    pub bus: DbusBus,

    /// Destination service name of the message.
    pub destination: String,

    /// Object path addressed by the message.
    pub object_path: String,

    /// Interface the message targets.
    pub interface: String,

    /// Method or signal name of the message.
    pub member: String,

    /// Kind of D-Bus message.
    pub message_kind: DbusMessageKind,

    /// D-Bus signature (type encoding) of the message body.
    pub signature: String,

    #[serde(default)]
    /// Metadata for any file descriptors carried by the message.
    pub fd_metadata: Vec<DbusFdMetadata>,

    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    /// As a rule pattern: match any fd metadata, ignoring `fd_metadata`.
    pub any_fd_metadata: bool,

    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    /// Arguments of the message that name what it acts on, such as a bus
    /// name or a property; never payload. As a rule pattern: one glob per
    /// argument, or none to match any arguments.
    pub arguments: Vec<String>,
}

impl DbusTarget {
    /// Construct a target for a message on the session bus.
    #[must_use]
    pub fn session(
        destination: impl Into<String>,
        object_path: impl Into<String>,
        interface: impl Into<String>,
        member: impl Into<String>,
        message_kind: DbusMessageKind,
        signature: impl Into<String>,
        fd_metadata: Vec<DbusFdMetadata>,
    ) -> Self {
        Self {
            bus: DbusBus::Session,
            destination: destination.into(),
            object_path: object_path.into(),
            interface: interface.into(),
            member: member.into(),
            message_kind,
            signature: signature.into(),
            fd_metadata,
            any_fd_metadata: false,
            arguments: Vec::new(),
        }
    }

    /// Whether this target, read as a rule pattern, matches the message
    /// target `request`.
    ///
    /// The bus and message kind must match exactly; fd metadata must match
    /// exactly unless the pattern sets `any_fd_metadata`. The other string
    /// fields match as globset patterns. A pattern that names arguments
    /// matches them one to one; a pattern that names none matches any.
    #[must_use]
    pub fn matches_request(&self, request: &Self) -> bool {
        if self.bus != request.bus
            || self.message_kind != request.message_kind
            || (!self.any_fd_metadata && self.fd_metadata != request.fd_metadata)
        {
            return false;
        }

        self.matches_strings(
            &request.destination,
            &request.object_path,
            &request.interface,
            &request.member,
            &request.signature,
            request.arguments.len(),
            request.arguments.iter().map(String::as_str),
        )
    }

    /// Whether this target, read as a rule pattern, matches the borrowed wire
    /// message target `request` without allocating.
    #[must_use]
    pub fn matches_wire(&self, request: &crate::rpc::WireDbusTarget<'_>) -> bool {
        let fd_ok = self.any_fd_metadata
            || (self.fd_metadata.len() == request.fd_metadata.len()
                && self
                    .fd_metadata
                    .iter()
                    .zip(&request.fd_metadata)
                    .all(|(a, b)| a.kind == b.kind.as_ref() && a.read_only == b.read_only));
        if self.bus != request.bus || self.message_kind != request.message_kind || !fd_ok {
            return false;
        }

        self.matches_strings(
            request.destination.as_ref(),
            request.object_path.as_ref(),
            request.interface.as_ref(),
            request.member.as_ref(),
            request.signature.as_ref(),
            request.arguments.len(),
            request.arguments.iter(),
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "shared matcher avoids converting WireDbusTarget into DbusTarget"
    )]
    fn matches_strings<'a>(
        &self,
        destination: &str,
        object_path: &str,
        interface: &str,
        member: &str,
        signature: &str,
        arg_len: usize,
        arguments: impl Iterator<Item = &'a str>,
    ) -> bool {
        glob_matches(&self.destination, destination)
            && glob_matches(&self.object_path, object_path)
            && glob_matches(&self.interface, interface)
            && glob_matches(&self.member, member)
            // D-Bus signatures use braces that globset treats as alternation syntax.
            && (self.signature == signature || glob_matches(&self.signature, signature))
            && (self.arguments.is_empty()
                || (self.arguments.len() == arg_len
                    && self
                        .arguments
                        .iter()
                        .zip(arguments)
                        .all(|(pattern, argument)| glob_matches(pattern, argument))))
    }
}

/// Declarative D-Bus rule. Target string fields accept globset syntax.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DbusRule {
    /// The message target this rule matches.
    pub target: DbusTarget,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional human-readable annotation attached to the rule.
    pub comment: Option<Arc<str>>,
}

impl DbusRule {
    /// Construct a new rule from a target and comment.
    #[must_use]
    pub fn new(target: DbusTarget, comment: impl Into<Arc<str>>) -> Self {
        Self {
            target,
            comment: Some(comment.into()),
        }
    }

    /// Whether this rule matches the given message target; see
    /// [`DbusTarget::matches_request`].
    #[must_use]
    pub fn matches(&self, target: &DbusTarget) -> bool {
        self.target.matches_request(target)
    }

    /// Whether this rule matches the given borrowed wire target; see
    /// [`DbusTarget::matches_wire`].
    #[must_use]
    pub fn matches_wire(&self, target: &crate::rpc::WireDbusTarget<'_>) -> bool {
        self.target.matches_wire(target)
    }
}

/// The `dbus` policy section: ordered lists of allow and deny [`DbusRule`]s
/// that gate messages relayed over D-Bus.
pub type DbusSection = RuleSection<DbusRule>;

/// The complete on-disk policy document, organized into per-resource sections.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// The broker could not establish custody. Never persist this runtime
    /// condition.
    #[serde(skip)]
    pub custody_failed: bool,
    /// OpenSSH SHA256 fingerprints of custody keys that must never be
    /// authorized for sandbox use. Never persisted.
    #[serde(skip)]
    pub custody_keys: std::collections::BTreeSet<String>,
    /// SSH destinations, grouped by space-separated aliases.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub remote_hosts: crate::remote::RemoteHosts,

    /// Uses of non-custody keys through the SSH agent filter.
    #[serde(default, skip_serializing_if = "crate::remote::KeyRules::is_empty")]
    pub ssh_keys: crate::remote::KeyRules,

    #[serde(default)]
    /// Network section: direct and HTTP allow/deny rules.
    pub network: NetworkSection,

    #[serde(default)]
    /// Sudo section: argv allow/deny rules.
    pub sudo: SudoSection,

    #[serde(default)]
    /// Filesystem section: path allow/deny rules.
    pub filesystem: FilesystemSection,

    #[serde(default)]
    /// Resources section: capability-granting resource allow/deny rules.
    pub resources: ResourceSection,

    #[serde(default, skip_serializing_if = "RuleSection::is_empty")]
    /// D-Bus section: message allow/deny rules.
    pub dbus: DbusSection,

    #[serde(default, skip_serializing_if = "RuleSection::is_empty")]
    /// Secrets section: durable freedesktop Secret Service allow/deny rules.
    pub secrets: SecretSection,
}

/// Network rules for direct (host/port) connections.
pub type DirectNetworkSection = RuleSection<NetworkRule>;

/// The `network` policy section, split into direct and HTTP rules.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NetworkSection {
    #[serde(default)]
    /// Direct host/port connection rules.
    pub direct: DirectNetworkSection,

    #[serde(default)]
    /// HTTP request rules.
    pub http: HttpSection,
}

/// HTTP allow and deny rules.
pub type HttpSection = RuleSection<HttpRule>;

/// The `sudo` policy section: argv allow and deny rules.
pub type SudoSection = RuleSection<SudoRule>;

/// One allow or deny rule for a direct (host/port) connection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkRule {
    /// Host name or IP the rule applies to.
    pub host: String,

    /// Port the rule applies to.
    pub port: u16,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional human-readable annotation attached to the rule.
    pub comment: Option<Arc<str>>,
}

/// One allow or deny rule for a `sudo` command.
///
/// Each element of `argv` stands for one requested argument, as exact text or a
/// [`globset`] pattern in which `**` also matches `/` next to other text, as
/// in `test=**`. `**` alone stands for any number of arguments, including
/// none. A deny also covers further arguments after the ones it names.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SudoRule {
    /// Patterns for the command and its arguments.
    pub argv: Vec<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional human-readable annotation attached to the rule.
    pub comment: Option<Arc<str>>,
}

impl NetworkRule {
    /// Construct a new rule from a host, port, and comment.
    pub fn new(host: impl Into<String>, port: u16, comment: impl Into<Arc<str>>) -> Self {
        Self {
            host: host.into(),
            port,
            comment: Some(comment.into()),
        }
    }

    /// Return the identity of this rule: host and port pair.
    #[must_use]
    pub fn key(&self) -> NetworkRuleKey {
        NetworkRuleKey::new(&self.host, self.port)
    }
}

impl SudoRule {
    /// Whether an allow rule with the argv `pattern` covers all of `argv`. An
    /// empty pattern covers nothing.
    #[must_use]
    pub fn argv_allows(pattern: &[String], argv: &[String]) -> bool {
        Self::argv_matches(pattern, argv, false)
    }

    /// Whether a deny rule with the argv `pattern` covers `argv`, which may
    /// have further arguments. An empty pattern covers nothing.
    #[must_use]
    pub fn argv_denies(pattern: &[String], argv: &[String]) -> bool {
        Self::argv_matches(pattern, argv, true)
    }

    /// Only the latest `**` is ever widened, so a sandbox cannot make matching
    /// its argv take exponential time.
    fn argv_matches(pattern: &[String], argv: &[String], further: bool) -> bool {
        if pattern.is_empty() {
            return false;
        }
        let mut named = 0;
        let mut taken = 0;
        let mut after_wildcard = None;
        let mut wildcard_end = 0;
        while let Some(arg) = argv.get(taken) {
            match pattern.get(named) {
                Some(element) if element == "**" => {
                    named += 1;
                    after_wildcard = Some(named);
                    wildcard_end = taken;
                }
                Some(element) if Self::argument_matches(element, arg, further) => {
                    named += 1;
                    taken += 1;
                }
                None if further => return true,
                _ => {
                    let Some(after) = after_wildcard else {
                        return false;
                    };
                    wildcard_end += 1;
                    taken = wildcard_end;
                    named = after;
                }
            }
        }
        pattern.iter().skip(named).all(|element| element == "**")
    }

    /// Patterns that match the arguments of `argv` and nothing else.
    #[must_use]
    pub fn literal_argv(argv: &[String]) -> Vec<String> {
        argv.iter()
            .map(|arg| {
                let doubled = if arg.contains('\\') {
                    Cow::Owned(arg.replace('\\', r"\\"))
                } else {
                    Cow::Borrowed(arg.as_str())
                };
                globset::escape(&doubled)
            })
            .collect()
    }

    /// An allow does not cover a valid pattern's own text, which is a command
    /// the rule does not stand for: `echo \\; id` is the literal `echo \; id`,
    /// and a shell runs `id` only in the first.
    fn argument_matches(element: &str, arg: &str, deny: bool) -> bool {
        glob_matches(element, arg)
            || (element.contains("**") && glob_matches(&Self::crossing_glob(element), arg))
            || (element == arg && (deny || compile_glob(element).is_err()))
    }

    /// `element` with each `**` that is only part of a path component written
    /// as `{**/}*`, because [`globset`] stops such a `**` at `/`.
    // shortcut: also rewrites `**` inside `[...]`, where the second star is
    // redundant; parse classes if that ever matters.
    fn crossing_glob(element: &str) -> String {
        let mut glob = String::with_capacity(element.len() + 4);
        let mut chars = element.chars().peekable();
        let mut starts_component = true;
        while let Some(c) = chars.next() {
            if c == '*' && chars.next_if_eq(&'*').is_some() {
                let whole_component = starts_component && matches!(chars.peek(), None | Some('/'));
                glob.push_str(if whole_component { "**" } else { "{**/}*" });
                while chars.next_if_eq(&'*').is_some() {}
            } else {
                glob.push(c);
                if c == '\\' {
                    glob.extend(chars.next());
                }
            }
            starts_component = c == '/';
        }
        glob
    }
}

/// Identity of a filesystem object by inode and device number.
/// Two paths with the same `InodeIdentity` refer to the same on-disk
/// object, which means one is a hardlink of the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct InodeIdentity {
    /// Inode number of the filesystem object.
    pub inode: u64,

    /// Device number of the filesystem containing the object.
    pub device: u64,
}

impl InodeIdentity {
    /// Build an inode identity from already-fetched metadata.
    #[must_use]
    pub fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;

        Self {
            inode: metadata.ino(),
            device: metadata.dev(),
        }
    }

    /// Stat a path and return its inode identity.
    #[must_use]
    pub fn from_path(path: &Path) -> Option<Self> {
        std::fs::metadata(path)
            .ok()
            .map(|m| Self::from_metadata(&m))
    }

    /// The identity of the directory entry `path` itself: a final symlink is
    /// not followed.
    #[must_use]
    pub fn of_entry(path: &Path) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;

        std::fs::symlink_metadata(path)
            .map(|m| Self {
                inode: m.ino(),
                device: m.dev(),
            })
            .ok()
    }
}

/// Whether a request path already has every symlink resolved, as a path the
/// kernel reports for an open file does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathResolution {
    /// No component is a symlink; canonicalizing would return it unchanged.
    Canonical,
    /// The path as a caller wrote it; symlink aliases are resolved live.
    Unresolved,
}

/// One filesystem path and the access required by an operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilesystemCheck {
    /// Path to evaluate against filesystem policy.
    pub path: PathBuf,
    /// Access required at this path.
    pub access: FileAccess,
}

/// Static filesystem allow rules from a merged policy snapshot.
///
/// Matches path and access against immutable allow and deny rules. Every
/// alias-derived grant is confirmed by [`FilesystemRule::matches`]. A matching
/// deny always wins over an allow in this snapshot; deny rule aliases are
/// resolved when the snapshot is built.
///
/// Callers own snapshot refresh and any checks outside these rules, including
/// policyd's deny-inode defense; `policy_replica` keeps a copy fresh and
/// carries the inode defense. A snapshot may carry a sandbox's Session
/// runtime decisions as rules; once decisions are never in one.
pub struct StaticPolicyAllow {
    rules: Vec<StaticRule>,
    deny: Vec<StaticRule>,
    project_root: Option<PathBuf>,
}

struct StaticRule {
    rule: FilesystemRule,
    // The rule path compiled as written.
    literal: Option<CompiledPath>,
    // The rule path compiled with its symlink aliases resolved at load. For
    // allows only a prefilter: hits are confirmed by `FilesystemRule::matches`,
    // whose aliases are at most `RULE_PATH_CACHE_TTL` old, so a retargeted
    // alias soon grants nothing locally (policyd decides it). For denies it is
    // the alias as of load; callers rebuild the snapshot to follow a
    // retargeted alias.
    alias: Option<CompiledPath>,
}

impl StaticRule {
    fn compile(rule: FilesystemRule, project_root: Option<&Path>) -> Self {
        Self {
            literal: CompiledPath::compile_raw(&rule.path, project_root).ok(),
            alias: CompiledPath::compile(&rule.path, project_root).ok(),
            rule,
        }
    }

    fn hits(&self, requested: &Path) -> bool {
        [&self.literal, &self.alias].into_iter().any(|compiled| {
            compiled
                .as_ref()
                .is_some_and(|compiled| compiled_matches(compiled, requested, false))
        })
    }

    /// Whether the request matches as given or, failing that, resolved.
    fn hits_either<'p>(
        &self,
        requested: &Path,
        canonical: &LazyCell<Option<Cow<'p, Path>>, impl FnOnce() -> Option<Cow<'p, Path>>>,
    ) -> bool {
        self.hits(requested) || canonical.as_deref().is_some_and(|path| self.hits(path))
    }
}

impl StaticPolicyAllow {
    /// Build the evaluator from an already merged policy.
    #[must_use]
    pub fn from_policy(policy: Policy, project_root: Option<PathBuf>) -> Self {
        let compile = |rules: Vec<FilesystemRule>| {
            rules
                .into_iter()
                .map(|rule| StaticRule::compile(rule, project_root.as_deref()))
                .collect()
        };

        Self {
            rules: compile(policy.filesystem.allow),
            deny: compile(policy.filesystem.deny),
            project_root,
        }
    }

    /// Whether a deny rule matches, so the request must go to policyd. Deny
    /// rule aliases are those resolved at load; an unresolved request is
    /// canonicalized live.
    fn denied<'p>(
        &self,
        requested: &Path,
        access: FileAccess,
        canonical: &LazyCell<Option<Cow<'p, Path>>, impl FnOnce() -> Option<Cow<'p, Path>>>,
    ) -> bool {
        self.deny
            .iter()
            .any(|deny| deny.rule.access.covers(access) && deny.hits_either(requested, canonical))
    }

    /// The request with its parent's symlinks resolved, when that differs
    /// from the path as given.
    fn canonical_request<'p>(
        &self,
        path: &'p Path,
        resolution: PathResolution,
    ) -> Option<Cow<'p, Path>> {
        match resolution {
            PathResolution::Canonical => None,
            PathResolution::Unresolved => Some(normalize_rule_path_cow(entry_path(
                path,
                self.project_root.as_deref(),
            ))),
        }
    }

    /// Whether the static snapshot allows the given path and access mode.
    #[must_use]
    pub fn allows(&self, path: &Path, access: FileAccess, resolution: PathResolution) -> bool {
        let requested = normalize_rule_path(path);
        let canonical = LazyCell::new(|| self.canonical_request(path, resolution));

        if self.denied(&requested, access, &canonical) {
            return false;
        }

        if self.literal_grant(&requested, access) {
            return true;
        }

        let project_root = self.project_root.as_deref();

        self.rules.iter().any(|static_rule| {
            static_rule.rule.access.covers(access)
                && static_rule.hits_either(&requested, &canonical)
                && rule_path_matches_normalized(
                    &static_rule.rule.path,
                    path,
                    &requested,
                    project_root,
                    RequestAlias::Entry,
                )
        })
    }

    /// Whether a rule grants access without resolving filesystem aliases in
    /// the allow rules. A miss does not exclude a grant through a live
    /// symlink alias.
    #[must_use]
    pub fn allows_literal(
        &self,
        path: &Path,
        access: FileAccess,
        resolution: PathResolution,
    ) -> bool {
        let requested = normalize_rule_path(path);
        let canonical = LazyCell::new(|| self.canonical_request(path, resolution));

        self.literal_grant(&requested, access) && !self.denied(&requested, access, &canonical)
    }

    /// Whether a rule matches the normalized request as written.
    fn literal_grant(&self, requested: &Path, access: FileAccess) -> bool {
        self.rules.iter().any(|static_rule| {
            static_rule.rule.access.covers(access)
                && static_rule
                    .literal
                    .as_ref()
                    .is_some_and(|compiled| compiled_matches(compiled, requested, false))
        })
    }

    /// The allow rules the evaluator was built from, in order.
    pub(crate) fn allow_rules(&self) -> impl Iterator<Item = &FilesystemRule> {
        self.rules.iter().map(|static_rule| &static_rule.rule)
    }

    /// The deny rules the evaluator was built from, in order.
    pub(crate) fn deny_rules(&self) -> impl Iterator<Item = &FilesystemRule> {
        self.deny.iter().map(|static_rule| &static_rule.rule)
    }

    /// Whether the static snapshot allows every path/access pair.
    #[must_use]
    pub fn allows_all(&self, checks: &[FilesystemCheck]) -> bool {
        checks
            .iter()
            .all(|check| self.allows(&check.path, check.access, PathResolution::Unresolved))
    }

    /// Whether the snapshot holds no usable rules (load failed or empty
    /// policy), so every event must round-trip policyd.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

mod secrets;

pub use secrets::{
    RESERVED_SECRET_ATTRIBUTE_PREFIX, SecretAccess, SecretBatchInfo, SecretOperation,
    SecretPartition, SecretRequest, SecretRule, SecretRuleKey, SecretSection, SecretTarget,
    WireSecretAttribute, WireSecretAttributes, WireSecretRequest,
};
