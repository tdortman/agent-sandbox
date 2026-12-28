//! Policy store persistence.

use std::{
    borrow::Cow,
    cmp::Ordering,
    collections::{BTreeSet, HashSet},
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

use agent_sandbox_core::{
    DbusRule, DbusTarget, FileAccess, FilesystemRule, FilesystemRuleKey, HttpMethodMatcher,
    HttpRule, HttpRuleTarget, NetworkRule, NetworkSortKey, Policy, ResourceAccess, ResourceKind,
    ResourceRule, ResourceRuleKey, RuleSection, SecretRule, SecretTarget, SudoRule,
    atomic_write_policy, contract_home_path,
    merge_policy::{load_policy_stamped, validate_policy},
    normalize_host_cow, trusted_project_policy_path,
};

use super::types::PolicyStore;

struct RuleLists<'a, T> {
    selected: &'a mut Vec<T>,
    other: &'a mut Vec<T>,
}

const fn split_section<T>(section: &mut RuleSection<T>, allow_rule: bool) -> RuleLists<'_, T> {
    if allow_rule {
        RuleLists {
            selected: &mut section.allow,
            other: &mut section.deny,
        }
    } else {
        RuleLists {
            selected: &mut section.deny,
            other: &mut section.allow,
        }
    }
}

/// Rewrite the policy file at `path` with `mutate` applied.
///
/// A file that does not load cleanly is refused and left as it is: rewriting
/// it from what loads would delete the rest.
fn mutate_policy(
    path: &Path,
    home: Option<&Path>,
    owner_uid: Option<u32>,
    mutate: impl FnOnce(&mut Policy),
) -> io::Result<()> {
    let loaded = load_policy_stamped(path, home, None);
    if !loaded.valid {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} did not load cleanly and is left unchanged; fix it to save rules",
                path.display()
            ),
        ));
    }
    let mut policy = Arc::unwrap_or_clone(loaded.policy);
    mutate(&mut policy);
    validate_policy(&policy)?;
    atomic_write_policy(path, policy, home, owner_uid, None)
}

/// Merge matching entries in `rules` into `state`, replacing the first match
/// in place (or appending if none matched) with `build(state)`.
fn upsert_merged<T, S>(
    rules: &mut Vec<T>,
    mut state: S,
    mut try_merge: impl FnMut(&mut S, &T) -> bool,
    build: impl FnOnce(S) -> T,
) {
    let mut insert_index = None;
    let mut kept = 0;
    rules.retain(|rule| {
        if try_merge(&mut state, rule) {
            insert_index.get_or_insert(kept);
            false
        } else {
            kept += 1;
            true
        }
    });
    let built = build(state);
    if let Some(index) = insert_index {
        rules.insert(index, built);
    } else {
        rules.push(built);
    }
}

/// Persist a rule in a [`RuleSection`] with merged opposite-bucket removal
/// and deterministic sorting.
pub(super) fn persist_section_rule<T, S>(
    path: &Path,
    home: Option<&Path>,
    owner_uid: Option<u32>,
    allow_rule: bool,
    section: impl FnOnce(&mut Policy) -> &mut RuleSection<T>,
    init: S,
    matches_other: impl Fn(&T) -> bool,
    try_merge: impl FnMut(&mut S, &T) -> bool,
    build: impl FnOnce(S) -> T,
    sort: impl FnOnce(&mut RuleSection<T>),
) -> io::Result<()> {
    mutate_policy(path, home, owner_uid, |policy| {
        let sec = section(policy);
        let lists = split_section(sec, allow_rule);
        lists.other.retain(|r| !matches_other(r));
        upsert_merged(lists.selected, init, try_merge, build);
        sort(sec);
    })
}

fn sort_lists<T>(sec: &mut RuleSection<T>, mut cmp: impl FnMut(&T, &T) -> Ordering) {
    sec.allow.sort_by(&mut cmp);
    sec.deny.sort_by(cmp);
}

macro_rules! persist_method {
    ($name:ident($($arg:ident: $ty:ty),+) in ($label:ident, $home:ident) { $($prep:tt)* } => { sec: $sec:expr, init: $init:expr, other: $other:expr, merge: $merge:expr, build: $build:expr, sort: $sort:expr $(,)? }) => {
        pub(crate) fn $name(
            path: &Path, $($arg: $ty,)+ $label: &str, allow_rule: bool, $home: Option<&Path>, owner_uid: Option<u32>,
        ) -> io::Result<()> {
            $($prep)*
            persist_section_rule(path, $home, owner_uid, allow_rule, $sec, $init, $other, $merge, $build, $sort)
        }
    };
}

/// `path` as text without trailing slashes.
fn path_key(path: &Path) -> Cow<'_, str> {
    fn trim(s: &str) -> &str {
        let trimmed = s.trim_end_matches('/');
        if trimmed.is_empty() && s.starts_with('/') {
            "/"
        } else {
            trimmed
        }
    }
    match path.to_string_lossy() {
        Cow::Borrowed(s) => Cow::Borrowed(trim(s)),
        Cow::Owned(s) => Cow::Owned(trim(&s).to_owned()),
    }
}

fn contracted_key(path: &Path, home: Option<&Path>) -> PathBuf {
    contract_home_path(Path::new(path_key(path).as_ref()), home)
}

#[derive(Debug, PartialEq, Eq)]
enum HttpMethods {
    All,
    Some(BTreeSet<String>),
}

impl HttpMethods {
    fn from_target(target: &HttpRuleTarget) -> Self {
        match &target.method {
            HttpMethodMatcher::All => Self::All,
            HttpMethodMatcher::Exact(m) => Self::Some(BTreeSet::from([m.as_str().to_owned()])),
            HttpMethodMatcher::AnyOf(ms) => {
                Self::Some(ms.iter().map(|m| m.as_str().to_owned()).collect())
            }
        }
    }

    fn from_methods(methods: &[String]) -> Self {
        if methods.is_empty() {
            Self::All
        } else {
            Self::Some(methods.iter().cloned().collect())
        }
    }

    fn union_with(&mut self, other: Self) {
        match (self, other) {
            (Self::Some(current), Self::Some(other)) => current.extend(other),
            (this, _) => *this = Self::All,
        }
    }

    fn subtract(self, selected: &Self) -> Option<Self> {
        match (self, selected) {
            (Self::All, Self::Some(_)) => Some(Self::All),
            (Self::Some(mut current), Self::Some(selected)) => {
                current.retain(|m| !selected.contains(m));
                (!current.is_empty()).then_some(Self::Some(current))
            }
            (_, Self::All) => None,
        }
    }

    fn into_methods(self) -> Vec<String> {
        match self {
            Self::All => Vec::new(),
            Self::Some(methods) => methods.into_iter().collect(),
        }
    }
}

fn same_http_url(rule: &HttpRule, target: &HttpRuleTarget) -> bool {
    rule.target().is_ok_and(|value| value.url == target.url)
}

impl PolicyStore {
    persist_method!(persist_network_rule(host: &str, port: u16) in (label, home) {
        let host_norm = normalize_host_cow(host);
        let key = NetworkSortKey::new(&host_norm, port);
        let same = |r: &NetworkRule| NetworkSortKey::new(&r.host, r.port) == key;
    } => {
        sec: |p| &mut p.network.direct, init: (), other: same, merge: |(), r| same(r),
        build: |()| NetworkRule::new(host_norm.into_owned(), port, label),
        sort: |sec| sort_lists(sec, |a, b| NetworkSortKey::new(&a.host, a.port).cmp(&NetworkSortKey::new(&b.host, b.port))),
    });

    persist_method!(persist_sudo_rule(argv: &[String]) in (label, home) {
        let hit = |r: &SudoRule| r.argv.is_empty() || r.argv == argv;
    } => {
        sec: |p| &mut p.sudo, init: (), other: hit, merge: |(), r| hit(r),
        build: |()| SudoRule { argv: argv.to_vec(), comment: Some(std::sync::Arc::from(label)) },
        sort: |sec| sort_lists(sec, |a, b| a.argv.cmp(&b.argv)),
    });

    persist_method!(persist_filesystem_rule(rule_path: &Path, access: FileAccess) in (label, home) {
        let key = path_key(rule_path);
    } => {
        sec: |p| &mut p.filesystem, init: access,
        other: |r| path_key(&r.path) == key && r.access == access,
        merge: |m, r| { let h = path_key(&r.path) == key; if h { *m = m.union(r.access); } h },
        build: |m| FilesystemRule::new(rule_path, m, label),
        sort: |sec| sec.sort_by_key(|r| FilesystemRuleKey::new(contracted_key(&r.path, home), r.access)),
    });

    persist_method!(persist_resource_rule(kind: ResourceKind, rule_path: &Path, access: ResourceAccess) in (label, home) {
        let key = path_key(rule_path);
    } => {
        sec: |p| &mut p.resources, init: access,
        other: |r| r.kind == kind && path_key(&r.path) == key && r.access == access,
        merge: |m, r| if r.kind == kind && path_key(&r.path) == key && let Some(u) = m.union(r.access) { *m = u; true } else { false },
        build: |m| ResourceRule::new(kind, rule_path, m, label),
        sort: |sec| sec.sort_by_key(|r| ResourceRuleKey::new(r.kind, contracted_key(&r.path, home), r.access)),
    });

    persist_method!(persist_dbus_rule(target: &DbusTarget) in (label, home) {} => {
        sec: |p| &mut p.dbus, init: (),
        other: |r| r.target == *target, merge: |(), r| r.target == *target,
        build: |()| DbusRule::new(target.clone(), label),
        sort: |sec| sort_lists(sec, |a, b| a.target.cmp(&b.target)),
    });

    persist_method!(persist_secret_rule(target: &SecretTarget) in (label, home) {
        let key = target.key();
    } => {
        sec: |p| &mut p.secrets, init: target.access,
        other: |r| r.target.key() == key,
        merge: |m, r| { let h = r.target.key() == key; if h { *m = m.union(r.target.access); } h },
        build: |m| { let mut rule = SecretRule::new(target.clone(), label); rule.target.access = m; rule },
        sort: |sec| sort_lists(sec, |a, b| a.target.cmp(&b.target)),
    });

    pub(crate) fn persist_http_rule(
        path: &Path,
        target: &HttpRuleTarget,
        label: &str,
        allow_rule: bool,
        home: Option<&Path>,
        owner_uid: Option<u32>,
    ) -> io::Result<()> {
        mutate_policy(path, home, owner_uid, |policy| {
            let selected = HttpMethods::from_target(target);
            let lists = split_section(&mut policy.network.http, allow_rule);
            lists.other.retain_mut(|rule| {
                if !same_http_url(rule, target) {
                    return true;
                }
                let Some(methods) = HttpMethods::from_methods(&rule.methods).subtract(&selected)
                else {
                    return false;
                };
                rule.methods = methods.into_methods();
                true
            });
            upsert_merged(
                lists.selected,
                selected,
                |merged, rule| {
                    same_http_url(rule, target) && {
                        merged.union_with(HttpMethods::from_methods(&rule.methods));
                        true
                    }
                },
                |merged| {
                    HttpRule::from_url(
                        merged.into_methods(),
                        &target.url,
                        Some(std::sync::Arc::from(label)),
                    )
                },
            );
        })
    }

    /// Return the on-disk path the project scope writes to. The path lives
    /// under `<project_root>/.agent-sandbox/policy.json` so
    /// the sandboxed process cannot tamper with its own persistent approvals.
    pub(crate) fn project_policy_path_display(project_root: &Path) -> Option<String> {
        trusted_project_policy_path(project_root)
            .ok()
            .map(|path| path.display().to_string())
    }

    pub(crate) async fn active_session_ids(&self) -> HashSet<String> {
        self.inner
            .lock()
            .await
            .ui_clients
            .values()
            .map(|c| c.session_id.clone())
            .collect()
    }
}
