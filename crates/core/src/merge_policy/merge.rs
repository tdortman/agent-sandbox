//! Merge policy layers with deny-wins semantics. A deny rule for a key is final
//! even if a later layer allowed it.

use std::{
    borrow::Cow,
    collections::{BTreeMap, VecDeque},
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex},
};

use crate::{
    hosts::{host_pattern_has_glob, host_pattern_matches},
    http::{HttpMethodMatcher, HttpRule, HttpRuleTarget, HttpUrl},
    policy::{
        FileAccess, HttpSection, NetworkRule, NetworkSection, Policy, ResourceAccess, ResourceKind,
        RuleSection, SudoRule,
    },
};

/// Merge `layers` into a single policy with deny-wins semantics.
///
/// Rules from earlier layers are overridden by later layers, except that a
/// deny rule for a key is final and cannot be re-allowed by a later layer.
/// Returns the merged policy.
#[must_use]
pub fn merge_layers(layers: &[Arc<Policy>]) -> Policy {
    // policyd re-merges the same layers on every check. Reuse is sound: the
    // merge only reads the filesystem to decide whether a deny fully covers an
    // allow, and a stale answer there either keeps an allow whose deny is
    // still present (the evaluator checks deny first) or drops a redundant
    // allow (fails closed).
    struct Entry {
        layers: Vec<Arc<Policy>>,
        merged: Policy,
    }

    static MERGED: LazyLock<Mutex<VecDeque<Entry>>> = LazyLock::new(Mutex::default);

    // ponytail: 16 most recent layer sets, linear scan; key by a content hash
    // if many concurrent contexts cause churn.
    const CAPACITY: usize = 16;

    if layers.is_empty() {
        return Policy::default();
    }

    if let Ok(cache) = MERGED.lock()
        && let Some(entry) = cache.iter().find(|entry| entry.layers == layers)
    {
        return entry.merged.clone();
    }

    let mut merged = Policy {
        network: merge_network(layers),
        sudo: merge_section(
            layers,
            |p| &p.sudo,
            |rule| (!rule.argv.is_empty()).then_some(rule.argv.as_slice()),
            |deny, allow| SudoRule::argv_denies(&deny.argv, &allow.argv),
        ),
        filesystem: merge_section(
            layers,
            |p| &p.filesystem,
            |rule| {
                Some(FilesystemKey {
                    path: trimmed_path(&rule.path),
                    access: rule.access,
                })
            },
            // Only strip an allow rule when the deny makes it **fully**
            // redundant. A narrower deny (e.g. deny `write` to `./.git/hooks/*`
            // within allow `read_write` `./.git/`) must not strip the broader
            // allow.
            |deny, allow| {
                deny.path_matches(&allow.path, None) && deny.access.access_superset(allow.access)
            },
        ),
        resources: merge_section(
            layers,
            |p| &p.resources,
            |rule| {
                Some(ResourceKey {
                    kind: rule.kind,
                    path: trimmed_path(&rule.path),
                    access: rule.access,
                })
            },
            |deny, allow| {
                deny.kind == allow.kind
                    && deny.path_matches(&allow.path, None)
                    && deny.access.covers(allow.access)
            },
        ),
        dbus: merge_section(
            layers,
            |p| &p.dbus,
            Some,
            |deny, allow| deny.matches(&allow.target) && allow.matches(&deny.target),
        ),
        secrets: merge_section(
            layers,
            |p| &p.secrets,
            |rule| Some(&rule.target),
            |deny, allow| deny.target.covers(&allow.target),
        ),
        ..Policy::default()
    };
    for layer in layers {
        for (names, remote) in &layer.remote_hosts {
            merged
                .remote_hosts
                .entry(names.clone())
                .or_default()
                .merge(remote);
        }
        crate::internal::extend_unique(&mut merged.ssh_keys.allow, &layer.ssh_keys.allow);
        crate::internal::extend_unique(&mut merged.ssh_keys.deny, &layer.ssh_keys.deny);
    }

    if let Ok(mut cache) = MERGED.lock() {
        if cache.len() >= CAPACITY {
            cache.pop_front();
        }

        cache.push_back(Entry {
            layers: layers.to_vec(),
            merged: merged.clone(),
        });
    }

    merged
}

fn network_rules_overlap(deny: &NetworkRule, allow: &NetworkRule) -> bool {
    if deny.port != allow.port {
        return false;
    }

    if host_pattern_has_glob(&deny.host) && host_pattern_has_glob(&allow.host) {
        return deny.host.eq_ignore_ascii_case(&allow.host);
    }

    host_pattern_matches(&deny.host, &allow.host) || host_pattern_matches(&allow.host, &deny.host)
}

/// [`crate::FilesystemRuleKey`] borrowing its rule, in the same order.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct FilesystemKey<'a> {
    path: Cow<'a, Path>,
    access: FileAccess,
}

/// [`crate::ResourceRuleKey`] borrowing its rule, in the same order.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct ResourceKey<'a> {
    kind: ResourceKind,
    path: Cow<'a, Path>,
    access: ResourceAccess,
}

/// A rule path as its rule key spells it: without trailing slashes.
fn trimmed_path(path: &Path) -> Cow<'_, Path> {
    match path.to_string_lossy() {
        Cow::Borrowed(path) => Cow::Borrowed(Path::new(path.trim_end_matches('/'))),
        Cow::Owned(path) => Cow::Owned(PathBuf::from(path.trim_end_matches('/'))),
    }
}

fn merge_section<'a, R, K>(
    layers: &'a [Arc<Policy>],
    section: impl Fn(&'a Policy) -> &'a RuleSection<R>,
    key: impl Fn(&'a R) -> Option<K>,
    overlaps: impl Fn(&R, &R) -> bool,
) -> RuleSection<R>
where
    R: Clone + 'a,
    K: Ord,
{
    let mut allow: BTreeMap<K, &R> = BTreeMap::new();
    let mut deny: BTreeMap<K, &R> = BTreeMap::new();

    for layer in layers {
        let sec = section(layer);
        for rule in &sec.allow {
            if let Some(key) = key(rule) {
                allow.insert(key, rule);
            }
        }
        for rule in &sec.deny {
            if let Some(key) = key(rule) {
                deny.insert(key, rule);
            }
        }
    }

    allow.retain(|_, allow_rule| {
        !deny
            .values()
            .any(|deny_rule| overlaps(deny_rule, allow_rule))
    });

    RuleSection {
        allow: allow.into_values().cloned().collect(),
        deny: deny.into_values().cloned().collect(),
    }
}

fn merge_http_rules(layers: &[Arc<Policy>], allow_rules: bool) -> Vec<HttpRule> {
    struct ParsedRule<'a> {
        target: Arc<HttpRuleTarget>,
        comment: Option<&'a str>,
    }
    struct Methods<'a> {
        methods: Cow<'a, HttpMethodMatcher>,
        comment: Option<&'a str>,
    }

    let rules: Vec<_> = layers
        .iter()
        .flat_map(|layer| {
            let http = &layer.network.http;
            if allow_rules { &http.allow } else { &http.deny }
        })
        .filter_map(|rule| {
            Some(ParsedRule {
                target: rule.target().ok()?,
                comment: rule.comment.as_deref(),
            })
        })
        .collect();
    let mut merged: BTreeMap<&HttpUrl, Methods<'_>> = BTreeMap::new();

    for ParsedRule { target, comment } in &rules {
        if let Some(entry) = merged.get_mut(&target.url) {
            entry.methods = Cow::Owned(entry.methods.union(&target.method));
            entry.comment = *comment;
        } else {
            merged.insert(&target.url, Methods {
                methods: Cow::Borrowed(&target.method),
                comment: *comment,
            });
        }
    }

    merged
        .into_iter()
        .map(|(url, Methods { methods, comment })| {
            let methods = methods
                .methods()
                .iter()
                .map(|method| method.as_str().to_owned())
                .collect();
            HttpRule::from_url(methods, url, comment.map(str::to_owned))
        })
        .collect()
}

fn merge_network(layers: &[Arc<Policy>]) -> NetworkSection {
    let direct = merge_section(
        layers,
        |p| &p.network.direct,
        |rule| Some(rule.key()),
        network_rules_overlap,
    );
    let http_deny = merge_http_rules(layers, false);
    let http_deny_targets: Vec<_> = http_deny
        .iter()
        .filter_map(|rule| rule.target().ok())
        .collect();
    let http_allow = merge_http_rules(layers, true)
        .into_iter()
        .filter(|allow| {
            allow.target().ok().is_none_or(|allow_target| {
                !http_deny_targets
                    .iter()
                    .any(|deny_target| deny_target.covers(&allow_target))
            })
        })
        .collect();

    NetworkSection {
        direct,
        http: HttpSection {
            allow: http_allow,
            deny: http_deny,
        },
    }
}
