//! Parse a policy document, keeping every entry that loads.
//!
//! An entry that does not load is left out on its own, so it never takes the
//! other rules, denies above all, with it. A deny that cannot be read must
//! not widen access either: the allow rules it could have restricted are left
//! out too. A document with such an entry is not clean: it is reported, and it
//! is never written over.

use std::{
    collections::{HashMap, HashSet},
    fmt,
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex},
};

use serde::de::{DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

use super::io::{MAX_POLICY_JSON_BYTES, MAX_POLICY_RULES, policy_rule_count};
use crate::{
    HttpRule, NetworkRule, ResourceKind,
    internal::{invalid_data, try_cached_or_insert},
    policy::{DbusRule, FilesystemRule, Policy, ResourceRule, RuleSection, SecretRule, SudoRule},
    remote::{KeyUse, Operation, RemoteHost},
};

/// The top-level members of a policy document.
const POLICY_FIELDS: &[&str] = &[
    "remote_hosts",
    "ssh_keys",
    "network",
    "sudo",
    "filesystem",
    "resources",
    "dbus",
    "secrets",
];

/// What loads of a policy document.
#[derive(Clone)]
pub(super) struct ParsedDocument {
    pub(super) policy: Arc<Policy>,
    /// Why entries are missing from `policy`; `None` for a clean document.
    pub(super) rejected: Option<Arc<str>>,
}

/// Parse a policy snapshot using the same size, schema, and rule limits as file
/// loading. Path expansion is left to the caller's policy context.
///
/// # Errors
/// Returns an error for oversized input, any entry that does not load, or
/// excessive rule counts.
pub fn parse_policy(data: &str) -> std::io::Result<Arc<Policy>> {
    let document = parse_document(data)?;
    match document.rejected {
        Some(reason) => Err(invalid_data(reason.to_string())),
        None => Ok(document.policy),
    }
}

/// Validate the rules of a [`Policy`] document.
///
/// Checks the remote-host, SSH key, HTTP, secret and rule-count invariants.
/// Callers mutating a policy before persisting should validate it here so
/// invalid files are never written to disk.
///
/// # Errors
/// Returns `InvalidData` when any rule or the total rule count violates policy
/// constraints.
pub fn validate_policy(policy: &Policy) -> std::io::Result<()> {
    let mut rejected = Vec::new();
    drop_invalid(&mut policy.clone(), &mut rejected);
    if !rejected.is_empty() {
        return Err(invalid_data(rejected.join("; ")));
    }
    check_rule_count(policy)
}

/// Every entry of `data` that loads.
///
/// # Errors
/// Returns an error when no part of the document can be used: it is too large,
/// is not a JSON object, or holds too many rules.
pub(super) fn parse_document(data: &str) -> std::io::Result<ParsedDocument> {
    if data.len() > MAX_POLICY_JSON_BYTES {
        return Err(invalid_data("policy JSON exceeds the maximum size"));
    }

    // Cache syntax by complete content. Callers establish freshness; path
    // expansion remains specific to the caller's context.
    static PARSED: LazyLock<Mutex<HashMap<String, ParsedDocument>>> = LazyLock::new(Mutex::default);

    // ponytail: clear at 32 documents; use LRU eviction if varied policy
    // contents cause measurable churn. The file-size limit bounds memory.
    try_cached_or_insert(&PARSED, 32, data, || {
        let mut rejected = Vec::new();
        let invalid =
            |error: serde_json::Error| invalid_data(format!("invalid policy JSON: {error}"));
        let mut policy = match serde_json::from_str::<Policy>(data) {
            Ok(policy) => policy,
            Err(error) => {
                rejected.push(format!("invalid policy fields: {error}"));
                salvage(serde_json::from_str(data).map_err(invalid)?, &mut rejected)?
            }
        };
        // Only one of two members of a name is read, so either may hide denies.
        if repeats_a_member(data).map_err(invalid)? {
            rejected.push("a member is repeated, so no allow rule of this file applies".to_owned());
            withhold_all_allows(&mut policy);
        }
        drop_invalid(&mut policy, &mut rejected);
        check_rule_count(&policy)?;
        Ok(ParsedDocument {
            policy: Arc::new(policy),
            rejected: (!rejected.is_empty()).then(|| rejected.join("; ").into()),
        })
    })
}

fn check_rule_count(policy: &Policy) -> std::io::Result<()> {
    if policy_rule_count(policy) > MAX_POLICY_RULES {
        return Err(invalid_data("policy contains too many rules"));
    }
    Ok(())
}

/// Read a document that does not deserialize as a whole, leaving out each
/// member and entry that does not deserialize on its own.
fn salvage(mut document: Value, rejected: &mut Vec<String>) -> std::io::Result<Policy> {
    let root = document
        .as_object_mut()
        .ok_or_else(|| invalid_data("policy is not a JSON object"))?;
    // An unknown member that holds rules may be a misspelled section.
    let withhold_all = keep_fields(root, POLICY_FIELDS, "policy", rejected);
    if let Some(network) = object_at(root, "network", rejected) {
        let stray = keep_fields(network, &["direct", "http"], "network", rejected);
        salvage_section::<NetworkRule>(network, "direct", "network.direct", rejected);
        salvage_section::<HttpRule>(network, "http", "network.http", rejected);
        if stray {
            rejected.push("so no network allow rule of this file applies".to_owned());
            for name in ["direct", "http"] {
                if let Some(section) = network.get_mut(name).and_then(Value::as_object_mut) {
                    section.remove("allow");
                }
            }
        }
    }
    salvage_section::<SudoRule>(root, "sudo", "sudo", rejected);
    salvage_section::<FilesystemRule>(root, "filesystem", "filesystem", rejected);
    salvage_section::<ResourceRule>(root, "resources", "resources", rejected);
    salvage_section::<DbusRule>(root, "dbus", "dbus", rejected);
    salvage_section::<SecretRule>(root, "secrets", "secrets", rejected);
    salvage_section::<KeyUse>(root, "ssh_keys", "ssh_keys", rejected);
    // Remote hosts only count with the SSH broker on, and then a file that is
    // not clean denies everything.
    if let Some(hosts) = object_at(root, "remote_hosts", rejected) {
        hosts.retain(|name, host| {
            if let Some(host) = host.as_object_mut() {
                salvage_section::<FilesystemRule>(host, "filesystem", "filesystem", rejected);
                salvage_section::<ResourceRule>(host, "resources", "resources", rejected);
                if let Some(network) = object_at(host, "network", rejected) {
                    salvage_section::<NetworkRule>(network, "direct", "network.direct", rejected);
                    salvage_section::<HttpRule>(network, "http", "network.http", rejected);
                }
                salvage_list::<Operation>(host, "deny", "remote_hosts.deny", rejected);
                salvage_list::<PathBuf>(host, "group_deny", "remote_hosts.group_deny", rejected);
            }
            keeps::<RemoteHost>(host, name, rejected)
        });
    }
    let mut policy: Policy = serde_json::from_value(document)
        .map_err(|error| invalid_data(format!("invalid policy fields: {error}")))?;
    if withhold_all {
        rejected.push("so no allow rule of this file applies".to_owned());
        withhold_all_allows(&mut policy);
    }
    Ok(policy)
}

fn withhold_all_allows(policy: &mut Policy) {
    policy.network.direct.allow.clear();
    policy.network.http.allow.clear();
    policy.sudo.allow.clear();
    policy.filesystem.allow.clear();
    policy.resources.allow.clear();
    policy.dbus.allow.clear();
    policy.secrets.allow.clear();
    policy.ssh_keys.allow.clear();
}

/// Whether an object anywhere in the JSON text `data` names a member twice.
fn repeats_a_member(data: &str) -> serde_json::Result<bool> {
    let mut repeated = false;
    Members(&mut repeated).deserialize(&mut serde_json::Deserializer::from_str(data))?;
    Ok(repeated)
}

/// Walks a JSON value and notes a repeated member name.
struct Members<'a>(&'a mut bool);

impl<'de> DeserializeSeed<'de> for Members<'_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Members<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut names = HashSet::new();
        while let Some(name) = map.next_key::<String>()? {
            *self.0 |= !names.insert(name);
            map.next_value_seed(Members(&mut *self.0))?;
        }
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(Members(&mut *self.0))?.is_some() {}
        Ok(())
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
}

fn keeps<T: DeserializeOwned>(entry: &Value, at: &str, rejected: &mut Vec<String>) -> bool {
    T::deserialize(entry)
        .inspect_err(|error| rejected.push(format!("{at}: {error} in {entry}")))
        .is_ok()
}

/// Remove the unknown members of `object`. Returns whether one of them holds
/// a list or an object, which may be rules.
fn keep_fields(
    object: &mut Map<String, Value>,
    known: &[&str],
    at: &str,
    rejected: &mut Vec<String>,
) -> bool {
    let mut holds_rules = false;
    object.retain(|name, value| {
        let keep = known.contains(&name.as_str());
        if !keep {
            holds_rules |= value.is_array() || value.is_object();
            rejected.push(format!("{at}: unknown member `{name}`"));
        }
        keep
    });
    holds_rules
}

/// The object member `name`; any other kind of value is removed.
fn object_at<'a>(
    parent: &'a mut Map<String, Value>,
    name: &str,
    rejected: &mut Vec<String>,
) -> Option<&'a mut Map<String, Value>> {
    if parent.get(name).is_some_and(|value| !value.is_object()) {
        parent.remove(name);
        rejected.push(format!("{name}: not an object"));
    }
    parent.get_mut(name)?.as_object_mut()
}

fn salvage_section<T: DeserializeOwned>(
    parent: &mut Map<String, Value>,
    name: &str,
    at: &str,
    rejected: &mut Vec<String>,
) {
    let Some(section) = object_at(parent, name, rejected) else {
        return;
    };
    let before = rejected.len();
    // Any unknown member may be a misspelled `deny`.
    section.retain(|key, _| {
        let keep = matches!(key.as_str(), "allow" | "deny");
        if !keep {
            rejected.push(format!("{at}: unknown member `{key}`"));
        }
        keep
    });
    salvage_list::<T>(section, "deny", &format!("{at}.deny"), rejected);
    if rejected.len() > before {
        section.remove("allow");
        withheld(at, rejected);
    }
    salvage_list::<T>(section, "allow", &format!("{at}.allow"), rejected);
}

fn withheld(at: &str, rejected: &mut Vec<String>) {
    rejected.push(format!(
        "a {at} deny rule cannot be read, so the {at} allow rules of this file do not apply"
    ));
}

fn salvage_list<T: DeserializeOwned>(
    parent: &mut Map<String, Value>,
    name: &str,
    at: &str,
    rejected: &mut Vec<String>,
) {
    match parent.get_mut(name) {
        Some(Value::Array(entries)) => entries.retain(|entry| keeps::<T>(entry, at, rejected)),
        Some(_) => {
            parent.remove(name);
            rejected.push(format!("{at}: not a list"));
        }
        None => {}
    }
}

fn retain_valid<T: fmt::Debug>(
    entries: &mut Vec<T>,
    at: &str,
    rejected: &mut Vec<String>,
    valid: impl Fn(&T) -> bool,
) {
    entries.retain(|entry| {
        let keep = valid(entry);
        if !keep {
            rejected.push(format!("{at}: invalid entry {entry:?}"));
        }
        keep
    });
}

/// Remove every entry that deserializes but breaks a policy invariant.
fn drop_invalid(policy: &mut Policy, rejected: &mut Vec<String>) {
    drop_invalid_section(
        &mut policy.network.http,
        "network.http",
        rejected,
        |rule| rule.target().is_ok(),
        |rule| rule.target().is_ok(),
    );
    drop_invalid_section(
        &mut policy.secrets,
        "secrets",
        rejected,
        |rule| rule.target.validate_for_allow().is_ok(),
        |rule| rule.target.validate().is_ok(),
    );
    let before = rejected.len();
    retain_valid(
        &mut policy.ssh_keys.deny,
        "ssh_keys.deny",
        rejected,
        |key| key.valid(true),
    );
    if rejected.len() > before {
        policy.ssh_keys.allow.clear();
        withheld("ssh_keys", rejected);
    }
    retain_valid(
        &mut policy.ssh_keys.allow,
        "ssh_keys.allow",
        rejected,
        |key| key.valid(false),
    );
    policy.remote_hosts.retain(|names, host| {
        let keep = crate::remote::valid_entry(names);
        if keep {
            drop_invalid_remote(names, host, rejected);
        } else {
            rejected.push(format!("remote_hosts: invalid destination {names:?}"));
        }
        keep
    });
}

fn drop_invalid_section<T: fmt::Debug>(
    section: &mut RuleSection<T>,
    at: &str,
    rejected: &mut Vec<String>,
    valid_allow: impl Fn(&T) -> bool,
    valid_deny: impl Fn(&T) -> bool,
) {
    let before = rejected.len();
    retain_valid(
        &mut section.deny,
        &format!("{at}.deny"),
        rejected,
        valid_deny,
    );
    if rejected.len() > before {
        section.allow.clear();
        withheld(at, rejected);
    }
    retain_valid(
        &mut section.allow,
        &format!("{at}.allow"),
        rejected,
        valid_allow,
    );
}

fn drop_invalid_remote(names: &str, host: &mut RemoteHost, rejected: &mut Vec<String>) {
    let at = format!(
        "remote_hosts {names:?} (remote hosts require valid destinations, paths rooted at /, ~/ \
         or ./, a literal workspace or group source, valid network endpoints, HTTP rules outside \
         the DNS port and device paths under /dev)"
    );
    let valid_literal = |path: &Path| {
        !path.starts_with(".")
            && !crate::contains_glob_syntax(&path.to_string_lossy())
            && crate::remote::valid_rule_path(path)
    };
    if let Some(workspace) = host.workspace.take_if(|path| !valid_literal(path)) {
        rejected.push(format!("{at}: invalid workspace {}", workspace.display()));
    }
    retain_valid(&mut host.group_deny, &at, rejected, |path| {
        path != Path::new("~") && valid_literal(path)
    });
    for rules in [&mut host.filesystem.allow, &mut host.filesystem.deny] {
        retain_valid(rules, &at, rejected, |rule| {
            crate::remote::valid_rule_path(&rule.path)
        });
    }
    for rules in [&mut host.resources.allow, &mut host.resources.deny] {
        retain_valid(rules, &at, rejected, |rule| {
            rule.kind == ResourceKind::Device
                && rule.access.kind() == rule.kind
                && rule.path.starts_with("/dev")
                && crate::remote::valid_rule_path(&rule.path)
        });
    }
    for rules in [&mut host.network.http.allow, &mut host.network.http.deny] {
        retain_valid(rules, &at, rejected, |rule| {
            rule.target().is_ok() && rule.port.get() != 53
        });
    }
    for rules in [
        &mut host.network.direct.allow,
        &mut host.network.direct.deny,
    ] {
        retain_valid(rules, &at, rejected, |rule| {
            rule.port != 0 && crate::remote::valid_endpoint(&rule.host)
        });
    }
}
