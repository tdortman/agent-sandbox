//! Host-only remote policy decisions. The SSH front supplies neither a project
//! nor a session.

mod custody;
mod evaluate;

use std::{
    io,
    path::{Path, PathBuf},
};

use agent_sandbox_core::{
    FilesystemRule, HttpRule, HttpTarget, NetworkRule, ResourceKind, ResourceRule, RuleSection,
    atomic_write_policy, contains_glob_syntax, contract_home_path,
    merge_policy::{load_policy_strict, validate_policy},
    remote::{Access, EgressRule, Operation, RemoteRequest},
};

pub(in crate::store) use self::evaluate::session_rule_matches;
pub use self::{
    custody::apply_custody,
    evaluate::{RemoteSessionRule, nix_store_read_globally_allowed},
};

/// Whether brokered remote hosts are enabled on this host.
pub fn enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED
        .get_or_init(|| std::env::var_os("AGENT_SANDBOX_REMOTE_HOSTS").is_some_and(|s| s == "1"))
}

/// Deduplication key and metadata for a remote approval prompt.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct PromptKey {
    /// Remote access request awaiting approval.
    pub(in crate::store) request: RemoteRequest,
    /// Policy host entries that matched the request's destination.
    pub(in crate::store) entries: Vec<String>,
    pub(in crate::store) operation: Option<Operation>,
}

pub(in crate::store) struct RemoteTarget {
    pub(in crate::store) entry: Option<String>,
    pub(in crate::store) pattern: Option<PathBuf>,
    pub(in crate::store) egress: Option<EgressRule>,
}

impl RemoteTarget {
    pub(in crate::store) fn anchor_global_path(&mut self, access: &Access) {
        let Access::File {
            home,
            workspace: Some(root),
            ..
        } = access
        else {
            return;
        };
        // A wider approval must not follow ./ into another project's workspace.
        if self.pattern.is_none() {
            self.pattern = access.literal_rule_path();
        }
        if let Some(path) = &mut self.pattern
            && let Ok(suffix) = path.strip_prefix(".")
        {
            *path = contract_home_path(root, Some(home)).join(suffix);
        }
    }
}

fn apply_vec<T: PartialEq>(allow_list: &mut Vec<T>, deny_list: &mut Vec<T>, allow: bool, rule: T) {
    let (target, opposite) = if allow {
        (allow_list, deny_list)
    } else {
        (deny_list, allow_list)
    };
    opposite.retain(|existing| existing != &rule);
    if !target.contains(&rule) {
        target.push(rule);
    }
}

fn apply_rule<T: PartialEq>(section: &mut RuleSection<T>, allow: bool, rule: T) {
    apply_vec(&mut section.allow, &mut section.deny, allow, rule);
}

pub(in crate::store) fn save_remote(
    path: &Path,
    home: Option<&Path>,
    owner: Option<u32>,
    request: &RemoteRequest,
    target: &RemoteTarget,
    allow: bool,
    comment: &str,
) -> io::Result<()> {
    let mut policy = load_policy_strict(path, None)?.unwrap_or_default();
    fn host_entry<'a>(
        policy: &'a mut agent_sandbox_core::Policy,
        entry: Option<&str>,
    ) -> io::Result<&'a mut agent_sandbox_core::remote::RemoteHost> {
        let name = entry.ok_or_else(|| io::Error::other("missing SSH destination"))?;
        Ok(policy.remote_hosts.entry(name.to_owned()).or_default())
    }
    let rule_path = || {
        target
            .pattern
            .clone()
            .or_else(|| request.access.literal_rule_path())
            .ok_or_else(|| io::Error::other("missing remote path"))
    };
    let entry = target.entry.as_deref();
    match &request.access {
        Access::Device { access, .. } => {
            let rule = ResourceRule::new(ResourceKind::Device, rule_path()?, *access, comment);
            apply_rule(&mut host_entry(&mut policy, entry)?.resources, allow, rule);
        }
        Access::Http { request, .. } => {
            if allow
                && target.egress.is_none()
                && let HttpTarget::Path(path) = &request.url.target
                && contains_glob_syntax(path.as_str())
            {
                return Err(io::Error::other(
                    "cannot persist a literal request path as a wildcard rule",
                ));
            }
            let rule = match &target.egress {
                Some(EgressRule::Http(edited)) => HttpRule::from_url(
                    edited
                        .method
                        .methods()
                        .iter()
                        .map(|m| m.as_str().to_owned())
                        .collect(),
                    &edited.url,
                    Some(std::sync::Arc::from(comment)),
                ),
                _ => HttpRule::from_url(
                    vec![request.method.as_str().to_owned()],
                    &request.url,
                    Some(std::sync::Arc::from(comment)),
                ),
            };
            if rule.port.get() == 53 {
                return Err(io::Error::other(
                    "cannot persist a remote HTTP rule on DNS port 53",
                ));
            }
            apply_rule(
                &mut host_entry(&mut policy, entry)?.network.http,
                allow,
                rule,
            );
        }
        Access::Key { key } => apply_vec(
            &mut policy.ssh_keys.allow,
            &mut policy.ssh_keys.deny,
            allow,
            key.clone(),
        ),
        Access::File { access, .. } => {
            let rule = FilesystemRule::new(rule_path()?, *access, comment);
            apply_rule(&mut host_entry(&mut policy, entry)?.filesystem, allow, rule);
        }
        Access::Connect {
            host: ip,
            port,
            names,
            ..
        } => {
            let target_host = match (&target.egress, names.as_slice()) {
                (Some(EgressRule::Host(pattern)), _) => pattern.clone(),
                (_, [name]) => name.clone(),
                _ => ip.to_string(),
            };
            let rule = NetworkRule::new(target_host, *port, comment);
            apply_rule(
                &mut host_entry(&mut policy, entry)?.network.direct,
                allow,
                rule,
            );
        }
    }
    validate_policy(&policy)?;
    atomic_write_policy(path, policy, home, owner, None)
}
