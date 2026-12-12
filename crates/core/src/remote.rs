//! Remote policy paths belong to the remote filesystem. Never canonicalize them
//! locally.

use std::{
    collections::BTreeMap,
    fmt,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::{
    DirectNetworkSection, FileAccess, FilesystemSection, HttpRequest, HttpSection, Policy,
    ResourceAccess, ResourceSection,
};

/// Concrete SSH destinations and shared rules selected by destination glob.
pub type RemoteHosts = BTreeMap<String, RemoteHost>;

/// A session type the broker can start through the remote supervisor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    /// Noninteractive command.
    Exec,
    /// Confined file transfer.
    Sftp,
}

/// Remote egress, checked before forwarding a flow or an HTTP request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RemoteNetwork {
    /// TCP and UDP endpoints.
    pub direct: DirectNetworkSection,
    /// Methods and URLs on intercepted HTTP, HTTPS and QUIC connections.
    pub http: HttpSection,
}

/// Only concrete entries admit a destination to confined operations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RemoteHost {
    /// Literal remote root for `./` rules, independent of the command's cwd.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace: Option<PathBuf>,
    /// Operations refused even when the host is otherwise accessible.
    pub deny: Vec<Operation>,
    /// Absolute or login-home-relative paths on this machine.
    pub filesystem: FilesystemSection,
    /// Device opens on this machine.
    pub resources: ResourceSection,
    /// Egress from this machine.
    pub network: RemoteNetwork,
    /// Literal paths to administrator-maintained deny lists on this machine.
    pub group_deny: Vec<PathBuf>,
}

impl RemoteHost {
    /// Whether a file grant or denial depends on the project's remote root.
    #[must_use]
    pub fn has_workspace_rules(&self) -> bool {
        self.filesystem
            .allow
            .iter()
            .chain(&self.filesystem.deny)
            .any(|rule| rule.path.starts_with("."))
    }

    /// Resolve on the SSH account, never against the local filesystem.
    #[must_use]
    pub fn workspace_root(&self, home: &Path) -> Option<PathBuf> {
        let root = self.workspace.as_ref()?;
        Some(
            root.strip_prefix("~")
                .map_or_else(|_| root.clone(), |rest| home.join(rest)),
        )
    }

    /// Union the layers without applying local path normalization or shrinking
    /// denies.
    pub fn merge(&mut self, other: &Self) {
        if self.workspace.is_none() {
            self.workspace.clone_from(&other.workspace);
        } else if other.workspace.is_some() && self.workspace != other.workspace {
            // An ambiguous root could move a deny away from its intended
            // subtree.
            self.deny.extend([Operation::Exec, Operation::Sftp]);
        }
        self.deny.extend_from_slice(&other.deny);
        self.group_deny.extend_from_slice(&other.group_deny);
        self.filesystem
            .allow
            .extend_from_slice(&other.filesystem.allow);
        self.filesystem
            .deny
            .extend_from_slice(&other.filesystem.deny);
        self.resources
            .allow
            .extend_from_slice(&other.resources.allow);
        self.resources.deny.extend_from_slice(&other.resources.deny);
        self.network
            .http
            .allow
            .extend_from_slice(&other.network.http.allow);
        self.network
            .http
            .deny
            .extend_from_slice(&other.network.http.deny);
        self.network
            .direct
            .allow
            .extend_from_slice(&other.network.direct.allow);
        self.network
            .direct
            .deny
            .extend_from_slice(&other.network.direct.deny);
    }

    /// Count all the rules and destinations against the policy document limit.
    pub const fn rule_count(&self) -> usize {
        self.deny.len()
            + self.group_deny.len()
            + self.filesystem.allow.len()
            + self.filesystem.deny.len()
            + self.resources.allow.len()
            + self.resources.deny.len()
            + self.network.http.allow.len()
            + self.network.http.deny.len()
            + self.network.direct.allow.len()
            + self.network.direct.deny.len()
    }
}

/// One authorized use of a public key. Custody keys cannot be authorized.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyUse {
    /// OpenSSH SHA256 fingerprint.
    pub fingerprint: String,
    /// SSHSIG namespace. Absent for SSH user authentication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
}

/// SSH agent capabilities.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct KeyRules {
    /// Permitted key uses.
    pub allow: Vec<KeyUse>,
    /// Refused key uses.
    pub deny: Vec<KeyUse>,
}

impl KeyRules {
    /// Omit this section on systems without an SSH agent filter.
    pub const fn is_empty(&self) -> bool {
        self.allow.is_empty() && self.deny.is_empty()
    }
}

/// Display-only evidence from the stopped remote process, never a rule target.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NetworkReview {
    /// Transport seen on the socket.
    pub protocol: crate::FlowProtocol,
    /// Executable basename or the task ID if procfs hid it.
    pub program: String,
    /// Static name from the remote machine, not a DNS observation.
    pub hosts_name: Option<String>,
}

/// A single access reported by the trusted broker.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Access {
    /// Open a pinned device node.
    Device {
        /// Absolute resolved path under /dev.
        path: PathBuf,
        /// SSH login home for filesystem denies covering the device.
        home: PathBuf,
        /// Policy-selected remote root for filesystem denies.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workspace: Option<PathBuf>,
        /// Device open rights.
        access: ResourceAccess,
    },
    /// An intercepted request, without query, headers or body.
    Http {
        /// Method and URL used by the local HTTP rule matcher.
        request: Box<HttpRequest>,
        /// The exact upstream address selected on the remote host.
        ip: std::net::IpAddr,
        /// All observed names, including aliases subject to direct denies.
        names: Vec<String>,
    },
    /// A file opened on the remote host.
    File {
        /// Absolute, resolved remote path.
        path: PathBuf,
        /// Resolved login home reported before the remote command started.
        home: PathBuf,
        /// Policy-selected remote root for `./` rules.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workspace: Option<PathBuf>,
        /// Rights required for this open.
        access: FileAccess,
    },
    /// A connection initiated by a remote process.
    Connect {
        /// Numeric destination address.
        host: std::net::IpAddr,
        /// Unexpired answers observed on this remote operation.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        names: Vec<String>,
        /// Captured only when the policy probe misses.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        review: Option<NetworkReview>,
        /// Destination port.
        port: u16,
    },
    /// A signature requested by a local sandbox.
    Key {
        /// Key and signature purpose.
        key: KeyUse,
    },
}

/// An edited egress target. The port of a direct flow always comes from the
/// socket.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressRule {
    /// DNS name, address or matching glob.
    Host(String),
    /// Methods and URL pattern.
    Http(Box<crate::HttpRuleTarget>),
}

/// A direct rule may cover the address, or a uniquely attributed DNS name.
/// A deny must also cover aliases of a shared address.
#[must_use]
pub fn endpoint_matches(pattern: &str, ip: std::net::IpAddr, names: &[String], deny: bool) -> bool {
    let pattern = pattern.trim_end_matches('.');
    crate::host_pattern_matches(pattern, &ip.to_string())
        || ((deny || names.len() == 1)
            && names
                .iter()
                .any(|name| crate::host_pattern_matches(pattern, name)))
}

/// Check policy input separately from the DNS labels displayed in a prompt.
#[must_use]
pub fn valid_endpoint(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok()
        || crate::hosts::is_displayable_hostname(&host.trim_end_matches('.').to_ascii_lowercase())
        || (crate::contains_glob_syntax(host)
            && host.len() <= 253
            && host
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_.-:*?[]!^{},\\".contains(&c))
            && crate::hosts::compile_glob(host).is_ok())
}

impl EgressRule {
    /// Check that the selected rule actually covers the pending request.
    #[must_use]
    pub fn covers(&self, access: &Access) -> bool {
        match (self, access) {
            (Self::Host(pattern), Access::Connect { host, names, .. }) => {
                valid_endpoint(pattern) && endpoint_matches(pattern, *host, names, false)
            }
            (Self::Http(target), Access::Http { request, .. }) => {
                target.matches(request)
                    && !(target.url == request.url
                        && matches!(&request.url.target, crate::HttpTarget::Path(path)
                            if crate::contains_glob_syntax(path.as_str())))
            }
            _ => false,
        }
    }
}

/// Remote paths use the local glob grammar, but never local symlink or home
/// expansion.
#[must_use]
pub fn valid_rule_path(path: &Path) -> bool {
    (path.is_absolute() || path.starts_with("~") || path.starts_with("."))
        && !path
            .components()
            .any(|c| c == std::path::Component::ParentDir)
        && path.to_str().is_some_and(|s| {
            !s.contains('\0')
                && (!crate::contains_glob_syntax(s) || crate::hosts::compile_glob(s).is_ok())
        })
}

/// Match a remote rule against the path pinned by the remote supervisor.
#[must_use]
pub fn path_matches(rule: &Path, path: &Path) -> bool {
    let pattern = rule.to_string_lossy();
    if crate::contains_glob_syntax(&pattern) {
        crate::hosts::glob_matches(&pattern, &path.to_string_lossy())
    } else {
        path.starts_with(rule)
    }
}

impl Access {
    fn file_label(path: &Path, home: &Path, workspace: Option<&Path>) -> PathBuf {
        if let Some(root) = workspace
            && let Ok(relative) = path.strip_prefix(root)
        {
            return Path::new(".").join(relative);
        }
        crate::contract_home_path(path, Some(home))
    }

    /// Compare the suffix, never interpolating the login home into a glob.
    #[must_use]
    pub fn matches_path_rule(&self, rule: &Path) -> bool {
        match self {
            Self::File {
                path,
                home,
                workspace,
                ..
            }
            | Self::Device {
                path,
                home,
                workspace,
                ..
            } => {
                let relative = |root: &Path, pattern: &Path| {
                    path.strip_prefix(root).is_ok_and(|suffix| {
                        pattern.as_os_str().is_empty()
                            || (!suffix.as_os_str().is_empty() && path_matches(pattern, suffix))
                    })
                };
                if let Ok(pattern) = rule.strip_prefix("~") {
                    relative(home, pattern)
                } else if let Ok(pattern) = rule.strip_prefix(".") {
                    workspace
                        .as_deref()
                        .is_some_and(|root| relative(root, pattern))
                } else {
                    path_matches(rule, path)
                }
            }
            _ => false,
        }
    }

    /// A filename supplied by the remote command must not become a wildcard
    /// grant.
    #[must_use]
    pub fn literal_rule_path(&self) -> Option<PathBuf> {
        let path = match self {
            Self::File {
                path,
                home,
                workspace,
                ..
            } => Self::file_label(path, home, workspace.as_deref()),
            Self::Device { path, .. } => path.clone(),
            _ => return None,
        };
        let text = path.to_string_lossy();
        if !crate::contains_glob_syntax(&text) {
            return Some(path);
        }
        Some(globset::escape(&text).replace('\\', "\\\\").into())
    }

    /// Both the dialog and policyd require a rule that covers the pending
    /// request.
    #[must_use]
    pub fn accepts_rule_path(&self, rule: &Path) -> bool {
        (!matches!(self, Self::Device { .. }) || rule.starts_with("/dev"))
            && valid_rule_path(rule)
            && self.matches_path_rule(rule)
    }
}

/// A capability with its SSH identity, separate from local policy.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RemoteRequest {
    /// Equivalent configured aliases, empty for an SSH key capability.
    pub destinations: Vec<String>,
    /// Resource being accessed.
    pub access: Access,
}

impl fmt::Display for RemoteRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.access {
            Access::File {
                path,
                home,
                workspace,
                ..
            } => write!(
                f,
                "{}: {}",
                self.destinations.join(", "),
                Access::file_label(path, home, workspace.as_deref())
                    .to_string_lossy()
                    .escape_debug()
            ),
            Access::Device { path, .. } => write!(
                f,
                "{}: {}",
                self.destinations.join(", "),
                path.to_string_lossy().escape_debug()
            ),
            Access::Http { request, ip, .. } => write!(
                f,
                "{}: {} {} ({ip})",
                self.destinations.join(", "),
                request.method.as_str(),
                request.url
            ),
            Access::Key { key } => match &key.namespace {
                Some(ns) => write!(f, "Sign in namespace {ns:?} with {}", key.fingerprint),
                None => write!(f, "Authenticate with SSH key {}", key.fingerprint),
            },
            Access::Connect {
                host,
                port,
                names,
                review,
            } => {
                write!(f, "{}: ", self.destinations.join(", "))?;
                if let Some(review) = review {
                    write!(
                        f,
                        "{} requests {}://",
                        review.program.escape_debug(),
                        review.protocol.as_str()
                    )?;
                } else {
                    write!(f, "connect to ")?;
                }
                let address = std::net::SocketAddr::new(*host, *port);
                match names.as_slice() {
                    [] => {
                        write!(f, "{address}")?;
                        if let Some(name) = review.as_ref().and_then(|r| r.hosts_name.as_deref())
                            && crate::hosts::is_displayable_hostname(name)
                        {
                            write!(f, " (remote /etc/hosts: {name})")?;
                        } else if host.is_loopback() {
                            write!(f, " (remote loopback)")?;
                        } else {
                            write!(f, " (no observed hostname)")?;
                        }
                        if *port == 53 {
                            write!(f, " (DNS port)")?;
                        }
                        Ok(())
                    }
                    [name] => write!(f, "{name}:{port} ({address})"),
                    _ => write!(f, "{address} (shared by {})", names.join(", ")),
                }
            }
        }
    }
}

/// Concrete SSH aliases, not option strings, patterns or shell fragments.
pub fn valid_destination(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && !value.starts_with('-')
        && value.split('@').count() <= 2
        && value
            .split('@')
            .all(|part| !part.is_empty() && !part.starts_with('-'))
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-@:".contains(&c))
}

/// A selector shares rules between declared aliases. It is never an SSH
/// argument.
fn valid_selector(value: &str) -> bool {
    value.len() <= 255
        && !value.starts_with('-')
        && crate::contains_glob_syntax(value)
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-@:*?[]!^{},\\".contains(&c))
        && crate::hosts::compile_glob(value).is_ok()
}

pub(crate) fn valid_entry(value: &str) -> bool {
    valid_selector(value) || value.split(' ').all(valid_destination)
}

/// A new selector must cover the current request, not just another member of
/// one of its existing shared entries.
#[must_use]
pub fn accepts_entry(entries: &[String], entry: Option<&str>) -> bool {
    entry.map_or(entries.is_empty(), |name| {
        entries.iter().any(|e| e == name)
            || (valid_selector(name)
                && entries
                    .iter()
                    .any(|alias| !alias.contains(' ') && crate::hosts::glob_matches(name, alias)))
    })
}

/// Match a policy entry against the SSH aliases of a resolved account.
#[must_use]
pub fn entry_matches(entry: &str, aliases: &[String]) -> bool {
    entry.split(' ').any(|name| {
        aliases
            .iter()
            .any(|alias| crate::hosts::glob_matches(name, alias))
    })
}

impl Policy {
    /// Only concrete names can establish SSH credential and route custody.
    pub fn remote_destinations(&self) -> impl Iterator<Item = &str> {
        self.remote_hosts
            .keys()
            .filter(|key| !crate::contains_glob_syntax(key))
            .flat_map(|key| key.split(' '))
    }

    /// Send only concrete groups to SSH, including the rules it needs to
    /// select interception ports and load group denies.
    #[must_use]
    pub fn broker_remote_hosts(&self) -> RemoteHosts {
        let mut hosts = RemoteHosts::new();
        for (key, rules) in &self.remote_hosts {
            let names = if crate::contains_glob_syntax(key) {
                let mut matches: Vec<_> = self
                    .remote_destinations()
                    .filter(|alias| crate::hosts::glob_matches(key, alias))
                    .collect();
                if matches.is_empty() {
                    continue;
                }
                matches.sort_unstable();
                matches.dedup();
                matches.join(" ")
            } else {
                key.clone()
            };
            hosts.entry(names).or_default().merge(rules);
        }
        hosts
    }

    /// Select every shared or specific entry for an already resolved identity.
    pub fn remote_host(&self, aliases: &[String]) -> Option<RemoteHost> {
        if aliases
            .iter()
            .any(|alias| !self.remote_destinations().any(|name| name == alias))
        {
            return None;
        }
        let mut result = None;
        for (names, entry) in &self.remote_hosts {
            if entry_matches(names, aliases) {
                result.get_or_insert_with(RemoteHost::default).merge(entry);
            }
        }
        let host = result?;
        if host.workspace.is_none() && host.has_workspace_rules() {
            return None;
        }
        Some(host)
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        merge_layers,
        merge_policy::{parse_policy, policy_json},
        remote::{Access, NetworkReview, Operation, RemoteRequest},
    };

    #[test]
    fn unnamed_remote_udp_shows_the_caller_without_trusting_control_characters() {
        let request = RemoteRequest {
            destinations: vec!["worker".into()],
            access: Access::Connect {
                host: "2001:db8::1".parse().unwrap(),
                port: 53,
                names: Vec::new(),
                review: Some(NetworkReview {
                    protocol: crate::FlowProtocol::Udp,
                    program: "lookup\njob".into(),
                    hosts_name: Some("invalid\nname".into()),
                }),
            },
        };
        assert_eq!(
            request.to_string(),
            "worker: lookup\\njob requests udp://[2001:db8::1]:53 (no observed hostname) (DNS \
             port)"
        );
    }

    #[test]
    fn remote_home_is_a_literal_directory_not_part_of_the_pattern() {
        let read = |path: &str| Access::File {
            path: path.into(),
            home: "/srv/team[1]".into(),
            workspace: None,
            access: crate::FileAccess::Read,
        };
        let request = read("/srv/team[1]/data/sub/a.csv");
        assert!(request.accepts_rule_path("~".as_ref()));
        assert!(request.accepts_rule_path("~/data".as_ref()));
        assert!(request.accepts_rule_path("~/data/**/*.csv".as_ref()));
        assert!(!request.accepts_rule_path("~/data/*.csv".as_ref()));
        assert!(!request.accepts_rule_path("~other/**".as_ref()));
        assert!(!request.accepts_rule_path("~/../**".as_ref()));
        assert!(!read("/srv/team1/data/a.csv").accepts_rule_path("~/data/**".as_ref()));
        assert!(!read("/srv/team[1]x/data/a.csv").accepts_rule_path("~/data/**".as_ref()));
        assert!(read("/srv/team[1]").accepts_rule_path("~/".as_ref()));
        assert!(!read("/srv/team[1]").accepts_rule_path("~/data/**".as_ref()));
    }

    #[test]
    fn remote_workspace_is_fixed_across_aliases_and_independent_of_cwd() {
        let policy = parse_policy(r#"{"remote_hosts":{"worker":{"workspace":"~/repo"},"other":{"workspace":"/other"},"*":{"filesystem":{"allow":[{"path":"./src/**","access":"read"}]}}}}"#).unwrap();
        let worker = policy.remote_host(&["worker".into()]).unwrap();
        let home = std::path::PathBuf::from("/cluster/team[1]");
        let read = |path: &str| Access::File {
            path: path.into(),
            workspace: worker.workspace_root(&home),
            home: home.clone(),
            access: crate::FileAccess::Read,
        };
        let file = read("/cluster/team[1]/repo/src/a.c");
        assert_eq!(file.literal_rule_path(), Some("./src/a.c".into()));
        assert!(file.accepts_rule_path("./src/**/*.c".as_ref()));
        assert!(!file.accepts_rule_path("./../**".as_ref()));
        assert!(!read("/cluster/team[1]/repo2/src/a.c").accepts_rule_path("./**".as_ref()));
        let conflict = policy
            .remote_host(&["worker".into(), "other".into()])
            .unwrap();
        assert!(
            conflict.deny.contains(&Operation::Exec) && conflict.deny.contains(&Operation::Sftp)
        );
        let missing = parse_policy(r#"{"remote_hosts":{"worker":{"filesystem":{"deny":[{"path":"./private","access":"all"}]}}}}"#).unwrap();
        assert!(missing.remote_host(&["worker".into()]).is_none());
    }

    #[test]
    fn remote_globs_reject_invalid_rules_and_keep_group_sources_literal() {
        for invalid in [
            r#"{"filesystem":{"deny":[{"path":"/tmp/[","access":"all"}]}}"#,
            r#"{"filesystem":{"allow":[{"path":"../**","access":"all"}]}}"#,
            r#"{"resources":{"allow":[{"kind":"device","path":"/dev/../*","access":"open_read"}]}}"#,
            r#"{"group_deny":["/etc/*.json"]}"#,
            r#"{"group_deny":["~/lists/*.json"]}"#,
            r#"{"workspace":"../data"}"#,
            r#"{"workspace":"~/work*"}"#,
            r#"{"network":{"direct":{"allow":[{"host":"bad[","port":123}]}}}"#,
            r#"{"filesystem":{"deny":[{"path":"~/../private","access":"all"}]}}"#,
            r#"{"resources":{"allow":[{"kind":"device","path":"~/dev/*","access":"open_read"}]}}"#,
        ] {
            assert!(
                parse_policy(&format!(r#"{{"remote_hosts":{{"worker":{invalid}}}}}"#)).is_err()
            );
        }
    }

    #[test]
    fn shared_and_specific_hosts_survive_policy_edits() {
        let base = parse_policy(r#"{"remote_hosts":{"a b":{"filesystem":{"allow":[{"path":"/data","access":"read"}]},"group_deny":["/etc/group.json"]}}}"#).unwrap();
        let project = parse_policy(r#"{"remote_hosts":{"alias":{"deny":["sftp"]},"a b":{"deny":["exec"]}},"ssh_keys":{"deny":[{"fingerprint":"SHA256:key"}]}}"#).unwrap();
        let merged = merge_layers(&[base, project]);
        let reread = parse_policy(&policy_json(&merged).unwrap()).unwrap();
        assert_eq!(reread, merged);
        let host = reread.remote_host(&["a".into(), "alias".into()]).unwrap();
        assert!(host.deny.contains(&Operation::Sftp) && host.deny.contains(&Operation::Exec));
        assert_eq!(host.filesystem.allow[0].path.to_str(), Some("/data"));
        assert_eq!(host.group_deny[0].to_str(), Some("/etc/group.json"));
        assert_eq!(reread.remote_host(&["b".into()]).unwrap().deny, [
            Operation::Exec
        ]);
        assert!(reread.remote_host(&["c".into()]).is_none());
    }

    #[test]
    fn destination_globs_add_rules_but_never_admit_or_resolve_an_unknown_host() {
        let hosts = parse_policy(r#"{"remote_hosts":{"worker1 worker2":{},"spare":{}}}"#).unwrap();
        let shared = parse_policy(r#"{"remote_hosts":{"worker[1-9]":{"deny":["sftp"]},"*":{"group_deny":["~/deny.json"]},"missing*":{"deny":["exec"]}}}"#).unwrap();
        assert!(shared.broker_remote_hosts().is_empty());
        let merged = merge_layers(&[hosts, shared]);
        let broker = merged.broker_remote_hosts();
        assert!(broker.keys().all(|key| !crate::contains_glob_syntax(key)));
        assert!(broker["worker1 worker2"].deny.contains(&Operation::Sftp));
        let host = merged.remote_host(&["worker2".into()]).unwrap();
        assert_eq!(host.deny, [Operation::Sftp]);
        assert_eq!(host.group_deny[0].to_str(), Some("~/deny.json"));
        assert_eq!(
            merged.remote_host(&["spare".into()]).unwrap().deny,
            Vec::<Operation>::new()
        );
        assert!(merged.remote_host(&["worker3".into()]).is_none());
        assert!(
            merged
                .remote_host(&["worker1".into(), "worker3".into()])
                .is_none()
        );
        assert!(parse_policy(r#"{"remote_hosts":{"worker[":{}}}"#).is_err());
        assert!(parse_policy(r#"{"remote_hosts":{"worker* -o":{}}}"#).is_err());
    }
}
