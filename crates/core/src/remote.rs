//! Remote policy paths belong to the remote filesystem. Never canonicalize them
//! locally.

use std::{
    collections::BTreeMap,
    fmt,
    path::{Path, PathBuf},
    sync::Arc,
};

use serde::{Deserialize, Serialize};

use crate::{
    DeviceAccess, DirectNetworkSection, FileAccess, FilesystemRule, FilesystemSection, HttpRequest,
    HttpSection, Policy, ResourceAccess, ResourceSection,
};

/// Concrete SSH destinations and shared rules selected by destination glob.
pub type RemoteHosts = BTreeMap<String, RemoteHost>;

/// A session type the broker can start through the remote supervisor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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
            .iter_all()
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
    /// denies, deduplicating identical entries.
    pub fn merge(&mut self, other: &Self) {
        use crate::internal::extend_unique;

        if self.workspace.is_none() {
            self.workspace.clone_from(&other.workspace);
        } else if other.workspace.is_some() && self.workspace != other.workspace {
            // An ambiguous root could move a deny away from its intended
            // subtree.
            extend_unique(&mut self.deny, &[Operation::Exec, Operation::Sftp]);
        }
        extend_unique(&mut self.deny, &other.deny);
        extend_unique(&mut self.group_deny, &other.group_deny);
        self.filesystem.extend_unique(&other.filesystem);
        self.resources.extend_unique(&other.resources);
        self.network.http.extend_unique(&other.network.http);
        self.network.direct.extend_unique(&other.network.direct);
    }

    /// Count all the rules and destinations against the policy document limit.
    pub const fn rule_count(&self) -> usize {
        self.deny.len()
            + self.group_deny.len()
            + self.filesystem.len()
            + self.resources.len()
            + self.network.http.len()
            + self.network.direct.len()
    }

    /// Whether any remote filesystem deny rule covers `target` at `access`.
    #[must_use]
    pub fn denies_file(&self, target: &Access, access: FileAccess) -> bool {
        self.filesystem
            .deny
            .iter()
            .any(|r| file_rule_matches(r, target, access, true))
    }

    /// Whether any remote resource or filesystem deny rule covers a device
    /// open of `path` at `access`.
    #[must_use]
    pub fn denies_device(&self, target: &Access, path: &Path, access: ResourceAccess) -> bool {
        self.resources.deny.iter().any(|r| {
            path_matches(&r.path, path) && (r.access.covers(access) || access.covers(r.access))
        }) || self.denies_file(target, device_as_file_access(access))
    }

    /// Whether any remote direct-network deny rule covers `ip`/`port`/`names`.
    #[must_use]
    pub fn denies_direct(&self, ip: std::net::IpAddr, port: u16, names: &[String]) -> bool {
        self.denies_direct_iter(ip, port, &names.iter().map(String::as_str))
    }

    /// Whether any remote direct-network deny rule covers `ip`/`port` or any
    /// DNS name yielded by `names`.
    #[must_use]
    pub fn denies_direct_iter<'a>(
        &self,
        ip: std::net::IpAddr,
        port: u16,
        names: &(impl Iterator<Item = &'a str> + Clone),
    ) -> bool {
        let ip = crate::hosts::canonicalize_ip(ip);
        self.network
            .direct
            .deny
            .iter()
            .any(|rule| rule.port == port && endpoint_matches_deny(&rule.host, ip, names.clone()))
    }

    /// Whether any remote direct-network or HTTP deny rule covers `request`.
    #[must_use]
    pub fn denies_http(
        &self,
        request: &HttpRequest,
        ip: std::net::IpAddr,
        names: &[String],
    ) -> bool {
        self.denies_http_iter(request, ip, &names.iter().map(String::as_str))
    }

    /// Whether any remote direct-network or HTTP deny rule covers `request`,
    /// given an iterator of DNS names.
    #[must_use]
    pub fn denies_http_iter<'a>(
        &self,
        request: &HttpRequest,
        ip: std::net::IpAddr,
        names: &(impl Iterator<Item = &'a str> + Clone),
    ) -> bool {
        self.denies_direct_iter(ip, request.url.authority.port().get(), names)
            || self
                .network
                .http
                .deny
                .iter()
                .any(|rule| rule.target().is_ok_and(|target| target.matches(request)))
    }

    /// Whether any deny rule on this remote host covers `access`.
    #[must_use]
    pub fn denies_access(&self, access: &Access) -> bool {
        match access {
            Access::File { access: req, .. } => self.denies_file(access, *req),
            Access::Device {
                path, access: req, ..
            } => self.denies_device(access, path, *req),
            Access::Connect {
                host, port, names, ..
            } => self.denies_direct(*host, *port, names),
            Access::Http { request, ip, names } => self.denies_http(request, *ip, names),
            Access::Key { .. } => false,
        }
    }
}

/// Whether a remote filesystem rule's `rule` access covers `access` for allow
/// (`deny = false`) or deny (`deny = true`) evaluation.
#[must_use]
pub fn file_access_matches(rule: FileAccess, access: FileAccess, deny: bool) -> bool {
    (rule.covers(access) && (deny || rule != FileAccess::Write || access != FileAccess::ReadWrite))
        || (deny && access == FileAccess::ReadWrite && rule == FileAccess::Read)
        || (access == FileAccess::Execute && rule.covers(FileAccess::Read))
}

/// Whether `rule` matches remote file/device `target` at `access`.
#[must_use]
pub fn file_rule_matches(
    rule: &FilesystemRule,
    target: &Access,
    access: FileAccess,
    deny: bool,
) -> bool {
    file_access_matches(rule.access, access, deny) && target.matches_path_rule(&rule.path)
}

/// Map a device open access mode to the equivalent filesystem access level.
#[must_use]
pub const fn device_as_file_access(access: ResourceAccess) -> FileAccess {
    match access {
        ResourceAccess::Device(DeviceAccess::Read) => FileAccess::Read,
        ResourceAccess::Device(DeviceAccess::Write) => FileAccess::Write,
        _ => FileAccess::ReadWrite,
    }
}

/// One authorized use of a public key. Custody keys cannot be authorized.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyUse {
    /// OpenSSH SHA256 fingerprint.
    pub fingerprint: String,
    /// SSHSIG namespace. Absent for SSH user authentication. In deny rules,
    /// `"*"` matches every SSHSIG namespace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
}

impl KeyUse {
    /// Validate fingerprint and namespace syntax for policy files.
    #[must_use]
    pub fn valid(&self, allow_wildcard_namespace: bool) -> bool {
        let valid_fp = self.fingerprint.strip_prefix("SHA256:").is_some_and(|d| {
            !d.is_empty()
                && d.len() <= 128
                && d.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+/_-=".contains(&b))
        });
        let valid_ns = self.namespace.as_deref().is_none_or(|ns| {
            !ns.is_empty()
                && ns.len() <= 255
                && !ns.bytes().any(|b| b < 0x20 || b == 0x7F)
                && (allow_wildcard_namespace || ns != "*")
        });
        valid_fp && valid_ns
    }

    /// Whether this rule matches a concrete requested key use.
    #[must_use]
    pub fn matches(&self, requested: &Self, deny: bool) -> bool {
        if self.fingerprint != requested.fingerprint {
            return false;
        }
        match (&self.namespace, &requested.namespace) {
            (Some(pattern), Some(actual)) if deny && pattern == "*" => !actual.is_empty(),
            (lhs, rhs) => lhs == rhs,
        }
    }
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
        home: Arc<Path>,
        /// Policy-selected remote root for filesystem denies.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workspace: Option<PathBuf>,
        /// Device open rights.
        access: ResourceAccess,
    },
    /// An intercepted request, without query, headers or body.
    Http {
        /// Method and URL used by the local HTTP rule matcher.
        request: Arc<HttpRequest>,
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
        home: Arc<Path>,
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

fn normalize_endpoint_pattern(pattern: &str) -> &str {
    let trimmed = pattern.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .filter(|inner| inner.parse::<std::net::IpAddr>().is_ok())
        .unwrap_or(trimmed);
    unbracketed.strip_suffix('.').unwrap_or(unbracketed)
}

fn endpoint_matches_deny<'a>(
    pattern: &str,
    ip: std::net::IpAddr,
    mut names: impl Iterator<Item = &'a str>,
) -> bool {
    let pattern = normalize_endpoint_pattern(pattern);
    crate::hosts::host_pattern_matches_ip(pattern, ip)
        || names.any(|name| crate::host_pattern_matches(pattern, name))
}

/// A direct rule may cover the address, or a uniquely attributed DNS name.
/// A deny must also cover aliases of a shared address.
#[must_use]
pub fn endpoint_matches(pattern: &str, ip: std::net::IpAddr, names: &[String], deny: bool) -> bool {
    let ip = crate::hosts::canonicalize_ip(ip);
    let pattern = normalize_endpoint_pattern(pattern);
    crate::hosts::host_pattern_matches_ip(pattern, ip)
        || ((deny || names.len() == 1)
            && names
                .iter()
                .any(|name| crate::host_pattern_matches(pattern, name)))
}

/// Check policy input separately from the DNS labels displayed in a prompt.
#[must_use]
pub fn valid_endpoint(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.ends_with("..") {
        return false;
    }
    if let Some(bracketed) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return bracketed.parse::<std::net::Ipv6Addr>().is_ok();
    }
    let normalized = trimmed.strip_suffix('.').unwrap_or(trimmed);
    normalized.parse::<std::net::IpAddr>().is_ok()
        || crate::hosts::is_displayable_hostname(&normalized.to_ascii_lowercase())
        || valid_glob_token(trimmed, 253, false, true)
}

impl EgressRule {
    /// Check that the selected rule actually covers the pending request.
    #[must_use]
    pub fn covers(&self, access: &Access) -> bool {
        self.covers_for_action(access, true)
    }

    /// Check that the selected rule covers the pending request for an allow or
    /// deny action. Denies may persist literal URLs containing glob syntax
    /// when escaped or when targeting the exact request.
    #[must_use]
    pub fn covers_for_action(&self, access: &Access, allow: bool) -> bool {
        match (self, access) {
            (Self::Host(pattern), Access::Connect { host, names, .. }) => {
                valid_endpoint(pattern) && endpoint_matches(pattern, *host, names, !allow)
            }
            (Self::Http(target), Access::Http { request, .. }) => {
                target.url.authority.port_number() != 53
                    && target.matches(request)
                    && !(allow
                        && target.url == request.url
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

/// Normalize redundant slashes and `.` segments without touching the local
/// filesystem.
fn normalize_remote_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir if !normalized.as_os_str().is_empty() => {}
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

/// Match a remote rule against the path pinned by the remote supervisor.
#[must_use]
pub fn path_matches(rule: &Path, path: &Path) -> bool {
    if crate::contains_glob_syntax(&rule.to_string_lossy()) {
        crate::hosts::glob_matches(
            &normalize_remote_path(rule).to_string_lossy(),
            &normalize_remote_path(path).to_string_lossy(),
        )
    } else {
        // `starts_with` compares components, so neither side needs normalizing.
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
                            || pattern == Path::new("**")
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
    let valid_part = |part: &str, allow_colon: bool| {
        !part.is_empty()
            && !part.starts_with('-')
            && part.bytes().all(|c| {
                c.is_ascii_alphanumeric() || b"_.-".contains(&c) || (allow_colon && c == b':')
            })
    };
    value.len() <= 255
        && value.split_once('@').map_or_else(
            || valid_part(value, true),
            |(user, host)| valid_part(user, false) && valid_part(host, true),
        )
}

fn valid_glob_token(value: &str, max_len: usize, allow_at: bool, allow_leading_dash: bool) -> bool {
    value.len() <= max_len
        && (allow_leading_dash || !value.starts_with('-'))
        && crate::contains_glob_syntax(value)
        && value.bytes().all(|c| {
            c.is_ascii_alphanumeric() || b"_.-:*?[]!^{},\\".contains(&c) || (allow_at && c == b'@')
        })
        && crate::hosts::compile_glob(value).is_ok()
}

/// A selector shares rules between declared aliases. It is never an SSH
/// argument.
fn valid_selector(value: &str) -> bool {
    valid_glob_token(value, 255, true, false)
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
