//! Fetching and evaluating administrator-maintained remote `group_deny` lists.
//!
//! Fails closed whenever a configured group deny file cannot be fetched or
//! parsed.

use std::{
    borrow::Cow,
    collections::BTreeSet,
    io,
    path::{Path, PathBuf},
};

use agent_sandbox_core::{
    FilesystemRule, HttpRule, NetworkRule, ResourceKind, ResourceRule,
    remote::{
        Access, Operation, RemoteHost, device_as_file_access, file_access_matches, valid_endpoint,
        valid_rule_path,
    },
};
use serde::Deserialize;

use crate::inventory::{BrokerEnv, SshRoute, invalid_data, invalid_input, run_ssh};

const MAX_GROUP_DENY_BYTES: usize = 65536;

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct DenyOnly<T> {
    deny: Vec<T>,
}

impl<T> Default for DenyOnly<T> {
    fn default() -> Self {
        Self { deny: Vec::new() }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct GroupDenyNetwork {
    direct: DenyOnly<NetworkRule>,
    http: DenyOnly<HttpRule>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct GroupDenyFile {
    deny: Vec<Operation>,
    filesystem: DenyOnly<FilesystemRule>,
    resources: DenyOnly<ResourceRule>,
    network: GroupDenyNetwork,
}

/// Merged administrator deny rules fetched from one or more `group_deny` files
/// on the remote host.
#[derive(Debug, Clone, Default)]
pub struct GroupDenySet {
    /// Deny-only remote host rules (all `allow` lists stay empty).
    pub rules: RemoteHost,
}

/// Parse one raw `group_deny` JSON payload strictly.
///
/// # Errors
/// Returns an error if the JSON is oversize, malformed, has unknown fields, or
/// violates remote rule constraints.
pub fn parse_group_deny_json(bytes: &[u8]) -> io::Result<GroupDenySet> {
    if bytes.len() > MAX_GROUP_DENY_BYTES {
        return Err(invalid_data("remote group_deny file exceeds 64 KiB limit"));
    }
    let doc: GroupDenyFile = serde_json::from_slice(bytes).map_err(invalid_data)?;
    let bad = |cond: bool, msg| (!cond).then_some(()).ok_or_else(|| invalid_data(msg));
    bad(
        doc.filesystem
            .deny
            .iter()
            .any(|r| !valid_rule_path(&r.path)),
        "invalid path in remote group_deny filesystem.deny",
    )?;
    bad(
        doc.resources.deny.iter().any(|r| {
            r.kind != ResourceKind::Device
                || r.access.kind() != ResourceKind::Device
                || !r.path.starts_with("/dev")
                || !valid_rule_path(&r.path)
        }),
        "invalid device rule in remote group_deny resources.deny",
    )?;
    bad(
        doc.network
            .direct
            .deny
            .iter()
            .any(|r| r.port == 0 || !valid_endpoint(&r.host)),
        "invalid endpoint in remote group_deny network.direct.deny",
    )?;
    bad(
        doc.network
            .http
            .deny
            .iter()
            .any(|r| r.target().is_err() || r.port.get() == 53),
        "invalid HTTP rule in remote group_deny network.http.deny",
    )?;
    let mut rules = RemoteHost {
        deny: doc.deny,
        ..RemoteHost::default()
    };
    rules.filesystem.deny = doc.filesystem.deny;
    rules.resources.deny = doc.resources.deny;
    rules.network.direct.deny = doc.network.direct.deny;
    rules.network.http.deny = doc.network.http.deny;
    Ok(GroupDenySet { rules })
}

/// Fetch and merge every `group_deny` source path from the remote host over
/// SSH. Fails closed if any source cannot be read or parsed.
///
/// # Errors
/// Returns an error if any remote `group_deny` file is missing, unreadable,
/// oversize, or invalid JSON.
pub async fn fetch_group_denies(
    env: &BrokerEnv,
    route: &SshRoute,
    sources: &[PathBuf],
) -> io::Result<GroupDenySet> {
    let mut merged = GroupDenySet::default();
    for source in BTreeSet::from_iter(sources.iter().map(PathBuf::as_path)) {
        let src = source.to_string_lossy();
        let (expr, arg) = if let Some(rest) = src.strip_prefix("~/") {
            ("\"$HOME/$1\"", rest)
        } else if src == "~" {
            return Err(invalid_input("group_deny path cannot be bare ~"));
        } else {
            ("\"$1\"", src.as_ref())
        };
        let cmd = format!(
            "/bin/sh -c 'PATH=/run/current-system/sw/bin:/usr/bin:/bin; p={expr}; [ -f \"$p\" ] \
             && head -c 65537 -- \"$p\"' _ '{}'",
            arg.replace('\'', "'\"'\"'")
        );
        let output = run_ssh(env, route, cmd, "group_deny fetch timed out").await?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "failed to fetch remote group_deny {}: {}",
                source.display(),
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        merged
            .rules
            .merge(&parse_group_deny_json(&output.stdout)?.rules);
    }
    Ok(merged)
}

impl GroupDenySet {
    /// Collect path deny patterns applicable to a remote `Access` (forwarded to
    /// `policyd` `deny_paths` as defense-in-depth).
    #[must_use]
    pub fn deny_paths_for(&self, access: &Access) -> Vec<Cow<'_, Path>> {
        let fs_paths = |mode| {
            self.rules
                .filesystem
                .deny
                .iter()
                .filter(move |r| file_access_matches(r.access, mode, true))
                .map(|r| Cow::Borrowed(r.path.as_path()))
        };
        match access {
            Access::File { access: req, .. } => fs_paths(*req).collect(),
            Access::Device { access: req, .. } => self
                .rules
                .resources
                .deny
                .iter()
                .filter(|r| r.access.covers(*req) || req.covers(r.access))
                .map(|r| Cow::Borrowed(r.path.as_path()))
                .chain(fs_paths(device_as_file_access(*req)))
                .collect(),
            _ => Vec::new(),
        }
    }

    /// Whether an access is denied locally by `group_deny`.
    #[must_use]
    pub fn denies_access(&self, access: &Access) -> bool {
        self.rules.denies_access(access)
    }

    /// Whether a direct TCP/UDP endpoint is denied by `group_deny`, given an
    /// iterator of DNS names.
    #[must_use]
    pub fn denies_direct_iter<'a>(
        &self,
        ip: std::net::IpAddr,
        port: u16,
        names: &(impl Iterator<Item = &'a str> + Clone),
    ) -> bool {
        self.rules.denies_direct_iter(ip, port, names)
    }

    /// Whether an HTTP request is denied by `group_deny`, given an iterator of
    /// DNS names.
    #[must_use]
    pub fn denies_http_iter<'a>(
        &self,
        request: &agent_sandbox_core::HttpRequest,
        ip: std::net::IpAddr,
        names: &(impl Iterator<Item = &'a str> + Clone),
    ) -> bool {
        self.rules.denies_http_iter(request, ip, names)
    }
}
