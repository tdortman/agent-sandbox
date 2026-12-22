//! Remote policy evaluation, caller attribution, and session-rule matching.

use std::{
    borrow::Cow,
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use agent_sandbox_core::{
    ApprovalScope, FileAccess, FilesystemRule, Policy, ProcessIds, ResolvedRequestContext,
    ResourceKind, Verdict, VerdictSource,
    hosts::canonicalize_ip,
    remote::{
        Access, EgressRule, Operation, RemoteHosts, RemoteRequest, device_as_file_access,
        endpoint_matches, entry_matches, file_access_matches, file_rule_matches, path_matches,
    },
    socket_owner::process_start_time_ticks,
};
use serde::{Deserialize, Serialize};

use super::{PromptKey, enabled};
use crate::{
    error::PolicydError,
    store::{
        PolicyStore, context::ClaimedPaths, decisions::DecisionAction, pending::PromptOutcome,
        proc_uid, types::PendingKind,
    },
};

/// Result of evaluating a remote host operation or access request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemoteCheckOutcome {
    /// `Some(true)` = allow, `Some(false)` = deny, `None` = probe miss.
    pub(crate) allowed: Option<bool>,
    /// Whether this decision came from a reusable policy or session rule and
    /// may be cached until the decision generation changes.
    pub(crate) cacheable: bool,
}

/// Session-scoped remote decision stored in `SessionState`.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct RemoteSessionRule {
    #[serde(flatten)]
    pub(in crate::store) request: RemoteRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) entry: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) pattern: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) egress: Option<EgressRule>,
}

impl RemoteCheckOutcome {
    const fn decided(allowed: bool, cacheable: bool) -> Self {
        Self {
            allowed: Some(allowed),
            cacheable,
        }
    }

    const fn miss() -> Self {
        Self {
            allowed: None,
            cacheable: false,
        }
    }
}

fn valid_dns_names(names: &[String]) -> bool {
    names.len() <= agent_sandbox_core::hosts::MAX_ALIASES
        && names
            .iter()
            .all(|name| agent_sandbox_core::hosts::is_displayable_hostname(name))
}

fn policy_allows_store_read(policy: &Policy) -> bool {
    let store = Path::new("/nix/store");
    policy
        .filesystem
        .allow
        .iter()
        .any(|r| r.path == store && r.access.covers(FileAccess::Read))
}

/// Only mirror the launcher's store grant, never other local roots such as
/// `/tmp`.
pub fn store_read_allowed(policy: &Policy, path: &Path, access: FileAccess) -> bool {
    matches!(access, FileAccess::Read | FileAccess::Execute)
        && path.starts_with("/nix/store")
        && policy_allows_store_read(policy)
        && !policy
            .filesystem
            .deny
            .iter()
            .any(|r| file_access_matches(r.access, access, true) && path_matches(&r.path, path))
}

/// Whether the merged local policy allows read-only `/nix/store` access with no
/// local store deny rules overlapping it.
pub fn nix_store_read_globally_allowed(policy: &Policy) -> bool {
    policy_allows_store_read(policy)
        && !policy
            .filesystem
            .deny
            .iter()
            .any(|r| r.access.covers(FileAccess::Read) && r.path.starts_with("/nix/store"))
}

pub(super) fn policy_result(
    policy: &Policy,
    request: &RemoteRequest,
    operation: Option<Operation>,
) -> Option<bool> {
    if policy.custody_failed {
        return Some(false);
    }
    // Every access but a key is judged by the rules of its destination host.
    let host = policy
        .remote_host(&request.destinations)
        .filter(|host| operation.is_some_and(|kind| !host.deny.contains(&kind)));
    match (&request.access, host) {
        (Access::Key { key }, _) => {
            if operation.is_some()
                || !request.destinations.is_empty()
                || policy.custody_keys.contains(&key.fingerprint)
                || policy
                    .ssh_keys
                    .deny
                    .iter()
                    .any(|rule| rule.matches(key, true))
            {
                return Some(false);
            }
            policy
                .ssh_keys
                .allow
                .iter()
                .any(|rule| rule.matches(key, false))
                .then_some(true)
        }
        (_, None) => Some(false),
        (
            Access::Device {
                path,
                home,
                workspace,
                access,
            },
            Some(host),
        ) => {
            if access.kind() != ResourceKind::Device
                || host.workspace_root(home) != *workspace
                || !home.is_absolute()
                || !path.starts_with("/dev")
                || host.denies_device(&request.access, path, *access)
            {
                return Some(false);
            }
            host.resources
                .allow
                .iter()
                .any(|r| path_matches(&r.path, path) && r.access.covers(*access))
                .then_some(true)
        }
        (Access::Http { request, ip, names }, Some(host)) => {
            let authority = &request.url.authority;
            let ip = canonicalize_ip(*ip);
            let bound = match authority.host() {
                agent_sandbox_core::HttpHost::Ip(addr) => canonicalize_ip(*addr) == ip,
                agent_sandbox_core::HttpHost::Dns(host) => {
                    names.iter().any(|name| name == host.as_ref())
                }
            };
            if !bound
                || authority.port().get() == 53
                || request.session.is_some()
                || !valid_dns_names(names)
                || host.denies_http(request, ip, names)
            {
                return Some(false);
            }
            host.network
                .http
                .allow
                .iter()
                .any(|rule| rule.target().is_ok_and(|target| target.matches(request)))
                .then_some(true)
        }
        (
            Access::File {
                path,
                home,
                workspace,
                access,
            },
            Some(host),
        ) => {
            if !home.is_absolute()
                || host.workspace_root(home) != *workspace
                || !path.is_absolute()
                || host.denies_file(&request.access, *access)
            {
                return Some(false);
            }
            (host
                .filesystem
                .allow
                .iter()
                .any(|r| file_rule_matches(r, &request.access, *access, false))
                || store_read_allowed(policy, path, *access))
            .then_some(true)
        }
        (
            Access::Connect {
                host: ip,
                port,
                names,
                ..
            },
            Some(host),
        ) => {
            let ip = canonicalize_ip(*ip);
            if *port == 0 || !valid_dns_names(names) || host.denies_direct(ip, *port, names) {
                return Some(false);
            }
            // A shared address cannot identify which name the program meant.
            host.network
                .direct
                .allow
                .iter()
                .any(|r| r.port == *port && endpoint_matches(&r.host, ip, names, false))
                .then_some(true)
        }
    }
}

pub(in crate::store) fn session_rule_matches(
    rule: &RemoteSessionRule,
    request: &RemoteRequest,
    deny: bool,
) -> bool {
    let r = &rule.request;
    if !rule.entry.as_deref().map_or_else(
        || r.destinations == request.destinations,
        |entry| entry_matches(entry, &request.destinations),
    ) {
        return false;
    }
    if let Access::Http {
        request: rule_http, ..
    } = &r.access
        && let Access::Http {
            request: current, ..
        } = &request.access
    {
        return match &rule.egress {
            Some(EgressRule::Http(target)) => target.matches(current),
            _ => rule_http == current,
        };
    }

    // A session Connect deny must also block remote HTTP requests to that
    // denied host/IP and port.
    if deny
        && let Access::Connect {
            host, names, port, ..
        } = &r.access
        && let Access::Http {
            request: http_req,
            ip,
            names: current_names,
        } = &request.access
    {
        if *port != http_req.url.authority.port().get() {
            return false;
        }
        let ip = canonicalize_ip(*ip);
        if let Some(EgressRule::Host(pattern)) = &rule.egress {
            return endpoint_matches(pattern, ip, current_names, true);
        }
        return canonicalize_ip(*host) == ip
            || names.iter().any(|name| current_names.contains(name));
    }

    let matches_path = |path: &Path, current: &Path| {
        rule.pattern
            .as_deref()
            .map_or_else(|| path == current, |p| request.access.matches_path_rule(p))
    };

    if let Access::File { path, access, .. } = &r.access {
        if let Access::File {
            path: current,
            access: rights,
            ..
        } = &request.access
        {
            return file_access_matches(*access, *rights, deny) && matches_path(path, current);
        }
        // A session File deny covering /dev/... must also block matching Device
        // opens, mirroring static policy semantics.
        if deny
            && let Access::Device {
                path: current,
                access: rights,
                ..
            } = &request.access
        {
            return file_access_matches(*access, device_as_file_access(*rights), true)
                && matches_path(path, current);
        }
    }

    if let Access::Device { path, access, .. } = &r.access
        && let Access::Device {
            path: current,
            access: rights,
            ..
        } = &request.access
    {
        return matches_path(path, current)
            && (access.covers(*rights) || (deny && rights.covers(*access)));
    }

    if let Access::Connect {
        host, names, port, ..
    } = &r.access
        && let Access::Connect {
            host: address,
            names: current,
            port: target,
            ..
        } = &request.access
    {
        if port != target {
            return false;
        }
        let address = canonicalize_ip(*address);
        if let Some(EgressRule::Host(pattern)) = &rule.egress {
            return endpoint_matches(pattern, address, current, deny);
        }
        let ip_match = canonicalize_ip(*host) == address;
        return match names.as_slice() {
            // For a deny, match both the IP and the observed name so direct IP
            // connections cannot bypass a session hostname deny.
            [name] => {
                (deny && ip_match) || ((deny || current.len() == 1) && current.contains(name))
            }
            _ => ip_match,
        };
    }

    if let Access::Key { key: rule_key } = &r.access
        && let Access::Key { key: current_key } = &request.access
    {
        return rule_key.matches(current_key, deny);
    }

    r.access == request.access
}

impl PolicyStore {
    /// Authenticate and attribute a remote broker RPC from peer UID and caller
    /// PID, optionally verifying `/proc/<pid>/stat` start time and pinned
    /// sandbox session ID to prevent PID-reuse re-attribution.
    pub(crate) fn remote_context(
        &self,
        uid: u32,
        pid: u32,
        pid_start_time: Option<u64>,
        sandbox_session_id: Option<&str>,
    ) -> Result<ResolvedRequestContext, PolicydError> {
        if !enabled() || uid == 0 || proc_uid(pid) != Some(uid) {
            return Err(PolicydError::UnauthorizedRequest);
        }
        if let Some(expected_start) = pid_start_time
            && process_start_time_ticks(pid) != Some(expected_start)
        {
            return Err(PolicydError::UnauthorizedRequest);
        }
        let ctx = self.resolve_trusted_context(
            ClaimedPaths::default(),
            ProcessIds::new(pid, uid),
            sandbox_session_id,
        );
        if ctx.package.is_none()
            || ctx
                .sandbox_session_id
                .as_deref()
                .and_then(|id| self.session_owner_uid(id))
                != Some(uid)
            || sandbox_session_id
                .is_some_and(|expected| ctx.sandbox_session_id.as_deref() != Some(expected))
        {
            return Err(PolicydError::UnauthorizedRequest);
        }
        Ok(ctx)
    }

    /// The host rules a broker session enforces. Every file the session denies
    /// is listed with each host, so that nothing the broker pre-approves (its
    /// safe read prefixes) covers one.
    pub(crate) async fn session_remote_hosts(
        &self,
        merged: &Policy,
        ctx: &ResolvedRequestContext,
    ) -> RemoteHosts {
        let mut hosts = merged.broker_remote_hosts();
        let mut guard = self.inner.lock().await;
        let inner = &mut *guard;
        let ids =
            Self::deciding_ui_session_ids(&inner.ui_clients, &inner.ui_context_by_session, ctx);
        // Ordered, so that an unchanged session compares equal.
        let denied: BTreeSet<FilesystemRule> = ids
            .iter()
            .filter_map(|id| inner.session.session_remote_deny.get(*id))
            .flatten()
            .filter_map(|rule| match &rule.request.access {
                Access::File { path, access, .. } => Some(FilesystemRule::new(
                    rule.pattern.clone().unwrap_or_else(|| path.clone()),
                    *access,
                    "",
                )),
                _ => None,
            })
            .collect();
        drop(guard);
        for host in hosts.values_mut() {
            host.filesystem.deny.extend(denied.iter().cloned());
        }
        hosts
    }

    pub(super) async fn remote_verdict_with_policy(
        &self,
        policy: &Policy,
        ctx: &ResolvedRequestContext,
        request: &RemoteRequest,
        operation: Option<Operation>,
    ) -> Option<Verdict> {
        let result = policy_result(policy, request, operation);
        if result == Some(false) {
            return Some(Verdict::denied(VerdictSource::policy()));
        }
        let mut guard = self.inner.lock().await;
        let inner = &mut *guard;
        let ids =
            Self::deciding_ui_session_ids(&inner.ui_clients, &inner.ui_context_by_session, ctx);
        let decision = inner.session.remote_buckets().decision(
            &ids,
            |r| session_rule_matches(r, request, true),
            |r| session_rule_matches(r, request, false),
        );
        drop(guard);
        match decision {
            Some(DecisionAction::Deny) => Some(Verdict::denied(VerdictSource::policy())),
            Some(DecisionAction::Approve) => Some(Verdict::allowed(VerdictSource::Scope(
                ApprovalScope::Session,
            ))),
            None => result.map(|_| Verdict::allowed(VerdictSource::policy())),
        }
    }

    pub(in crate::store) async fn remote_verdict(
        &self,
        ctx: &ResolvedRequestContext,
        key: &PromptKey,
    ) -> Option<Verdict> {
        let policy = self.merged_for_worker(ctx);
        self.remote_verdict_with_policy(&policy, ctx, &key.request, key.operation)
            .await
    }

    pub(crate) async fn check_remote(
        &self,
        ctx: ResolvedRequestContext,
        destinations: Vec<String>,
        operation: Option<Operation>,
        access: Option<Access>,
        deny_paths: &[Cow<'_, Path>],
        probe: bool,
    ) -> RemoteCheckOutcome {
        let policy = self.merged_for_worker(&ctx);
        if policy.custody_failed
            || deny_paths
                .iter()
                .any(|rule| !agent_sandbox_core::remote::valid_rule_path(rule))
        {
            return RemoteCheckOutcome::decided(false, false);
        }
        let Some(mut access) = access else {
            let admitted = operation.is_some_and(|op| {
                policy.remote_host(&destinations).is_some_and(|host| {
                    !host.deny.contains(&op)
                        && (host.workspace.is_some()
                            || !deny_paths.iter().any(|rule| rule.starts_with(".")))
                })
            });
            return RemoteCheckOutcome::decided(admitted, true);
        };
        if let Access::File {
            home, workspace, ..
        }
        | Access::Device {
            home, workspace, ..
        } = &mut access
        {
            let Some(host) = policy.remote_host(&destinations) else {
                return RemoteCheckOutcome::decided(false, true);
            };
            *workspace = host.workspace_root(home);
            if workspace.is_none() && deny_paths.iter().any(|path| path.starts_with(".")) {
                return RemoteCheckOutcome::decided(false, true);
            }
        }
        if deny_paths.iter().any(|rule| access.matches_path_rule(rule)) {
            return RemoteCheckOutcome::decided(false, true);
        }
        let request = RemoteRequest {
            destinations,
            access,
        };
        if let Some(verdict) = self
            .remote_verdict_with_policy(&policy, &ctx, &request, operation)
            .await
        {
            return RemoteCheckOutcome::decided(verdict.allowed, true);
        }
        if probe {
            return RemoteCheckOutcome::miss();
        }
        if !self.args.interactive_approval {
            return RemoteCheckOutcome::decided(false, false);
        }
        let mut entries = request.destinations.clone();
        for name in policy.remote_hosts.keys() {
            let is_shared_or_glob =
                name.contains(' ') || agent_sandbox_core::contains_glob_syntax(name);
            if is_shared_or_glob
                && entry_matches(name, &request.destinations)
                && !entries.contains(name)
            {
                entries.push(name.clone());
            }
        }
        let key = PromptKey {
            request,
            entries,
            operation,
        };
        let allowed = match self.prompt_verdict(PendingKind::Remote { key }, ctx).await {
            PromptOutcome::Verdict(s) => s.verdict.allowed,
            PromptOutcome::Blocked(message) => {
                tracing::warn!(message);
                false
            }
        };
        RemoteCheckOutcome::decided(allowed, false)
    }
}
