//! Host-only remote policy decisions. The SSH front supplies neither a project
//! nor a session.

use std::{
    collections::HashMap,
    io::{self, Read, Write},
    os::unix::{fs::MetadataExt, net::UnixStream},
    path::{Path, PathBuf},
    time::Duration,
};

use agent_sandbox_core::{
    ApprovalScope, ApprovalTarget, FileAccess, FilesystemRule, NetworkRule, Policy, ProcessIds,
    ResolvedRequestContext, ResourceAccess, ResourceKind, ResourceRule, RpcReply, SandboxPaths,
    ScopeActionReply, SocketAccess, Verdict, VerdictSource, atomic_write_policy,
    merge_policy::load_policy_strict,
    remote::{
        Access, EgressRule, Operation, RemoteRequest, accepts_entry, endpoint_matches,
        entry_matches, path_matches,
    },
};
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

use super::{
    PolicyStore,
    decision_context::ContextKey,
    decisions::DecisionAction,
    pending::{ApprovalKind, Decision, PromptKind},
    scope_apply::{NoEffects, ScopeLadder},
    state::{PendingBoard, PolicyDecisionState, SessionState},
    types::{Pending, VerdictEntry},
};
use crate::error::PolicydError;

pub fn enabled() -> bool {
    std::env::var_os("AGENT_SANDBOX_REMOTE_HOSTS").is_some_and(|s| s == "1")
}

#[derive(Deserialize)]
struct Inventory {
    paths: Vec<PathBuf>,
    configs: Vec<PathBuf>,
    routes: Vec<NetworkRule>,
}

// Only the user service runs ssh -G. Its reply can add denies, never grants.
pub(super) fn apply_custody(
    uid: u32,
    sources: &[Option<PathBuf>],
    ctx: &ResolvedRequestContext,
    policy: &mut Policy,
) -> io::Result<()> {
    for (index, source) in sources.iter().enumerate() {
        if let Some(path) = source {
            load_policy_strict(
                path,
                if index >= 4 {
                    ctx.paths.project_root()
                } else {
                    None
                },
            )?;
        }
    }
    let root = PathBuf::from(format!("/run/user/{uid}/agent-sandbox-ssh"));
    let mut socket = UnixStream::connect(root.join("remote.sock"))?;
    if getsockopt(&socket, PeerCredentials)?.uid() != uid {
        return Err(io::Error::other("wrong SSH broker uid"));
    }
    let timeout = Some(Duration::from_secs(10));
    socket.set_read_timeout(timeout)?;
    socket.set_write_timeout(timeout)?;
    serde_json::to_writer(&socket, &policy.remote_destinations().collect::<Vec<_>>())?;
    socket.write_all(b"\n")?;
    let inventory: Inventory = serde_json::from_reader(socket.take(1 << 20))?;
    policy.network.direct.deny.extend(inventory.routes);
    for path in inventory.paths {
        if !path.is_absolute() || agent_sandbox_core::contains_glob_syntax(&path.to_string_lossy())
        {
            return Err(io::Error::other("invalid custody path"));
        }
        policy.filesystem.deny.push(FilesystemRule::new(
            &path,
            FileAccess::All,
            "SSH credential custody",
        ));
        policy.resources.deny.push(ResourceRule::new(
            ResourceKind::UnixSocket,
            path,
            ResourceAccess::Socket(SocketAccess::All),
            "SSH credential custody",
        ));
    }
    for path in inventory.configs.into_iter().chain([root.clone()]) {
        policy.filesystem.deny.push(FilesystemRule::new(
            path,
            FileAccess::Write,
            "SSH configuration",
        ));
    }
    for name in ["remote.sock", "agent.sock"] {
        policy.resources.allow.push(ResourceRule::new(
            ResourceKind::UnixSocket,
            root.join(name),
            ResourceAccess::Socket(SocketAccess::Connect),
            "SSH front",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub(super) struct PromptKey {
    pub(super) request: RemoteRequest,
    pub(super) entries: Vec<String>,
    operation: Option<Operation>,
}

/// Remote access waiting for the local UI.
#[derive(Clone)]
pub struct PendingRemote {
    pub(super) id: String,
    pub(super) created_at: f64,
    pub(super) ctx: ResolvedRequestContext,
    pub(super) key: PromptKey,
}

fn file_access_matches(rule: FileAccess, access: FileAccess, deny: bool) -> bool {
    (rule.covers(access) && (deny || rule != FileAccess::Write || access != FileAccess::ReadWrite))
        || (deny && access == FileAccess::ReadWrite && rule == FileAccess::Read)
}

fn file_matches(rule: &FilesystemRule, target: &Access, access: FileAccess, deny: bool) -> bool {
    file_access_matches(rule.access, access, deny) && target.matches_path_rule(&rule.path)
}

// Only mirror the launcher's store grant, never other local roots such as /tmp.
fn store_read_allowed(policy: &Policy, path: &Path) -> bool {
    let store = Path::new("/nix/store");
    path.starts_with(store)
        && policy
            .filesystem
            .allow
            .iter()
            .any(|r| r.path == store && r.access.covers(FileAccess::Read))
        && !policy
            .filesystem
            .deny
            .iter()
            .any(|r| r.access.covers(FileAccess::Read) && path_matches(&r.path, path))
}

fn policy_result(
    policy: &Policy,
    request: &RemoteRequest,
    operation: Option<Operation>,
) -> Option<bool> {
    if policy.custody_failed {
        return Some(false);
    }
    if let Access::Key { key } = &request.access {
        if operation.is_some()
            || !request.destinations.is_empty()
            || policy.ssh_keys.deny.contains(key)
        {
            return Some(false);
        }
        return policy.ssh_keys.allow.contains(key).then_some(true);
    }
    let Some(host) = policy.remote_host(&request.destinations) else {
        return Some(false);
    };
    if operation.is_none_or(|kind| host.deny.contains(&kind)) {
        return Some(false);
    }
    match &request.access {
        Access::Device {
            path,
            home,
            workspace,
            access,
        } => {
            let matches = |rule: &ResourceRule, deny: bool| {
                path_matches(&rule.path, path)
                    && (rule.access.covers(*access) || (deny && access.covers(rule.access)))
            };
            if access.kind() != ResourceKind::Device
                || host.workspace_root(home) != *workspace
                || !home.is_absolute()
                || !path.starts_with("/dev")
                || host.resources.deny.iter().any(|r| matches(r, true))
                || host.filesystem.deny.iter().any(|r| {
                    let mode = match access {
                        ResourceAccess::Device(agent_sandbox_core::DeviceAccess::Read) => {
                            FileAccess::Read
                        }
                        ResourceAccess::Device(agent_sandbox_core::DeviceAccess::Write) => {
                            FileAccess::Write
                        }
                        _ => FileAccess::ReadWrite,
                    };
                    file_matches(r, &request.access, mode, true)
                })
            {
                return Some(false);
            }
            host.resources
                .allow
                .iter()
                .any(|r| matches(r, false))
                .then_some(true)
        }
        Access::Http { request, ip, names } => {
            let authority = &request.url.authority;
            let matches = |rule: &agent_sandbox_core::HttpRule| {
                rule.target().is_ok_and(|target| target.matches(request))
            };
            let bound = match authority.host() {
                agent_sandbox_core::HttpHost::Ip(addr) => addr == ip,
                agent_sandbox_core::HttpHost::Dns(host) => {
                    names.iter().any(|name| name == host.as_ref())
                }
            };
            if !bound
                || request.session.is_some()
                || names.len() > agent_sandbox_core::hosts::MAX_ALIASES
                || names
                    .iter()
                    .any(|name| !agent_sandbox_core::hosts::is_displayable_hostname(name))
                || host.network.direct.deny.iter().any(|rule| {
                    rule.port == authority.port().get()
                        && endpoint_matches(&rule.host, *ip, names, true)
                })
                || host.network.http.deny.iter().any(matches)
            {
                return Some(false);
            }
            host.network.http.allow.iter().any(matches).then_some(true)
        }
        Access::File {
            path,
            home,
            workspace,
            access,
        } => {
            if !home.is_absolute()
                || host.workspace_root(home) != *workspace
                || !path.is_absolute()
                || host
                    .filesystem
                    .deny
                    .iter()
                    .any(|r| file_matches(r, &request.access, *access, true))
            {
                return Some(false);
            }
            (host
                .filesystem
                .allow
                .iter()
                .any(|r| file_matches(r, &request.access, *access, false))
                || (*access == FileAccess::Read && store_read_allowed(policy, path)))
            .then_some(true)
        }
        Access::Connect {
            host: ip,
            port,
            names,
            ..
        } => {
            if *port == 0
                || names.len() > agent_sandbox_core::hosts::MAX_ALIASES
                || names
                    .iter()
                    .any(|name| !agent_sandbox_core::hosts::is_displayable_hostname(name))
            {
                return Some(false);
            }
            // A shared address cannot identify which name the program meant.
            let matches = |r: &NetworkRule, deny: bool| {
                r.port == *port && endpoint_matches(&r.host, *ip, names, deny)
            };
            if host.network.direct.deny.iter().any(|r| matches(r, true)) {
                Some(false)
            } else {
                host.network
                    .direct
                    .allow
                    .iter()
                    .any(|r| matches(r, false))
                    .then_some(true)
            }
        }
        Access::Key { .. } => unreachable!(),
    }
}

impl PolicyStore {
    pub(crate) fn remote_context(
        &self,
        uid: u32,
        pid: u32,
    ) -> Result<ResolvedRequestContext, PolicydError> {
        if !enabled()
            || uid == 0
            || !std::fs::metadata(format!("/proc/{pid}")).is_ok_and(|m| m.uid() == uid)
        {
            return Err(PolicydError::UnauthorizedRequest);
        }
        let ctx = self.resolve_trusted_context(&ResolvedRequestContext::new(
            SandboxPaths::default(),
            ProcessIds::new(pid, uid),
            None,
        ));
        if ctx.package.is_none()
            || ctx
                .sandbox_session_id
                .as_deref()
                .and_then(|id| self.session_owner_uid(id))
                != Some(uid)
        {
            return Err(PolicydError::UnauthorizedRequest);
        }
        Ok(ctx)
    }

    async fn remote_verdict(
        &self,
        ctx: &ResolvedRequestContext,
        key: &PromptKey,
    ) -> Option<Verdict> {
        let policy = Self::blocking(|| self.merged_for(ctx));
        let result = policy_result(&policy, &key.request, key.operation);
        if result == Some(false) {
            return Some(Verdict::denied(VerdictSource::policy()));
        }
        let mut inner = self.inner.lock().await;
        let ids = Self::deciding_ui_session_ids(&inner, ctx);
        let matches = |rule: &RemoteSessionRule, deny: bool| {
            let r = &rule.request;
            if !rule.entry.as_deref().map_or_else(
                || r.destinations == key.request.destinations,
                |entry| entry_matches(entry, &key.request.destinations),
            ) {
                return false;
            }
            if let Access::Http { request, .. } = &r.access
                && let Access::Http {
                    request: current, ..
                } = &key.request.access
            {
                return match &rule.egress {
                    Some(EgressRule::Http(target)) => target.matches(current),
                    _ => request == current,
                };
            }
            let matches_path = |path: &Path, current: &Path| {
                rule.pattern.as_deref().map_or_else(
                    || path == current,
                    |p| key.request.access.matches_path_rule(p),
                )
            };
            if let Access::File { path, access, .. } = &r.access
                && let Access::File {
                    path: current,
                    access: rights,
                    ..
                } = &key.request.access
            {
                return file_access_matches(*access, *rights, deny) && matches_path(path, current);
            }
            if let Access::Device { path, access, .. } = &r.access
                && let Access::Device {
                    path: current,
                    access: rights,
                    ..
                } = &key.request.access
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
                } = &key.request.access
            {
                if let Some(EgressRule::Host(pattern)) = &rule.egress {
                    return port == target && endpoint_matches(pattern, *address, current, deny);
                }
                return port == target
                    && match names.as_slice() {
                        [name] => (deny || current.len() == 1) && current.contains(name),
                        _ => host == address,
                    };
            }
            r.access == key.request.access
        };
        match inner.session.remote_buckets().decision(
            &ids,
            |r| matches(r, true),
            |r| matches(r, false),
        ) {
            Some(DecisionAction::Deny) => Some(Verdict::denied(VerdictSource::policy())),
            Some(DecisionAction::Approve) => Some(Verdict::allowed(VerdictSource::Scope(
                ApprovalScope::Session,
            ))),
            None => result.map(|_| Verdict::allowed(VerdictSource::policy())),
        }
    }

    pub(crate) async fn check_remote(
        &self,
        ctx: ResolvedRequestContext,
        destinations: Vec<String>,
        operation: Option<Operation>,
        access: Option<Access>,
        deny_paths: &[PathBuf],
        probe: bool,
    ) -> Option<bool> {
        let policy = Self::blocking(|| self.merged_for(&ctx));
        if policy.custody_failed
            || deny_paths
                .iter()
                .any(|rule| !agent_sandbox_core::remote::valid_rule_path(rule))
        {
            return Some(false);
        }
        let Some(mut access) = access else {
            return Some(operation.is_some_and(|op| {
                policy.remote_host(&destinations).is_some_and(|host| {
                    !host.deny.contains(&op)
                        && (host.workspace.is_some()
                            || !deny_paths.iter().any(|rule| rule.starts_with(".")))
                })
            }));
        };
        if let Access::File {
            home, workspace, ..
        }
        | Access::Device {
            home, workspace, ..
        } = &mut access
        {
            let Some(host) = policy.remote_host(&destinations) else {
                return Some(false);
            };
            *workspace = host.workspace_root(home);
            if workspace.is_none() && deny_paths.iter().any(|path| path.starts_with(".")) {
                return Some(false);
            }
        }
        if deny_paths.iter().any(|rule| access.matches_path_rule(rule)) {
            return Some(false);
        }
        let mut entries = destinations.clone();
        entries.extend(
            policy
                .remote_hosts
                .keys()
                .filter(|name| {
                    name.contains(' ')
                        && name
                            .split(' ')
                            .any(|alias| destinations.iter().any(|d| d == alias))
                })
                .cloned(),
        );
        let key = PromptKey {
            request: RemoteRequest {
                destinations,
                access,
            },
            entries,
            operation,
        };
        if let Some(verdict) = self.remote_verdict(&ctx, &key).await {
            return Some(verdict.allowed);
        }
        if probe {
            return None;
        }
        if !self.args.interactive_approval {
            return Some(false);
        }
        Some(self.prompt::<RemoteApproval>(key, &ctx).await)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct RemoteSessionRule {
    #[serde(flatten)]
    request: RemoteRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    entry: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pattern: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    egress: Option<EgressRule>,
}

pub(super) struct RemoteTarget {
    entry: Option<String>,
    pattern: Option<PathBuf>,
    egress: Option<EgressRule>,
}

impl RemoteTarget {
    fn anchor_global_path(&mut self, access: &Access) {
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
            *path = agent_sandbox_core::contract_home_path(root, Some(home)).join(suffix);
        }
    }
}

fn save(
    path: &Path,
    home: Option<&Path>,
    owner: Option<u32>,
    request: &RemoteRequest,
    target: &RemoteTarget,
    allow: bool,
    comment: &str,
) -> io::Result<()> {
    let mut policy = load_policy_strict(path, None)?.unwrap_or_default();
    let host = || {
        target
            .entry
            .as_deref()
            .ok_or_else(|| io::Error::other("missing SSH destination"))
    };
    let rule_path = || {
        target
            .pattern
            .clone()
            .or_else(|| request.access.literal_rule_path())
            .ok_or_else(|| io::Error::other("missing remote path"))
    };
    match &request.access {
        Access::Device { access, .. } => {
            let resources = &mut policy
                .remote_hosts
                .entry(host()?.to_owned())
                .or_default()
                .resources;
            let rule = ResourceRule::new(ResourceKind::Device, rule_path()?, *access, comment);
            if allow {
                resources.allow.push(rule);
            } else {
                resources.deny.push(rule);
            }
        }
        Access::Http { request, .. } => {
            if target.egress.is_none()
                && let agent_sandbox_core::HttpTarget::Path(path) = &request.url.target
                && agent_sandbox_core::contains_glob_syntax(path.as_str())
            {
                return Err(io::Error::other(
                    "cannot persist a literal request path as a wildcard rule",
                ));
            }
            let http = &mut policy
                .remote_hosts
                .entry(host()?.to_owned())
                .or_default()
                .network
                .http;
            let rule = if let Some(EgressRule::Http(edited)) = &target.egress {
                agent_sandbox_core::HttpRule::from_url(
                    edited
                        .method
                        .to_methods()
                        .iter()
                        .map(|m| m.as_str().to_owned())
                        .collect(),
                    &edited.url,
                    Some(comment.to_owned()),
                )
            } else {
                agent_sandbox_core::HttpRule::from_url(
                    vec![request.method.as_str().to_owned()],
                    &request.url,
                    Some(comment.to_owned()),
                )
            };
            if allow {
                http.allow.push(rule);
            } else {
                http.deny.push(rule);
            }
        }
        Access::Key { key } => {
            let keys = &mut policy.ssh_keys;
            if allow {
                keys.allow.push(key.clone());
            } else {
                keys.deny.push(key.clone());
            }
        }
        Access::File { access, .. } => {
            let fs = &mut policy
                .remote_hosts
                .entry(host()?.to_owned())
                .or_default()
                .filesystem;
            let rule = FilesystemRule::new(rule_path()?, *access, comment);
            if allow {
                fs.allow.push(rule);
            } else {
                fs.deny.push(rule);
            }
        }
        Access::Connect {
            host: ip,
            port,
            names,
            ..
        } => {
            let net = &mut policy
                .remote_hosts
                .entry(host()?.to_owned())
                .or_default()
                .network
                .direct;
            let target = match (&target.egress, names.as_slice()) {
                (Some(EgressRule::Host(pattern)), _) => pattern.clone(),
                (_, [name]) => name.clone(),
                _ => ip.to_string(),
            };
            let rule = NetworkRule::new(target, *port, comment);
            if allow {
                net.allow.push(rule);
            } else {
                net.deny.push(rule);
            }
        }
    }
    atomic_write_policy(path, &policy, home, owner, None)
}

pub(super) struct RemoteApproval;
impl ApprovalKind for RemoteApproval {
    type Key = PromptKey;
    type Pending = PendingRemote;
    type Target = RemoteTarget;

    const FAILED_APPROVAL_BLOCKS: bool = false;

    fn into_pending(p: PendingRemote) -> Pending {
        Pending::Remote(p)
    }

    fn id(p: &PendingRemote) -> &str {
        &p.id
    }

    fn ctx(p: &PendingRemote) -> &ResolvedRequestContext {
        &p.ctx
    }

    fn key(p: &PendingRemote) -> PromptKey {
        p.key.clone()
    }

    async fn decided_verdict(store: &PolicyStore, p: &PendingRemote) -> Option<Verdict> {
        store.remote_verdict(&p.ctx, &p.key).await
    }

    async fn finish(store: &PolicyStore, id: &str, key: ContextKey<PromptKey>, verdict: Verdict) {
        store.finish_prompt::<Self>(id, key, verdict).await;
    }

    fn approval_target(p: &PendingRemote, d: &Decision) -> Result<RemoteTarget, PolicydError> {
        let network = |entry: Option<&String>, rule: EgressRule| {
            if !accepts_entry(&p.key.entries, entry.map(String::as_str))
                || !rule.covers(&p.key.request.access)
            {
                return Err(PolicydError::InvalidDecisionTarget);
            }
            Ok(RemoteTarget {
                entry: entry.cloned(),
                pattern: None,
                egress: Some(rule),
            })
        };
        match &d.target {
            Some(ApprovalTarget::RemoteNetwork { entry, rule }) => {
                network(Some(entry), rule.clone())
            }
            Some(ApprovalTarget::Http { target }) => network(
                p.key.entries.first(),
                EgressRule::Http(Box::new(target.clone())),
            ),
            Some(ApprovalTarget::NetworkHost { host }) => {
                network(p.key.entries.first(), EgressRule::Host(host.clone()))
            }
            None => Ok(RemoteTarget {
                entry: p.key.entries.first().cloned(),
                pattern: None,
                egress: None,
            }),
            Some(ApprovalTarget::Remote { entry, path })
                if accepts_entry(&p.key.entries, entry.as_deref())
                    && path
                        .as_deref()
                        .is_none_or(|rule| p.key.request.access.accepts_rule_path(rule)) =>
            {
                Ok(RemoteTarget {
                    entry: entry.clone(),
                    pattern: path.clone(),
                    egress: None,
                })
            }
            _ => Err(PolicydError::InvalidDecisionTarget),
        }
    }

    fn decided_key(p: &PendingRemote, _: &RemoteTarget) -> PromptKey {
        Self::key(p)
    }

    fn once_reply(p: &PendingRemote, _: RemoteTarget) -> ScopeActionReply {
        ScopeActionReply::Remote {
            ok: true,
            remote: p.key.request.clone(),
            scope: ApprovalScope::Once.to_string(),
            path: None,
        }
    }

    async fn apply_scope(
        store: &PolicyStore,
        p: &PendingRemote,
        mut target: RemoteTarget,
        d: Decision,
    ) -> RpcReply {
        let wire = PolicyStore::scope_wire_for_context(d.wire, &p.ctx);
        let request = &p.key.request;
        if matches!(
            d.scope,
            ApprovalScope::Global | ApprovalScope::GlobalPackage
        ) {
            target.anchor_global_path(&request.access);
        }
        let ladder = ScopeLadder {
            action: d.action,
            key: &RemoteSessionRule {
                request: request.clone(),
                entry: target.entry.clone(),
                egress: target.egress.clone(),
                pattern: target.pattern.clone().or_else(|| {
                    if d.scope == ApprovalScope::Session
                        && target.entry.as_ref().is_some_and(|key| {
                            key.contains(' ') || agent_sandbox_core::contains_glob_syntax(key)
                        })
                    {
                        request.access.literal_rule_path()
                    } else {
                        None
                    }
                }),
            },
            bucket: SessionState::remote_buckets,
            effects: NoEffects,
            scope: d.scope,
            session_id: wire.session_id.as_deref(),
            package: wire.package.as_deref(),
            paths: &wire.paths,
            project_log: Some("project SSH policy saved"),
            project_package_log: Some("project package SSH policy saved"),
        };
        match store
            .apply_scope_ladder(ladder, &mut |path, home| {
                save(
                    path,
                    home,
                    wire.owner_uid,
                    request,
                    &target,
                    d.action == DecisionAction::Approve,
                    wire.comment.as_deref().unwrap_or(d.scope.as_str()),
                )
            })
            .await
        {
            Ok(applied) => RpcReply::ScopeAction(ScopeActionReply::Remote {
                ok: true,
                remote: request.clone(),
                scope: d.scope.to_string(),
                path: applied.policy_path,
            }),
            Err(e) => e.into(),
        }
    }
}
impl PromptKind for RemoteApproval {
    type Reply = bool;

    const APPROVAL_NAME: &'static str = "remote access";
    const ID_PREFIX: &'static str = "remote";
    const NO_UI: &'static str = "no SSH approval UI";
    const TIMED_OUT: &'static str = "SSH access approval timed out";
    const TOO_MANY_WAITERS: &'static str = "too many SSH access requests";
    const VERDICT_TTL: Duration = Duration::ZERO;

    fn waiters(board: &mut PendingBoard) -> &mut HashMap<String, Vec<oneshot::Sender<bool>>> {
        &mut board.remote_futures
    }

    fn verdict_cache(
        state: &mut PolicyDecisionState,
    ) -> &mut HashMap<ContextKey<PromptKey>, VerdictEntry> {
        &mut state.remote_verdict_cache
    }

    fn same_prompt(_: &Pending, _: &PromptKey, _: &ResolvedRequestContext) -> bool {
        false
    }

    fn new_pending(
        id: String,
        created_at: f64,
        key: &PromptKey,
        ctx: &ResolvedRequestContext,
    ) -> Pending {
        Pending::Remote(PendingRemote {
            id,
            created_at,
            key: key.clone(),
            ctx: ctx.clone(),
        })
    }

    fn reply(_: &PromptKey, verdict: Verdict) -> bool {
        verdict.allowed
    }

    fn blocked(_: &PromptKey, message: &str) -> bool {
        tracing::warn!(message);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_edited_egress_rules_reopen_with_the_chosen_scope() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.json");
        std::fs::write(&path, r#"{"remote_hosts":{"worker1 worker2 spare":{}}}"#).unwrap();
        let ip = std::net::Ipv4Addr::LOCALHOST.into();
        let connect = |names: Vec<String>, port| Access::Connect {
            host: ip,
            names,
            port,
            review: None,
        };
        let http = |method, url| Access::Http {
            request: Box::new(
                agent_sandbox_core::HttpRequest::parse_absolute(method, url).unwrap(),
            ),
            ip,
            names: vec!["repo.test".into()],
        };
        let save_rule = |access, rule: EgressRule| {
            assert!(rule.covers(&access));
            let request = RemoteRequest {
                destinations: vec!["worker1".into()],
                access,
            };
            let target = RemoteTarget {
                entry: Some("worker*".into()),
                pattern: None,
                egress: Some(rule),
            };
            save(&path, None, None, &request, &target, true, "test").unwrap();
        };
        save_rule(
            connect(vec!["repo.test".into()], 1234),
            EgressRule::Host("*.test".into()),
        );
        save_rule(
            http("GET", "https://repo.test/pkg/a"),
            EgressRule::Http(Box::new(
                agent_sandbox_core::HttpRuleTarget::new(
                    agent_sandbox_core::HttpMethodMatcher::All,
                    agent_sandbox_core::HttpUrl::parse_pattern("https://repo.test/pkg/**").unwrap(),
                )
                .unwrap(),
            )),
        );
        let policy = load_policy_strict(&path, None).unwrap().unwrap();
        let check = |alias: &str, access| {
            policy_result(
                &policy,
                &RemoteRequest {
                    destinations: vec![alias.into()],
                    access,
                },
                Some(Operation::Exec),
            )
        };
        assert_eq!(
            check("worker2", connect(vec!["other.test".into()], 1234)),
            Some(true)
        );
        assert_eq!(
            check(
                "worker2",
                connect(vec!["other.test".into(), "outside.org".into()], 1234)
            ),
            None
        );
        assert_eq!(
            check("worker2", connect(vec!["other.test".into()], 1235)),
            None
        );
        assert_eq!(
            check("worker2", http("POST", "https://repo.test/pkg/b")),
            Some(true)
        );
        assert_eq!(
            check("worker2", http("GET", "https://repo.test/private")),
            None
        );
        assert_eq!(check("spare", http("GET", "https://repo.test/pkg/b")), None);
    }

    #[test]
    fn remote_http_and_device_scopes_persist_without_widening_to_other_rights() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.json");
        let request = |access| RemoteRequest {
            destinations: vec!["worker".into()],
            access,
        };
        let device = |access| {
            request(Access::Device {
                path: "/dev/nvidia0".into(),
                home: "/cluster/user".into(),
                workspace: None,
                access: ResourceAccess::Device(access),
            })
        };
        let http = |method, names| {
            request(Access::Http {
                request: Box::new(
                    agent_sandbox_core::HttpRequest::parse_absolute(
                        method,
                        "https://repo.test/pkg",
                    )
                    .unwrap(),
                ),
                ip: std::net::Ipv4Addr::LOCALHOST.into(),
                names,
            })
        };
        let get = http("GET", vec!["repo.test".into()]);
        let read = device(agent_sandbox_core::DeviceAccess::Read);
        let target = RemoteTarget {
            entry: Some("worker".into()),
            pattern: None,
            egress: None,
        };
        for req in [&get, &read] {
            save(&path, None, None, req, &target, true, "approved").unwrap();
        }
        let policy = load_policy_strict(&path, None).unwrap().unwrap();
        let check = |req: &RemoteRequest| policy_result(&policy, req, Some(Operation::Exec));
        assert_eq!(check(&get), Some(true));
        assert_eq!(check(&http("POST", vec!["repo.test".into()])), None);
        assert_eq!(check(&http("GET", vec![])), Some(false));
        assert_eq!(check(&read), Some(true));
        assert_eq!(
            check(&device(agent_sandbox_core::DeviceAccess::ReadWrite)),
            None
        );
    }

    #[test]
    fn remote_global_glob_is_bound_to_the_approved_directory() {
        let mut target = RemoteTarget {
            entry: Some("worker".into()),
            pattern: Some("./results/**".into()),
            egress: None,
        };
        let file = |root: &str| Access::File {
            path: Path::new(root).join("results/bench"),
            home: "/data/team[1]".into(),
            workspace: Some(root.into()),
            access: FileAccess::Read,
        };
        let approved = file("/data/team[1]/one");
        target.anchor_global_path(&approved);
        let pattern = target.pattern.unwrap();
        assert_eq!(pattern, Path::new("~/one/results/**"));
        assert!(approved.matches_path_rule(&pattern));
        assert!(!file("/data/team[1]/two").matches_path_rule(&pattern));
    }

    #[test]
    fn remote_saved_paths_distinguish_edited_patterns_from_literal_filenames() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.json");
        let read = |name: &str| RemoteRequest {
            destinations: vec!["worker".into()],
            access: Access::File {
                path: name.into(),
                home: "/data".into(),
                workspace: None,
                access: FileAccess::Read,
            },
        };
        let mut target = RemoteTarget {
            entry: Some("worker".into()),
            pattern: None,
            egress: None,
        };
        let literal = read(r"/data/*?[x]{a,b}\file");
        save(&path, None, None, &literal, &target, true, "literal").unwrap();
        target.entry = Some("work*".into());
        target.pattern = Some("~/src/**/*.{rs,c}".into());
        save(
            &path,
            None,
            None,
            &read("/data/src/a.rs"),
            &target,
            true,
            "sources",
        )
        .unwrap();
        let policy = load_policy_strict(&path, Some(dir.path()))
            .unwrap()
            .unwrap();
        let rules = &policy.remote_hosts["work*"].filesystem.allow;
        assert!(
            policy.remote_hosts["worker"].filesystem.allow[0]
                .path
                .starts_with("~")
        );
        assert!(
            rules
                .iter()
                .any(|rule| rule.path == Path::new("~/src/**/*.{rs,c}"))
        );
        let check = |req: &RemoteRequest| policy_result(&policy, req, Some(Operation::Exec));
        assert_eq!(check(&literal), Some(true));
        assert_eq!(check(&read("/data/otherxafile")), None);
        assert_eq!(check(&read("/data/src/sub/b.c")), Some(true));
        assert_eq!(check(&read("/data/src/sub/b.txt")), None);
        assert_eq!(check(&read("/src/sub/b.c")), None);
        let other = |path: &str| RemoteRequest {
            destinations: vec!["worker2".into()],
            access: Access::File {
                path: path.into(),
                home: "/cluster/bob".into(),
                workspace: None,
                access: FileAccess::Read,
            },
        };
        assert_eq!(check(&other("/cluster/bob/src/b.c")), Some(false));
        let configured = agent_sandbox_core::merge_policy::parse_policy(
            r#"{"remote_hosts":{"worker2":{"filesystem":{"deny":[{"path":"~/src/secret.c","access":"read"}]}}}}"#,
        ).unwrap();
        let merged = agent_sandbox_core::merge_layers(&[configured, policy]);
        let check_other = |path| policy_result(&merged, &other(path), Some(Operation::Exec));
        assert_eq!(check_other("/cluster/bob/src/b.c"), Some(true));
        assert_eq!(check_other("/cluster/bob/src/secret.c"), Some(false));
    }

    #[test]
    fn remote_store_inherits_only_reads_and_respects_both_deny_lists() {
        let policy = agent_sandbox_core::merge_policy::parse_policy(r#"{
          "filesystem":{"allow":[{"path":"/nix/store","access":"all"},{"path":"/tmp","access":"all"}],
                        "deny":[{"path":"/nix/store/**/.agent-sandbox{,/**}","access":"all"}]},
          "remote_hosts":{"worker":{"filesystem":{"deny":[{"path":"/nix/store/secret","access":"read"}]}}}
        }"#).unwrap();
        let allowed = |path: &str, access| {
            policy_result(
                &policy,
                &RemoteRequest {
                    destinations: vec!["worker".into()],
                    access: Access::File {
                        path: path.into(),
                        home: "/srv/account".into(),
                        workspace: None,
                        access,
                    },
                },
                Some(Operation::Exec),
            ) == Some(true)
        };
        assert!(allowed("/nix/store/pkg/lib/libc.so", FileAccess::Read));
        assert!(!allowed(
            "/nix/store/pkg/lib/libc.so",
            FileAccess::ReadWrite
        ));
        assert!(!allowed("/nix/store/secret/lib.so", FileAccess::Read));
        assert!(!allowed(
            "/nix/store/source/.agent-sandbox/policy.json",
            FileAccess::Read
        ));
        assert!(!allowed("/tmp/input", FileAccess::Read));
    }

    #[tokio::test]
    async fn remote_session_glob_is_validated_and_scoped_to_matching_hosts() {
        use crate::{
            store::types::{UiClient, UiSessionContext},
            wire::{PendingDecision, ScopeWire},
        };

        let dir = tempfile::tempdir().unwrap();
        let policy = dir.path().join("policy.json");
        std::fs::write(&policy, r#"{"remote_hosts":{"worker worker2 spare":{}}}"#).unwrap();
        let store = PolicyStore::new(crate::store::test_args(
            dir.path().join("host"),
            dir.path().join("sandbox"),
            policy,
            dir.path().join("export"),
            Duration::from_secs(2),
            false,
        ));
        let ctx = ResolvedRequestContext::new(
            SandboxPaths::new(dir.path(), dir.path(), dir.path()),
            ProcessIds::default(),
            None,
        );
        let file = |path: &str| Access::File {
            path: path.into(),
            home: "/data".into(),
            workspace: None,
            access: FileAccess::Read,
        };
        let mut inner = store.inner.lock().await;
        let ui = tokio::net::UnixStream::pair().unwrap();
        inner.ui_clients.insert(1, UiClient {
            session_id: "ui".into(),
            writer: std::sync::Arc::new(tokio::sync::Mutex::new(ui.0.into_split().1)),
        });
        inner
            .ui_context_by_session
            .insert("ui".into(), UiSessionContext {
                cwd: Some(dir.path().into()),
                project_root: Some(dir.path().into()),
                client_id: 1,
                ..Default::default()
            });
        inner.pending.pending.insert(
            "file".into(),
            Pending::Remote(PendingRemote {
                id: "file".into(),
                created_at: 0.0,
                ctx: ctx.clone(),
                key: PromptKey {
                    request: RemoteRequest {
                        destinations: vec!["worker".into()],
                        access: file("/data/a.csv"),
                    },
                    entries: vec!["worker".into()],
                    operation: Some(Operation::Exec),
                },
            }),
        );
        drop(inner);
        let approve = |entry: &str, path: &str| {
            store.apply_pending_decision(
                PendingDecision {
                    pending_id: "file".into(),
                    scope: ApprovalScope::Session,
                    target: Some(ApprovalTarget::Remote {
                        entry: Some(entry.into()),
                        path: Some(path.into()),
                    }),
                    wire: ScopeWire {
                        paths: ctx.paths.clone(),
                        session_id: Some("ui".into()),
                        owner_uid: None,
                        sandbox_session_id: None,
                        package: None,
                        comment: None,
                    },
                    client_id: 1,
                    approver_uid: None,
                },
                DecisionAction::Approve,
            )
        };
        assert!(!approve("spare*", "~/*.csv").await.scope_succeeded());
        assert!(!approve("worker*", "~/*.txt").await.scope_succeeded());
        assert!(approve("worker*", "~/*.csv").await.scope_succeeded());
        let check = |host: &str, path: &str| {
            store.check_remote(
                ctx.clone(),
                vec![host.into()],
                Some(Operation::Exec),
                Some(file(path)),
                &[],
                false,
            )
        };
        assert_eq!(check("worker", "/data/b.csv").await, Some(true));
        assert_eq!(check("worker2", "/data/b.csv").await, Some(true));
        assert_eq!(check("worker3", "/data/b.csv").await, Some(false));
        assert_eq!(check("worker", "/data/sub/c.csv").await, Some(false));
        assert_eq!(check("spare", "/data/b.csv").await, Some(false));
    }

    #[tokio::test]
    async fn remote_rules_are_isolated_and_denies_win_across_aliases() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.json");
        std::fs::write(
            &path,
            r#"{
          "remote_hosts":{
            "worker spare":{
              "filesystem":{"allow":[{"path":"/data/**","access":"all"}]},
              "network":{"direct":{"allow":[{"host":"127.0.0.1","port":8080},{"host":"service.test","port":443}]}}
            },
            "alias":{
              "deny":["sftp"],
              "filesystem":{"deny":[{"path":"/data/{private,secret}/[a-z]*","access":"read"}]},
              "network":{"direct":{"deny":[{"host":"127.0.0.1","port":8080},{"host":"blocked.test","port":8080}]}}
            }
          }
        }"#,
        )
        .unwrap();
        let store = PolicyStore::new(crate::store::test_args(
            dir.path().join("host"),
            dir.path().join("sandbox"),
            path,
            dir.path().join("export"),
            Duration::from_secs(2),
            false,
        ));
        let ctx = ResolvedRequestContext::new(
            SandboxPaths::default(),
            ProcessIds::from_options(None, None),
            None,
        );
        let check = async |names: &str, operation, access| {
            store
                .check_remote(
                    ctx.clone(),
                    names.split(' ').map(str::to_owned).collect(),
                    Some(operation),
                    access,
                    &[],
                    false,
                )
                .await
                .unwrap()
        };
        let file = |path: &str| {
            Some(Access::File {
                path: path.into(),
                home: "/srv/account".into(),
                workspace: None,
                access: FileAccess::ReadWrite,
            })
        };
        let endpoint = Some(Access::Connect {
            host: std::net::Ipv4Addr::LOCALHOST.into(),
            names: vec!["service.test".into()],
            review: None,
            port: 8080,
        });
        assert!(check("worker alias", Operation::Exec, None).await);
        assert!(!check("worker alias", Operation::Sftp, None).await);
        assert!(!check("unlisted", Operation::Exec, None).await);
        assert!(check("worker alias", Operation::Exec, file("/data/input")).await);
        assert!(!check("worker alias", Operation::Exec, file("/data/private/input")).await);
        assert!(
            check(
                "worker alias",
                Operation::Exec,
                file("/data/private/nested/input")
            )
            .await
        );
        assert!(!check("worker", Operation::Exec, file("/database")).await);
        assert!(!check("worker alias", Operation::Exec, endpoint.clone()).await);
        assert!(check("spare", Operation::Exec, endpoint).await);
        let probe = |port| {
            store.check_remote(
                ctx.clone(),
                vec!["alias".into()],
                Some(Operation::Exec),
                Some(Access::Connect {
                    host: std::net::Ipv4Addr::LOCALHOST.into(),
                    port,
                    names: vec![],
                    review: None,
                }),
                &[],
                true,
            )
        };
        assert_eq!(probe(8080).await, Some(false));
        assert_eq!(probe(18080).await, None);
        let connect = |names: &[&str], port| {
            Some(Access::Connect {
                host: std::net::Ipv4Addr::LOCALHOST.into(),
                names: names.iter().map(|name| (*name).to_owned()).collect(),
                review: Some(agent_sandbox_core::remote::NetworkReview {
                    protocol: agent_sandbox_core::FlowProtocol::Tcp,
                    program: "client".into(),
                    hosts_name: Some("service.test".into()),
                }),
                port,
            })
        };
        assert!(check("worker", Operation::Exec, connect(&["service.test"], 443)).await);
        assert!(
            !check(
                "worker",
                Operation::Exec,
                connect(&["service.test", "other.test"], 443)
            )
            .await
        );
        assert!(!check("worker", Operation::Exec, connect(&[], 443)).await);
        assert!(!check("worker", Operation::Exec, connect(&["bad\nname"], 8080)).await);
        for path in [
            "/usr/lib/libc.so",
            "/etc/passwd",
            "/nix/store/tool",
            "/dev/null",
        ] {
            assert!(
                !check(
                    "worker",
                    Operation::Exec,
                    Some(Access::File {
                        path: path.into(),
                        home: "/srv/account".into(),
                        workspace: None,
                        access: FileAccess::Read,
                    })
                )
                .await
            );
        }
    }
}
