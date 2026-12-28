//! Route incoming RPC requests to store methods.

mod handlers;

use std::{borrow::Cow, sync::Arc};

use agent_sandbox_core::{
    CheckReply, RequestContext, ResolvedRequestContext, RpcReply, RpcRequest, Verdict,
    VerdictSource, is_ip_literal, normalize_host_cow, policy_host_for_connect,
};

use crate::{
    error::PolicydError,
    server::ClientPeer,
    store::{NetworkAsk, PolicyStore, TrustedPeer},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketRole {
    Host,
    Sandbox,
    UiFd,
    Proxy,
}

/// Whether the request is allowed on the sandbox socket.
///
/// `RegisterUi` is deliberately **excluded**. The sandbox socket is exposed
/// inside the jail (`/run/agent-sandbox/shared/sandbox-policy.sock`), so any
/// sandboxed process can connect to it. Allowing `RegisterUi` there would let
/// a malicious agent register itself as the UI for its own route, receive the
/// prompt push for its own `Check`/`Elevate` request, and then approve that
/// request — fully bypassing the human-in-the-loop and (for `Elevate`)
/// executing arbitrary commands as root on the host.
///
/// UI registration (and therefore the `UiFd` approval role that only a
/// registered connection can attain) is host-socket-only.
///
/// The privileged NFQ daemon also uses the sandbox socket for flow
/// registration; dispatch separately restricts that request to root peers.
/// Whether the request is an operation permitted from the sandbox socket.
///
/// This is a positive allowlist: control requests are intentionally absent.
#[must_use]
pub const fn is_sandbox_request(req: &RpcRequest) -> bool {
    matches!(
        req,
        RpcRequest::Check { .. }
            | RpcRequest::Elevate { .. }
            | RpcRequest::FuseMount { .. }
            | RpcRequest::FuseUnmount { .. }
            | RpcRequest::CheckFilesystem { .. }
            | RpcRequest::CheckResource { .. }
            | RpcRequest::StartFilesystemMonitor { .. }
            | RpcRequest::FilesystemSnapshot { .. }
            | RpcRequest::RegisterNetworkFlow { .. }
            | RpcRequest::SubscribeDecisionGeneration {
                proxy_session: None
            }
    )
}

/// Whether the request is allowed on the trusted proxy socket.
#[must_use]
pub const fn is_proxy_request(req: &RpcRequest) -> bool {
    matches!(
        req,
        RpcRequest::OpenProxySession
            | RpcRequest::ResumeProxySession { .. }
            | RpcRequest::ClaimNetworkFlow { .. }
            | RpcRequest::ClaimNetworkFlowBySource { .. }
            | RpcRequest::RebindNetworkFlow { .. }
            | RpcRequest::CheckHttp { .. }
            | RpcRequest::CheckNetworkFlow { .. }
            | RpcRequest::CancelCheck { .. }
            | RpcRequest::ReleaseNetworkFlow { .. }
            | RpcRequest::SubscribeFrozenCgroups { .. }
            | RpcRequest::SubscribeDecisionGeneration {
                proxy_session: Some(_),
            }
    )
}

/// Whether the request is allowed on an inherited UI fd (already-registered UI
/// connection).
#[must_use]
pub const fn is_uifd_request(req: &RpcRequest) -> bool {
    matches!(
        req,
        RpcRequest::Approve { .. }
            | RpcRequest::ApproveHost { .. }
            | RpcRequest::ApproveHttp { .. }
            | RpcRequest::Deny { .. }
            | RpcRequest::Status { .. }
            | RpcRequest::Reload { .. }
            | RpcRequest::UnregisterUi
    )
}

const fn ensure_allowed(role: SocketRole, req: &RpcRequest) -> Result<(), PolicydError> {
    match role {
        SocketRole::Proxy if !is_proxy_request(req) => Err(PolicydError::UnauthorizedRequest),

        SocketRole::Host | SocketRole::Sandbox | SocketRole::UiFd if is_proxy_request(req) => {
            Err(PolicydError::UnauthorizedRequest)
        }

        SocketRole::Sandbox if !is_sandbox_request(req) => Err(PolicydError::UnauthorizedRequest),
        SocketRole::UiFd if !is_uifd_request(req) => Err(PolicydError::UnauthorizedUiFdRequest),
        _ => Ok(()),
    }
}

pub async fn dispatch(
    store: &Arc<PolicyStore>,
    client: &crate::store::UiClientHandle,
    peer: ClientPeer,
    role: SocketRole,
    req: RpcRequest<'_>,
) -> Result<RpcReply, PolicydError> {
    ensure_allowed(role, &req)?;

    // The host sockets are for processes outside every sandbox. A peer that
    // reaches one from inside a sandbox's user namespace, for instance
    // through another process's mount namespace, is refused whatever it asks
    // for.
    let host_side = matches!(role, SocketRole::Host | SocketRole::UiFd);

    if host_side && store.peer_may_be_sandboxed(peer.pid) {
        return Err(PolicydError::UnauthorizedRequest);
    }

    if matches!(
        &req,
        RpcRequest::RegisterNetworkFlow { .. }
            | RpcRequest::FilesystemSnapshot { .. }
            | RpcRequest::BindNetworkRevocation { .. }
            | RpcRequest::ObserveNetworkGrants { .. }
            | RpcRequest::PublishNetworkGrants
            | RpcRequest::SubscribeDecisionGeneration {
                proxy_session: None
            }
    ) && peer.uid != 0
    {
        return Err(PolicydError::UnauthorizedRequest);
    }

    handlers::handle(store, client, peer, role, req).await
}

fn resolve_request_context(
    store: &Arc<PolicyStore>,
    peer: ClientPeer,
    role: SocketRole,
    ctx: &RequestContext<'_>,
) -> std::io::Result<ResolvedRequestContext> {
    let peer = TrustedPeer {
        pid: peer.pid,
        uid: peer.uid,
    };

    if role == SocketRole::Sandbox
        && let Some(sandbox_session_id) = ctx.sandbox_session_id.as_deref()
    {
        store.note_sandbox_peer(peer, sandbox_session_id)?;
    }

    // A sandbox peer's session claim must be backed by its own standing in
    // the session. Host-side peers are not sandboxed and name the session
    // they act for.
    Ok(if role == SocketRole::Sandbox {
        store.resolve_from_peer(ctx, peer)
    } else {
        store.resolve_host_context(ctx, peer)
    })
}

/// Inputs for `handle_check`, grouped to keep the call signature small.
struct CheckArgs<'a> {
    host: Option<Cow<'a, str>>,
    connect_host: Option<Cow<'a, str>>,
    port: Option<u16>,
    scheme: Cow<'a, str>,
    url: Option<Cow<'a, str>>,
    aliases: agent_sandbox_core::WireStringList<'a>,
    ctx: ResolvedRequestContext,
    /// Whether an approval prompt may be raised when no rule decides.
    may_prompt: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PromptHost {
    AsProvided,
    ResolvedFromIp,
}

fn format_host_for_url(host: &str) -> Cow<'_, str> {
    // IPv6 literals need brackets in URI authority.
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        Cow::Owned(format!("[{host}]"))
    } else {
        Cow::Borrowed(host)
    }
}

fn prompt_url<'a>(
    scheme: &str,
    provided_url: Option<Cow<'a, str>>,
    policy_host: &str,
    port: u16,
    prompt_host: PromptHost,
) -> Cow<'a, str> {
    match prompt_host {
        PromptHost::AsProvided => {
            provided_url.unwrap_or_else(|| Cow::Owned(format!("{scheme}://{policy_host}:{port}")))
        }

        PromptHost::ResolvedFromIp => {
            let host = format_host_for_url(policy_host);
            Cow::Owned(format!("{scheme}://{host}:{port}"))
        }
    }
}

async fn handle_check(
    store: &Arc<PolicyStore>,
    args: CheckArgs<'_>,
) -> Result<RpcReply, PolicydError> {
    let CheckArgs {
        host,
        connect_host,
        port,
        scheme,
        url,
        aliases,
        ctx,
        may_prompt,
    } = args;

    let port = port.unwrap_or(0);
    let connect_host = connect_host.as_deref().or(host.as_deref()).unwrap_or("");
    let mut policy_host = normalize_host_cow(host.as_deref().unwrap_or(""));
    if crate::store::remote::enabled() {
        let merged = store.merged_for_worker(&ctx);
        if PolicyStore::policy_denied_in(&merged, connect_host, port)
            || (!policy_host.is_empty()
                && PolicyStore::policy_denied_in(&merged, &policy_host, port))
            || aliases
                .iter()
                .any(|alias| PolicyStore::policy_denied_in(&merged, alias, port))
        {
            return Ok(RpcReply::Check(CheckReply::denied(VerdictSource::policy())));
        }
    }

    // Port 0 is 'unspecified' in TCP/UDP sockaddr. The broker already
    // drops it before sending an RPC, but NFQUEUE reads the destination
    // port straight from the IP packet header and has no such filter.
    // Rejecting here means a tool that targets port 0 (e.g. nmap, custom
    // probes) never produces a `tcp://host:0` prompt.
    if port == 0 {
        tracing::debug!(%policy_host, "check deny (port 0)");
        return Ok(RpcReply::Check(CheckReply::denied(VerdictSource::PortZero)));
    }

    let prompt_host = if policy_host.is_empty() || is_ip_literal(&policy_host) {
        let resolution = policy_host_for_connect(connect_host, None);
        policy_host = std::borrow::Cow::Owned(resolution.policy_host);
        PromptHost::ResolvedFromIp
    } else {
        PromptHost::AsProvided
    };

    if let Some(verdict) = store.allow_verdict(&policy_host, port, &ctx).await {
        if verdict.is_once() {
            let verdict = store
                .network_verdict_normalized(&policy_host, port, &ctx, true)
                .await
                .unwrap_or_else(Verdict::blocked);

            if verdict.allowed {
                tracing::info!(%policy_host, port, source = %verdict.source, "check allow");
            } else {
                tracing::info!(%policy_host, port, source = %verdict.source, "check deny (once grant consumed)");
            }

            return Ok(RpcReply::Check(CheckReply::from_verdict(verdict)));
        }

        if verdict.is_policy_denied() {
            tracing::info!(%policy_host, port, "check deny (project policy)");
        } else {
            tracing::info!(%policy_host, port, source = %verdict.source, "check allow");
        }

        return Ok(RpcReply::Check(CheckReply::from_verdict(verdict)));
    }

    if !may_prompt {
        tracing::info!(%policy_host, port, "check deny (no rule allows it and nobody can be asked)");
        return Ok(RpcReply::Check(CheckReply::denied(VerdictSource::Blocked)));
    }

    let url = prompt_url(&scheme, url, &policy_host, port, prompt_host);

    Ok(RpcReply::Check(
        store
            .request_network_approval_with_aliases(
                NetworkAsk {
                    host: &policy_host,
                    port,
                    scheme: &scheme,
                    url,
                    aliases,
                },
                &ctx,
            )
            .await,
    ))
}
