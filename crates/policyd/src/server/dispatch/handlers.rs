//! RPC request handlers after context resolution.

use std::sync::Arc;

use agent_sandbox_core::{
    RegisterUiReply, RequestContext, ResolvedRequestContext, RpcReply, RpcRequest, SimpleOkReply,
    split_check_aliases,
};
use agent_sandbox_fuse::helper::Action;

use crate::{
    error::PolicydError,
    server::{
        dispatch::{
            SocketRole,
            check::{CheckArgs, handle_check},
            context,
        },
        peer::ClientPeer,
    },
    store::{DecisionAction, PolicyStore, TrustedPeer, UiClientHandle},
    wire::{PendingDecision, ScopeWire},
};

pub async fn handle(
    store: &Arc<PolicyStore>,
    client: &UiClientHandle,
    peer: ClientPeer,
    role: SocketRole,
    req: RpcRequest,
) -> Result<RpcReply, PolicydError> {
    let resolve = |ctx: &RequestContext| context::resolve_request_context(store, peer, role, ctx);

    match req {
        RpcRequest::RemotePolicy { pid } => {
            let ctx = store.remote_context(peer.uid, pid)?;
            let merged = PolicyStore::blocking(|| store.merged_for(&ctx));
            if merged.custody_failed {
                return Err(PolicydError::UnauthorizedRequest);
            }
            Ok(RpcReply::RemotePolicy {
                remote_hosts: merged.broker_remote_hosts(),
            })
        }
        RpcRequest::RemoteDns { pid, packet } => {
            store.remote_context(peer.uid, pid)?;
            Ok(RpcReply::RemoteDns {
                mappings: agent_sandbox_core::mappings_from_response(&packet),
            })
        }
        RpcRequest::RemoteCheck {
            pid,
            destinations,
            operation,
            access,
            deny_paths,
            probe,
        } => {
            let ctx = store.remote_context(peer.uid, pid)?;
            let allowed = store
                .check_remote(ctx, destinations, operation, access, &deny_paths, probe)
                .await;
            Ok(RpcReply::RemoteDecision { allowed })
        }
        RpcRequest::ObserveNetworkGrants {
            program,
            pins,
            pid,
            cgroup,
            endpoints,
            dns,
        } => Ok(store
            .observe_captured_network_grants(&program, &pins, pid, cgroup, &endpoints, &dns)?),
        RpcRequest::PublishNetworkGrants => {
            store.publish_network_grants()?;
            Ok(RpcReply::Simple(SimpleOkReply::OK))
        }

        RpcRequest::BindNetworkRevocation { path } => {
            store.enable_network_revocation(&path).await?;
            Ok(RpcReply::Simple(SimpleOkReply::OK))
        }

        RpcRequest::BridgeLoopback { port } => {
            crate::loopback_bridge::open(peer, port).await?;
            Ok(RpcReply::Simple(SimpleOkReply::OK))
        }

        RpcRequest::OpenProxySession => Ok(RpcReply::ProxySession(
            store.open_proxy_session(client.id).await?,
        )),

        RpcRequest::ResumeProxySession { proxy_session } => Ok(RpcReply::ProxySession(
            store
                .resume_proxy_session(&proxy_session, client.id)
                .await?,
        )),

        RpcRequest::RegisterNetworkFlow {
            registration,
            owner_fd_hint,
        } => {
            store
                .register_network_flow(registration, owner_fd_hint)
                .await?;
            Ok(RpcReply::Simple(SimpleOkReply::OK))
        }

        RpcRequest::ClaimNetworkFlow {
            proxy_session,
            flow,
            connection_id,
        } => Ok(RpcReply::FlowClaim(
            store
                .claim_network_flow(proxy_session, flow, connection_id)
                .await?,
        )),

        RpcRequest::ClaimNetworkFlowBySource {
            proxy_session,
            selector,
            connection_id,
        } => Ok(RpcReply::FlowClaim(
            store
                .claim_network_flow_by_source(proxy_session, selector, connection_id)
                .await?,
        )),

        RpcRequest::RebindNetworkFlow {
            proxy_session,
            attribution_token,
            connection_id,
            flow,
        } => {
            store
                .rebind_network_flow(proxy_session, attribution_token, connection_id, flow)
                .await?;
            Ok(RpcReply::Simple(SimpleOkReply::OK))
        }

        RpcRequest::CheckHttp {
            proxy_session,
            request_id,
            attribution_token,
            request,
        } => Ok(RpcReply::HttpCheck(
            store
                .check_http(proxy_session, request_id, attribution_token, request)
                .await?,
        )),

        RpcRequest::CheckNetworkFlow {
            proxy_session,
            request_id,
            attribution_token,
            url,
        } => Ok(RpcReply::Check(
            store
                .check_network_flow(
                    proxy_session,
                    request_id,
                    attribution_token,
                    split_check_aliases(url).aliases,
                )
                .await?,
        )),

        RpcRequest::CancelCheck {
            proxy_session,
            request_id,
        } => {
            store.cancel_check(proxy_session, request_id).await?;
            Ok(RpcReply::Simple(SimpleOkReply::OK))
        }

        RpcRequest::ReleaseNetworkFlow {
            proxy_session,
            attribution_token,
            connection_id,
        } => {
            store
                .release_network_flow(proxy_session, attribution_token, connection_id)
                .await?;
            Ok(RpcReply::Simple(SimpleOkReply::OK))
        }

        RpcRequest::SubscribeFrozenCgroups { proxy_session } => Ok(RpcReply::FrozenCgroups {
            cgroups: store.frozen_cgroups(&proxy_session).await?,
        }),

        RpcRequest::SubscribeDecisionGeneration { proxy_session } => {
            Ok(RpcReply::DecisionGeneration {
                generation: store
                    .decision_generation_for(proxy_session.as_ref())
                    .await?,
            })
        }

        RpcRequest::RegisterUi {
            ui_client: _,
            resume_session,
            pending_withdrawals,
            ctx,
        } => {
            let ctx = resolve(&ctx)?;
            handle_register_ui(
                store,
                client,
                peer,
                ctx,
                resume_session,
                pending_withdrawals,
            )
            .await
        }

        RpcRequest::UnregisterUi => {
            store.end_ui_session(client.id).await;
            Ok(RpcReply::Simple(SimpleOkReply::OK))
        }

        RpcRequest::RegisterSandbox {
            session_id,
            package,
            launcher_pid,
            project_root,
            static_allow,
        } => {
            let rule_project_root = project_root.is_absolute().then(|| project_root.clone());
            store.register_sandbox_at(
                &session_id,
                &package,
                peer.uid,
                launcher_pid,
                peer.pid,
                project_root,
            )?;
            if crate::store::remote::enabled() {
                let ctx = store.remote_context(peer.uid, peer.pid)?;
                if ctx.sandbox_session_id.as_deref() != Some(&session_id)
                    || PolicyStore::blocking(|| store.merged_for(&ctx)).custody_failed
                {
                    return Err(
                        std::io::Error::other("cannot establish remote host custody").into(),
                    );
                }
            }
            store
                .register_static_allow(&session_id, peer.uid, rule_project_root, static_allow)
                .await?;
            PolicyStore::blocking(|| store.export_session_filesystem(&session_id));
            Ok(RpcReply::Simple(SimpleOkReply::OK))
        }

        RpcRequest::Check {
            host,
            connect_host,
            port,
            scheme,
            url,
            ctx,
            may_prompt,
        } => {
            handle_network_check(store, CheckArgs {
                host,
                connect_host,
                port,
                scheme,
                url,
                aliases: Vec::new(),
                ctx: resolve(&ctx)?,
                may_prompt,
            })
            .await
        }

        RpcRequest::CheckFilesystem { path, access, ctx } => Ok(RpcReply::FilesystemCheck(
            store.check_filesystem(path, access, resolve(&ctx)?).await,
        )),

        RpcRequest::CheckResource {
            kind,
            path,
            access,
            ctx,
        } => Ok(RpcReply::ResourceCheck(
            store
                .check_resource(kind, path, access, resolve(&ctx)?)
                .await,
        )),

        RpcRequest::CheckDbus { target, ctx } => {
            let ctx = resolve_dbus_context(store, peer, role, &ctx)?;
            Ok(RpcReply::DbusCheck(store.check_dbus(target, ctx).await))
        }

        RpcRequest::ResolveSandboxPackage { ctx } => {
            let ctx = resolve_dbus_context(store, peer, role, &ctx)?;
            Ok(RpcReply::SandboxPackage(
                store.resolve_sandbox_package(&ctx),
            ))
        }

        RpcRequest::CheckSecret { request, ctx } => {
            let ctx = resolve_dbus_context(store, peer, role, &ctx)?;
            Ok(RpcReply::SecretCheck(
                store.check_secret(request, ctx).await,
            ))
        }

        RpcRequest::StartFilesystemMonitor { ctx } => {
            let ctx = resolve(&ctx)?;
            let peer_pid = if peer.pid > 0 {
                peer.pid
            } else {
                ctx.ids.pid().unwrap_or(0)
            };
            Ok(RpcReply::FilesystemMonitor(
                store.start_filesystem_monitor(peer_pid, ctx).await,
            ))
        }

        RpcRequest::FilesystemSnapshot { ctx } => {
            Ok(store.filesystem_snapshot(&resolve(&ctx)?).await)
        }

        RpcRequest::Elevate { argv, ctx } => {
            if argv.is_empty() {
                return Err(PolicydError::ArgvRequired);
            }

            Ok(RpcReply::Elevate(
                store.request_elevation(argv, resolve(&ctx)?).await,
            ))
        }

        RpcRequest::FuseMount {
            mountpoint,
            options,
            ctx,
        } => {
            crate::fuse_mount::handle(
                store,
                client,
                peer,
                fuse_context(store, peer, role, &ctx)?,
                mountpoint,
                Action::Mount { options },
            )
            .await?;

            Ok(RpcReply::Simple(SimpleOkReply::OK))
        }

        RpcRequest::FuseUnmount {
            mountpoint,
            lazy,
            ctx,
        } => {
            crate::fuse_mount::handle(
                store,
                client,
                peer,
                fuse_context(store, peer, role, &ctx)?,
                mountpoint,
                Action::Unmount { lazy },
            )
            .await?;

            Ok(RpcReply::Simple(SimpleOkReply::OK))
        }

        RpcRequest::Approve {
            id,
            scope,
            session_id,
            target,
            comment,
            ctx,
        } => Ok(store
            .apply_pending_decision(
                PendingDecision {
                    pending_id: id,
                    scope,
                    target,
                    wire: ScopeWire {
                        comment,
                        ..ScopeWire::from_resolved(&resolve(&ctx)?, session_id)
                    },
                    client_id: client.id,
                    approver_uid: (peer.uid > 0).then_some(peer.uid),
                },
                DecisionAction::Approve,
            )
            .await),

        RpcRequest::ApproveHost {
            host,
            port,
            scope,
            session_id,
            ctx,
        } => Ok(store
            .approve_host(host, port, scope, session_id, resolve(&ctx)?)
            .await),

        RpcRequest::ApproveHttp {
            target,
            scope,
            session_id,
            ctx,
        } => Ok(RpcReply::ScopeAction(
            store
                .approve_http(target, scope, session_id, resolve(&ctx)?)
                .await?,
        )),

        RpcRequest::Deny {
            id,
            scope,
            session_id,
            target,
            comment,
            ctx,
        } => Ok(store
            .apply_pending_decision(
                PendingDecision {
                    pending_id: id,
                    scope,
                    target,
                    wire: ScopeWire {
                        comment,
                        ..ScopeWire::from_resolved(&resolve(&ctx)?, session_id)
                    },
                    client_id: client.id,
                    approver_uid: (peer.uid > 0).then_some(peer.uid),
                },
                DecisionAction::Deny,
            )
            .await),

        RpcRequest::Status { ctx } => Ok(RpcReply::Status(Box::new(
            store.status(resolve(&ctx)?).await,
        ))),

        RpcRequest::Reload { ctx } => store
            .export_policy_files(resolve(&ctx)?.paths)
            .map_err(PolicydError::from)
            .map(|()| RpcReply::Simple(SimpleOkReply::OK)),
    }
}

/// The context of a FUSE request.
///
/// A client that starts the `fusermount3` shim with a cleared environment
/// cannot name its session, so the session is the one the peer's place in the
/// sandbox's process tree proves.
fn fuse_context(
    store: &Arc<PolicyStore>,
    peer: ClientPeer,
    role: SocketRole,
    ctx: &RequestContext,
) -> std::io::Result<ResolvedRequestContext> {
    let mut resolved = context::resolve_request_context(store, peer, role, ctx)?;

    if resolved.sandbox_session_id.is_none() {
        resolved.sandbox_session_id = store.sandbox_session_of_process(TrustedPeer {
            pid: peer.pid,
            uid: peer.uid,
        });
    }

    Ok(resolved)
}

fn resolve_dbus_context(
    store: &Arc<PolicyStore>,
    peer: ClientPeer,
    role: SocketRole,
    ctx: &RequestContext,
) -> Result<ResolvedRequestContext, PolicydError> {
    if role == SocketRole::Host {
        Ok(store.resolve_dbus_proxy_context(
            &ResolvedRequestContext::new(
                ctx.sandbox_paths(),
                ctx.ids(),
                ctx.sandbox_session_id.clone(),
            ),
            TrustedPeer {
                pid: peer.pid,
                uid: peer.uid,
            },
        ))
    } else {
        Ok(context::resolve_request_context(store, peer, role, ctx)?)
    }
}

async fn handle_network_check(
    store: &Arc<PolicyStore>,
    args: CheckArgs,
) -> Result<RpcReply, PolicydError> {
    let CheckArgs {
        host,
        connect_host,
        port,
        scheme,
        url,
        ctx,
        may_prompt,
        ..
    } = args;

    let result = split_check_aliases(url);

    handle_check(store, CheckArgs {
        host,
        connect_host,
        port,
        scheme,
        url: result.url,
        aliases: result.aliases,
        ctx,
        may_prompt,
    })
    .await
}

async fn handle_register_ui(
    store: &Arc<PolicyStore>,
    client: &crate::store::UiClientHandle,
    peer: ClientPeer,
    ctx: ResolvedRequestContext,
    resume_session: Option<String>,
    pending_withdrawals: bool,
) -> Result<RpcReply, PolicydError> {
    let paths = ctx.paths;

    let Some(sandbox_session_id) = ctx.sandbox_session_id else {
        return Err(PolicydError::UnauthorizedApprovalSession);
    };

    if peer.uid > 0 {
        let sessions = store.sandbox_sessions.snapshot();

        if let Some(reg) = sessions.get(&sandbox_session_id)
            && reg.owner_uid != peer.uid
        {
            return Err(PolicydError::UnauthorizedUiRegistration);
        }
    }

    let project_root = paths.project_root_path();

    let session_id = store
        .start_ui_session(
            client,
            peer,
            crate::store::UiSessionContext {
                cwd: paths.cwd_path(),
                home: paths.home_path(),
                project_root: project_root.clone(),
                sandbox_session_id: Some(sandbox_session_id),
                owner_uid: (peer.uid > 0).then_some(peer.uid),
                client_id: client.id,
            },
            resume_session.as_deref(),
            pending_withdrawals,
        )
        .await;

    if let Some(project_root) = project_root {
        tracing::info!(project_root = ?project_root, "policy UI registered");
    }

    Ok(RpcReply::RegisterUi(RegisterUiReply {
        ok: true,
        role: "ui".into(),
        session_id,
    }))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use agent_sandbox_core::{ProcessIds, SandboxPaths};
    use tokio::{net::UnixStream, sync::Mutex};

    use super::*;
    use crate::{
        error::PolicydError,
        store::{PolicyStore, TrustedPeer, test_store},
    };

    fn writer() -> Arc<Mutex<tokio::net::unix::OwnedWriteHalf>> {
        Arc::new(Mutex::new(
            UnixStream::pair()
                .expect("unix stream pair")
                .0
                .into_split()
                .1,
        ))
    }

    #[tokio::test]
    async fn register_ui_rejects_cross_uid_peer() {
        let store = Arc::new(test_store());

        store
            .note_sandbox_peer(
                TrustedPeer {
                    pid: 100,
                    uid: 1000,
                },
                "sandbox-a",
            )
            .expect("record sandbox peer");

        let handle = PolicyStore::new_client_handle(writer());

        let result = handle_register_ui(
            &store,
            &handle,
            ClientPeer {
                pid: 200,
                uid: 2000,
                gid: 0,
            },
            ResolvedRequestContext::new(
                SandboxPaths::default(),
                ProcessIds::default(),
                Some("sandbox-a".into()),
            ),
            None,
            false,
        )
        .await;

        assert!(
            matches!(result, Err(PolicydError::UnauthorizedUiRegistration)),
            "cross-uid RegisterUi must be rejected, got: {result:?}"
        );
    }
}
