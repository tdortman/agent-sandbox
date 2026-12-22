//! RPC request handlers after context resolution.

use std::sync::Arc;

use agent_sandbox_core::{
    RegisterUiReply, RequestContext, ResolvedRequestContext, RpcReply, RpcRequest, SimpleOkReply,
};
use agent_sandbox_fuse::helper::Action;

use crate::{
    error::PolicydError,
    server::{
        ClientPeer,
        dispatch::{CheckArgs, SocketRole, handle_check, resolve_request_context},
    },
    store::{Asks, DecisionAction, PolicyStore, TrustedPeer, UiClientHandle},
    wire::{PendingDecision, ScopeWire},
};

pub async fn handle(
    store: &Arc<PolicyStore>,
    client: &UiClientHandle,
    peer: ClientPeer,
    role: SocketRole,
    req: RpcRequest<'_>,
) -> Result<RpcReply, PolicydError> {
    let resolve = |ctx: &RequestContext<'_>| resolve_request_context(store, peer, role, ctx);
    let remote_ctx = |pid, pid_start_time, sandbox_session_id: Option<&str>| {
        store.remote_context(peer.uid, pid, pid_start_time, sandbox_session_id)
    };
    let decision_action = if matches!(req, RpcRequest::Approve { .. }) {
        DecisionAction::Approve
    } else {
        DecisionAction::Deny
    };

    let ok = RpcReply::Simple(SimpleOkReply::OK);
    macro_rules! simple {
        ($expr:expr) => {{
            $expr?;
            Ok(ok)
        }};
    }
    macro_rules! dbus_ctx {
        ($ctx:expr) => {
            resolve_dbus_context(store, peer, role, &$ctx)?
        };
    }

    match req {
        RpcRequest::RemotePolicy {
            pid,
            pid_start_time,
            sandbox_session_id,
        } => {
            let ctx = remote_ctx(pid, pid_start_time, sandbox_session_id.as_deref())?;
            // The broker picks a destination's route from this reply.
            store.ask_project_files(&ctx, Asks::Remote).await;
            let merged = store.merged_for_worker(&ctx);
            if merged.custody_failed {
                return Err(PolicydError::UnauthorizedRequest);
            }
            Ok(RpcReply::RemotePolicy {
                remote_hosts: store.session_remote_hosts(&merged, &ctx).await,
                decision_generation: store.decision_generation_for(None).await?,
                sandbox_session_id: ctx.sandbox_session_id,
                nix_store_read_allowed: crate::store::remote::nix_store_read_globally_allowed(
                    &merged,
                ),
            })
        }
        RpcRequest::RemoteDns {
            pid,
            pid_start_time,
            sandbox_session_id,
            packet,
        } => {
            remote_ctx(pid, pid_start_time, sandbox_session_id.as_deref())?;
            Ok(RpcReply::RemoteDns {
                mappings: agent_sandbox_core::mappings_from_response(&packet),
            })
        }
        RpcRequest::RemoteCheck {
            pid,
            pid_start_time,
            sandbox_session_id,
            destinations,
            operation,
            access,
            deny_paths,
            probe,
        } => {
            let ctx = remote_ctx(pid, pid_start_time, sandbox_session_id.as_deref())?;
            let outcome = store
                .check_remote(
                    ctx,
                    destinations.into_owned(),
                    operation,
                    access,
                    &deny_paths,
                    probe,
                )
                .await;
            Ok(RpcReply::RemoteDecision {
                allowed: outcome.allowed,
                cacheable: outcome.cacheable,
            })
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
        RpcRequest::PublishNetworkGrants => simple!(store.publish_network_grants()),
        RpcRequest::BindNetworkRevocation { path } => {
            simple!(store.enable_network_revocation(&path).await)
        }
        RpcRequest::BridgeLoopback { port } => {
            simple!(crate::loopback_bridge::open(peer, port).await)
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
        } => simple!(
            store
                .register_network_flow(registration, owner_fd_hint)
                .await
        ),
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
        } => simple!(
            store
                .rebind_network_flow(proxy_session, attribution_token, connection_id, flow)
                .await
        ),
        RpcRequest::CheckHttp {
            proxy_session,
            request_id,
            attribution_token,
            request,
        } => Ok(RpcReply::HttpCheck(
            store
                .check_http(
                    proxy_session,
                    request_id,
                    attribution_token,
                    request.into_owned(),
                )
                .await?,
        )),
        RpcRequest::CheckNetworkFlow {
            proxy_session,
            request_id,
            attribution_token,
            aliases,
        } => Ok(RpcReply::Check(
            store
                .check_network_flow(
                    proxy_session,
                    request_id,
                    attribution_token,
                    aliases.into_owned(),
                )
                .await?,
        )),
        RpcRequest::CancelCheck {
            proxy_session,
            request_id,
        } => simple!(store.cancel_check(proxy_session, request_id).await),
        RpcRequest::ReleaseNetworkFlow {
            proxy_session,
            attribution_token,
            connection_id,
        } => simple!(
            store
                .release_network_flow(proxy_session, attribution_token, connection_id)
                .await
        ),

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
                resume_session.as_deref(),
                pending_withdrawals,
            )
            .await
        }

        RpcRequest::UnregisterUi => {
            store.end_ui_session(client.id).await;
            Ok(ok)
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
                package,
                peer.uid,
                launcher_pid,
                peer.pid,
                project_root,
            )?;
            if crate::store::remote::enabled() {
                let custody_ok = store
                    .remote_context(peer.uid, peer.pid, None, Some(&session_id))
                    .is_ok_and(|ctx| !store.merged_for_worker(&ctx).custody_failed);
                if !custody_ok {
                    store.unregister_sandbox(&session_id);
                    return Err(
                        std::io::Error::other("cannot establish remote host custody").into(),
                    );
                }
            }
            store
                .register_static_allow(&session_id, peer.uid, rule_project_root, static_allow)
                .await?;
            PolicyStore::blocking(|| store.export_session_filesystem(&session_id));
            Ok(ok)
        }

        RpcRequest::Check {
            host,
            connect_host,
            port,
            scheme,
            url,
            aliases,
            ctx,
            may_prompt,
        } => {
            handle_check(store, CheckArgs {
                host,
                connect_host,
                port,
                scheme,
                url,
                aliases,
                ctx: resolve(&ctx)?,
                may_prompt,
            })
            .await
        }

        RpcRequest::CheckFilesystem { path, access, ctx } => Ok(RpcReply::FilesystemCheck(
            store
                .check_filesystem(path.into_owned(), access, resolve(&ctx)?)
                .await,
        )),

        RpcRequest::CheckResource {
            kind,
            path,
            access,
            ctx,
        } => Ok(RpcReply::ResourceCheck(
            store
                .check_resource(kind, path.into_owned(), access, resolve(&ctx)?)
                .await,
        )),

        RpcRequest::CheckDbus { target, ctx } => Ok(RpcReply::DbusCheck(
            store.check_dbus(target, dbus_ctx!(ctx)).await,
        )),

        RpcRequest::ResolveSandboxPackage { ctx } => Ok(RpcReply::SandboxPackage(
            store.resolve_sandbox_package(dbus_ctx!(ctx)),
        )),

        RpcRequest::CheckSecret { request, ctx } => Ok(RpcReply::SecretCheck(
            store.check_secret(request, dbus_ctx!(ctx)).await,
        )),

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
            let action = Action::Mount {
                options: options.into_owned(),
            };
            handle_fuse(
                store,
                client,
                peer,
                role,
                &ctx,
                mountpoint.into_owned(),
                action,
            )
            .await
        }

        RpcRequest::FuseUnmount {
            mountpoint,
            lazy,
            ctx,
        } => {
            handle_fuse(
                store,
                client,
                peer,
                role,
                &ctx,
                mountpoint.into_owned(),
                Action::Unmount { lazy },
            )
            .await
        }

        RpcRequest::Approve {
            id,
            scope,
            session_id,
            target,
            comment,
            ctx,
        }
        | RpcRequest::Deny {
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
                        ..ScopeWire::from_resolved(resolve(&ctx)?, session_id)
                    },
                    client_id: client.id,
                    approver_uid: (peer.uid > 0).then_some(peer.uid),
                },
                decision_action,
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

        RpcRequest::Status { ctx } => Ok(RpcReply::Status(Box::new(
            store.status(resolve(&ctx)?).await,
        ))),

        RpcRequest::Reload { ctx } => simple!(store.export_policy_files(resolve(&ctx)?.paths)),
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
    ctx: &RequestContext<'_>,
) -> std::io::Result<ResolvedRequestContext> {
    let mut resolved = resolve_request_context(store, peer, role, ctx)?;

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
    ctx: &RequestContext<'_>,
) -> Result<ResolvedRequestContext, PolicydError> {
    if role == SocketRole::Host {
        Ok(store.resolve_dbus_proxy_context(ctx, TrustedPeer {
            pid: peer.pid,
            uid: peer.uid,
        }))
    } else {
        Ok(resolve_request_context(store, peer, role, ctx)?)
    }
}

async fn handle_fuse(
    store: &Arc<PolicyStore>,
    client: &UiClientHandle,
    peer: ClientPeer,
    role: SocketRole,
    ctx: &RequestContext<'_>,
    mountpoint: std::path::PathBuf,
    action: Action,
) -> Result<RpcReply, PolicydError> {
    crate::fuse_mount::handle(
        store,
        client,
        peer,
        fuse_context(store, peer, role, ctx)?,
        mountpoint,
        action,
    )
    .await?;

    Ok(RpcReply::Simple(SimpleOkReply::OK))
}

async fn handle_register_ui(
    store: &Arc<PolicyStore>,
    client: &crate::store::UiClientHandle,
    peer: ClientPeer,
    ctx: ResolvedRequestContext,
    resume_session: Option<&str>,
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

    let session_id = store
        .start_ui_session(
            client,
            peer,
            crate::store::UiSessionContext {
                cwd: paths.cwd_path(),
                home: paths.home_path(),
                project_root: paths.project_root_path(),
                sandbox_session_id: Some(sandbox_session_id),
                owner_uid: (peer.uid > 0).then_some(peer.uid),
                client_id: client.id,
            },
            resume_session,
            pending_withdrawals,
        )
        .await;

    if let Some(project_root) = paths.project_root() {
        tracing::info!(project_root = ?project_root, "policy UI registered");
    }

    Ok(RpcReply::RegisterUi(RegisterUiReply {
        ok: true,
        role: "ui".into(),
        session_id,
    }))
}
