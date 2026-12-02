//! Route incoming RPC requests to store methods.

mod auth;

pub use auth::SocketRole;

mod check;
mod context;
mod handlers;
use std::sync::Arc;

use agent_sandbox_core::{RpcReply, RpcRequest};

use crate::{error::PolicydError, server::peer::ClientPeer, store::PolicyStore};

pub async fn dispatch(
    store: &Arc<PolicyStore>,
    client: &crate::store::UiClientHandle,
    peer: ClientPeer,
    role: SocketRole,
    req: RpcRequest,
) -> Result<RpcReply, PolicydError> {
    auth::ensure_allowed(role, &req)?;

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

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use agent_sandbox_core::{
        FileAccess, FlowContext, FlowProtocol, FlowRegistration, NetworkFlowKey,
        NormalizedPolicyHost, ProcessIdentity, RequestContext, RpcReply, RpcRequest,
        SocketIdentity, SocketInode,
    };
    use tokio::{net::UnixStream, sync::Mutex};

    use super::{SocketRole, dispatch};
    use crate::{error::PolicydError, server::peer::ClientPeer, store::PolicyStore};

    fn test_store(dir: &tempfile::TempDir) -> Arc<PolicyStore> {
        Arc::new(PolicyStore::new(crate::store::test_args(
            dir.path().join("host.sock"),
            dir.path().join("sandbox.sock"),
            dir.path().join("policy.json"),
            dir.path().join("export.json"),
            Duration::from_secs(30),
            false,
        )))
    }

    fn writer() -> Arc<Mutex<tokio::net::unix::OwnedWriteHalf>> {
        Arc::new(Mutex::new(
            UnixStream::pair()
                .expect("unix stream pair")
                .0
                .into_split()
                .1,
        ))
    }

    fn test_registration() -> FlowRegistration {
        FlowRegistration::new(
            NetworkFlowKey::try_new(
                FlowProtocol::Tcp,
                "127.0.0.1".parse().expect("valid test source address"),
                12345,
                "192.0.2.1".parse().expect("valid test destination address"),
                443,
            )
            .expect("test flow ports are non-zero"),
            SocketIdentity::new(
                ProcessIdentity::new(1, 0, 1).expect("test process identity is non-zero"),
                SocketInode::new(1).expect("test socket inode is non-zero"),
            ),
            NormalizedPolicyHost::parse("example.com").expect("valid test policy host"),
            FlowContext::default(),
        )
    }

    #[tokio::test]
    async fn filesystem_snapshots_require_root_and_refresh_trusted_context() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = test_store(&dir);
        let client = PolicyStore::new_client_handle(writer());
        let home_policy = dir.path().join(".config/agent-sandbox/policy.json");
        std::fs::create_dir_all(home_policy.parent().expect("parent")).expect("policy directory");
        let ctx = RequestContext {
            home: Some(dir.path().to_path_buf()),
            ..RequestContext::default()
        };
        for role in [
            SocketRole::Host,
            SocketRole::Sandbox,
            SocketRole::Proxy,
            SocketRole::UiFd,
        ] {
            for uid in [0, 1000] {
                let result = dispatch(
                    &store,
                    &client,
                    ClientPeer {
                        pid: std::process::id(),
                        uid,
                        gid: 0,
                    },
                    role,
                    RpcRequest::FilesystemSnapshot { ctx: ctx.clone() },
                )
                .await;
                if uid == 0 && matches!(role, SocketRole::Host | SocketRole::Sandbox) {
                    assert!(matches!(result, Ok(RpcReply::FilesystemSnapshot { .. })));
                } else {
                    assert!(matches!(
                        result,
                        Err(PolicydError::UnauthorizedRequest
                            | PolicydError::UnauthorizedUiFdRequest)
                    ));
                }
            }
        }
        let request_path = dir.path().join("granted");
        for section in ["allow", "deny"] {
            let policy = serde_json::json!({"filesystem": {section: [{"path": "~/granted", "access": "read"}]}});
            let replacement = home_policy.with_extension("new");
            std::fs::write(&replacement, policy.to_string()).expect("replacement policy");
            std::fs::rename(replacement, &home_policy).expect("atomic replace");
            let reply = dispatch(
                &store,
                &client,
                ClientPeer {
                    pid: std::process::id(),
                    uid: 0,
                    gid: 0,
                },
                SocketRole::Sandbox,
                RpcRequest::FilesystemSnapshot { ctx: ctx.clone() },
            )
            .await
            .expect("snapshot");
            let reply = serde_json::from_slice::<RpcReply>(
                &serde_json::to_vec(&reply).expect("encode snapshot reply"),
            )
            .expect("decode snapshot reply");
            let RpcReply::FilesystemSnapshot {
                filesystem,
                denied_inodes,
            } = reply
            else {
                panic!("unexpected reply")
            };
            // Hard links to the implicitly denied policy file must stay on the
            // monitor's policyd check path.
            assert!(denied_inodes.contains(
                &agent_sandbox_core::InodeIdentity::from_path(&home_policy).expect("policy inode")
            ));
            assert_eq!(
                filesystem.allow.iter().any(|rule| rule.matches(
                    &request_path,
                    FileAccess::Read,
                    None
                )),
                section == "allow"
            );
            assert_eq!(
                filesystem.deny.iter().any(|rule| rule.matches(
                    &request_path,
                    FileAccess::Read,
                    None
                )),
                section == "deny"
            );
        }
    }

    #[tokio::test]
    async fn network_publication_requires_root_host_socket() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = test_store(&dir);
        let client = PolicyStore::new_client_handle(writer());
        for role in [
            SocketRole::Host,
            SocketRole::Sandbox,
            SocketRole::Proxy,
            SocketRole::UiFd,
        ] {
            for uid in [0, 1000] {
                for request in [
                    RpcRequest::BindNetworkRevocation {
                        path: dir.path().join("missing-map"),
                    },
                    RpcRequest::ObserveNetworkGrants {
                        program: dir.path().join("program"),
                        pins: dir.path().join("pins"),
                        pid: std::process::id(),
                        cgroup: 1,
                        endpoints: vec![],
                        dns: dir.path().join("dns"),
                    },
                    RpcRequest::PublishNetworkGrants,
                ] {
                    let result = dispatch(
                        &store,
                        &client,
                        ClientPeer {
                            pid: std::process::id(),
                            uid,
                            gid: 0,
                        },
                        role,
                        request,
                    )
                    .await;
                    if role == SocketRole::Host && uid == 0 {
                        assert!(matches!(result, Err(PolicydError::Io(_))));
                    } else {
                        assert!(matches!(
                            result,
                            Err(PolicydError::UnauthorizedRequest
                                | PolicydError::UnauthorizedUiFdRequest)
                        ));
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn sandbox_dispatch_records_owner_for_later_ui_registration() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let file = dir.path().join("file.txt");
        std::fs::write(&file, "contents").expect("write test file");
        let store = test_store(&dir);
        let client = PolicyStore::new_client_handle(writer());

        dispatch(
            &store,
            &client,
            ClientPeer {
                pid: std::process::id(),
                uid: 1000,
                gid: 0,
            },
            SocketRole::Sandbox,
            RpcRequest::CheckFilesystem {
                path: file,
                access: FileAccess::Read,
                ctx: RequestContext {
                    sandbox_session_id: Some("sandbox-a".into()),
                    ..RequestContext::default()
                },
            },
        )
        .await
        .expect("sandbox request dispatches");

        let result = dispatch(
            &store,
            &client,
            ClientPeer {
                pid: std::process::id(),
                uid: 2000,
                gid: 0,
            },
            SocketRole::Host,
            RpcRequest::RegisterUi {
                ui_client: Some("standalone".into()),
                resume_session: None,
                pending_withdrawals: false,
                ctx: RequestContext {
                    uid: Some(1000),
                    sandbox_session_id: Some("sandbox-a".into()),
                    ..RequestContext::default()
                },
            },
        )
        .await;

        assert!(
            matches!(result, Err(PolicydError::UnauthorizedUiRegistration)),
            "dispatch must reject cross-uid UI registration after planning sandbox ownership, \
             got: {result:?}"
        );
    }

    #[tokio::test]
    async fn sandbox_dispatch_rejects_unprivileged_network_flow_registration() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let store = test_store(&dir);
        let client = PolicyStore::new_client_handle(writer());

        let result = dispatch(
            &store,
            &client,
            ClientPeer {
                pid: std::process::id(),
                uid: 1000,
                gid: 0,
            },
            SocketRole::Sandbox,
            RpcRequest::RegisterNetworkFlow {
                registration: test_registration(),
                owner_fd_hint: None,
            },
        )
        .await;

        assert!(
            matches!(result, Err(PolicydError::UnauthorizedRequest)),
            "sandbox socket must reject unprivileged flow registration, got: {result:?}"
        );
    }

    #[tokio::test]
    async fn host_dispatch_registers_sandbox_package() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let store = test_store(&dir);
        let client = PolicyStore::new_client_handle(writer());

        // The launcher binding check reads /proc/<peer.pid>/stat, so the
        // test peer must be a real child of the launcher pid.
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn a child of the test process");

        let launcher_pid = std::process::id();
        let peer_pid = child.id();

        let result = dispatch(
            &store,
            &client,
            ClientPeer {
                pid: peer_pid,
                uid: 1000,
                gid: 0,
            },
            SocketRole::Host,
            RpcRequest::RegisterSandbox {
                session_id: "sandbox-a".into(),
                package: "omp".into(),
                launcher_pid,
                project_root: std::path::PathBuf::new(),
                static_allow: vec![agent_sandbox_core::FilesystemRule::new(
                    "/srv/launcher-granted",
                    FileAccess::Read,
                    "launcher",
                )],
            },
        )
        .await;

        assert!(
            matches!(result, Ok(RpcReply::Simple(_))),
            "host dispatch must accept RegisterSandbox, got: {result:?}"
        );

        let sessions = store.sandbox_sessions.snapshot();

        let reg = sessions
            .get("sandbox-a")
            .expect("RegisterSandbox must store the registration");

        assert_eq!(reg.package.as_deref(), Some("omp"));
        assert_eq!(reg.owner_uid, 1000);
        assert_eq!(reg.launcher.pid(), Some(launcher_pid));
        drop(sessions);

        // The static allows the launcher registered with the session apply to
        // that session only.
        let granted = std::path::Path::new("/srv/launcher-granted");
        let session_ctx = |session: &str| {
            agent_sandbox_core::ResolvedRequestContext::new(
                agent_sandbox_core::SandboxPaths::default(),
                agent_sandbox_core::ProcessIds::default(),
                Some(session.into()),
            )
        };
        assert!(
            store
                .static_filesystem_allowed(granted, FileAccess::Read, &session_ctx("sandbox-a"))
                .await
        );
        assert!(
            !store
                .static_filesystem_allowed(granted, FileAccess::Read, &session_ctx("sandbox-b"))
                .await
        );

        // Same-uid peer on the host socket resolves the registered package.
        let own_uid = dispatch(
            &store,
            &client,
            ClientPeer {
                pid: peer_pid,
                uid: 1000,
                gid: 0,
            },
            SocketRole::Host,
            RpcRequest::ResolveSandboxPackage {
                ctx: RequestContext {
                    sandbox_session_id: Some("sandbox-a".into()),
                    ..RequestContext::default()
                },
            },
        )
        .await
        .expect("same-uid ResolveSandboxPackage");
        assert!(matches!(
            own_uid,
            RpcReply::SandboxPackage(ref reply) if reply.ok && reply.package.as_deref() == Some("omp")
        ));

        // Different non-root uid cannot adopt another user's registered
        // package, whether by session id or by passing the other user's pid.
        for wire_ctx in [
            RequestContext {
                sandbox_session_id: Some("sandbox-a".into()),
                ..RequestContext::default()
            },
            RequestContext {
                pid: Some(peer_pid),
                ..RequestContext::default()
            },
        ] {
            let foreign_uid = dispatch(
                &store,
                &client,
                ClientPeer {
                    pid: peer_pid,
                    uid: 2000,
                    gid: 0,
                },
                SocketRole::Host,
                RpcRequest::ResolveSandboxPackage { ctx: wire_ctx },
            )
            .await
            .expect("foreign-uid ResolveSandboxPackage");
            assert!(matches!(
                foreign_uid,
                RpcReply::SandboxPackage(ref reply) if reply.ok && reply.package.is_none()
            ));
        }

        // Registered project_root is retained for pid-less host-socket calls
        // (e.g. CheckSecret when the child scrubbed its environment).
        let project = dir.path().join("project");
        std::fs::create_dir_all(&project).expect("create project dir");
        store.sandbox_sessions.update(|sessions| {
            if let Some(reg) = sessions.get_mut("sandbox-a") {
                reg.project_root.clone_from(&project);
            }
        });
        let resolved_ctx = store.resolve_dbus_proxy_context(
            &agent_sandbox_core::ResolvedRequestContext::new(
                agent_sandbox_core::SandboxPaths::default(),
                agent_sandbox_core::ProcessIds::default(),
                Some("sandbox-a".into()),
            ),
            crate::store::TrustedPeer {
                pid: peer_pid,
                uid: 1000,
            },
        );
        assert_eq!(resolved_ctx.paths.project_root(), Some(project.as_path()));
        assert_eq!(resolved_ctx.package.as_deref(), Some("omp"));

        child.kill().expect("kill child");
        let _ = child.wait();
    }

    fn fuse_mount_request(session: Option<&str>) -> RpcRequest {
        RpcRequest::FuseMount {
            mountpoint: "/home/user/mnt".into(),
            options: "ro".into(),
            ctx: RequestContext {
                sandbox_session_id: session.map(str::to_owned),
                ..RequestContext::default()
            },
        }
    }

    fn fuse_store(dir: &tempfile::TempDir, helper: Option<&str>) -> Arc<PolicyStore> {
        let mut args = crate::store::test_args(
            dir.path().join("host.sock"),
            dir.path().join("sandbox.sock"),
            dir.path().join("policy.json"),
            dir.path().join("export.json"),
            Duration::from_secs(30),
            false,
        );

        args.fuse_mount_cmd = helper.map(Into::into);

        Arc::new(PolicyStore::new(args))
    }

    #[tokio::test]
    async fn fuse_requests_are_refused_without_a_configured_helper() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = fuse_store(&dir, None);
        let client = PolicyStore::new_client_handle(writer());

        let peer = ClientPeer {
            pid: std::process::id(),
            uid: 1000,
            gid: 1000,
        };

        let result = dispatch(
            &store,
            &client,
            peer,
            SocketRole::Sandbox,
            fuse_mount_request(Some("sandbox-a")),
        )
        .await;

        assert!(
            matches!(result, Err(PolicydError::FuseDisabled)),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn fuse_requests_from_an_unverified_requester_are_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = fuse_store(&dir, Some("/bin/false"));
        let client = PolicyStore::new_client_handle(writer());

        // No session id: nothing ties the peer to a sandbox session.
        let unattributed = dispatch(
            &store,
            &client,
            ClientPeer {
                pid: std::process::id(),
                uid: 1000,
                gid: 1000,
            },
            SocketRole::Sandbox,
            fuse_mount_request(None),
        )
        .await;

        assert!(
            matches!(unattributed, Err(PolicydError::FuseUnverified)),
            "{unattributed:?}"
        );

        // A root peer is never a sandbox process, whatever session it names.
        let root = dispatch(
            &store,
            &client,
            ClientPeer {
                pid: std::process::id(),
                uid: 0,
                gid: 0,
            },
            SocketRole::Sandbox,
            fuse_mount_request(Some("sandbox-a")),
        )
        .await;

        assert!(
            matches!(root, Err(PolicydError::FuseUnverified)),
            "{root:?}"
        );
    }

    #[tokio::test]
    async fn fuse_requests_are_not_served_on_the_host_or_proxy_sockets() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = fuse_store(&dir, Some("/bin/false"));
        let client = PolicyStore::new_client_handle(writer());

        let result = dispatch(
            &store,
            &client,
            ClientPeer {
                pid: std::process::id(),
                uid: 1000,
                gid: 1000,
            },
            SocketRole::Proxy,
            fuse_mount_request(Some("sandbox-a")),
        )
        .await;

        assert!(
            matches!(result, Err(PolicydError::UnauthorizedRequest)),
            "{result:?}"
        );
    }

    /// A helper stand-in that replies `U` to an unmount and a refusal to
    /// anything else, and a store that runs it.
    fn fuse_store_with_helper(dir: &tempfile::TempDir) -> Arc<PolicyStore> {
        use std::os::unix::fs::PermissionsExt;

        let helper = dir.path().join("helper");

        std::fs::write(
            &helper,
            "#!/bin/sh\ncase \"$1\" in unmount) printf U ;; *) printf 'Edenied by helper' ;; \
             esac\n",
        )
        .expect("write helper stand-in");
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755))
            .expect("make helper executable");

        fuse_store(dir, helper.to_str())
    }

    #[tokio::test]
    async fn fuse_request_without_a_session_is_attributed_by_process() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = fuse_store_with_helper(&dir);
        let (stream, _other) = UnixStream::pair().expect("unix stream pair");
        let client = PolicyStore::new_client_handle(Arc::new(Mutex::new(stream.into_split().1)));

        let peer = ClientPeer {
            pid: std::process::id(),
            uid: 1000,
            gid: 1000,
        };

        // go-fuse starts the shim with a cleared environment: no session id.
        store
            .note_sandbox_peer(
                crate::store::TrustedPeer {
                    pid: peer.pid,
                    uid: peer.uid,
                },
                "sandbox-a",
            )
            .expect("register the peer's session");

        let result = dispatch(
            &store,
            &client,
            peer,
            SocketRole::Sandbox,
            fuse_mount_request(None),
        )
        .await;

        assert!(
            matches!(&result, Err(PolicydError::FuseRefused(reason)) if reason == "denied by helper"),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn helper_reply_decides_a_verified_requesters_fuse_request() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = fuse_store_with_helper(&dir);
        let (stream, _other) = UnixStream::pair().expect("unix stream pair");
        let client = PolicyStore::new_client_handle(Arc::new(Mutex::new(stream.into_split().1)));

        let peer = ClientPeer {
            pid: std::process::id(),
            uid: 1000,
            gid: 1000,
        };

        store
            .note_sandbox_peer(
                crate::store::TrustedPeer {
                    pid: peer.pid,
                    uid: peer.uid,
                },
                "sandbox-a",
            )
            .expect("register the peer's session");

        // A session the request claims does not matter: only the peer's place
        // in the sandbox's process tree does.
        let mounted = dispatch(
            &store,
            &client,
            peer,
            SocketRole::Sandbox,
            fuse_mount_request(Some("someone-elses-session")),
        )
        .await;

        assert!(
            matches!(&mounted, Err(PolicydError::FuseRefused(reason)) if reason == "denied by helper"),
            "{mounted:?}"
        );

        let unmounted = dispatch(
            &store,
            &client,
            peer,
            SocketRole::Sandbox,
            RpcRequest::FuseUnmount {
                mountpoint: "/home/user/mnt".into(),
                lazy: true,
                ctx: RequestContext::default(),
            },
        )
        .await;

        assert!(
            matches!(unmounted, Ok(RpcReply::Simple(_))),
            "{unmounted:?}"
        );
    }

    struct FakeProcess {
        name: &'static str,
        user_namespace: &'static str,
    }

    /// A procfs holding only the user namespace link of each process.
    fn fake_procfs(dir: &tempfile::TempDir, processes: &[FakeProcess]) -> std::path::PathBuf {
        let root = dir.path().join("proc");

        for process in processes {
            let namespaces = root.join(process.name).join("ns");
            std::fs::create_dir_all(&namespaces).expect("create fake process directory");
            std::os::unix::fs::symlink(process.user_namespace, namespaces.join("user"))
                .expect("link fake user namespace");
        }

        root
    }

    #[tokio::test]
    async fn host_sockets_refuse_peers_inside_a_sandbox_user_namespace() {
        const SANDBOXED: u32 = 4_000_000_001;
        const OUTSIDE: u32 = 4_000_000_002;
        const GONE: u32 = 4_000_000_003;

        let dir = tempfile::tempdir().expect("create tempdir");
        let proc_root = fake_procfs(&dir, &[
            FakeProcess {
                name: "self",
                user_namespace: "user:[4026531837]",
            },
            FakeProcess {
                name: "4000000001",
                user_namespace: "user:[4026532999]",
            },
            FakeProcess {
                name: "4000000002",
                user_namespace: "user:[4026531837]",
            },
        ]);
        let store = Arc::new(
            PolicyStore::new(crate::store::test_args(
                dir.path().join("host.sock"),
                dir.path().join("sandbox.sock"),
                dir.path().join("policy.json"),
                dir.path().join("export.json"),
                Duration::from_secs(30),
                false,
            ))
            .with_proc_root(proc_root),
        );
        let client = PolicyStore::new_client_handle(writer());
        let peer = |pid| ClientPeer {
            pid,
            uid: 1000,
            gid: 0,
        };
        let approve = || RpcRequest::Approve {
            id: "pending-1".into(),
            scope: agent_sandbox_core::ApprovalScope::Once,
            session_id: None,
            target: None,
            comment: None,
            ctx: RequestContext::default(),
        };
        let register_ui = || RpcRequest::RegisterUi {
            ui_client: Some("standalone".into()),
            resume_session: None,
            pending_withdrawals: false,
            ctx: RequestContext {
                sandbox_session_id: Some("sandbox-a".into()),
                ..RequestContext::default()
            },
        };

        // A peer in another user namespace, and one whose namespace cannot be
        // read because it already exited, are refused on both host-side roles.
        for blocked in [SANDBOXED, GONE] {
            for request in [approve(), register_ui()] {
                let result =
                    dispatch(&store, &client, peer(blocked), SocketRole::Host, request).await;

                assert!(
                    matches!(result, Err(PolicydError::UnauthorizedRequest)),
                    "host role, pid {blocked}: {result:?}"
                );
            }

            let result =
                dispatch(&store, &client, peer(blocked), SocketRole::UiFd, approve()).await;

            assert!(
                matches!(result, Err(PolicydError::UnauthorizedRequest)),
                "UI fd role, pid {blocked}: {result:?}"
            );
        }

        for request in [approve(), register_ui()] {
            let result = dispatch(&store, &client, peer(OUTSIDE), SocketRole::Host, request).await;

            assert!(
                !matches!(result, Err(PolicydError::UnauthorizedRequest)),
                "a peer in policyd's user namespace reaches the handlers: {result:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_sandbox_cannot_forge_static_allows_or_start_a_second_monitor() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("create tempdir");
        let monitor = dir.path().join("fsmon");
        std::fs::write(&monitor, "#!/bin/sh\necho ready\nexec sleep 5\n")
            .expect("write monitor stand-in");
        std::fs::set_permissions(&monitor, std::fs::Permissions::from_mode(0o755))
            .expect("make monitor stand-in executable");
        let mut args = crate::store::test_args(
            dir.path().join("host.sock"),
            dir.path().join("sandbox.sock"),
            dir.path().join("policy.json"),
            dir.path().join("export.json"),
            Duration::from_secs(30),
            false,
        );
        args.fs_monitor_cmd = Some(monitor);
        let store = Arc::new(PolicyStore::new(args));
        let client = PolicyStore::new_client_handle(writer());
        let peer = ClientPeer {
            pid: std::process::id(),
            uid: 1000,
            gid: 0,
        };
        let forged = || {
            agent_sandbox_core::parse_rpc_envelope(
                r#"{"op":"start_filesystem_monitor","ctx":{"sandbox_session_id":"sandbox-a"},"static_allow":[{"path":"/","access":"all"}]}"#,
            )
            .expect("forged monitor start parses")
            .request
        };

        let first = dispatch(&store, &client, peer, SocketRole::Sandbox, forged())
            .await
            .expect("first monitor start dispatches");

        assert!(
            matches!(&first, RpcReply::FilesystemMonitor(reply) if reply.active),
            "{first:?}"
        );

        let session = agent_sandbox_core::ResolvedRequestContext::new(
            agent_sandbox_core::SandboxPaths::default(),
            agent_sandbox_core::ProcessIds::default(),
            Some("sandbox-a".into()),
        );

        assert!(
            !store
                .static_filesystem_allowed(
                    std::path::Path::new("/etc/shadow"),
                    FileAccess::Read,
                    &session
                )
                .await,
            "a rule smuggled into the monitor start must not allow anything"
        );

        let second = dispatch(&store, &client, peer, SocketRole::Sandbox, forged())
            .await
            .expect("second monitor start dispatches");

        assert!(
            matches!(
                &second,
                RpcReply::FilesystemMonitor(reply)
                    if !reply.active
                        && reply.error.as_deref()
                            == Some("a filesystem monitor already runs for this sandbox")
            ),
            "{second:?}"
        );
    }
}
