//! JSON-line RPC server over Unix domain sockets.

mod client;

mod dispatch;
pub(crate) mod peer;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
    os::fd::{AsRawFd, OwnedFd},
    path::Path,
    sync::Arc,
};

use nix::sys::socket::{SockType, UnixAddr, getsockname, getsockopt, sockopt};
use tokio::net::UnixListener;

use crate::store::PolicyStore;

/// JSON-line RPC server exposing the policy store over Unix domain sockets.
///
/// Binds the host, sandbox and (optionally) proxy sockets and serves accepted
/// connections until the returned future completes.
pub struct PolicyServer {
    store: Arc<PolicyStore>,
    inherited_sandbox_listener: Option<OwnedFd>,
    inherited_proxy_listener: Option<OwnedFd>,
}

impl PolicyServer {
    /// Construct a policy server around the given store.
    ///
    /// The caller is responsible for invoking [`PolicyServer::run`].
    pub const fn new(store: Arc<PolicyStore>) -> Self {
        Self {
            store,
            inherited_sandbox_listener: None,
            inherited_proxy_listener: None,
        }
    }

    /// Serve the sandbox socket on a listener inherited from the service
    /// manager instead of binding it.
    ///
    /// The socket then outlives this process, so sandboxes connecting during
    /// a policyd restart queue instead of failing. A descriptor that is not a
    /// listening Unix stream socket bound to the configured sandbox socket
    /// path is ignored and the path is bound normally.
    #[must_use]
    pub fn with_inherited_sandbox_listener(mut self, fd: OwnedFd) -> Self {
        self.inherited_sandbox_listener = Some(fd);
        self
    }

    /// Serve the proxy socket on a listener inherited from the service
    /// manager, so the proxy's requests queue across a policyd restart. The
    /// same validation as the sandbox listener applies.
    #[must_use]
    pub fn with_inherited_proxy_listener(mut self, fd: OwnedFd) -> Self {
        self.inherited_proxy_listener = Some(fd);
        self
    }

    fn adopt_inherited_listener(fd: OwnedFd, expected_path: &Path) -> Option<UnixListener> {
        let bound = getsockname::<UnixAddr>(fd.as_raw_fd()).ok()?;
        let is_expected_path = bound.path() == Some(expected_path);
        let is_listening_stream = getsockopt(&fd, sockopt::AcceptConn).ok()?
            && getsockopt(&fd, sockopt::SockType).ok()? == SockType::Stream;

        if !is_expected_path || !is_listening_stream {
            tracing::warn!(
                socket = %expected_path.display(),
                "ignoring inherited socket that is not the expected listening socket"
            );
            return None;
        }

        let listener = std::os::unix::net::UnixListener::from(fd);
        listener.set_nonblocking(true).ok()?;
        UnixListener::from_std(listener).ok()
    }

    fn bind_socket(path: &Path, mode: u32, group: Option<u32>) -> std::io::Result<UnixListener> {
        if path.exists() {
            std::fs::remove_file(path)?;
        }

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let listener = UnixListener::bind(path)?;

        #[cfg(unix)]
        {
            if let Some(group) = group {
                nix::unistd::chown(
                    path,
                    Some(nix::unistd::Uid::from_raw(0)),
                    Some(nix::unistd::Gid::from_raw(group)),
                )
                .map_err(std::io::Error::other)?;
            }
            let mut perms = std::fs::metadata(path)?.permissions();
            perms.set_mode(mode);
            std::fs::set_permissions(path, perms)?;
        }

        Ok(listener)
    }

    async fn accept_loop(
        listener: UnixListener,
        store: Arc<PolicyStore>,
        role: dispatch::SocketRole,
        socket_path: std::path::PathBuf,
    ) {
        tracing::info!(
            role = ?role,
            socket = %socket_path.display(),
            "policyd listening"
        );

        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let store = store.clone();
                    tokio::spawn(async move {
                        if let Err(err) = client::handle_client(store, stream, role).await {
                            tracing::warn!(error = %err, "policyd client error");
                        }
                    });
                }

                Err(err) => {
                    tracing::error!(error = %err, "policyd accept error");
                }
            }
        }
    }

    /// # Errors
    ///
    /// Returns an error if the host and sandbox socket paths are identical, if
    /// socket binding fails (permissions, path length, or filesystem
    /// issues), or if Unix-domain socket setup fails.
    pub async fn run(mut self) -> std::io::Result<()> {
        let host_socket_path = self.store.args().host_socket.clone();
        let sandbox_socket_path = self.store.args().sandbox_socket.clone();

        if host_socket_path == sandbox_socket_path {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "host and sandbox policy sockets must differ",
            ));
        }

        tokio::spawn(crate::store::run_session_export_ticker(self.store.clone()));
        tokio::spawn(crate::store::run_withdrawal_pump(self.store.clone()));
        tokio::spawn(crate::stall::watch_state_lock(self.store.clone()));

        let proxy_path = self.store.args().proxy_socket.clone();
        let proxy_gid = self.store.args().proxy_gid;

        if let Some(proxy_path) = proxy_path.as_ref()
            && (proxy_path == &host_socket_path || proxy_path == &sandbox_socket_path)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "proxy socket must differ from policy sockets",
            ));
        }

        if proxy_path.is_some() && proxy_gid.is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "proxy group is required when proxy socket is enabled",
            ));
        }

        // Host socket: world-accessible like the pre-hardening default. policyd
        // runs as root, so 0600 would mean only root can connect and
        // the desktop user's UI/approve CLI could never register.
        // Sensitive ops still bind to SO_PEERCRED. Sandbox socket: same
        // mode; RPC auth limits it to request ops.
        let host_listener = Self::bind_socket(&host_socket_path, 0o666, None)?;

        let sandbox_listener = match self
            .inherited_sandbox_listener
            .take()
            .and_then(|fd| Self::adopt_inherited_listener(fd, &sandbox_socket_path))
        {
            Some(listener) => listener,
            None => Self::bind_socket(&sandbox_socket_path, 0o666, None)?,
        };

        if let Some(proxy_path) = proxy_path {
            let proxy_listener = match self
                .inherited_proxy_listener
                .take()
                .and_then(|fd| Self::adopt_inherited_listener(fd, &proxy_path))
            {
                Some(listener) => listener,
                None => Self::bind_socket(&proxy_path, 0o660, proxy_gid)?,
            };

            tokio::join!(
                Self::accept_loop(
                    host_listener,
                    self.store.clone(),
                    dispatch::SocketRole::Host,
                    host_socket_path,
                ),
                Self::accept_loop(
                    sandbox_listener,
                    self.store.clone(),
                    dispatch::SocketRole::Sandbox,
                    sandbox_socket_path,
                ),
                Self::accept_loop(
                    proxy_listener,
                    self.store,
                    dispatch::SocketRole::Proxy,
                    proxy_path,
                ),
            );
        } else {
            tokio::join!(
                Self::accept_loop(
                    host_listener,
                    self.store.clone(),
                    dispatch::SocketRole::Host,
                    host_socket_path,
                ),
                Self::accept_loop(
                    sandbox_listener,
                    self.store,
                    dispatch::SocketRole::Sandbox,
                    sandbox_socket_path,
                ),
            );
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use agent_sandbox_core::{
        ApprovalScope, ApprovalTarget, DbusMessageKind, DbusTarget, FileAccess, ProcessIds,
        RequestContext, ResolvedRequestContext, RpcConnection, RpcMessage, RpcReply, RpcRequest,
        SandboxPaths, UiPush,
    };

    use super::*;
    use crate::store::{PolicydArgs, RestartPaths};

    fn test_args(dir: &tempfile::TempDir) -> PolicydArgs {
        crate::store::test_args(
            dir.path().join("host-policy.sock"),
            dir.path().join("sandbox-policy.sock"),
            dir.path().join("declarative.json"),
            dir.path().join("exported-policy.json"),
            Duration::from_mins(5),
            true,
        )
    }

    async fn send_and_recv(
        socket: &std::path::Path,
        req: RpcRequest,
    ) -> Result<RpcReply, agent_sandbox_core::RpcClientError> {
        let mut conn = RpcConnection::connect(socket).await?;
        conn.request(req).await
    }

    #[tokio::test]
    async fn sandbox_socket_rejects_host_control_requests() {
        let dir = tempfile::tempdir().expect("tempdir");
        let args = test_args(&dir);
        let store = Arc::new(PolicyStore::new(args.clone()));
        let server = PolicyServer::new(store.clone());

        let server_task = tokio::spawn(async move {
            let _ = server.run().await;
        });

        // Allow sockets to be created.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

        // 1. RegisterUi to host socket without a sandbox session is rejected:
        //    otherwise any host-local process could subscribe to prompts by
        //    path.
        let reply = send_and_recv(&args.host_socket, RpcRequest::RegisterUi {
            ui_client: Some("standalone".into()),
            resume_session: None,
            pending_withdrawals: false,
            ctx: RequestContext::default(),
        })
        .await
        .expect("host RegisterUi");

        assert!(
            matches!(&reply, RpcReply::Error(e) if e.error == "approval session does not match pending sandbox session"),
            "host RegisterUi without sandbox_session_id must be rejected, got: {reply:?}"
        );

        // 2. RegisterUi to sandbox socket must be REJECTED. The sandbox socket
        //    is exposed inside the jail; if an attacker could register as the
        //    UI on it they could approve their own Check/Elevate requests (and
        //    Elevate runs approved commands as root on the host). See
        //    `sandbox_socket_blocks_self_approval_escape` for the full chain.
        let reply = send_and_recv(&args.sandbox_socket, RpcRequest::RegisterUi {
            ui_client: Some("standalone".into()),
            resume_session: None,
            pending_withdrawals: false,
            ctx: RequestContext::default(),
        })
        .await
        .expect("sandbox RegisterUi");

        assert!(
            matches!(&reply, RpcReply::Error(e) if e.error == "request not allowed on sandbox policy socket"),
            "sandbox RegisterUi must be rejected, got: {reply:?}"
        );

        // 3. StartFilesystemMonitor to sandbox socket should reach handler.
        let reply = send_and_recv(&args.sandbox_socket, RpcRequest::StartFilesystemMonitor {
            ctx: RequestContext::default(),
        })
        .await
        .expect("sandbox StartFilesystemMonitor");

        assert!(
            matches!(&reply, RpcReply::FilesystemMonitor(r) if !r.active && r.error.as_deref() == Some("fs_monitor_cmd not configured")),
            "sandbox StartFilesystemMonitor should reach handler, got: {reply:?}"
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn register_sandbox_host_accepted_sandbox_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let args = test_args(&dir);
        let store = Arc::new(PolicyStore::new(args.clone()));
        let server = PolicyServer::new(store.clone());

        let server_task = tokio::spawn(async move {
            let _ = server.run().await;
        });

        // Allow sockets to be created.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

        // 1. RegisterSandbox to the host socket is accepted. The wrapper
        //    performs this before the sandbox starts so policy requests are
        //    attributed to the package. The socket peer is this test process,
        //    so the launcher pid must be its real parent.
        let pid = std::process::id();

        let launcher_pid = std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|stat| {
                let end = stat.rfind(')')?;
                let mut fields = stat[end + 1..].split_whitespace();
                fields.next()?;
                fields.next()?.parse().ok()
            })
            .expect("parent pid of the test process");

        let reply = send_and_recv(&args.host_socket, RpcRequest::RegisterSandbox {
            session_id: "sandbox-a".into(),
            package: "omp".into(),
            launcher_pid,
            project_root: std::path::PathBuf::new(),
            static_allow: vec![],
        })
        .await
        .expect("host RegisterSandbox");

        assert!(
            matches!(&reply, RpcReply::Simple(s) if s.ok),
            "host RegisterSandbox must be accepted, got: {reply:?}"
        );

        // 2. RegisterSandbox to the sandbox socket must be REJECTED. The
        //    sandbox socket is exposed inside the jail; allowing registration
        //    there would let a malicious agent attribute its own session to any
        //    package (or none) and forge its identity.
        let reply = send_and_recv(&args.sandbox_socket, RpcRequest::RegisterSandbox {
            session_id: "sandbox-a".into(),
            package: "omp".into(),
            launcher_pid: 0,
            project_root: std::path::PathBuf::new(),
            static_allow: vec![],
        })
        .await
        .expect("sandbox RegisterSandbox");

        assert!(
            matches!(&reply, RpcReply::Error(e) if e.error == "request not allowed on sandbox policy socket"),
            "sandbox RegisterSandbox must be rejected, got: {reply:?}"
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn registered_connection_becomes_uifd_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let args = test_args(&dir);
        let store = Arc::new(PolicyStore::new(args.clone()));
        let server = PolicyServer::new(store.clone());

        let server_task = tokio::spawn(async move {
            let _ = server.run().await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

        // 1. Open a host socket connection and register a UI.
        let mut conn = RpcConnection::connect(&args.host_socket)
            .await
            .expect("connect host socket");

        let reply = conn
            .request(RpcRequest::RegisterUi {
                ui_client: Some("standalone".into()),
                resume_session: None,
                pending_withdrawals: false,
                ctx: RequestContext {
                    sandbox_session_id: Some("s1".into()),
                    ..Default::default()
                },
            })
            .await
            .expect("RegisterUi");

        assert!(
            matches!(&reply, RpcReply::RegisterUi(r) if r.ok),
            "RegisterUi should succeed, got: {reply:?}"
        );

        // 2. On the same connection, Check should be rejected because the
        //    connection transitioned to UiFd.
        let reply = conn
            .request(RpcRequest::Check {
                host: None,
                connect_host: None,
                port: None,
                scheme: "https".into(),
                url: None,
                ctx: RequestContext::default(),
                may_prompt: true,
            })
            .await
            .expect("Check after RegisterUi");

        assert!(
            matches!(&reply, RpcReply::Error(e) if e.error == "request not allowed on inherited UI policy fd"),
            "Check should be rejected on UiFd connection, got: {reply:?}"
        );

        // 3. On the same connection, Status should succeed (allowed on UiFd).
        let reply = conn
            .request(RpcRequest::Status {
                ctx: RequestContext::default(),
            })
            .await
            .expect("Status after RegisterUi");

        assert!(
            matches!(&reply, RpcReply::Status(_)),
            "Status should succeed on UiFd connection, got: {reply:?}"
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn registered_ui_receives_sandbox_network_push() {
        let dir = tempfile::tempdir().expect("tempdir");
        let args = test_args(&dir);
        let store = Arc::new(PolicyStore::new(args.clone()));
        let server = PolicyServer::new(store.clone());

        let server_task = tokio::spawn(async move {
            let _ = server.run().await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

        let mut ui_conn = RpcConnection::connect(&args.host_socket)
            .await
            .expect("connect host socket");

        let reply = ui_conn
            .request(RpcRequest::RegisterUi {
                ui_client: Some("standalone".into()),
                resume_session: None,
                pending_withdrawals: false,
                ctx: RequestContext {
                    cwd: Some("/workspace".into()),
                    home: Some("/home/user".into()),
                    project_root: Some("/workspace".into()),
                    sandbox_session_id: Some("s1".into()),
                    ..Default::default()
                },
            })
            .await
            .expect("RegisterUi");

        assert!(matches!(&reply, RpcReply::RegisterUi(r) if r.ok));

        // Drive the approval directly with an unattributed context (no pid,
        // like a root-daemon report): approvals from real RPC peers carry
        // the peer pid and freeze first, which no test process can satisfy.
        // The push path to the RPC-registered UI is identical either way.
        let check = tokio::spawn({
            let store = store.clone();
            async move {
                store
                    .request_network_approval_with_aliases(
                        "example.com".into(),
                        443,
                        "tcp".into(),
                        "tcp://example.com:443".into(),
                        ResolvedRequestContext::new(
                            SandboxPaths::new("/workspace", "/home/user", "/workspace"),
                            ProcessIds::from_options(None, Some(nix::unistd::getuid().as_raw())),
                            Some("s1".into()),
                        ),
                        Vec::new(),
                    )
                    .await
            }
        });

        let pushed =
            tokio::time::timeout(std::time::Duration::from_secs(1), ui_conn.read_message())
                .await
                .expect("network push timeout")
                .expect("read network push");

        assert!(
            matches!(
                pushed,
                RpcMessage::UiPush(UiPush::NetworkRequest {
                    host: Some(ref host),
                    port: Some(443),
                    ..
                }) if host == "example.com"
            ),
            "expected network push, got: {pushed:?}"
        );

        check.abort();
        server_task.abort();
    }

    #[tokio::test]
    async fn late_ui_registration_flushes_pending_dbus_push() {
        let dir = tempfile::tempdir().expect("tempdir");
        let args = test_args(&dir);
        let store = Arc::new(PolicyStore::new(args.clone()));
        let server = PolicyServer::new(store.clone());

        let server_task = tokio::spawn(async move {
            let _ = server.run().await;
        });

        tokio::time::sleep(Duration::from_millis(200)).await;
        let approval_store = store.clone();

        let approval_task = tokio::spawn(async move {
            approval_store
                .request_dbus_approval(
                    DbusTarget::session(
                        "org.freedesktop.secrets",
                        "/org/freedesktop/secrets",
                        "org.freedesktop.DBus.Properties",
                        "Get",
                        DbusMessageKind::MethodCall,
                        "ss",
                        Vec::new(),
                    ),
                    ResolvedRequestContext {
                        paths: SandboxPaths::from_wire(
                            Some("/workspace".into()),
                            Some("/home/user".into()),
                            Some("/workspace".into()),
                        ),
                        ids: ProcessIds::from_options(None, Some(1000)),
                        sandbox_session_id: Some("s1".into()),
                        package: None,
                    },
                )
                .await
        });

        for _ in 0..100 {
            if !store.pending_summaries().await.is_empty() {
                break;
            }

            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        assert_eq!(store.pending_summaries().await.len(), 1);

        let mut ui_conn = RpcConnection::connect(&args.host_socket)
            .await
            .expect("connect host socket");

        let reply = ui_conn
            .request(RpcRequest::RegisterUi {
                ui_client: Some("standalone".into()),
                resume_session: None,
                pending_withdrawals: false,
                ctx: RequestContext {
                    cwd: Some("/workspace".into()),
                    home: Some("/home/user".into()),
                    project_root: Some("/workspace".into()),
                    sandbox_session_id: Some("s1".into()),
                    ..Default::default()
                },
            })
            .await
            .expect("RegisterUi");

        let RpcReply::RegisterUi(registered) = reply else {
            panic!("expected successful UI registration, got: {reply:?}");
        };

        assert!(registered.ok);

        let pushed = tokio::time::timeout(Duration::from_secs(1), ui_conn.read_message())
            .await
            .expect("D-Bus push timeout")
            .expect("read D-Bus push");

        assert!(
            matches!(
                pushed,
                RpcMessage::UiPush(UiPush::DbusRequest { ref target, .. })
                    if target.destination == "org.freedesktop.secrets"
            ),
            "expected D-Bus push, got: {pushed:?}"
        );

        let RpcMessage::UiPush(UiPush::DbusRequest { id, .. }) = pushed else {
            unreachable!();
        };

        let reply = send_and_recv(&args.host_socket, RpcRequest::Approve {
            id,
            scope: ApprovalScope::Once,
            session_id: Some(registered.session_id),
            target: None,
            comment: None,
            ctx: RequestContext {
                cwd: Some("/workspace".into()),
                home: Some("/home/user".into()),
                project_root: Some("/workspace".into()),
                sandbox_session_id: Some("s1".into()),
                ..Default::default()
            },
        })
        .await
        .expect("approve pending D-Bus request");

        assert!(reply.scope_succeeded(), "approval failed: {reply:?}");
        let verdict = approval_task.await.expect("D-Bus approval task");
        assert!(verdict.verdict.allowed);
        server_task.abort();
    }

    #[tokio::test]
    async fn registered_ui_receives_sandbox_elevation_push() {
        // policyd only prompts for commands it can run from the system
        // profile, which build sandboxes lack.
        if !std::path::Path::new("/run/current-system/sw/bin/whoami").is_file() {
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let args = test_args(&dir);
        let store = Arc::new(PolicyStore::new(args.clone()));
        let server = PolicyServer::new(store.clone());

        let server_task = tokio::spawn(async move {
            let _ = server.run().await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

        let mut ui_conn = RpcConnection::connect(&args.host_socket)
            .await
            .expect("connect host socket");

        let reply = ui_conn
            .request(RpcRequest::RegisterUi {
                ui_client: Some("standalone".into()),
                resume_session: None,
                pending_withdrawals: false,
                ctx: RequestContext {
                    cwd: Some("/workspace".into()),
                    home: Some("/home/user".into()),
                    project_root: Some("/workspace".into()),
                    sandbox_session_id: Some("s1".into()),
                    ..Default::default()
                },
            })
            .await
            .expect("RegisterUi");

        assert!(matches!(&reply, RpcReply::RegisterUi(r) if r.ok));

        // Unattributed, like the network push test: an elevation from a real
        // RPC peer freezes the peer's scope first, which no test process has.
        let elevation = tokio::spawn({
            let store = store.clone();
            async move {
                store
                    .request_elevation(
                        vec!["whoami".into()],
                        ResolvedRequestContext::new(
                            SandboxPaths::new("/workspace", "/home/user", "/workspace"),
                            ProcessIds::from_options(None, Some(nix::unistd::getuid().as_raw())),
                            Some("s1".into()),
                        ),
                    )
                    .await
            }
        });

        let pushed =
            tokio::time::timeout(std::time::Duration::from_secs(1), ui_conn.read_message())
                .await
                .expect("elevation push timeout")
                .expect("read elevation push");

        assert!(
            matches!(
                &pushed,
                RpcMessage::UiPush(UiPush::ElevationRequest {
                    argv: Some(elevation_argv),
                    ..
                }) if elevation_argv == &vec!["whoami".to_string()]
            ),
            "expected elevation push, got: {pushed:?}"
        );

        elevation.abort();
        server_task.abort();
    }

    /// Regression for the self-approval sandbox escape.
    ///
    /// Threat model: a malicious agent inside the jail can reach the
    /// sandbox-facing policy socket
    /// (`/run/agent-sandbox/shared/sandbox-policy.sock`, bound into the sandbox
    /// by bwrap). The attack is:
    ///   1. Connect to the sandbox socket.
    ///   2. `RegisterUi` to transition the connection to the `UiFd` role.
    ///   3. Issue an `Elevate` (or `Check`) on another connection.
    ///   4. Receive the prompt push (the attacker matches its own route) and
    ///      read the `pending_id`.
    ///   5. `Approve` the pending id from the `UiFd` connection.
    /// Because policyd runs as root and `Elevate` executes the approved argv
    /// on the host, this is arbitrary-code-execution as root with no human
    /// ever answering a prompt.
    ///
    /// The fix gates the whole chain at step 2: `RegisterUi` is rejected on
    /// the sandbox socket, so an attacker can never attain the `UiFd` role
    /// from inside the jail, and therefore can never call `Approve`.
    #[tokio::test]
    async fn sandbox_socket_blocks_self_approval_escape() {
        let dir = tempfile::tempdir().expect("tempdir");
        let args = test_args(&dir);
        let store = Arc::new(PolicyStore::new(args.clone()));
        let server = PolicyServer::new(store.clone());

        let server_task = tokio::spawn(async move {
            let _ = server.run().await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

        // Attacker (inside the sandbox) connects to the sandbox socket and
        // attempts to register as the UI. This MUST be rejected; without the
        // fix it succeeds and the connection becomes an approval-capable UiFd.
        let mut attacker = RpcConnection::connect(&args.sandbox_socket)
            .await
            .expect("connect sandbox socket");

        let reply = attacker
            .request(RpcRequest::RegisterUi {
                ui_client: Some("standalone".into()),
                resume_session: None,
                pending_withdrawals: false,
                ctx: RequestContext {
                    cwd: Some("/workspace".into()),
                    home: Some("/home/user".into()),
                    project_root: Some("/workspace".into()),
                    sandbox_session_id: Some("attacker".into()),
                    ..Default::default()
                },
            })
            .await
            .expect("sandbox RegisterUi");

        assert!(
            matches!(&reply, RpcReply::Error(e) if e.error == "request not allowed on sandbox policy socket"),
            "sandbox RegisterUi must be rejected to block the self-approval escape, got: {reply:?}"
        );

        // Because registration was rejected, the connection did NOT transition
        // to UiFd. A follow-up Approve on the same connection must also be
        // rejected (still Sandbox role), proving the approval capability was
        // never granted.
        let reply = attacker
            .request(RpcRequest::Approve {
                id: "elev:fabricated".into(),
                scope: ApprovalScope::Once,
                session_id: None,
                target: None,
                comment: None,
                ctx: RequestContext::default(),
            })
            .await
            .expect("sandbox Approve");

        assert!(
            matches!(&reply, RpcReply::Error(e) if e.error == "request not allowed on sandbox policy socket"),
            "Approve must remain blocked on a sandbox connection that failed to register, got: \
             {reply:?}"
        );

        server_task.abort();
    }

    /// Regression: approving one prompt with a directory rule left queued
    /// prompts it covers pending, so the UI asked about each of them again.
    #[tokio::test]
    async fn scoped_decision_settles_queued_prompts_it_covers() {
        let dir = tempfile::tempdir().expect("tempdir");
        let args = test_args(&dir);
        let store = Arc::new(PolicyStore::new(args.clone()));
        let server = PolicyServer::new(store.clone());

        let server_task = tokio::spawn(async move {
            let _ = server.run().await;
        });

        tokio::time::sleep(Duration::from_millis(200)).await;

        // Status lists a session's pendings only to the session owner.
        let launcher_pid = std::fs::read_to_string(format!("/proc/{}/stat", std::process::id()))
            .ok()
            .and_then(|stat| {
                let end = stat.rfind(')')?;
                let mut fields = stat[end + 1..].split_whitespace();
                fields.next()?;
                fields.next()?.parse().ok()
            })
            .expect("parent pid of the test process");

        let reply = send_and_recv(&args.host_socket, RpcRequest::RegisterSandbox {
            session_id: "s1".into(),
            package: "omp".into(),
            launcher_pid,
            project_root: std::path::PathBuf::new(),
            static_allow: vec![],
        })
        .await
        .expect("RegisterSandbox");
        assert!(matches!(&reply, RpcReply::Simple(s) if s.ok), "{reply:?}");

        let home = dir.path().join("home");
        let project = home.join("project");
        let slides = project.join("slides");
        std::fs::create_dir_all(&slides).expect("create slides dir");

        let ui_ctx = RequestContext {
            cwd: Some(project.clone()),
            home: Some(home.clone()),
            project_root: Some(project.clone()),
            sandbox_session_id: Some("s1".into()),
            ..Default::default()
        };

        let mut ui_conn = RpcConnection::connect(&args.host_socket)
            .await
            .expect("connect host socket");

        let RpcReply::RegisterUi(registered) = ui_conn
            .request(RpcRequest::RegisterUi {
                ui_client: Some("standalone".into()),
                resume_session: None,
                pending_withdrawals: false,
                ctx: ui_ctx.clone(),
            })
            .await
            .expect("RegisterUi")
        else {
            panic!("expected UI registration");
        };
        assert!(registered.ok);

        let requests = ["talk.pptx", "poster.png"].map(|name| {
            let path = slides.join(name);
            std::fs::write(&path, b"").expect("write slide file");
            let store = store.clone();
            let ctx = ResolvedRequestContext::new(
                SandboxPaths::new(&project, &home, &project),
                ProcessIds::from_options(None, Some(nix::unistd::getuid().as_raw())),
                Some("s1".into()),
            );

            tokio::spawn(async move {
                store
                    .request_filesystem_approval(path, FileAccess::Read, ctx)
                    .await
            })
        });

        let mut pushes = Vec::new();
        while pushes.len() < 2 {
            let message = tokio::time::timeout(Duration::from_secs(1), ui_conn.read_message())
                .await
                .expect("filesystem push timeout")
                .expect("read filesystem push");

            if let RpcMessage::UiPush(push @ UiPush::FilesystemRequest { .. }) = message {
                pushes.push(push);
            }
        }

        let UiPush::FilesystemRequest { id, .. } = &pushes[0] else {
            unreachable!();
        };

        let RpcReply::Status(before) = send_and_recv(&args.host_socket, RpcRequest::Status {
            ctx: ui_ctx.clone(),
        })
        .await
        .expect("status") else {
            panic!("expected status reply");
        };
        assert!(
            pushes
                .iter()
                .all(|push| before.pending.iter().any(|pending| push.is_for(pending))),
            "status must list both open prompts: {:?}",
            before.pending
        );

        let reply = send_and_recv(&args.host_socket, RpcRequest::Approve {
            id: id.clone(),
            scope: ApprovalScope::Session,
            session_id: Some(registered.session_id),
            target: Some(ApprovalTarget::FilesystemPath {
                path: slides.clone(),
            }),
            comment: None,
            ctx: ui_ctx.clone(),
        })
        .await
        .expect("approve first prompt");
        assert!(reply.scope_succeeded(), "approval failed: {reply:?}");

        // The UI checks this before opening the queued second prompt.
        let RpcReply::Status(status) =
            send_and_recv(&args.host_socket, RpcRequest::Status { ctx: ui_ctx })
                .await
                .expect("status")
        else {
            panic!("expected status reply");
        };
        assert!(
            !status
                .pending
                .iter()
                .any(|pending| pushes[1].is_for(pending)),
            "covered prompt must no longer be pending: {:?}",
            status.pending
        );

        for request in requests {
            let check = tokio::time::timeout(Duration::from_secs(1), request)
                .await
                .expect("covered request must not wait for its own prompt")
                .expect("request task");
            assert!(check.verdict.allowed, "covered request denied: {check:?}");
        }

        server_task.abort();
    }

    fn spawn_server(store: &Arc<PolicyStore>) -> tokio::task::JoinHandle<()> {
        let server = PolicyServer::new(store.clone());
        tokio::spawn(async move {
            let _ = server.run().await;
        })
    }

    struct RegisteredUi {
        conn: RpcConnection,
        session_id: String,
    }

    async fn register_ui(
        socket: &std::path::Path,
        ctx: &RequestContext,
        resume_session: Option<String>,
    ) -> RegisteredUi {
        let mut conn = RpcConnection::connect(socket)
            .await
            .expect("connect host socket");
        let RpcReply::RegisterUi(registered) = conn
            .request(RpcRequest::RegisterUi {
                ui_client: Some("standalone".into()),
                resume_session,
                pending_withdrawals: false,
                ctx: ctx.clone(),
            })
            .await
            .expect("RegisterUi")
        else {
            panic!("expected UI registration");
        };
        assert!(registered.ok);
        RegisteredUi {
            conn,
            session_id: registered.session_id,
        }
    }

    /// A policyd restart drops every UI connection. The UI reconnects with
    /// its previous session id and must keep that session's approvals.
    #[tokio::test]
    async fn session_approval_survives_policyd_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let args = test_args(&dir);
        let paths = RestartPaths {
            state: dir.path().join("sandbox-state.json"),
            handoff: dir.path().join("policyd-handoff.json"),
        };
        let home = dir.path().join("home");
        let project = home.join("project");
        std::fs::create_dir_all(&project).expect("create project dir");
        let path = project.join("notes.txt");
        std::fs::write(&path, b"").expect("write file");

        let ui_ctx = RequestContext {
            cwd: Some(project.clone()),
            home: Some(home.clone()),
            project_root: Some(project.clone()),
            sandbox_session_id: Some("s1".into()),
            ..Default::default()
        };
        let ctx = ResolvedRequestContext::new(
            SandboxPaths::new(&project, &home, &project),
            ProcessIds::from_options(None, Some(nix::unistd::getuid().as_raw())),
            Some("s1".into()),
        );

        let mut first = PolicyStore::new(args.clone());
        first.restore_from(paths.clone());
        let first = Arc::new(first);
        let first_server = spawn_server(&first);
        tokio::time::sleep(Duration::from_millis(200)).await;

        let RegisteredUi {
            conn: mut ui_conn,
            session_id,
        } = register_ui(&args.host_socket, &ui_ctx, None).await;

        let request = tokio::spawn({
            let first = first.clone();
            let path = path.clone();
            let ctx = ctx.clone();
            async move { first.check_filesystem(path, FileAccess::Read, ctx).await }
        });

        let id = loop {
            let message = tokio::time::timeout(Duration::from_secs(1), ui_conn.read_message())
                .await
                .expect("filesystem push timeout")
                .expect("read filesystem push");

            if let RpcMessage::UiPush(UiPush::FilesystemRequest { id, .. }) = message {
                break id;
            }
        };

        let reply = send_and_recv(&args.host_socket, RpcRequest::Approve {
            id,
            scope: ApprovalScope::Session,
            session_id: Some(session_id.clone()),
            target: Some(ApprovalTarget::FilesystemPath { path: path.clone() }),
            comment: None,
            ctx: ui_ctx.clone(),
        })
        .await
        .expect("approve prompt");
        assert!(reply.scope_succeeded(), "approval failed: {reply:?}");
        assert!(request.await.expect("request task").verdict.allowed);

        // The stopping daemon exits holding the state lock; here the first
        // daemon is aborted instead.
        let frozen = first.write_handoff().await.expect("write handoff");
        first_server.abort();
        let _ = first_server.await;
        drop(frozen);
        drop(ui_conn);

        let mut second = PolicyStore::new(args.clone());
        second.restore_from(paths.clone());
        assert!(
            !paths.handoff.exists(),
            "a handoff must be applied only once"
        );
        let second = Arc::new(second);
        let second_server = spawn_server(&second);
        tokio::time::sleep(Duration::from_millis(200)).await;

        let resumed = register_ui(&args.host_socket, &ui_ctx, Some(session_id.clone())).await;
        assert_eq!(resumed.session_id, session_id);

        let check = tokio::time::timeout(
            Duration::from_secs(1),
            second.check_filesystem(path, FileAccess::Read, ctx),
        )
        .await
        .expect("a session approval must not prompt again after a restart");
        assert!(check.verdict.allowed, "session approval lost: {check:?}");

        second_server.abort();
    }

    async fn sandbox_register_ui_error(socket: &std::path::Path) -> String {
        let reply = send_and_recv(socket, RpcRequest::RegisterUi {
            ui_client: Some("standalone".into()),
            resume_session: None,
            pending_withdrawals: false,
            ctx: RequestContext::default(),
        })
        .await
        .expect("sandbox RegisterUi");

        let RpcReply::Error(error) = reply else {
            panic!("expected error reply, got {reply:?}");
        };
        error.error
    }

    #[tokio::test]
    async fn inherited_sandbox_listener_serves_connections_queued_before_start() {
        let dir = tempfile::tempdir().expect("tempdir");
        let args = test_args(&dir);
        let inherited =
            std::os::unix::net::UnixListener::bind(&args.sandbox_socket).expect("bind inherited");
        let inode = std::fs::metadata(&args.sandbox_socket).expect("metadata");

        // The kernel queues this connection until the server accepts it.
        let queued = tokio::spawn({
            let socket = args.sandbox_socket.clone();
            async move { sandbox_register_ui_error(&socket).await }
        });

        let store = Arc::new(PolicyStore::new(args.clone()));
        let server = PolicyServer::new(store).with_inherited_sandbox_listener(inherited.into());
        let server_task = tokio::spawn(async move {
            let _ = server.run().await;
        });

        assert_eq!(
            queued.await.expect("queued request"),
            "request not allowed on sandbox policy socket"
        );

        let served = std::fs::metadata(&args.sandbox_socket).expect("metadata");
        assert_eq!(
            std::os::unix::fs::MetadataExt::ino(&served),
            std::os::unix::fs::MetadataExt::ino(&inode),
            "the inherited socket inode must not be replaced"
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn inherited_listener_for_another_path_is_ignored() {
        let dir = tempfile::tempdir().expect("tempdir");
        let args = test_args(&dir);
        let unrelated = std::os::unix::net::UnixListener::bind(dir.path().join("other.sock"))
            .expect("bind unrelated");

        let store = Arc::new(PolicyStore::new(args.clone()));
        let server = PolicyServer::new(store).with_inherited_sandbox_listener(unrelated.into());
        let server_task = tokio::spawn(async move {
            let _ = server.run().await;
        });

        tokio::time::sleep(Duration::from_millis(200)).await;

        assert_eq!(
            sandbox_register_ui_error(&args.sandbox_socket).await,
            "request not allowed on sandbox policy socket"
        );

        server_task.abort();
    }
}
