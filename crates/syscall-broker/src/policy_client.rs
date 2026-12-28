use std::{
    borrow::Cow,
    io,
    path::{Path, PathBuf},
    time::Duration,
};

use agent_sandbox_core::{
    FileAccess, FilesystemCheckReply, PersistentRpcClient, ProcessIds, RequestContext,
    ResourceCheckReply, RpcReply, RpcRequest, StackBuf, wire_context,
};

use crate::{NetworkTarget, ResourceTarget};

/// Persistent sequential policyd client owned by one syscall broker.
pub struct PersistentPolicyClient {
    client: PersistentRpcClient,
    /// The sandbox's paths, shared by every request.
    paths: RequestContext<'static>,
}

impl PersistentPolicyClient {
    /// Connect to the policyd RPC server reachable at `socket_path`.
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self::with_client(PersistentRpcClient::new(socket_path))
    }

    /// Connect to the policyd RPC server reachable at `socket_path`, rejecting
    /// a listener that runs as the connecting uid (a sandbox-resident
    /// impostor). Used by the broker's production path.
    #[must_use]
    pub fn new_trusted(socket_path: impl Into<PathBuf>) -> Self {
        Self::with_client(PersistentRpcClient::new_trusted(socket_path))
    }

    fn with_client(client: PersistentRpcClient) -> Self {
        Self {
            client,
            // The broker inherits the sandbox environment, where the wrapper
            // sets AGENT_SANDBOX_CWD, AGENT_SANDBOX_HOME and
            // AGENT_SANDBOX_PROJECT_ROOT. wire_context resolves them so
            // project-scope approvals have a root.
            paths: wire_context(None, None, None, ProcessIds::default(), None),
        }
    }

    fn bad_reply(&mut self, msg: &'static str) -> io::Error {
        self.client.invalidate();
        io::Error::new(io::ErrorKind::InvalidData, msg)
    }

    /// Ask policyd whether the network `target` is allowed for the given
    /// sandbox session and pid. Returns `false` on denial, bad reply, or error.
    pub async fn check_target(
        &mut self,
        target: NetworkTarget,
        sandbox_session_id: Option<&str>,
        pid: u32,
        timeout: Duration,
    ) -> bool {
        let ip = target.address.ip();
        let port = target.address.port();
        let scheme = target.protocol.as_str();
        let host_stack = StackBuf::<45>::try_fmt(format_args!("{ip}"));
        let host_heap;
        let host = if let Some(s) = host_stack.as_ref().and_then(|buf| buf.as_str().ok()) {
            s
        } else {
            host_heap = ip.to_string();
            host_heap.as_str()
        };
        let url_stack = StackBuf::<64>::try_fmt(format_args!("{scheme}://{host}:{port}"));
        let url = if let Some(s) = url_stack.as_ref().and_then(|buf| buf.as_str().ok()) {
            Cow::Borrowed(s)
        } else {
            Cow::Owned(format!("{scheme}://{host}:{port}"))
        };
        let req = RpcRequest::Check {
            url: Some(url),
            aliases: agent_sandbox_core::WireStringList::empty(),
            host: Some(Cow::Borrowed(host)),
            connect_host: Some(Cow::Borrowed(host)),
            port: Some(port),
            scheme: Cow::Borrowed(scheme),
            ctx: request_context(&self.paths, pid, sandbox_session_id),
            may_prompt: true,
        };
        match request(&mut self.client, &req, timeout).await {
            Ok(RpcReply::Check(reply)) => reply.verdict.allowed,
            Ok(_) => {
                self.client.invalidate();
                false
            }
            Err(_) => false,
        }
    }

    /// Ask policyd whether a resource-gated syscall is allowed.
    ///
    /// # Errors
    /// Returns an error if policyd is unreachable, times out, or sends a
    /// malformed response.
    pub async fn check_resource(
        &mut self,
        target: &ResourceTarget,
        sandbox_session_id: Option<&str>,
        pid: u32,
        timeout: Duration,
    ) -> io::Result<ResourceCheckReply> {
        let req = RpcRequest::CheckResource {
            kind: target.kind(),
            path: Cow::Borrowed(target.as_path()),
            access: target.access,
            ctx: request_context(&self.paths, pid, sandbox_session_id),
        };
        match request(&mut self.client, &req, timeout).await? {
            RpcReply::ResourceCheck(reply) => Ok(reply),
            _ => {
                Err(self.bad_reply("policyd returned a non-ResourceCheck reply for CheckResource"))
            }
        }
    }

    /// Ask policyd whether a filesystem-gated syscall path/access pair is
    /// allowed.
    ///
    /// # Errors
    /// Returns an error if policyd is unreachable, times out, or sends a
    /// malformed response.
    pub async fn check_filesystem(
        &mut self,
        path: &Path,
        access: FileAccess,
        sandbox_session_id: Option<&str>,
        pid: u32,
        timeout: Duration,
    ) -> io::Result<FilesystemCheckReply> {
        let req = RpcRequest::CheckFilesystem {
            path: Cow::Borrowed(path),
            access,
            ctx: request_context(&self.paths, pid, sandbox_session_id),
        };
        match request(&mut self.client, &req, timeout).await? {
            RpcReply::FilesystemCheck(reply) => Ok(reply),
            _ => {
                Err(self
                    .bad_reply("policyd returned a non-FilesystemCheck reply for CheckFilesystem"))
            }
        }
    }
}

fn request_context<'a>(
    paths: &'a RequestContext<'static>,
    pid: u32,
    sandbox_session_id: Option<&'a str>,
) -> RequestContext<'a> {
    RequestContext {
        pid: ProcessIds::from_options(Some(pid), None).pid(),
        sandbox_session_id: sandbox_session_id.map(Cow::Borrowed),
        ..paths.borrowed()
    }
}

async fn request(
    client: &mut PersistentRpcClient,
    req: &RpcRequest<'_>,
    timeout: Duration,
) -> io::Result<RpcReply> {
    client
        .request(req, timeout)
        .await
        .map_err(|error| io::Error::other(error.to_string()))
}
