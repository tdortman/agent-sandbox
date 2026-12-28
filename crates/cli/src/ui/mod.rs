//! Long-lived policyd UI client (graphical Qt prompts).

mod dialog;
mod kinds;
mod prompt;
mod settle;

use std::{
    borrow::Cow,
    collections::VecDeque,
    fs::{File, OpenOptions},
    future::Future,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

use agent_sandbox_core::{
    DbusBus, DbusMessageKind, DbusTarget, RequestContext, RpcClientError, RpcConnection,
    RpcMessage, RpcReply, RpcRequest, SandboxPaths, UiPush,
};
use clap::Parser;
use dialog::Withdrawn;
use nix::fcntl::{Flock, FlockArg, OFlag};
use prompt::ClientContext;
pub(crate) use prompt::format_secret_attributes;
use tokio::sync::mpsc;
use tracing::{info, warn};

/// Errors produced by the long-lived UI client.
#[derive(Debug, thiserror::Error)]
pub enum UiCliError {
    /// A general UI client error with the given message.
    #[error("{0}")]
    Register(String),

    /// An error from the underlying RPC client.
    #[error(transparent)]
    Rpc(#[from] RpcClientError),
}

const PROMPT_LOCK_FILE_NAME: &str = "agent-sandbox-ui.prompt.lock";
const MAX_QUEUED_PUSHES: usize = 64;

/// Return the D-Bus bus name string (`"session"` or `"system"`) for `bus`.
#[must_use]
pub const fn bus_name(bus: DbusBus) -> &'static str {
    match bus {
        DbusBus::Session => "session",
        DbusBus::System => "system",
    }
}

/// Return the D-Bus message type name for `kind`.
#[must_use]
pub const fn message_kind_name(kind: DbusMessageKind) -> &'static str {
    match kind {
        DbusMessageKind::MethodCall => "method_call",
        DbusMessageKind::MethodReturn => "method_return",
        DbusMessageKind::Error => "error",
        DbusMessageKind::Signal => "signal",
    }
}

/// Return `signature` unchanged, or `"<empty>"` when empty.
#[must_use]
pub const fn signature_display(signature: &str) -> &str {
    if signature.is_empty() {
        "<empty>"
    } else {
        signature
    }
}

#[must_use]
pub(crate) fn dbus_fd_display(target: &DbusTarget) -> String {
    target
        .fd_metadata
        .iter()
        .enumerate()
        .map(|(i, m)| format!("{i}: kind={}, read_only={}", m.kind, m.read_only))
        .collect::<Vec<_>>()
        .join("; ")
}

fn is_safe_runtime_dir(path: &Path, uid: u32) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|m| m.file_type().is_dir() && m.uid() == uid && m.mode().trailing_zeros() >= 6)
}

fn prompt_lock_path() -> Result<PathBuf, UiCliError> {
    let uid = nix::unistd::Uid::current().as_raw();
    std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute() && is_safe_runtime_dir(p, uid))
        .or_else(|| {
            let p = PathBuf::from("/run/user").join(uid.to_string());
            is_safe_runtime_dir(&p, uid).then_some(p)
        })
        .map(|p| p.join(PROMPT_LOCK_FILE_NAME))
        .ok_or_else(|| {
            UiCliError::Register("no safe per-user runtime directory for the prompt lock".into())
        })
}

pub(super) async fn prompt_blocking<F, T>(operation: F) -> Result<T, UiCliError>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(operation)
        .await
        .map_err(|_| UiCliError::Register("prompt join failed".into()))
}

async fn acquire_prompt_lock(path: PathBuf) -> Result<Flock<File>, UiCliError> {
    prompt_blocking(move || {
        let lock_err = |action: &str, err: &dyn std::fmt::Display| {
            UiCliError::Register(format!(
                "failed to {action} prompt lock {}: {err}",
                path.display()
            ))
        };
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(OFlag::O_NOFOLLOW.bits())
            .open(&path)
            .map_err(|err| lock_err("open", &err))?;
        let metadata = file.metadata().map_err(|err| lock_err("inspect", &err))?;
        if metadata.uid() != nix::unistd::Uid::current().as_raw()
            || (metadata.mode() & 0o7777) != 0o600
        {
            return Err(UiCliError::Register(format!(
                "prompt lock {} has unsafe ownership or permissions",
                path.display()
            )));
        }
        Flock::lock(file, FlockArg::LockExclusive).map_err(|(_, err)| lock_err("lock", &err))
    })
    .await?
}

#[derive(Parser, Debug)]
#[command(
    name = "agent-sandbox-ui",
    version,
    about = "Long-lived policyd UI client that surfaces interactive approval prompts"
)]
struct Cli {
    /// Path to the policyd Unix domain socket.
    #[arg(
        long,
        value_name = "SOCKET",
        env = "AGENT_SANDBOX_POLICY_SOCKET",
        default_value = "/run/agent-sandbox/policy.sock"
    )]
    socket: PathBuf,
    /// Working directory inside the sandbox.
    #[arg(long, value_name = "DIR", env = "AGENT_SANDBOX_CWD")]
    cwd: Option<PathBuf>,
    /// Home directory inside the sandbox.
    #[arg(long, value_name = "DIR", env = "AGENT_SANDBOX_HOME")]
    home: Option<PathBuf>,
    /// Project root inside the sandbox.
    #[arg(long, value_name = "DIR", env = "AGENT_SANDBOX_PROJECT_ROOT")]
    project_root: Option<PathBuf>,
    /// Sandbox session id for routing pending requests.
    #[arg(long, value_name = "ID", env = "AGENT_SANDBOX_SESSION_ID")]
    sandbox_session_id: Option<String>,
}

/// Run the UI client: parse CLI args, connect to policyd, and process pushes.
///
/// # Errors
/// Returns [`UiCliError`] when the RPC connection or push processing fails.
pub async fn run() -> Result<(), UiCliError> {
    let cli = Cli::parse();
    let paths = SandboxPaths::from_wire(cli.cwd, cli.home, cli.project_root);
    let client = UiClient {
        socket: cli.socket,
        paths,
        sandbox_session_id: cli.sandbox_session_id,
    };
    let mut resume_session: Option<String> = None;

    loop {
        match client.session(&mut resume_session).await {
            Ok(()) => {}
            Err(UiCliError::Register(err)) => {
                warn!(error = %err, "registration rejected; exiting");
                return Ok(());
            }
            Err(err) => warn!(error = %err, "disconnected; retrying"),
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

struct UiClient {
    socket: PathBuf,
    paths: SandboxPaths,
    sandbox_session_id: Option<String>,
}

impl UiClient {
    async fn session(&self, resume_session: &mut Option<String>) -> Result<(), UiCliError> {
        let mut conn = RpcConnection::connect(&self.socket).await?;
        let mut ctx = RequestContext::from(&self.paths);
        ctx.sandbox_session_id = self.sandbox_session_id.as_deref().map(Cow::Borrowed);

        conn.write_request(&RpcRequest::RegisterUi {
            ui_client: Some("standalone".into()),
            resume_session: resume_session.as_deref().map(Cow::Borrowed),
            pending_withdrawals: true,
            ctx,
        })
        .await?;

        let mut queued = VecDeque::new();
        let session_id = loop {
            match conn.read_message().await? {
                RpcMessage::Reply(RpcReply::RegisterUi(r)) if r.ok => {
                    info!("connected to policyd");
                    break r.session_id;
                }
                RpcMessage::Reply(RpcReply::Error(e)) => {
                    return Err(UiCliError::Register(e.error.into_owned()));
                }
                RpcMessage::UiPush(push) if queued.len() < MAX_QUEUED_PUSHES => {
                    queued.push_back(push);
                }
                RpcMessage::UiPush(_) => warn!("push queue full before registration; dropping"),
                RpcMessage::Reply(_) | RpcMessage::Heartbeat(_) => {}
            }
        };
        let session_id: &str = resume_session.insert(session_id);

        let (forward, pushes) = mpsc::unbounded_channel();
        let reading = async move {
            loop {
                if let RpcMessage::UiPush(push) = conn.read_message().await?
                    && forward.send(push).is_err()
                {
                    return Ok::<(), UiCliError>(());
                }
            }
        };
        let serving = serve_prompts(queued, pushes, |push, withdrawn| {
            self.handle_prompt(session_id, push, withdrawn)
        });
        let (read, ()) = tokio::join!(reading, serving);
        read
    }

    async fn handle_prompt(&self, session_id: &str, push: UiPush<'static>, withdrawn: Withdrawn) {
        let lock_path = match prompt_lock_path() {
            Ok(path) => path,
            Err(err) => {
                warn!(error = %err, "prompt lock error");
                return;
            }
        };
        let _prompt_lock = tokio::select! {
            biased;
            () = withdrawn.raised() => {
                info!("dropped prompt policyd withdrew while it waited for its turn");
                return;
            }
            lock = acquire_prompt_lock(lock_path) => match lock {
                Ok(lock) => lock,
                Err(err) => {
                    warn!(error = %err, "prompt lock error");
                    return;
                }
            },
        };
        let client = ClientContext {
            socket: &self.socket,
            paths: &self.paths,
            session_id: Some(session_id),
            sandbox_session_id: self.sandbox_session_id.as_deref(),
        };
        if let Err(err) = settle::handle_push(&client, push, withdrawn).await {
            warn!(error = %err, "prompt error");
        }
    }
}

fn admit(
    queue: &mut VecDeque<UiPush<'static>>,
    push: UiPush<'static>,
) -> Option<Cow<'static, str>> {
    let UiPush::PendingWithdrawn { id } = push else {
        queue.push_back(push);
        return None;
    };
    queue.retain(|q| q.request_id().as_deref() != Some(&*id));
    Some(id)
}

async fn serve_prompts<Fut: Future<Output = ()>>(
    early: VecDeque<UiPush<'static>>,
    mut pushes: mpsc::UnboundedReceiver<UiPush<'static>>,
    mut handle: impl FnMut(UiPush<'static>, Withdrawn) -> Fut,
) {
    let mut queue = VecDeque::new();
    for push in early {
        admit(&mut queue, push);
    }

    loop {
        while let Ok(push) = pushes.try_recv() {
            admit(&mut queue, push);
        }
        if pushes.is_closed() {
            return;
        }
        let Some(push) = queue.pop_front() else {
            let Some(push) = pushes.recv().await else {
                return;
            };
            admit(&mut queue, push);
            continue;
        };

        let id = push.request_id().map(Cow::into_owned);
        let withdrawn = Withdrawn::default();
        let handling = handle(push, withdrawn.clone());
        tokio::pin!(handling);

        loop {
            tokio::select! {
                () = &mut handling => break,
                received = pushes.recv(), if !pushes.is_closed() => {
                    if let Some(push) = received
                        && let Some(gone) = admit(&mut queue, push)
                        && id.as_deref() == Some(&*gone)
                    {
                        withdrawn.raise();
                    }
                }
            }
        }
    }
}
