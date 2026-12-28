//! Host CLI for pending policy approvals.

use std::{
    io,
    path::{Path, PathBuf},
    time::Duration,
};

use agent_sandbox_core::{
    ApprovalScope, HttpMethod, HttpMethodMatcher, HttpRuleTarget, HttpUrl, PendingSummary,
    PolicyListing, RequestContext, RpcReply, RpcRequest, SandboxPaths, contract_project_path,
    policy_rpc, remote::Access, render_argv,
};
use clap::{Args, Parser, Subcommand};

use crate::{
    output::{closed_pipe_is_done, emit},
    ui::{
        bus_name, dbus_fd_display, format_secret_attributes, message_kind_name, signature_display,
    },
};

#[derive(Parser, Debug)]
#[command(
    name = "agent-sandbox-approve",
    version,
    about = "Inspect and resolve pending policy approval requests"
)]
struct Cli {
    /// Path to the policyd Unix domain socket.
    #[arg(
        long,
        value_name = "SOCKET",
        default_value = "/run/agent-sandbox/policy.sock"
    )]
    socket: PathBuf,

    #[command(subcommand)]
    cmd: Command,
}

#[derive(Args, Debug)]
struct ContextArgs {
    /// Home directory inside the sandbox.
    #[arg(long, value_name = "DIR", env = "AGENT_SANDBOX_HOME")]
    home: Option<PathBuf>,
    /// Working directory inside the sandbox.
    #[arg(long, value_name = "DIR", env = "AGENT_SANDBOX_CWD")]
    cwd: Option<PathBuf>,
    /// Project root inside the sandbox.
    #[arg(long, value_name = "DIR", env = "AGENT_SANDBOX_PROJECT_ROOT")]
    project_root: Option<PathBuf>,
}

#[derive(Args, Debug)]
struct DecisionArgs {
    /// Session id the request belongs to (required for session scope).
    #[arg(long, value_name = "ID")]
    session_id: Option<String>,
    #[command(flatten)]
    context: ContextArgs,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// List every pending approval request.
    Pending {
        #[command(flatten)]
        context: ContextArgs,
    },
    /// Approve a pending request at the requested scope.
    Approve {
        id: String,
        #[arg(value_name = "SCOPE")]
        scope: ApprovalScope,
        #[command(flatten)]
        decision: DecisionArgs,
    },
    /// Pre-approve a (host, port) pair directly in policyd.
    ApproveHost {
        host: String,
        port: u16,
        #[arg(value_name = "SCOPE")]
        scope: ApprovalScope,
        #[command(flatten)]
        decision: DecisionArgs,
    },
    /// Pre-approve a decoded HTTP method and URL target.
    ApproveHttp {
        url: String,
        #[arg(value_name = "SCOPE")]
        scope: ApprovalScope,
        #[arg(long, value_name = "METHOD", conflicts_with = "all_methods")]
        method: Option<String>,
        #[arg(long, conflicts_with = "method")]
        all_methods: bool,
        #[command(flatten)]
        decision: DecisionArgs,
    },
    /// Register a sandbox session's package identity with policyd.
    RegisterSandbox {
        session_id: String,
        #[arg(long, value_name = "NAME")]
        package: String,
        #[arg(long, value_name = "PID", value_parser = clap::value_parser!(u32).range(1..))]
        launcher_pid: u32,
        #[arg(long, value_name = "DIR")]
        project_root: Option<PathBuf>,
        #[arg(long, value_name = "JSON")]
        static_allow: Option<String>,
    },
    /// Deny a pending request at the requested scope (default: once).
    Deny {
        id: String,
        #[arg(value_name = "SCOPE", default_value = "once")]
        scope: ApprovalScope,
        #[command(flatten)]
        decision: DecisionArgs,
    },
}

/// Parse CLI args, dispatch to the matching subcommand, and print the result.
///
/// # Errors
/// Returns [`ApproveCliError`] on RPC, JSON, or policyd errors.
pub async fn run() -> Result<(), ApproveCliError> {
    let cli = Cli::parse();
    let socket = &cli.socket;
    let to_paths = |c: ContextArgs| SandboxPaths::from_wire(c.cwd, c.home, c.project_root);

    let req = match cli.cmd {
        Command::Pending { context } => return handle_pending(socket, &to_paths(context)).await,
        Command::Approve {
            id,
            scope,
            decision,
        } => RpcRequest::Approve {
            id,
            scope,
            session_id: decision.session_id,
            target: None,
            comment: None,
            ctx: RequestContext::from(to_paths(decision.context)),
        },
        Command::Deny {
            id,
            scope,
            decision,
        } => RpcRequest::Deny {
            id,
            scope,
            session_id: decision.session_id,
            target: None,
            comment: None,
            ctx: RequestContext::from(to_paths(decision.context)),
        },
        Command::ApproveHost {
            host,
            port,
            scope,
            decision,
        } => RpcRequest::ApproveHost {
            host,
            port,
            scope,
            session_id: decision.session_id,
            ctx: RequestContext::from(to_paths(decision.context)),
        },
        Command::ApproveHttp {
            url,
            scope,
            method,
            all_methods,
            decision,
        } => {
            if scope == ApprovalScope::Once {
                return Err(ApproveCliError::Policyd(
                    "HTTP pre-approval requires a persistent scope".into(),
                ));
            }
            if scope.needs_session() && decision.session_id.is_none() {
                return Err(ApproveCliError::Policyd(
                    "session scope requires --session-id".into(),
                ));
            }
            let matcher = match (method, all_methods) {
                (Some(m), false) => HttpMethod::parse(&m)
                    .map(HttpMethodMatcher::Exact)
                    .map_err(policyd_err)?,
                (None, true) => HttpMethodMatcher::All,
                _ => {
                    return Err(policyd_err(
                        "specify exactly one of --method or --all-methods",
                    ));
                }
            };
            let url = HttpUrl::parse_pattern(&url).map_err(policyd_err)?;
            let target = HttpRuleTarget::new(matcher, url).map_err(policyd_err)?;
            RpcRequest::ApproveHttp {
                target,
                scope,
                session_id: decision.session_id,
                ctx: RequestContext::from(to_paths(decision.context)),
            }
        }
        Command::RegisterSandbox {
            session_id,
            package,
            launcher_pid,
            project_root,
            static_allow,
        } => RpcRequest::RegisterSandbox {
            session_id,
            package,
            launcher_pid,
            project_root: project_root.unwrap_or_default(),
            static_allow: static_allow
                .as_deref()
                .map(serde_json::from_str)
                .transpose()?
                .unwrap_or_default(),
        },
    };

    let resp = rpc(socket, req).await?;
    emit(
        std::io::stdout(),
        format_args!("{}\n", serde_json::to_string_pretty(&resp)?),
    )?;
    if resp.is_ok() {
        Ok(())
    } else {
        Err(approve_error(resp))
    }
}

/// What a project policy file allows, indented below its pending line.
fn write_listing(mut out: impl io::Write, listing: &PolicyListing) -> io::Result<()> {
    for group in &listing.groups {
        match &group.note {
            Some(note) => writeln!(out, "    {} ({})", group.title, note)?,
            None => writeln!(out, "    {}", group.title)?,
        }
        for rule in &group.rules {
            write!(out, "      ")?;
            if let Some(host) = &rule.host {
                write!(out, "{host}: ")?;
            }
            write!(out, "{}  {}", rule.access, rule.target)?;
            match &rule.reach {
                Some(reach) => writeln!(out, "  (very broad: {reach})")?,
                None => writeln!(out)?,
            }
        }
        if group.omitted > 0 {
            writeln!(
                out,
                "      {} more not shown, {} of them very broad; read the file",
                group.omitted, group.omitted_broad
            )?;
        }
    }
    writeln!(out, "    Its deny rules apply whether or not you allow it.")
}

async fn handle_pending(socket: &Path, paths: &SandboxPaths) -> Result<(), ApproveCliError> {
    let resp = rpc(socket, RpcRequest::Status {
        ctx: RequestContext::from(paths),
    })
    .await?;
    let body = match resp {
        RpcReply::Status(body) => body,
        other => return Err(approve_error(other)),
    };
    closed_pipe_is_done(write_pending(std::io::stdout().lock(), body.pending, paths))?;
    Ok(())
}

fn write_pending(
    mut out: impl std::io::Write,
    pending: Vec<PendingSummary>,
    paths: &SandboxPaths,
) -> std::io::Result<()> {
    if pending.is_empty() {
        return writeln!(out, "No pending approvals.");
    }

    let opt_str = |v: Option<String>| v.unwrap_or_default();
    for item in pending {
        match item {
            PendingSummary::ProjectPolicy {
                id,
                path,
                listing,
                package,
                ..
            } => {
                writeln!(
                    out,
                    "{id}\tproject-policy\t\t{}\t{}",
                    opt_str(package),
                    path.display().to_string().replace(char::is_control, "?")
                )?;
                write_listing(&mut out, &listing)
            }
            PendingSummary::Elevation {
                id, argv, package, ..
            } => writeln!(
                out,
                "{id}\televation\t\t{}\t{}",
                opt_str(package),
                render_argv(&argv.unwrap_or_default())
            ),
            PendingSummary::Network {
                id,
                host,
                port,
                package,
                ..
            } => writeln!(
                out,
                "{id}\tnetwork\t\t{}\t{}:{}",
                opt_str(package),
                opt_str(host),
                port.unwrap_or(0)
            ),
            PendingSummary::Http {
                id,
                request,
                package,
                ..
            } => writeln!(
                out,
                "{id}\thttp\t{}\t{}\t{}",
                request.method.as_str(),
                opt_str(package),
                request.url
            ),
            PendingSummary::Filesystem {
                id,
                path,
                access,
                package,
                ..
            } => writeln!(
                out,
                "{id}\tfilesystem\t{}\t{}\t{}",
                access.map_or_else(String::new, |v| v.to_string()),
                opt_str(package),
                path.unwrap_or_default().display()
            ),
            PendingSummary::Resource {
                id,
                resource_kind,
                path,
                access,
                package,
                ..
            } => writeln!(
                out,
                "{id}\tresource\t{resource_kind}\t{}\t{}\t{}",
                access.map_or_else(String::new, |v| v.to_string()),
                opt_str(package),
                contract_project_path(&path.unwrap_or_default(), paths.project_root()).display()
            ),
            PendingSummary::Dbus {
                id,
                target,
                package,
                ..
            } => writeln!(
                out,
                "{id}\tdbus\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                opt_str(package),
                bus_name(target.bus),
                target.destination,
                target.object_path,
                target.interface,
                target.member,
                message_kind_name(target.message_kind),
                signature_display(&target.signature),
                target.fd_metadata.len(),
                dbus_fd_display(&target),
                target.arguments.join(" "),
            ),
            PendingSummary::Remote {
                id,
                request,
                package,
                ..
            } => {
                let access = match &request.access {
                    Access::File { access, .. } => format!("file:{access}"),
                    Access::Device { access, .. } => format!("device:{access}"),
                    Access::Http { .. } => "http".into(),
                    Access::Connect { .. } => "connect".into(),
                    Access::Key { .. } => "key".into(),
                };
                writeln!(
                    out,
                    "{id}\tremote\t{access}\t{}\t{request}",
                    opt_str(package)
                )
            }
            PendingSummary::Secret {
                id,
                request,
                package,
                ..
            } => {
                let default_marker = if request.is_default_collection {
                    " (default)"
                } else {
                    ""
                };
                writeln!(
                    out,
                    "{id}\tsecret\t{}\t{}\t{}\t{}\t{}{default_marker}\t{}\t{}",
                    request.operation,
                    request.access,
                    opt_str(package),
                    request.partition,
                    request.collection,
                    request.label,
                    format_secret_attributes(&request.attributes, "<none>"),
                )
            }
        }?;
    }
    Ok(())
}

fn policyd_err(err: impl std::fmt::Display) -> ApproveCliError {
    ApproveCliError::Policyd(err.to_string())
}

async fn rpc(socket: &Path, req: RpcRequest<'_>) -> Result<RpcReply, ApproveCliError> {
    policy_rpc(socket, req, Duration::from_secs(30))
        .await
        .map_err(ApproveCliError::Rpc)
}

fn approve_error(resp: RpcReply) -> ApproveCliError {
    match resp {
        RpcReply::Error(e) => ApproveCliError::Policyd(e.error.into_owned()),
        _ => ApproveCliError::Policyd("request failed".into()),
    }
}

/// Errors produced by the approval CLI.
#[derive(Debug, thiserror::Error)]
pub enum ApproveCliError {
    /// An error from the underlying RPC client.
    #[error(transparent)]
    Rpc(#[from] agent_sandbox_core::RpcClientError),
    /// Output could not be written.
    #[error(transparent)]
    Output(#[from] std::io::Error),
    /// A JSON (de)serialization error.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// A policyd error or request/usage problem.
    #[error("{0}")]
    Policyd(String),
}
