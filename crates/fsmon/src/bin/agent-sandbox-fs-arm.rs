//! Arm helper: runs inside the sandbox before the real agent.
//!
//! Connects to policyd and sends `StartFilesystemMonitor { ctx }`. The command
//! is exec'd only once the monitor is active. The monitor's static allows
//! come from the launcher's registration, never from this process.

use std::{
    ffi::{CStr, CString, OsString},
    fmt,
    io::{self, Write as _},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    process,
};

use agent_sandbox_core::{ProcessIds, wire_context};
use agent_sandbox_fsmon::start_monitor;
use clap::Parser as _;

#[derive(clap::Parser, Debug)]
#[command(
    name = "agent-sandbox-fs-arm",
    version,
    about = "Connect to policyd, start the fanotify filesystem monitor, then execvp the real \
             command",
    long_about = r"Runs INSIDE the sandbox as the first process in the dynamic-FS path.
Connects to policyd over the policy socket, registers a fanotify filesystem monitor for the current sandbox session, then execvp the real command. 
The policy socket path comes from the env var AGENT_SANDBOX_POLICY_SOCKET (default /run/agent-sandbox/policy.sock).
The session id, working directory, home, and project root come from AGENT_SANDBOX_SESSION_ID, AGENT_SANDBOX_CWD, AGENT_SANDBOX_HOME, and AGENT_SANDBOX_PROJECT_ROOT respectively. 

EXAMPLES:
# Start the monitor, then exec python3. The `--` is optional.
agent-sandbox-fs-arm /usr/bin/python3 -i

# Start the monitor, then exec a wrapped program.
agent-sandbox-fs-arm /home/user/bin/my-program --verbose"
)]
struct Cli {
    /// The command to exec after the monitor is active. Everything after the
    /// flags is forwarded verbatim to execvp, including values that look like
    /// flags. A `--` separator is accepted but not required.
    #[arg(
        value_name = "COMMAND",
        trailing_var_arg = true,
        allow_hyphen_values = true
    )]
    command: Vec<OsString>,
}

/// Write a diagnostic to stderr. Its reader may be gone, which decides
/// nothing about the launch, so a failed write is ignored.
fn diagnose(message: fmt::Arguments<'_>) {
    let _ = writeln!(io::stderr(), "agent-sandbox-fs-arm: {message}");
}

fn main() {
    let cli = Cli::parse();
    let real_args = cli.command;

    // Gather context from environment (set by bubblewrap wrapper).
    let cwd = std::env::var("AGENT_SANDBOX_CWD").ok();

    let home = std::env::var("AGENT_SANDBOX_HOME").ok();
    let project_root = std::env::var("AGENT_SANDBOX_PROJECT_ROOT").ok();
    let sandbox_session_id = std::env::var("AGENT_SANDBOX_SESSION_ID").ok();

    let socket_path = std::env::var("AGENT_SANDBOX_POLICY_SOCKET")
        .unwrap_or_else(|_| "/run/agent-sandbox/policy.sock".to_owned());

    let ctx = wire_context(
        cwd.map(PathBuf::from),
        home.map(PathBuf::from),
        project_root.map(PathBuf::from),
        ProcessIds::new(process::id(), 0),
        sandbox_session_id,
    );

    diagnose(format_args!("starting filesystem monitor..."));

    // Connect to policyd and request monitor startup.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let reply = runtime
        .block_on(start_monitor(Path::new(&socket_path), ctx))
        .unwrap_or_else(|e| {
            diagnose(format_args!("failed to start filesystem monitor: {e}"));
            process::exit(1);
        });

    if !reply.active {
        diagnose(format_args!(
            "monitor did not activate: {}",
            reply.error.as_deref().unwrap_or("unknown error")
        ));

        process::exit(1);
    }

    // Exec the real command. nix::unistd::execvp null-terminates argv.
    let cargs: Vec<CString> = real_args
        .iter()
        .map(|a| CString::new(a.as_os_str().as_bytes()).expect("arg contains null byte"))
        .collect();

    let cstr_refs: Vec<&CStr> = cargs.iter().map(CString::as_c_str).collect();
    let _ = nix::unistd::execvp(cargs[0].as_c_str(), &cstr_refs);

    // If execvp returns, it failed.
    let error = io::Error::last_os_error();
    diagnose(format_args!("execvp failed: {error}"));

    process::exit(1);
}
