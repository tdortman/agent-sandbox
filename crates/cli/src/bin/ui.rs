//! Entry point for the terminal UI.
//!
//! Sets up tracing output on stderr then delegates to
//! `agent_sandbox_cli::ui`, which renders pending-approval prompts.
#[tokio::main]
async fn main() -> Result<(), agent_sandbox_cli::ui::UiCliError> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "agent_sandbox_ui=info".into()),
        )
        .with_writer(std::io::stderr)
        // Reporting a failed write on stderr itself would panic.
        .log_internal_errors(false)
        .with_target(false)
        .without_time()
        .init();

    agent_sandbox_cli::ui::run().await
}
