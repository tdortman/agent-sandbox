//! Agent sandbox NFQUEUE, kernel-level packet policy enforcement.
//!
//! Runs inside the sandbox network namespace. nftables queues outbound TCP SYN
//! and UDP packets here. This daemon resolves the destination hostname from the
//! DNS forwarder's in-memory cache, asks policyd for a verdict, then accepts or
//! actively rejects the packet.

mod args;

mod attribution;
mod decision_generation;
mod flow;
mod owner;
mod packet;
mod policy;
mod push;
mod queue;
mod verdict_cache;
use std::time::Duration;

use clap::Parser;
use tracing::info;

use crate::{
    args::Cli,
    flow::NfqState,
    push::spawn_push_socket_listener,
    queue::{open_queue, write_ready_marker_or_exit},
};

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "agent_sandbox_nfq=info".into()),
        )
        .with_writer(std::io::stderr)
        .with_target(false)
        .without_time()
        .init();

    let cli = Cli::parse();
    let timeout = Duration::from_secs_f64(cli.policy_timeout.max(1.0));

    let queue = match open_queue(cli.queue, cli.queue_len) {
        Ok(queue) => queue,
        Err(err) => {
            eprintln!(
                "agent-sandbox-nfq: failed to bind queue {}: {err}",
                cli.queue
            );
            std::process::exit(1);
        }
    };

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let mut state = NfqState::new(&cli);
    if let Some(path) = &cli.network_revocation_map
        && let Err(error) = state.enable_network_revocation(path)
    {
        eprintln!("agent-sandbox-nfq: cannot configure network revocation guard: {error}");
        std::process::exit(1);
    }
    spawn_push_socket_listener(&cli.push_socket, cli.push_trusted_uid, &state);

    let _ready_marker = cli.ready_file.as_deref().map(write_ready_marker_or_exit);
    info!(queue = cli.queue, "nfqueue listening");

    runtime
        .block_on(queue::run_queue(queue, state, cli.policy_socket, timeout))
        .expect("nfqueue event loop");
}
