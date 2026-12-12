//! Entry point for the transparent HTTP proxy daemon.
//!
//! Parses proxy configuration, builds the certificate/ECH/Alt-Svc state, and
//! runs the TCP and HTTP/3 backends, claiming intercepted flows with policyd.
use std::{path::PathBuf, sync::Arc, time::Duration};

use agent_sandbox_core::HttpUrl;
#[cfg(debug_assertions)]
use agent_sandbox_proxy::tcp_backend::destination_override;
use agent_sandbox_proxy::{
    alt_svc::AltSvcStore,
    cert::CertificateIssuer,
    conn_limit::{ConnectionLimits, MAX_CONNECTIONS_PER_OWNER, MAX_UNATTRIBUTED_CONNECTIONS},
    ech_state::{self, DownstreamEch},
    http3::{self, Http3Backend, Http3Config},
    policy::PolicySession,
    tcp_backend::{
        ListenConfig, canonical_http10_origin, destination_for_stream, new_active_checks,
        run_tcp_listener,
    },
    upstream_tls::UpstreamClientIdentities,
};
use clap::Parser;
use rama_core::{
    error::{BoxError, BoxErrorExt},
    rt::Executor,
};
use tokio::sync::Notify;

#[derive(Debug, Parser)]
#[command(name = "agent-sandbox-proxy")]
struct Args {
    /// Serve broker-owned SSH streams over the inherited control socket.
    #[arg(long)]
    remote: bool,
    #[arg(
        long,
        env = "AGENT_SANDBOX_PROXY_SOCKET",
        default_value = "/run/agent-sandbox/proxy-policy.sock"
    )]
    policy_socket: PathBuf,

    #[arg(long, env = "AGENT_SANDBOX_PROXY_CA_CERT")]
    ca_certificate: Option<PathBuf>,

    #[arg(long, env = "AGENT_SANDBOX_PROXY_CA_KEY")]
    ca_private_key: Option<PathBuf>,

    #[arg(
        long = "enable-http3-backend",
        env = "AGENT_SANDBOX_PROXY_ENABLE_HTTP3"
    )]
    http3: bool,

    #[arg(long, default_value_t = 443)]
    http3_listen_port: u16,

    /// Additional UDP ports whose intercepted QUIC traffic terminates at
    /// the proxy, for validated `Alt-Svc` alternative endpoints.
    #[arg(long = "http3-alt-port", value_name = "PORT")]
    http3_alt_ports: Vec<u16>,

    /// Maximum time for an upstream QUIC TLS handshake, in milliseconds.
    #[arg(long, env = "AGENT_SANDBOX_PROXY_HTTP3_UPSTREAM_HANDSHAKE_TIMEOUT_MS",
        default_value_t = 2_000, value_parser = clap::value_parser!(u64).range(1..))]
    http3_upstream_handshake_timeout_ms: u64,

    /// JSON file mapping exact HTTPS origins to client certificate and key
    /// paths.
    #[arg(long, env = "AGENT_SANDBOX_PROXY_UPSTREAM_CLIENT_IDENTITIES")]
    upstream_client_identities: Option<PathBuf>,

    #[arg(long)]
    init_ech_state_only: bool,

    #[arg(long, default_value_t = 18080)]
    listen_port: u16,

    /// Concurrent downstream connections (TCP and QUIC together) one sandbox
    /// may hold; connections beyond it are refused.
    #[arg(long, default_value_t = MAX_CONNECTIONS_PER_OWNER,
        value_parser = clap::value_parser!(u32).range(1..))]
    max_connections_per_owner: u32,

    /// Concurrent downstream connections shared by all flows without an owner.
    #[arg(long, default_value_t = MAX_UNATTRIBUTED_CONNECTIONS,
        value_parser = clap::value_parser!(u32).range(1..))]
    max_unattributed_connections: u32,

    #[cfg(debug_assertions)]
    #[arg(long, hide = true)]
    test_destination: Option<std::net::SocketAddr>,

    #[cfg(debug_assertions)]
    #[arg(long, hide = true)]
    test_ech_dns: Option<std::net::SocketAddr>,

    #[cfg(debug_assertions)]
    #[arg(long, hide = true)]
    test_tls: bool,

    /// Write the actually bound listener ports to this file, one `key port`
    /// line per listener. The harness passes `--listen-port 0` and learns
    /// the real ports from this file, so no port allocation is raced.
    #[cfg(debug_assertions)]
    #[arg(long, hide = true)]
    write_bound_ports: Option<PathBuf>,

    /// Longest silence from policyd tolerated during one policy RPC. policyd
    /// sends a heartbeat every 10 s while an approval is pending, so this need
    /// not cover the approval wait.
    #[arg(long, default_value_t = 365_000)]
    policy_timeout_ms: u64,

    #[arg(long = "websocket-http11-url", value_name = "URL")]
    websocket_http11_urls: Vec<String>,

    #[arg(long = "http10-upstream-origin", value_name = "ORIGIN")]
    http10_upstream_origins: Vec<String>,

    /// Exact HTTP origins that require cleartext HTTP/2 prior knowledge.
    #[arg(long = "h2c-upstream-origin", value_name = "ORIGIN")]
    h2c_upstream_origins: Vec<String>,

    #[arg(
        long,
        env = "AGENT_SANDBOX_ECH_STATE_DIR",
        default_value = ech_state::DEFAULT_ECH_STATE_DIR
    )]
    ech_state_dir: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    agent_sandbox_proxy::install_process_crypto_provider();

    // Logs are captured to files by the harness and journald; ANSI styling
    // would corrupt structured log parsing. The default would enable colours
    // whenever `NO_COLOR` is unset, so pin them off explicitly.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_ansi(false)
        .with_target(false)
        .without_time()
        .init();

    let args = Args::parse();

    if args.remote {
        return Box::pin(agent_sandbox_proxy::remote::run()).await;
    }

    if args.init_ech_state_only {
        let state_dir = args
            .ech_state_dir
            .as_deref()
            .ok_or_else(|| BoxError::from_static_str("ECH state directory is required"))?;

        ech_state::load_or_generate(state_dir)?;
        return Ok(());
    }

    let issuer = load_ca_issuer(&args)?;
    let ech = load_downstream_ech(&args)?;
    let upstream_client_identities = Arc::new(
        args.upstream_client_identities
            .as_deref()
            .map(UpstreamClientIdentities::load)
            .transpose()?
            .unwrap_or_default(),
    );

    let policy = Arc::new(
        PolicySession::open(
            &args.policy_socket,
            Duration::from_millis(args.policy_timeout_ms),
        )
        .await?,
    );

    tokio::spawn({
        let policy = policy.clone();
        async move { policy.follow_frozen_cgroups().await }
    });

    tokio::spawn({
        let policy = policy.clone();
        async move { policy.follow_decision_generation().await }
    });

    let shutdown = Arc::new(Notify::new());
    let active_checks = new_active_checks();
    let connection_limits = ConnectionLimits::new(
        usize::try_from(args.max_connections_per_owner).unwrap_or(usize::MAX),
        usize::try_from(args.max_unattributed_connections).unwrap_or(usize::MAX),
    );
    let executor = Executor::default();

    // The HTTP/3 backend binds its UDP listeners before the listener
    // configuration is built: the Alt-Svc store must be constructed with
    // the real bound ports, which port-0 listeners only learn once bound.
    let http3_backend = if args.http3 {
        let config = Http3Config {
            listen_port: args.http3_listen_port,
            alt_ports: args.http3_alt_ports.clone(),
            upstream_handshake_timeout: Duration::from_millis(
                args.http3_upstream_handshake_timeout_ms,
            ),
            upstream_client_identities: upstream_client_identities.clone(),
            #[cfg(debug_assertions)]
            test_destination: args.test_destination,
            #[cfg(not(debug_assertions))]
            test_destination: None,
            #[cfg(debug_assertions)]
            test_ech_dns: args.test_ech_dns,
            #[cfg(not(debug_assertions))]
            test_ech_dns: None,
        };

        Some(http3::prepare(
            config,
            policy.clone(),
            issuer.clone(),
            shutdown.clone(),
            active_checks.clone(),
            connection_limits.clone(),
            ech.clone(),
        )?)
    } else {
        None
    };

    // The Alt-Svc store is built with the bound ports by `prepare` and
    // shared by both legs. Without the HTTP/3 backend no UDP port is
    // intercepted.
    let alt_svc = http3_backend.as_ref().map_or_else(
        || Arc::new(AltSvcStore::new(Vec::new())),
        Http3Backend::alt_svc,
    );

    let listener_config =
        load_listener_config(&args, issuer, alt_svc, ech, upstream_client_identities)?;

    #[cfg(debug_assertions)]
    let listener_config = {
        let mut config = listener_config;
        let http3_ports = http3_backend
            .as_ref()
            .map_or_else(Vec::new, |backend| backend.bound_ports().to_vec());

        if let Some(path) = &args.write_bound_ports {
            config.write_bound_ports = Some(agent_sandbox_proxy::tcp_backend::BoundPortsReport {
                path: path.clone(),
                http3_ports,
            });
        }

        config
    };

    if let Some(backend) = http3_backend {
        tokio::spawn(http3::run(backend));
    }

    // Exiting lets systemd restart the proxy with a fresh session; open
    // connections lose their claims either way.
    let session = policy.clone();
    tokio::select! {
        result = run_tcp_listener(
            listener_config,
            executor,
            policy,
            shutdown,
            active_checks,
            connection_limits,
        ) => result,
        () = session.lost() => Err(BoxError::from_static_str("policy session lost")),
    }
}

fn load_ca_issuer(args: &Args) -> Result<CertificateIssuer, BoxError> {
    let ca_certificate = args
        .ca_certificate
        .as_deref()
        .ok_or_else(|| BoxError::from_static_str("CA certificate is required"))?;

    let ca_certificate = std::fs::read_to_string(ca_certificate)?;

    let ca_private_key = args
        .ca_private_key
        .as_deref()
        .ok_or_else(|| BoxError::from_static_str("CA private key is required"))?;

    let ca_private_key = std::fs::read_to_string(ca_private_key)?;

    Ok(CertificateIssuer::from_pem(
        &ca_certificate,
        &ca_private_key,
    )?)
}

/// Load the downstream ECH value from the persisted state, when an ECH
/// state directory is configured.
///
/// # Errors
///
/// Returns an I/O error when the ECH state cannot be loaded or generated.
fn load_downstream_ech(args: &Args) -> Result<Option<DownstreamEch>, BoxError> {
    args.ech_state_dir
        .as_deref()
        .map(ech_state::load_or_generate)
        .transpose()
        .map_err(BoxError::from)
}

fn load_listener_config(
    args: &Args,
    issuer: CertificateIssuer,
    alt_svc: Arc<AltSvcStore>,
    ech: Option<DownstreamEch>,
    upstream_client_identities: Arc<UpstreamClientIdentities>,
) -> Result<ListenConfig, BoxError> {
    let websocket_http11_urls = args
        .websocket_http11_urls
        .iter()
        .map(|pattern| {
            HttpUrl::parse_pattern(pattern).map_err(|error| {
                BoxError::from(format!(
                    "invalid WebSocket HTTP/1.1 URL pattern {pattern:?}: {error}"
                ))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    let websocket_http11_urls = Arc::new(websocket_http11_urls);

    let http10_upstream_origins = args
        .http10_upstream_origins
        .iter()
        .map(String::as_str)
        .map(canonical_http10_origin)
        .collect::<Result<Vec<_>, _>>()
        .map(Arc::new)?;

    let h2c_upstream_origins = args
        .h2c_upstream_origins
        .iter()
        .map(|origin| {
            let canonical = agent_sandbox_proxy::tcp_backend::canonical_h2c_origin(origin)?;
            if http10_upstream_origins.contains(&canonical) {
                return Err("an origin cannot require both HTTP/1.0 and h2c".into());
            }
            Ok(canonical)
        })
        .collect::<Result<Vec<_>, BoxError>>()?;
    let h2c_upstream_origins = Arc::new(h2c_upstream_origins);

    #[cfg(debug_assertions)]
    let transparent = args.test_destination.is_none();

    #[cfg(not(debug_assertions))]
    let transparent = true;

    Ok(ListenConfig {
        listen_port: args.listen_port,
        transparent,
        issuer,
        ech,
        alt_svc,
        websocket_http11_urls,
        http10_upstream_origins,
        h2c_upstream_origins,
        upstream_client_identities,
        #[cfg(debug_assertions)]
        destination_resolver: args
            .test_destination
            .map_or_else(|| Arc::new(destination_for_stream), destination_override),
        #[cfg(not(debug_assertions))]
        destination_resolver: destination_for_stream,
        #[cfg(debug_assertions)]
        test_tls: args.test_tls,
        #[cfg(not(debug_assertions))]
        test_tls: false,
        #[cfg(debug_assertions)]
        write_bound_ports: None,
    })
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::Args;

    #[test]
    fn args_configure_upstream_tls() {
        let args = Args::try_parse_from([
            "agent-sandbox-proxy",
            "--http3-upstream-handshake-timeout-ms",
            "15000",
            "--upstream-client-identities",
            "/run/secrets/proxy-identities.json",
        ])
        .expect("upstream TLS arguments");
        assert_eq!(args.http3_upstream_handshake_timeout_ms, 15000);
        assert_eq!(
            args.upstream_client_identities.as_deref(),
            Some(std::path::Path::new("/run/secrets/proxy-identities.json"))
        );
        assert!(
            Args::try_parse_from([
                "agent-sandbox-proxy",
                "--http3-upstream-handshake-timeout-ms",
                "0"
            ])
            .is_err()
        );
    }

    #[test]
    fn args_disable_http3_by_default() {
        let args = Args::try_parse_from(["agent-sandbox-proxy"]).expect("proxy arguments");
        assert!(!args.http3);
    }

    #[test]
    fn args_enable_http3_with_explicit_flag() {
        let args = Args::try_parse_from(["agent-sandbox-proxy", "--enable-http3-backend"])
            .expect("proxy arguments");

        assert!(args.http3);
    }

    #[test]
    fn args_parse_http10_upstream_origins() {
        let args = Args::try_parse_from([
            "agent-sandbox-proxy",
            "--http10-upstream-origin",
            "http://example.com",
            "--http10-upstream-origin",
            "https://example.org:8443/",
        ])
        .expect("proxy arguments");

        assert!(!args.http3);

        assert_eq!(args.http10_upstream_origins, [
            "http://example.com",
            "https://example.org:8443/"
        ]);
    }

    #[test]
    fn args_reject_ech_config_list_knob() {
        let error = Args::try_parse_from(["agent-sandbox-proxy", "--ech-config-list", "AQ=="])
            .expect_err("removed ECH config override knob");

        assert!(error.to_string().contains("--ech-config-list"));
    }
}
