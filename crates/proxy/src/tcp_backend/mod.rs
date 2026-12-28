//! TCP (HTTP/1.x and HTTP/2) transparent proxy backend.
//!
//! Accepts downstream TCP connections, claims the intercepted flow with
//! policyd, and relays approved requests through isolated upstream
//! connections.
mod idle;
pub(crate) mod upstream;

#[cfg(debug_assertions)]
use std::path::PathBuf;
use std::{
    error::Error,
    fmt::{self, Display, Formatter},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    os::fd::AsFd,
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use agent_sandbox_core::{
    EchRewrite, FlowProtocol, HttpUrl, TcpSniff, rewrite_ech_config, sniff_tcp,
};
use nix::sys::socket::{getsockopt, sockopt};
use rama_core::{
    Service,
    bytes::Bytes,
    error::{BoxError, BoxErrorExt},
    extensions::ExtensionsRef,
    io::{Io, PrefixedIo, ReplayReader},
    matcher::{match_fn, service::MatcherServicePair},
    rt::Executor,
    service::service_fn,
};
use rama_http::{
    Body, HeaderMap, HeaderValue, Request, Response, StatusCode, Version,
    body::{Frame, StreamingBody, util::BodyExt},
    conn::TargetHttpVersion,
    io::upgrade::OnUpgrade,
    layer::{
        upgrade::mitm::HttpUpgradeMitmRelay,
        version_adapter::{ResponseVersionAdaptCtx, adapt_response_version},
    },
};
use rama_http_backend::server::HttpServer;
use rama_net::{
    address::SocketAddress,
    http::server::HttpPeekRouter,
    proxy::IoForwardService,
    socket::{SocketOptions, opts::Domain},
    stream::Socket,
    uri::QueryRef,
};
use rama_tcp::{TcpStream, server::TcpListener};
use rama_tls::server::TlsPeekRouter;
use rama_tls_rustls::server::TlsStream as RustlsTlsStream;
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    sync::Notify,
};
use tracing::{debug, error, info};
use upstream::UpstreamClients;

use crate::{
    alt_svc::{AltSvcStore, preserve_response_alt_svc},
    cert::CertificateIssuer,
    conn_limit::ConnectionLimits,
    ech_state::DownstreamEch,
    freeze::unfrozen_for,
    http3,
    policy::{
        ActiveChecks, FlowClaim, HttpCheck, PolicySession, authority_for_policy, flow_key,
        format_policy_authority, normalize_authority_value, reconcile_authority_values,
    },
    readahead::read_ahead_body,
    semantic::SemanticRequest,
};

/// The maximum number of concurrent in-flight policy checks per proxy.
///
/// Each holds a policyd connection while it waits, so this and the session's
/// other connections must fit in what policyd admits for the proxy's user.
pub const MAX_ACTIVE_CHECKS: usize = 48;

const _: () = assert!(
    crate::policy::policyd_connections_needed(MAX_ACTIVE_CHECKS)
        <= crate::policy::POLICYD_CONNECTIONS_PER_UID
);

/// The share of [`MAX_ACTIVE_CHECKS`] one sandbox may hold: a sandbox whose
/// checks wait on its own approval prompts cannot take every permit.
pub const MAX_ACTIVE_CHECKS_PER_OWNER: usize = MAX_ACTIVE_CHECKS / 4;

/// The in-flight policy check limits of one proxy.
#[must_use]
pub fn new_active_checks() -> ActiveChecks {
    ActiveChecks::new(MAX_ACTIVE_CHECKS, MAX_ACTIVE_CHECKS_PER_OWNER)
}

pub(crate) const POLICY_DENIED_BODY: &str = "blocked by agent-sandbox policy\n";

#[derive(Debug)]
pub(crate) struct PolicyDenied;

impl Display for PolicyDenied {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(POLICY_DENIED_BODY)
    }
}

impl Error for PolicyDenied {}

/// Canonicalise an upstream origin for HTTP/1.0 relays.
///
/// Rejects origins that cannot be mapped onto a stable authority: URLs with
/// a path, credentials, a query string, or a fragment.
///
/// # Errors
///
/// Returns a `BoxError` when the value is not a valid URL or carries any
/// component that the HTTP/1.0 upgrade check cannot represent.
pub fn canonical_http10_origin(value: &str) -> Result<String, BoxError> {
    let parsed = url::Url::parse(value)?;
    let after_scheme = value.split_once("://").map_or(value, |(_, rest)| rest);
    let raw_path = after_scheme
        .split_once('/')
        .map_or("", |(_, rest)| rest.split(['?', '#']).next().unwrap_or(""));

    if !raw_path.is_empty() {
        return Err(BoxError::from(format!(
            "HTTP/1.0 upstream origin must not include a path: {value:?}"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(BoxError::from(format!(
            "HTTP/1.0 upstream origin must not include userinfo: {value:?}"
        )));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(BoxError::from(format!(
            "HTTP/1.0 upstream origin must not include a query or fragment: {value:?}"
        )));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| BoxError::from_static_str("HTTP/1.0 upstream origin has no host"))?;
    if host.ends_with('.') {
        return Err(BoxError::from(format!(
            "HTTP/1.0 upstream origin must not use a trailing dot: {value:?}"
        )));
    }
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| BoxError::from_static_str("HTTP/1.0 upstream origin has no port"))?;
    Ok(format!(
        "{}://{}",
        parsed.scheme(),
        authority_for_policy(host, port)
    ))
}

/// Validate an exact cleartext HTTP/2 upstream origin.
///
/// # Errors
/// Rejects HTTPS, wildcards, zero ports and non-origin URL components.
pub fn canonical_h2c_origin(value: &str) -> Result<String, BoxError> {
    let origin = canonical_http10_origin(value)?;
    if !origin.starts_with("http://") || origin.ends_with(":0") || value.contains('*') {
        return Err(BoxError::from_static_str(
            "h2c requires an exact HTTP origin with a nonzero port",
        ));
    }
    Ok(origin)
}

/// What the flows of one backend share: one set per listener, or one per
/// remote flow.
struct FlowSettings {
    active_checks: ActiveChecks,
    ech: Option<DownstreamEch>,
    alt_svc: Arc<AltSvcStore>,
    websocket_http11_urls: Arc<Vec<HttpUrl>>,
    http10_upstream_origins: Arc<Vec<String>>,
    h2c_upstream_origins: Arc<Vec<String>>,
    upstream_clients: UpstreamClients,
}

pub(crate) struct FlowState {
    destination: SocketAddr,
    tls: bool,
    policy: crate::policy::HttpPolicy,
    claim: Arc<FlowClaim>,
    settings: Arc<FlowSettings>,
}

impl FlowState {
    /// The fallback port for port-less authorities: the destination port,
    /// or the recorded origin port when the destination is a validated
    /// `Alt-Svc` alternative endpoint.
    #[must_use]
    fn authority_fallback_port(&self) -> u16 {
        self.settings
            .alt_svc
            .origin_port_for(self.destination.ip(), self.destination.port())
            .unwrap_or_else(|| self.destination.port())
    }
}

/// Resolve the original destination of one accepted connection.
///
/// The production build is a plain function pointer. Only debug builds
/// pay for the `dyn Fn` indirection that hosts the test override hook.
#[cfg(not(debug_assertions))]
pub type DestinationResolver = fn(&TcpStream, u16) -> Result<SocketAddr, BoxError>;

/// Debug-build destination resolver: a heap closure hosting the test hook.
#[cfg(debug_assertions)]
pub type DestinationResolver =
    Arc<dyn Fn(&TcpStream, u16) -> Result<SocketAddr, BoxError> + Send + Sync>;

/// Test-only override that always resolves the destination to one value.
///
/// Debug builds use this to route intercepted connections to a fixture
/// regardless of the kernel's original destination.
#[cfg(debug_assertions)]
#[must_use]
pub fn destination_override(destination: SocketAddr) -> DestinationResolver {
    Arc::new(move |_stream: &TcpStream, _listen_port: u16| Ok(destination))
}

/// Run the TCP listener backend until shutdown.
///
/// Binds the IPv4 and IPv6 listeners, builds the per-connection service,
/// and serves until a termination signal fires. The actually bound TCP
/// port is written to the harness ports file before serving starts when
/// requested.
///
/// # Errors
///
/// Returns a `BoxError` when a listener cannot bind, the service cannot be
/// built, or the policy session cannot be marked ready.
pub async fn run_tcp_listener(
    config: ListenConfig,
    executor: Executor,
    policy: Arc<PolicySession>,
    shutdown: Arc<Notify>,
    active_checks: ActiveChecks,
    connection_limits: ConnectionLimits,
) -> Result<(), BoxError> {
    let transparent = config.transparent;

    let v4 = bind_listener(
        Domain::IPv4,
        config.listen_port,
        executor.clone(),
        transparent,
    )
    .await?;

    let listen_port = v4.local_addr()?.port();

    #[cfg(debug_assertions)]
    if let Some(report) = &config.write_bound_ports {
        write_bound_ports_file(&report.path, listen_port, &report.http3_ports)?;
    }

    let service = build_listener_service(
        executor.clone(),
        policy.clone(),
        config,
        shutdown.clone(),
        active_checks.clone(),
        connection_limits,
        listen_port,
    )?;

    run_listeners(
        service,
        policy,
        shutdown,
        executor,
        v4,
        listen_port,
        transparent,
    )
    .await
}

/// Write the actually bound listener ports for the harness to read back.
#[cfg(debug_assertions)]
fn write_bound_ports_file(
    path: &Path,
    listen_port: u16,
    http3_ports: &[u16],
) -> Result<(), BoxError> {
    use std::fmt::Write as _;

    let mut content = format!("tcp {listen_port}\n");

    for port in http3_ports {
        writeln!(content, "http3 {port}")
            .map_err(|error| BoxError::from(format!("write bound proxy ports: {error}")))?;
    }

    std::fs::write(path, content).map_err(|error| {
        BoxError::from(format!(
            "write bound proxy ports to {}: {error}",
            path.display()
        ))
    })?;

    Ok(())
}

async fn run_listeners(
    service: impl Service<TcpStream, Output = (), Error = BoxError> + Clone,
    policy: Arc<PolicySession>,
    shutdown: Arc<Notify>,
    executor: Executor,
    v4: TcpListener,
    listen_port: u16,
    transparent: bool,
) -> Result<(), BoxError> {
    let v6 = bind_listener(Domain::IPv6, listen_port, executor, transparent).await?;
    policy.mark_ready()?;
    info!(port = listen_port, "transparent HTTP proxy listening");
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

    let listeners = async {
        tokio::join!(v4.serve(service.clone()), v6.serve(service));
    };

    tokio::select! {
        () = listeners => {}
        result = tokio::signal::ctrl_c() => {
            result?;
            shutdown.notify_waiters();
        }
        _ = terminate.recv() => shutdown.notify_waiters(),
    }

    shutdown.notify_waiters();
    Ok(())
}

async fn bind_listener(
    domain: Domain,
    port: u16,
    executor: Executor,
    transparent: bool,
) -> Result<TcpListener, BoxError> {
    let address = match domain {
        Domain::IPv4 => SocketAddress::default_ipv4(port),
        Domain::IPv6 => SocketAddress::default_ipv6(port),
        Domain::Unix => {
            return Err(BoxError::from_static_str(
                "unsupported listener address family",
            ));
        }
    };

    let options = SocketOptions {
        address: Some(address),
        ip_transparent: (transparent && matches!(domain, Domain::IPv4)).then_some(true),
        ip_transparent_v6: (transparent && matches!(domain, Domain::IPv6)).then_some(true),
        only_v6: matches!(domain, Domain::IPv6).then_some(true),
        ..SocketOptions::default_tcp()
    };

    let socket = options.try_build_socket(domain)?;
    socket.listen(32_768)?;
    TcpListener::bind_socket(socket, executor).await
}

fn policy_denied_response() -> Response {
    let mut response = Response::new(Body::from(POLICY_DENIED_BODY));
    *response.status_mut() = StatusCode::FORBIDDEN;

    response.headers_mut().insert(
        "x-agent-sandbox-policy",
        HeaderValue::from_static("blocked"),
    );

    response
}

/// Configuration for the TCP listener backend.
#[derive(Clone)]
pub struct ListenConfig {
    /// The TCP port to listen on (0 requests an ephemeral port).
    pub listen_port: u16,

    /// Whether the listener uses transparent (`IP_TRANSPARENT`) interception.
    pub transparent: bool,

    /// The certificate issuer serving downstream SNI names.
    pub issuer: CertificateIssuer,

    /// Optional ECH key material shared with the HTTP/3 leg.
    pub ech: Option<DownstreamEch>,

    /// The Alt-Svc store shared with the HTTP/3 leg.
    pub alt_svc: Arc<AltSvcStore>,

    /// Upstream URL patterns forced to HTTP/1.x WebSocket upgrades.
    pub websocket_http11_urls: Arc<Vec<HttpUrl>>,

    /// Upstream origins canonicalised for HTTP/1.0 relays.
    pub http10_upstream_origins: Arc<Vec<String>>,

    /// Exact cleartext origins using HTTP/2 prior knowledge.
    pub h2c_upstream_origins: Arc<Vec<String>>,

    /// Client credentials scoped to exact upstream HTTPS origins.
    pub upstream_client_identities: Arc<crate::upstream_tls::UpstreamClientIdentities>,

    /// Resolves the original destination of each accepted connection.
    pub destination_resolver: DestinationResolver,

    /// Test-only: force TLS termination regardless of destination port.
    pub test_tls: bool,

    #[cfg(debug_assertions)]
    /// Test-only: write the bound listener ports for the harness.
    pub write_bound_ports: Option<BoundPortsReport>,
}

/// Test-only bound listener ports reported to the harness.
#[cfg(debug_assertions)]
#[derive(Debug, Clone)]
pub struct BoundPortsReport {
    /// File the bound ports are written to.
    pub path: PathBuf,
    /// Bound HTTP/3 UDP ports.
    pub http3_ports: Vec<u16>,
}

type TcpTlsCache =
    std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, Arc<rustls::ServerConfig>>>;

const TLS_CONFIG_CACHE_CAP: usize = 256;

fn cached_tls_config(
    base: &Arc<rustls::ServerConfig>,
    issuer: &CertificateIssuer,
    destination_ip: std::net::IpAddr,
    cache: Option<&TcpTlsCache>,
) -> Arc<rustls::ServerConfig> {
    if let Some(cache) = cache
        && let Some(found) = cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&destination_ip)
            .cloned()
    {
        return found;
    }

    let mut tls_config = Arc::unwrap_or_clone(Arc::clone(base));
    tls_config.cert_resolver = Arc::new(http3::SandboxCertResolver {
        issuer: issuer.clone(),
        fallback_ip: destination_ip,
    });
    let built = Arc::new(tls_config);

    if let Some(cache) = cache {
        let mut map = cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.len() >= TLS_CONFIG_CACHE_CAP {
            map.clear();
        }
        map.insert(destination_ip, Arc::clone(&built));
    }
    built
}

struct ListenerState {
    executor: Executor,
    policy: Arc<PolicySession>,
    shutdown: Arc<Notify>,
    connection_limits: ConnectionLimits,
    issuer: CertificateIssuer,
    tls_config: Arc<rustls::ServerConfig>,
    tls_cache: Arc<TcpTlsCache>,
    destination_resolver: DestinationResolver,
    test_tls: bool,
    listen_port: u16,
    settings: Arc<FlowSettings>,
}

fn build_listener_service(
    executor: Executor,
    policy: Arc<PolicySession>,
    listener_config: ListenConfig,
    shutdown: Arc<Notify>,
    active_checks: ActiveChecks,
    connection_limits: ConnectionLimits,
    listen_port: u16,
) -> Result<impl Service<TcpStream, Output = (), Error = BoxError> + Clone, BoxError> {
    let ListenConfig {
        issuer,
        ech,
        alt_svc,
        websocket_http11_urls,
        http10_upstream_origins,
        h2c_upstream_origins,
        upstream_client_identities,
        destination_resolver,
        test_tls,
        ..
    } = listener_config;
    let tls_config = Arc::new(build_tcp_tls_config(
        issuer.clone(),
        ech.as_ref(),
        std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
    )?);
    // One pool for every flow: repeat requests to an origin reuse warm
    // connections and TLS sessions. Each request is still checked with policyd
    // before it takes a connection, and the pool key includes the claimed dial
    // address, so no request reaches a destination its own flow did not claim.
    let upstream_clients = UpstreamClients::new(upstream_client_identities)?;
    let listener = Arc::new(ListenerState {
        executor,
        policy,
        shutdown,
        connection_limits,
        issuer,
        tls_config,
        tls_cache: Arc::new(std::sync::Mutex::default()),
        destination_resolver,
        test_tls,
        listen_port,
        settings: Arc::new(FlowSettings {
            active_checks,
            ech,
            alt_svc,
            websocket_http11_urls,
            http10_upstream_origins,
            h2c_upstream_origins,
            upstream_clients,
        }),
    });

    Ok(service_fn(move |mut stream: TcpStream| {
        let listener = Arc::clone(&listener);
        async move {
            // Forward small TLS and HTTP writes without waiting for peer ACKs.
            stream.stream.set_nodelay(true)?;
            let peer: SocketAddr = stream.peer_addr()?.into();
            let destination = (listener.destination_resolver)(&stream, listener.listen_port)?;
            let claim = Arc::new(
                listener
                    .policy
                    .claim(flow_key(FlowProtocol::Tcp, peer, destination)?)
                    .await?,
            );

            // The owner is only known from the claim. A sandbox at its
            // connection cap is refused before the stream is read.
            let result = async {
                let Some(_connection_permit) = listener
                    .connection_limits
                    .admit(claim.owner_cgroup.as_ref())
                else {
                    return Ok(());
                };
                // Ports do not identify protocols: peek at the stream to tell
                // HTTP(S) apart from raw TCP. The peek replays the classified
                // bytes to whichever path runs next.
                let peeked = peek_protocol(&mut stream, claim.owner_cgroup.as_deref()).await;
                // A client that left without a byte has nothing to route or
                // inspect: no policy check, no prompt.
                let PeekOutcome::Classified(sniff) = peeked.outcome else {
                    return Ok(());
                };
                if !matches!(sniff, TcpSniff::Tls | TcpSniff::Http) {
                    let result = serve_passthrough(
                        PrefixedIo::new(peeked.replay, stream),
                        &listener.policy,
                        &claim,
                        destination,
                        &listener.settings.active_checks,
                        &listener.shutdown,
                    )
                    .await;
                    if let Err(error) = &result {
                        error!(%error, %destination, "raw TCP passthrough failed");
                    }
                    return result;
                }

                // A second handle on the socket, for noticing a reset while a
                // request is in progress.
                let peer_socket = tokio::net::TcpStream::from_std(std::net::TcpStream::from(
                    stream.stream.as_fd().try_clone_to_owned()?,
                ))?;
                let serving = serve_http(
                    PrefixedIo::new(peeked.replay, stream),
                    FlowState {
                        destination,
                        tls: listener.test_tls || matches!(sniff, TcpSniff::Tls),
                        policy: crate::policy::HttpPolicy::Local(listener.policy.clone()),
                        claim: Arc::clone(&claim),
                        settings: Arc::clone(&listener.settings),
                    },
                    listener.executor.clone(),
                    listener.shutdown.clone(),
                    listener.issuer.clone(),
                    listener.tls_config.clone(),
                    Some(Arc::clone(&listener.tls_cache)),
                );
                let result = tokio::select! {
                    result = serving => result,
                    () = idle::peer_gone(&peer_socket, peer) => {
                        info!(%destination, "downstream client is gone");
                        Ok(())
                    }
                };
                drop(peer_socket);
                result
            }
            .await;

            listener.policy.release(&claim).await?;
            result
        }
    }))
}

pub(crate) async fn serve_remote(
    mut stream: crate::remote::TunnelStream,
    mut flow: crate::remote::Flow,
    session: Arc<crate::remote::RemoteSessionContext>,
    http_only: bool,
) -> Result<(), BoxError> {
    let peeked = peek_protocol(&mut stream, Some(&session.freeze_key)).await;
    let PeekOutcome::Classified(sniff) = peeked.outcome else {
        return Ok(());
    };
    let mut stream = PrefixedIo::new(peeked.replay, stream);
    if !matches!(sniff, TcpSniff::Tls | TcpSniff::Http) {
        // A silent or malformed client must not downgrade an HTTP-only port.
        if !http_only && flow.review_raw_tcp().await? {
            let mut upstream = flow.open_upstream_tcp().await?;
            tokio::io::copy_bidirectional_with_sizes(
                &mut stream,
                &mut upstream,
                RELAY_BUFFER_BYTES,
                RELAY_BUFFER_BYTES,
            )
            .await?;
        }
        return Ok(());
    }
    let secure = matches!(sniff, TcpSniff::Tls);
    flow.secure = secure;
    let destination = flow.destination;
    let claim = Arc::new(flow.claim(FlowProtocol::Tcp)?);
    let state = FlowState {
        destination,
        tls: secure,
        policy: crate::policy::HttpPolicy::Remote(flow.clone()),
        claim,
        settings: Arc::new(FlowSettings {
            active_checks: session.active_checks.clone(),
            ech: None,
            alt_svc: Arc::new(AltSvcStore::new(Vec::new())),
            websocket_http11_urls: Arc::default(),
            http10_upstream_origins: Arc::default(),
            h2c_upstream_origins: Arc::default(),
            upstream_clients: UpstreamClients::with_tunnel(Arc::default(), Some(flow))?,
        }),
    };
    let tls = Arc::clone(&session.tcp_tls);
    serve_http(
        stream,
        state,
        Executor::default(),
        Arc::clone(&session.shutdown),
        session.issuer.clone(),
        tls,
        None,
    )
    .await
}

async fn serve_http<IO>(
    stream: IO,
    state: FlowState,
    executor: Executor,
    shutdown: Arc<Notify>,
    issuer: CertificateIssuer,
    tls_config: Arc<rustls::ServerConfig>,
    tls_cache: Option<Arc<TcpTlsCache>>,
) -> Result<(), BoxError>
where
    IO: rama_core::io::Io + Unpin + ExtensionsRef + std::fmt::Debug + Sync + 'static,
{
    let destination_ip = state.destination.ip();
    let state = Arc::new(state);
    let owner = state.claim.owner_cgroup.as_deref();
    let remote_tls =
        matches!(state.policy, crate::policy::HttpPolicy::Remote(_)).then_some(state.tls);
    let connection = Arc::clone(&state);
    let request_service = service_fn(move |request: Request| {
        let state = Arc::clone(&connection);
        let shutdown = Arc::clone(&shutdown);

        async move {
            match proxy_request(request, &state, &shutdown).await {
                Ok(response) => Ok(response),

                Err(error) if error.downcast_ref::<PolicyDenied>().is_some() => {
                    info!(%error, "proxy request denied by policy");
                    Ok(policy_denied_response())
                }

                Err(error) => {
                    error!(%error, "proxy request failed");
                    let mut response = Response::new(Body::empty());
                    *response.status_mut() = StatusCode::BAD_GATEWAY;
                    Ok(response)
                }
            }
        }
    });

    let upgrade_matcher = MatcherServicePair::new(
        match_fn(is_websocket_upgrade_request),
        MatcherServicePair::new(
            match_fn(is_websocket_upgrade_response),
            IoForwardService::new(executor.clone()),
        ),
    );

    // Requests in progress, tracked per connection, keep the idle
    // bound from closing the connection under a slow response.
    let activity = Arc::new(idle::ConnectionActivity::default());
    let request_service = idle::track_requests(
        &activity,
        HttpUpgradeMitmRelay::new(executor, upgrade_matcher, request_service),
    );

    let bounded = idle::serve_bounded(&activity, owner, |graceful| {
        let http = downstream_http_server(graceful).service(request_service);
        let fallback_http = HttpPeekRouter::new(http.clone());

        let config = cached_tls_config(&tls_config, &issuer, destination_ip, tls_cache.as_deref());

        let tls = RustlsTlsService {
            config,
            inner: http,
        };

        async move {
            match remote_tls {
                Some(true) => tls.serve(stream).await,
                Some(false) => fallback_http.serve(stream).await,
                None => {
                    TlsPeekRouter::new(tls)
                        .with_fallback(fallback_http)
                        .serve(stream)
                        .await
                }
            }
        }
    });
    let result = bounded.await;
    drop(state);
    result
}

/// The HTTP server for downstream connections, HTTP/1 and HTTP/2 alike.
///
/// Downstream peers are sandbox processes that policyd freezes while an
/// approval is pending. The HTTP/1 header read timeout runs on wall-clock
/// time, through idle keep-alive as well, so a client frozen past it would
/// wake to a connection the proxy already closed and fail its next request.
/// The timeout therefore stays off here; [`idle::ConnectionActivity`] bounds
/// the time a connection waits for a request head instead, counting only
/// the time the owner is not frozen.
///
/// `executor` carries the shutdown guard that turns the idle bound into the
/// server's graceful close. HTTP/1 half-close is on: a client that shuts
/// down its write side after a request still gets the response.
fn downstream_http_server(
    executor: Executor,
) -> HttpServer<rama_http_core::server::conn::auto::Builder> {
    let mut http_server = HttpServer::auto(executor);
    http_server.http1_mut().unset_header_read_timeout();
    http_server.http1_mut().set_half_close(true);
    http_server.h2_mut().set_enable_connect_protocol();
    http_server
}

/// Buffer size per direction of a raw TCP relay: one read and one write per
/// 64 KiB on a bulk stream instead of per 8 KiB.
const RELAY_BUFFER_BYTES: usize = 64 * 1024;

/// Splice a non-HTTP stream end to end after one connection-level policy
/// check.
///
/// The flow was already claimed and its bytes peeked: anything reaching here
/// is raw TCP (SSH, Postgres, SMTP, ...), so there is no request to decode.
/// Policy sees the same `tcp://host:port` check the direct path would have
/// made. Denied streams close quietly; there is no HTTP channel to explain
/// the denial over.
///
/// # Errors
///
/// Returns a `BoxError` when the policy check fails, the upstream dial
/// fails, or the splice itself errors.
async fn serve_passthrough(
    mut stream: PrefixedIo<ReplayReader, TcpStream>,
    policy: &Arc<PolicySession>,
    claim: &FlowClaim,
    destination: SocketAddr,
    active_checks: &ActiveChecks,
    shutdown: &Arc<Notify>,
) -> Result<(), BoxError> {
    let aliases = crate::policy::flow_alias_hint(claim).await;
    let check = policy
        .check_network_flow_cancellable(
            claim.attribution_token,
            &aliases,
            active_checks,
            claim.owner_cgroup.as_ref(),
            shutdown,
        )
        .await?;

    if !check.verdict.allowed {
        info!(%destination, "raw TCP passthrough denied by policy");
        return Ok(());
    }

    let mut upstream = tokio::net::TcpStream::connect(destination).await?;
    upstream.set_nodelay(true)?;

    tokio::select! {
        result = tokio::io::copy_bidirectional_with_sizes(
            &mut stream,
            &mut upstream,
            RELAY_BUFFER_BYTES,
            RELAY_BUFFER_BYTES,
        ) => {
            result?;
        }
        () = shutdown.notified() => {}
    }

    Ok(())
}

/// Resolve the original destination of a transparent connection.
///
/// Returns the socket's local address for connections that arrived on a
/// different port, otherwise the original destination of the transparent
/// connection.
///
/// # Errors
///
/// Returns a `BoxError` when the local address cannot be read or the
/// transparent connection has no original destination.
pub fn destination_for_stream(
    stream: &TcpStream,
    listen_port: u16,
) -> Result<SocketAddr, BoxError> {
    let local: SocketAddr = stream.local_addr()?.into();

    if local.port() != listen_port {
        return Ok(local);
    }

    original_destination(stream).ok_or_else(|| {
        BoxError::from_static_str("transparent proxy connection has no original destination")
    })
}

fn original_destination(stream: &TcpStream) -> Option<SocketAddr> {
    if let Ok(a) = getsockopt(stream, sockopt::OriginalDst) {
        return Some(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)),
            u16::from_be(a.sin_port),
        )));
    }
    let a = getsockopt(stream, sockopt::Ip6tOriginalDst).ok()?;
    Some(SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::from(a.sin6_addr.s6_addr),
        u16::from_be(a.sin6_port),
        0,
        0,
    )))
}

/// One approved downstream HTTP request with its policy decision.
#[derive(Debug)]
struct CheckedHttpPolicy {
    semantic_request: SemanticRequest,
    check: HttpCheck,
    authority: agent_sandbox_core::HttpAuthority,
}

async fn check_http_policy(
    request: &Request,
    state: &FlowState,
    shutdown: &Arc<Notify>,
) -> Result<CheckedHttpPolicy, BoxError> {
    let header_host = request
        .headers()
        .get("host")
        .map(|value| {
            value
                .to_str()
                .map_err(|_| BoxError::from_static_str("HTTP Host header is not valid UTF-8"))
        })
        .transpose()?;

    let uri_auth_buf;
    let uri_auth_owned;
    let uri_host = match request.uri().authority() {
        None => None,
        Some(value) => {
            if let Some(buf) = agent_sandbox_core::StackBuf::<280>::try_fmt(format_args!("{value}"))
                && buf.as_str().is_ok()
            {
                uri_auth_buf = buf;
                uri_auth_buf.as_str().ok()
            } else {
                uri_auth_owned = value.to_string();
                Some(uri_auth_owned.as_str())
            }
        }
    };

    // The TLS layer records the verified server name on the connection, which
    // the request's extensions reach through their ingress chain.
    let tls_host = request
        .extensions()
        .get_ref::<TlsServerName>()
        .map(|name| name.0.as_ref());

    let ip_fallback_buf = if header_host.is_none()
        && uri_host.is_none()
        && tls_host.is_none()
        && request.version() == Version::HTTP_10
    {
        agent_sandbox_core::StackBuf::<64>::try_fmt(format_args!("{}", state.destination))
    } else {
        None
    };
    let ip_fallback = ip_fallback_buf.as_ref().and_then(|buf| buf.as_str().ok());

    let authority = resolve_request_authority(
        header_host,
        uri_host,
        tls_host,
        ip_fallback,
        state.authority_fallback_port(),
    )?;

    // Policy sees the path; the query travels separately as `raw_query`.
    let path = request.uri().path_or_root();

    let scheme = if state.tls {
        agent_sandbox_core::HttpScheme::Https
    } else {
        agent_sandbox_core::HttpScheme::Http
    };
    let raw_query = request.uri().query().map(QueryRef::as_encoded_str);
    if request.version() == Version::HTTP_09 {
        return Err(BoxError::from_static_str("HTTP/0.9 is not supported"));
    }

    let semantic_request = SemanticRequest::from_typed(
        request.method().as_str(),
        scheme,
        authority.clone(),
        &path,
        raw_query.as_deref(),
        None,
    )?;

    let check = state
        .policy
        .check(
            &state.claim,
            semantic_request.policy_request()?,
            &state.settings.active_checks,
            shutdown,
        )
        .await?;

    Ok(CheckedHttpPolicy {
        semantic_request,
        check,
        authority,
    })
}

async fn proxy_request(
    request: Request,
    state: &FlowState,
    shutdown: &Arc<Notify>,
) -> Result<Response, BoxError> {
    let websocket = is_websocket_upgrade_request(&request);
    let downstream_version = request.version();
    let remote = matches!(state.policy, crate::policy::HttpPolicy::Remote(_));
    if blocked_http_request(&request)
        || (remote && (websocket || request.headers().contains_key("upgrade")))
    {
        return Err(Box::new(PolicyDenied));
    }

    let response_context = ResponseVersionAdaptCtx::from_request(&request);
    let doh = is_doh_request(&request);
    let CheckedHttpPolicy {
        semantic_request,
        check,
        authority,
    } = check_http_policy(&request, state, shutdown).await?;
    let mut auth_buf = agent_sandbox_core::StackBuf::<260>::new();
    let authority_str =
        format_policy_authority(authority.host(), authority.port_number(), &mut auth_buf);
    if !check.allowed {
        info!(
            authority = %authority_str, path = %request.uri().path_or_root(), method = %request.method().as_str(),
            ?websocket, version = ?request.version(),
            "HTTP request denied by policy"
        );

        return Err(Box::new(PolicyDenied));
    }

    let normalized = check.request.ok_or_else(|| {
        BoxError::from_static_str("policy allowed request without normalized target")
    })?;

    let upstream_result = upstream::send_upstream_request(
        request,
        state,
        semantic_request,
        &normalized,
        downstream_version,
        websocket,
    )
    .await?;
    let mut response = upstream_result.response;
    let original_uri = upstream_result.original_uri;
    let upstream_authority = upstream_result.authority;
    let response_status = response.status();
    let response_version = response.version();

    let mut up_buf = agent_sandbox_core::StackBuf::<260>::new();
    let upstream_authority_str = format_policy_authority(
        upstream_authority.host(),
        upstream_authority.port_number(),
        &mut up_buf,
    );
    if websocket {
        info!(host = %upstream_authority_str, ?response_status, ?response_version, "received WebSocket upgrade response");
    }

    adapt_response_version(&mut response, &response_context)?;

    if downstream_version == Version::HTTP_10 {
        response = adapt_http10_response(response);
    }

    preserve_response_alt_svc(&mut response, &state.settings.alt_svc, authority_str).await;

    if doh {
        response = rewrite_doh_response(
            response,
            state
                .settings
                .ech
                .as_ref()
                .map(|ech| ech.config_list.as_slice()),
        )
        .await?;
    }

    response = bridge_response_body(response, state.claim.owner_cgroup.as_ref());

    debug!(
        %original_uri,
        host = %upstream_authority_str,
        destination = %state.destination,
        ?websocket,
        ?response_status,
        ?response_version,
        "proxied HTTP request"
    );

    Ok(response)
}

fn request_head_clone(request: &Request, version: Version, body: Body) -> Request {
    let mut clone = Request::builder()
        .method(request.method().clone())
        .uri(request.uri().clone())
        .version(version)
        .body(body)
        .expect("request head is already valid");
    *clone.headers_mut() = request.headers().clone();
    clone.extensions().extend(request.extensions());
    clone.extensions().insert(TargetHttpVersion(version));
    clone
}

fn is_protocol_negotiation_failure(error: &(impl Display + ?Sized)) -> bool {
    let error = error.to_string().to_ascii_lowercase();

    [
        "targethttpversion incompatible",
        "http/2 handshake",
        "h2 handshake",
        "no application protocol",
        "no_application_protocol",
        "noapplicationprotocol",
        "unsupported http version",
    ]
    .iter()
    .any(|marker| error.contains(marker))
}

fn is_h2_protocol_negotiation_failure(
    error: &(dyn Error + 'static),
    h2_without_alpn: bool,
) -> bool {
    upstream::find_error_source::<rama_http_core::h2::Error>(error).is_some_and(|h2_error| {
        match h2_error.reason() {
            Some(
                rama_http_core::h2::Reason::PROTOCOL_ERROR
                | rama_http_core::h2::Reason::FRAME_SIZE_ERROR,
            ) => h2_without_alpn && !h2_error.is_remote(),
            Some(rama_http_core::h2::Reason::HTTP_1_1_REQUIRED) => {
                !h2_error.is_library() && h2_error.is_remote()
            }
            _ => false,
        }
    })
}

fn adapt_http10_response(mut response: Response) -> Response {
    response.headers_mut().remove("content-length");
    response.headers_mut().remove("transfer-encoding");
    response.headers_mut().remove("trailer");

    response
        .headers_mut()
        .insert("connection", HeaderValue::from_static("close"));

    let body = std::mem::replace(response.body_mut(), Body::empty());
    *response.body_mut() = Body::new(Http10ResponseBody::new(body));
    response
}

struct Http10ResponseBody {
    inner: Body,
    terminal: bool,
}

impl Http10ResponseBody {
    const fn new(inner: Body) -> Self {
        Self {
            inner,
            terminal: false,
        }
    }
}

impl StreamingBody for Http10ResponseBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        loop {
            match Pin::new(&mut self.inner).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,

                Poll::Ready(None) => {
                    self.terminal = true;
                    return Poll::Ready(None);
                }

                Poll::Ready(Some(Err(error))) => {
                    self.terminal = true;
                    return Poll::Ready(Some(Err(error)));
                }

                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(data) => return Poll::Ready(Some(Ok(Frame::data(data)))),
                    Err(frame) => {
                        if frame.into_trailers().is_ok() {
                            continue;
                        }

                        self.terminal = true;
                        return Poll::Ready(Some(Err(BoxError::from_static_str(
                            "HTTP body frame has unknown type",
                        ))));
                    }
                },
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.terminal
    }

    fn size_hint(&self) -> rama_http::body::SizeHint {
        rama_http::body::SizeHint::default()
    }
}

fn header_has_token(request: &Request, name: &str, token: &str) -> bool {
    request
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(token))
        })
}

fn is_websocket_upgrade_request(request: &Request) -> bool {
    if request.method().as_str().eq_ignore_ascii_case("CONNECT") {
        return request
            .extensions()
            .get_ref::<rama_http::proto::h2::ext::Protocol>()
            .is_some_and(|protocol| protocol.as_str().eq_ignore_ascii_case("websocket"));
    }
    request.method().as_str().eq_ignore_ascii_case("GET")
        && header_has_token(request, "upgrade", "websocket")
        && header_has_token(request, "connection", "upgrade")
        && request.headers().get("sec-websocket-key").is_some()
}

pub(crate) fn is_websocket_upgrade_response(response: &Response) -> bool {
    matches!(
        response.status(),
        StatusCode::SWITCHING_PROTOCOLS | StatusCode::OK
    ) && response.extensions().get_ref::<OnUpgrade>().is_some()
}

fn blocked_http_request(request: &Request) -> bool {
    if header_has_token(request, "upgrade", "h2c") {
        return true;
    }
    if is_websocket_upgrade_request(request) {
        return false;
    }
    request.headers().contains_key("upgrade")
        || ["CONNECT", "MASQUE", "WEBTRANSPORT"]
            .iter()
            .any(|method| request.method().as_str().eq_ignore_ascii_case(method))
        || ["protocol", ":protocol", "upgrade"]
            .iter()
            .any(|name| header_has_token(request, name, "webtransport"))
}

fn has_dns_message_content_type(headers: &HeaderMap) -> bool {
    headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/dns-message"))
        })
}

fn is_doh_request(request: &Request) -> bool {
    let dns_query = request.uri().query().is_some_and(|query| {
        query
            .as_encoded_str()
            .split('&')
            .any(|part| part.starts_with("dns="))
    });

    (request.method().as_str().eq_ignore_ascii_case("POST")
        && has_dns_message_content_type(request.headers()))
        || (request.method().as_str().eq_ignore_ascii_case("GET") && dns_query)
}

/// Rewrite a successful `DoH` DNS response before returning it to the client.
///
/// Only `application/dns-message` responses are inspected. Unsupported content
/// encodings fail closed.
async fn rewrite_doh_response(
    mut response: Response,
    ech_config_list: Option<&[u8]>,
) -> Result<Response, BoxError> {
    let Some(replacement) = ech_config_list else {
        return Ok(response);
    };

    if !has_dns_message_content_type(response.headers()) {
        return Err(Box::new(PolicyDenied));
    }

    if response
        .headers()
        .get("content-encoding")
        .is_some_and(|value| value != "identity")
    {
        return Err(BoxError::from_static_str(
            "cannot inspect encoded DoH response",
        ));
    }

    let body = std::mem::replace(response.body_mut(), Body::empty());
    let body = body.limited(65_535).collect().await?.to_bytes();

    let body = match rewrite_ech_config(&body, replacement)? {
        EchRewrite::Rewritten(body) => body.into(),
        EchRewrite::Unchanged => body,
    };

    response.headers_mut().remove("transfer-encoding");

    response
        .headers_mut()
        .insert("content-length", HeaderValue::from(body.len()));

    *response.body_mut() = Body::from(body);
    Ok(response)
}

/// Bytes held back for classification: leading empty lines, the longest
/// method token the sniffer considers, its space and an absolute-form target
/// opener (`https://`). Padding beyond this many bytes leaves the stream
/// unclassified, which is raw passthrough.
const PEEK_LEN: usize = 512;

/// How long a silent client may stay unfrozen before the stream is assumed
/// to carry a server-first raw protocol (SMTP greeting, MySQL handshake, ...).
const PEEK_DEADLINE: Duration = Duration::from_millis(500);

/// Classify a downstream stream by peeking at its first bytes.
///
/// `owner_cgroup` is the cgroup directory of the process that opened the
/// flow; silent time while it is frozen is not counted. Returns the outcome
/// together with the peeked bytes, to be replayed ahead of `stream`.
/// `TcpSniff::Unknown` means the deadline expired, the prefix buffer
/// filled, or the stream closed mid-prefix without anything classifiable,
/// which the caller treats as raw passthrough.
async fn peek_protocol<S: AsyncRead + Unpin>(
    stream: &mut S,
    owner_cgroup: Option<&Path>,
) -> PeekedProtocol {
    let mut buffer = [0_u8; PEEK_LEN];
    let mut filled = 0;
    let deadline = unfrozen_for(owner_cgroup, PEEK_DEADLINE);
    tokio::pin!(deadline);

    let outcome = loop {
        let sniff = sniff_tcp(&buffer[..filled]);
        if sniff != TcpSniff::NeedMore {
            break PeekOutcome::Classified(sniff);
        }
        if filled == buffer.len() {
            break PeekOutcome::Classified(TcpSniff::Unknown);
        }

        // The read consumes into `buffer`: a plain socket peek would return
        // the same unread bytes again without waiting for the rest.
        tokio::select! {
            biased;
            read = stream.read(&mut buffer[filled..]) => match read {
                Ok(read) if read > 0 => filled += read,
                _ if filled == 0 => break PeekOutcome::ClosedEmpty,
                _ => break PeekOutcome::Classified(TcpSniff::Unknown),
            },
            () = &mut deadline => break PeekOutcome::Classified(TcpSniff::Unknown),
        }
    };

    PeekedProtocol {
        outcome,
        replay: ReplayReader::new(Bytes::copy_from_slice(&buffer[..filled])),
    }
}

/// What the first bytes of a downstream stream decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeekOutcome {
    /// The stream carries (or, for `Unknown`, does not carry) HTTP(S).
    Classified(TcpSniff),
    /// The client closed the connection, or the read failed, before sending
    /// a single byte.
    ClosedEmpty,
}

/// The decision for one peeked downstream stream with its peeked bytes.
struct PeekedProtocol {
    /// The protocol decision for the peeked bytes.
    outcome: PeekOutcome,
    /// The peeked bytes, to be replayed ahead of the socket.
    replay: ReplayReader,
}

/// Upper bound on a single response body chunk the proxy accepts from an
/// upstream, preventing a peer from forcing a single oversized allocation.
const MAX_RESPONSE_CHUNK_BYTES: usize = 1024 * 1024;

/// Resolve the single policy authority for one downstream request from its
/// authority candidates: the `Host` header wins, then the URI authority, then
/// the TLS server name; an HTTP/1.0 request without any of them falls back to
/// the original destination. Every pair of present candidates must agree on
/// the fallback port.
///
/// # Errors
///
/// Returns an error when candidates conflict or no candidate exists.
fn resolve_request_authority(
    header_host: Option<&str>,
    uri_host: Option<&str>,
    tls_host: Option<&str>,
    ip_fallback: Option<&str>,
    fallback_port: u16,
) -> Result<agent_sandbox_core::HttpAuthority, BoxError> {
    if let (Some(header), Some(uri)) = (header_host, uri_host) {
        reconcile_authority_values(&[header, uri], fallback_port)
            .map_err(|error| error.into_boxed("HTTP request has conflicting origin authorities"))?;
    }

    if let Some(tls) = tls_host
        && let Some(request_host) = header_host.or(uri_host)
    {
        reconcile_authority_values(&[tls, request_host], fallback_port)
            .map_err(|error| error.into_boxed("HTTP request conflicts with TLS server identity"))?;
    }

    let host = header_host
        .or(uri_host)
        .or(tls_host)
        .or(ip_fallback)
        .ok_or_else(|| BoxError::from_static_str("HTTP request has no authority"))?;

    normalize_authority_value(host, fallback_port).map_err(BoxError::from)
}

/// Apply freeze-aware read-ahead to a final response body. Chunk bounds are
/// enforced by `idle::TrackedBody` in the same wrapper layer.
fn bridge_response_body(mut response: Response, owner_cgroup: Option<&Arc<Path>>) -> Response {
    if response.status().as_u16() < 200 || is_websocket_upgrade_response(&response) {
        return response;
    }

    let body = std::mem::replace(response.body_mut(), Body::empty());
    *response.body_mut() = read_ahead_body(body, owner_cgroup);
    response
}

#[derive(Debug, Clone)]
struct TlsServerName(Arc<str>);

impl rama_core::extensions::Extension for TlsServerName {}

#[derive(Clone)]
struct RustlsTlsService<S> {
    config: Arc<rustls::ServerConfig>,
    inner: S,
}

impl<S, IO> Service<IO> for RustlsTlsService<S>
where
    IO: Io + Unpin + ExtensionsRef + std::fmt::Debug + Sync + 'static,
    S: Service<RustlsTlsStream<IO>, Error: Into<BoxError>>,
{
    type Error = BoxError;
    type Output = S::Output;

    async fn serve(&self, stream: IO) -> Result<Self::Output, Self::Error> {
        // `TlsAcceptor` drives the full handshake state machine on a
        // `ServerConnection`, including ECH decryption. The
        // `LazyConfigAcceptor` path cannot be used: its config-independent
        // ClientHello pre-processing skips ECH entirely.
        let acceptor = rama_tls_rustls::dep::tokio_rustls::TlsAcceptor::from(self.config.clone());

        let stream = acceptor.accept(stream).await?;

        // Record the negotiated SNI on the connection extensions. The HTTP
        // server clones those extensions into each request's `Ingress`,
        // giving policy the verified TLS identity for authority resolution.
        // With an accepted ECH offer this is the decrypted inner name.
        let server_name = stream.get_ref().1.server_name().map(Arc::from);

        let stream = RustlsTlsStream::new(stream);

        if let Some(server_name) = server_name {
            stream.extensions().insert(TlsServerName(server_name));
        }

        self.inner.serve(stream).await.map_err(Into::into)
    }
}

/// Build the shared TLS configuration for one TCP listener.
///
/// The configuration is built once per listener and cloned per
/// connection with a destination-aware certificate resolver. The clone
/// shares the ticketer and session storage through their `Arc` fields,
/// so resumption state survives between handshakes.
pub(crate) fn build_tcp_tls_config(
    issuer: CertificateIssuer,
    ech: Option<&DownstreamEch>,
    fallback_ip: std::net::IpAddr,
) -> Result<rustls::ServerConfig, BoxError> {
    // The per-connection clone replaces this resolver with one that
    // issues certificates for the destination address, so the placeholder
    // is never used for a real handshake.
    // h2 preferred, http/1.1 fallback.
    let mut tls = http3::build_server_tls_config(issuer, ech, fallback_ip, vec![
        b"h2".to_vec(),
        b"http/1.1".to_vec(),
    ])?;
    // Real stateless tickets for TLS 1.2 and 1.3 resumption; the rustls
    // default ticketer never produces tickets.
    tls.ticketer = rustls::crypto::ring::Ticketer::new()?;
    Ok(tls)
}
