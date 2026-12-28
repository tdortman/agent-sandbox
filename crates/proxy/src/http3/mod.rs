//! Project-owned HTTP/3 backend boundary.
//!
//! This module terminates downstream QUIC/HTTP/3 associations and relays
//! approved requests through separately controlled upstream HTTP/3
//! connections. Quinn and h3 types stay inside this module and its
//! submodules; the rest of the proxy sees only the configuration and the
//! running backend.
//!
//! The backend is disabled by default. The proxy operator enables it with an
//! explicit flag, and the sandbox firewall must route the intercepted UDP
//! port to the proxy before any HTTP/3 traffic can arrive.

mod association;
mod relay;
mod session;
pub use session::{Capsule, CapsuleDecoder, SessionError};

mod session_registry;
mod socket;
pub mod upstream;
mod webtransport;

use std::{
    collections::HashMap,
    io::ErrorKind,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use agent_sandbox_core::ProxyConnectionId;
use bytes::Bytes;
use h3::{error::Code, quic::StreamId};
use h3_datagram::datagram_handler::{DatagramReader, DatagramSender};
use h3_quinn::datagram::{RecvDatagramHandler, SendDatagramHandler};
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{Name, RData, RecordType, rdata::svcb::SvcParamKey},
};
use rustls::{
    client::EchConfig,
    crypto::{
        aws_lc_rs::hpke::{DH_KEM_X25519_HKDF_SHA256_AES_128, DH_KEM_X25519_HKDF_SHA256_AES_256},
        hpke::Hpke,
    },
    pki_types::EchConfigListBytes,
};
use socket::TransparentUdpSocket;
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc};
use tracing::{info, warn};

use crate::{
    alt_svc::AltSvcStore,
    cert::CertificateIssuer,
    conn_limit::ConnectionLimits,
    ech_state::DownstreamEch,
    policy::{ActiveChecks, FlowClaim, PolicySession},
};

/// The HPKE suites this proxy offers for ECH, in preference order.
///
/// Both roles come from rustls's HPKE provider, which this build already
/// compiles for certificate signing. The TLS crypto provider stays `ring`:
/// every rustls config here is built with `builder_with_provider`.
pub static ECH_SUPPORTED_SUITES: &[&dyn Hpke] = &[
    DH_KEM_X25519_HKDF_SHA256_AES_128,
    DH_KEM_X25519_HKDF_SHA256_AES_256,
];

/// Owner of one locally-issued QUIC connection-ID route.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ConnectionIdOwner {
    pub(crate) stable_id: usize,
    pub(crate) proxy_connection_id: ProxyConnectionId,
}

/// Registry of authenticated locally-issued QUIC connection IDs.
#[derive(Debug, Default)]
pub(crate) struct ConnectionIdRegistry {
    owners: Mutex<HashMap<quinn::ConnectionId, ConnectionIdOwner>>,
}

impl ConnectionIdRegistry {
    fn lock_owners(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, HashMap<quinn::ConnectionId, ConnectionIdOwner>>, String>
    {
        self.owners
            .lock()
            .map_err(|_| "QUIC connection-ID registry lock poisoned".to_owned())
    }

    pub(crate) fn bind(
        &self,
        id: quinn::ConnectionId,
        owner: ConnectionIdOwner,
    ) -> Result<(), String> {
        if id.is_empty() {
            return Ok(());
        }
        let mut owners = self.lock_owners()?;
        if let Some(existing) = owners.get(&id) {
            return (*existing == owner).then_some(()).ok_or_else(|| {
                format!(
                    "QUIC connection ID {id} already belongs to stable connection {}",
                    existing.stable_id
                )
            });
        }
        owners.insert(id, owner);
        drop(owners);
        Ok(())
    }

    pub(crate) fn unbind(
        &self,
        id: quinn::ConnectionId,
        owner: ConnectionIdOwner,
    ) -> Result<(), String> {
        if id.is_empty() {
            return Ok(());
        }
        let mut owners = self.lock_owners()?;
        match owners.get(&id) {
            Some(existing) if *existing == owner => {
                owners.remove(&id);
                drop(owners);
                Ok(())
            }
            Some(existing) => Err(format!(
                "QUIC connection ID {id} belongs to stable connection {}, not {}",
                existing.stable_id, owner.stable_id
            )),
            None => Err(format!("unknown QUIC connection ID {id}")),
        }
    }

    pub(crate) fn remove_owner(&self, owner: ConnectionIdOwner) {
        if let Ok(mut owners) = self.owners.lock() {
            owners.retain(|_, existing| *existing != owner);
        }
    }
}

/// Shared state for every downstream QUIC association.
///
/// The struct is both the HTTP/3 leg's configuration and its runtime
/// state: [`prepare`] moves the caller-provided fields into the state and
/// fills the runtime-only fields once the UDP listeners are bound. The
/// requested listeners and the debug overrides stay in the small
/// [`Http3Config`].
pub struct Http3State {
    /// The policy session that decides every intercepted request.
    pub(crate) policy: crate::policy::HttpPolicy,

    /// The certificate issuer serving downstream SNI names.
    pub issuer: CertificateIssuer,

    /// Signals the backend to shut down.
    pub shutdown: Arc<Notify>,

    /// Bounds the number of concurrency-limited policy checks.
    pub active_checks: ActiveChecks,

    /// Caps the concurrent downstream connections of each sandbox.
    pub connection_limits: ConnectionLimits,

    /// The upstream HTTP/3 connection pool.
    pub upstream: Arc<upstream::UpstreamPool>,

    /// The intercepted UDP destination port.
    pub destination_port: u16,

    /// The Alt-Svc store shared between the HTTP/3 and TCP legs.
    pub alt_svc: Arc<AltSvcStore>,

    pub(crate) connection_ids: Arc<ConnectionIdRegistry>,

    /// Downstream ECH configuration and key, shared with the TCP leg.
    pub ech: Option<DownstreamEch>,
}

/// The small HTTP/3 backend configuration that does not survive into the
/// shared state: the requested listeners and the debug-only overrides.
pub struct Http3Config {
    /// The UDP port to listen on (0 requests an ephemeral port).
    pub listen_port: u16,

    /// Additional UDP ports advertised as `Alt-Svc` alternatives.
    pub alt_ports: Vec<u16>,

    /// Maximum time for an upstream QUIC TLS handshake.
    pub upstream_handshake_timeout: Duration,

    /// Client credentials scoped to exact upstream HTTPS origins.
    pub upstream_client_identities: Arc<crate::upstream_tls::UpstreamClientIdentities>,

    /// Test-only: a fixed destination to route associations to.
    pub test_destination: Option<SocketAddr>,

    /// Test-only: a fixed DNS address for ECH configuration.
    pub test_ech_dns: Option<SocketAddr>,
}

/// Prepare the HTTP/3 backend so every fallible setup step runs before
/// the proxy declares itself ready.
///
/// # Errors
///
/// Returns an error when the upstream trust store is missing or the UDP
/// listeners cannot be bound.
pub fn prepare(
    config: Http3Config,
    policy: Arc<PolicySession>,
    issuer: CertificateIssuer,
    shutdown: Arc<Notify>,
    active_checks: ActiveChecks,
    connection_limits: ConnectionLimits,
    ech: Option<DownstreamEch>,
) -> Result<Http3Backend, BoxError> {
    let ca_file = std::env::var_os("SSL_CERT_FILE")
        .map(PathBuf::from)
        .ok_or_else(|| boxed("SSL_CERT_FILE is required to verify upstream HTTP/3 certificates"))?;

    let upstream = Arc::new(upstream::UpstreamPool::new(
        &ca_file,
        config.test_ech_dns,
        config.upstream_handshake_timeout,
        config.upstream_client_identities,
    )?);
    let transparent = config.test_destination.is_none();
    let policy = crate::policy::HttpPolicy::Local(policy);
    let tls = || downstream_tls_config(&policy, &issuer, ech.as_ref());

    // A port of 0 asks the kernel for an ephemeral port; the real port is
    // only known once bound, so every listener built after the first one
    // reuses the bound value instead of the requested one.
    let main = bind_dual_stack(config.listen_port, transparent, &tls)?;
    let main_port = main.port;

    let main_destination =
        association::DestinationResolver::new(main_port, config.test_destination, false);

    let mut ports = vec![main_port];
    let mut alternatives = Vec::with_capacity(config.alt_ports.len());
    for port in config.alt_ports {
        let ep = bind_dual_stack(port, transparent, &tls)?;
        ports.push(ep.port);
        alternatives.push(AltEndpoint {
            v4: ep.v4,
            v6: ep.v6,
            destination: association::DestinationResolver::new(
                ep.port,
                config.test_destination,
                true,
            ),
        });
    }

    let state = Arc::new(Http3State {
        policy,
        issuer,
        shutdown,
        active_checks,
        connection_limits,
        upstream,
        destination_port: config
            .test_destination
            .map_or(main_port, |destination| destination.port()),
        // Shared with the TCP leg, so it holds the real bound ports, which
        // port-0 listeners only learn once bound.
        alt_svc: Arc::new(AltSvcStore::new(ports.clone())),
        connection_ids: Arc::new(ConnectionIdRegistry::default()),
        ech,
    });

    Ok(Http3Backend {
        v4: main.v4,
        v6: main.v6,
        state,
        destination: main_destination,
        alternatives,
        ports,
    })
}

/// A prepared HTTP/3 backend; run it with [`run`].
pub struct Http3Backend {
    v4: quinn::Endpoint,
    v6: quinn::Endpoint,
    state: Arc<Http3State>,
    destination: association::DestinationResolver,
    alternatives: Vec<AltEndpoint>,
    ports: Vec<u16>,
}

impl Http3Backend {
    /// The bound UDP ports: the main listener, then each alternative.
    #[must_use]
    pub fn bound_ports(&self) -> &[u16] {
        &self.ports
    }

    /// The Alt-Svc store shared with the TCP leg, built with the bound
    /// UDP ports.
    #[must_use]
    pub fn alt_svc(&self) -> Arc<AltSvcStore> {
        self.state.alt_svc.clone()
    }
}

/// One alternative UDP listener for validated `Alt-Svc` endpoints.
struct AltEndpoint {
    v4: quinn::Endpoint,
    v6: quinn::Endpoint,
    destination: association::DestinationResolver,
}

/// Run a prepared HTTP/3 backend until shutdown is signalled.
pub async fn run(backend: Http3Backend) {
    let Http3Backend {
        v4,
        v6,
        state,
        destination,
        alternatives,
        ..
    } = backend;

    let v4_loop = tokio::spawn(association::accept_loop(v4, state.clone(), destination));
    let v6_loop = tokio::spawn(association::accept_loop(v6, state.clone(), destination));
    for alt in alternatives {
        for ep in [alt.v4, alt.v6] {
            tokio::spawn(association::accept_loop(ep, state.clone(), alt.destination));
        }
    }

    tracing::info!("HTTP/3 backend listening");
    let _ = tokio::join!(v4_loop, v6_loop);
}

pub(crate) async fn serve_remote(
    downstream: crate::remote::InMemoryUdpSocket,
    flow: crate::remote::Flow,
    session: Arc<crate::remote::RemoteSessionContext>,
) -> Result<(), BoxError> {
    let upstream_socket = flow.open_upstream_udp()?;
    let destination = flow.destination;
    let upstream = upstream::UpstreamPool::over_abstract_tunnel(
        Arc::clone(&session.roots),
        Arc::new(upstream_socket),
        destination,
    )?;
    let state = Arc::new(Http3State {
        policy: crate::policy::HttpPolicy::Remote(flow),
        issuer: session.issuer.clone(),
        shutdown: Arc::clone(&session.shutdown),
        active_checks: session.active_checks.clone(),
        connection_limits: ConnectionLimits::new(1, 1),
        upstream: Arc::new(upstream),
        destination_port: destination.port(),
        alt_svc: Arc::new(AltSvcStore::new(Vec::new())),
        connection_ids: Arc::default(),
        ech: None,
    });
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(downstream_tls_config(
            &state.policy,
            &state.issuer,
            state.ech.as_ref(),
        )?),
        Arc::new(downstream),
        quinn::default_runtime().ok_or_else(|| boxed("no QUIC runtime"))?,
    )?;
    let incoming = tokio::select! {
        () = session.shutdown.notified() => return Ok(()),
        accepted = tokio::time::timeout(Duration::from_secs(30), endpoint.accept()) => {
            accepted?.ok_or_else(|| boxed("SSH QUIC channel closed"))?
        }
    };
    association::serve_incoming(
        incoming,
        state,
        association::DestinationResolver::new(destination.port(), Some(destination), false),
    )
    .await
}

struct DualStackEndpoints {
    v4: quinn::Endpoint,
    v6: quinn::Endpoint,
    port: u16,
}

fn bind_dual_stack(
    port: u16,
    transparent: bool,
    tls: &impl Fn() -> Result<quinn::ServerConfig, BoxError>,
) -> Result<DualStackEndpoints, BoxError> {
    let v4 = bind_endpoint(
        IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        port,
        transparent,
        tls,
    )?;
    let port = v4.local_addr()?.port();
    let v6 = bind_endpoint(
        IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        port,
        transparent,
        tls,
    )?;
    Ok(DualStackEndpoints { v4, v6, port })
}

fn bind_endpoint(
    ip: IpAddr,
    port: u16,
    transparent: bool,
    tls: &impl Fn() -> Result<quinn::ServerConfig, BoxError>,
) -> Result<quinn::Endpoint, BoxError> {
    let socket = TransparentUdpSocket::bind(SocketAddr::new(ip, port), transparent)?;
    let tls = tls()?;
    quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(tls),
        Arc::new(socket),
        quinn::default_runtime()
            .ok_or_else(|| std::io::Error::other("no async runtime available"))?,
    )
    .map_err(BoxError::from)
}

pub(crate) fn build_server_tls_config(
    issuer: CertificateIssuer,
    ech: Option<&DownstreamEch>,
    fallback_ip: std::net::IpAddr,
    alpn: Vec<Vec<u8>>,
) -> Result<rustls::ServerConfig, BoxError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SandboxCertResolver {
            issuer,
            fallback_ip,
        }));
    // Terminate downstream ECH with the same key material on both legs, so
    // clients that fetch their configuration through the sandbox DNS rewrite
    // get a decryptable offer on both TCP and HTTP/3.
    if let Some(ech) = ech {
        tls = tls.with_ech_keys(ech.ech_keys()?).map_err(BoxError::from)?;
    }
    tls.alpn_protocols = alpn;
    Ok(tls)
}

fn downstream_tls_config(
    policy: &crate::policy::HttpPolicy,
    issuer: &CertificateIssuer,
    ech: Option<&DownstreamEch>,
) -> Result<quinn::ServerConfig, BoxError> {
    let fallback_ip = match policy {
        crate::policy::HttpPolicy::Local(_) => std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        crate::policy::HttpPolicy::Remote(flow) => flow.destination.ip(),
    };
    let mut tls = build_server_tls_config(issuer.clone(), ech, fallback_ip, vec![b"h3".to_vec()])?;
    tls.max_early_data_size = 0;
    let mut transport = quinn::TransportConfig::default();
    // A client frozen behind an approval prompt sends nothing; the
    // association's keep-alive restarts the idle timer while it is frozen.
    transport.max_idle_timeout(Some(quinn::VarInt::from_u32(30_000).into()));
    let tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(tls));
    server_config.transport_config(Arc::new(transport));
    // Path migration stays subject to the policy-owned tuple rebind check.
    server_config.migration(matches!(policy, crate::policy::HttpPolicy::Local(_)));
    Ok(server_config)
}

/// Issues a leaf certificate from the sandbox CA for each client's SNI.
pub struct SandboxCertResolver {
    /// The certificate issuer used to mint leaf certificates.
    pub issuer: CertificateIssuer,

    /// The fallback IP address used when a client sends no SNI.
    pub fallback_ip: std::net::IpAddr,
}

impl std::fmt::Debug for SandboxCertResolver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SandboxCertResolver")
            .field("issuer", &self.issuer)
            .field("fallback_ip", &self.fallback_ip)
            .finish()
    }
}

impl rustls::server::ResolvesServerCert for SandboxCertResolver {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let fallback_buf;
        let server_name = if let Some(name) = client_hello.server_name() {
            name
        } else {
            fallback_buf =
                agent_sandbox_core::StackBuf::<45>::try_fmt(format_args!("{}", self.fallback_ip))?;
            fallback_buf.as_str().ok()?
        };

        use rustls::SignatureScheme;

        use crate::cert::LeafKeyAlgorithm;

        // rustls filters these against the offered cipher suites for TLS 1.2.
        let schemes = client_hello.signature_schemes();
        let algorithm = if schemes.contains(&SignatureScheme::ECDSA_NISTP256_SHA256) {
            LeafKeyAlgorithm::EcdsaP256
        } else if schemes.contains(&SignatureScheme::ECDSA_NISTP384_SHA384) {
            LeafKeyAlgorithm::EcdsaP384
        } else if schemes.iter().any(|scheme| {
            matches!(
                scheme,
                SignatureScheme::RSA_PSS_SHA256
                    | SignatureScheme::RSA_PSS_SHA384
                    | SignatureScheme::RSA_PSS_SHA512
                    | SignatureScheme::RSA_PKCS1_SHA256
                    | SignatureScheme::RSA_PKCS1_SHA384
                    | SignatureScheme::RSA_PKCS1_SHA512
            )
        }) {
            LeafKeyAlgorithm::Rsa
        } else {
            return None;
        };

        self.issuer
            .issue(server_name, algorithm)
            .map_err(|error| {
                tracing::warn!(server_name, %error, "downstream certificate issue failed");
            })
            .ok()
    }
}

/// Shared error type for the HTTP/3 backend.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

fn boxed(message: &'static str) -> BoxError {
    message.into()
}

fn boxed_owned(message: impl Into<String>) -> BoxError {
    std::io::Error::other(message.into()).into()
}

fn varint(code: Code) -> quinn::VarInt {
    quinn::VarInt::from_u64(code.value()).expect("HTTP/3 error codes fit in VarInt")
}

/// Tracks the authenticated locally-issued CID set for one policy-owned
/// downstream association. Quinn itself rejects unknown CIDs before they can
/// reach this layer; this registry binds every accepted CID to the stable
/// Quinn connection handle and the policy connection identity.
struct ConnectionIdBindings {
    registry: Arc<ConnectionIdRegistry>,
    owner: ConnectionIdOwner,
    sequences: HashMap<u64, quinn::ConnectionId>,
}

impl ConnectionIdBindings {
    fn new(
        connection: &quinn::Connection,
        claim: &FlowClaim,
        registry: Arc<ConnectionIdRegistry>,
    ) -> Self {
        Self {
            registry,
            owner: ConnectionIdOwner {
                stable_id: connection.stable_id(),
                proxy_connection_id: claim.connection_id,
            },
            sequences: HashMap::new(),
        }
    }

    fn drain(&mut self, connection: &quinn::Connection) -> Result<(), BoxError> {
        while let Some(event) = connection.poll_connection_id_event() {
            let (sequence, id, action) = match event {
                quinn::ConnectionIdEvent::Active { sequence, id } => {
                    if let Some(existing) = self.sequences.get(&sequence)
                        && *existing != id
                    {
                        return Err(boxed_owned(format!(
                            "QUIC connection-ID sequence {sequence} changed from {existing} to \
                             {id}"
                        )));
                    }
                    if !id.is_empty() {
                        self.registry.bind(id, self.owner).map_err(boxed_owned)?;
                    }
                    self.sequences.insert(sequence, id);
                    (sequence, id, "bound to")
                }
                quinn::ConnectionIdEvent::Retired { sequence, id } => {
                    self.retire(sequence, id)?;
                    (sequence, id, "released from")
                }
                quinn::ConnectionIdEvent::Removed { sequence, id } => {
                    self.remove(sequence, id);
                    (sequence, id, "removed from")
                }
            };
            info!(
                connection_id = %self.owner.proxy_connection_id,
                stable_id = self.owner.stable_id,
                sequence,
                %id,
                "QUIC connection ID {action} policy association"
            );
        }

        Ok(())
    }

    fn drain_or_close(&mut self, connection: &quinn::Connection) -> Result<(), BoxError> {
        if let Err(error) = self.drain(connection) {
            connection.close(varint(Code::H3_INTERNAL_ERROR), b"QUIC CID registry failed");
            return Err(error);
        }

        Ok(())
    }

    fn retire(&mut self, sequence: u64, id: quinn::ConnectionId) -> Result<(), BoxError> {
        let Some(existing) = self.sequences.remove(&sequence) else {
            return Err(boxed_owned(format!(
                "unknown QUIC connection-ID retirement for sequence {sequence} ({id})"
            )));
        };

        if existing != id {
            return Err(boxed_owned(format!(
                "QUIC connection-ID sequence {sequence} retired as {id}, expected {existing}"
            )));
        }

        if !id.is_empty() {
            self.registry.unbind(id, self.owner).map_err(boxed_owned)?;
        }

        Ok(())
    }

    /// Teardown events are best-effort and idempotent: the owner cleanup also
    /// runs when the association task is dropped.
    fn remove(&mut self, sequence: u64, id: quinn::ConnectionId) {
        self.sequences.remove(&sequence);

        if !id.is_empty() {
            let _ = self.registry.unbind(id, self.owner);
        }
    }
}

impl Drop for ConnectionIdBindings {
    fn drop(&mut self) {
        for (&sequence, id) in &self.sequences {
            info!(
                connection_id = %self.owner.proxy_connection_id,
                stable_id = self.owner.stable_id,
                sequence,
                %id,
                "QUIC connection ID removed from policy association"
            );
        }

        self.registry.remove_owner(self.owner);
    }
}

type RoutedDatagram = Result<Bytes, String>;

struct DatagramRelay {
    reader: mpsc::Receiver<RoutedDatagram>,
    sender: DatagramSender<SendDatagramHandler, Bytes>,
}

/// One request's datagram relay and the router that holds its stream's route
/// until the request ends.
struct RequestDatagrams {
    relay: DatagramRelay,
    router: DatagramRouter,
}

#[derive(Clone)]
struct DatagramRouter {
    routes: Arc<AsyncMutex<HashMap<StreamId, mpsc::Sender<RoutedDatagram>>>>,
}

struct DatagramRouterState {
    router: DatagramRouter,
    task: tokio::task::JoinHandle<()>,
}

/// The connection's datagram router, started on first use.
///
/// Every accessor either starts the router or tolerates its absence, so no
/// caller needs an "already started" invariant.
#[derive(Default)]
struct DatagramRouterSlot {
    state: Option<DatagramRouterState>,
}

impl DatagramRouterSlot {
    /// Start the router from `reader` if it is not running yet.
    fn get_or_start(
        &mut self,
        reader: impl FnOnce() -> DatagramReader<RecvDatagramHandler>,
    ) -> &DatagramRouter {
        &self
            .state
            .get_or_insert_with(|| DatagramRouter::start(reader()))
            .router
    }

    /// The router, starting it first when it is not running.
    fn into_started(
        self,
        reader: impl FnOnce() -> DatagramReader<RecvDatagramHandler>,
    ) -> DatagramRouterState {
        self.state
            .unwrap_or_else(|| DatagramRouter::start(reader()))
    }

    /// Remove the router, if running.
    const fn take(&mut self) -> Option<DatagramRouterState> {
        self.state.take()
    }
}

impl DatagramRouter {
    fn start(mut reader: DatagramReader<RecvDatagramHandler>) -> DatagramRouterState {
        let routes: Arc<AsyncMutex<HashMap<StreamId, mpsc::Sender<RoutedDatagram>>>> =
            Arc::new(AsyncMutex::new(HashMap::new()));

        let task_routes = routes.clone();

        let task = tokio::spawn(async move {
            loop {
                let datagram = match reader.read_datagram().await {
                    Ok(datagram) => datagram,
                    Err(error) => {
                        let routes = std::mem::take(&mut *task_routes.lock().await);
                        let message = format!("downstream HTTP Datagram failed: {error}");
                        for sender in routes.into_values() {
                            let _ = sender.send(Err(message.clone())).await;
                        }
                        break;
                    }
                };
                let stream_id = datagram.stream_id();
                let payload = datagram.into_payload();
                let sender = task_routes.lock().await.get(&stream_id).cloned();
                let Some(sender) = sender else {
                    continue;
                };

                if sender.send(Ok(payload)).await.is_err() {
                    task_routes.lock().await.remove(&stream_id);
                }
            }
        });

        DatagramRouterState {
            router: Self { routes },
            task,
        }
    }

    async fn register(&self, stream_id: StreamId) -> mpsc::Receiver<RoutedDatagram> {
        let (sender, receiver) = mpsc::channel(64);
        self.routes.lock().await.insert(stream_id, sender);
        receiver
    }

    async fn unregister(&self, stream_id: StreamId) {
        self.routes.lock().await.remove(&stream_id);
    }
}

const DNS_TIMEOUT: Duration = Duration::from_secs(2);
const MIN_TTL_SECONDS: u32 = 60;
const MAX_TTL_SECONDS: u32 = 3_600;
const DEFAULT_TTL_SECONDS: u32 = 3_600;

/// Verified upstream ECH configurations, cached per origin host.
pub struct UpstreamEch {
    /// Resolver override for tests; `None` reads `/etc/resolv.conf`.
    dns: Option<SocketAddr>,

    cache: Mutex<HashMap<String, CachedEch>>,
}

struct CachedEch {
    config: Option<Arc<EchConfig>>,
    expires_at: Instant,
}

/// The `ech` parameter of one HTTPS record.
struct EchAnswer {
    config: Vec<u8>,
    ttl: u32,
}

impl UpstreamEch {
    /// Build an ECH configuration cache.
    #[must_use]
    pub fn new(dns: Option<SocketAddr>) -> Self {
        Self {
            dns,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Get the verified ECH configuration for one origin host.
    ///
    /// Returns `Ok(None)` when the origin does not advertise ECH or the DNS
    /// path cannot be read; both fall back to ordinary TLS.
    ///
    /// # Errors
    ///
    /// Returns an error when the origin advertises an unverifiable ECH
    /// configuration.
    ///
    /// # Panics
    ///
    /// Panics when the cache lock is poisoned by a panicking task.
    pub async fn config_for(&self, host: &str) -> Result<Option<Arc<EchConfig>>, BoxError> {
        {
            let mut cache = self.cache.lock().expect("ECH cache lock");

            if let Some(entry) = cache.get(host) {
                if entry.expires_at > Instant::now() {
                    return Ok(entry.config.clone());
                }

                cache.remove(host);
            }
        }

        let (config, ttl) = match self.query_https(host).await {
            Ok(Some(answer)) => {
                let config = Arc::new(verify_config(&answer.config)?);
                (Some(config), answer.ttl)
            }
            Ok(None) => (None, DEFAULT_TTL_SECONDS),
            Err(error) => {
                // A discovery failure is not a verdict on the origin's ECH
                // support: do not cache it, so the next connection retries
                // instead of treating a transient failure as "no ECH".
                warn!(host, error = %error, "upstream ECH discovery failed; using ordinary TLS");
                return Ok(None);
            }
        };
        let ttl = ttl.clamp(MIN_TTL_SECONDS, MAX_TTL_SECONDS);
        self.cache
            .lock()
            .expect("ECH cache lock")
            .insert(host.to_owned(), CachedEch {
                config: config.clone(),
                expires_at: Instant::now() + Duration::from_secs(u64::from(ttl)),
            });
        Ok(config)
    }

    async fn query_https(&self, host: &str) -> Result<Option<EchAnswer>, BoxError> {
        let server = match self.resolver_address() {
            Ok(server) => server,
            Err(error) => {
                warn!(error = %error, "no usable DNS resolver for upstream ECH discovery");
                return Ok(None);
            }
        };

        let name = Name::from_ascii(host)
            .map_err(|error| BoxError::from(format!("invalid origin host: {error}")))?;

        let mut query = Message::new(0xBEEF, MessageType::Query, OpCode::Query);
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(name, RecordType::HTTPS));

        let packet = query
            .to_vec()
            .map_err(|error| BoxError::from(format!("cannot encode HTTPS query: {error}")))?;

        let socket = tokio::net::UdpSocket::bind(match server {
            SocketAddr::V4(_) => "0.0.0.0:0",
            SocketAddr::V6(_) => "[::]:0",
        })
        .await?;

        let mut buffer = [0_u8; 4_096];
        let reply = async {
            socket.send_to(&packet, server).await?;
            socket.recv_from(&mut buffer).await
        };

        let (size, _) = tokio::time::timeout(DNS_TIMEOUT, reply)
            .await
            .map_err(|_| std::io::Error::new(ErrorKind::TimedOut, "HTTPS query timed out"))??;

        let message = Message::from_vec(&buffer[..size])
            .map_err(|error| BoxError::from(format!("cannot decode HTTPS answer: {error}")))?;

        Ok(parse_https_answer(message))
    }

    fn resolver_address(&self) -> Result<SocketAddr, BoxError> {
        if let Some(address) = self.dns {
            return Ok(address);
        }

        let nameserver = parse_resolv_conf(Path::new("/etc/resolv.conf"))
            .ok_or_else(|| std::io::Error::new(ErrorKind::NotFound, "no nameserver found"))?;

        Ok(SocketAddr::new(nameserver, 53))
    }
}

/// Extract the `ech` parameter of an HTTPS record in a DNS answer.
///
/// The answer name must match the question name, and every HTTPS record is
/// scanned so an earlier record without `ech` does not hide a later one.
fn parse_https_answer(message: Message) -> Option<EchAnswer> {
    if message.metadata.response_code != ResponseCode::NoError {
        return None;
    }

    let queried = &message.queries.first()?.name;

    for answer in message.answers {
        if answer.name != *queried {
            continue;
        }

        let RData::HTTPS(https) = answer.data else {
            continue;
        };

        for (key, value) in https.0.svc_params {
            if key == SvcParamKey::EchConfigList
                && let hickory_proto::rr::rdata::svcb::SvcParamValue::EchConfigList(config) = value
            {
                return Some(EchAnswer {
                    config: config.0,
                    ttl: answer.ttl,
                });
            }
        }
    }

    None
}

/// Verify one advertised ECH configuration list against the supported HPKE
/// suites.
///
/// # Errors
///
/// Returns an error when the configuration is malformed or no supported
/// suite matches, so unverifiable advertised metadata fails closed.
fn verify_config(config_list: &[u8]) -> Result<EchConfig, BoxError> {
    EchConfig::new(EchConfigListBytes::from(config_list), ECH_SUPPORTED_SUITES).map_err(|error| {
        BoxError::from(format!("unverifiable upstream ECH configuration: {error}"))
    })
}

/// Read the first `nameserver` entry of a resolv.conf file.
fn parse_resolv_conf(path: &Path) -> Option<IpAddr> {
    let text = std::fs::read_to_string(path).ok()?;

    for line in text.lines() {
        let line = line.split(['#', ';']).next().unwrap_or(line).trim();

        let Some(rest) = line.strip_prefix("nameserver") else {
            continue;
        };

        let Some(token) = rest.split_whitespace().next() else {
            continue;
        };

        if let Ok(ip) = token.parse::<IpAddr>() {
            return Some(ip);
        }
    }

    None
}
