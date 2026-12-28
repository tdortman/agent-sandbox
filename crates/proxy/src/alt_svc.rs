//! Validated `Alt-Svc` mapping store for HTTP/3 discovery.
//!
//! The proxy records one mapping per approved response: the response's origin
//! authority maps to each advertised alternative host and port, with an
//! expiry taken from the `ma` parameter. An alternative is preserved in the
//! client-visible response only when transparent UDP interception covers its
//! port and the mapping can be resolved to the origin before a later QUIC
//! association is claimed. All other alternatives are filtered.
//!
//! When a later association arrives at an alternative endpoint, the store
//! attributes it to the recorded origin. The alternative host and port stay
//! transport details: the original authority keeps its role for `:authority`,
//! SNI, certificate identity, policy identity, and connection pooling.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use tracing::debug;

/// Minimal `Alt-Svc` rewrite surface shared by the rama (TCP) and `http`
/// (h3) response types, which are distinct forked header-map types.
pub trait AltSvcResponse {
    /// Return the raw `alt-svc` header values present on the response.
    fn alt_svc_values(&self) -> Vec<&[u8]>;

    /// Replace the `alt-svc` header(s); `None` removes them.
    fn rewrite_alt_svc(&mut self, rewritten: Option<Vec<u8>>);
}

macro_rules! impl_alt_svc_response {
    ($resp:path, $header_value:path) => {
        impl<B> AltSvcResponse for $resp {
            fn alt_svc_values(&self) -> Vec<&[u8]> {
                self.headers()
                    .get_all("alt-svc")
                    .iter()
                    .map(<$header_value>::as_bytes)
                    .collect()
            }

            fn rewrite_alt_svc(&mut self, rewritten: Option<Vec<u8>>) {
                let headers = self.headers_mut();
                headers.remove("alt-svc");
                if let Some(value) = rewritten
                    && let Ok(value) = <$header_value>::try_from(value)
                {
                    headers.append("alt-svc", value);
                }
            }
        }
    };
}

impl_alt_svc_response!(http::Response<B>, http::HeaderValue);
impl_alt_svc_response!(rama_http::Response<B>, rama_http::HeaderValue);

/// Rewrite the `Alt-Svc` headers of one approved response.
///
/// Validated alternatives are preserved, filtered alternatives are removed,
/// and the special `clear` value passes through. The header is removed
/// entirely when no alternative survives validation.
pub async fn preserve_response_alt_svc<R: AltSvcResponse>(
    response: &mut R,
    store: &AltSvcStore,
    origin: &str,
) {
    let values = response.alt_svc_values();

    if values.is_empty() {
        return;
    }

    let rewritten = store.record(origin, &values).await;
    response.rewrite_alt_svc(rewritten);
}

/// Default lifetime of an alternative when no `ma` parameter is present
/// (RFC 7838 section 3).
const DEFAULT_MAX_AGE: Duration = Duration::from_hours(24);

/// Default port for an `h3` alternative.
const H3_DEFAULT_PORT: u16 = 443;

/// One alternative transport endpoint keyed in the mapping store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct EndpointKey {
    ip: IpAddr,
    port: u16,
}

/// Mapping store shared by the TCP and HTTP/3 proxy backends.
pub struct AltSvcStore {
    intercepted_udp_ports: Mutex<Vec<u16>>,
    entries: Mutex<HashMap<EndpointKey, OriginEntry>>,
    /// Resolved alternative hosts. The only retraction path is the
    /// `RESOLUTION_REFRESH` age limit: a hit older than that is resolved
    /// again, so a changed answer reaches the mappings within that window.
    resolutions: Mutex<HashMap<String, Resolution>>,
}

/// How long one resolved alternative host is reused before it is resolved
/// again.
const RESOLUTION_REFRESH: Duration = Duration::from_secs(60);

/// Upper bound on memoised hosts; a full table drops its stale entries first.
const RESOLUTION_CAPACITY: usize = 1024;

#[derive(Debug)]
struct Resolution {
    ips: Arc<[IpAddr]>,
    resolved_at: Instant,
}

#[derive(Debug)]
struct OriginEntry {
    /// Shared by every address of the alternatives one response advertised.
    origin: Arc<str>,
    /// The origin's port, parsed once when the entry is recorded.
    origin_port: Option<u16>,
    expiry: Instant,
}

/// One validated alternative with its recorded origin entry.
struct AltSvcMapping {
    endpoint: EndpointKey,
    entry: OriginEntry,
}

impl AltSvcStore {
    /// Build an empty store for the given intercepted UDP ports.
    #[must_use]
    pub fn new(intercepted_udp_ports: Vec<u16>) -> Self {
        Self {
            intercepted_udp_ports: Mutex::new(intercepted_udp_ports),
            entries: Mutex::new(HashMap::new()),
            resolutions: Mutex::new(HashMap::new()),
        }
    }

    /// Whether transparent UDP interception covers `port`.
    ///
    /// # Panics
    ///
    /// Panics when the ports lock is poisoned by a panicking task.
    #[must_use]
    pub fn is_intercepted(&self, port: u16) -> bool {
        self.intercepted_udp_ports
            .lock()
            .expect("alt-svc ports lock")
            .contains(&port)
    }

    /// Record the validated alternatives of one approved response.
    ///
    /// `values` are the raw `Alt-Svc` header values of the response. The
    /// special value `clear` removes the origin's recorded mappings and is
    /// passed through to the client. Every other alternative is validated
    /// against the intercepted UDP ports and the resolved alternative
    /// address, then stored with its expiry.
    ///
    /// Returns the header value to send to the client, or `None` when every
    /// alternative was filtered and the header must be removed.
    ///
    /// # Panics
    ///
    /// Panics when the entry lock is poisoned by a panicking task.
    pub async fn record(&self, origin: &str, values: &[&[u8]]) -> Option<Vec<u8>> {
        let mut preserved = Vec::new();
        let mut new_entries: Vec<AltSvcMapping> = Vec::new();
        let mut cleared = false;

        let shared_origin: Arc<str> = Arc::from(origin);
        let origin_parts = parse_authority(origin);
        let origin_host = origin_parts.as_ref().and_then(|p| p.host);
        let origin_port = origin_parts.map(|p| p.port);

        for value in values {
            for alternative in parse_alternatives(value) {
                match alternative {
                    Alternative::Clear => cleared = true,

                    Alternative::Service(service) => {
                        if self
                            .resolved_entry(
                                &shared_origin,
                                origin_host,
                                origin_port,
                                &service,
                                &mut new_entries,
                            )
                            .await
                        {
                            preserved.push(service.raw);
                        }
                    }
                }
            }
        }

        if cleared {
            self.clear_origin(origin);
            return Some(b"clear".to_vec());
        }

        if preserved.is_empty() {
            return None;
        }

        // The client replaces its cached alternatives on every response; drop
        // the origin's previous entries so stale alternatives die with the
        // response that stopped advertising them.
        {
            let mut entries = self.entries.lock().expect("alt-svc entries lock");
            entries.retain(|_, entry| &*entry.origin != origin);
            for mapping in new_entries {
                entries.insert(mapping.endpoint, mapping.entry);
            }
        }

        if preserved.len() == 1 {
            Some(preserved[0].to_vec())
        } else {
            Some(preserved.join(&b", "[..]))
        }
    }

    /// Resolve one validated alternative and append its transport entries to
    /// `mappings`.
    ///
    /// Returns `false` when the alternative is not intercepted or its host
    /// cannot be resolved, so the alternative is filtered.
    async fn resolved_entry(
        &self,
        origin: &Arc<str>,
        origin_host: Option<&str>,
        origin_port: Option<u16>,
        service: &ServiceAlternative<'_>,
        mappings: &mut Vec<AltSvcMapping>,
    ) -> bool {
        if !self.is_intercepted(service.port) {
            debug!(
                port = service.port,
                "filtering Alt-Svc alternative on an unintercepted port"
            );

            return false;
        }

        let Some(host) = service.host.or(origin_host).filter(|h| !h.is_empty()) else {
            debug!("filtering Alt-Svc alternative with an unresolvable host");
            return false;
        };

        let ips = self.resolve_cached(host).await;

        if ips.is_empty() {
            debug!(%host, "filtering Alt-Svc alternative that does not resolve");
            return false;
        }

        let expiry = Instant::now() + service.max_age;

        mappings.extend(ips.iter().map(|&ip| AltSvcMapping {
            endpoint: EndpointKey {
                ip,
                port: service.port,
            },
            entry: OriginEntry {
                origin: Arc::clone(origin),
                origin_port,
                expiry,
            },
        }));

        true
    }

    /// Resolve `host`, reusing an answer younger than `RESOLUTION_REFRESH`.
    ///
    /// Only non-empty answers are kept, so a failed lookup is retried by the
    /// next response.
    async fn resolve_cached(&self, host: &str) -> Arc<[IpAddr]> {
        if let Some(resolution) = self
            .resolutions
            .lock()
            .expect("alt-svc resolutions lock")
            .get(host)
            .filter(|resolution| resolution.resolved_at.elapsed() < RESOLUTION_REFRESH)
        {
            return Arc::clone(&resolution.ips);
        }

        let ips: Arc<[IpAddr]> = resolve_host(host).await.into();

        if !ips.is_empty() {
            let mut resolutions = self.resolutions.lock().expect("alt-svc resolutions lock");

            if resolutions.len() >= RESOLUTION_CAPACITY {
                resolutions
                    .retain(|_, resolution| resolution.resolved_at.elapsed() < RESOLUTION_REFRESH);
            }

            if resolutions.len() < RESOLUTION_CAPACITY {
                resolutions.insert(host.to_owned(), Resolution {
                    ips: Arc::clone(&ips),
                    resolved_at: Instant::now(),
                });
            }
        }

        ips
    }

    /// Resolve the recorded origin for one transport endpoint.
    ///
    /// Expired entries are dropped on access.
    ///
    /// # Panics
    ///
    /// Panics when the entry lock is poisoned by a panicking task.
    #[must_use]
    pub fn origin_for(&self, ip: IpAddr, port: u16) -> Option<Arc<str>> {
        self.with_entry(ip, port, |entry| Arc::clone(&entry.origin))
    }

    /// Resolve the origin port for one transport endpoint.
    #[must_use]
    pub fn origin_port_for(&self, ip: IpAddr, port: u16) -> Option<u16> {
        self.with_entry(ip, port, |entry| entry.origin_port)
            .flatten()
    }

    /// Read the live entry of one transport endpoint, dropping an expired one.
    fn with_entry<R>(
        &self,
        ip: IpAddr,
        port: u16,
        read: impl FnOnce(&OriginEntry) -> R,
    ) -> Option<R> {
        let key = EndpointKey { ip, port };
        let mut entries = self.entries.lock().expect("alt-svc entries lock");
        let value = match entries.get(&key) {
            Some(entry) if entry.expiry > Instant::now() => Some(read(entry)),
            Some(_) => {
                entries.remove(&key);
                None
            }
            None => None,
        };
        drop(entries);
        value
    }

    fn clear_origin(&self, origin: &str) {
        self.entries
            .lock()
            .expect("alt-svc entries lock")
            .retain(|_, entry| &*entry.origin != origin);
    }
}

/// One parsed element of an `Alt-Svc` header value.
enum Alternative<'a> {
    Clear,
    Service(ServiceAlternative<'a>),
}

struct ServiceAlternative<'a> {
    host: Option<&'a str>,
    port: u16,
    max_age: Duration,
    raw: &'a [u8],
}

/// Split one `Alt-Svc` header value into its alternatives and parameters.
fn parse_alternatives(value: &[u8]) -> Vec<Alternative<'_>> {
    value
        .split(|byte| *byte == b',')
        .filter_map(|part| {
            let part = part.trim_ascii();
            (!part.is_empty())
                .then(|| std::str::from_utf8(part).ok().and_then(parse_element))
                .flatten()
        })
        .collect()
}

fn parse_element(element: &str) -> Option<Alternative<'_>> {
    if element.eq_ignore_ascii_case("clear") {
        return Some(Alternative::Clear);
    }

    let mut segments = element.split(';');
    let service = segments.next()?;
    let (protocol, authority) = service.split_once('=')?;

    if !protocol.trim().eq_ignore_ascii_case("h3") {
        return None;
    }

    let authority = authority.trim().trim_matches('"');
    let mut max_age = DEFAULT_MAX_AGE;

    for parameter in segments {
        let parameter = parameter.trim();

        if let Some(value) = parameter.strip_prefix("ma=")
            && let Ok(seconds) = value.trim().parse::<u64>()
        {
            max_age = Duration::from_secs(seconds);
        }
    }

    let parsed = parse_authority(authority)?;

    Some(Alternative::Service(ServiceAlternative {
        host: parsed.host,
        port: parsed.port,
        max_age,
        raw: element.as_bytes(),
    }))
}

struct ParsedAuthority<'a> {
    host: Option<&'a str>,
    port: u16,
}

fn parse_authority(authority: &str) -> Option<ParsedAuthority<'_>> {
    if authority.is_empty() {
        return Some(ParsedAuthority {
            host: None,
            port: H3_DEFAULT_PORT,
        });
    }
    // The empty-host form `:port` means the origin host with an explicit
    // alternative port; a malformed port filters the alternative.
    if let Some(port) = authority.strip_prefix(':') {
        return Some(ParsedAuthority {
            host: None,
            port: port.parse().ok()?,
        });
    }
    // Bracketed IPv6 literals split at the closing bracket; everything else
    // splits at the last colon. A malformed port filters the alternative.
    let (host, port) = if let Some((host, suffix)) = authority
        .strip_prefix('[')
        .and_then(|rest| rest.split_once(']'))
    {
        (host, suffix.strip_prefix(':'))
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    let port = match port {
        Some(port) => port.parse().ok()?,
        None => H3_DEFAULT_PORT,
    };
    Some(ParsedAuthority {
        host: Some(host),
        port,
    })
}

async fn resolve_host(host: &str) -> Vec<IpAddr> {
    match tokio::net::lookup_host((host, H3_DEFAULT_PORT)).await {
        Ok(addresses) => addresses.map(|address| address.ip()).collect(),

        Err(error) => {
            debug!(host, error = %error, "cannot resolve Alt-Svc alternative host");
            Vec::new()
        }
    }
}
