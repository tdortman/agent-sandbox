//! Hostname normalization and policy host resolution.

use std::{
    borrow::Cow,
    collections::HashMap,
    net::IpAddr,
    path::Path,
    sync::{Arc, LazyLock, Mutex},
};

use globset::{GlobBuilder, GlobMatcher};
use hickory_proto::rr::Name;
use idna::domain_to_ascii;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub(crate) fn build_glob(pattern: &str) -> Result<globset::Glob, globset::Error> {
    GlobBuilder::new(pattern)
        .backslash_escape(true)
        .literal_separator(true)
        .build()
}

/// Compile a policy glob, reusing earlier compilations of the same pattern.
///
/// Compilation is a pure function of the pattern and builds a regex, which
/// dominates evaluating a policy that re-reads its rules on every check.
pub(crate) fn compile_glob(pattern: &str) -> Result<Arc<GlobMatcher>, globset::Error> {
    static COMPILED: LazyLock<Mutex<HashMap<String, Arc<GlobMatcher>>>> =
        LazyLock::new(Mutex::default);
    // ponytail: clear at 4096 patterns; use LRU eviction if varied
    // patterns cause measurable churn.
    crate::internal::try_cached_or_insert(&COMPILED, 4096, pattern, || {
        Ok(Arc::new(build_glob(pattern)?.compile_matcher()))
    })
}

/// Match a policy glob as written, without resolving paths on the local host.
#[must_use]
pub fn glob_matches(pattern: &str, value: &str) -> bool {
    #[cfg(unix)]
    {
        let literal = pattern.strip_suffix('*').unwrap_or(pattern);
        if !literal.contains(['*', '?', '[', ']', '{', '}', '\\']) {
            return if literal.len() == pattern.len() {
                pattern == value
            } else {
                value
                    .strip_prefix(literal)
                    .is_some_and(|rest| !rest.contains('/'))
            };
        }
    }

    compile_glob(pattern).is_ok_and(|matcher| matcher.is_match(value))
}

use crate::dns_cache::lookup_dns_name;

/// Whether `host` (after trimming and optional IPv6 bracket stripping) parses
/// as an [`std::net::IpAddr`] literal.
#[must_use]
pub fn is_ip_literal(host: &str) -> bool {
    strip_ip_brackets(host.trim()).parse::<IpAddr>().is_ok()
}

/// Canonicalize an IP address so IPv4-mapped IPv6 (`::ffff:a.b.c.d`) compares
/// equal to its IPv4 counterpart.
#[must_use]
pub const fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Canonicalize a hostname or IP literal for policy matching.
///
/// Trims surrounding whitespace and IPv6 brackets, lowercases, canonicalizes
/// IPv4-mapped IPv6 addresses to IPv4, and strips a trailing dot.
#[must_use]
pub fn normalize_host(host: &str) -> String {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');

    if let Ok(ip) = host.parse::<IpAddr>() {
        return canonicalize_ip(ip).to_string();
    }

    host.trim_end_matches('.').to_lowercase()
}

/// Hostnames kept per destination as attribution hints or shown in a prompt.
pub const MAX_ALIASES: usize = 8;

/// Whether `name` is a normalized hostname that is safe to remember and show
/// to the user.
///
/// Accepts dot-separated labels of 1-63 lowercase ASCII letters, digits, `-`
/// and `_` (no leading or trailing `-`), 253 bytes at most, whose last label
/// is not all digits so the name cannot pass for an IPv4 literal.
///
/// A name from DNS is attacker-controlled; anything else (spaces, control
/// characters, `#`, `?`, `/`, `@`, `:`, escapes) could reshape the prompt
/// text or the URL fragment that carries attribution hints.
#[must_use]
pub fn is_displayable_hostname(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }

    let mut last_label_numeric = false;

    for label in name.split('.') {
        let well_formed = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'));

        if !well_formed {
            return false;
        }

        last_label_numeric = label.bytes().all(|byte| byte.is_ascii_digit());
    }

    !last_label_numeric
}

/// Reduce attribution hints to at most [`MAX_ALIASES`] distinct displayable
/// hostnames, keeping their order.
#[must_use]
pub fn sanitize_aliases(aliases: Vec<String>) -> Vec<String> {
    let mut kept: Vec<String> = Vec::new();

    for alias in aliases {
        if kept.len() == MAX_ALIASES {
            break;
        }

        if is_displayable_hostname(&alias) && !kept.contains(&alias) {
            kept.push(alias);
        }
    }

    kept
}

/// Error returned when a DNS name cannot be canonicalized safely.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum DnsNameError {
    /// The name is empty after trimming.
    #[error("DNS name is empty")]
    Empty,

    /// The name is not a valid IDNA name.
    #[error("DNS name is not a valid IDNA name")]
    Invalid,

    /// The name exceeds the 253-byte DNS wire limit.
    #[error("DNS name exceeds the 253-byte wire limit")]
    TooLong,

    /// A single label exceeds the 63-byte DNS wire limit.
    #[error("DNS label exceeds the 63-byte wire limit")]
    LabelTooLong,
}

/// Canonicalize a DNS name to lowercase ASCII without a terminal dot.
///
/// # Errors
///
/// Returns [`DnsNameError`] when the input is empty, invalid, or exceeds DNS
/// wire-format limits.
pub fn normalize_dns_name(host: &str) -> Result<String, DnsNameError> {
    let trimmed = host.trim();

    if trimmed.is_empty() {
        return Err(DnsNameError::Empty);
    }

    let ascii = domain_to_ascii(trimmed).map_err(|_| DnsNameError::Invalid)?;
    let canonical = ascii.trim_end_matches('.');

    if canonical.is_empty() {
        return Err(DnsNameError::Empty);
    }

    if canonical.len() > 253 {
        return Err(DnsNameError::TooLong);
    }

    for label in canonical.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(if label.is_empty() {
                DnsNameError::Invalid
            } else {
                DnsNameError::LabelTooLong
            });
        }

        if label.starts_with('-') || label.ends_with('-') {
            return Err(DnsNameError::Invalid);
        }
    }

    let name = Name::from_ascii(format!("{canonical}.")).map_err(|_| DnsNameError::Invalid)?;
    let mut ascii = name.to_ascii();
    ascii.truncate(ascii.trim_end_matches('.').len());
    ascii.make_ascii_lowercase();
    Ok(ascii)
}

/// Orderable key identifying a network rule by normalized host and port.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NetworkRuleKey {
    /// Normalized hostname or IP literal.
    pub host: String,

    /// Port number.
    pub port: u16,
}

impl NetworkRuleKey {
    /// Build a rule key, normalizing `host` for consistent matching.
    #[must_use]
    pub fn new(host: impl AsRef<str>, port: u16) -> Self {
        Self {
            host: normalize_host(host.as_ref()),
            port,
        }
    }
}

/// Sortable decomposition of a hostname into its registrable domain and
/// separate subdomain labels, used to order rules most-specific-first.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct NetworkSortKey {
    /// Registrable domain (last two non-empty labels), or the whole host when
    /// it is an IP literal or short name.
    pub domain: String,

    /// Subdomain labels from most to least specific (excluding the domain).
    pub subdomains: Vec<String>,

    /// Port number.
    pub port: u16,
}

impl NetworkSortKey {
    /// Split a normalized host into its domain and subdomain parts for a port.
    /// IP literals and single-label hosts keep the whole host as `domain`.
    #[must_use]
    pub fn new(host: &str, port: u16) -> Self {
        let host = normalize_host(host);

        if host.is_empty() || is_ip_literal(&host) {
            return Self {
                domain: host,
                subdomains: Vec::new(),
                port,
            };
        }

        let labels: Vec<&str> = host.split('.').filter(|label| !label.is_empty()).collect();

        if labels.len() < 2 {
            return Self {
                domain: host,
                subdomains: Vec::new(),
                port,
            };
        }

        Self {
            domain: format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]),
            subdomains: labels[..labels.len() - 2]
                .iter()
                .rev()
                .map(|label| (*label).to_string())
                .collect(),
            port,
        }
    }
}

/// Resolved policy host and original connect target for a network destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostResolution {
    /// Normalized hostname used for policy matching (DNS name or IP literal).
    pub policy_host: String,

    /// Original connect target (IP or hostname) used for transport connections.
    pub connect_host: String,
}

impl HostResolution {
    /// Build a resolution from a normalized policy host and the raw connect
    /// target.
    #[must_use]
    pub fn new(policy_host: impl Into<String>, connect_host: impl Into<String>) -> Self {
        Self {
            policy_host: policy_host.into(),
            connect_host: connect_host.into(),
        }
    }
}

/// Resolve a network destination into a policy host and original connect
/// target.
///
/// For IP literals, tries the DNS forwarder cache first, then falls back to the
/// raw IP.
#[must_use]
pub fn policy_host_for_connect(connect_host: &str, cache_path: Option<&Path>) -> HostResolution {
    let connect_host = connect_host.trim();

    if !is_ip_literal(connect_host) {
        let name = normalize_host(connect_host);
        return HostResolution::new(name, connect_host);
    }

    let policy_host = normalize_host(connect_host);

    if let Some(cached) = lookup_dns_name(&policy_host, cache_path) {
        return HostResolution::new(cached.host, connect_host);
    }

    HostResolution::new(policy_host, connect_host)
}

fn strip_ip_brackets(value: &str) -> &str {
    if let Some(inner) = value.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        && inner.parse::<IpAddr>().is_ok()
    {
        return inner;
    }
    value
}

/// Canonical matching form of a host or pattern: brackets stripped around an
/// IP literal, IP literals canonicalized, other text lowercased with its
/// trailing dots dropped. Borrows when the input is already canonical.
fn canonical_match_text(value: &str) -> Cow<'_, str> {
    let value = strip_ip_brackets(value.trim());

    if let Ok(ip) = value.parse::<IpAddr>() {
        return Cow::Owned(canonicalize_ip(ip).to_string());
    }

    let value = value.trim_end_matches('.');

    if value.is_ascii() && !value.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Borrowed(value)
    } else {
        Cow::Owned(value.to_lowercase())
    }
}

/// Whether `host` matches a policy `pattern` using globset syntax and
/// normalized IP-prefix aliases.
#[must_use]
pub fn host_pattern_matches(pattern: &str, host: &str) -> bool {
    let pattern = canonical_match_text(pattern);
    let host = canonical_match_text(host);

    if let Some(bare) = pattern.strip_prefix("*.")
        && !host_pattern_has_glob(bare)
    {
        let suffix = &pattern[1..];
        return host == bare || host.ends_with(suffix);
    }

    if glob_matches(&pattern, &host) {
        return true;
    }

    if let Some(matches) = ipv4_prefix_matches(&pattern, &host) {
        return matches;
    }

    if let Some(matches) = ipv6_prefix_matches(&pattern, &host) {
        return matches;
    }

    if let (Ok(ip_pat), Ok(ip_host)) = (pattern.parse::<IpAddr>(), host.parse::<IpAddr>()) {
        return canonicalize_ip(ip_pat) == canonicalize_ip(ip_host);
    }

    false
}

/// Whether `pattern` contains any glob metacharacters (`*`, `?`, `[`, `{`,
/// or `\`).
/// Used to decide when a pattern can be matched as a plain suffix or literal.
#[must_use]
pub(crate) fn host_pattern_has_glob(pattern: &str) -> bool {
    pattern.contains(['*', '?', '[', '{', '\\'])
}

/// Parsed IPv4 prefix octets and count for wildcard matching.
struct Ipv4Prefix {
    octets: [u8; 3],
    count: usize,
}

fn parse_ipv4_prefix(prefix: &str) -> Option<Ipv4Prefix> {
    let mut octets = [0_u8; 3];
    let mut count = 0;
    for part in prefix.split('.') {
        *octets.get_mut(count)? = part.parse().ok()?;
        count += 1;
    }
    (1..=3)
        .contains(&count)
        .then_some(Ipv4Prefix { octets, count })
}

fn ipv4_prefix_matches(pattern: &str, host: &str) -> Option<bool> {
    let Ipv4Prefix { octets, count } = parse_ipv4_prefix(pattern.strip_suffix(".*")?)?;
    match host.parse::<IpAddr>().ok().map(canonicalize_ip)? {
        IpAddr::V4(v4) => Some(v4.octets()[..count] == octets[..count]),
        IpAddr::V6(_) => None,
    }
}

fn parse_ipv6_hextets(prefix: &str) -> Option<Vec<u16>> {
    let hextets: Vec<&str> = prefix.split(':').collect();
    if !(1..=7).contains(&hextets.len()) {
        return None;
    }
    hextets
        .into_iter()
        .map(|h| {
            ((1..=4).contains(&h.len()) && h.bytes().all(|b| b.is_ascii_hexdigit()))
                .then(|| u16::from_str_radix(h, 16).ok())
                .flatten()
        })
        .collect()
}

fn ipv6_prefix_matches(pattern: &str, host: &str) -> Option<bool> {
    let prefix = parse_ipv6_hextets(pattern.strip_suffix(":*")?)?;
    Some(host.parse::<std::net::Ipv6Addr>().ok()?.segments()[..prefix.len()] == prefix[..])
}
