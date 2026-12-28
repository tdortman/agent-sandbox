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

/// Canonicalize a hostname or IP literal for policy matching, borrowing when
/// `host` is already normalized.
#[must_use]
pub fn normalize_host_cow(host: &str) -> Cow<'_, str> {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');

    if let Ok(ip) = host.parse::<IpAddr>() {
        return Cow::Owned(canonicalize_ip(ip).to_string());
    }

    let trimmed = host.trim_end_matches('.');
    if trimmed.is_ascii() && !trimmed.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Borrowed(trimmed)
    } else {
        Cow::Owned(trimmed.to_lowercase())
    }
}

/// Canonicalize a hostname or IP literal for policy matching.
///
/// Trims surrounding whitespace and IPv6 brackets, lowercases, canonicalizes
/// IPv4-mapped IPv6 addresses to IPv4, and strips a trailing dot.
#[must_use]
pub fn normalize_host(host: &str) -> String {
    normalize_host_cow(host).into_owned()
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

/// Canonicalize a DNS name to lowercase ASCII without a terminal dot,
/// borrowing directly from `host` when it is already normalized lowercase
/// ASCII.
///
/// # Errors
///
/// Returns [`DnsNameError`] when the input is empty, invalid, or exceeds DNS
/// wire-format limits.
pub fn normalize_dns_name_cow(host: &str) -> Result<Cow<'_, str>, DnsNameError> {
    let trimmed = host.trim();

    if trimmed.is_empty() {
        return Err(DnsNameError::Empty);
    }

    let stripped = trimmed.trim_end_matches('.');
    if stripped.is_empty() {
        return Err(DnsNameError::Empty);
    }

    if stripped.len() <= 253
        && stripped
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        let mut valid_fast = true;
        let mut has_upper = false;
        for label in stripped.split('.') {
            if label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || label.as_bytes().get(2..4) == Some(b"--")
            {
                valid_fast = false;
                break;
            }
            if label.bytes().any(|b| b.is_ascii_uppercase()) {
                has_upper = true;
            }
        }
        if valid_fast {
            return if has_upper {
                Ok(Cow::Owned(stripped.to_ascii_lowercase()))
            } else {
                Ok(Cow::Borrowed(stripped))
            };
        }
    }

    let mut ascii = domain_to_ascii(trimmed).map_err(|_| DnsNameError::Invalid)?;
    let canonical_len = ascii.trim_end_matches('.').len();

    if canonical_len == 0 {
        return Err(DnsNameError::Empty);
    }

    if canonical_len > 253 {
        return Err(DnsNameError::TooLong);
    }

    for label in ascii[..canonical_len].split('.') {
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

    ascii.truncate(canonical_len);
    ascii.push('.');
    let name = Name::from_ascii(&ascii).map_err(|_| DnsNameError::Invalid)?;
    if ascii.contains('\\') {
        let mut normalized = name.to_ascii();
        normalized.truncate(normalized.trim_end_matches('.').len());
        normalized.make_ascii_lowercase();
        Ok(Cow::Owned(normalized))
    } else {
        ascii.pop();
        ascii.make_ascii_lowercase();
        Ok(Cow::Owned(ascii))
    }
}

/// Canonicalize a DNS name to lowercase ASCII without a terminal dot.
///
/// # Errors
///
/// Returns [`DnsNameError`] when the input is empty, invalid, or exceeds DNS
/// wire-format limits.
pub fn normalize_dns_name(host: &str) -> Result<String, DnsNameError> {
    normalize_dns_name_cow(host).map(Cow::into_owned)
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

        let mut rev = host.rsplit('.').filter(|label| !label.is_empty());
        let Some(tld) = rev.next() else {
            return Self {
                domain: host,
                subdomains: Vec::new(),
                port,
            };
        };
        let Some(sld) = rev.next() else {
            return Self {
                domain: host,
                subdomains: Vec::new(),
                port,
            };
        };

        let mut domain = String::with_capacity(sld.len() + 1 + tld.len());
        domain.push_str(sld);
        domain.push('.');
        domain.push_str(tld);

        Self {
            domain,
            subdomains: rev.map(str::to_owned).collect(),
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

    if let Ok(ip) = strip_ip_brackets(connect_host).parse::<IpAddr>() {
        let canon = canonicalize_ip(ip);

        if let Some(cached) = crate::dns_cache::lookup_dns_name_ip(canon, cache_path) {
            return HostResolution::new(cached.host, connect_host);
        }

        return HostResolution::new(canon.to_string(), connect_host);
    }

    let name = normalize_host(connect_host);
    HostResolution::new(name, connect_host)
}

fn strip_ip_brackets(value: &str) -> &str {
    if let Some(inner) = value.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        && inner.parse::<IpAddr>().is_ok()
    {
        return inner;
    }
    value
}

/// Whether `ip` matches a policy `pattern` without allocating a `String`.
#[must_use]
pub fn host_pattern_matches_ip(pattern: &str, ip: IpAddr) -> bool {
    let ip = canonicalize_ip(ip);
    let pat_trimmed = strip_ip_brackets(pattern.trim());

    if let Ok(ip_pat) = pat_trimmed.trim_end_matches('.').parse::<IpAddr>() {
        return canonicalize_ip(ip_pat) == ip;
    }

    let pat_canon = canonical_match_text_non_ip(pat_trimmed);
    let Some(host_buf) = agent_sandbox_sysutil::StackBuf::<45>::try_fmt(format_args!("{ip}"))
    else {
        return false;
    };
    let Ok(host_str) = host_buf.as_str() else {
        return false;
    };

    if let Some(bare) = pat_canon.strip_prefix("*.")
        && !host_pattern_has_glob(bare)
    {
        let suffix = &pat_canon[1..];
        return host_str == bare || host_str.ends_with(suffix);
    }

    if glob_matches(&pat_canon, host_str) {
        return true;
    }

    if let Some(matches) = ipv4_prefix_matches_ip(&pat_canon, ip) {
        return matches;
    }

    if let Some(matches) = ipv6_prefix_matches_ip(&pat_canon, ip) {
        return matches;
    }

    false
}

/// Normalize a non-IP hostname string: lowercase, trailing dots dropped.
fn canonical_match_text_non_ip(value: &str) -> Cow<'_, str> {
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
    let host_trimmed = strip_ip_brackets(host.trim());
    if let Ok(ip_host) = host_trimmed.parse::<IpAddr>() {
        return host_pattern_matches_ip(pattern, ip_host);
    }

    let pat_trimmed = strip_ip_brackets(pattern.trim());
    let host = canonical_match_text_non_ip(host_trimmed);
    if let Ok(ip_pat) = pat_trimmed.parse::<IpAddr>() {
        let mut buf = crate::StackBuf::<45>::new();
        if std::fmt::Write::write_fmt(&mut buf, format_args!("{}", canonicalize_ip(ip_pat))).is_ok()
            && let Ok(ip_str) = buf.as_str()
        {
            return host == ip_str;
        }
        return host == canonicalize_ip(ip_pat).to_string();
    }
    let pattern = canonical_match_text_non_ip(pat_trimmed);

    if let Some(bare) = pattern.strip_prefix("*.")
        && !host_pattern_has_glob(bare)
    {
        let suffix = &pattern[1..];
        return host == bare || host.ends_with(suffix);
    }

    glob_matches(&pattern, &host)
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

fn ipv4_prefix_matches_ip(pattern: &str, ip: IpAddr) -> Option<bool> {
    let Ipv4Prefix { octets, count } = parse_ipv4_prefix(pattern.strip_suffix(".*")?)?;
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => Some(v4.octets()[..count] == octets[..count]),
        IpAddr::V6(_) => None,
    }
}

/// Parsed IPv6 prefix hextets and count for wildcard matching.
struct Ipv6Prefix {
    hextets: [u16; 7],
    count: usize,
}

fn parse_ipv6_hextets(prefix: &str) -> Option<Ipv6Prefix> {
    let mut hextets = [0_u16; 7];
    let mut count = 0;
    for h in prefix.split(':') {
        if count >= hextets.len()
            || !(1..=4).contains(&h.len())
            || !h.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return None;
        }
        hextets[count] = u16::from_str_radix(h, 16).ok()?;
        count += 1;
    }
    (1..=7)
        .contains(&count)
        .then_some(Ipv6Prefix { hextets, count })
}

fn ipv6_prefix_matches_ip(pattern: &str, ip: IpAddr) -> Option<bool> {
    let Ipv6Prefix { hextets, count } = parse_ipv6_hextets(pattern.strip_suffix(":*")?)?;
    match canonicalize_ip(ip) {
        IpAddr::V6(v6) => Some(v6.segments()[..count] == hextets[..count]),
        IpAddr::V4(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_pattern_matches_ip_and_hostname_edge_cases() {
        let v4: IpAddr = "192.0.2.10".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.0.2.10".parse().unwrap();

        assert!(host_pattern_matches_ip("192.0.2.10", v4));
        assert!(host_pattern_matches_ip("[::ffff:192.0.2.10]", v4));
        assert!(host_pattern_matches_ip("192.0.2.10.", mapped));
        assert!(host_pattern_matches_ip("192.0.2.*", mapped));
        assert!(!host_pattern_matches_ip("198.51.100.*", v4));
        assert!(host_pattern_matches_ip("[2001:0db8::1]", v6));
        assert!(host_pattern_matches_ip("2001:db8:*", v6));
        assert!(!host_pattern_matches_ip("2001:db9:*", v6));

        assert!(host_pattern_matches("*.example.com.", "sub.EXAMPLE.com."));
        assert!(host_pattern_matches("*.example.com", "example.com"));
        assert!(!host_pattern_matches("*.example.com", "evil-example.com"));
        assert!(host_pattern_matches("192.0.2.*", "192.0.2.42"));
    }
}
