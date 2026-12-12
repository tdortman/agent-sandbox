//! Hostname normalization and policy host resolution.

use std::{
    collections::HashMap,
    net::IpAddr,
    path::Path,
    sync::{LazyLock, Mutex},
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
pub(crate) fn compile_glob(pattern: &str) -> Result<GlobMatcher, globset::Error> {
    static COMPILED: LazyLock<Mutex<HashMap<String, GlobMatcher>>> = LazyLock::new(Mutex::default);

    if let Ok(cache) = COMPILED.lock()
        && let Some(matcher) = cache.get(pattern)
    {
        return Ok(matcher.clone());
    }

    let matcher = build_glob(pattern)?.compile_matcher();

    if let Ok(mut cache) = COMPILED.lock() {
        // ponytail: clear at 4096 patterns; use LRU eviction if varied
        // patterns cause measurable churn.
        if cache.len() >= 4096 {
            cache.clear();
        }

        cache.insert(pattern.to_owned(), matcher.clone());
    }

    Ok(matcher)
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

use crate::dns_cache::lookup_dns_names;

/// Whether `host` (after trimming and optional IPv6 bracket stripping) parses
/// as an [`std::net::IpAddr`] literal.
#[must_use]
pub fn is_ip_literal(host: &str) -> bool {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    host.parse::<IpAddr>().is_ok()
}

/// Canonicalize a hostname or IP literal for policy matching.
///
/// Trims surrounding whitespace and IPv6 brackets, lowercases, and strips a
/// single trailing dot.
#[must_use]
pub fn normalize_host(host: &str) -> String {
    let host = host.trim();

    // Strip surrounding brackets from IPv6 literals for policy matching.
    let host = host.trim_start_matches('[').trim_end_matches(']');

    host.to_lowercase().trim_end_matches('.').to_string()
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
    Ok(name.to_ascii().trim_end_matches('.').to_ascii_lowercase())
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

    if let Some(cached) = lookup_dns_names(&policy_host, cache_path)
        .into_iter()
        .next()
    {
        return HostResolution::new(cached.host, connect_host);
    }

    HostResolution::new(policy_host, connect_host)
}

/// Whether `host` matches a policy `pattern` using globset syntax and
/// normalized IP-prefix aliases.
#[must_use]
pub fn host_pattern_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.to_lowercase();
    let host = host.to_lowercase();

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

    if let (Ok(ip_pat), Ok(ip_host)) = (
        pattern.parse::<std::net::IpAddr>(),
        host.parse::<std::net::IpAddr>(),
    ) {
        return ip_pat == ip_host;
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
    let mut count = 0_usize;

    for part in prefix.split('.') {
        if count == octets.len() {
            return None;
        }

        octets[count] = part.parse().ok()?;
        count += 1;
    }

    if (1..=3).contains(&count) {
        Some(Ipv4Prefix { octets, count })
    } else {
        None
    }
}

fn ipv4_prefix_matches(pattern: &str, host: &str) -> Option<bool> {
    let prefix = pattern.strip_suffix(".*")?;

    let Ipv4Prefix {
        octets: prefix_octets,
        count: prefix_len,
    } = parse_ipv4_prefix(prefix)?;

    let host_octets = host.parse::<std::net::Ipv4Addr>().ok()?.octets();
    Some(host_octets[..prefix_len] == prefix_octets[..prefix_len])
}

fn parse_ipv6_hextets(prefix: &str) -> Option<Vec<u16>> {
    let hextets: Vec<&str> = prefix.split(':').collect();

    if hextets.is_empty() || hextets.len() > 7 {
        return None;
    }

    let mut result = Vec::with_capacity(hextets.len());

    for h in &hextets {
        if h.is_empty() || h.len() > 4 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }

        result.push(u16::from_str_radix(h, 16).ok()?);
    }

    Some(result)
}

fn ipv6_prefix_matches(pattern: &str, host: &str) -> Option<bool> {
    let prefix = pattern.strip_suffix(":*")?;
    let prefix_hextets = parse_ipv6_hextets(prefix)?;
    let host_addr = host.parse::<std::net::Ipv6Addr>().ok()?;
    let host_segments = host_addr.segments();
    Some(host_segments[..prefix_hextets.len()] == prefix_hextets[..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_cache::DnsCache;

    #[test]
    fn simple_globs_preserve_existing_semantics() {
        for pattern in [
            "",
            "literal",
            "literal*",
            "*",
            "**",
            "a/*",
            "a/**",
            "a/?",
            "a/[xy]",
            "a/{x,y}",
            "[",
            "]",
            "broken}",
            "literal\\*",
            "http://bench.test/*",
            "é*",
            "a\n*",
        ] {
            for value in [
                "",
                "literal",
                "literalX",
                "literal*",
                "a/",
                "a/x",
                "a/x/y",
                "a//",
                "a/.",
                "a/..",
                "[",
                "]",
                "broken}",
                "http://bench.test/small",
                "http://bench.test/a/b",
                "é",
                "é/",
                "éx",
                "a\nx",
            ] {
                let expected =
                    build_glob(pattern).is_ok_and(|glob| glob.compile_matcher().is_match(value));

                assert_eq!(
                    glob_matches(pattern, value),
                    expected,
                    "{pattern:?}: {value:?}"
                );
            }
        }
    }

    #[test]
    fn policy_host_uses_dns_cache() {
        let dir = tempfile::tempdir().expect("create temp dir for hosts policy test");
        let path = dir.path().join("dns-cache.json");
        let mut cache = DnsCache::new(Some(&path), 300);
        cache.remember("104.18.32.47", "example.com", 300);
        let result = policy_host_for_connect("104.18.32.47", Some(&path));
        assert_eq!(result.policy_host, "example.com");
        assert_eq!(result.connect_host, "104.18.32.47");
    }

    #[test]
    fn host_pattern_matches_general_globs() {
        assert!(host_pattern_matches(
            "api.*.example.com",
            "API.V1.EXAMPLE.COM"
        ));

        assert!(!host_pattern_matches(
            "api.*.example.com",
            "api.example.com"
        ));

        assert!(!host_pattern_matches(
            "api.*.example.com",
            "api.v1.example.net"
        ));
    }

    #[test]
    fn host_pattern_matches_full_globset_syntax() {
        assert!(host_pattern_matches(
            "{api,cdn}.example.com",
            "cdn.example.com"
        ));

        assert!(!host_pattern_matches(
            "{api,cdn}.example.com",
            "www.example.com"
        ));

        assert!(host_pattern_matches(
            "[a-c]pi.example.com",
            "api.example.com"
        ));

        assert!(!host_pattern_matches(
            "[a-c]pi.example.com",
            "dpi.example.com"
        ));

        assert!(host_pattern_matches(
            r"api\*.example.com",
            "api*.example.com"
        ));

        assert!(!host_pattern_matches(
            r"api\*.example.com",
            "api1.example.com"
        ));
    }

    #[test]
    fn host_pattern_matches_preserves_existing_wildcards() {
        assert!(host_pattern_matches("*.example.com", "example.com"));
        assert!(host_pattern_matches("*.example.com", "api.example.com"));
        assert!(host_pattern_matches("34.230.*", "34.230.40.69"));
        assert!(!host_pattern_matches("34.230.*", "34.231.40.69"));
    }

    #[test]
    fn policy_host_falls_back_to_ip_when_cache_miss() {
        let dir = tempfile::tempdir().expect("create temp dir for hosts policy test");
        let path = dir.path().join("dns-cache.json");
        let result = policy_host_for_connect("10.0.0.9", Some(&path));
        assert_eq!(result.policy_host, "10.0.0.9");
    }

    #[test]
    fn cache_miss_returns_raw_ip_not_ptr() {
        // Even for an IP that would produce a PTR like "lb-*.github.com",
        // the policy host must be the raw IP literal on cache miss.
        let dir = tempfile::tempdir().expect("create temp dir for hosts policy test");

        let path = dir.path().join("dns-cache.json");
        let result = policy_host_for_connect("93.184.216.34", Some(&path));
        assert_eq!(result.policy_host, "93.184.216.34");
        assert_eq!(result.connect_host, "93.184.216.34");
    }

    #[test]
    fn policy_host_for_ipv6_literal_cache_miss() {
        let dir = tempfile::tempdir().expect("create temp dir for hosts policy test");
        let path = dir.path().join("dns-cache.json");
        let result = policy_host_for_connect("::1", Some(&path));
        assert_eq!(result.policy_host, "::1");
        assert_eq!(result.connect_host, "::1");
    }

    #[test]
    fn policy_host_for_ipv6_literal_cache_hit() {
        let dir = tempfile::tempdir().expect("create temp dir for hosts policy test");
        let path = dir.path().join("dns-cache.json");
        let mut cache = DnsCache::new(Some(&path), 300);
        cache.remember("2001:db8::1", "ipv6.example.com", 300);
        let result = policy_host_for_connect("2001:db8::1", Some(&path));
        assert_eq!(result.policy_host, "ipv6.example.com");
        assert_eq!(result.connect_host, "2001:db8::1");
    }

    #[test]
    fn policy_host_for_bracketed_ipv6_literal_uses_normalized_cache_key() {
        let dir = tempfile::tempdir().expect("create temp dir for hosts policy test");
        let path = dir.path().join("dns-cache.json");
        let mut cache = DnsCache::new(Some(&path), 300);
        cache.remember("2001:db8::1", "ipv6.example.com", 300);
        let result = policy_host_for_connect("[2001:db8::1]", Some(&path));
        assert_eq!(result.policy_host, "ipv6.example.com");
        assert_eq!(result.connect_host, "[2001:db8::1]");
    }

    #[test]
    fn normalize_host_strips_ipv6_brackets() {
        assert_eq!(normalize_host("[::1]"), "::1");
        assert_eq!(normalize_host("[2001:db8::1]"), "2001:db8::1");
        assert_eq!(normalize_host("::1"), "::1");
    }

    #[test]
    fn is_ip_literal_accepts_ipv6() {
        assert!(is_ip_literal("::1"));
        assert!(is_ip_literal("[::1]"));
        assert!(!is_ip_literal("example.com"));
    }
}

#[cfg(test)]
mod displayable_hostname_tests {
    use super::{MAX_ALIASES, is_displayable_hostname, sanitize_aliases};

    #[test]
    fn accepts_ordinary_and_service_names() {
        for name in [
            "example.com",
            "a-b.example.co.uk",
            "xn--bcher-kva.example",
            "_dmarc.example.com",
            "localhost",
            "a1.b2.c3",
        ] {
            assert!(is_displayable_hostname(name), "{name}");
        }
    }

    #[test]
    fn rejects_names_that_could_reshape_a_prompt() {
        let long_label = format!("{}.example", "a".repeat(64));
        let long_name = format!("{}.example", vec!["a".repeat(60); 5].join("."));

        for name in [
            "",
            "Example.com",
            "bad host.example",
            "good.example?.evil.example",
            "good.example#frag",
            "good.example/path",
            "user@good.example",
            "good.example:443",
            "a\\.b.example",
            "a\\032b.example",
            "line\nbreak.example",
            "tab\t.example",
            "nul\0.example",
            "ünï.example",
            "a,b.example",
            "a(b).example",
            "-lead.example",
            "trail-.example",
            "empty..label.example",
            ".leading.dot",
            "trailing.dot.",
            long_label.as_str(),
            long_name.as_str(),
        ] {
            assert!(!is_displayable_hostname(name), "{name:?}");
        }
    }

    #[test]
    fn rejects_names_that_pass_for_ip_literals() {
        for name in [
            "10.0.0.5",
            "127.0.0.1",
            "1.2.3.04",
            "::1",
            "2001:db8::1",
            "123",
        ] {
            assert!(!is_displayable_hostname(name), "{name}");
        }

        assert!(is_displayable_hostname("1.2.3.4.example"));
    }

    #[test]
    fn sanitize_aliases_filters_dedups_and_bounds() {
        let mut input = vec![
            "ok.example".to_string(),
            "bad name".to_string(),
            "ok.example".to_string(),
            "10.0.0.1".to_string(),
        ];

        input.extend((0..40).map(|index| format!("n{index}.example")));
        let kept = sanitize_aliases(input);

        assert_eq!(kept.len(), MAX_ALIASES);
        assert_eq!(kept[0], "ok.example");
        assert_eq!(kept[1], "n0.example");
    }
}
