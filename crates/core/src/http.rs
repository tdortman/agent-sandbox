//! Typed HTTP request and rule normalization shared by policy, RPC, and
//! proxies.

use std::{
    borrow::Cow,
    collections::HashMap,
    fmt,
    net::IpAddr,
    num::NonZeroU16,
    sync::{Arc, LazyLock, Mutex},
};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;
use url::Url;

use crate::hosts::{build_glob, normalize_dns_name_cow};

const MAX_METHOD_BYTES: usize = 64;

#[derive(Debug, Clone)]
enum HttpMethodRepr {
    Get,
    Head,
    Post,
    Put,
    Delete,
    Connect,
    Options,
    Trace,
    Patch,
    Other(Arc<str>),
}

impl HttpMethodRepr {
    fn as_str(&self) -> &str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
            Self::Connect => "CONNECT",
            Self::Options => "OPTIONS",
            Self::Trace => "TRACE",
            Self::Patch => "PATCH",
            Self::Other(s) => s,
        }
    }
}

/// A validated HTTP method token.
#[derive(Debug, Clone)]
pub struct HttpMethod(HttpMethodRepr);

impl HttpMethod {
    /// Parse an HTTP method without trimming or case folding it.
    ///
    /// # Errors
    ///
    /// Returns [`HttpParseError::InvalidMethod`] when `value` is empty, too
    /// long, or contains a byte outside the HTTP method token grammar.
    pub fn parse(value: &str) -> Result<Self, HttpParseError> {
        let repr = match value {
            "GET" => HttpMethodRepr::Get,
            "HEAD" => HttpMethodRepr::Head,
            "POST" => HttpMethodRepr::Post,
            "PUT" => HttpMethodRepr::Put,
            "DELETE" => HttpMethodRepr::Delete,
            "CONNECT" => HttpMethodRepr::Connect,
            "OPTIONS" => HttpMethodRepr::Options,
            "TRACE" => HttpMethodRepr::Trace,
            "PATCH" => HttpMethodRepr::Patch,
            _ => {
                if value.is_empty()
                    || value.len() > MAX_METHOD_BYTES
                    || !value.bytes().all(is_method_byte)
                {
                    return Err(HttpParseError::InvalidMethod);
                }
                HttpMethodRepr::Other(Arc::from(value))
            }
        };

        Ok(Self(repr))
    }

    /// Return the canonical method token.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl PartialEq for HttpMethod {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for HttpMethod {}

impl PartialOrd for HttpMethod {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for HttpMethod {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl std::hash::Hash for HttpMethod {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

impl std::str::FromStr for HttpMethod {
    type Err = HttpParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

impl_str_serde!(HttpMethod, ser = HttpMethod::as_str, de = HttpMethod::parse);

/// Exact, any-of, or all-method matching.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HttpMethodMatcher {
    /// Matches exactly the given method.
    Exact(HttpMethod),

    /// Matches any of the given methods.
    AnyOf(Vec<HttpMethod>),

    /// Matches every method.
    All,
}

impl HttpMethodMatcher {
    /// Construct the matcher represented by a canonical `methods` array.
    ///
    /// An empty array means all methods. One method is represented as
    /// [`Self::Exact`]; multiple methods are represented as [`Self::AnyOf`].
    ///
    /// # Errors
    ///
    /// Returns [`HttpParseError::InvalidMethod`] when any element is invalid.
    pub fn from_methods(methods: &[String]) -> Result<Self, HttpParseError> {
        match methods {
            [] => Ok(Self::All),
            [single] => Ok(Self::Exact(HttpMethod::parse(single)?)),
            _ => {
                let parsed = methods
                    .iter()
                    .map(|method| HttpMethod::parse(method))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(Self::from_http_methods(parsed))
            }
        }
    }

    fn from_http_methods(mut methods: Vec<HttpMethod>) -> Self {
        methods.sort();
        methods.dedup();

        match <[HttpMethod; 1]>::try_from(methods) {
            Ok([method]) => Self::Exact(method),
            Err(methods) if methods.is_empty() => Self::All,
            Err(methods) => Self::AnyOf(methods),
        }
    }

    /// Return whether this matcher accepts `request`.
    #[must_use]
    pub fn matches(&self, request: &HttpMethod) -> bool {
        match self {
            Self::Exact(method) => method == request,
            Self::AnyOf(methods) => methods.iter().any(|method| method == request),
            Self::All => true,
        }
    }

    /// Return whether this matcher covers every method covered by `other`.
    #[must_use]
    pub fn covers(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::All, _) => true,
            (_, Self::All) => false,
            (Self::Exact(left), Self::Exact(right)) => left == right,

            (Self::Exact(left), Self::AnyOf(right)) => {
                !right.is_empty() && right.iter().all(|method| method == left)
            }

            (Self::AnyOf(left), Self::Exact(right)) => left.iter().any(|method| method == right),

            (Self::AnyOf(left), Self::AnyOf(right)) => {
                !right.is_empty() && right.iter().all(|method| left.contains(method))
            }
        }
    }

    /// Return the union of the methods covered by two matchers.
    #[must_use]
    pub fn union(&self, other: &Self) -> Self {
        if matches!(self, Self::All) || matches!(other, Self::All) {
            return Self::All;
        }

        Self::from_http_methods([self.methods(), other.methods()].concat())
    }

    /// Return the canonical method list. An empty list represents all methods.
    #[must_use]
    pub const fn methods(&self) -> &[HttpMethod] {
        match self {
            Self::Exact(method) => std::slice::from_ref(method),
            Self::AnyOf(methods) => methods.as_slice(),
            Self::All => &[],
        }
    }
}

impl Serialize for HttpMethodMatcher {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Exact(method) => serializer.serialize_str(method.as_str()),
            Self::AnyOf(methods) => methods.serialize(serializer),
            Self::All => serializer.serialize_none(),
        }
    }
}

impl<'de> Deserialize<'de> for HttpMethodMatcher {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Wire {
            Exact(HttpMethod),
            AnyOf(Vec<HttpMethod>),
        }

        match Option::<Wire>::deserialize(deserializer)? {
            None => Ok(Self::All),
            Some(Wire::Exact(method)) => Ok(Self::Exact(method)),
            Some(Wire::AnyOf(methods)) => Ok(Self::from_http_methods(methods)),
        }
    }
}

/// HTTP scheme accepted by the transparent proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HttpScheme {
    /// Plaintext `http`.
    Http,

    /// Transport-layer-secured `https`.
    Https,
}

impl HttpScheme {
    /// Parse an HTTP scheme, ignoring ASCII case.
    /// # Errors
    ///
    /// Returns [`HttpParseError::UnsupportedScheme`] when `value` is not
    /// `http` or `https`, ignoring ASCII case.
    pub const fn parse(value: &str) -> Result<Self, HttpParseError> {
        if value.eq_ignore_ascii_case("http") {
            Ok(Self::Http)
        } else if value.eq_ignore_ascii_case("https") {
            Ok(Self::Https)
        } else {
            Err(HttpParseError::UnsupportedScheme)
        }
    }

    /// Return the canonical scheme name (`"http"` or `"https"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    /// Return the default port for this scheme (80 for HTTP, 443 for HTTPS).
    #[must_use]
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

impl_str_serde!(
    HttpScheme,
    ser = |s: &HttpScheme| s.as_str(),
    de = HttpScheme::parse
);

/// Canonical HTTP host, preserving whether the authority is an IP literal or
/// DNS name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HttpHost {
    /// An IPv4/IPv6 literal authority.
    Ip(IpAddr),

    /// A normalized DNS hostname authority.
    Dns(Arc<str>),
}

impl HttpHost {
    /// Parse and trim a hostname, classifying it as an IP literal or a
    /// normalized DNS name.
    /// # Errors
    ///
    /// Returns [`HttpParseError::InvalidAuthority`] when `host` is empty or
    /// cannot be normalized as an IP address or DNS name.
    pub fn parse(host: &str) -> Result<Self, HttpParseError> {
        let host = host.trim();

        if host.is_empty() {
            return Err(HttpParseError::InvalidAuthority);
        }

        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(Self::Ip(ip));
        }

        let normalized =
            normalize_dns_name_cow(host).map_err(|_| HttpParseError::InvalidAuthority)?;
        Ok(Self::Dns(Arc::from(normalized.as_ref())))
    }

    /// Return whether this host is an IPv6 literal.
    #[must_use]
    pub const fn is_ipv6(&self) -> bool {
        matches!(self, Self::Ip(IpAddr::V6(_)))
    }
}

impl fmt::Display for HttpHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => ip.fmt(f),
            Self::Dns(name) => f.write_str(name),
        }
    }
}

/// Canonical authority host and nonzero effective port.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HttpAuthority {
    host: HttpHost,
    port: NonZeroU16,
}

impl HttpAuthority {
    /// Parse and canonicalize an authority into its host and effective port.
    /// # Errors
    ///
    /// Returns [`HttpParseError::InvalidAuthority`] for malformed authorities,
    /// [`HttpParseError::CredentialsNotAllowed`] for embedded credentials, or
    /// [`HttpParseError::InvalidPort`] for a zero or unavailable port.
    pub fn parse(scheme: HttpScheme, authority: &str) -> Result<Self, HttpParseError> {
        if authority.is_empty()
            || authority.contains(['/', '?', '#', '@'])
            || authority.bytes().any(|b| b.is_ascii_control())
            || authority.chars().any(char::is_whitespace)
        {
            return Err(HttpParseError::InvalidAuthority);
        }

        // Fast RFC 3986 path avoiding `url::Url::parse` heap allocations for
        // IPv4 dotted-quad, bracketed IPv6, and plain ASCII DNS names.
        if let Some(rest) = authority.strip_prefix('[') {
            if let Some(close) = rest.find(']') {
                let ip_str = &rest[..close];
                let after = &rest[close + 1..];
                let port = if after.is_empty() {
                    NonZeroU16::new(scheme.default_port()).ok_or(HttpParseError::InvalidPort)?
                } else if let Some(port_str) = after.strip_prefix(':') {
                    parse_port_str(port_str)?
                } else {
                    return Err(HttpParseError::InvalidAuthority);
                };
                if let Ok(v6) = ip_str.parse::<std::net::Ipv6Addr>() {
                    return Ok(Self {
                        host: HttpHost::Ip(IpAddr::V6(v6)),
                        port,
                    });
                }
            }
        } else {
            let (host_raw, port_raw) = match authority.split_once(':') {
                Some((h, p)) if !p.contains(':') => (h, Some(p)),
                None => (authority, None),
                Some(_) => (authority, None),
            };
            let is_single_colon = !host_raw.contains(':');
            if is_single_colon && !host_raw.is_empty() {
                let port = match port_raw {
                    Some(p) => parse_port_str(p)?,
                    None => {
                        NonZeroU16::new(scheme.default_port()).ok_or(HttpParseError::InvalidPort)?
                    }
                };
                if let Ok(v4) = host_raw.parse::<std::net::Ipv4Addr>() {
                    return Ok(Self {
                        host: HttpHost::Ip(IpAddr::V4(v4)),
                        port,
                    });
                }
                // Only take the DNS fast path when the final non-empty label
                // starts with an ASCII letter (rules out WHATWG numeric IPv4
                // shorthands like `127.1` or `0x7f000001`).
                let trimmed_host = host_raw.trim_end_matches('.');
                let last_label = trimmed_host.rsplit('.').next().unwrap_or(trimmed_host);
                if last_label
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphabetic)
                    && host_raw
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
                    && let Ok(normalized) = normalize_dns_name_cow(host_raw)
                {
                    return Ok(Self {
                        host: HttpHost::Dns(Arc::from(normalized.as_ref())),
                        port,
                    });
                }
            }
        }

        let candidate_buf = agent_sandbox_sysutil::StackBuf::<280>::try_fmt(format_args!(
            "{}://{authority}/",
            scheme.as_str()
        ));
        let owned_candidate;
        let candidate = if let Some(buf) = &candidate_buf {
            buf.as_str().map_err(|_| HttpParseError::InvalidAuthority)?
        } else {
            owned_candidate = format!("{}://{authority}/", scheme.as_str());
            owned_candidate.as_str()
        };
        let parsed = Url::parse(candidate).map_err(|_| HttpParseError::InvalidAuthority)?;

        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(HttpParseError::CredentialsNotAllowed);
        }

        let host = parsed.host_str().ok_or(HttpParseError::InvalidAuthority)?;

        let host = host
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
            .unwrap_or(host);

        let port = parsed
            .port_or_known_default()
            .ok_or(HttpParseError::InvalidAuthority)?;

        if port == 0 || parsed.port() == Some(0) {
            return Err(HttpParseError::InvalidPort);
        }

        Ok(Self {
            host: HttpHost::parse(host)?,
            port: NonZeroU16::new(port).ok_or(HttpParseError::InvalidPort)?,
        })
    }

    /// Return the canonical host component.
    #[must_use]
    pub const fn host(&self) -> &HttpHost {
        &self.host
    }

    /// Return the effective (non-`None`) port.
    #[must_use]
    pub const fn port(&self) -> NonZeroU16 {
        self.port
    }

    /// Return the effective port as a plain `u16`.
    #[must_use]
    pub const fn port_number(&self) -> u16 {
        self.port.get()
    }

    /// Return whether the port is the scheme's default port.
    #[must_use]
    pub const fn is_default_port(&self, scheme: HttpScheme) -> bool {
        self.port.get() == scheme.default_port()
    }

    fn write(&self, scheme: HttpScheme, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.is_ipv6() {
            write!(f, "[{}]", self.host)?;
        } else {
            write!(f, "{}", self.host)?;
        }

        if !self.is_default_port(scheme) {
            write!(f, ":{}", self.port)?;
        }

        Ok(())
    }
}

#[derive(Debug, Clone)]
enum NormalizedPathRepr {
    Root,
    Owned(Arc<str>),
}

/// Canonical HTTP path used for policy matching.
#[derive(Debug, Clone)]
pub struct NormalizedHttpPath(NormalizedPathRepr);

impl NormalizedHttpPath {
    /// Return the root path `"/"` without allocating.
    #[must_use]
    pub const fn root() -> Self {
        Self(NormalizedPathRepr::Root)
    }

    /// Construct from an already normalized path string.
    #[must_use]
    pub fn from_normalized_cow(normalized: &str) -> Self {
        if normalized == "/" {
            Self::root()
        } else {
            Self(NormalizedPathRepr::Owned(Arc::from(normalized)))
        }
    }

    /// Parse and normalize an absolute HTTP path, borrowing from `raw` when no
    /// normalization or percent-decoding is needed.
    ///
    /// # Errors
    ///
    /// Returns [`HttpParseError::InvalidPath`] when `raw` is not an absolute
    /// path, or [`HttpParseError::QueryOrFragmentNotAllowed`] when it contains
    /// a query or fragment.
    pub fn parse_cow(raw: &str) -> Result<Cow<'_, str>, HttpParseError> {
        if raw.is_empty() {
            return Ok(Cow::Borrowed("/"));
        }

        if !raw.starts_with('/') {
            return Err(HttpParseError::InvalidPath);
        }

        if raw.contains(['?', '#']) {
            return Err(HttpParseError::QueryOrFragmentNotAllowed);
        }

        let decoded = decode_path(raw)?;
        if decoded == "/"
            || (decoded.starts_with('/')
                && !decoded.ends_with('/')
                && decoded
                    .split('/')
                    .skip(1)
                    .all(|segment| segment != "." && segment != ".."))
        {
            return Ok(decoded);
        }

        let mut segments = Vec::new();

        for segment in decoded.split('/').skip(1) {
            match segment {
                "." => {}

                ".." => {
                    let _ = segments.pop();
                }

                value => segments.push(value),
            }
        }

        let mut normalized = String::with_capacity(decoded.len());
        for segment in segments {
            normalized.push('/');
            normalized.push_str(segment);
        }

        if normalized.is_empty() {
            normalized.push('/');
        }

        while normalized.len() > 1 && normalized.ends_with('/') {
            normalized.pop();
        }

        Ok(Cow::Owned(normalized))
    }

    /// Parse and normalize an absolute HTTP path, decoding percent escapes and
    /// collapsing `.` and `..` segments.
    /// # Errors
    ///
    /// Returns [`HttpParseError::InvalidPath`] when `raw` is not an absolute
    /// path, or [`HttpParseError::QueryOrFragmentNotAllowed`] when it contains
    /// a query or fragment.
    pub fn parse(raw: &str) -> Result<Self, HttpParseError> {
        Ok(Self::from_normalized_cow(&Self::parse_cow(raw)?))
    }

    /// Return the normalized path string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match &self.0 {
            NormalizedPathRepr::Root => "/",
            NormalizedPathRepr::Owned(path) => path,
        }
    }

    /// Return whether this path matches `request` as a directory prefix.
    #[must_use]
    pub fn matches_prefix(&self, request: &Self) -> bool {
        if self.as_str() == "/" || self == request {
            return true;
        }

        request
            .as_str()
            .strip_prefix(self.as_str())
            .is_some_and(|rest| rest.starts_with('/'))
    }

    /// Return whether this path is a prefix that covers `request`.
    #[must_use]
    pub fn covers(&self, request: &Self) -> bool {
        self.matches_prefix(request)
    }
}

impl PartialEq for NormalizedHttpPath {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for NormalizedHttpPath {}

impl PartialOrd for NormalizedHttpPath {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for NormalizedHttpPath {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl std::hash::Hash for NormalizedHttpPath {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

impl fmt::Display for NormalizedHttpPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// URL target, including the reserved `OPTIONS *` form.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HttpTarget {
    /// A normalized request path.
    Path(NormalizedHttpPath),

    /// The reserved `OPTIONS *` asterisk target.
    Asterisk,
}

#[derive(Debug, Clone)]
struct CompiledHttpPattern {
    raw: Arc<str>,
    matcher: Arc<globset::GlobMatcher>,
}

impl PartialEq for CompiledHttpPattern {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl Eq for CompiledHttpPattern {}

impl PartialOrd for CompiledHttpPattern {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for CompiledHttpPattern {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.raw.cmp(&other.raw)
    }
}

impl std::hash::Hash for CompiledHttpPattern {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.raw.hash(state);
    }
}

/// Canonical scheme, authority, and path used by HTTP policy.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HttpUrl {
    /// The URL scheme.
    pub scheme: HttpScheme,

    /// The canonical authority (host and effective port).
    pub authority: HttpAuthority,

    /// The request target: a normalized path or the `OPTIONS *` asterisk.
    pub target: HttpTarget,

    pattern: Option<CompiledHttpPattern>,
}

impl HttpUrl {
    /// Parse a canonical absolute HTTP URL without a query or fragment.
    /// # Errors
    ///
    /// Returns [`HttpParseError::InvalidUrl`] when `raw` is malformed, or
    /// [`HttpParseError::QueryOrFragmentNotAllowed`] when it has a query or
    /// fragment.
    pub fn parse(raw: &str) -> Result<Self, HttpParseError> {
        Self::parse_absolute_parts(raw, false)
    }

    /// Parse a persisted HTTP rule URL, allowing glob metacharacters.
    ///
    /// Glob characters are replaced by valid literal characters while the
    /// strict URL parser validates the scheme, authority, and path. The
    /// resulting URL retains its canonical glob pattern for display and
    /// matching.
    ///
    /// # Errors
    ///
    /// Returns an [`HttpParseError`] when the URL or glob pattern is invalid.
    pub fn parse_pattern(raw: &str) -> Result<Self, HttpParseError> {
        if raw.ends_with(" *") {
            return Self::parse(raw);
        }

        let SanitizedPattern { sanitized, tokens } = replace_pattern_metacharacters(raw);
        let mut url = Self::parse(&sanitized)?;

        if tokens.is_empty() {
            return Ok(url);
        }

        let mut pattern = url.to_string();
        let mut utf8_buf = [0_u8; 4];

        for PatternToken {
            token,
            metacharacter,
        } in tokens
        {
            let Some(pos) = pattern.find(&token) else {
                return Err(HttpParseError::InvalidUrl);
            };
            if pattern[pos + token.len()..].contains(&token) {
                return Err(HttpParseError::InvalidUrl);
            }

            let replacement = metacharacter.encode_utf8(&mut utf8_buf);
            pattern.replace_range(pos..pos + token.len(), replacement);
        }

        let match_pattern = glob_pattern_for_matching(&url, &pattern);
        let matcher = Arc::new(
            build_glob(&match_pattern)
                .map_err(|_| HttpParseError::InvalidUrl)?
                .compile_matcher(),
        );
        url.pattern = Some(CompiledHttpPattern {
            raw: Arc::from(pattern),
            matcher,
        });
        Ok(url)
    }

    /// Construct a canonical URL from already-validated typed components
    /// without re-parsing or allocating.
    #[must_use]
    pub const fn from_typed(
        scheme: HttpScheme,
        authority: HttpAuthority,
        target: HttpTarget,
    ) -> Self {
        Self {
            scheme,
            authority,
            target,
            pattern: None,
        }
    }

    /// Construct a canonical URL from its scheme, authority, and target
    /// (a path, or `"*"` for the `OPTIONS *` asterisk).
    /// # Errors
    ///
    /// Returns an [`HttpParseError`] when the scheme, authority, or path target
    /// is malformed.
    pub fn from_parts(
        scheme: &str,
        authority: &str,
        path_or_target: &str,
    ) -> Result<Self, HttpParseError> {
        let scheme = HttpScheme::parse(scheme)?;
        let authority = HttpAuthority::parse(scheme, authority)?;

        let target = if path_or_target == "*" {
            HttpTarget::Asterisk
        } else {
            HttpTarget::Path(NormalizedHttpPath::parse(path_or_target)?)
        };

        Ok(Self {
            scheme,
            authority,
            target,
            pattern: None,
        })
    }

    fn parse_absolute_parts(raw: &str, allow_query: bool) -> Result<Self, HttpParseError> {
        let (scheme_raw, rest) = raw.split_once("://").ok_or(HttpParseError::InvalidUrl)?;
        let scheme = HttpScheme::parse(scheme_raw)?;

        if let Some(scheme_authority) = rest.strip_suffix(" *") {
            return Self::from_parts(scheme.as_str(), scheme_authority, "*");
        }

        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority_raw = &rest[..authority_end];
        let suffix = &rest[authority_end..];

        if suffix.contains('#') {
            return Err(HttpParseError::QueryOrFragmentNotAllowed);
        }

        let path_raw = if let Some((path, _query)) = suffix.split_once('?') {
            if !allow_query {
                return Err(HttpParseError::QueryOrFragmentNotAllowed);
            }
            path
        } else {
            suffix
        };

        let authority = HttpAuthority::parse(scheme, authority_raw)?;

        Ok(Self {
            scheme,
            authority,
            target: HttpTarget::Path(NormalizedHttpPath::parse(path_raw)?),
            pattern: None,
        })
    }

    /// Return the normalized path, or `None` for the `OPTIONS *` asterisk
    /// target.
    #[must_use]
    pub const fn path(&self) -> Option<&NormalizedHttpPath> {
        match &self.target {
            HttpTarget::Path(path) => Some(path),
            HttpTarget::Asterisk => None,
        }
    }

    /// Return whether this URL covers every request covered by `other`.
    #[must_use]
    pub fn covers(&self, request: &Self) -> bool {
        match (&self.pattern, &request.pattern) {
            (Some(rule), Some(other)) => rule == other,
            (Some(_), None) => self.matches(request),
            (None, Some(_)) => false,

            (None, None) => {
                self.scheme == request.scheme
                    && self.authority == request.authority
                    && match (&self.target, &request.target) {
                        (HttpTarget::Asterisk, HttpTarget::Asterisk) => true,
                        (HttpTarget::Path(rule), HttpTarget::Path(request)) => rule.covers(request),
                        _ => false,
                    }
            }
        }
    }

    /// Return whether this URL (including any glob pattern) matches `request`.
    #[must_use]
    pub fn matches(&self, request: &Self) -> bool {
        if let Some(pattern) = &self.pattern {
            if let Some(buf) =
                agent_sandbox_sysutil::StackBuf::<512>::try_fmt(format_args!("{request}"))
                && let Ok(displayed) = buf.as_str()
            {
                return pattern.matcher.is_match(displayed);
            }
            return pattern.matcher.is_match(request.to_string());
        }

        self.covers(request)
    }

    /// Return whether this URL uses a glob pattern.
    #[must_use]
    pub const fn has_pattern(&self) -> bool {
        self.pattern.is_some()
    }

    /// Return whether this URL matches `request`, reusing a pre-formatted
    /// display string for `request` when matching glob patterns.
    #[must_use]
    pub fn matches_with_display(&self, request: &Self, displayed: &str) -> bool {
        if let Some(pattern) = &self.pattern {
            return pattern.matcher.is_match(displayed);
        }

        self.covers(request)
    }
}

impl fmt::Display for HttpUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(pattern) = &self.pattern {
            return f.write_str(&pattern.raw);
        }

        write!(f, "{}://", self.scheme.as_str())?;
        self.authority.write(self.scheme, f)?;

        match &self.target {
            HttpTarget::Path(path) => f.write_str(path.as_str()),
            HttpTarget::Asterisk => f.write_str(" *"),
        }
    }
}

impl_str_serde!(
    HttpUrl,
    collect = std::convert::identity,
    de = HttpUrl::parse
);

/// Optional session attribution for an extended HTTP session approval.
///
/// These fields describe an extended CONNECT session (WebSocket, WebTransport,
/// or CONNECT-UDP). They are metadata only: policy matching stays on `method`
/// and `url` and never inspects session values. The type is valid by
/// construction: values only come from [`Self::new`] or validated wire
/// deserialization.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields, try_from = "WireSessionMetadata")]
pub struct HttpSessionMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kind: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    protocol: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    target: Option<String>,
}

impl HttpSessionMetadata {
    /// Construct session metadata from optional kind, protocol, and target
    /// fields, validating each present value.
    /// # Errors
    ///
    /// Returns [`HttpParseError::InvalidSessionMetadata`] when any present
    /// field is empty or contains a control character.
    pub fn new(
        kind: Option<&str>,
        protocol: Option<&str>,
        target: Option<&str>,
    ) -> Result<Self, HttpParseError> {
        check_session_values([kind, protocol, target])?;

        Ok(Self {
            kind: kind.map(str::to_owned),
            protocol: protocol.map(str::to_owned),
            target: target.map(str::to_owned),
        })
    }

    /// Return the session protocol, if any.
    #[must_use]
    pub fn protocol(&self) -> Option<&str> {
        self.protocol.as_deref()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSessionMetadata {
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    target: Option<String>,
}

impl TryFrom<WireSessionMetadata> for HttpSessionMetadata {
    type Error = HttpParseError;

    fn try_from(wire: WireSessionMetadata) -> Result<Self, Self::Error> {
        check_session_values([
            wire.kind.as_deref(),
            wire.protocol.as_deref(),
            wire.target.as_deref(),
        ])?;

        Ok(Self {
            kind: wire.kind,
            protocol: wire.protocol,
            target: wire.target,
        })
    }
}

fn check_session_values(values: [Option<&str>; 3]) -> Result<(), HttpParseError> {
    let invalid = values
        .into_iter()
        .flatten()
        .any(|value| value.is_empty() || value.bytes().any(|byte| byte < 0x20 || byte == 0x7F));

    if invalid {
        return Err(HttpParseError::InvalidSessionMetadata);
    }

    Ok(())
}

/// Borrowed wire form of [`HttpSessionMetadata`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireHttpSessionMetadata<'a> {
    /// Session kind label (e.g. `websocket`, `webtransport`, `connect-udp`).
    #[serde(
        borrow,
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::rpc::borrow::optional_text"
    )]
    pub kind: Option<Cow<'a, str>>,

    /// Session protocol token.
    #[serde(
        borrow,
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::rpc::borrow::optional_text"
    )]
    pub protocol: Option<Cow<'a, str>>,

    /// Session target descriptor.
    #[serde(
        borrow,
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::rpc::borrow::optional_text"
    )]
    pub target: Option<Cow<'a, str>>,
}

impl WireHttpSessionMetadata<'_> {
    /// Validate and convert into an owned [`HttpSessionMetadata`].
    ///
    /// # Errors
    /// Returns [`HttpParseError::InvalidSessionMetadata`] when any present
    /// field is empty or contains a control character.
    pub fn into_owned(self) -> Result<HttpSessionMetadata, HttpParseError> {
        check_session_values([
            self.kind.as_deref(),
            self.protocol.as_deref(),
            self.target.as_deref(),
        ])?;
        Ok(HttpSessionMetadata {
            kind: self.kind.map(Cow::into_owned),
            protocol: self.protocol.map(Cow::into_owned),
            target: self.target.map(Cow::into_owned),
        })
    }

    fn validate(&self) -> Result<(), HttpParseError> {
        check_session_values([
            self.kind.as_deref(),
            self.protocol.as_deref(),
            self.target.as_deref(),
        ])
    }
}

/// Borrowed wire representation of [`HttpRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireHttpRequest<'a> {
    /// HTTP method token.
    #[serde(borrow)]
    pub method: Cow<'a, str>,

    /// Canonical request URL string.
    #[serde(borrow)]
    pub url: Cow<'a, str>,

    /// Optional extended-session attribution metadata.
    #[serde(borrow, default, skip_serializing_if = "Option::is_none")]
    pub session: Option<WireHttpSessionMetadata<'a>>,
}

impl<'a> WireHttpRequest<'a> {
    /// Borrow `request` into a wire request using `url_buf` for zero-alloc URL
    /// formatting when it fits within 512 bytes.
    pub fn from_request_into(
        request: &'a HttpRequest,
        url_buf: &'a mut agent_sandbox_sysutil::StackBuf<512>,
    ) -> Self {
        let url = if std::fmt::Write::write_fmt(url_buf, format_args!("{}", request.url)).is_ok()
            && let Ok(text) = url_buf.as_str()
        {
            Cow::Borrowed(text)
        } else {
            Cow::Owned(request.url.to_string())
        };
        let session = request.session.as_ref().map(|s| WireHttpSessionMetadata {
            kind: s.kind.as_deref().map(Cow::Borrowed),
            protocol: s.protocol.as_deref().map(Cow::Borrowed),
            target: s.target.as_deref().map(Cow::Borrowed),
        });
        Self {
            method: Cow::Borrowed(request.method.as_str()),
            url,
            session,
        }
    }

    /// Parse and validate without allocating for canonical standard requests.
    ///
    /// # Errors
    /// Returns [`HttpParseError`] when method, URL, `OPTIONS *`, or session
    /// metadata is invalid.
    pub fn parse_ref(&'a self) -> Result<ParsedHttpRequestRef<'a>, HttpParseError> {
        let method = HttpMethodRef::parse(&self.method)?;
        let (scheme_raw, rest) = self
            .url
            .split_once("://")
            .ok_or(HttpParseError::InvalidUrl)?;
        let scheme = HttpScheme::parse(scheme_raw)?;

        let ParsedUrlParts { host, port, target } =
            if let Some(authority_raw) = rest.strip_suffix(" *") {
                let ParsedAuthorityRef { host, port } = parse_authority_ref(scheme, authority_raw)?;
                ParsedUrlParts {
                    host,
                    port,
                    target: HttpTargetRef::Asterisk,
                }
            } else {
                let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
                let authority_raw = &rest[..authority_end];
                let suffix = &rest[authority_end..];
                if suffix.contains(['?', '#']) {
                    return Err(HttpParseError::QueryOrFragmentNotAllowed);
                }
                let ParsedAuthorityRef { host, port } = parse_authority_ref(scheme, authority_raw)?;
                let path = NormalizedHttpPath::parse_cow(suffix)?;
                ParsedUrlParts {
                    host,
                    port,
                    target: HttpTargetRef::Path(path),
                }
            };

        if matches!(target, HttpTargetRef::Asterisk) && method.as_str() != "OPTIONS" {
            return Err(HttpParseError::AsteriskRequiresOptions);
        }
        if let Some(session) = &self.session {
            session.validate()?;
        }

        Ok(ParsedHttpRequestRef {
            method,
            scheme,
            host,
            port,
            target,
            session: self.session.as_ref(),
        })
    }
}

/// Borrowed HTTP method reference returned by [`WireHttpRequest::parse_ref`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethodRef<'a> {
    /// `GET`.
    Get,
    /// `HEAD`.
    Head,
    /// `POST`.
    Post,
    /// `PUT`.
    Put,
    /// `DELETE`.
    Delete,
    /// `CONNECT`.
    Connect,
    /// `OPTIONS`.
    Options,
    /// `TRACE`.
    Trace,
    /// `PATCH`.
    Patch,
    /// Validated extension method token.
    Other(&'a str),
}

impl<'a> HttpMethodRef<'a> {
    fn parse(value: &'a str) -> Result<Self, HttpParseError> {
        Ok(match value {
            "GET" => Self::Get,
            "HEAD" => Self::Head,
            "POST" => Self::Post,
            "PUT" => Self::Put,
            "DELETE" => Self::Delete,
            "CONNECT" => Self::Connect,
            "OPTIONS" => Self::Options,
            "TRACE" => Self::Trace,
            "PATCH" => Self::Patch,
            _ => {
                if value.is_empty()
                    || value.len() > MAX_METHOD_BYTES
                    || !value.bytes().all(is_method_byte)
                {
                    return Err(HttpParseError::InvalidMethod);
                }
                Self::Other(value)
            }
        })
    }

    /// Return the method token string.
    #[must_use]
    pub const fn as_str(self) -> &'a str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
            Self::Connect => "CONNECT",
            Self::Options => "OPTIONS",
            Self::Trace => "TRACE",
            Self::Patch => "PATCH",
            Self::Other(s) => s,
        }
    }

    fn into_owned(self) -> HttpMethod {
        let repr = match self {
            Self::Get => HttpMethodRepr::Get,
            Self::Head => HttpMethodRepr::Head,
            Self::Post => HttpMethodRepr::Post,
            Self::Put => HttpMethodRepr::Put,
            Self::Delete => HttpMethodRepr::Delete,
            Self::Connect => HttpMethodRepr::Connect,
            Self::Options => HttpMethodRepr::Options,
            Self::Trace => HttpMethodRepr::Trace,
            Self::Patch => HttpMethodRepr::Patch,
            Self::Other(s) => HttpMethodRepr::Other(Arc::from(s)),
        };
        HttpMethod(repr)
    }
}

/// Borrowed HTTP host reference returned by [`WireHttpRequest::parse_ref`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpHostRef<'a> {
    /// Parsed IP address literal.
    Ip(IpAddr),
    /// Canonical lowercase ASCII DNS name without trailing dot.
    Dns(Cow<'a, str>),
}

impl HttpHostRef<'_> {
    /// Return the host as an [`HttpHost`] (allocating an `Arc<str>` for DNS).
    #[must_use]
    pub fn into_owned(self) -> HttpHost {
        match self {
            Self::Ip(ip) => HttpHost::Ip(ip),
            Self::Dns(name) => HttpHost::Dns(Arc::from(name.as_ref())),
        }
    }
}

impl fmt::Display for HttpHostRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => ip.fmt(f),
            Self::Dns(name) => f.write_str(name),
        }
    }
}

/// Borrowed request target returned by [`WireHttpRequest::parse_ref`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpTargetRef<'a> {
    /// Normalized request path.
    Path(Cow<'a, str>),
    /// Reserved `OPTIONS *` target.
    Asterisk,
}

/// Validated borrowed HTTP request avoiding heap allocation on fast paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpRequestRef<'a> {
    /// Request method.
    pub method: HttpMethodRef<'a>,
    /// URL scheme.
    pub scheme: HttpScheme,
    /// Canonical host.
    pub host: HttpHostRef<'a>,
    /// Effective nonzero port.
    pub port: NonZeroU16,
    /// Normalized path or asterisk target.
    pub target: HttpTargetRef<'a>,
    /// Optional validated session metadata.
    pub session: Option<&'a WireHttpSessionMetadata<'a>>,
}

impl ParsedHttpRequestRef<'_> {
    /// Convert into an owned [`HttpRequest`].
    #[must_use]
    pub fn into_owned(self) -> HttpRequest {
        let host = self.host.into_owned();
        let target = match self.target {
            HttpTargetRef::Asterisk => HttpTarget::Asterisk,
            HttpTargetRef::Path(p) => HttpTarget::Path(NormalizedHttpPath::from_normalized_cow(&p)),
        };
        let session = self.session.map(|s| HttpSessionMetadata {
            kind: s.kind.as_deref().map(str::to_owned),
            protocol: s.protocol.as_deref().map(str::to_owned),
            target: s.target.as_deref().map(str::to_owned),
        });
        HttpRequest {
            method: self.method.into_owned(),
            url: HttpUrl {
                scheme: self.scheme,
                authority: HttpAuthority {
                    host,
                    port: self.port,
                },
                target,
                pattern: None,
            },
            session,
        }
    }

    /// Write the canonical URL representation matching [`HttpUrl`]'s `Display`.
    ///
    /// # Errors
    /// Propagates any formatter error from `f`.
    pub fn write_url(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://", self.scheme.as_str())?;
        match &self.host {
            HttpHostRef::Ip(IpAddr::V6(v6)) => write!(f, "[{v6}]")?,
            HttpHostRef::Ip(IpAddr::V4(v4)) => write!(f, "{v4}")?,
            HttpHostRef::Dns(name) => f.write_str(name)?,
        }
        if self.port.get() != self.scheme.default_port() {
            write!(f, ":{}", self.port)?;
        }
        match &self.target {
            HttpTargetRef::Path(path) => f.write_str(path),
            HttpTargetRef::Asterisk => f.write_str(" *"),
        }
    }
}

struct DisplayParsedUrl<'a>(&'a ParsedHttpRequestRef<'a>);

impl fmt::Display for DisplayParsedUrl<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.write_url(f)
    }
}

struct ParsedAuthorityRef<'a> {
    host: HttpHostRef<'a>,
    port: NonZeroU16,
}

struct ParsedUrlParts<'a> {
    host: HttpHostRef<'a>,
    port: NonZeroU16,
    target: HttpTargetRef<'a>,
}

fn parse_authority_ref(
    scheme: HttpScheme,
    authority: &str,
) -> Result<ParsedAuthorityRef<'_>, HttpParseError> {
    if authority.is_empty()
        || authority.contains(['/', '?', '#', '@'])
        || authority.bytes().any(|b| b.is_ascii_control())
        || authority.chars().any(char::is_whitespace)
    {
        return Err(HttpParseError::InvalidAuthority);
    }

    if let Some(rest) = authority.strip_prefix('[') {
        if let Some(close) = rest.find(']') {
            let ip_str = &rest[..close];
            let after = &rest[close + 1..];
            let port = if after.is_empty() {
                NonZeroU16::new(scheme.default_port()).ok_or(HttpParseError::InvalidPort)?
            } else if let Some(port_str) = after.strip_prefix(':') {
                parse_port_str(port_str)?
            } else {
                return Err(HttpParseError::InvalidAuthority);
            };
            if let Ok(v6) = ip_str.parse::<std::net::Ipv6Addr>() {
                return Ok(ParsedAuthorityRef {
                    host: HttpHostRef::Ip(IpAddr::V6(v6)),
                    port,
                });
            }
        }
    } else {
        let (host_raw, port_raw) = match authority.split_once(':') {
            Some((h, p)) if !p.contains(':') => (h, Some(p)),
            None => (authority, None),
            Some(_) => (authority, None),
        };
        if !host_raw.contains(':') && !host_raw.is_empty() {
            let port = match port_raw {
                Some(p) => parse_port_str(p)?,
                None => {
                    NonZeroU16::new(scheme.default_port()).ok_or(HttpParseError::InvalidPort)?
                }
            };
            if let Ok(v4) = host_raw.parse::<std::net::Ipv4Addr>() {
                return Ok(ParsedAuthorityRef {
                    host: HttpHostRef::Ip(IpAddr::V4(v4)),
                    port,
                });
            }
            let trimmed_host = host_raw.trim_end_matches('.');
            let last_label = trimmed_host.rsplit('.').next().unwrap_or(trimmed_host);
            if last_label
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic())
                && host_raw
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
                && let Ok(normalized) = normalize_dns_name_cow(host_raw)
            {
                return Ok(ParsedAuthorityRef {
                    host: HttpHostRef::Dns(normalized),
                    port,
                });
            }
        }
    }

    let parsed = HttpAuthority::parse(scheme, authority)?;
    let host = match parsed.host {
        HttpHost::Ip(ip) => HttpHostRef::Ip(ip),
        HttpHost::Dns(name) => HttpHostRef::Dns(Cow::Owned(name.to_string())),
    };
    Ok(ParsedAuthorityRef {
        host,
        port: parsed.port,
    })
}

/// One observed HTTP request. Query strings are intentionally outside policy.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawHttpRequest")]
pub struct HttpRequest {
    /// The HTTP method of the request.
    pub method: HttpMethod,

    /// The canonical request URL.
    pub url: HttpUrl,

    /// Optional extended-session attribution carried for approval and UI use.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session: Option<HttpSessionMetadata>,
}

#[derive(Deserialize)]
struct RawHttpRequest {
    method: HttpMethod,
    url: HttpUrl,
    #[serde(default)]
    session: Option<HttpSessionMetadata>,
}

impl TryFrom<RawHttpRequest> for HttpRequest {
    type Error = HttpParseError;

    fn try_from(wire: RawHttpRequest) -> Result<Self, Self::Error> {
        Self::validate(wire.method, wire.url, wire.session)
    }
}

impl HttpRequest {
    /// Construct a request from its raw method, scheme, authority, and target.
    /// # Errors
    ///
    /// Returns an [`HttpParseError`] when `method` or any URL component is
    /// malformed.
    pub fn from_parts(
        method: &str,
        scheme: &str,
        authority: &str,
        path_or_target: &str,
    ) -> Result<Self, HttpParseError> {
        let method = HttpMethod::parse(method)?;
        let url = HttpUrl::from_parts(scheme, authority, path_or_target)?;
        Self::validate(method, url, None)
    }

    /// Attach session metadata to an existing request.
    ///
    /// The metadata type is valid by construction, so this cannot fail.
    #[must_use]
    pub fn with_session(mut self, session: Option<HttpSessionMetadata>) -> Self {
        self.session = session;
        self
    }

    fn validate(
        method: HttpMethod,
        url: HttpUrl,
        session: Option<HttpSessionMetadata>,
    ) -> Result<Self, HttpParseError> {
        if matches!(url.target, HttpTarget::Asterisk) && method.as_str() != "OPTIONS" {
            return Err(HttpParseError::AsteriskRequiresOptions);
        }

        Ok(Self {
            method,
            url,
            session,
        })
    }
}

/// Typed policy target used by approvals and persisted HTTP rules.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "WireHttpRuleTarget")]
pub struct HttpRuleTarget {
    /// Matcher for the rule's HTTP methods.
    pub method: HttpMethodMatcher,

    /// The rule's canonical URL, including any glob pattern.
    pub url: HttpUrl,
}

impl HttpRuleTarget {
    /// Construct a policy target, enforcing that only the exact `OPTIONS`
    /// method may target the `*` asterisk.
    /// # Errors
    ///
    /// Returns [`HttpParseError::AsteriskRequiresOptions`] when `url` is an
    /// asterisk target and `method` is not the exact `OPTIONS` method.
    pub fn new(method: HttpMethodMatcher, url: HttpUrl) -> Result<Self, HttpParseError> {
        if matches!(url.target, HttpTarget::Asterisk)
            && !matches!(&method, HttpMethodMatcher::Exact(value) if value.as_str() == "OPTIONS")
        {
            return Err(HttpParseError::AsteriskRequiresOptions);
        }

        Ok(Self { method, url })
    }

    /// Build a typed target from a raw rule, parsing the method list and the
    /// URL glob pattern.
    /// # Errors
    ///
    /// Returns an [`HttpParseError`] when the raw rule target is malformed or
    /// violates the `OPTIONS *` restriction.
    pub fn from_rule(rule: &HttpRule) -> Result<Self, HttpParseError> {
        let method = HttpMethodMatcher::from_methods(&rule.methods)?;
        let NormalizedRuleUrl { url, port } =
            HttpRule::normalize_url_and_port(&rule.url, Some(rule.port))?;
        let mut parsed = HttpUrl::parse_pattern(&url)?;
        let effective = if port.get() == parsed.scheme.default_port() {
            parsed
        } else if !parsed.has_pattern() {
            parsed.authority.port = port;
            parsed
        } else {
            HttpUrl::parse_pattern(&inject_rule_port(&url, port)?)?
        };
        if effective.authority.port() != port {
            return Err(HttpParseError::InvalidPort);
        }
        Self::new(method, effective)
    }

    /// Return whether this target matches `request`.
    #[must_use]
    pub fn matches(&self, request: &HttpRequest) -> bool {
        self.method.matches(&request.method) && self.url.matches(&request.url)
    }

    /// Return whether this target matches a borrowed parsed HTTP request.
    #[must_use]
    pub fn matches_ref(&self, request: &ParsedHttpRequestRef<'_>) -> bool {
        let method_ok = match &self.method {
            HttpMethodMatcher::Exact(method) => method.as_str() == request.method.as_str(),
            HttpMethodMatcher::AnyOf(methods) => methods
                .iter()
                .any(|method| method.as_str() == request.method.as_str()),
            HttpMethodMatcher::All => true,
        };
        if !method_ok {
            return false;
        }
        if let Some(pattern) = &self.url.pattern {
            if let Some(buf) = agent_sandbox_sysutil::StackBuf::<512>::try_fmt(format_args!(
                "{}",
                DisplayParsedUrl(request)
            )) && let Ok(displayed) = buf.as_str()
            {
                return pattern.matcher.is_match(displayed);
            }
            return pattern
                .matcher
                .is_match(format!("{}", DisplayParsedUrl(request)));
        }

        if self.url.scheme != request.scheme || self.url.authority.port != request.port {
            return false;
        }
        let host_ok = match (&self.url.authority.host, &request.host) {
            (HttpHost::Ip(a), HttpHostRef::Ip(b)) => a == b,
            (HttpHost::Dns(a), HttpHostRef::Dns(b)) => a.as_ref() == b.as_ref(),
            _ => false,
        };
        if !host_ok {
            return false;
        }
        match (&self.url.target, &request.target) {
            (HttpTarget::Asterisk, HttpTargetRef::Asterisk) => true,
            (HttpTarget::Path(rule), HttpTargetRef::Path(req_path)) => {
                rule.as_str() == "/"
                    || rule.as_str() == req_path.as_ref()
                    || req_path
                        .strip_prefix(rule.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
            }
            _ => false,
        }
    }

    /// Return whether this target covers every request covered by `other`.
    #[must_use]
    pub fn covers(&self, other: &Self) -> bool {
        self.method.covers(&other.method) && self.url.covers(&other.url)
    }
}

#[derive(Deserialize)]
struct WireHttpRuleTarget {
    method: HttpMethodMatcher,
    url: String,
}

impl TryFrom<WireHttpRuleTarget> for HttpRuleTarget {
    type Error = HttpParseError;

    fn try_from(wire: WireHttpRuleTarget) -> Result<Self, Self::Error> {
        Self::new(wire.method, HttpUrl::parse_pattern(&wire.url)?)
    }
}

/// Raw JSON/Nix policy rule. Validate before matching or persistence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "WireHttpRule")]
pub struct HttpRule {
    /// The HTTP methods the rule matches. An empty list matches all methods.
    pub methods: Vec<String>,

    /// The rule's URL, which may contain glob metacharacters, without an
    /// embedded authority port. [`Self::port`] is authoritative.
    pub url: String,

    /// Authoritative effective port (nonzero). [`Self::url`] never contains
    /// an embedded port; legacy embedded ports are stripped on read.
    pub port: NonZeroU16,

    /// Optional human-readable comment associated with the rule.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<Arc<str>>,
}

impl Default for HttpRule {
    fn default() -> Self {
        Self {
            methods: Vec::new(),
            url: String::new(),
            port: NonZeroU16::new(443).expect("443 is nonzero"),
            comment: None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireHttpRule {
    #[serde(default)]
    methods: Vec<String>,
    url: String,
    #[serde(default)]
    port: Option<NonZeroU16>,
    #[serde(default)]
    comment: Option<Arc<str>>,
}

impl TryFrom<WireHttpRule> for HttpRule {
    type Error = HttpParseError;

    fn try_from(wire: WireHttpRule) -> Result<Self, Self::Error> {
        let WireHttpRule {
            methods,
            mut url,
            port,
            comment,
        } = wire;
        let port = strip_embedded_port(&mut url, port)?;
        Ok(Self {
            methods,
            url,
            port,
            comment,
        })
    }
}
/// Canonical rule URL with its authoritative effective port.
pub struct NormalizedRuleUrl {
    /// Rule URL without an embedded port.
    pub url: String,
    /// Effective port, including a scheme default when no port was supplied.
    pub port: NonZeroU16,
}

impl HttpRule {
    /// Normalize a raw rule URL and optional explicit port into canonical
    /// storage form (stripped URL, authoritative port).
    /// Legacy URLs without `port` derive the embedded port or scheme default.
    /// Explicit `port` with an embedded port must match; matching embedded
    /// ports are stripped. A URL without an embedded port plus an explicit
    /// nondefault port is valid and matches only that port.
    /// # Errors
    /// Returns an [`HttpParseError`] when the URL is invalid or when an
    /// explicit port conflicts with an embedded port.
    pub fn normalize_url_and_port(
        url: &str,
        port: Option<NonZeroU16>,
    ) -> Result<NormalizedRuleUrl, HttpParseError> {
        let mut url = url.to_owned();
        let port = strip_embedded_port(&mut url, port)?;
        Ok(NormalizedRuleUrl { url, port })
    }

    /// Construct a raw rule, deriving the authoritative port from the URL and
    /// normalizing the URL to stripped form.
    /// # Errors
    /// Returns an [`HttpParseError`] when the URL is invalid.
    pub fn new(
        methods: Vec<String>,
        url: impl Into<String>,
        comment: impl Into<Arc<str>>,
    ) -> Result<Self, HttpParseError> {
        let mut url = url.into();
        let port = strip_embedded_port(&mut url, None)?;
        Ok(Self {
            methods,
            url,
            port,
            comment: Some(comment.into()),
        })
    }

    /// Construct a rule from a validated effective URL without re-parsing user
    /// input. Used at production boundaries where `url` is already validated.
    #[must_use]
    pub fn from_url(methods: Vec<String>, url: &HttpUrl, comment: Option<Arc<str>>) -> Self {
        let port = url.authority.port();
        let mut url = url.to_string();
        if let Ok(RuleAuthoritySpan {
            end,
            port_colon: Some(colon),
            ..
        }) = rule_authority_span(&url)
        {
            url.replace_range(colon..end, "");
        }
        Self {
            methods,
            url,
            port,
            comment,
        }
    }

    /// Parse this rule into a typed, validated policy target using the
    /// authoritative port. Equal rules share one parsed target.
    /// # Errors
    /// Returns an [`HttpParseError`] when this rule's method or URL is invalid.
    pub fn target(&self) -> Result<Arc<HttpRuleTarget>, HttpParseError> {
        struct Parsed {
            methods: Vec<String>,
            port: NonZeroU16,
            target: Arc<HttpRuleTarget>,
        }

        /// Parsed targets by rule URL, so a lookup borrows the rule.
        #[derive(Default)]
        struct ParsedTargets {
            by_url: HashMap<String, Vec<Parsed>>,
            len: usize,
        }

        // Parsing is pure and dominates merging a policy that is re-read on
        // every check.
        static PARSED: LazyLock<Mutex<ParsedTargets>> = LazyLock::new(Mutex::default);

        if let Ok(cache) = PARSED.lock()
            && let Some(parsed) = cache.by_url.get(&self.url).and_then(|parsed| {
                parsed
                    .iter()
                    .find(|parsed| parsed.port == self.port && parsed.methods == self.methods)
            })
        {
            return Ok(Arc::clone(&parsed.target));
        }

        let target = Arc::new(HttpRuleTarget::from_rule(self)?);

        if let Ok(mut cache) = PARSED.lock() {
            // ponytail: clear at 4096 rules; use LRU eviction if varied
            // rules cause measurable churn.
            if cache.len >= 4096 {
                cache.by_url.clear();
                cache.len = 0;
            }
            cache
                .by_url
                .entry(self.url.clone())
                .or_default()
                .push(Parsed {
                    methods: self.methods.clone(),
                    port: self.port,
                    target: Arc::clone(&target),
                });
            cache.len += 1;
        }

        Ok(target)
    }
}
struct RuleAuthoritySpan {
    start: usize,
    end: usize,
    ipv6_end: Option<usize>,
    port_colon: Option<usize>,
}

fn rule_authority_span(raw: &str) -> Result<RuleAuthoritySpan, HttpParseError> {
    let start = raw
        .find("://")
        .map(|index| index + 3)
        .ok_or(HttpParseError::InvalidUrl)?;
    let end = if raw.ends_with(" *") {
        raw.len() - 2
    } else {
        raw[start..]
            .find(['/', '?', '#'])
            .map_or(raw.len(), |offset| start + offset)
    };
    let authority = &raw[start..end];
    if authority.is_empty() {
        return Err(HttpParseError::InvalidAuthority);
    }
    let (ipv6_end, port_colon) = if let Some(bracketed) = authority.strip_prefix('[')
        && let Some(close) = bracketed.find(']')
        && bracketed[..close].contains(':')
    {
        let close_pos = start + 1 + close;
        let colon = match &bracketed[close + 1..] {
            "" => None,
            s if s.len() >= 2 && s.starts_with(':') => Some(close_pos + 1),
            _ => return Err(HttpParseError::InvalidAuthority),
        };
        (Some(close_pos), colon)
    } else {
        (None, authority.rfind(':').map(|offset| start + offset))
    };
    Ok(RuleAuthoritySpan {
        start,
        end,
        ipv6_end,
        port_colon,
    })
}

fn parse_port_str(raw: &str) -> Result<NonZeroU16, HttpParseError> {
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(HttpParseError::InvalidAuthority);
    }
    let port: u16 = raw.parse().map_err(|_| HttpParseError::InvalidPort)?;
    NonZeroU16::new(port).ok_or(HttpParseError::InvalidPort)
}

/// Strip a port embedded in `url` in place and return the rule's effective
/// port: the embedded one, else `port`, else the scheme default.
fn strip_embedded_port(
    url: &mut String,
    port: Option<NonZeroU16>,
) -> Result<NonZeroU16, HttpParseError> {
    let parsed = HttpUrl::parse_pattern(url)?;
    let scheme_default =
        NonZeroU16::new(parsed.scheme.default_port()).ok_or(HttpParseError::InvalidPort)?;
    let span = rule_authority_span(url)?;
    let embedded = span
        .port_colon
        .map(|colon| parse_port_str(&url[colon + 1..span.end]))
        .transpose()?;
    let port = match (embedded, port) {
        (Some(embedded), Some(explicit)) if embedded != explicit => {
            return Err(HttpParseError::InvalidPort);
        }
        (Some(embedded), _) => embedded,
        (None, Some(explicit)) => explicit,
        (None, None) => scheme_default,
    };
    if let Some(colon) = span.port_colon {
        url.replace_range(colon..span.end, "");
    }
    Ok(port)
}

fn inject_rule_port(normalized: &str, port: NonZeroU16) -> Result<String, HttpParseError> {
    let span = rule_authority_span(normalized)?;
    if span.port_colon.is_some() {
        return Err(HttpParseError::InvalidPort);
    }
    Ok(format!(
        "{}:{port}{}",
        &normalized[..span.end],
        &normalized[span.end..]
    ))
}

/// Context dimensions that HTTP verdicts must never cross.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct HttpContextKey {
    /// The working directory at the time of the request, if known.
    pub cwd: Option<std::path::PathBuf>,

    /// The user's home directory at the time of the request, if known.
    pub home: Option<std::path::PathBuf>,

    /// The detected project root directory, if known.
    pub project_root: Option<std::path::PathBuf>,

    /// The sandbox session identifier this request belongs to, if any.
    pub sandbox_session_id: Option<String>,
}

/// Opaque pending HTTP request identifier encoded as `http:<simple-v7>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PendingHttpId(uuid::Uuid);

impl PendingHttpId {
    /// Generate a fresh random (`UUIDv7`) pending request identifier.
    #[must_use]
    pub fn new() -> Self {
        Self(uuid::Uuid::now_v7())
    }

    /// Parse the canonical `http:<UUIDv7>` textual representation.
    /// # Errors
    ///
    /// Returns [`HttpParseError::InvalidPendingId`] when `value` does not use
    /// the canonical `http:` `UUIDv7` representation.
    pub fn parse(value: &str) -> Result<Self, HttpParseError> {
        let raw = value
            .strip_prefix("http:")
            .ok_or(HttpParseError::InvalidPendingId)?;

        if raw.len() != 32 || !raw.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(HttpParseError::InvalidPendingId);
        }

        let uuid = uuid::Uuid::parse_str(raw).map_err(|_| HttpParseError::InvalidPendingId)?;

        if uuid.get_version() != Some(uuid::Version::SortRand) {
            return Err(HttpParseError::InvalidPendingId);
        }

        Ok(Self(uuid))
    }
}

impl Default for PendingHttpId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for PendingHttpId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "http:{}", self.0.as_simple())
    }
}

impl_str_serde!(
    PendingHttpId,
    collect = std::convert::identity,
    de = PendingHttpId::parse
);

/// Errors produced while parsing or validating HTTP request components.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum HttpParseError {
    /// The method is not a recognized HTTP method.
    #[error("invalid HTTP method")]
    InvalidMethod,

    /// The URL scheme is not `http` or `https`.
    #[error("unsupported HTTP URL scheme")]
    UnsupportedScheme,

    /// The authority is empty or does not contain a valid host or port.
    #[error("invalid HTTP authority")]
    InvalidAuthority,

    /// Userinfo (credentials) is present in the authority, which is forbidden.
    #[error("HTTP credentials are not allowed")]
    CredentialsNotAllowed,

    /// The port is unparseable, zero, or out of range.
    #[error("invalid HTTP port")]
    InvalidPort,

    /// The URL does not parse as a valid `http(s)` URL.
    #[error("invalid HTTP URL")]
    InvalidUrl,

    /// The request path is missing or not an absolute path.
    #[error("invalid HTTP path")]
    InvalidPath,

    /// A query string or fragment is present, which is forbidden in a target.
    #[error("query or fragment is not allowed in an HTTP policy target")]
    QueryOrFragmentNotAllowed,

    /// A percent escape is truncated or uses non-hex digits.
    #[error("malformed percent escape in HTTP path")]
    MalformedEscape,

    /// A percent-encoded separator, percent, control, or NUL occurs in a path.
    #[error("encoded path separator, percent, control, or NUL is not allowed")]
    EncodedForbiddenByte,

    /// A literal non-ASCII or control byte occurs in a path.
    #[error("literal non-ASCII or control byte is not allowed in HTTP path")]
    InvalidPathByte,

    /// The pending HTTP identifier value does not parse.
    #[error("invalid pending HTTP identifier")]
    InvalidPendingId,

    /// The `OPTIONS *` asterisk target was used with a non-`OPTIONS` method.
    #[error("OPTIONS is required for the HTTP asterisk target")]
    AsteriskRequiresOptions,

    /// Session metadata contains a value that cannot be serialized.
    #[error("session metadata contains an invalid value")]
    InvalidSessionMetadata,
}

fn glob_pattern_for_matching<'a>(url: &HttpUrl, pattern: &'a str) -> Cow<'a, str> {
    if !url.authority.host.is_ipv6() {
        return Cow::Borrowed(pattern);
    }

    let Ok(span) = rule_authority_span(pattern) else {
        return Cow::Borrowed(pattern);
    };
    let Some(close) = span.ipv6_end else {
        return Cow::Borrowed(pattern);
    };

    Cow::Owned(format!(
        "{}\\[{}\\]{}",
        &pattern[..span.start],
        &pattern[span.start + 1..close],
        &pattern[close + 1..]
    ))
}

struct PatternToken {
    token: String,
    metacharacter: char,
}

struct SanitizedPattern<'a> {
    sanitized: Cow<'a, str>,
    tokens: Vec<PatternToken>,
}

fn replace_pattern_metacharacters(raw: &str) -> SanitizedPattern<'_> {
    if !raw.contains(['*', '?', '[', ']', '{', '}', '\\']) {
        return SanitizedPattern {
            sanitized: Cow::Borrowed(raw),
            tokens: Vec::new(),
        };
    }

    let mut sanitized: Option<String> = None;
    let mut tokens = Vec::new();
    let mut index = 0usize;
    let span = rule_authority_span(raw).ok();

    for (position, character) in raw.char_indices() {
        let in_ipv6_literal = span
            .as_ref()
            .and_then(|s| s.ipv6_end.map(|end| position >= s.start && position <= end))
            .unwrap_or(false);

        if in_ipv6_literal || !matches!(character, '*' | '?' | '[' | ']' | '{' | '}' | '\\') {
            if let Some(buf) = &mut sanitized {
                buf.push(character);
            }
            continue;
        }

        let buf = sanitized.get_or_insert_with(|| {
            let mut s = String::with_capacity(raw.len() + 16);
            s.push_str(&raw[..position]);
            s
        });

        let token = loop {
            let candidate =
                agent_sandbox_sysutil::StackBuf::<32>::try_fmt(format_args!("glob{index}x"));
            index += 1;
            if let Some(cand) = candidate
                && let Ok(cand_str) = cand.as_str()
                && !raw.contains(cand_str)
            {
                break cand_str.to_owned();
            }
            let fallback = format!("glob{}x", index - 1);
            if !raw.contains(&fallback) {
                break fallback;
            }
        };

        buf.push_str(&token);
        tokens.push(PatternToken {
            token,
            metacharacter: character,
        });
    }

    SanitizedPattern {
        sanitized: sanitized.map_or(Cow::Borrowed(raw), Cow::Owned),
        tokens,
    }
}

const fn is_method_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn hex_digit(byte: u8) -> Result<u8, HttpParseError> {
    char::from(byte)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
        .ok_or(HttpParseError::MalformedEscape)
}

fn decode_path(raw: &str) -> Result<Cow<'_, str>, HttpParseError> {
    let bytes = raw.as_bytes();
    if !bytes.contains(&b'%') {
        if bytes
            .iter()
            .any(|&byte| byte >= 0x80 || byte.is_ascii_control() || byte == b'\\')
        {
            return Err(HttpParseError::InvalidPathByte);
        }
        return Ok(Cow::Borrowed(raw));
    }

    let mut out = String::with_capacity(raw.len());
    let mut index = 0;

    while index < bytes.len() {
        let byte = bytes[index];
        if byte >= 0x80 || byte.is_ascii_control() || byte == b'\\' {
            return Err(HttpParseError::InvalidPathByte);
        }
        if byte != b'%' {
            out.push(char::from(byte));
            index += 1;
            continue;
        }
        if index + 2 >= bytes.len() {
            return Err(HttpParseError::MalformedEscape);
        }
        let (high, low) = (hex_digit(bytes[index + 1])?, hex_digit(bytes[index + 2])?);
        let decoded = (high << 4) | low;
        if matches!(decoded, b'/' | b'\\' | b'%' | 0..=0x1F | 0x7F) {
            return Err(HttpParseError::EncodedForbiddenByte);
        }
        if decoded.is_ascii_alphanumeric() || matches!(decoded, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(decoded));
        } else {
            out.push('%');
            out.push(char::from(bytes[index + 1]).to_ascii_uppercase());
            out.push(char::from(bytes[index + 2]).to_ascii_uppercase());
        }
        index += 3;
    }

    Ok(Cow::Owned(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalized_http_path_fast_and_slow_paths() {
        for (raw, expected) in [
            ("/", "/"),
            ("//", "/"),
            ("/a/", "/a"),
            ("/a//b", "/a//b"),
            ("/a/./b", "/a/b"),
            ("/a/../b", "/b"),
            ("/a/b", "/a/b"),
            ("/a/%7Euser", "/a/~user"),
        ] {
            assert_eq!(
                NormalizedHttpPath::parse(raw).unwrap().as_str(),
                expected,
                "raw={raw}"
            );
        }
        assert!(NormalizedHttpPath::parse("/a%2Fb").is_err());
    }

    #[test]
    fn http_authority_fast_and_fallback_and_ordering() {
        let ipv4 = HttpAuthority::parse(HttpScheme::Https, "127.0.0.1:8443").unwrap();
        assert_eq!(ipv4.host(), &HttpHost::Ip("127.0.0.1".parse().unwrap()));
        assert_eq!(ipv4.port().get(), 8443);

        let ipv6 = HttpAuthority::parse(HttpScheme::Http, "[::1]:8080").unwrap();
        assert_eq!(ipv6.host(), &HttpHost::Ip("::1".parse().unwrap()));
        assert_eq!(ipv6.port().get(), 8080);

        let ipv6_default = HttpAuthority::parse(HttpScheme::Https, "[::1]").unwrap();
        assert_eq!(ipv6_default.port().get(), 443);

        // Legacy WHATWG shorthand IPv4 and punycode go through Url::parse
        // fallback.
        let shorthand = HttpAuthority::parse(HttpScheme::Http, "127.1").unwrap();
        assert_eq!(
            shorthand.host(),
            &HttpHost::Ip("127.0.0.1".parse().unwrap())
        );
        let idn = HttpAuthority::parse(HttpScheme::Https, "xn--bcher-kva.example").unwrap();
        assert_eq!(idn.port().get(), 443);

        assert!(HttpAuthority::parse(HttpScheme::Http, "example.com:0").is_err());
        assert!(HttpAuthority::parse(HttpScheme::Http, "user:pass@example.com").is_err());

        // HttpMethod and NormalizedHttpPath::Root serde round-trip and
        // ordering.
        let get = HttpMethod::parse("GET").unwrap();
        let custom = HttpMethod::parse("MKCOL").unwrap();
        assert!(get < custom);
        let json = serde_json::to_string(&get).unwrap();
        assert_eq!(serde_json::from_str::<HttpMethod>(&json).unwrap(), get);

        let root = NormalizedHttpPath::root();
        let sub = NormalizedHttpPath::parse("/a").unwrap();
        assert!(root < sub);
        let root_url = HttpUrl::from_typed(HttpScheme::Https, ipv4, HttpTarget::Path(root));
        let root_json = serde_json::to_string(&root_url).unwrap();
        assert_eq!(
            serde_json::from_str::<HttpUrl>(&root_json).unwrap(),
            root_url
        );
    }
}
