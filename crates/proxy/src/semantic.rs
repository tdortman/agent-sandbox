//! Protocol-independent HTTP values shared by proxy backends.
//!
//! This module deliberately does not depend on Rama, quinn, or socket types.

use std::borrow::Cow;

use agent_sandbox_core::{
    HttpAuthority, HttpMethod, HttpParseError, HttpRequest as CoreHttpRequest, HttpScheme,
    HttpSessionMetadata as CoreHttpSessionMetadata, HttpTarget, HttpUrl, NormalizedHttpPath,
};
use http::{HeaderMap, HeaderName, HeaderValue};

/// Whether a header must not be forwarded end to end.
///
/// The header is either a hop-by-hop field or a field named by the
/// connection header tokens of the message.
#[must_use]
pub fn is_hop_by_hop_header(name: &str, connection_tokens: &[&str]) -> bool {
    const HOP_BY_HOP: [&str; 8] = [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ];

    HOP_BY_HOP
        .iter()
        .any(|field| field.eq_ignore_ascii_case(name))
        || connection_tokens
            .iter()
            .any(|token| token.eq_ignore_ascii_case(name))
}

/// Whether `connection_values` contains a comma-separated token matching
/// `name` (case-insensitive) without allocating a `Vec`.
fn has_connection_token<'a>(
    connection_values: impl IntoIterator<Item = &'a str>,
    name: &str,
) -> bool {
    connection_values
        .into_iter()
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .any(|token| token.eq_ignore_ascii_case(name))
}

/// Whether `name` is a hop-by-hop header (fixed set or listed in
/// `connection_values`) without allocating a `Vec` of tokens.
#[must_use]
pub fn is_hop_by_hop_header_iter<'a>(
    name: &str,
    connection_values: impl IntoIterator<Item = &'a str>,
) -> bool {
    is_hop_by_hop_header(name, &[]) || has_connection_token(connection_values, name)
}

/// Remove `host`, fixed hop-by-hop headers, and any headers named in
/// `connection` from `headers` in place without allocating when no
/// `connection` header is present.
pub(crate) fn strip_hop_by_hop_and_host_in_place(headers: &mut HeaderMap) {
    const REMOVE: [&str; 9] = [
        "host",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ];
    if headers.contains_key("connection") {
        let mut to_remove = Vec::new();
        let conn_values = headers.get_all("connection");
        for (name, _) in headers.iter() {
            if has_connection_token(
                conn_values.iter().filter_map(|v| v.to_str().ok()),
                name.as_str(),
            ) {
                to_remove.push(name.clone());
            }
        }
        for name in to_remove {
            headers.remove(name);
        }
    }
    for name in REMOVE {
        headers.remove(name);
    }
}

/// Clone only end-to-end headers (excluding `host` and hop-by-hop headers).
#[must_use]
pub(crate) fn filtered_headers_clone(headers: &HeaderMap) -> HeaderMap {
    let has_connection = headers.contains_key("connection");
    let mut out = HeaderMap::with_capacity(headers.len());
    for (name, value) in headers {
        let s = name.as_str();
        if s == "host" || is_hop_by_hop_header(s, &[]) {
            continue;
        }
        if has_connection
            && has_connection_token(
                headers
                    .get_all("connection")
                    .iter()
                    .filter_map(|v| v.to_str().ok()),
                s,
            )
        {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    out
}

/// Build the end-to-end headers of one request, filtering hop-by-hop
/// fields and connection-header tokens.
#[must_use]
pub fn semantic_request_headers(headers: &HeaderMap) -> SemanticHeaders {
    let has_connection = headers.contains_key("connection");
    SemanticHeaders(
        headers
            .iter()
            .filter(|(name, _)| {
                let lower_hop = is_hop_by_hop_header(name.as_str(), &[]);
                !lower_hop
                    && (!has_connection
                        || !has_connection_token(
                            headers
                                .get_all("connection")
                                .iter()
                                .filter_map(|value| value.to_str().ok()),
                            name.as_str(),
                        ))
            })
            .map(|(name, value)| SemanticHeader {
                name: name.clone(),
                value: value.clone(),
            })
            .collect(),
    )
}

/// An ordered collection of validated end-to-end headers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SemanticHeaders(Vec<SemanticHeader>);

/// One validated end-to-end header field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticHeader {
    /// Lowercased field name.
    pub name: HeaderName,
    /// Opaque field value.
    pub value: HeaderValue,
}

impl SemanticHeaders {
    /// Create an empty header collection.
    #[must_use]
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// # Errors
    /// Returns an error for an invalid field name or value.
    pub fn try_push<V>(
        &mut self,
        name: &str,
        value: V,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
    where
        V: AsRef<[u8]>,
    {
        let name = HeaderName::from_bytes(name.as_bytes())?;
        let value = HeaderValue::from_bytes(value.as_ref())?;
        self.0.push(SemanticHeader { name, value });
        Ok(())
    }

    /// The headers as a slice, in insertion order.
    #[must_use]
    pub fn as_slice(&self) -> &[SemanticHeader] {
        &self.0
    }
}

/// A raw query without its leading `?`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RawQuery(Box<str>);

impl RawQuery {
    /// # Errors
    /// Returns [`ValueError::InvalidQuery`] for a fragment or control byte.
    pub fn parse(value: &str) -> Result<Self, ValueError> {
        if value
            .bytes()
            .any(|byte| byte == b'#' || byte < 0x20 || byte == 0x7F)
        {
            return Err(ValueError::InvalidQuery);
        }

        Ok(Self(value.into()))
    }

    /// The query string without its leading `?`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Optional session attribution for extended HTTP sessions.
///
/// The core type owns the wire shape and validation; the semantic request
/// carries it unchanged into policy requests.
pub type SessionMetadata = CoreHttpSessionMetadata;

/// A validated semantic HTTP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticRequest {
    method: HttpMethod,
    scheme: HttpScheme,
    authority_value: HttpAuthority,
    path: SemanticPath,
    raw_path: Option<Box<str>>,
    raw_query: Option<RawQuery>,
    session: Option<SessionMetadata>,
}

/// Input values for one semantic HTTP request.
pub struct SemanticRequestParts<'a> {
    /// The request method.
    pub method: &'a str,

    /// The URI scheme.
    pub scheme: &'a str,

    /// The request authority.
    pub authority: &'a str,

    /// The request path.
    pub path: &'a str,

    /// The raw (unparsed) query, without a leading `?`.
    pub raw_query: Option<&'a str>,

    /// Optional session attribution.
    pub session: Option<SessionMetadata>,
}

impl SemanticRequest {
    /// # Errors
    /// Returns [`SemanticRequestError`] when any request value is invalid.
    pub fn from_parts(parts: SemanticRequestParts<'_>) -> Result<Self, SemanticRequestError> {
        let scheme = HttpScheme::parse(parts.scheme)?;
        let authority_value = HttpAuthority::parse(scheme, parts.authority)?;
        Self::from_typed(
            parts.method,
            scheme,
            authority_value,
            parts.path,
            parts.raw_query,
            parts.session,
        )
    }

    /// Construct a [`SemanticRequest`] from an already-validated
    /// [`HttpAuthority`], avoiding re-parsing or authority string allocation.
    ///
    /// # Errors
    /// Returns [`SemanticRequestError`] when method, path, or query is invalid.
    pub fn from_typed(
        method: &str,
        scheme: HttpScheme,
        authority_value: HttpAuthority,
        path: &str,
        raw_query: Option<&str>,
        session: Option<SessionMetadata>,
    ) -> Result<Self, SemanticRequestError> {
        let method = HttpMethod::parse(method)?;
        let semantic_path = SemanticPath::parse(path, method.as_str())?;
        let raw_path = (path != semantic_path.as_str()).then(|| Box::from(path));
        let raw_query = raw_query.map(RawQuery::parse).transpose()?;

        Ok(Self {
            method,
            scheme,
            authority_value,
            path: semantic_path,
            raw_path,
            raw_query,
            session,
        })
    }

    /// Build the query-insensitive policy value used by the existing policy
    /// RPC.
    ///
    /// # Errors
    ///
    /// Returns [`HttpParseError`] when the normalized policy target is invalid.
    pub fn policy_request(&self) -> Result<CoreHttpRequest, HttpParseError> {
        let request = self.sessionless_policy_request();

        if let Some(session) = &self.session {
            return Ok(request.with_session(Some(session.clone())));
        }

        Ok(request)
    }

    /// [`Self::policy_request`] without the session attribution, for callers
    /// that only need the target.
    pub(crate) fn sessionless_policy_request(&self) -> CoreHttpRequest {
        let target = match &self.path.0 {
            SemanticPathValue::Asterisk => HttpTarget::Asterisk,
            SemanticPathValue::Path(normalized) => HttpTarget::Path(normalized.clone()),
        };
        CoreHttpRequest {
            method: self.method.clone(),
            url: HttpUrl::from_typed(self.scheme, self.authority_value.clone(), target),
            session: None,
        }
    }

    fn raw_path_str(&self) -> &str {
        self.raw_path
            .as_deref()
            .unwrap_or_else(|| self.path.as_str())
    }

    /// The raw path and query as forwarded to the upstream, preserving the
    /// original un-normalized path.
    #[must_use]
    pub fn forwarding_target(&self) -> Cow<'_, str> {
        let raw_path = self.raw_path_str();
        self.raw_query
            .as_ref()
            .map_or(Cow::Borrowed(raw_path), |query| {
                let mut out = String::with_capacity(raw_path.len() + 1 + query.as_str().len());
                out.push_str(raw_path);
                out.push('?');
                out.push_str(query.as_str());
                Cow::Owned(out)
            })
    }

    /// Length in bytes of [`Self::forwarding_target`].
    #[must_use]
    pub fn forwarding_target_len(&self) -> usize {
        self.raw_path_str().len()
            + self
                .raw_query
                .as_ref()
                .map_or(0, |query| 1 + query.as_str().len())
    }

    /// Append [`Self::forwarding_target`] directly to `out`.
    pub fn write_forwarding_target(&self, out: &mut String) {
        out.push_str(self.raw_path_str());
        if let Some(query) = &self.raw_query {
            out.push('?');
            out.push_str(query.as_str());
        }
    }

    /// The request method.
    #[must_use]
    pub const fn method(&self) -> &HttpMethod {
        &self.method
    }

    /// Write the canonical request authority (omitting the scheme's default
    /// port) into `buf` without heap allocation.
    pub fn write_canonical_authority<'a>(
        &self,
        buf: &'a mut agent_sandbox_core::StackBuf<260>,
    ) -> &'a str {
        use std::fmt::Write as _;
        if self.authority_value.host().is_ipv6() {
            let _ = write!(buf, "[{}]", self.authority_value.host());
        } else {
            let _ = write!(buf, "{}", self.authority_value.host());
        }
        if !self.authority_value.is_default_port(self.scheme) {
            let _ = write!(buf, ":{}", self.authority_value.port_number());
        }
        buf.as_str().unwrap_or("")
    }

    /// The canonical request authority as an owned string (omitting the
    /// scheme's default port).
    #[must_use]
    pub fn canonical_authority_string(&self) -> String {
        canonical_authority(self.scheme, &self.authority_value)
    }

    /// The optional session attribution.
    #[must_use]
    pub const fn session(&self) -> Option<&SessionMetadata> {
        self.session.as_ref()
    }
}

/// The normalized request path, or the asterisk-form OPTIONS target.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SemanticPath(SemanticPathValue);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum SemanticPathValue {
    Path(NormalizedHttpPath),
    Asterisk,
}

impl SemanticPath {
    fn parse(value: &str, method: &str) -> Result<Self, SemanticRequestError> {
        if value == "*" {
            if method != "OPTIONS" {
                return Err(SemanticRequestError::AsteriskRequiresOptions);
            }

            return Ok(Self(SemanticPathValue::Asterisk));
        }

        let normalized = NormalizedHttpPath::parse(value)?;
        Ok(Self(SemanticPathValue::Path(normalized)))
    }

    fn as_str(&self) -> &str {
        match &self.0 {
            SemanticPathValue::Path(value) => value.as_str(),
            SemanticPathValue::Asterisk => "*",
        }
    }

    /// The path as a string, borrowing `raw_path` when normalization kept it
    /// unchanged.
    #[must_use]
    pub fn as_str_with_raw<'a>(&'a self, _raw_path: &'a str) -> &'a str {
        self.as_str()
    }
}

/// Validation failure for a semantic value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ValueError {
    /// The raw query contains a fragment or control byte.
    #[error("invalid raw query")]
    InvalidQuery,
}

/// Failure constructing a semantic HTTP request.
#[derive(Debug, thiserror::Error)]
pub enum SemanticRequestError {
    /// A request value failed to parse.
    #[error(transparent)]
    Parse(#[from] HttpParseError),

    /// The raw query is invalid.
    #[error(transparent)]
    Query(#[from] ValueError),

    /// The asterisk request target is only valid for `OPTIONS`.
    #[error("OPTIONS is required for the asterisk request target")]
    AsteriskRequiresOptions,
}

fn canonical_authority(scheme: HttpScheme, authority: &HttpAuthority) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(48);
    if authority.host().is_ipv6() {
        let _ = write!(&mut out, "[{}]", authority.host());
    } else {
        let _ = write!(&mut out, "{}", authority.host());
    }
    if !authority.is_default_port(scheme) {
        let _ = write!(&mut out, ":{}", authority.port_number());
    }
    out
}
