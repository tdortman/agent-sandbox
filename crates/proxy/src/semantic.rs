//! Protocol-independent HTTP values shared by proxy backends.
//!
//! This module deliberately does not depend on Rama, quinn, or socket types.

use std::borrow::Cow;

use agent_sandbox_core::{
    HttpAuthority, HttpMethod, HttpParseError, HttpRequest as CoreHttpRequest, HttpScheme,
    HttpSessionMetadata as CoreHttpSessionMetadata,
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

/// The tokens named by `Connection` header values, borrowed from them.
#[must_use]
pub fn connection_tokens<'a>(values: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
    values
        .into_iter()
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .collect()
}

/// Build the end-to-end headers of one request, filtering hop-by-hop
/// fields and connection-header tokens.
#[must_use]
pub fn semantic_request_headers(headers: &HeaderMap) -> SemanticHeaders {
    let connection_tokens = connection_tokens(
        headers
            .get_all("connection")
            .iter()
            .filter_map(|value| value.to_str().ok()),
    );

    SemanticHeaders(
        headers
            .iter()
            .filter(|(name, _)| !is_hop_by_hop_header(name.as_str(), &connection_tokens))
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
    authority: Box<str>,
    path: SemanticPath,
    raw_path: Box<str>,
    raw_query: Option<RawQuery>,
    headers: SemanticHeaders,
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

    /// The validated end-to-end request headers.
    pub headers: SemanticHeaders,

    /// Optional session attribution.
    pub session: Option<SessionMetadata>,
}

impl SemanticRequest {
    /// # Errors
    /// Returns [`SemanticRequestError`] when any request value is invalid.
    pub fn from_parts(parts: SemanticRequestParts<'_>) -> Result<Self, SemanticRequestError> {
        let method = HttpMethod::parse(parts.method)?;
        let scheme = HttpScheme::parse(parts.scheme)?;
        let authority_value = HttpAuthority::parse(scheme, parts.authority)?;
        let authority = canonical_authority(scheme, &authority_value).into_boxed_str();
        let semantic_path = SemanticPath::parse(parts.path, method.as_str())?;
        let raw_query = parts.raw_query.map(RawQuery::parse).transpose()?;

        Ok(Self {
            method,
            scheme,
            authority,
            path: semantic_path,
            raw_path: parts.path.into(),
            raw_query,
            headers: parts.headers,
            session: parts.session,
        })
    }

    /// Build the query-insensitive policy value used by the existing policy
    /// RPC.
    ///
    /// # Errors
    ///
    /// Returns [`HttpParseError`] when the normalized policy target is invalid.
    pub fn policy_request(&self) -> Result<CoreHttpRequest, HttpParseError> {
        let request = self.sessionless_policy_request()?;

        if let Some(session) = &self.session {
            return Ok(request.with_session(Some(session.clone())));
        }

        Ok(request)
    }

    /// [`Self::policy_request`] without the session attribution, for callers
    /// that only need the target.
    ///
    /// # Errors
    ///
    /// Returns [`HttpParseError`] when the normalized policy target is invalid.
    pub(crate) fn sessionless_policy_request(&self) -> Result<CoreHttpRequest, HttpParseError> {
        CoreHttpRequest::from_parts(
            self.method.as_str(),
            self.scheme.as_str(),
            &self.authority,
            self.path.as_str(),
        )
    }

    /// The raw path and query as forwarded to the upstream, preserving the
    /// original un-normalized path.
    #[must_use]
    pub fn forwarding_target(&self) -> Cow<'_, str> {
        self.raw_query
            .as_ref()
            .map_or(Cow::Borrowed(&*self.raw_path), |query| {
                Cow::Owned(format!("{}?{}", self.raw_path, query.as_str()))
            })
    }

    /// The request method.
    #[must_use]
    pub const fn method(&self) -> &HttpMethod {
        &self.method
    }

    /// The canonical request authority.
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// The validated end-to-end request headers.
    #[must_use]
    pub const fn headers(&self) -> &SemanticHeaders {
        &self.headers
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
    Path(Box<str>),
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

        let normalized = agent_sandbox_core::NormalizedHttpPath::parse(value)?;
        Ok(Self(SemanticPathValue::Path(normalized.as_str().into())))
    }

    /// The path as a string: normalized, or `*` for asterisk-form.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match &self.0 {
            SemanticPathValue::Path(value) => value,
            SemanticPathValue::Asterisk => "*",
        }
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
    let host = if authority.host().is_ipv6() {
        format!("[{}]", authority.host())
    } else {
        authority.host().to_string()
    };

    if authority.is_default_port(scheme) {
        host
    } else {
        format!("{host}:{}", authority.port_number())
    }
}
