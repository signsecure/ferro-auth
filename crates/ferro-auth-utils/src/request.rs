//! Request cloning and header parsing helpers.
//!
//! Ported from `packages/better-auth/src/utils/request.ts`.

use http::{HeaderMap, Method, Uri, Version};

/// Lightweight HTTP request representation supporting safe cloning even when
/// a request body has already been consumed / locked.
#[derive(Debug)]
pub struct CloneableRequest {
    pub method: Method,
    pub url: String,
    pub headers: HeaderMap,
    pub version: Version,
    pub body: Vec<u8>,
    pub body_locked: bool,
}

impl CloneableRequest {
    pub fn new(method: Method, url: impl Into<String>) -> Self {
        Self {
            method,
            url: url.into(),
            headers: HeaderMap::new(),
            version: Version::HTTP_11,
            body: Vec::new(),
            body_locked: false,
        }
    }

    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    pub fn with_headers(mut self, headers: HeaderMap) -> Self {
        self.headers = headers;
        self
    }

    /// Attempts a full clone; returns `Err` when the body is locked/unusable.
    pub fn try_clone(&self) -> Result<Self, &'static str> {
        if self.body_locked {
            return Err("unusable");
        }
        Ok(Self {
            method: self.method.clone(),
            url: self.url.clone(),
            headers: self.headers.clone(),
            version: self.version,
            body: self.body.clone(),
            body_locked: false,
        })
    }

    pub fn body_as_str(&self) -> Result<&str, std::str::Utf8Error> {
        std::str::from_utf8(&self.body)
    }
}

/// Safely clones a request, falling back to a bodyless copy preserving method,
/// URL, headers, and version if cloning the body fails.
///
/// Mirrors `safeCloneRequest` from `packages/better-auth/src/utils/request.ts`.
pub fn safe_clone_request(request: Option<&CloneableRequest>) -> Option<CloneableRequest> {
    let req = request?;
    match req.try_clone() {
        Ok(cloned) => Some(cloned),
        Err(_) => Some(CloneableRequest {
            method: req.method.clone(),
            url: req.url.clone(),
            headers: req.headers.clone(),
            version: req.version,
            body: Vec::new(),
            body_locked: false,
        }),
    }
}

/// Safely clones an [`http::Request`], producing a bodyless `http::Request<Vec<u8>>`
/// if `clone_body` returns `None`.
pub fn safe_clone_http_request<B>(
    request: &http::Request<B>,
    clone_body: impl FnOnce(&B) -> Option<Vec<u8>>,
) -> http::Request<Vec<u8>> {
    let body = clone_body(request.body()).unwrap_or_default();
    let mut builder = http::Request::builder()
        .method(request.method().clone())
        .uri(request.uri().clone())
        .version(request.version());
    if let Some(headers) = builder.headers_mut() {
        *headers = request.headers().clone();
    }
    builder.body(body).expect("valid request components")
}

/// Extracted client metadata from standard HTTP request headers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedRequestHeaders {
    pub host: Option<String>,
    pub origin: Option<String>,
    pub referer: Option<String>,
    pub user_agent: Option<String>,
    pub sec_fetch_site: Option<String>,
    pub sec_fetch_mode: Option<String>,
    pub sec_fetch_dest: Option<String>,
    pub forwarded_host: Option<String>,
    pub forwarded_proto: Option<String>,
    pub forwarded_for: Option<String>,
}

/// Reads all values for `name` from `headers` and joins them with `", "`,
/// matching Web Fetch `Headers.get` semantics.
///
/// Returns `None` if the header is absent or if any header value is not valid UTF-8.
pub fn get_joined_header(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut parts = Vec::new();
    for val in headers.get_all(name) {
        let s = val.to_str().ok()?;
        parts.push(s);
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(", "))
    }
}

/// Extracts commonly used request headers into a structured [`ParsedRequestHeaders`].
pub fn parse_request_headers(headers: &HeaderMap) -> ParsedRequestHeaders {
    let get = |name: &str| get_joined_header(headers, name);
    ParsedRequestHeaders {
        host: get("host"),
        origin: get("origin"),
        referer: get("referer"),
        user_agent: get("user-agent"),
        sec_fetch_site: get("sec-fetch-site"),
        sec_fetch_mode: get("sec-fetch-mode"),
        sec_fetch_dest: get("sec-fetch-dest"),
        forwarded_host: get("x-forwarded-host"),
        forwarded_proto: get("x-forwarded-proto"),
        forwarded_for: get("x-forwarded-for"),
    }
}

/// Parses a URL string into an [`http::Uri`].
pub fn parse_uri(url: &str) -> Result<Uri, http::uri::InvalidUri> {
    url.parse::<Uri>()
}
