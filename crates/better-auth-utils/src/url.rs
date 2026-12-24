//! URL normalization, base URL resolution, proxy header validation, and trusted origin matching.
//!
//! Ported from:
//! - `packages/core/src/utils/url.ts`
//! - `packages/better-auth/src/utils/url.ts`
//! - `packages/better-auth/src/auth/trusted-origins.ts`
//! - `packages/better-auth/src/context/helpers.ts` (`getTrustedOrigins`)

use std::sync::{Arc, LazyLock};

use http::HeaderMap;
use percent_encoding::percent_decode_str;
use regex::Regex;
use url::Url;

use crate::error::UtilsError;
use crate::host::is_loopback_host;
use crate::ip::is_ipv4;
use crate::request::get_joined_header;
use crate::wildcard::wildcard_match;

const URL_REFERENCE_ORIGIN: &str = "https://better-auth.invalid";

/// Schemes that execute or embed code when navigated to or accepted as a redirect target.
pub const DANGEROUS_URL_SCHEMES: &[&str] = &["javascript:", "data:", "vbscript:"];

static HOSTNAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*(:[0-9]{1,5})?$").unwrap()
});
static IPV4_HOST_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([0-9]{1,3}\.){3}[0-9]{1,3}(:[0-9]{1,5})?$").unwrap());
static IPV6_HOST_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\[[0-9a-fA-F:]+\](:[0-9]{1,5})?$").unwrap());
static LOCALHOST_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^localhost(:[0-9]{1,5})?$").unwrap());
static ENCODED_PATH_SEPARATOR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"%2[fF]|%5[cC]").unwrap());

/// Normalizes a request pathname by removing the `base_path` prefix and trailing slashes.
/// Returns `"/"` if URL parsing fails.
pub fn normalize_pathname(request_url: &str, base_path: &str) -> String {
    let parsed = match Url::parse(request_url) {
        Ok(u) => u,
        Err(_) => return "/".to_string(),
    };
    let trimmed_path = parsed.path().trim_end_matches('/');
    let pathname = if trimmed_path.is_empty() {
        "/"
    } else {
        trimmed_path
    };

    let normalized_base_path = base_path.trim_end_matches('/');
    if normalized_base_path.is_empty() {
        return pathname.to_string();
    }

    if pathname == normalized_base_path {
        return "/".to_string();
    }

    if let Some(rest) = pathname.strip_prefix(normalized_base_path)
        && rest.starts_with('/')
    {
        let stripped = rest.trim_end_matches('/');
        return if stripped.is_empty() {
            "/".to_string()
        } else {
            stripped.to_string()
        };
    }

    pathname.to_string()
}

/// Appends query parameters before the fragment of an absolute or root-relative URL.
/// Existing query text is retained without parsing it into name-value pairs.
///
/// Uses `application/x-www-form-urlencoded` encoding (matching `URLSearchParams.toString()`).
pub fn append_query_params<K, V, I>(input: &str, params: I) -> Result<String, UtilsError>
where
    K: AsRef<str>,
    V: AsRef<str>,
    I: IntoIterator<Item = (K, V)>,
{
    let relative = input.starts_with('/');
    let has_authority_prefix = input.starts_with("//") || input.starts_with("/\\");
    if has_authority_prefix {
        return Err(UtilsError::InvalidRelativeUrl);
    }

    let mut parsed_url = if relative {
        let base = Url::parse(URL_REFERENCE_ORIGIN).expect("static reference origin is valid");
        base.join(input)
            .map_err(|_| UtilsError::InvalidRelativeUrl)?
    } else {
        Url::parse(input).map_err(|_| UtilsError::InvalidRelativeUrl)?
    };

    if relative && parsed_url.origin().ascii_serialization() != URL_REFERENCE_ORIGIN {
        return Err(UtilsError::InvalidRelativeUrl);
    }

    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in params {
        serializer.append_pair(k.as_ref(), v.as_ref());
    }
    let query = serializer.finish();
    if query.is_empty() {
        return Ok(input.to_string());
    }

    let new_query = match parsed_url.query() {
        Some(existing) if !existing.is_empty() => {
            if existing.ends_with('&') {
                format!("{existing}{query}")
            } else {
                format!("{existing}&{query}")
            }
        }
        _ => query,
    };
    parsed_url.set_query(Some(&new_query));

    let href = parsed_url.as_str();
    if relative {
        let origin = parsed_url.origin().ascii_serialization();
        Ok(href[origin.len()..].to_string())
    } else {
        Ok(href.to_string())
    }
}

/// Returns `false` only when `value` is an absolute URL using a dangerous scheme
/// (`javascript:`, `data:`, `vbscript:`). Relative URLs and safe absolute schemes return `true`.
pub fn is_safe_url_scheme(value: &str) -> bool {
    let Ok(parsed) = Url::parse(value) else {
        return true;
    };
    let proto = format!("{}:", parsed.scheme());
    !DANGEROUS_URL_SCHEMES.contains(&proto.as_str())
}

/// Trims trailing `'/'` characters from `value` in O(k) without regex backtracking.
pub fn trim_trailing_slashes(value: &str) -> &str {
    value.trim_end_matches('/')
}

fn is_loopback_for_dev_scheme(host: &str) -> bool {
    // Strip trailing `:digits` port
    let without_port = match host.rfind(':') {
        Some(idx)
            if !host[idx + 1..].is_empty()
                && host[idx + 1..].bytes().all(|b| b.is_ascii_digit())
                && (!host.starts_with('[') || host[..idx].ends_with(']')) =>
        {
            &host[..idx]
        }
        _ => host,
    };
    let hostname = without_port
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(without_port)
        .to_ascii_lowercase();
    hostname == "localhost"
        || hostname.ends_with(".localhost")
        || hostname == "::1"
        || hostname.starts_with("127.")
}

fn assert_has_protocol(url_str: &str) -> Result<Url, UtilsError> {
    let parsed = Url::parse(url_str).map_err(|_| {
        UtilsError::InvalidUrl(format!(
            "Invalid base URL: {url_str}. Please provide a valid base URL."
        ))
    })?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(UtilsError::InvalidUrl(format!(
            "Invalid base URL: {url_str}. URL must include 'http://' or 'https://'"
        )));
    }
    Ok(parsed)
}

fn with_path(url_str: &str, path: Option<&str>) -> Result<String, UtilsError> {
    let parsed = assert_has_protocol(url_str)?;
    let pathname = trim_trailing_slashes(parsed.path());
    let has_path = !pathname.is_empty() && pathname != "/";
    if has_path {
        return Ok(url_str.to_string());
    }

    let trimmed_url = trim_trailing_slashes(url_str);
    let effective_path = path.unwrap_or("/api/auth");
    if effective_path.is_empty() || effective_path == "/" {
        return Ok(trimmed_url.to_string());
    }

    if effective_path.starts_with('/') {
        Ok(format!("{trimmed_url}{effective_path}"))
    } else {
        Ok(format!("{trimmed_url}/{effective_path}"))
    }
}

/// Type of proxy header being validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyHeaderType {
    Host,
    Proto,
}

/// Validates an `x-forwarded-host` / `host` or `x-forwarded-proto` header value.
pub fn validate_proxy_header(header: &str, header_type: ProxyHeaderType) -> bool {
    if header.trim().is_empty() {
        return false;
    }

    match header_type {
        ProxyHeaderType::Proto => header == "http" || header == "https",
        ProxyHeaderType::Host => {
            let lower = header.to_ascii_lowercase();
            if header.contains("..")
                || header.contains('\0')
                || header.chars().any(char::is_whitespace)
                || header.starts_with('.')
                || header.contains(['<', '>', '\'', '"'])
                || lower.contains("javascript:")
                || lower.contains("file:")
                || lower.contains("data:")
            {
                return false;
            }

            HOSTNAME_RE.is_match(header)
                || IPV4_HOST_RE.is_match(header)
                || IPV6_HOST_RE.is_match(header)
                || LOCALHOST_RE.is_match(header)
        }
    }
}

/// Returns the origin of a URL (e.g. `"https://example.com:8080"`), or `None` for invalid or
/// opaque-origin URLs (e.g. `exp://`, `myapp://`).
pub fn get_origin(url_str: &str) -> Option<String> {
    let parsed = Url::parse(url_str).ok()?;
    let origin = parsed.origin().ascii_serialization();
    if origin == "null" { None } else { Some(origin) }
}

/// Returns the protocol of a URL with trailing colon (e.g. `"https:"`), or `None` if invalid.
pub fn get_protocol(url_str: &str) -> Option<String> {
    let parsed = Url::parse(url_str).ok()?;
    Some(format!("{}:", parsed.scheme()))
}

/// Returns the host (hostname + non-default port) of a URL, or `None` if invalid or empty.
pub fn get_host(url_str: &str) -> Option<String> {
    let parsed = Url::parse(url_str).ok()?;
    let host = parsed.host_str()?;
    if host.is_empty() {
        return None;
    }
    match parsed.port() {
        Some(port) => Some(format!("{host}:{port}")),
        None => Some(host.to_string()),
    }
}

/// Protocol setting for dynamic base URL resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaseUrlProtocol {
    Http,
    Https,
    Auto,
}

impl BaseUrlProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Auto => "auto",
        }
    }
}

/// Dynamic base URL configuration supporting multiple allowed host patterns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicBaseUrlConfig {
    pub allowed_hosts: Vec<String>,
    pub protocol: Option<BaseUrlProtocol>,
    pub fallback: Option<String>,
}

/// Base URL configuration (either a static URL string or a dynamic host-allowlist config).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaseUrlConfig {
    Static(String),
    Dynamic(DynamicBaseUrlConfig),
}

/// Checks if a [`BaseUrlConfig`] is dynamic.
pub fn is_dynamic_base_url_config(config: Option<&BaseUrlConfig>) -> bool {
    matches!(config, Some(BaseUrlConfig::Dynamic(_)))
}

/// Incoming request or headers source used for host/protocol/base URL resolution.
#[derive(Debug, Clone)]
pub enum UrlRequestSource {
    Request { url: String, headers: HeaderMap },
    Headers(HeaderMap),
}

impl UrlRequestSource {
    pub fn from_request(url: impl Into<String>, headers: HeaderMap) -> Self {
        Self::Request {
            url: url.into(),
            headers,
        }
    }

    pub fn headers(&self) -> &HeaderMap {
        match self {
            Self::Request { headers, .. } | Self::Headers(headers) => headers,
        }
    }

    pub fn url(&self) -> Option<&str> {
        match self {
            Self::Request { url, .. } => Some(url.as_str()),
            Self::Headers(_) => None,
        }
    }
}

fn load_base_url_from_env() -> Option<String> {
    for key in [
        "BETTER_AUTH_URL",
        "NEXT_PUBLIC_BETTER_AUTH_URL",
        "PUBLIC_BETTER_AUTH_URL",
        "NUXT_PUBLIC_BETTER_AUTH_URL",
        "NUXT_PUBLIC_AUTH_URL",
    ] {
        if let Ok(val) = std::env::var(key)
            && !val.is_empty()
        {
            return Some(val);
        }
    }
    if let Ok(val) = std::env::var("BASE_URL")
        && !val.is_empty()
        && val != "/"
    {
        return Some(val);
    }
    None
}

/// Resolves the base URL from explicit URL, environment variables, proxy headers, or request origin.
pub fn get_base_url(
    url_str: Option<&str>,
    path: Option<&str>,
    request: Option<&UrlRequestSource>,
    load_env: bool,
    trusted_proxy_headers: bool,
) -> Result<Option<String>, UtilsError> {
    if let Some(u) = url_str
        && !u.is_empty()
    {
        return with_path(u, path).map(Some);
    }

    if load_env && let Some(from_env) = load_base_url_from_env() {
        return with_path(&from_env, path).map(Some);
    }

    if let Some(req) = request {
        let headers = req.headers();
        if trusted_proxy_headers
            && let (Some(forwarded_host), Some(forwarded_proto)) = (
                get_joined_header(headers, "x-forwarded-host"),
                get_joined_header(headers, "x-forwarded-proto"),
            )
            && validate_proxy_header(&forwarded_proto, ProxyHeaderType::Proto)
            && validate_proxy_header(&forwarded_host, ProxyHeaderType::Host)
            && let Ok(resolved) = with_path(&format!("{forwarded_proto}://{forwarded_host}"), path)
        {
            return Ok(Some(resolved));
        }

        if let Some(req_url) = req.url() {
            let origin = get_origin(req_url).ok_or_else(|| {
                UtilsError::InvalidUrl(
                    "Could not get origin from request. Please provide a valid base URL."
                        .to_string(),
                )
            })?;
            return with_path(&origin, path).map(Some);
        }
    }

    Ok(None)
}

/// Extracts the host from a [`UrlRequestSource`].
/// Honors `x-forwarded-host` only when `trusted_proxy_headers` is `true`,
/// then falls back to the `host` header and finally the request URL.
pub fn get_host_from_source(
    source: &UrlRequestSource,
    trusted_proxy_headers: bool,
) -> Option<String> {
    let headers = source.headers();

    if trusted_proxy_headers
        && let Some(forwarded_host) = get_joined_header(headers, "x-forwarded-host")
        && validate_proxy_header(&forwarded_host, ProxyHeaderType::Host)
    {
        return Some(forwarded_host);
    }

    if let Some(host) = get_joined_header(headers, "host")
        && validate_proxy_header(&host, ProxyHeaderType::Host)
    {
        return Some(host);
    }

    if let Some(req_url) = source.url() {
        return get_host(req_url);
    }

    None
}

/// Extracts the protocol (`"http"` or `"https"`) from a [`UrlRequestSource`].
pub fn get_protocol_from_source(
    source: &UrlRequestSource,
    config_protocol: Option<BaseUrlProtocol>,
    trusted_proxy_headers: bool,
) -> &'static str {
    match config_protocol {
        Some(BaseUrlProtocol::Http) => return "http",
        Some(BaseUrlProtocol::Https) => return "https",
        Some(BaseUrlProtocol::Auto) | None => {}
    }

    let headers = source.headers();
    if trusted_proxy_headers
        && let Some(forwarded_proto) = get_joined_header(headers, "x-forwarded-proto")
        && validate_proxy_header(&forwarded_proto, ProxyHeaderType::Proto)
    {
        return if forwarded_proto == "http" {
            "http"
        } else {
            "https"
        };
    }

    if let Some(req_url) = source.url()
        && let Ok(parsed) = Url::parse(req_url)
    {
        if parsed.scheme() == "http" {
            return "http";
        }
        if parsed.scheme() == "https" {
            return "https";
        }
    }

    if let Some(host) = get_host_from_source(source, trusted_proxy_headers)
        && is_loopback_for_dev_scheme(&host)
    {
        return "http";
    }

    "https"
}

fn strip_protocol_and_path(value: &str) -> String {
    let without_proto = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
        .unwrap_or(value);
    without_proto
        .split('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// Matches a hostname against a host pattern (supporting `*` and `?` wildcards).
pub fn matches_host_pattern(host: &str, pattern: &str) -> bool {
    if host.is_empty() || pattern.is_empty() {
        return false;
    }

    let normalized_host = strip_protocol_and_path(host);
    let normalized_pattern = strip_protocol_and_path(pattern);

    if normalized_pattern.contains('*') || normalized_pattern.contains('?') {
        wildcard_match(&normalized_pattern).is_match(&normalized_host)
    } else {
        normalized_host == normalized_pattern
    }
}

/// Resolves the base URL from a dynamic config based on the incoming request/headers.
pub fn resolve_dynamic_base_url(
    config: &DynamicBaseUrlConfig,
    source: &UrlRequestSource,
    base_path: &str,
    trusted_proxy_headers: bool,
) -> Result<String, UtilsError> {
    let Some(host) = get_host_from_source(source, trusted_proxy_headers) else {
        if let Some(ref fallback) = config.fallback {
            return with_path(fallback, Some(base_path));
        }
        return Err(UtilsError::MissingHost);
    };

    let is_allowed = config
        .allowed_hosts
        .iter()
        .any(|pattern| matches_host_pattern(&host, pattern));

    if is_allowed {
        let protocol = get_protocol_from_source(source, config.protocol, trusted_proxy_headers);
        return with_path(&format!("{protocol}://{host}"), Some(base_path));
    }

    if let Some(ref fallback) = config.fallback {
        return with_path(fallback, Some(base_path));
    }

    Err(UtilsError::HostNotAllowed {
        host,
        allowed: config.allowed_hosts.join(", "),
    })
}

/// Resolves the base URL from either static or dynamic configuration.
pub fn resolve_base_url(
    config: Option<&BaseUrlConfig>,
    base_path: &str,
    source: Option<&UrlRequestSource>,
    load_env: bool,
    trusted_proxy_headers: bool,
) -> Result<Option<String>, UtilsError> {
    match config {
        Some(BaseUrlConfig::Dynamic(dyn_cfg)) => {
            if let Some(src) = source {
                return resolve_dynamic_base_url(dyn_cfg, src, base_path, trusted_proxy_headers)
                    .map(Some);
            }
            if let Some(ref fallback) = dyn_cfg.fallback {
                return with_path(fallback, Some(base_path)).map(Some);
            }
            get_base_url(None, Some(base_path), None, load_env, trusted_proxy_headers)
        }
        Some(BaseUrlConfig::Static(static_url)) => {
            let req = source.filter(|s| matches!(s, UrlRequestSource::Request { .. }));
            get_base_url(
                Some(static_url.as_str()),
                Some(base_path),
                req,
                load_env,
                trusted_proxy_headers,
            )
        }
        None => {
            let req = source.filter(|s| matches!(s, UrlRequestSource::Request { .. }));
            get_base_url(None, Some(base_path), req, load_env, trusted_proxy_headers)
        }
    }
}

// ---------------------------------------------------------------------------
// Trusted Origins Matching (ported from `packages/better-auth/src/auth/trusted-origins.ts`)
// ---------------------------------------------------------------------------

/// Settings controlling origin pattern matching.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OriginMatchSettings {
    pub allow_relative_paths: bool,
}

fn contains_control_char(s: &str) -> bool {
    s.chars()
        .any(|c| ('\u{0000}'..='\u{001f}').contains(&c) || ('\u{007f}'..='\u{009f}').contains(&c))
}

fn is_ip_wildcard_host_pattern(pattern_host: &str) -> bool {
    !pattern_host.is_empty()
        && pattern_host.chars().any(|c| c.is_ascii_digit())
        && pattern_host
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '*' | '?' | '.'))
}

fn is_allowed_ipv4_host(pattern_authority: &str, authority: &str) -> bool {
    let pattern_host = pattern_authority.split(':').next().unwrap_or("");
    if !is_ip_wildcard_host_pattern(pattern_host) {
        return true;
    }
    let host = authority.split(':').next().unwrap_or("");
    is_ipv4(host)
}

fn normalize_custom_path(path: &str) -> String {
    let decoded = percent_decode_str(path)
        .decode_utf8()
        .map(|s| s.into_owned())
        .unwrap_or_else(|_| path.to_string());

    let mut segments: Vec<&str> = Vec::new();
    for segment in decoded.split('/') {
        if segment == ".." {
            segments.pop();
        } else if segment != "." && !segment.is_empty() {
            segments.push(segment);
        }
    }
    if segments.is_empty() {
        String::new()
    } else {
        format!("/{}", segments.join("/"))
    }
}

struct ParsedCustomSchemeOrigin {
    scheme: String,
    authority: String,
    path: String,
}

fn parse_custom_scheme_origin(
    value: &str,
    wildcard_pattern: bool,
) -> Option<ParsedCustomSchemeOrigin> {
    if contains_control_char(value) {
        return None;
    }
    let scheme_end = value.find(':')?;
    if scheme_end == 0 {
        return None;
    }
    let scheme = value[..scheme_end].to_ascii_lowercase();
    let mut rest = &value[scheme_end + 1..];
    let mut authority = "";
    if let Some(after_slashes) = rest.strip_prefix("//") {
        rest = after_slashes;
        let authority_end = if wildcard_pattern {
            rest.find(['/', '#'])
        } else {
            rest.find(['/', '?', '#'])
        };
        match authority_end {
            None => {
                authority = rest;
                rest = "";
            }
            Some(idx) => {
                authority = &rest[..idx];
                rest = &rest[idx..];
            }
        }
    }
    let path_end = if wildcard_pattern {
        rest.find('#')
    } else {
        rest.find(['?', '#'])
    };
    let raw_path = match path_end {
        None => rest,
        Some(idx) => &rest[..idx],
    };
    let path = normalize_custom_path(raw_path);
    Some(ParsedCustomSchemeOrigin {
        scheme,
        authority: authority.to_ascii_lowercase(),
        path,
    })
}

/// Validates root-relative redirects against ambiguous browser and router parsing.
pub fn is_safe_relative_url(value: &str) -> bool {
    if !value.starts_with('/')
        || value.starts_with("//")
        || value.contains('\\')
        || contains_control_char(value)
    {
        return false;
    }

    let path = match value.find(['?', '#']) {
        Some(idx) => &value[..idx],
        None => value,
    };
    if ENCODED_PATH_SEPARATOR_RE.is_match(path) {
        return false;
    }

    let Ok(base) = Url::parse(URL_REFERENCE_ORIGIN) else {
        return false;
    };
    match base.join(value) {
        Ok(resolved) => resolved.origin().ascii_serialization() == URL_REFERENCE_ORIGIN,
        Err(_) => false,
    }
}

/// Matches `url` against an origin or origin pattern (including wildcards, custom schemes,
/// and optionally root-relative paths).
pub fn matches_origin_pattern(
    url_str: &str,
    pattern: &str,
    settings: Option<OriginMatchSettings>,
) -> bool {
    if url_str.starts_with('/') {
        return settings.is_some_and(|s| s.allow_relative_paths) && is_safe_relative_url(url_str);
    }

    let has_wildcard = pattern.contains('*') || pattern.contains('?');
    if has_wildcard && !pattern.contains("://") {
        let Some(host) = get_host(url_str) else {
            return false;
        };
        return wildcard_match(pattern).is_match(&host) && is_allowed_ipv4_host(pattern, &host);
    }

    let protocol = get_protocol(url_str);
    if matches!(protocol.as_deref(), Some("http:") | Some("https:") | None) {
        if !has_wildcard {
            return get_origin(url_str).as_deref() == Some(pattern);
        }
        let Some(origin) = get_origin(url_str) else {
            return false;
        };
        if !wildcard_match(pattern).is_match(&origin) {
            return false;
        }
        let pattern_after = pattern
            .find("://")
            .map(|i| &pattern[i + 3..])
            .unwrap_or(pattern);
        let origin_after = origin
            .find("://")
            .map(|i| &origin[i + 3..])
            .unwrap_or(&origin);
        return is_allowed_ipv4_host(pattern_after, origin_after);
    }

    // Custom schemes (e.g. myapp://, exp://)
    let Some(parsed) = parse_custom_scheme_origin(url_str, false) else {
        return false;
    };
    let Some(parsed_pattern) = parse_custom_scheme_origin(pattern, has_wildcard) else {
        return false;
    };
    if parsed.scheme != parsed_pattern.scheme {
        return false;
    }

    if has_wildcard {
        if parsed.authority.contains('@') {
            return false;
        }
        if !parsed_pattern.authority.is_empty()
            && !(wildcard_match(&parsed_pattern.authority).is_match(&parsed.authority)
                && is_allowed_ipv4_host(&parsed_pattern.authority, &parsed.authority))
        {
            return false;
        }
        if parsed_pattern.path.is_empty() {
            return true;
        }
        let sample_path = if parsed.path.is_empty() {
            "/"
        } else {
            &parsed.path
        };
        return wildcard_match(&parsed_pattern.path).is_match(sample_path);
    }

    if !parsed_pattern.authority.is_empty() && parsed.authority != parsed_pattern.authority {
        return false;
    }
    if parsed_pattern.path.is_empty() {
        return true;
    }
    parsed.path == parsed_pattern.path
        || parsed
            .path
            .starts_with(&format!("{}/", parsed_pattern.path))
}

/// Checks whether `url_str` matches any origin pattern in `trusted_origins`.
///
/// Matches upstream `trustedOrigins.some((origin) => matchesOriginPattern(url, origin, settings))`:
/// an empty `trusted_origins` slice always returns `false`, even for relative URLs.
pub fn is_trusted_origin<S: AsRef<str>>(
    url_str: &str,
    trusted_origins: &[S],
    settings: Option<OriginMatchSettings>,
) -> bool {
    trusted_origins
        .iter()
        .any(|pattern| matches_origin_pattern(url_str, pattern.as_ref(), settings))
}

/// Callback returning dynamically computed trusted origins for a request.
pub type DynamicTrustedOriginsFn =
    Arc<dyn Fn(Option<&UrlRequestSource>) -> Vec<String> + Send + Sync>;

/// Trusted origins configuration source: either a static list or a dynamic callback.
#[derive(Clone)]
pub enum TrustedOriginsConfig {
    Static(Vec<String>),
    Dynamic(DynamicTrustedOriginsFn),
}

impl TrustedOriginsConfig {
    /// Evaluates this trusted origins source for an optional incoming request.
    pub fn resolve(&self, request: Option<&UrlRequestSource>) -> Vec<String> {
        match self {
            Self::Static(list) => list.iter().filter(|s| !s.is_empty()).cloned().collect(),
            Self::Dynamic(f) => f(request).into_iter().filter(|s| !s.is_empty()).collect(),
        }
    }
}

/// Merges user-configured and plugin-provided [`TrustedOriginsConfig`] sources into one,
/// mirroring `runPluginInit` in `packages/better-auth/src/context/helpers.ts`.
pub fn merge_trusted_origins(sources: Vec<TrustedOriginsConfig>) -> TrustedOriginsConfig {
    let mut static_origins = Vec::new();
    let mut dynamic_sources = Vec::new();

    for src in sources {
        match src {
            TrustedOriginsConfig::Static(list) => {
                for o in list {
                    if !o.is_empty() {
                        static_origins.push(o);
                    }
                }
            }
            TrustedOriginsConfig::Dynamic(f) => dynamic_sources.push(f),
        }
    }

    if dynamic_sources.is_empty() {
        return TrustedOriginsConfig::Static(static_origins);
    }

    TrustedOriginsConfig::Dynamic(Arc::new(move |request| {
        let mut out = static_origins.clone();
        for f in &dynamic_sources {
            for o in f(request) {
                if !o.is_empty() {
                    out.push(o);
                }
            }
        }
        out
    }))
}

/// Computes the list of trusted origins from base URL configuration, static/dynamic
/// trusted origins, and environment trusted origins (`BETTER_AUTH_URL` and
/// `BETTER_AUTH_TRUSTED_ORIGINS`).
///
/// Mirrors `getTrustedOrigins` from `packages/better-auth/src/context/helpers.ts`.
pub fn get_trusted_origins_with_config(
    base_url: Option<&BaseUrlConfig>,
    base_path: Option<&str>,
    trusted_origins: Option<&TrustedOriginsConfig>,
    request: Option<&UrlRequestSource>,
    env_trusted_origins: Option<&str>,
) -> Result<Vec<String>, UtilsError> {
    let mut origins: Vec<String> = Vec::new();

    match base_url {
        Some(BaseUrlConfig::Dynamic(dyn_cfg)) => {
            let proto = dyn_cfg.protocol;
            for host in &dyn_cfg.allowed_hosts {
                if !host.contains("://") {
                    if matches!(
                        proto,
                        None | Some(BaseUrlProtocol::Https) | Some(BaseUrlProtocol::Auto)
                    ) {
                        origins.push(format!("https://{host}"));
                    }
                    if matches!(
                        proto,
                        Some(BaseUrlProtocol::Http) | Some(BaseUrlProtocol::Auto)
                    ) || is_loopback_host(host)
                    {
                        origins.push(format!("http://{host}"));
                    }
                } else {
                    origins.push(host.clone());
                }
            }
            if let Some(ref fallback) = dyn_cfg.fallback
                && let Some(origin) = get_origin(fallback)
            {
                origins.push(origin);
            }
        }
        Some(BaseUrlConfig::Static(static_url)) => {
            if let Some(resolved) =
                get_base_url(Some(static_url.as_str()), base_path, request, true, false)?
                && let Some(origin) = get_origin(&resolved)
            {
                origins.push(origin);
            }
        }
        None => {
            if let Some(resolved) = get_base_url(None, base_path, request, true, false)?
                && let Some(origin) = get_origin(&resolved)
            {
                origins.push(origin);
            }
        }
    }

    if let Some(cfg) = trusted_origins {
        origins.extend(cfg.resolve(request));
    }

    let env_val_owned;
    let effective_env = match env_trusted_origins {
        Some(explicit) => Some(explicit),
        None => {
            env_val_owned = std::env::var("BETTER_AUTH_TRUSTED_ORIGINS").ok();
            env_val_owned.as_deref()
        }
    };
    if let Some(env_origins) = effective_env {
        for part in env_origins.split(',') {
            if !part.is_empty() {
                origins.push(part.to_string());
            }
        }
    }

    Ok(origins)
}

/// Computes the list of trusted origins from base URL configuration, static
/// `extra_trusted_origins`, and optional environment trusted origins.
///
/// Resolves `BETTER_AUTH_URL` (and related env vars) when `base_url` is `None`,
/// reads `BETTER_AUTH_TRUSTED_ORIGINS` when `env_trusted_origins` is `None`,
/// and propagates base-URL resolution errors.
pub fn get_trusted_origins(
    base_url: Option<&BaseUrlConfig>,
    base_path: Option<&str>,
    extra_trusted_origins: &[String],
    request: Option<&UrlRequestSource>,
    env_trusted_origins: Option<&str>,
) -> Result<Vec<String>, UtilsError> {
    let cfg = if extra_trusted_origins.is_empty() {
        None
    } else {
        Some(TrustedOriginsConfig::Static(extra_trusted_origins.to_vec()))
    };
    get_trusted_origins_with_config(
        base_url,
        base_path,
        cfg.as_ref(),
        request,
        env_trusted_origins,
    )
}
