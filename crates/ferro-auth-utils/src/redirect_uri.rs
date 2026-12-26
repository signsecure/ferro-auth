//! Redirect URI validation and RFC 8252 private-use scheme helpers.
//!
//! Ported from `packages/core/src/utils/redirect-uri.ts`.

use std::sync::LazyLock;

use regex::Regex;
use url::Url;

use crate::host::is_loopback_host;
use crate::url::DANGEROUS_URL_SCHEMES;

static REVERSE_DOMAIN_PRIVATE_USE_SCHEME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^[a-z](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$").unwrap()
});

const NON_PRIVATE_USE_SCHEMES: &[&str] = &[
    "http",
    "https",
    "ws",
    "wss",
    "file",
    "ftp",
    "mailto",
    "javascript",
    "data",
    "vbscript",
    "blob",
    "about",
    "view-source",
];

/// Error message for an `http:` redirect URI on a non-loopback host.
pub const INSECURE_REDIRECT_URI_MESSAGE: &str =
    "Redirect URI must use HTTPS (HTTP allowed only for loopback hosts)";

/// Returns whether a parsed redirect URI uses an authority-free, reverse-domain
/// private-use scheme as recommended by RFC 8252 §7.1 (e.g. `com.example.app:/callback`).
pub fn is_reverse_domain_private_use_redirect_uri(uri: &Url) -> bool {
    let scheme = uri.scheme();
    if scheme == "http" || scheme == "https" {
        return false;
    }
    if uri.has_host() {
        return false;
    }
    let prefix_len = scheme.len() + 1; // "scheme:"
    let scheme_specific_part = uri.as_str().get(prefix_len..).unwrap_or("");
    scheme_specific_part.starts_with('/')
        && !scheme_specific_part.starts_with("//")
        && REVERSE_DOMAIN_PRIVATE_USE_SCHEME.is_match(scheme)
}

/// Returns whether a parsed redirect URI uses a non-reserved custom scheme with
/// an authority component and a path (e.g. `cursor://anysphere.cursor-mcp/oauth/callback`).
fn is_host_bearing_private_use_redirect_uri(uri: &Url) -> bool {
    let scheme = uri.scheme();
    if NON_PRIVATE_USE_SCHEMES.contains(&scheme) {
        return false;
    }
    if !uri.has_host() {
        return false;
    }
    uri.path().starts_with('/')
}

/// RFC 8252 recommended form or a host-bearing non-reserved custom scheme.
pub fn is_native_private_use_redirect_uri(uri: &Url) -> bool {
    is_reverse_domain_private_use_redirect_uri(uri) || is_host_bearing_private_use_redirect_uri(uri)
}

/// Validates the syntax of an OAuth redirect URI without enforcing HTTPS:
/// - Must be a parseable URL.
/// - Rejects dangerous schemes (`javascript:`, `data:`, `vbscript:`).
/// - Rejects URIs containing a fragment (`#...`) per RFC 6749 §3.1.2.
///
/// Mirrors `RedirectUriSyntaxSchema` in upstream TypeScript.
pub fn validate_redirect_uri_syntax(val: &str) -> Result<Url, String> {
    let u = Url::parse(val).map_err(|_| "URL must be parseable".to_string())?;
    let proto = format!("{}:", u.scheme());
    if DANGEROUS_URL_SCHEMES.contains(&proto.as_str()) {
        return Err("URL cannot use javascript:, data:, or vbscript: scheme".to_string());
    }
    if val.contains('#') {
        return Err("Redirect URI must not contain a fragment component".to_string());
    }
    Ok(u)
}

/// Validates a redirect URI or developer-supplied URL with transport policy:
/// - Applies [`validate_redirect_uri_syntax`].
/// - Requires HTTPS, except for loopback hosts (`127.0.0.0/8`, `[::1]`, `localhost`, `*.localhost`).
/// - Allows custom app schemes (e.g. `myapp://callback`).
///
/// Mirrors `SafeUrlSchema` in upstream TypeScript.
pub fn validate_safe_url(val: &str) -> Result<Url, String> {
    let u = validate_redirect_uri_syntax(val)?;
    if u.scheme() == "http" {
        let host = match (u.host_str(), u.port()) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.to_string(),
            (None, _) => String::new(),
        };
        if !is_loopback_host(&host) {
            return Err(INSECURE_REDIRECT_URI_MESSAGE.to_string());
        }
    }
    Ok(u)
}
