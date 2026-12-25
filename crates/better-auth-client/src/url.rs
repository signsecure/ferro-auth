//! Client base URL resolution and request URL construction.
//!
//! Ported from `packages/better-auth/src/client/config.ts` and `packages/better-auth/src/utils/url.ts`.

use better_auth_utils::url::{append_query_params, get_base_url, trim_trailing_slashes};
use indexmap::IndexMap;
use url::Url;

use crate::error::ClientError;

/// Resolves fallback public auth URLs from standard deployment environment variables
/// (`NEXT_PUBLIC_AUTH_URL`, and on the server `NEXTAUTH_URL` and `VERCEL_URL`).
///
/// Mirrors `resolvePublicAuthUrl(basePath)` in `packages/better-auth/src/client/config.ts`.
#[must_use]
pub fn resolve_public_auth_url(base_path: Option<&str>, is_server: bool) -> Option<String> {
    let path = base_path.unwrap_or("/api/auth");

    if let Ok(val) = std::env::var("NEXT_PUBLIC_AUTH_URL")
        && !val.is_empty()
    {
        return Some(val);
    }

    if is_server {
        if let Ok(val) = std::env::var("NEXTAUTH_URL")
            && !val.is_empty()
        {
            return Some(val);
        }

        if let Ok(vercel_url) = std::env::var("VERCEL_URL")
            && !vercel_url.is_empty()
        {
            let with_proto = if vercel_url.starts_with("http") {
                vercel_url
            } else {
                format!("https://{vercel_url}")
            };
            if let Ok(parsed) = Url::parse(&with_proto) {
                let origin = parsed.origin().ascii_serialization();
                if origin != "null" {
                    return Some(format!("{origin}{path}"));
                }
            }
        }
    }

    None
}

/// Normalizes a relative base path (ensuring leading slash and stripping trailing slashes).
#[must_use]
pub fn normalize_base_path(base_path: Option<&str>) -> String {
    let raw = base_path.unwrap_or("/api/auth");
    if raw.is_empty() || raw == "/" {
        return String::new();
    }
    let with_leading = if raw.starts_with('/') {
        raw.to_string()
    } else {
        format!("/{raw}")
    };
    trim_trailing_slashes(&with_leading).to_string()
}

/// Resolves the client's effective `baseURL`, matching `getClientConfig` in
/// `packages/better-auth/src/client/config.ts` and `client/url.test.ts`.
///
/// Behavior:
/// - If `base_url` is `Some(u)` and non-empty: validates protocol (`http://` or `https://`);
///   if `u` already has a non-root pathname (e.g. `http://localhost:3000/auth`), keeps it as-is;
///   otherwise appends `base_path` (default `"/api/auth"`, or nothing when `base_path == Some("/")`).
/// - If `base_url` is `None` or `Some("")`:
///   - When `load_env` is `true`, checks `BETTER_AUTH_URL` and related env vars via `get_base_url`,
///     then falls back to `resolve_public_auth_url`.
///   - Finally falls back to the normalized relative `base_path` (default `"/api/auth"`).
pub fn resolve_client_base_url(
    base_url: Option<&str>,
    base_path: Option<&str>,
    load_env: bool,
    is_server: bool,
) -> Result<String, ClientError> {
    let non_empty_base = base_url.filter(|u| !u.is_empty());

    let resolved = get_base_url(non_empty_base, base_path, None, load_env, false)
        .map_err(|e| ClientError::InvalidUrl(e.to_string()))?;

    if let Some(url) = resolved {
        return Ok(url);
    }

    if load_env && let Some(public_url) = resolve_public_auth_url(base_path, is_server) {
        return Ok(public_url);
    }

    let relative = normalize_base_path(base_path);
    if relative.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(relative)
    }
}

/// Returns `true` if `resolved_request_url` targets the same origin as `base_url`.
///
/// - Safe relative paths (starting with `/` and not `//`) are always same-origin.
/// - Protocol-relative URLs (`//example.com/...`) are treated as cross-origin (`false`).
/// - Absolute `http(s)://` URLs are same-origin only if `base_url` is also an absolute URL
///   with an identical `(scheme, host, port)` tuple origin.
/// - If `base_url` is relative (no configured origin), any absolute request URL is treated
///   as cross-origin (`false`) so inherited credentials are never leaked to arbitrary hosts.
#[must_use]
pub fn is_same_origin_request(base_url: &str, resolved_request_url: &str) -> bool {
    if resolved_request_url.starts_with("//") {
        return false;
    }
    if resolved_request_url.starts_with('/') {
        return true;
    }
    let Ok(req_parsed) = Url::parse(resolved_request_url) else {
        return false;
    };
    let Ok(base_parsed) = Url::parse(base_url) else {
        return false;
    };
    let req_origin = req_parsed.origin();
    let base_origin = base_parsed.origin();
    req_origin.is_tuple() && req_origin == base_origin
}

/// Validates that `url_str` is an absolute `http://` or `https://` URL with a host, returning
/// the parsed [`Url`] or a descriptive [`ClientError::InvalidUrl`] for relative or malformed URLs.
pub fn parse_absolute_http_url(url_str: &str) -> Result<Url, ClientError> {
    if url_str.starts_with('/') {
        return Err(ClientError::InvalidUrl(format!(
            "Cannot dispatch relative URL \"{url_str}\" without a configured base origin; set `ClientOptions::base_url` to an absolute http(s) URL or use an in-process transport"
        )));
    }
    let parsed = Url::parse(url_str).map_err(|e| {
        ClientError::InvalidUrl(format!(
            "Invalid request URL \"{url_str}\" (expected absolute http(s) URL with base origin): {e}"
        ))
    })?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(ClientError::InvalidUrl(format!(
            "Request URL \"{url_str}\" must use http:// or https:// with a host"
        )));
    }
    Ok(parsed)
}

/// Joins a resolved `base_url`, a `route_path`, and optional query parameters into the final
/// request URL string (supporting both absolute `http(s)://...` and relative `/api/auth/...` URLs).
pub fn build_request_url(
    base_url: &str,
    route_path: &str,
    query: Option<&IndexMap<String, String>>,
) -> Result<String, ClientError> {
    // Allow callers to pass an absolute URL directly as route_path
    let joined = if route_path.starts_with("http://") || route_path.starts_with("https://") {
        route_path.to_string()
    } else if route_path.starts_with("//") {
        return Err(ClientError::InvalidUrl(format!(
            "Protocol-relative route path \"{route_path}\" is not allowed"
        )));
    } else {
        let base_trimmed = trim_trailing_slashes(base_url);
        let route_normalized = if route_path.is_empty() {
            String::new()
        } else if route_path.starts_with('/') {
            route_path.to_string()
        } else {
            format!("/{route_path}")
        };

        if base_trimmed.is_empty() {
            if route_normalized.is_empty() {
                "/".to_string()
            } else {
                route_normalized
            }
        } else {
            format!("{base_trimmed}{route_normalized}")
        }
    };

    match query {
        Some(params) if !params.is_empty() => append_query_params(
            &joined,
            params.iter().map(|(k, v)| (k.as_str(), v.as_str())),
        )
        .map_err(|e| ClientError::InvalidUrl(e.to_string())),
        _ => Ok(joined),
    }
}
