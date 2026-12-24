//! Server-side OAuth HTTP fetch refusing all HTTP redirects to prevent SSRF and credential leaks.
//!
//! Ported from `packages/core/src/oauth2/reject-redirects.ts`.

use std::sync::OnceLock;

use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use indexmap::IndexMap;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::OAuth2Error;

/// HTTP status codes treated as redirects that must be refused.
pub const HTTP_REDIRECT_STATUSES: &[u16] = &[301, 302, 303, 307, 308];

/// Returns `true` if `status` is an HTTP redirect status code (301, 302, 303, 307, 308)
/// or an opaque redirect status (0).
pub fn is_redirect_status(status: u16) -> bool {
    status == 0 || HTTP_REDIRECT_STATUSES.contains(&status)
}

/// Constructs the standardized redirect-refusal error for `endpoint`.
pub fn redirect_refused_error(endpoint: &str) -> OAuth2Error {
    OAuth2Error::RedirectRefused {
        endpoint: endpoint.to_string(),
    }
}

/// Returns a shared `reqwest::Client` configured with `reqwest::redirect::Policy::none()`,
/// a 30-second default timeout, and `User-Agent: better-auth-rust` so server-side OAuth
/// requests NEVER follow HTTP redirects.
pub fn no_redirect_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(30))
            .user_agent("better-auth-rust")
            .build()
            .expect("failed to build no-redirect reqwest client")
    })
}

/// Error callback invoked on non-2xx HTTP responses in [`fetch_refusing_redirects`].
pub type FetchErrorCallback =
    Box<dyn Fn(u16, Option<&Value>) -> Result<(), OAuth2Error> + Send + Sync>;

/// Options for [`fetch_refusing_redirects`].
pub struct FetchOptions {
    pub method: Method,
    pub headers: IndexMap<String, String>,
    pub body: Option<String>,
    /// Optional error callback invoked for non-2xx responses. Even if this callback
    /// panics or returns an error on a redirect response, the redirect refusal error wins.
    pub on_error: Option<FetchErrorCallback>,
}

impl Default for FetchOptions {
    fn default() -> Self {
        Self {
            method: Method::GET,
            headers: IndexMap::new(),
            body: None,
            on_error: None,
        }
    }
}

/// Result of [`fetch_refusing_redirects`], mirroring `@better-fetch/fetch`'s `{ data, error }`.
#[derive(Debug)]
pub struct FetchResult<T> {
    pub status: u16,
    pub data: Option<T>,
    pub error: Option<OAuth2Error>,
}

/// Executes an HTTP request with redirects disabled (`Policy::none()`).
///
/// - If the server responds with a redirect (`301`, `302`, `303`, `307`, `308`), returns
///   `Err(OAuth2Error::RedirectRefused { .. })` without following it.
/// - Non-redirect 4xx/5xx responses are returned in `Ok(FetchResult { data: None, error: Some(...) })`,
///   invoking `options.on_error` when supplied.
/// - 2xx/304 responses parse JSON into `T` when non-empty.
pub async fn fetch_refusing_redirects<T: DeserializeOwned>(
    url: &str,
    options: FetchOptions,
) -> Result<FetchResult<T>, OAuth2Error> {
    let client = no_redirect_client();
    let mut header_map = HeaderMap::new();
    for (k, v) in &options.headers {
        let name = HeaderName::from_bytes(k.as_bytes())
            .map_err(|e| OAuth2Error::Http(format!("invalid header name {k}: {e}")))?;
        let val = HeaderValue::from_str(v)
            .map_err(|e| OAuth2Error::Http(format!("invalid header value for {k}: {e}")))?;
        header_map.insert(name, val);
    }

    let mut req = client.request(options.method, url).headers(header_map);
    if let Some(body) = options.body {
        req = req.body(body);
    }

    let resp = req
        .send()
        .await
        .map_err(|e| OAuth2Error::Http(e.to_string()))?;

    let status = resp.status();
    let status_u16 = status.as_u16();

    if is_redirect_status(status_u16) {
        if let Some(ref cb) = options.on_error {
            let _ = cb(status_u16, None);
        }
        return Err(redirect_refused_error(url));
    }

    const MAX_OAUTH_RESPONSE_BYTES: usize = 10 * 1024 * 1024; // 10 MiB

    if let Some(len) = resp.content_length()
        && len as usize > MAX_OAUTH_RESPONSE_BYTES
    {
        return Err(OAuth2Error::Http(format!(
            "OAuth response body exceeds maximum allowed size of {MAX_OAUTH_RESPONSE_BYTES} bytes"
        )));
    }

    let mut resp = resp;
    let mut bytes = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| OAuth2Error::Http(e.to_string()))?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_OAUTH_RESPONSE_BYTES {
            return Err(OAuth2Error::Http(format!(
                "OAuth response body exceeds maximum allowed size of {MAX_OAUTH_RESPONSE_BYTES} bytes"
            )));
        }
        bytes.extend_from_slice(&chunk);
    }

    if status.is_success() || status == StatusCode::NOT_MODIFIED {
        if bytes.is_empty() {
            return Ok(FetchResult {
                status: status_u16,
                data: None,
                error: None,
            });
        }
        let parsed = serde_json::from_slice::<T>(&bytes)
            .map_err(|e| OAuth2Error::Http(format!("failed to decode JSON response: {e}")))?;
        return Ok(FetchResult {
            status: status_u16,
            data: Some(parsed),
            error: None,
        });
    }

    let body_json = serde_json::from_slice::<Value>(&bytes).ok();
    let message = body_json
        .as_ref()
        .and_then(|v| {
            v.get("error_description")
                .or_else(|| v.get("message"))
                .or_else(|| v.get("error"))
                .and_then(Value::as_str)
        })
        .map(ToString::to_string)
        .unwrap_or_else(|| {
            status
                .canonical_reason()
                .unwrap_or("HTTP error")
                .to_string()
        });

    if let Some(ref cb) = options.on_error {
        cb(status_u16, body_json.as_ref())?;
    }

    Ok(FetchResult {
        status: status_u16,
        data: None,
        error: Some(OAuth2Error::HttpStatus {
            status: status_u16,
            message,
            body: body_json,
        }),
    })
}

/// Checks a raw HTTP status code and optional response type (`"opaqueredirect"`)
/// for redirect refusal, matching upstream `isRedirectResponse`.
pub fn check_not_redirect(
    endpoint: &str,
    status: u16,
    response_type: Option<&str>,
) -> Result<(), OAuth2Error> {
    if response_type == Some("opaqueredirect") || is_redirect_status(status) {
        return Err(redirect_refused_error(endpoint));
    }
    Ok(())
}
