//! Fetch Metadata Request Headers (`Sec-Fetch-*`) helpers.
//!
//! Ported from `packages/core/src/utils/fetch-metadata.ts`.

use http::HeaderMap;

use crate::request::get_joined_header;

/// Returns `true` when `Sec-Fetch-Mode` is `"cors"`, indicating a browser `fetch()`/`XHR` request.
pub fn is_browser_fetch_request(headers: Option<&HeaderMap>) -> bool {
    headers
        .and_then(|h| get_joined_header(h, "sec-fetch-mode"))
        .as_deref()
        == Some("cors")
}

/// Extracts the `Sec-Fetch-Site` header value if present and valid UTF-8.
pub fn sec_fetch_site(headers: &HeaderMap) -> Option<String> {
    get_joined_header(headers, "sec-fetch-site")
}

/// Extracts the `Sec-Fetch-Mode` header value if present and valid UTF-8.
pub fn sec_fetch_mode(headers: &HeaderMap) -> Option<String> {
    get_joined_header(headers, "sec-fetch-mode")
}

/// Extracts the `Sec-Fetch-Dest` header value if present and valid UTF-8.
pub fn sec_fetch_dest(headers: &HeaderMap) -> Option<String> {
    get_joined_header(headers, "sec-fetch-dest")
}

/// Returns `true` if `Sec-Fetch-Site` is `"cross-site"` and `Sec-Fetch-Mode` is `"navigate"`.
pub fn is_cross_site_navigation(headers: &HeaderMap) -> bool {
    sec_fetch_site(headers).as_deref() == Some("cross-site")
        && sec_fetch_mode(headers).as_deref() == Some("navigate")
}

/// Returns `true` if `Sec-Fetch-Site` indicates a cross-site request.
pub fn is_cross_site_request(headers: &HeaderMap) -> bool {
    sec_fetch_site(headers).as_deref() == Some("cross-site")
}
