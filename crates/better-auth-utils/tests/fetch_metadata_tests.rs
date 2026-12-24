//! Port of `packages/core/src/utils/fetch-metadata.test.ts`.

use http::{HeaderMap, HeaderValue};

use better_auth_utils::fetch_metadata::{
    is_browser_fetch_request, is_cross_site_navigation, sec_fetch_dest, sec_fetch_mode,
    sec_fetch_site,
};

#[test]
fn returns_true_for_browser_fetch_requests() {
    let mut headers = HeaderMap::new();
    headers.insert("Sec-Fetch-Mode", HeaderValue::from_static("cors"));
    assert!(is_browser_fetch_request(Some(&headers)));
}

#[test]
fn returns_false_for_navigation_requests() {
    let mut headers = HeaderMap::new();
    headers.insert("Sec-Fetch-Mode", HeaderValue::from_static("navigate"));
    assert!(!is_browser_fetch_request(Some(&headers)));
}

#[test]
fn returns_false_without_fetch_metadata() {
    assert!(!is_browser_fetch_request(None));
    assert!(!is_browser_fetch_request(Some(&HeaderMap::new())));
}

#[test]
fn fetch_metadata_helpers() {
    let mut headers = HeaderMap::new();
    headers.insert("Sec-Fetch-Site", HeaderValue::from_static("cross-site"));
    headers.insert("Sec-Fetch-Mode", HeaderValue::from_static("navigate"));
    headers.insert("Sec-Fetch-Dest", HeaderValue::from_static("document"));
    assert_eq!(sec_fetch_site(&headers).as_deref(), Some("cross-site"));
    assert_eq!(sec_fetch_mode(&headers).as_deref(), Some("navigate"));
    assert_eq!(sec_fetch_dest(&headers).as_deref(), Some("document"));
    assert!(is_cross_site_navigation(&headers));

    // H2: Duplicate Sec-Fetch-Mode headers are joined with ", ", not truncated to first value
    let mut dup = HeaderMap::new();
    dup.append("Sec-Fetch-Mode", HeaderValue::from_static("cors"));
    dup.append("Sec-Fetch-Mode", HeaderValue::from_static("navigate"));
    assert_eq!(sec_fetch_mode(&dup).as_deref(), Some("cors, navigate"));
    assert!(!is_browser_fetch_request(Some(&dup)));
}
