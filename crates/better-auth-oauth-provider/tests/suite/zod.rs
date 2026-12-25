//! `types/zod.test.ts`

use better_auth_oauth_provider::types::zod::{resource_uri_schema, safe_url_schema};
use serde_json::json;

#[test]
fn accepts_safe_urls() {
    for url in [
        "https://example.com/callback",
        "http://localhost:3000/api/auth/callback",
        "http://127.0.0.1:8080/callback",
        "http://[::1]:3000/callback",
        "myapp://oauth/callback",
    ] {
        assert!(safe_url_schema().accepts(&json!(url)), "{url}");
    }
}

#[test]
fn rejects_unsafe_urls() {
    for (url, expected) in [
        ("http://example.com/callback", "HTTPS"),
        ("http://192.168.1.1/callback", ""),
        ("http://localhost.evil.com/callback", ""),
        ("http://127.0.0.1.evil.com/callback", ""),
        ("javascript:alert(1)", "javascript:"),
        ("data:text/html,<script>", "data:"),
        ("vbscript:msgbox", "vbscript:"),
        ("https://api.example.com#frag", ""),
        ("https://api.example.com/cb#", ""),
        ("not-a-valid-url", ""),
        ("", ""),
    ] {
        let issues = safe_url_schema().parse(Some(&json!(url))).unwrap_err();
        assert!(issues[0].message.contains(expected), "{url}: {issues:?}");
    }
}

#[test]
fn validates_resource_indicators() {
    for uri in [
        "https://api.example.com",
        "http://internal.svc/api",
        "urn:example:api",
    ] {
        assert!(resource_uri_schema().accepts(&json!(uri)), "{uri}");
    }
    for uri in [
        "https://api.example.com#x",
        "https://api.example.com#",
        "/api",
        "javascript:alert(1)",
    ] {
        assert!(!resource_uri_schema().accepts(&json!(uri)), "{uri}");
    }
}
