//! The unit tests of `authorize.test.ts`.

use better_auth_crypto::make_signature;
use bytes::Bytes;
use chrono::Utc;
use http::Request;
use serde_json::Value;

use crate::authorize::{ResponseMode, format_error_url, validate_issuer_url};
use crate::client::add_oauth_query;
use crate::signed_query::{
    SIGNED_QUERY_ISSUED_AT_PARAM, canonicalize_oauth_query_params,
    set_signed_oauth_query_parameter_names, to_base64_url,
};
use crate::utils::params::SearchParams;
use crate::verify_oauth_query_params;

const SECRET: &str = "test-secret";

#[test]
fn validates_issuer_urls() {
    for (issuer, expected) in [
        ("https://auth.example.com", "https://auth.example.com"),
        ("http://auth.example.com", "http://auth.example.com"),
        ("http://localhost:3000", "http://localhost:3000"),
        ("http://127.0.0.1:3000", "http://127.0.0.1:3000"),
        (
            "https://auth.example.com?foo=bar",
            "https://auth.example.com",
        ),
        (
            "https://auth.example.com#section",
            "https://auth.example.com",
        ),
        (
            "https://auth.example.com?foo=bar#section",
            "https://auth.example.com",
        ),
        ("https://auth.example.com/", "https://auth.example.com"),
        (
            "https://auth.example.com/api/auth",
            "https://auth.example.com/api/auth",
        ),
        (
            "http://auth.example.com:8080/path?query=1#hash",
            "http://auth.example.com:8080/path",
        ),
    ] {
        assert_eq!(validate_issuer_url(issuer), expected, "{issuer}");
    }
}

#[test]
fn appends_query_errors_before_the_url_fragment() {
    let url = format_error_url(
        "/error?source=oauth#retry",
        "invalid_request",
        "Missing parameter",
        None,
        None,
        ResponseMode::Query,
    );
    assert_eq!(
        url.unwrap(),
        "/error?source=oauth&error=invalid_request&error_description=Missing+parameter#retry"
    );
}

fn signed_params(configure: impl Fn(&mut SearchParams)) -> SearchParams {
    let mut params = SearchParams::default();
    params.set("client_id", "client-a");
    params.set("redirect_uri", "https://rp.example.com/callback");
    params.set("response_type", "code");
    params.set("scope", "openid profile");
    params.set("state", "state-a");
    configure(&mut params);
    let now = Utc::now();
    params.set("exp", (now.timestamp() + 600).to_string());
    params.set(
        SIGNED_QUERY_ISSUED_AT_PARAM,
        now.timestamp_millis().to_string(),
    );
    set_signed_oauth_query_parameter_names(&mut params);
    let canonical = canonicalize_oauth_query_params(&params).to_string();
    params.set("sig", make_signature(&canonical, SECRET.as_bytes()));
    params
}

fn reversed(params: &SearchParams) -> SearchParams {
    let mut pairs: Vec<_> = params.iter().collect();
    pairs.reverse();
    pairs.into_iter().collect()
}

fn decode_uri_component(text: &str) -> String {
    percent_encoding::percent_decode_str(text)
        .decode_utf8()
        .unwrap()
        .into_owned()
}

fn verify(query: &str) -> bool {
    verify_oauth_query_params(query, SECRET)
}

#[test]
fn verifies_reordered_params() {
    let params = signed_params(|_| {});
    assert!(verify(&reversed(&params).to_string()));
}

#[test]
fn verifies_reordered_repeated_values() {
    let params = signed_params(|params| {
        params.append("resource", "https://b.example.com");
        params.append("resource", "https://a.example.com");
    });
    assert!(verify(&reversed(&params).to_string()));
}

#[test]
fn rejects_tampered_params() {
    let mut params = signed_params(|_| {});
    params.set("client_id", "client-b");
    assert!(!verify(&params.to_string()));
}

#[test]
fn verifies_a_base64url_signature_after_the_query_is_decoded_once() {
    let mut params = signed_params(|_| {});
    let signature = to_base64_url(params.get("sig").unwrap());
    params.set("sig", signature);
    assert!(verify(&decode_uri_component(&params.to_string())));
}

#[test]
fn verifies_a_standard_base64_signature() {
    let params = signed_params(|_| {});
    assert!(params.get("sig").unwrap().ends_with('='));
    assert!(verify(&params.to_string()));
}

#[test]
fn verifies_a_signature_with_plus_after_the_query_is_decoded_once() {
    let params = (0..256)
        .map(|attempt| signed_params(|params| params.set("state", format!("state-{attempt}"))))
        .find(|params| params.get("sig").unwrap().contains('+'))
        .expect("a signature contains +");
    let decoded = decode_uri_component(&params.to_string());
    assert!(
        SearchParams::parse(&decoded)
            .get("sig")
            .unwrap()
            .contains(' ')
    );
    assert!(verify(&decoded));
}

#[test]
fn rejects_params_without_a_signature() {
    let mut params = signed_params(|_| {});
    params.delete("sig");
    assert!(!verify(&params.to_string()));
}

#[test]
fn rejects_duplicate_signatures() {
    let mut params = signed_params(|_| {});
    params.append("sig", "extra-sig");
    assert!(!verify(&params.to_string()));
}

#[test]
fn rejects_duplicate_signatures_that_are_both_valid() {
    let mut params = signed_params(|_| {});
    let signature = to_base64_url(params.get("sig").unwrap());
    params.append("sig", signature);
    assert!(!verify(&params.to_string()));
}

#[test]
fn the_client_preserves_custom_params_of_reordered_queries() {
    let params = signed_params(|params| {
        params.set("custom_authorization_context", "tenant-a");
        params.append("resource", "https://api.example.com");
    });
    let mut page = reversed(&params);
    page.append("utm_email", "user@example.com");
    let mut request = Request::post("/")
        .header("content-type", "application/json")
        .body(Bytes::from_static(b"{}"))
        .unwrap();
    add_oauth_query(&mut request, &format!("?{page}"));

    let body: Value = serde_json::from_slice(request.body()).unwrap();
    let query = body["oauth_query"].as_str().unwrap();
    assert!(verify(query));
    let forwarded = SearchParams::parse(query);
    assert_eq!(
        forwarded.get("custom_authorization_context"),
        Some("tenant-a")
    );
    assert_eq!(forwarded.get("resource"), Some("https://api.example.com"));
    assert_eq!(forwarded.get("utm_email"), None);
    let names = forwarded.get_all("ba_param");
    assert!(names.contains(&"custom_authorization_context"));
}
