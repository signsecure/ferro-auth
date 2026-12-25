//! The private functions of `signed-query.test.ts`.

use std::time::{Duration, Instant};

use crate::signed_query::{
    build_signed_oauth_query, canonicalize_oauth_query_params,
    set_signed_oauth_query_parameter_names, to_base64_url,
};
use crate::utils::params::SearchParams;

#[test]
fn builds_the_query_from_declared_parameters() {
    let mut signed = SearchParams::default();
    signed.set("client_id", "client-a");
    signed.set("custom_authorization_context", "tenant-a");
    signed.append("resource", "https://api.example.com");
    signed.set("exp", "123");
    set_signed_oauth_query_parameter_names(&mut signed);
    signed.set("sig", "test-sig");
    let mut pairs: Vec<_> = signed.iter().collect();
    pairs.reverse();
    let mut reordered: SearchParams = pairs.into_iter().collect();
    reordered.append("utm_email", "user@example.com");

    let query = build_signed_oauth_query(&format!("?{reordered}")).unwrap();
    let query = SearchParams::parse(&query);
    assert_eq!(query.get("custom_authorization_context"), Some("tenant-a"));
    assert_eq!(query.get("resource"), Some("https://api.example.com"));
    assert_eq!(query.get("utm_email"), None);
    assert!(
        query
            .get_all("ba_param")
            .contains(&"custom_authorization_context")
    );
}

#[test]
fn sorts_repeated_parameters_by_name_and_value() {
    let mut params = SearchParams::default();
    params.append("resource", "https://b.example.com");
    params.append("client_id", "client-a");
    params.append("resource", "https://a.example.com");
    assert_eq!(
        canonicalize_oauth_query_params(&params).to_string(),
        "client_id=client-a&resource=https%3A%2F%2Fa.example.com&resource=https%3A%2F%2Fb.example.com"
    );
}

#[test]
fn rewrites_base64_for_urls() {
    for (standard, expected) in [
        ("a+b/c==", "a-b_c"),
        ("abc", "abc"),
        ("==", ""),
        ("a=b=", "a=b"),
    ] {
        assert_eq!(to_base64_url(standard), expected);
    }
    let padding = format!("{}x", "=".repeat(100_000));
    let started = Instant::now();
    assert_eq!(to_base64_url(&padding), padding);
    assert!(started.elapsed() < Duration::from_secs(1));
}
