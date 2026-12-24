//! Complete port of `packages/core/src/oauth2/create-authorization-url.test.ts`
//! plus `authorization_params` tests.

use std::collections::HashMap;

use better_auth_oauth2::authorization_params::validate_additional_authorization_params;
use better_auth_oauth2::create_authorization_url::{
    CreateAuthorizationUrlParams, RESERVED_AUTHORIZATION_PARAMS, create_authorization_url,
};
use better_auth_oauth2::oauth_provider::{ClientIdConfig, ProviderOptions};
use indexmap::IndexMap;
use url::Url;

fn base_input() -> CreateAuthorizationUrlParams {
    CreateAuthorizationUrlParams {
        id: "test".to_string(),
        options: ProviderOptions {
            client_id: Some(ClientIdConfig::from("client-123")),
            client_secret: Some("s".to_string()),
            redirect_uri: Some(String::new()),
            ..Default::default()
        },
        authorization_endpoint: "https://idp.example/authorize".to_string(),
        state: "state-xyz".to_string(),
        redirect_uri: "https://app.example/callback".to_string(),
        scopes: Some(vec!["openid".to_string()]),
        ..Default::default()
    }
}

fn get_param(url: &Url, name: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

fn get_all_params(url: &Url, name: &str) -> Vec<String> {
    url.query_pairs()
        .filter(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
        .collect()
}

#[test]
fn appends_additional_params_as_query_string_entries() {
    let mut input = base_input();
    let mut extra = IndexMap::new();
    extra.insert("identity_provider".to_string(), "Google".to_string());
    extra.insert("hd".to_string(), "example.com".to_string());
    input.additional_params = Some(extra);

    let url = create_authorization_url(&input).unwrap();
    assert_eq!(
        get_param(&url, "identity_provider").as_deref(),
        Some("Google")
    );
    assert_eq!(get_param(&url, "hd").as_deref(), Some("example.com"));
}

#[test]
fn omits_scope_when_resolved_scope_list_is_empty() {
    let mut input = base_input();
    input.scopes = Some(vec![]);

    let url = create_authorization_url(&input).unwrap();
    assert!(get_param(&url, "scope").is_none());

    // Empty scope_joiner falls back to space
    let mut input2 = base_input();
    input2.scopes = Some(vec!["openid".into(), "email".into()]);
    input2.scope_joiner = Some(String::new());
    let url2 = create_authorization_url(&input2).unwrap();
    assert_eq!(get_param(&url2, "scope").as_deref(), Some("openid email"));
}

#[test]
fn silently_drops_reserved_oauth_params_supplied_via_additional_params() {
    let mut input = base_input();
    input.nonce = Some("server-nonce".to_string());
    let mut extra = IndexMap::new();
    for (k, v) in [
        ("state", "attacker-controlled"),
        ("client_id", "attacker"),
        ("redirect_uri", "https://attacker.example/callback"),
        ("response_type", "token"),
        ("code_challenge", "malicious"),
        ("code_challenge_method", "plain"),
        ("nonce", "attacker-nonce"),
        ("scope", "admin"),
        ("identity_provider", "OktaSSO"),
    ] {
        extra.insert(k.to_string(), v.to_string());
    }
    input.additional_params = Some(extra);

    let url = create_authorization_url(&input).unwrap();
    assert_eq!(get_param(&url, "state").as_deref(), Some("state-xyz"));
    assert_eq!(get_param(&url, "client_id").as_deref(), Some("client-123"));
    assert_eq!(
        get_param(&url, "redirect_uri").as_deref(),
        Some("https://app.example/callback")
    );
    assert_eq!(get_param(&url, "response_type").as_deref(), Some("code"));
    assert!(get_param(&url, "code_challenge").is_none());
    assert_eq!(get_param(&url, "nonce").as_deref(), Some("server-nonce"));
    assert_eq!(get_param(&url, "scope").as_deref(), Some("openid"));
    assert_eq!(
        get_param(&url, "identity_provider").as_deref(),
        Some("OktaSSO")
    );
}

#[test]
fn keeps_existing_query_text_and_empty_segments_and_replaces_overridden_params() {
    // Keeps existing query text unchanged
    let mut input = base_input();
    input.authorization_endpoint =
        "https://idp.example/authorize?tenant=acme%20inc&value=~".to_string();
    let url = create_authorization_url(&input).unwrap();
    assert!(
        url.query()
            .unwrap()
            .starts_with("tenant=acme%20inc&value=~&")
    );
    assert_eq!(get_param(&url, "client_id").as_deref(), Some("client-123"));

    // Keeps empty segments
    let mut input = base_input();
    input.authorization_endpoint =
        "https://idp.example/authorize?tenant=acme&&value=~&&prompt=login".to_string();
    input.prompt = Some("consent".to_string());
    let url = create_authorization_url(&input).unwrap();
    let q = url.query().unwrap();
    assert!(q.starts_with("tenant=acme&&value=~&&"));
    assert!(!q.starts_with("tenant=acme&&value=~&&&"));
    assert_eq!(get_all_params(&url, "prompt"), vec!["consent"]);

    // Keeps empty segment left after replacing the only other pair
    let mut input = base_input();
    input.authorization_endpoint = "https://idp.example/authorize?prompt=login&".to_string();
    input.prompt = Some("consent".to_string());
    let url = create_authorization_url(&input).unwrap();
    let q = url.query().unwrap();
    assert!(q.starts_with('&') && !q.starts_with("&&"));
    assert_eq!(get_all_params(&url, "prompt"), vec!["consent"]);

    // Replaces an authorization endpoint parameter named `?`
    let mut input = base_input();
    input.authorization_endpoint = "https://idp.example/authorize?tenant=acme&?".to_string();
    let mut extra = IndexMap::new();
    extra.insert("?".to_string(), "new".to_string());
    input.additional_params = Some(extra);
    let url = create_authorization_url(&input).unwrap();
    assert_eq!(get_all_params(&url, "?"), vec!["new"]);
    let q = url.query().unwrap();
    assert!(q.starts_with("tenant=acme&") && !q.starts_with("tenant=acme&&"));

    // Keeps leading `?` in the authorization endpoint's first parameter name
    let mut input = base_input();
    input.authorization_endpoint = "https://idp.example/authorize??state=stale".to_string();
    let url = create_authorization_url(&input).unwrap();
    assert!(url.query().unwrap().starts_with("?state=stale&"));
    assert_eq!(get_all_params(&url, "state"), vec!["state-xyz"]);

    // Replaces an authorization endpoint query parameter it also sets
    let mut input = base_input();
    input.authorization_endpoint =
        "https://idp.example/authorize?prompt=login&tenant=acme%20inc".to_string();
    input.prompt = Some("consent".to_string());
    let url = create_authorization_url(&input).unwrap();
    assert_eq!(get_all_params(&url, "prompt"), vec!["consent"]);
    assert!(url.query().unwrap().starts_with("tenant=acme%20inc&"));
}

#[test]
fn exposes_reserved_param_list_and_validates_additional_params() {
    assert_eq!(
        RESERVED_AUTHORIZATION_PARAMS,
        &[
            "state",
            "client_id",
            "redirect_uri",
            "response_type",
            "code_challenge",
            "code_challenge_method",
            "nonce",
            "scope",
        ]
    );

    let mut ok = HashMap::new();
    ok.insert("hd".to_string(), "example.com".to_string());
    assert!(validate_additional_authorization_params(Some(&ok)).is_ok());

    let mut bad = HashMap::new();
    bad.insert("state".to_string(), "evil".to_string());
    assert!(validate_additional_authorization_params(Some(&bad)).is_err());
}
