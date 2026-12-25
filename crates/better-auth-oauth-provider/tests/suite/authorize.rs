//! `authorize.test.ts`

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use better_auth_core::error::Error;
use better_auth_core::types::{
    AsyncCallback, BetterAuthOptions, DatabaseHooks, HookDecision, ModelHooks, OperationHooks,
};
use better_auth_oauth_provider::types::{OAuthOptions, RedirectUriInput, RequestUriInput};
use better_auth_oauth_provider::verify_oauth_query_params;
use chrono::{DateTime, Utc};
use indexmap::IndexMap;
use serde_json::{Value, json};
use url::Url;

use super::common::*;

fn iss(origin: &str) -> String {
    format!("iss={}", encoded(origin))
}

// Unauthenticated.

#[tokio::test]
async fn redirects_to_the_login_page_without_a_session() {
    let server = Server::new(options()).await;
    let client = server.client(true).await;
    assert_eq!(client["user_id"], server.user_id());
    assert!(client["client_secret"].is_string());
    assert_eq!(client["redirect_uris"], json!([CALLBACK]));
    let location = server
        .authorize_anonymous(&Params::new(&client, "openid", "123"))
        .await;
    assert_eq!(location.path(), "/login");
    assert!(location.has("response_type=code"));
    assert!(location.has(&format!("client_id={}", text(&client, "client_id"))));
    assert!(location.has("scope=openid"));
    assert!(location.has(&format!("redirect_uri={}", encoded(CALLBACK))));
}

#[tokio::test]
async fn reports_an_unknown_client_as_not_found() {
    let server = Server::new(options()).await;
    let params = Params::new(&json!({ "client_id": "no-such-client" }), "openid", "123");
    let location = server.authorize_anonymous(&params).await;
    assert_eq!(location.url().origin().ascii_serialization(), ORIGIN);
    assert_eq!(location.error().unwrap(), "invalid_client");
    assert_eq!(
        location.param("error_description").unwrap(),
        "client not found"
    );
}

#[tokio::test]
async fn replaces_an_incoming_signature_when_signing_the_login_redirect() {
    let server = Server::new(options()).await;
    let client = server.client(true).await;
    let params = Params::new(&client, "openid", "incoming-sig").add("sig", "attacker-sig");
    let location = server.authorize_anonymous(&params).await;
    let signatures = location.params("sig");
    assert_eq!(signatures.len(), 1);
    assert_ne!(signatures[0], "attacker-sig");
    assert!(verify_oauth_query_params(
        &location.query(),
        &server.secret()
    ));
    let url = location.url();
    let mut pairs: Vec<_> = url.query_pairs().collect();
    pairs.reverse();
    let reordered = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    assert!(verify_oauth_query_params(&reordered, &server.secret()));
}

#[tokio::test]
async fn returns_login_required_for_prompt_none_without_a_session() {
    let server = Server::new(options()).await;
    let client = server.client(true).await;
    let params = Params::new(&client, "openid", "prompt-none-login-required").set("prompt", "none");
    let location = server.authorize_anonymous(&params).await;
    assert_eq!(location.base(), CALLBACK);
    assert_eq!(location.error().unwrap(), "login_required");
    assert!(location.has("state=prompt-none-login-required"));
    assert!(location.has(&iss(ORIGIN)));
}

// max_age (OIDC Core 1.0 §3.1.2.1).

async fn redirect_for_max_age(max_age: &str, prompt: Option<&str>) -> Location {
    let server = Server::new(options()).await;
    let client = server.client(true).await;
    let mut params = Params::new(&client, "openid", "123").set("max_age", max_age);
    if let Some(prompt) = prompt {
        params = params.set("prompt", prompt);
    }
    server.authorize(&params).await
}

#[tokio::test]
async fn max_age_zero_is_a_reauthentication_request() {
    let location = redirect_for_max_age("0", None).await;
    assert_eq!(location.path(), "/login");
}

#[tokio::test]
async fn a_session_within_max_age_is_not_reauthenticated() {
    let location = redirect_for_max_age("10000", None).await;
    assert_eq!(location.base(), CALLBACK);
    assert!(!location.code().is_empty());
}

#[tokio::test]
async fn removes_a_satisfied_max_age_before_redirecting_to_consent() {
    let server = Server::new(options()).await;
    let client = server.client(false).await;
    let params = Params::new(&client, "openid", "123").set("max_age", "10000");
    let location = server.authorize(&params).await;
    assert_eq!(location.path(), "/consent");
    assert_eq!(location.param("max_age"), None);
    assert_eq!(
        location.param("client_id").as_deref(),
        client["client_id"].as_str()
    );
}

#[tokio::test]
async fn returns_login_required_for_prompt_none_and_an_old_session() {
    let location = redirect_for_max_age("0", Some("none")).await;
    assert_eq!(location.error().unwrap(), "login_required");
    assert_ne!(location.path(), "/login");
}

#[tokio::test]
async fn returns_invalid_request_for_invalid_max_age_values() {
    let location = redirect_for_max_age("-1", None).await;
    assert_eq!(location.base(), CALLBACK);
    assert_eq!(location.error().unwrap(), "invalid_request");
}

#[tokio::test]
async fn returns_invalid_request_for_empty_max_age_values() {
    for max_age in ["", "   "] {
        let location = redirect_for_max_age(max_age, None).await;
        assert_eq!(location.base(), CALLBACK);
        assert_eq!(location.error().unwrap(), "invalid_request");
    }
}

// claims.id_token.acr (OIDC Core 1.0 §5.5.1.1).

async fn redirect_for_acr(claim: Value, scope: &str) -> Location {
    let server = Server::new(options()).await;
    let client = server.client(true).await;
    let requested = json!({ "id_token": { "acr": claim } }).to_string();
    let params = Params::new(&client, scope, "acr-state").set("claims", &requested);
    server.authorize(&params).await
}

#[tokio::test]
async fn accepts_an_unsupported_voluntary_acr() {
    let location = redirect_for_acr(json!({ "values": ["1"] }), "openid").await;
    assert_eq!(location.error(), None);
    assert!(!location.code().is_empty());
}

#[tokio::test]
async fn rejects_an_unsupported_essential_acr() {
    for claim in [
        json!({ "essential": true, "value": "1" }),
        json!({ "essential": true, "values": ["1"] }),
    ] {
        let location = redirect_for_acr(claim, "openid").await;
        assert_eq!(location.base(), CALLBACK);
        assert_eq!(location.error().unwrap(), "access_denied");
        assert_eq!(location.param("state").unwrap(), "acr-state");
        assert_eq!(location.param("code"), None);
    }
}

#[tokio::test]
async fn rejects_a_malformed_essential_acr() {
    for claim in [
        json!({ "essential": true, "value": 1 }),
        json!({ "essential": true, "values": "1" }),
    ] {
        let location = redirect_for_acr(claim, "openid").await;
        assert_eq!(location.error().unwrap(), "invalid_request");
        assert_eq!(location.param("state").unwrap(), "acr-state");
        assert_eq!(location.param("code"), None);
    }
}

#[tokio::test]
async fn rejects_claims_in_oauth_only_requests() {
    for claim in [
        json!({ "essential": true, "value": "1" }),
        json!({ "essential": true, "value": 1 }),
    ] {
        let location = redirect_for_acr(claim, "profile").await;
        assert_eq!(location.error().unwrap(), "invalid_request");
        assert_eq!(
            location.param("error_description").unwrap(),
            "openid scope must be requested when using the claims parameter"
        );
        assert_eq!(location.param("code"), None);
    }
}

#[tokio::test]
async fn accepts_the_current_acr_in_an_essential_values_request() {
    let claim = json!({ "essential": true, "values": ["1", "0"] });
    let location = redirect_for_acr(claim, "openid").await;
    assert_eq!(location.error(), None);
    assert!(!location.code().is_empty());
}

#[tokio::test]
async fn accepts_matching_value_and_values_selectors() {
    let claim = json!({ "essential": true, "value": "0", "values": ["0"] });
    let location = redirect_for_acr(claim, "openid").await;
    assert_eq!(location.error(), None);
    assert!(!location.code().is_empty());
}

#[tokio::test]
async fn rejects_conflicting_value_and_values_selectors() {
    let claim = json!({ "essential": true, "value": "0", "values": ["1"] });
    let location = redirect_for_acr(claim, "openid").await;
    assert_eq!(location.error().unwrap(), "access_denied");
    assert_eq!(location.param("code"), None);
}

// request_uri resolution.

const PAR: &str = "urn:better-auth:par:test";
const PAR_WITH_POST_LOGIN_MARKER: &str = "urn:better-auth:par:post-login";
const PAR_WITH_INVALID_MAX_AGE: &str = "urn:better-auth:par:invalid-max-age";
const PAR_WITH_REORDERED_PROMPT: &str = "urn:better-auth:par:reordered-prompt";

async fn par_server() -> (Server, Value, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let resolver = AsyncCallback::from_async(move |input: RequestUriInput| {
        counter.fetch_add(1, Ordering::SeqCst);
        async move {
            let challenge = "a".repeat(43);
            let mut params: IndexMap<String, String> = [
                ("response_type", "code"),
                ("redirect_uri", CALLBACK),
                ("scope", "openid"),
                ("state", "par-state"),
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", "S256"),
            ]
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect();
            match input.request_uri.as_str() {
                PAR => {}
                PAR_WITH_POST_LOGIN_MARKER => {
                    params.insert("ba_pl".into(), "attacker-session".into());
                }
                PAR_WITH_INVALID_MAX_AGE => {
                    params.insert("max_age".into(), "-1".into());
                }
                PAR_WITH_REORDERED_PROMPT => {
                    params.insert("prompt".into(), "consent login".into());
                }
                _ => return Ok(None),
            }
            Ok(Some(params))
        }
    });
    let server = Server::new(OAuthOptions {
        request_uri_resolver: Some(resolver),
        ..options()
    })
    .await;
    let client = server.client(true).await;
    (server, client, calls)
}

fn par_params(client: &Value, request_uri: &str) -> Params {
    Params::default()
        .set("client_id", text(client, "client_id"))
        .set("request_uri", request_uri)
}

#[tokio::test]
async fn rejects_a_request_uri_without_client_id_before_the_lookup() {
    let (server, _, calls) = par_server().await;
    let params = Params::default().set("request_uri", PAR);
    let location = server.authorize_anonymous(&params).await;
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(location.error().unwrap(), "invalid_request");
    assert!(
        location
            .param("error_description")
            .unwrap()
            .contains("client_id")
    );
}

#[tokio::test]
async fn signs_the_resolved_par_parameters_for_the_login_redirect() {
    let (server, client, _) = par_server().await;
    let location = server.authorize_anonymous(&par_params(&client, PAR)).await;
    assert_eq!(location.path(), "/login");
    assert!(location.has("response_type=code"));
    assert!(location.has(&format!("client_id={}", text(&client, "client_id"))));
    assert!(location.has("scope=openid"));
    assert!(location.has(&format!("redirect_uri={}", encoded(CALLBACK))));
    assert!(location.has("state=par-state"));
    assert!(!location.has("request_uri="));
}

#[tokio::test]
async fn drops_reserved_post_login_markers_from_par_parameters() {
    let (server, client, _) = par_server().await;
    let params = par_params(&client, PAR_WITH_POST_LOGIN_MARKER);
    let location = server.authorize_anonymous(&params).await;
    assert_eq!(location.path(), "/login");
    assert_eq!(location.param("ba_pl"), None);
}

#[tokio::test]
async fn discards_front_channel_params_that_are_not_in_the_par_request() {
    let (server, client, _) = par_server().await;
    let params = par_params(&client, PAR)
        .set("prompt", "none")
        .set("scope", "openid profile admin");
    let location = server.authorize_anonymous(&params).await;
    assert_eq!(location.path(), "/login");
    assert_eq!(location.param("scope").unwrap(), "openid");
    assert!(!location.has("admin"));
    assert!(!location.has("prompt=none"));
}

#[tokio::test]
async fn validates_par_parameters_with_the_authorization_schema() {
    let (server, client, _) = par_server().await;
    let params = par_params(&client, PAR_WITH_INVALID_MAX_AGE);
    let location = server.authorize_anonymous(&params).await;
    assert_eq!(location.base(), CALLBACK);
    assert_eq!(location.error().unwrap(), "invalid_request");
}

#[tokio::test]
async fn accepts_par_prompt_values_in_any_order() {
    let (server, client, _) = par_server().await;
    let params = par_params(&client, PAR_WITH_REORDERED_PROMPT);
    let location = server.authorize_anonymous(&params).await;
    assert_eq!(location.path(), "/login");
    assert_eq!(location.param("prompt").unwrap(), "consent login");
}

// Authenticated.

#[tokio::test]
async fn authorizes_and_includes_iss() {
    let server = Server::new(options()).await;
    let client = server.client(true).await;
    let location = server
        .authorize(&Params::new(&client, "openid", "123"))
        .await;
    assert_eq!(location.base(), CALLBACK);
    assert!(!location.code().is_empty());
    assert!(location.has("state=123"));
    assert!(location.has(&iss(ORIGIN)));
}

#[tokio::test]
async fn includes_iss_in_error_responses() {
    let server = Server::new(options()).await;
    let client = server.client(true).await;
    let params = Params::new(&client, "openid", "error-test-state")
        .without("code_challenge")
        .without("code_challenge_method");
    let location = server.authorize(&params).await;
    assert_eq!(location.base(), CALLBACK);
    assert_eq!(location.error().unwrap(), "invalid_request");
    assert!(location.has("pkce"));
    assert!(location.has(&iss(ORIGIN)));
}

#[tokio::test]
async fn returns_invalid_target_for_an_invalid_resource() {
    let server = Server::new(options()).await;
    let client = server.client(true).await;
    let params = Params::new(&client, "openid", "invalid-resource-state")
        .set("resource", "https://resource.example.com");
    let location = server.authorize(&params).await;
    assert_eq!(location.base(), CALLBACK);
    assert_eq!(location.error().unwrap(), "invalid_target");
    assert!(location.has("state=invalid-resource-state"));
    assert!(location.has(&iss(ORIGIN)));
}

#[tokio::test]
async fn the_metadata_issuer_matches_iss() {
    let server = Server::new(options()).await;
    let client = server.client(true).await;
    let metadata = server
        .api("getOpenIdConfig", Default::default())
        .await
        .unwrap();
    let params = Params::new(&client, "openid", "issuer-match-test");
    let location = server.authorize(&params).await;
    assert_eq!(
        location.param("iss").as_deref(),
        metadata["issuer"].as_str()
    );
}

#[tokio::test]
async fn returns_consent_required_for_prompt_none() {
    let server = Server::new(options()).await;
    let client = server.client(false).await;
    let params =
        Params::new(&client, "openid", "prompt-none-consent-required").set("prompt", "none");
    let location = server.authorize(&params).await;
    assert_eq!(location.base(), CALLBACK);
    assert_eq!(location.error().unwrap(), "consent_required");
    assert!(location.has("state=prompt-none-consent-required"));
    assert!(location.has(&iss(ORIGIN)));
}

#[tokio::test]
async fn accepts_consent_through_the_api_with_headers_only() {
    let server = Server::new(options()).await;
    let client = server.client(false).await;
    let page = server
        .authorize(&Params::new(&client, "openid", "server-consent"))
        .await;
    assert_eq!(page.path(), "/consent");
    let accepted = server
        .consent(&page, json!({ "accept": true }))
        .await
        .unwrap();
    assert_eq!(accepted["redirect"], true);
    assert!(text(&accepted, "url").contains(&format!("{CALLBACK}?code=")));
}

/// Instead of moving the clock, the signed query is dated back.
#[tokio::test]
async fn resumes_a_signed_query_that_outlives_the_code() {
    let server = Server::new(OAuthOptions {
        code_expires_in: Some(300),
        signed_query_expires_in: Some(1200),
        ..options()
    })
    .await;
    let client = server.client(false).await;
    let start = Utc::now().timestamp();
    let page = server
        .authorize(&Params::new(&client, "openid", "signed-query-expiry"))
        .await;
    assert_eq!(page.path(), "/consent");
    let expires_at: i64 = page.param("exp").unwrap().parse().unwrap();
    assert!((start + 1200..=start + 1202).contains(&expires_at));

    let aged = |seconds: i64| {
        let query = resign(&page.query(), |params| {
            params.set("exp", (expires_at - seconds).to_string());
            let issued_at: i64 = params.get("ba_iat").unwrap().parse().unwrap();
            params.set("ba_iat", (issued_at - seconds * 1000).to_string());
        });
        Location(format!("/consent?{query}"))
    };
    let accepted = server.consent(&aged(301), json!({ "accept": true })).await;
    assert!(text(&accepted.unwrap(), "url").contains(&format!("{CALLBACK}?code=")));
    let codes = server.records("verification").await;
    assert_eq!(codes.len(), 1);
    let code: DateTime<Utc> = text(&codes[0], "expiresAt").parse().unwrap();
    let lifetime = code.timestamp() - Utc::now().timestamp();
    assert!((298..=300).contains(&lifetime), "{lifetime}");

    let expired = server.consent(&aged(1205), json!({ "accept": true })).await;
    assert_eq!(expired.unwrap_err().error(), "invalid_signature");
}

// Consented resources.

const RESOURCE: &str = "https://api.example.com";
const SECOND_RESOURCE: &str = "https://api.secondary.example.com";

async fn resource_server() -> Server {
    Server::new(OAuthOptions {
        resources: vec![RESOURCE.into(), SECOND_RESOURCE.into()],
        enforce_per_client_resources: Some(false),
        ..options()
    })
    .await
}

/// A client with a consent for `openid` from before resources were recorded.
async fn legacy_consent_client(server: &Server) -> Value {
    let client = server.client(false).await;
    let consent = json!({
        "clientId": client["client_id"],
        "userId": server.user_id(),
        "scopes": ["openid"],
        "createdAt": Utc::now(),
        "updatedAt": Utc::now(),
    });
    server.insert("oauthConsent", consent).await;
    client
}

#[tokio::test]
async fn asks_again_when_the_stored_consent_has_no_resources() {
    let server = resource_server().await;
    let client = legacy_consent_client(&server).await;
    let granted = server
        .authorize(&Params::new(&client, "openid", "legacy"))
        .await;
    assert_eq!(granted.base(), CALLBACK);
    let params =
        Params::new(&client, "openid", "legacy-consent-no-resource").set("resource", RESOURCE);
    assert_eq!(server.authorize(&params).await.path(), "/consent");
}

#[tokio::test]
async fn asks_again_when_the_stored_consent_lacks_a_requested_claim() {
    let server = resource_server().await;
    let client = legacy_consent_client(&server).await;
    let requested = json!({ "userinfo": { "email": null } });
    let params = Params::new(&client, "openid", "userinfo-claim-consent")
        .set("claims", &requested.to_string());
    let location = server.authorize(&params).await;
    assert_eq!(location.path(), "/consent");
    let claims: Value = serde_json::from_str(&location.param("claims").unwrap()).unwrap();
    assert_eq!(claims, requested);
}

async fn saved_consent(server: &Server, client: &Value) -> Value {
    let matching = [
        ("clientId", text(client, "client_id")),
        ("userId", &server.user_id()),
    ];
    server.record("oauthConsent", &matching).await.unwrap()
}

#[tokio::test]
async fn stores_every_consented_resource() {
    let server = resource_server().await;
    let client = server.client(false).await;
    let params = Params::new(&client, "openid", "multiple-resources-persist")
        .add("resource", RESOURCE)
        .add("resource", SECOND_RESOURCE);
    let page = server.authorize(&params).await;
    assert_eq!(page.path(), "/consent");
    let accepted = server
        .consent(&page, json!({ "accept": true }))
        .await
        .unwrap();
    assert!(text(&accepted, "url").contains(&format!("{CALLBACK}?code=")));
    let consent = saved_consent(&server, &client).await;
    assert_eq!(consent["resources"], json!([RESOURCE, SECOND_RESOURCE]));
}

#[tokio::test]
async fn stores_only_the_accepted_userinfo_claims() {
    let server = resource_server().await;
    let client = server.client(false).await;
    let requested = json!({ "userinfo": { "name": null, "email": null } }).to_string();
    let params =
        Params::new(&client, "openid", "persist-userinfo-claims").set("claims", &requested);
    let page = server.authorize(&params).await;
    assert_eq!(page.path(), "/consent");
    let body = json!({ "accept": true, "claims": { "userinfo": { "name": null } } });
    let accepted = server.consent(&page, body).await.unwrap();
    assert!(text(&accepted, "url").contains(&format!("{CALLBACK}?code=")));
    let consent = saved_consent(&server, &client).await;
    assert_eq!(consent["requestedUserInfoClaims"], json!(["name"]));
}

#[tokio::test]
async fn returns_consent_required_for_a_resource_outside_of_the_consent() {
    let server = resource_server().await;
    let client = legacy_consent_client(&server).await;
    let params = Params::new(&client, "openid", "prompt-none-resource-consent")
        .set("prompt", "none")
        .set("resource", RESOURCE);
    let location = server.authorize(&params).await;
    assert_eq!(location.base(), CALLBACK);
    assert_eq!(location.error().unwrap(), "consent_required");
    assert!(location.has("state=prompt-none-resource-consent"));
    assert!(location.has(&iss(ORIGIN)));
}

// Custom validation of redirect URIs.

const REGISTERED: &str = "https://app.example.com/api/auth/callback";
const PREVIEW: &str = "https://pr-123.preview.example.com/api/auth/callback";

fn allows_preview(input: &RedirectUriInput) -> bool {
    if input.default_result {
        return true;
    }
    let Ok(url) = Url::parse(&input.redirect_uri) else {
        return false;
    };
    !input.redirect_uri.contains('#')
        && url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url
            .host_str()
            .is_some_and(|host| host.ends_with(".preview.example.com"))
        && url.port().is_none()
        && url.path() == "/api/auth/callback"
        && url.query().unwrap_or_default().is_empty()
}

async fn validating_server(
    validate: impl Fn(RedirectUriInput) -> better_auth_core::error::Result<bool>
    + Clone
    + Send
    + Sync
    + 'static,
    redirect_uri: &str,
) -> (Server, Value) {
    let server = Server::new(OAuthOptions {
        validate_redirect_uri: Some(AsyncCallback::from_async(move |input| {
            let validate = validate.clone();
            async move {
                tokio::time::sleep(Duration::from_millis(10)).await;
                validate(input)
            }
        })),
        ..options()
    })
    .await;
    let mut client = json!({ "redirect_uris": [redirect_uri], "skip_consent": true });
    if redirect_uri.starts_with("http:") {
        client["application_type"] = "native".into();
    }
    let client = server.admin_client(client).await;
    (server, client)
}

#[tokio::test]
async fn accepts_a_redirect_uri_that_matches_the_custom_validation() {
    let (server, client) = validating_server(|it| Ok(allows_preview(&it)), REGISTERED).await;
    let params =
        Params::new(&client, "openid", "custom-validator-test").set("redirect_uri", PREVIEW);
    let location = server.authorize(&params).await;
    assert_eq!(location.base(), PREVIEW);
    assert!(!location.code().is_empty());
    assert!(location.has("state=custom-validator-test"));
}

#[tokio::test]
async fn rejects_changes_to_a_preview_redirect_uri() {
    let (server, client) = validating_server(|it| Ok(allows_preview(&it)), REGISTERED).await;
    for uri in [
        "https://pr-123.preview.example.com/other-callback",
        "https://pr-123.preview.example.com/api/auth/callback?next=/evil",
        "https://pr-123.preview.example.com:8443/api/auth/callback",
        "https://pr-123.preview.example.com.evil.test/api/auth/callback",
    ] {
        let params = Params::new(&client, "openid", "unauthorized-test").set("redirect_uri", uri);
        let location = server.authorize(&params).await;
        assert_eq!(location.error().unwrap(), "invalid_redirect", "{uri}");
        assert!(!location.has(uri), "{uri}");
    }
}

#[tokio::test]
async fn preserves_a_registered_redirect_uri() {
    let (server, client) = validating_server(|it| Ok(allows_preview(&it)), REGISTERED).await;
    let params = Params::new(&client, "unknown-scope", "").set("redirect_uri", REGISTERED);
    let location = server.authorize(&params).await;
    assert_eq!(location.base(), REGISTERED);
    assert_eq!(location.error().unwrap(), "invalid_scope");
}

#[tokio::test]
async fn forwards_early_errors_to_a_custom_validated_redirect_uri() {
    let (server, client) = validating_server(|it| Ok(allows_preview(&it)), REGISTERED).await;
    let params = Params::new(&client, "openid", "early-error-forwarding-test")
        .set("redirect_uri", PREVIEW)
        .set("request", "some-request-object");
    let location = server.authorize(&params).await;
    assert_eq!(location.base(), PREVIEW);
    assert_eq!(location.error().unwrap(), "request_not_supported");
    assert!(location.has("state=early-error-forwarding-test"));
}

fn throwing(input: RedirectUriInput) -> better_auth_core::error::Result<bool> {
    if input.redirect_uri.contains("throw-error") {
        return Err(Error::msg("Validator intentionally threw"));
    }
    Ok(input.redirect_uri == "http://localhost:5000/callback")
}

#[tokio::test]
async fn fails_closed_when_the_validator_fails() {
    let (server, client) = validating_server(throwing, "http://localhost:5000/callback").await;
    let params = Params::new(&client, "openid", "validator-throws-test")
        .set("redirect_uri", "http://localhost:5000/throw-error-callback");
    let location = server.authorize(&params).await;
    assert_eq!(location.error().unwrap(), "invalid_redirect");
    assert!(!location.has("throw-error"));
}

#[tokio::test]
async fn fails_closed_when_the_validator_fails_for_an_early_error() {
    let (server, client) = validating_server(throwing, "http://localhost:5000/callback").await;
    let params = Params::new(&client, "openid", "error-path-throw-test")
        .set("redirect_uri", "http://localhost:5000/throw-error-callback")
        .set("request", "some-request-object");
    let location = server.authorize(&params).await;
    assert_eq!(location.error().unwrap(), "request_not_supported");
    assert!(!location.has("throw-error"));
}

#[tokio::test]
async fn awaits_the_validator() {
    let allows_subdomains = |input: RedirectUriInput| {
        let url = Url::parse(&input.redirect_uri).unwrap();
        let is_subdomain = url.host_str().unwrap().ends_with(".localhost");
        let mut registered = input
            .registered_uris
            .iter()
            .map(|uri| Url::parse(uri).unwrap());
        Ok(input.default_result
            || is_subdomain
                && registered.any(|it| {
                    it.host_str() == Some("localhost")
                        && it.port() == url.port()
                        && it.path() == url.path()
                }))
    };
    let (server, client) =
        validating_server(allows_subdomains, "http://localhost:5000/callback").await;
    let uri = "http://async-test.localhost:5000/callback";
    let params = Params::new(&client, "openid", "async-validator-test").set("redirect_uri", uri);
    let location = server.authorize(&params).await;
    assert_eq!(location.base(), uri);
    assert!(!location.code().is_empty());
    assert!(location.has("state=async-validator-test"));
}

#[tokio::test]
async fn never_forwards_early_errors_to_an_unsafe_uri() {
    let (server, client) = validating_server(|_| Ok(true), REGISTERED).await;
    for uri in [
        "https://pr-123.preview.example.com/api/auth/callback#fragment",
        "https://user@pr-123.preview.example.com/api/auth/callback",
        "javascript:alert(1)",
        "http://pr-123.preview.example.com/api/auth/callback",
    ] {
        let params = Params::default()
            .set("client_id", text(&client, "client_id"))
            .set("redirect_uri", uri)
            .set("response_type", "code")
            .set("request", "unsupported-request-object");
        let location = server.authorize(&params).await;
        assert_eq!(location.base(), format!("{ISSUER}/error"), "{uri}");
        assert_eq!(location.error().unwrap(), "request_not_supported", "{uri}");
    }
}

#[tokio::test]
async fn rejects_userinfo_in_a_parsed_request() {
    let (server, client) = validating_server(|_| Ok(true), REGISTERED).await;
    let params = Params::new(&client, "openid", "123").set(
        "redirect_uri",
        "https://user@pr-123.preview.example.com/api/auth/callback",
    );
    let location = server.authorize(&params).await;
    assert_eq!(location.base(), format!("{ISSUER}/error"));
    assert_eq!(location.error().unwrap(), "invalid_redirect");
}

// Error destinations and order.

const RP: &str = "https://rp.example.com/callback";

#[track_caller]
fn expect_error(location: &Location, destination: &str, error: &str, description: &str) {
    assert_eq!(location.base(), destination, "{location:?}");
    assert_eq!(location.error().unwrap(), error, "{location:?}");
    if !description.is_empty() {
        assert_eq!(location.param("error_description").unwrap(), description);
    }
    if destination == RP {
        assert_eq!(location.param("state").unwrap(), "state-1");
        assert_eq!(location.param("iss").unwrap(), ISSUER);
    }
}

fn error_page() -> String {
    format!("{ISSUER}/error")
}

#[tokio::test]
async fn reports_client_errors_before_redirect_uri_errors() {
    let server = resource_server().await;
    let disabled = server
        .admin_client(json!({ "redirect_uris": [RP], "skip_consent": true }))
        .await;
    let update = json!({ "client_id": disabled["client_id"], "update": { "disabled": true } });
    server
        .as_user("adminUpdateOAuthClient", update)
        .await
        .unwrap();
    let machine = server
        .admin_client(json!({ "grant_types": ["client_credentials"] }))
        .await;
    for (client_id, error, description) in [
        ("no-such-client", "invalid_client", "client not found"),
        (
            text(&disabled, "client_id"),
            "client_disabled",
            "client is disabled",
        ),
        (
            text(&machine, "client_id"),
            "unauthorized_client",
            "client is not authorized to use the authorization_code grant",
        ),
    ] {
        let params = Params::default()
            .set("response_type", "code")
            .set("redirect_uri", "http://rp.example.com/callback")
            .set("client_id", client_id);
        expect_error(
            &server.authorize(&params).await,
            &error_page(),
            error,
            description,
        );
    }
}

async fn public_client(server: &Server) -> Value {
    server
        .admin_client(json!({
            "redirect_uris": [RP],
            "token_endpoint_auth_method": "none",
            "skip_consent": true,
        }))
        .await
}

#[tokio::test]
async fn reports_a_missing_redirect_uri_on_the_error_page() {
    let server = resource_server().await;
    let client = public_client(&server).await;
    let params = Params::default()
        .set("response_type", "code")
        .set("client_id", text(&client, "client_id"))
        .set("state", "state-1")
        .set("scope", "openid");
    let location = server.authorize(&params).await;
    expect_error(
        &location,
        &error_page(),
        "invalid_redirect",
        "redirect_uri is required",
    );
}

#[tokio::test]
async fn runs_each_check_in_order() {
    let server = resource_server().await;
    let client = public_client(&server).await;
    let mut params = Params::default()
        .set("response_type", "code")
        .set("client_id", text(&client, "client_id"))
        .set("state", "state-1")
        .set("redirect_uri", "http://rp.example.com/callback")
        .set("scope", "openid not-a-scope")
        .set("claims", "{not json")
        .set("resource", "https://unknown.example.com");
    let essential =
        json!({ "id_token": { "acr": { "essential": true, "value": "urn:example:mfa" } } });
    let essential = essential.to_string();
    let error_page = error_page();
    for (change, destination, error, description) in [
        (
            ("state", "state-1"),
            error_page.as_str(),
            "invalid_request",
            "Redirect URI must use HTTPS (HTTP allowed only for loopback hosts)",
        ),
        (
            ("redirect_uri", "https://rp.example.com/other"),
            &error_page,
            "invalid_redirect",
            "invalid redirect uri",
        ),
        (
            ("redirect_uri", RP),
            RP,
            "invalid_scope",
            "The following scopes are invalid: not-a-scope",
        ),
        (
            ("scope", "profile"),
            RP,
            "invalid_request",
            "openid scope must be requested when using the claims parameter",
        ),
        (
            ("scope", "openid"),
            RP,
            "invalid_request",
            "claims must be a valid Claims request object",
        ),
        (
            ("claims", &essential),
            RP,
            "access_denied",
            "essential acr requirement cannot be met",
        ),
        (("claims", ""), RP, "invalid_target", ""),
        (
            ("resource", RESOURCE),
            RP,
            "invalid_request",
            "pkce is required for public clients",
        ),
    ] {
        params = match change {
            (name, "") => params.without(name),
            (name, value) => params.set(name, value),
        };
        let location = server.authorize(&params).await;
        expect_error(&location, destination, error, description);
    }
    let params = params
        .set(
            "code_challenge",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        )
        .set("code_challenge_method", "S256");
    let approved = server.authorize(&params).await;
    assert_eq!(approved.base(), RP);
    assert!(!approved.code().is_empty());
}

#[tokio::test]
async fn requires_both_pkce_parameters() {
    let server = resource_server().await;
    let client = server
        .admin_client(json!({
            "redirect_uris": [RP],
            "require_pkce": false,
            "skip_consent": true,
        }))
        .await;
    let params = Params::new(&client, "openid", "state-1")
        .set("redirect_uri", RP)
        .without("code_challenge_method");
    let location = server.authorize(&params).await;
    let description = "code_challenge and code_challenge_method must both be provided";
    expect_error(&location, RP, "invalid_request", description);
}

// requireOpenId.

async fn open_id_server(require_open_id: bool, skip_consent: bool) -> (Server, Params) {
    let server = Server::new(OAuthOptions {
        require_open_id,
        ..options()
    })
    .await;
    let client = server
        .admin_client(json!({ "redirect_uris": [REGISTERED], "skip_consent": skip_consent }))
        .await;
    let params =
        Params::new(&client, "openid", "require-openid-test").set("redirect_uri", REGISTERED);
    (server, params)
}

#[tokio::test]
async fn redirects_invalid_scope_without_openid() {
    let (server, params) = open_id_server(true, true).await;
    for params in [
        params.clone().without("scope"),
        params.clone().set("scope", ""),
        params.set("scope", "profile email"),
    ] {
        let location = server.authorize(&params).await;
        assert_eq!(location.base(), REGISTERED);
        assert_eq!(location.error().unwrap(), "invalid_scope");
        assert_eq!(location.param("state").unwrap(), "require-openid-test");
        assert_eq!(location.param("code"), None);
    }
}

#[tokio::test]
async fn issues_a_code_when_the_request_includes_openid() {
    let (server, params) = open_id_server(true, true).await;
    let location = server
        .authorize(&params.set("scope", "openid profile"))
        .await;
    assert_eq!(location.base(), REGISTERED);
    assert_eq!(location.error(), None);
    assert!(!location.code().is_empty());
    assert_eq!(location.param("state").unwrap(), "require-openid-test");
}

#[tokio::test]
async fn does_not_leak_the_error_to_an_unregistered_redirect_uri() {
    let (server, params) = open_id_server(true, true).await;
    let params = params
        .without("scope")
        .set("redirect_uri", "https://evil.example.com/cb");
    let location = server.authorize(&params).await;
    assert_eq!(location.base(), error_page());
    assert_eq!(location.error().unwrap(), "invalid_redirect");
    assert!(!location.has("evil.example.com"));
}

#[tokio::test]
async fn issues_a_code_when_the_accepted_scope_includes_openid() {
    let (server, params) = open_id_server(true, false).await;
    let page = server
        .authorize(&params.set("scope", "openid profile email"))
        .await;
    assert_eq!(page.path(), "/consent");
    let body = json!({ "accept": true, "scope": "openid profile" });
    let accepted = server.consent(&page, body).await.unwrap();
    assert_eq!(accepted["redirect"], true);
    assert!(!Location(text(&accepted, "url").into()).code().is_empty());
}

#[tokio::test]
async fn redirects_invalid_scope_when_the_accepted_scope_lacks_openid() {
    let (server, params) = open_id_server(true, false).await;
    let page = server
        .authorize(&params.set("scope", "openid profile email"))
        .await;
    let body = json!({ "accept": true, "scope": "profile email" });
    let accepted = server.consent(&page, body).await.unwrap();
    let location = Location(text(&accepted, "url").into());
    assert_eq!(location.base(), REGISTERED);
    assert_eq!(location.error().unwrap(), "invalid_scope");
    assert_eq!(location.param("state").unwrap(), "require-openid-test");
    assert_eq!(location.param("code"), None);
}

#[tokio::test]
async fn keeps_serving_requests_without_openid_by_default() {
    let (server, params) = open_id_server(false, true).await;
    for params in [
        params.clone().set("scope", "profile"),
        params.without("scope"),
    ] {
        assert!(!server.authorize(&params).await.code().is_empty());
    }
}

// A verification hook that vetoes the code.

#[tokio::test]
async fn redirects_with_server_error_when_the_code_was_not_stored() {
    let veto = Arc::new(AtomicBool::new(false));
    let is_active = veto.clone();
    let before = AsyncCallback::from_async(move |_| {
        let decision = match is_active.load(Ordering::SeqCst) {
            true => HookDecision::Cancel,
            false => HookDecision::Continue,
        };
        async move { Ok(decision) }
    });
    let server = Server::with(BetterAuthOptions {
        plugins: plugins(options()),
        database_hooks: DatabaseHooks {
            verification: ModelHooks {
                create: OperationHooks {
                    before: Some(before),
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    })
    .await;
    let client = server.client(true).await;
    veto.store(true, Ordering::SeqCst);
    let location = server
        .authorize(&Params::new(&client, "openid", "vetoed-state"))
        .await;
    assert_eq!(location.base(), CALLBACK);
    assert_eq!(location.error().unwrap(), "server_error");
    assert_eq!(location.param("state").unwrap(), "vetoed-state");
    assert_eq!(location.param("iss").unwrap(), ISSUER);
    assert_eq!(location.param("code"), None);
}
