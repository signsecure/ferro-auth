//! `userinfo.test.ts`

use ::http::{HeaderMap, HeaderName, HeaderValue, Method};
use better_auth::api::ApiInput;
use better_auth::test_utils::TestResponse;
use better_auth_core::types::{
    AdvancedOptions, AsyncCallback, BetterAuthOptions, GlobalHooks, HookEndpointContext,
    MiddlewareOutcome,
};
use better_auth_oauth_provider::types::{OAuthOptions, OAuthResourceInput};
use better_auth_oauth2::{DPOP_SIGNING_ALGORITHMS, calculate_jwk_thumbprint};
use chrono::Utc;
use serde_json::{Value, json};

use super::common::keys::Key;
use super::common::*;

const RESOURCE: &str = "https://myapi.example.com";
const SCOPE: &str = "openid profile email offline_access";
const USERINFO: &str = "http://localhost:3000/api/auth/oauth2/userinfo";
const CHALLENGE: &str = "www-authenticate";
const EXPOSED: &str = "access-control-expose-headers";
const NAMES: [&str; 3] = ["name", "given_name", "family_name"];
const EMAILS: [&str; 2] = ["email", "email_verified"];

async fn setup() -> (Server, Value) {
    let provider = OAuthOptions {
        resources: vec![RESOURCE.into()],
        enforce_per_client_resources: Some(false),
        ..options()
    };
    let server = Server::with(BetterAuthOptions {
        base_url: Some("http://localhost:3000/api/auth/".into()),
        advanced: AdvancedOptions {
            skip_trailing_slashes: Some(true),
            ..Default::default()
        },
        plugins: plugins_for(provider, ORIGIN),
        ..Default::default()
    })
    .await;
    let client = server
        .admin_client(json!({
            "redirect_uris": [CALLBACK],
            "application_type": "native",
            "token_endpoint_auth_method": "client_secret_post",
            "skip_consent": true,
        }))
        .await;
    (server, client)
}

/// Asks for user information with an `Authorization` header.
async fn ask(server: &Server, authorization: &str) -> TestResponse {
    let request = server.get("/oauth2/userinfo");
    request.header("authorization", authorization).await
}

#[track_caller]
fn assert_claims(server: &Server, response: &TestResponse, present: &[&str]) {
    let (claims, user) = (assert_ok(response), server.user.user());
    assert_eq!(claims["sub"], user["id"]);
    for name in NAMES.iter().chain(&EMAILS) {
        assert_eq!(claims.get(name).is_some(), present.contains(name), "{name}");
    }
    for (claim, field) in [
        ("name", "name"),
        ("email", "email"),
        ("email_verified", "emailVerified"),
    ] {
        if present.contains(&claim) {
            assert_eq!(claims[claim], user[field]);
        }
    }
}

#[track_caller]
fn assert_all_claims(server: &Server, response: &TestResponse) {
    assert_claims(server, response, &[&NAMES[..], &EMAILS[..]].concat());
}

#[tokio::test]
async fn refuses_missing_unknown_and_unusable_tokens() {
    let (server, client) = setup().await;
    let missing = server
        .get("/oauth2/userinfo")
        .headers(&server.headers())
        .await;
    assert_eq!(missing.status(), 401);

    let unknown = server.userinfo("this-is-not-a-valid-access-token").await;
    assert_error(&unknown, 401, "invalid_token");
    let challenge = "Bearer error=\"invalid_token\", error_description=\"Invalid access token\"";
    assert_eq!(unknown.header(CHALLENGE), Some(challenge));

    let without_openid = server.tokens(&client, "profile", &[]).await;
    let response = ask(&server, text(&without_openid, "access_token")).await;
    assert_eq!(response.status(), 400);

    let revoked = server.tokens(&client, SCOPE, &[]).await;
    let id = text(&client, "client_id");
    let now = json!({ "revoked": Utc::now() });
    server
        .update("oauthAccessToken", &[("clientId", id)], now)
        .await;
    let response = server.userinfo(text(&revoked, "access_token")).await;
    assert_error(&response, 401, "invalid_token");
    assert_eq!(response.header(CHALLENGE), Some(challenge));
}

#[tokio::test]
async fn refuses_tokens_for_other_audiences() {
    let (server, client) = setup().await;
    let issued = server
        .tokens(&client, SCOPE, &[("resource", RESOURCE)])
        .await;
    let mut payload = claims(text(&issued, "access_token"));
    let user_info = payload["aud"][1].clone();
    assert_eq!(payload["aud"], json!([RESOURCE, user_info]));
    assert!(user_info.as_str().unwrap().ends_with("/oauth2/userinfo"));
    let sign = async |payload: &Value| {
        let input = ApiInput::new().body(json!({ "payload": payload }));
        let signed = server.api("signJWT", input).await.unwrap();
        text(&signed, "token").to_owned()
    };
    for (audience, is_accepted) in [
        (json!([RESOURCE, user_info]), true),
        (json!(user_info), true),
        (json!(RESOURCE), false),
        (json!([RESOURCE]), false),
    ] {
        payload["aud"] = audience.clone();
        let response = server.userinfo(&sign(&payload).await).await;
        if is_accepted {
            assert_all_claims(&server, &response);
        } else {
            assert_error(&response, 401, "invalid_token");
            let challenge = response.header(CHALLENGE).unwrap();
            let expected = "Bearer error=\"invalid_token\"";
            assert!(challenge.starts_with(expected), "{audience}: {challenge}");
        }
    }
}

#[tokio::test]
async fn a_resource_without_openid_gives_no_access_to_user_information() {
    let server = Server::new(OAuthOptions {
        resources: vec![OAuthResourceInput {
            allowed_scopes: Some(strings(&["email"])),
            ..RESOURCE.into()
        }],
        enforce_per_client_resources: Some(false),
        ..options()
    })
    .await;
    let client = server.client(true).await;
    let tokens = server
        .tokens(&client, "openid email", &[("resource", RESOURCE)])
        .await;
    let token = text(&tokens, "access_token");
    let payload = claims(token);
    assert_eq!(payload["scope"], "email");
    assert_eq!(payload["aud"], RESOURCE);
    assert_error(&server.userinfo(token).await, 401, "invalid_token");
}

#[tokio::test]
async fn describes_the_user_for_every_way_to_send_a_token() {
    let (server, client) = setup().await;
    let opaque = server.tokens(&client, SCOPE, &[]).await;
    let jwt = server
        .tokens(&client, SCOPE, &[("resource", RESOURCE)])
        .await;
    assert_eq!(text(&jwt, "access_token").split('.').count(), 3);
    for tokens in [&opaque, &jwt] {
        let token = text(tokens, "access_token");
        assert_all_claims(&server, &ask(&server, token).await);
        assert_all_claims(&server, &server.userinfo(token).await);
    }

    let token = text(&opaque, "access_token");
    let bearer = headers(&[("authorization", &format!("Bearer {token}"))]);
    let posted = server.form_with("/oauth2/userinfo", &bearer, &[]).await;
    assert_all_claims(&server, &posted);
    let form = [("access_token", token)];
    assert_all_claims(&server, &server.form("/oauth2/userinfo", &form).await);

    let both = server.form_with("/oauth2/userinfo", &bearer, &form).await;
    let description = assert_error(&both, 400, "invalid_request");
    let expected = "Multiple access token transport methods are not allowed";
    assert_eq!(description, expected);
}

#[tokio::test]
async fn answers_direct_calls_that_only_have_headers() {
    let (server, client) = setup().await;
    let tokens = server.tokens(&client, SCOPE, &[]).await;
    let bearer = format!("Bearer {}", text(&tokens, "access_token"));
    let input = ApiInput::new().headers(headers(&[("authorization", &bearer)]));
    let claims = server.api("oauth2UserInfo", input).await.unwrap();
    assert_eq!(claims["sub"], server.user_id());
    assert_eq!(claims["email"], server.user.user()["email"]);

    let input = ApiInput::new().headers(HeaderMap::new());
    let failure = server.api("oauth2UserInfo", input).await.unwrap_err();
    assert_eq!((failure.status, failure.error()), (401, "invalid_request"));
    let algorithms = DPOP_SIGNING_ALGORITHMS.join(" ");
    let challenge = format!("Bearer, DPoP algs=\"{algorithms}\"");
    assert_eq!(failure.headers[CHALLENGE], *challenge);
}

/// Tokens bound to a key.
async fn bound_token(server: &Server, client: &Value, key: &Key) -> String {
    let thumbprint = calculate_jwk_thumbprint(&serde_json::from_value(key.jwk()).unwrap());
    let extra = [("dpop_jkt", &*thumbprint.unwrap())];
    let grant = server.code_for(client, SCOPE, &extra).await;
    let proof = key.proof("POST", &format!("{ISSUER}/oauth2/token"), None);
    let form = [
        ("grant_type", "authorization_code"),
        ("code", &grant.code),
        ("code_verifier", &grant.verifier),
        ("redirect_uri", CALLBACK),
        ("resource", RESOURCE),
        ("client_id", text(client, "client_id")),
        ("client_secret", text(client, "client_secret")),
    ];
    let proof = headers(&[("dpop", &proof)]);
    let tokens = assert_ok(&server.form_with("/oauth2/token", &proof, &form).await);
    assert_eq!(tokens["token_type"], "DPoP");
    text(&tokens, "access_token").to_owned()
}

fn dpop_challenge(error: &str, description: &str) -> String {
    let algorithms = DPOP_SIGNING_ALGORITHMS.join(" ");
    format!("DPoP error=\"{error}\", error_description=\"{description}\", algs=\"{algorithms}\"")
}

#[track_caller]
fn assert_challenge(response: &TestResponse, error: &str, description: &str) {
    assert_eq!(response.status(), 401);
    let challenge = dpop_challenge(error, description);
    assert_eq!(response.header(CHALLENGE), Some(&*challenge));
    assert_eq!(response.header(EXPOSED), Some("WWW-Authenticate"));
}

async fn ask_with_proof(server: &Server, url: &str, token: &str, proof: &str) -> TestResponse {
    let request = server.request(Method::GET, url).header("dpop", proof);
    request
        .header("authorization", &format!("DPoP {token}"))
        .await
}

#[tokio::test]
async fn judges_proofs_against_the_public_url() {
    let (server, client) = setup().await;
    let key = Key::new("ES256");
    let token = bound_token(&server, &client, &key).await;
    let proof = key.proof("GET", USERINFO, Some(&token));
    let internal = "http://auth-service:3000/api/auth/oauth2/userinfo";
    let response = ask_with_proof(&server, internal, &token, &proof).await;
    assert_all_claims(&server, &response);

    let with_slash = format!("{USERINFO}/");
    let proof = key.proof("GET", &with_slash, Some(&token));
    let response = ask_with_proof(&server, &with_slash, &token, &proof).await;
    assert_eq!(assert_ok(&response)["sub"], server.user_id());
}

#[tokio::test]
async fn challenges_requests_that_are_not_about_a_bound_token() {
    let (server, client) = setup().await;
    let algorithms = DPOP_SIGNING_ALGORITHMS.join(" ");
    let response = server.get("/oauth2/userinfo").await;
    assert_eq!(response.status(), 401);
    let both = format!("Bearer, DPoP algs=\"{algorithms}\"");
    assert_eq!(response.header(CHALLENGE), Some(&*both));
    assert_eq!(response.header(EXPOSED), Some("WWW-Authenticate"));

    let response = ask(&server, "DPoP this-is-not-a-valid-access-token").await;
    assert_challenge(&response, "invalid_token", "Invalid access token");

    let tokens = server.tokens(&client, SCOPE, &[]).await;
    let token = text(&tokens, "access_token");
    let response = ask(&server, &format!("DPoP {token}")).await;
    let description = "DPoP authorization requires a DPoP-bound access token";
    assert_challenge(&response, "invalid_token", description);
    let response = server.userinfo(token).await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.header(CHALLENGE), None);
}

#[tokio::test]
async fn challenges_bound_tokens_without_the_scheme() {
    let (server, client) = setup().await;
    let token = bound_token(&server, &client, &Key::new("ES256")).await;
    let form = [("access_token", &*token)];
    for response in [
        server.userinfo(&token).await,
        server.form("/oauth2/userinfo", &form).await,
    ] {
        assert_error(&response, 401, "invalid_token");
        let description = "DPoP-bound access token requires the DPoP authorization scheme";
        assert_challenge(&response, "invalid_token", description);
    }

    let authorization = format!("DPoP {token}");
    let input = ApiInput::new().headers(headers(&[("authorization", &authorization)]));
    let failure = server.api("oauth2UserInfo", input).await.unwrap_err();
    assert_eq!(failure.status, 401);
    let description = "DPoP-bound access token requires an HTTP request context";
    let challenge = dpop_challenge("invalid_token", description);
    assert_eq!(failure.headers[CHALLENGE], *challenge);
}

#[tokio::test]
async fn challenges_invalid_proofs() {
    let (server, client) = setup().await;
    let key = Key::new("ES256");
    let token = bound_token(&server, &client, &key).await;
    let missing = ask(&server, &format!("DPoP {token}")).await;
    assert_challenge(
        &missing,
        "invalid_dpop_proof",
        "DPoP proof header is required",
    );

    let introspection = format!("{ISSUER}/oauth2/introspect");
    let claims = json!({
        "jti": random(32),
        "htm": "GET",
        "htu": USERINFO,
        "iat": Utc::now().timestamp(),
        "ath": better_auth_oauth2::derive_dpop_ath(&token),
    });
    let wrong_type = key.sign_with(json!({ "typ": "JWT", "jwk": key.jwk() }), claims);
    for (proof, description) in [
        ("not-a-jwt".to_owned(), "DPoP proof must be a compact JWT"),
        (
            key.proof("GET", &introspection, Some(&token)),
            "DPoP proof htu does not match the request URL",
        ),
        (
            key.proof("POST", USERINFO, Some(&token)),
            "DPoP proof htm does not match the request method",
        ),
        (
            Key::new("ES256").proof("GET", USERINFO, Some(&token)),
            "DPoP proof key does not match the bound token",
        ),
        (wrong_type, "DPoP proof typ must be 'dpop+jwt'"),
    ] {
        let response = ask_with_proof(&server, USERINFO, &token, &proof).await;
        assert_challenge(&response, "invalid_dpop_proof", description);
    }
}

#[tokio::test]
async fn limits_the_claims_to_the_scopes() {
    let (server, client) = setup().await;
    for (scope, claims) in [
        ("openid", &[][..]),
        ("openid profile", &NAMES[..]),
        ("openid email", &EMAILS[..]),
    ] {
        let tokens = server.tokens(&client, scope, &[]).await;
        let response = ask(&server, text(&tokens, "access_token")).await;
        assert_claims(&server, &response, claims);
    }
}

#[tokio::test]
async fn returns_requested_claims_of_opaque_tokens_only() {
    let (server, client) = setup().await;
    let both = json!({ "userinfo": { "name": { "essential": true }, "email": null } }).to_string();
    let tokens = server.tokens(&client, "openid", &[("claims", &both)]).await;
    let token = text(&tokens, "access_token");
    assert_claims(&server, &ask(&server, token).await, &["name", "email"]);
    let introspected = assert_ok(&server.introspect(&client, token).await);
    assert_eq!(introspected["active"], true);
    assert_eq!(
        (introspected.get("name"), introspected.get("email")),
        (None, None)
    );

    let name = json!({ "userinfo": { "name": { "essential": true } } }).to_string();
    let extra = [("claims", &*name)];
    let tokens = server
        .tokens(&client, "openid offline_access", &extra)
        .await;
    let form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", text(&tokens, "refresh_token")),
    ];
    let refreshed = assert_ok(&server.token_as(&client, &form).await);
    let response = ask(&server, text(&refreshed, "access_token")).await;
    assert_claims(&server, &response, &["name"]);

    let extra = [("claims", &*name), ("resource", RESOURCE)];
    let tokens = server.tokens(&client, "openid", &extra).await;
    let response = ask(&server, text(&tokens, "access_token")).await;
    assert_claims(&server, &response, &[]);
}

#[tokio::test]
async fn omits_the_name_claims_of_a_user_without_a_name() {
    let (server, client) = setup().await;
    let tokens = server.tokens(&client, "openid profile", &[]).await;
    let id = server.user_id();
    server
        .update("user", &[("id", &id)], json!({ "name": "" }))
        .await;
    let claims = assert_ok(&ask(&server, text(&tokens, "access_token")).await);
    assert_eq!(claims["sub"], id);
    assert!(
        NAMES.iter().all(|name| claims.get(name).is_none()),
        "{claims}"
    );
}

#[tokio::test]
async fn answers_direct_calls_without_a_base_url() {
    let plugin = provider(OAuthOptions {
        disable_jwt_plugin: true,
        scopes: Some(strings(&["openid", "read:posts"])),
        client_privileges: Some(AsyncCallback::from_async(|_| async { Ok(Some(true)) })),
        ..options()
    });
    let server = Server::with(BetterAuthOptions {
        base_url: Some("".into()),
        plugins: vec![plugin],
        ..Default::default()
    })
    .await;
    let client = server
        .admin_client(json!({
            "token_endpoint_auth_method": "client_secret_post",
            "grant_types": ["client_credentials"],
            "client_credentials_scopes": ["read:posts"],
        }))
        .await;
    let body = json!({
        "grant_type": "client_credentials",
        "client_id": client["client_id"],
        "client_secret": client["client_secret"],
        "scope": "read:posts",
    });
    let tokens = server
        .api("oauth2Token", ApiInput::new().body(body))
        .await
        .unwrap();
    let bearer = format!("Bearer {}", text(&tokens, "access_token"));
    let input = ApiInput::new().headers(headers(&[("authorization", &bearer)]));
    let failure = server.api("oauth2UserInfo", input).await.unwrap_err();
    assert_eq!((failure.status, failure.error()), (400, "invalid_scope"));
}

#[tokio::test]
async fn keeps_names_a_hook_exposed() {
    let before = AsyncCallback::from_async(|ctx: HookEndpointContext| async move {
        ctx.endpoint.set_header(
            HeaderName::from_static(EXPOSED),
            HeaderValue::from_static("X-Request-Id"),
        );
        Ok(MiddlewareOutcome::Continue)
    });
    let server = Server::with(BetterAuthOptions {
        hooks: GlobalHooks {
            before: Some(before),
            after: None,
        },
        plugins: vec![provider(OAuthOptions {
            disable_jwt_plugin: true,
            ..options()
        })],
        ..Default::default()
    })
    .await;
    let response = server.userinfo("this-is-not-a-valid-access-token").await;
    assert_eq!(response.status(), 401);
    let exposed = response.header(EXPOSED);
    assert_eq!(exposed, Some("X-Request-Id, WWW-Authenticate"));
}
