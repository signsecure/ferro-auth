//! `introspect.test.ts`

use std::sync::Arc;

use better_auth::api::ApiInput;
use better_auth::test_utils::TestResponse;
use better_auth_core::db::adapter::AdapterAction;
use better_auth_core::error::Error;
use better_auth_core::types::{AsyncCallback, BetterAuthOptions};
use better_auth_oauth_provider::types::{
    CustomAccessTokenClaimsInput, FormatRefreshToken, OAuthOptions, Prefixes,
};
use better_auth_oauth2::{
    AccessTokenJwtVerifyOptions, JoseError, OAuth2Error, ResourceRequestInput,
    VerifyAccessTokenOptions, VerifyAccessTokenRemote, VerifyAccessTokenRequestOptions,
    verify_access_token_request,
};
use chrono::{Duration, Utc};
use serde_json::{Value, json};

use super::common::*;

const RESOURCE: &str = "https://myapi.example.com";
const SCOPE: &str = "openid profile email offline_access";

pub fn provider_options() -> OAuthOptions {
    OAuthOptions {
        resources: vec![RESOURCE.into()],
        enforce_per_client_resources: Some(false),
        ..options()
    }
}

/// A client that can also act on its own with `read:profile`.
pub async fn client(server: &Server, scopes: Option<&[&str]>) -> Value {
    let mut body = json!({
        "redirect_uris": [CALLBACK],
        "application_type": "native",
        "token_endpoint_auth_method": "client_secret_post",
        "skip_consent": true,
        "grant_types": ["authorization_code", "client_credentials", "refresh_token"],
    });
    if let Some(scopes) = scopes {
        body["client_credentials_scopes"] = json!(scopes);
    }
    server.admin_client(body).await
}

async fn setup() -> (Server, Value) {
    let server = Server::with_plugins(plugins_for(provider_options(), ORIGIN)).await;
    let client = client(&server, None).await;
    (server, client)
}

async fn introspect(
    server: &Server,
    client: &Value,
    token: &str,
    hint: Option<&str>,
) -> TestResponse {
    let mut form = vec![("token", token)];
    form.extend(hint.map(|hint| ("token_type_hint", hint)));
    server.form_as(client, "/oauth2/introspect", &form).await
}

async fn jwt_tokens(server: &Server, client: &Value) -> Value {
    server
        .tokens(client, SCOPE, &[("resource", RESOURCE)])
        .await
}

fn assert_active(response: &TestResponse, client: &Value, scope: &str) -> Value {
    let body = assert_ok(response);
    assert_eq!(body["active"], true, "{body}");
    assert_eq!(body["client_id"], client["client_id"]);
    assert_eq!(body["scope"], scope);
    assert_eq!(body["iss"], ORIGIN);
    assert!(body["exp"].is_i64() && body["iat"].is_i64());
    body
}

fn assert_inactive(response: &TestResponse) {
    assert_eq!(assert_ok(response), json!({ "active": false }));
}

#[tokio::test]
async fn requires_client_authentication() {
    let (server, client) = setup().await;
    let tokens = server.tokens(&client, SCOPE, &[]).await;
    let form = [("token", text(&tokens, "access_token"))];
    let response = server.form("/oauth2/introspect", &form).await;
    assert_eq!(response.status(), 401);
    assert_eq!(
        response.header("www-authenticate"),
        Some("Basic realm=\"oauth\"")
    );
    let exposed = response.header("access-control-expose-headers");
    assert_eq!(exposed, Some("WWW-Authenticate"));
}

#[tokio::test]
async fn reports_active_tokens_with_and_without_the_right_hint() {
    let (server, client) = setup().await;
    let jwt = jwt_tokens(&server, &client).await;
    let opaque = server.tokens(&client, SCOPE, &[]).await;
    for (token, hint) in [
        (text(&jwt, "access_token"), "access_token"),
        (text(&opaque, "access_token"), "access_token"),
        (text(&opaque, "refresh_token"), "refresh_token"),
    ] {
        for hint in [Some(hint), None] {
            let response = introspect(&server, &client, token, hint).await;
            let body = assert_active(&response, &client, SCOPE);
            assert!(body["sub"].is_string() && body["sid"].is_string());
        }
    }
}

#[tokio::test]
async fn reports_unknown_tokens_and_wrong_hints_as_inactive() {
    let (server, client) = setup().await;
    let tokens = server.tokens(&client, SCOPE, &[]).await;
    for (token, hint) in [
        (text(&tokens, "refresh_token"), "access_token"),
        (text(&tokens, "access_token"), "refresh_token"),
        ("this-is-not-a-valid-access-token", "access_token"),
    ] {
        assert_inactive(&introspect(&server, &client, token, Some(hint)).await);
    }
}

#[tokio::test]
async fn does_not_read_the_signing_keys_for_every_jwt() {
    let (server, watch) = Server::watched_with(plugins_for(provider_options(), ORIGIN)).await;
    let client = client(&server, None).await;
    let tokens = jwt_tokens(&server, &client).await;
    watch.clear();
    for _ in 0..3 {
        let token = text(&tokens, "access_token");
        let response = introspect(&server, &client, token, Some("access_token")).await;
        assert_active(&response, &client, SCOPE);
    }
    assert!(watch.count(AdapterAction::FindMany, "jwks") <= 1);
}

#[tokio::test]
async fn reports_access_tokens_as_inactive_after_sign_out_but_not_refresh_tokens() {
    let (server, client) = setup().await;
    let opaque = server.tokens(&client, SCOPE, &[]).await;
    let jwt = jwt_tokens(&server, &client).await;
    let input = ApiInput::new().headers(server.headers());
    assert_eq!(server.api("signOut", input).await.unwrap()["success"], true);
    for tokens in [&opaque, &jwt] {
        let token = text(tokens, "access_token");
        assert_inactive(&introspect(&server, &client, token, Some("access_token")).await);
    }
    let token = text(&opaque, "refresh_token");
    let response = introspect(&server, &client, token, Some("refresh_token")).await;
    let body = assert_active(&response, &client, SCOPE);
    assert!(body["sub"].is_string());
    assert_eq!(body.get("sid"), None);
}

/// The session that the only refresh token is bound to.
async fn session_of(server: &Server) -> Value {
    let token = server.records("oauthRefreshToken").await.remove(0);
    server
        .record("session", &[("id", text(&token, "sessionId"))])
        .await
        .unwrap()
}

#[tokio::test]
async fn reports_an_opaque_token_as_inactive_when_its_session_expired() {
    let (server, client) = setup().await;
    let tokens = server.tokens(&client, SCOPE, &[]).await;
    let session = session_of(&server).await;
    let expired = json!({ "expiresAt": Utc::now() - Duration::minutes(1) });
    server
        .update("session", &[("id", text(&session, "id"))], expired)
        .await;
    let stored = server.records("oauthAccessToken").await;
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0]["sessionId"], session["id"]);
    assert!(stored[0]["revoked"].is_null());
    let token = text(&tokens, "access_token");
    assert_inactive(&introspect(&server, &client, token, Some("access_token")).await);
}

#[tokio::test]
async fn reports_a_revoked_opaque_token_as_inactive_while_its_session_is_live() {
    let (server, client) = setup().await;
    let tokens = server.tokens(&client, SCOPE, &[]).await;
    let id = text(&client, "client_id");
    let revoked = json!({ "revoked": Utc::now() });
    server
        .update("oauthAccessToken", &[("clientId", id)], revoked)
        .await;
    let token = text(&tokens, "access_token");
    assert_inactive(&introspect(&server, &client, token, Some("access_token")).await);
}

#[tokio::test]
async fn reports_a_jwt_refreshed_after_the_session_expired_as_active() {
    let (server, client) = setup().await;
    let tokens = jwt_tokens(&server, &client).await;
    let session = session_of(&server).await;
    let expired = json!({ "expiresAt": Utc::now() - Duration::seconds(1) });
    server
        .update("session", &[("id", text(&session, "id"))], expired)
        .await;
    let form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", text(&tokens, "refresh_token")),
        ("resource", RESOURCE),
    ];
    let refreshed = assert_ok(&server.token_as(&client, &form).await);
    let bound = server.records("oauthRefreshToken").await;
    let bound = bound.iter().filter(|it| it["sessionId"] == session["id"]);
    assert_eq!(bound.filter(|it| it["revoked"].is_null()).count(), 1);
    let token = text(&refreshed, "access_token");
    let response = introspect(&server, &client, token, Some("access_token")).await;
    let body = assert_active(&response, &client, SCOPE);
    assert_eq!(body.get("sid"), None);
}

// Configuration.

/// An access token of the client itself, with this prefix.
pub async fn prefixed_access_token(prefix: &str) -> (Server, Value, String) {
    let options = OAuthOptions {
        prefix: Prefixes {
            opaque_access_token: Some(prefix.into()),
            ..Default::default()
        },
        scopes: Some(strings(&["read:profile"])),
        client_privileges: Some(AsyncCallback::from_async(|_| async { Ok(Some(true)) })),
        ..provider_options()
    };
    let server = Server::with_plugins(plugins_for(options, ORIGIN)).await;
    let client = client(&server, Some(&["read:profile"])).await;
    let form = [
        ("grant_type", "client_credentials"),
        ("scope", "read:profile"),
    ];
    let tokens = assert_ok(&server.token_as(&client, &form).await);
    let token = text(&tokens, "access_token").to_owned();
    assert!(token.starts_with(prefix));
    (server, client, token)
}

/// A refresh token with this prefix.
pub async fn prefixed_refresh_token(prefix: &str) -> (Server, Value, String) {
    let options = OAuthOptions {
        prefix: Prefixes {
            refresh_token: Some(prefix.into()),
            ..Default::default()
        },
        scopes: Some(strings(&["openid", "offline_access"])),
        ..provider_options()
    };
    let server = Server::with_plugins(plugins_for(options, ORIGIN)).await;
    let client = client(&server, None).await;
    let tokens = server.tokens(&client, "openid offline_access", &[]).await;
    let token = text(&tokens, "refresh_token").to_owned();
    assert!(token.starts_with(prefix));
    (server, client, token)
}

#[tokio::test]
async fn accepts_prefixed_tokens() {
    let (server, client, token) = prefixed_access_token("hello_").await;
    let response = introspect(&server, &client, &token, Some("access_token")).await;
    assert_active(&response, &client, "read:profile");
    let (server, client, token) = prefixed_refresh_token("hello_rt_").await;
    let response = introspect(&server, &client, &token, Some("refresh_token")).await;
    let body = assert_active(&response, &client, "openid offline_access");
    assert!(body["sub"].is_string());
}

#[tokio::test]
async fn includes_the_audience_and_the_resources_of_a_token() {
    for disable_jwt_plugin in [false, true] {
        let count = |input: CustomAccessTokenClaimsInput| async move {
            let resources = input.resources.unwrap_or_default();
            let claims = json!({
                "resource_count": resources.len(),
                "first_resource": resources.first(),
            });
            Ok(claims.as_object().unwrap().clone())
        };
        let options = OAuthOptions {
            disable_jwt_plugin,
            custom_access_token_claims: Some(AsyncCallback::from_async(count)),
            ..provider_options()
        };
        let plugins = match disable_jwt_plugin {
            true => vec![provider(options) as _],
            false => plugins_for(options, ORIGIN),
        };
        let server = Server::with_plugins(plugins).await;
        let client = client(&server, None).await;
        let tokens = jwt_tokens(&server, &client).await;
        let token = text(&tokens, "access_token");
        assert_eq!(token.contains('.'), !disable_jwt_plugin);
        let response = introspect(&server, &client, token, Some("access_token")).await;
        let body = assert_ok(&response);
        assert_eq!(body["active"], true);
        assert_eq!(body["resource_count"], 1);
        assert_eq!(body["first_resource"], RESOURCE);
        let user_info = format!("{ISSUER}/oauth2/userinfo");
        assert_eq!(body["aud"], json!([RESOURCE, user_info]));
    }
}

/// A format that refuses anything it did not produce.
pub fn sealed_format() -> FormatRefreshToken {
    FormatRefreshToken {
        encrypt: AsyncCallback::from_async(
            |(token, session): (String, Option<String>)| async move {
                let session = session.unwrap_or_default();
                Ok(format!("sealed.{}.{}", hex(&token), hex(&session)))
            },
        ),
        decrypt: AsyncCallback::from_async(|sealed: String| async move {
            let parts: Vec<_> = sealed.split('.').collect();
            let ["sealed", token, session] = parts[..] else {
                let error = JoseError::JwsInvalid("Invalid Compact JWE".into());
                return Err(Error::other(OAuth2Error::Jose(error)));
            };
            Ok(better_auth_oauth_provider::types::DecodedRefreshToken {
                token: unhex(token),
                session_id: Some(unhex(session)).filter(|id| !id.is_empty()),
            })
        }),
    }
}

fn hex(text: &str) -> String {
    text.bytes().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> String {
    let bytes = (0..text.len()).step_by(2);
    let bytes = bytes.map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap());
    String::from_utf8(bytes.collect()).unwrap()
}

/// A server with this refresh token format, and a client.
pub async fn with_format(format: FormatRefreshToken) -> (Server, Value) {
    let options = OAuthOptions {
        scopes: Some(strings(&["openid", "offline_access"])),
        format_refresh_token: Some(format),
        ..provider_options()
    };
    let server = Server::with_plugins(plugins_for(options, ORIGIN)).await;
    let client = client(&server, None).await;
    (server, client)
}

/// Formats that fail for reasons other than the token.
pub fn failing_formats() -> [FormatRefreshToken; 2] {
    let failing = |fail: fn() -> Error| FormatRefreshToken {
        encrypt: AsyncCallback::from_async(|(token, _): (String, Option<String>)| async move {
            Ok(format!("enc.{token}"))
        }),
        decrypt: AsyncCallback::from_async(move |_| async move { Err(fail()) }),
    };
    [
        failing(|| Error::msg("key service unavailable")),
        failing(|| Error::other(OAuth2Error::Jose(JoseError::JwksTimeout))),
    ]
}

#[tokio::test]
async fn treats_values_a_custom_format_refuses_as_unknown() {
    let (server, client) = with_format(sealed_format()).await;
    let tokens = server.tokens(&client, "openid offline_access", &[]).await;
    for hint in [None, Some("access_token"), Some("refresh_token")] {
        assert_inactive(&introspect(&server, &client, "bogus", hint).await);
    }
    let token = text(&tokens, "access_token");
    assert_inactive(&introspect(&server, &client, token, Some("refresh_token")).await);
    let token = text(&tokens, "refresh_token");
    assert!(token.starts_with("sealed."));
    let response = introspect(&server, &client, token, None).await;
    assert_active(&response, &client, "openid offline_access");
}

#[tokio::test]
async fn reports_other_failures_of_a_custom_format_as_server_errors() {
    for format in failing_formats() {
        let (server, client) = with_format(format).await;
        for hint in [None, Some("refresh_token")] {
            assert_eq!(
                introspect(&server, &client, "bogus", hint).await.status(),
                500
            );
        }
    }
}

// JWTs of the same issuer that are not access tokens.

#[tokio::test]
async fn rejects_session_jwts_as_access_tokens() {
    let options = OAuthOptions {
        resources: vec![ORIGIN.into()],
        enforce_per_client_resources: Some(false),
        ..options()
    };
    let jwt = better_auth_plugins_auth::jwt::JwtPlugin {
        issuer: Some(ORIGIN.into()),
        audience: Some(ORIGIN.into()),
        ..Default::default()
    };
    let plugins = vec![Arc::new(jwt) as _, provider(options) as _];
    let server = http_server(plugins, BetterAuthOptions::default()).await;
    let client = client(&server, None).await;
    let access = server.tokens(&client, SCOPE, &[("resource", ORIGIN)]).await;
    let access = text(&access, "access_token");
    let input = ApiInput::new().headers(server.headers());
    let session = server.api("getToken", input).await.unwrap();
    let session = text(&session, "token");
    assert_eq!(session.split('.').count(), 3);

    let response = introspect(&server, &client, access, Some("access_token")).await;
    assert_active(&response, &client, SCOPE);
    let response = introspect(&server, &client, session, Some("access_token")).await;
    assert_eq!(response.json()["active"], false);

    let options = VerifyAccessTokenRequestOptions {
        base: VerifyAccessTokenOptions {
            verify_options: AccessTokenJwtVerifyOptions {
                typ: Some("at+jwt".into()),
                ..AccessTokenJwtVerifyOptions::new(vec![ORIGIN.into()], vec![ORIGIN.into()])
            },
            required_scopes: None,
            is_scope_satisfied: None,
            jwks_url: None,
            jwks_fetch: None,
            jwks_cache_key: None,
            remote_verify: Some(VerifyAccessTokenRemote {
                introspect_url: format!("{}/oauth2/introspect", server.base_url),
                client_id: text(&client, "client_id").into(),
                client_secret: text(&client, "client_secret").into(),
                force: true,
                allow_missing_audience: false,
            }),
            cache: None,
        },
        dpop: None,
    };
    let verify = |token: &str| {
        let request = ResourceRequestInput {
            authorization_header: Some(format!("Bearer {token}")),
            dpop_proof_jwt: None,
            method: "GET".into(),
            url: ORIGIN.into(),
        };
        let options = &options;
        async move { verify_access_token_request(&request, options).await }
    };
    let payload = serde_json::to_value(verify(access).await.unwrap()).unwrap();
    assert_eq!(payload["client_id"], client["client_id"]);
    let error = verify(session).await.unwrap_err();
    assert!(error.to_string().contains("token inactive"), "{error}");
}
