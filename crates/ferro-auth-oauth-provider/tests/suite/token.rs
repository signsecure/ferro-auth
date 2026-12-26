//! `token.test.ts`: authorization codes, ID tokens and the response

use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{Duration, Utc};
use ferro_auth_core::db::adapter::AdapterAction;
use ferro_auth_core::error::Error;
use ferro_auth_core::types::{AsyncCallback, FerroAuthOptions};
use ferro_auth_oauth_provider::types::zod::verification_value_schema;
use ferro_auth_oauth_provider::types::{
    IdTokenClaimsInput, OAuthOptions, TokenResponseFieldsInput,
};
use ferro_auth_oauth2::generate_code_challenge;
use serde_json::{Value, json};
use sha2::{Digest, Sha512};

use crate::common::storage::Watch;
use crate::common::{
    CALLBACK, Grant, Logs, ORIGIN, Params, Server, assert_error, assert_ok, claims, object,
    options, pkce, plugins, plugins_for, random, text,
};

const RESOURCE: &str = "https://myapi.example.com";

/// A client for every built-in grant.
pub async fn client(server: &Server) -> Value {
    server
        .admin_client(json!({
            "token_endpoint_auth_method": "client_secret_post",
            "grant_types": ["authorization_code", "client_credentials", "refresh_token"],
            "redirect_uris": [CALLBACK],
            "application_type": "native",
            "skip_consent": true,
        }))
        .await
}

fn with_resource() -> OAuthOptions {
    OAuthOptions {
        resources: vec![RESOURCE.into()],
        enforce_per_client_resources: Some(false),
        ..options()
    }
}

async fn setup(options: OAuthOptions) -> (Server, Value) {
    let server = Server::with_plugins(plugins_for(options, ORIGIN)).await;
    let client = client(&server).await;
    (server, client)
}

#[tokio::test]
async fn issues_tokens_for_the_requested_scopes() {
    let (server, client) = setup(with_resource()).await;
    for scope in [
        "openid",
        "openid profile",
        "openid email",
        "openid offline_access",
    ] {
        let tokens = server.tokens(&client, scope, &[]).await;
        // Without a resource the access token is opaque.
        assert!(!text(&tokens, "access_token").contains('.'));
        let refreshable = scope.contains("offline_access");
        assert_eq!(
            tokens.get("refresh_token").is_some(),
            refreshable,
            "{scope}"
        );
        assert_eq!(tokens["scope"], scope);
        let id_token = server.verified(text(&tokens, "id_token")).await;
        assert_eq!(id_token["sub"], server.user_id());
        // OIDC Core 5.4: these claims are for UserInfo.
        assert_eq!(id_token.get("name"), None);
        assert_eq!(id_token.get("email"), None);
    }
}

#[tokio::test]
async fn works_without_a_state() {
    let (server, client) = setup(with_resource()).await;
    let (verifier, challenge) = pkce();
    let params = Params::new(&client, "openid", "").without("state");
    let location = server
        .authorize(&params.set("code_challenge", &challenge))
        .await;
    assert_eq!(location.base(), CALLBACK);
    assert_eq!(location.param("state"), None);
    let grant = Grant {
        code: location.code(),
        verifier,
    };
    let tokens = assert_ok(&server.redeem(&client, &grant, &[]).await);
    assert!(tokens["access_token"].is_string() && tokens["id_token"].is_string());
    assert_eq!(tokens["scope"], "openid");
}

#[tokio::test]
async fn issues_a_jwt_for_a_resource() {
    let (server, client) = setup(with_resource()).await;
    let scope = "openid offline_access";
    let grant = server.code_for(&client, scope, &[]).await;
    let response = server
        .redeem(&client, &grant, &[("resource", RESOURCE)])
        .await;
    let tokens = assert_ok(&response);
    assert!(tokens["refresh_token"].is_string());
    assert_eq!(tokens["scope"], scope);
    let id_token = server.verified(text(&tokens, "id_token")).await;
    assert_eq!(id_token["sub"], server.user_id());
    let token = server.verified(text(&tokens, "access_token")).await;
    assert_eq!(token["iss"], ORIGIN);
    assert!(token["aud"].as_array().unwrap().contains(&json!(RESOURCE)));
    assert_eq!(token["azp"], client["client_id"]);
    assert_eq!(token["sub"], server.user_id());
    assert!(token["iat"].is_i64());
    assert_eq!(token["exp"], tokens["expires_at"]);
    assert_eq!(token["scope"], scope);
}

#[tokio::test]
async fn redeems_a_code_once_when_two_requests_race() {
    let (server, watch) = Server::watched(with_resource()).await;
    let client = client(&server).await;
    let grant = server.code_for(&client, "openid offline_access", &[]).await;
    // Pause after reading the code but before consuming it. Let the other
    // request finish issuance first. The next test covers earlier revocation.
    let mut lookup = watch.hold(AdapterAction::FindOne, "session");
    let (lost, won) = tokio::join!(server.redeem(&client, &grant, &[]), async {
        lookup.reached().await;
        let won = server.redeem(&client, &grant, &[]).await;
        lookup.release();
        won
    });
    let tokens = assert_ok(&won);
    assert!(tokens["access_token"].is_string() && tokens["id_token"].is_string());
    assert_error(&lost, 400, "invalid_grant");
    assert_eq!(
        server
            .userinfo(text(&tokens, "access_token"))
            .await
            .status(),
        401
    );
}

#[tokio::test]
async fn fails_a_redemption_whose_tokens_a_replay_revokes() {
    let (server, watch) = Server::watched(with_resource()).await;
    let client = client(&server).await;
    let grant = server.code_for(&client, "openid offline_access", &[]).await;
    let mut insert = watch.hold(AdapterAction::Create, "oauthAccessToken");
    let (redeemed, replay) = tokio::join!(server.redeem(&client, &grant, &[]), async {
        insert.reached().await;
        let replay = server.redeem(&client, &grant, &[]).await;
        insert.release();
        replay
    });
    assert_error(&replay, 400, "invalid_grant");
    assert_error(&redeemed, 400, "invalid_grant");
}

#[tokio::test]
async fn revokes_the_tokens_of_a_replayed_code() {
    let (server, client) = setup(with_resource()).await;
    let grant = server.code_for(&client, "openid", &[]).await;
    let tokens = assert_ok(&server.redeem(&client, &grant, &[]).await);
    let token = text(&tokens, "access_token");
    assert_eq!(server.userinfo(token).await.status(), 200);
    assert_error(
        &server.redeem(&client, &grant, &[]).await,
        400,
        "invalid_grant",
    );
    assert_eq!(server.userinfo(token).await.status(), 401);
}

#[tokio::test]
async fn cleans_up_what_it_can_after_a_replay() {
    let logs = Logs::default();
    let watch = Watch::default();
    let mut config = FerroAuthOptions {
        plugins: plugins(with_resource()),
        logger: logs.logger(),
        ..Default::default()
    };
    config.database = Some(watch.sqlite(&config).await);
    let server = Server::with(config).await;
    let client = client(&server).await;
    let grant = server.code_for(&client, "openid offline_access", &[]).await;
    let tokens = assert_ok(&server.redeem(&client, &grant, &[]).await);

    let cleaned: Arc<Mutex<Vec<String>>> = Arc::default();
    let models = cleaned.clone();
    watch.before(move |action, model| {
        let mut models = models.lock().unwrap();
        let token = matches!(model.as_str(), "oauthAccessToken" | "oauthRefreshToken");
        let mut fails = false;
        if action == AdapterAction::DeleteMany && token {
            fails = models.is_empty() && model == "oauthAccessToken";
            models.push(model);
        }
        Box::pin(async move {
            match fails {
                true => Err(Error::msg("cleanup failed")),
                false => Ok(()),
            }
        })
    });
    logs.clear();
    assert_error(
        &server.redeem(&client, &grant, &[]).await,
        400,
        "invalid_grant",
    );
    let errors = logs.errors();
    let logged = errors
        .iter()
        .any(|(message, _)| message == "authorization code replay cleanup failed");
    assert!(logged, "{errors:?}");
    let expected = ["oauthAccessToken", "oauthRefreshToken", "oauthAccessToken"];
    assert_eq!(*cleaned.lock().unwrap(), expected);
    watch.recover();
    let refreshed = server
        .refresh(&client, text(&tokens, "refresh_token"), &[])
        .await;
    assert_error(&refreshed, 400, "invalid_grant");
}

#[tokio::test]
async fn keeps_a_code_when_its_verifier_is_wrong() {
    let (server, client) = setup(with_resource()).await;
    let grant = server.code_for(&client, "openid", &[]).await;
    let wrong = Grant {
        verifier: random(64),
        ..grant.clone()
    };
    assert_error(
        &server.redeem(&client, &wrong, &[]).await,
        400,
        "invalid_grant",
    );
    assert_ok(&server.redeem(&client, &grant, &[]).await);
    assert_error(
        &server.redeem(&client, &grant, &[]).await,
        400,
        "invalid_grant",
    );
}

#[tokio::test]
async fn rejects_expired_codes_and_unknown_clients() {
    let (server, client) = setup(with_resource()).await;
    let grant = server.code_for(&client, "openid", &[]).await;
    // The digest of a code is computed like an S256 challenge.
    let identifier = generate_code_challenge(&grant.code);
    let past = json!({ "expiresAt": Utc::now() - Duration::seconds(1) });
    server
        .update("verification", &[("identifier", &identifier)], past)
        .await;
    assert_error(
        &server.redeem(&client, &grant, &[]).await,
        400,
        "invalid_grant",
    );

    let form = [
        ("grant_type", "authorization_code"),
        ("client_id", "unknown-client"),
        ("client_secret", "secret"),
        ("code", "not-a-real-code"),
        ("redirect_uri", CALLBACK),
    ];
    assert_error(&server.token(&form).await, 400, "invalid_client");
}

/// RFC 6749 section 4.1.3.
#[tokio::test]
async fn compares_the_redirect_uri_of_a_code() {
    let (server, client) = setup(with_resource()).await;
    let session = server.records("session").await.remove(0);
    for (redirect_uri, error) in [(None, None), (Some(CALLBACK), Some("invalid_grant"))] {
        let (code, (verifier, challenge)) = (random(32), pkce());
        let value = json!({
            "type": "authorization_code",
            "query": {
                "client_id": client["client_id"],
                "scope": "openid",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            },
            "userId": server.user_id(),
            "sessionId": session["id"],
            "authTime": Utc::now().timestamp_millis(),
        });
        let verification = json!({
            "identifier": generate_code_challenge(&code),
            "value": value.to_string(),
            "expiresAt": Utc::now() + Duration::minutes(10),
        });
        server.insert("verification", verification).await;
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("code_verifier", verifier.as_str()),
        ];
        form.extend(redirect_uri.map(|uri| ("redirect_uri", uri)));
        let response = server.token_as(&client, &form).await;
        match error {
            Some(error) => {
                assert_error(&response, 400, error);
            }
            None => assert!(assert_ok(&response)["access_token"].is_string()),
        }
    }
    for (redirect_uri, error) in [
        (None, "invalid_request"),
        (Some("https://attacker.example/callback"), "invalid_grant"),
    ] {
        let grant = server.code_for(&client, "openid", &[]).await;
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", grant.code.as_str()),
        ];
        form.extend(redirect_uri.map(|uri| ("redirect_uri", uri)));
        assert_error(&server.token_as(&client, &form).await, 400, error);
    }
}

#[tokio::test]
async fn adds_custom_claims_to_id_tokens() {
    let custom = json!({
        "given_name": "CustomFirst",
        "family_name": "CustomLast",
        "custom_field": "custom_value",
    });
    let (server, client) = setup(with_id_token_claims(custom)).await;
    let tokens = server.tokens(&client, "openid profile", &[]).await;
    let id_token = server.verified(text(&tokens, "id_token")).await;
    assert_eq!(id_token["given_name"], "CustomFirst");
    assert_eq!(id_token["family_name"], "CustomLast");
    assert_eq!(id_token["custom_field"], "custom_value");
    assert_eq!(id_token.get("name"), None);
    assert_eq!(id_token["sub"], server.user_id());
}

fn with_id_token_claims(claims: Value) -> OAuthOptions {
    OAuthOptions {
        custom_id_token_claims: Some(AsyncCallback::from_async(move |_| {
            let claims = object(claims.clone());
            async { Ok(claims) }
        })),
        ..options()
    }
}

#[tokio::test]
async fn keeps_the_claims_the_provider_owns() {
    let evil = json!({
        "acr": "silver",
        "auth_time": 0,
        "amr": ["evil"],
        "sub": "evil",
        "iss": "https://evil.com",
        "aud": "evil-client",
        "nonce": "evil-nonce",
        "iat": 0,
        "nbf": 0,
        "exp": 0,
        "jti": "evil-jti",
        "azp": "evil-authorized-party",
        "sid": "evil-sid",
        "at_hash": "evil-at-hash",
        "c_hash": "evil-code-hash",
        "s_hash": "evil-state-hash",
        "https://example.com/custom": "safe-custom-claim",
    });
    let (server, client) = setup(with_id_token_claims(evil.clone())).await;
    let tokens = server.tokens(&client, "openid profile", &[]).await;
    let id_token = claims(text(&tokens, "id_token"));
    assert_eq!(id_token["acr"], "0");
    assert_eq!(id_token.get("amr"), None);
    for (name, value) in evil.as_object().unwrap() {
        if name.starts_with("https:") {
            assert_eq!(&id_token[name], value);
        } else {
            assert_ne!(id_token.get(name), Some(value), "{name}");
        }
    }
}

#[tokio::test]
async fn accepts_other_ports_of_loopback_redirect_uris() {
    let (server, _) = setup(options()).await;
    for (registered, requested) in [
        (
            "http://127.0.0.1:8080/callback",
            "http://127.0.0.1:9090/callback",
        ),
        ("http://[::1]:8080/callback", "http://[::1]:3000/callback"),
        (
            "http://127.0.0.1:8080/callback",
            "http://127.0.0.1:8080/other-path",
        ),
    ] {
        let body = json!({
            "token_endpoint_auth_method": "client_secret_post",
            "redirect_uris": [registered],
            "application_type": "native",
            "skip_consent": true,
        });
        let client = server.admin_client(body).await;
        let (verifier, challenge) = pkce();
        let params = Params::new(&client, "openid", "123")
            .set("redirect_uri", requested)
            .set("code_challenge", &challenge);
        let location = server.authorize(&params).await;
        if requested.ends_with("/other-path") {
            assert!(location.has("invalid_redirect"), "{location:?}");
            assert_eq!(location.param("code"), None);
            continue;
        }
        let code = location.code();
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("code_verifier", verifier.as_str()),
            ("redirect_uri", requested),
        ];
        let tokens = assert_ok(&server.token_as(&client, &form).await);
        assert!(tokens["access_token"].is_string());
    }
}

#[tokio::test]
async fn returns_the_authorized_scopes() {
    let (server, client) = setup(options()).await;
    let tokens = server.tokens(&client, "openid profile email", &[]).await;
    assert_eq!(tokens["scope"], "openid profile email");
}

#[tokio::test]
async fn binds_id_tokens_to_access_tokens() {
    let (server, client) = setup(with_resource()).await;
    let tokens = server.tokens(&client, "openid", &[]).await;
    // EdDSA with Ed25519 hashes with SHA-512.
    let digest = Sha512::digest(text(&tokens, "access_token"));
    let expected = URL_SAFE_NO_PAD.encode(&digest[..digest.len() / 2]);
    let id_token = claims(text(&tokens, "id_token"));
    assert_eq!(id_token["at_hash"], expected);

    let grant = server.code_for(&client, "offline_access", &[]).await;
    let response = server
        .redeem(&client, &grant, &[("resource", RESOURCE)])
        .await;
    assert_eq!(assert_ok(&response).get("id_token"), None);
}

#[tokio::test]
async fn gives_id_token_callbacks_the_user_and_the_scopes() {
    let seen: Arc<Mutex<Option<IdTokenClaimsInput>>> = Arc::default();
    let sink = seen.clone();
    let options = OAuthOptions {
        custom_id_token_claims: Some(AsyncCallback::from_async(move |input| {
            *sink.lock().unwrap() = Some(input);
            async { Ok(Default::default()) }
        })),
        ..options()
    };
    let (server, client) = setup(options).await;
    server.tokens(&client, "openid", &[]).await;
    let seen = seen.lock().unwrap().take().unwrap();
    // The struct has no access token, which would not be bound yet.
    let IdTokenClaimsInput {
        user,
        scopes,
        metadata: _,
    } = seen;
    assert_eq!(user.id, server.user_id());
    assert_eq!(scopes, ["openid"]);
}

#[tokio::test]
async fn adds_custom_fields_to_token_responses() {
    let fields = |input: TokenResponseFieldsInput| async move {
        let reference = input
            .verification_value
            .and_then(|value| value.reference_id);
        let fields = match (input.grant_type.as_str(), reference) {
            ("authorization_code", Some(reference)) => json!({ "org_id": reference }),
            _ => json!({ "server_time": "2024-01-01" }),
        };
        Ok(object(fields))
    };
    let options = OAuthOptions {
        scopes: Some(crate::common::strings(&[
            "openid",
            "offline_access",
            "service:read",
        ])),
        client_privileges: crate::common::everyone(),
        custom_token_response_fields: Some(AsyncCallback::from_async(fields)),
        ..options()
    };
    let server = Server::with_plugins(plugins_for(options, ORIGIN)).await;
    let body = json!({
        "token_endpoint_auth_method": "client_secret_post",
        "grant_types": ["authorization_code", "client_credentials", "refresh_token"],
        "redirect_uris": [CALLBACK],
        "application_type": "native",
        "skip_consent": true,
        "client_credentials_scopes": ["service:read"],
    });
    let client = server.admin_client(body).await;
    let tokens = server.tokens(&client, "openid", &[]).await;
    assert!(tokens["access_token"].is_string());
    assert_eq!(tokens["server_time"], "2024-01-01");
    let response = server
        .token_as(&client, &[("grant_type", "client_credentials")])
        .await;
    let tokens = assert_ok(&response);
    assert!(tokens["access_token"].is_string());
    assert_eq!(tokens["server_time"], "2024-01-01");
}

#[tokio::test]
async fn keeps_the_standard_fields_of_token_responses() {
    let options = OAuthOptions {
        custom_token_response_fields: Some(AsyncCallback::from_async(|_| async {
            Ok(object(json!({
                "access_token": "should-be-ignored",
                "token_type": "should-be-ignored",
                "refresh_token": "should-be-ignored",
                "custom_field": "should-be-present",
            })))
        })),
        ..options()
    };
    let (server, client) = setup(options).await;
    let tokens = server.tokens(&client, "openid", &[]).await;
    assert_ne!(tokens["access_token"], "should-be-ignored");
    assert_eq!(tokens["token_type"], "Bearer");
    assert_eq!(tokens.get("refresh_token"), None);
    assert_eq!(tokens["custom_field"], "should-be-present");
}

#[test]
fn validates_the_value_of_a_code() {
    let value = |query: Value| {
        json!({
            "type": "authorization_code",
            "query": query,
            "userId": "user-1",
            "sessionId": "session-1",
        })
    };
    let schema = verification_value_schema();
    let with = |name: &str, member: Value| {
        let mut query = json!({ "client_id": "test", "redirect_uri": "https://example.com" });
        query[name] = member;
        value(query)
    };
    let claims = json!({ "userinfo": { "name": { "essential": true } } }).to_string();
    for query in [
        json!({
            "response_type": "code",
            "client_id": "test-client",
            "redirect_uri": "https://example.com/callback",
            "scope": "openid",
            "state": "abc123",
        }),
        json!({
            "response_type": "code",
            "client_id": "test-client",
            "redirect_uri": "https://example.com/callback",
            "scope": "openid",
        }),
        // Issued without a redirect.
        json!({ "response_type": "code", "client_id": "test-client", "scope": "openid" }),
    ] {
        assert!(schema.accepts(&value(query)));
    }
    assert!(schema.accepts(&with("claims", claims.into())));
    assert!(schema.accepts(&with("prompt", "consent login".into())));
    for (name, member) in [
        ("claims", json!("not-json")),
        ("max_age", json!(-1)),
        ("max_age", json!("")),
        ("max_age", json!("   ")),
        ("prompt", json!("none login")),
    ] {
        assert!(
            !schema.accepts(&with(name, member.clone())),
            "{name}: {member}"
        );
    }
    let coerced = schema.parse(Some(&with("max_age", "30".into()))).unwrap();
    assert_eq!(coerced.unwrap()["query"]["max_age"].as_f64(), Some(30.0));

    let mut wrong_type = with("state", "abc".into());
    wrong_type["type"] = "password_reset".into();
    assert!(!schema.accepts(&wrong_type));
    let mut without_user = with("state", "abc".into());
    let members = without_user.as_object_mut().unwrap();
    members.remove("userId");
    members.remove("sessionId");
    assert!(!schema.accepts(&without_user));
    let mut extended = with("state", "abc".into());
    extended["futureField"] = "should-pass-through".into();
    let parsed = schema.parse(Some(&extended)).unwrap().unwrap();
    assert_eq!(parsed["futureField"], "should-pass-through");
}
