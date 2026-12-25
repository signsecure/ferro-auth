//! `oauthClient/endpoints-rotate-keys.test.ts`

use std::sync::{Arc, LazyLock};

use better_auth::api::ApiInput;
use better_auth::test_utils::TestResponse;
use better_auth_adapters::memory::MemoryDb;
use better_auth_core::db::adapter::{AdapterAction, DbAdapter};
use better_auth_core::types::{
    AdvancedOptions, BetterAuthOptions, Callback, DatabaseOption, GenerateId, TrustedOrigins,
};
use better_auth_oauth_provider::types::OAuthOptions;
use better_auth_oauth2::CLIENT_ASSERTION_TYPE;
use serde_json::{Value, json};

use crate::common::keys::{Key, assertion_claims};
use crate::common::setup::startup_error;
use crate::common::storage::Watch;
use crate::common::*;

const PATH: &str = "/oauth2/client/rotate-keys";
static URL: LazyLock<String> = LazyLock::new(|| format!("{ISSUER}{PATH}"));

fn rotating() -> OAuthOptions {
    OAuthOptions {
        allow_client_key_rotation: true,
        ..options()
    }
}

fn config(options: OAuthOptions) -> BetterAuthOptions {
    BetterAuthOptions {
        trusted_origins: Some(TrustedOrigins::Static(strings(&[
            "https://trusted.example.com",
        ]))),
        plugins: plugins(options),
        ..Default::default()
    }
}

fn es256(kid: &str) -> Key {
    Key::with_kid("ES256", kid)
}

fn key_set(keys: &[&Key]) -> Value {
    let keys: Vec<_> = keys.iter().map(|key| key.jwk()).collect();
    json!({ "keys": keys })
}

async fn client(server: &Server, key: &Key) -> String {
    let body = json!({
        "redirect_uris": ["http://localhost:5000/callback"],
        "application_type": "native",
        "skip_consent": true,
        "token_endpoint_auth_method": "private_key_jwt",
        "jwks": key.jwks(),
    });
    text(&server.admin_client(body).await, "client_id").to_owned()
}

fn request(assertion: &str, jwks: Value) -> Value {
    json!({
        "client_assertion_type": CLIENT_ASSERTION_TYPE,
        "client_assertion": assertion,
        "jwks": jwks,
    })
}

async fn rotate_with(server: &Server, assertion: &str, jwks: Value) -> TestResponse {
    server.post(PATH, request(assertion, jwks)).await
}

async fn rotate(server: &Server, client: &str, signer: &Key, next: &[&Key]) -> TestResponse {
    rotate_with(server, &signer.assertion(client, &URL), key_set(next)).await
}

/// Whether the client can authenticate with a key.
async fn accepts(server: &Server, client: &str, key: &Key) -> bool {
    let assertion = key.assertion(client, &format!("{ISSUER}/oauth2/introspect"));
    let form = [
        ("token", "not-a-real-token"),
        ("client_assertion_type", CLIENT_ASSERTION_TYPE),
        ("client_assertion", assertion.as_str()),
    ];
    match server.form("/oauth2/introspect", &form).await.status() {
        200 => true,
        401 => false,
        status => panic!("unexpected status {status}"),
    }
}

#[tokio::test]
async fn is_off_by_default() {
    let server = Server::new(options()).await;
    let response = rotate_with(&server, "a.b.c", es256("k").jwks()).await;
    assert_error(&response, 403, "access_denied");
}

#[tokio::test]
async fn replaces_the_keys() {
    let server = Server::with(config(rotating())).await;
    let (old, new) = (es256("old"), es256("new"));
    let id = client(&server, &old).await;
    let response = rotate(&server, &id, &old, &[&new]).await;
    let rotated = assert_ok(&response);
    assert!(
        response
            .header("cache-control")
            .unwrap()
            .contains("no-store")
    );
    assert_eq!(rotated["client_id"], id);
    let keys = rotated["jwks"]["keys"].as_array().unwrap();
    assert!(keys.len() == 1 && keys[0]["kid"] == "new");
    assert!(accepts(&server, &id, &new).await);
    assert!(!accepts(&server, &id, &old).await);
}

#[tokio::test]
async fn adds_a_key_before_dropping_the_old_one() {
    let server = Server::with(config(rotating())).await;
    let (old, new) = (es256("old"), es256("new"));
    let id = client(&server, &old).await;
    assert_ok(&rotate(&server, &id, &old, &[&old, &new]).await);
    assert!(accepts(&server, &id, &old).await && accepts(&server, &id, &new).await);

    let body = request(&new.assertion(&id, &URL), new.jwks());
    let dropped = server
        .api("rotateClientKeys", ApiInput::new().body(body))
        .await;
    assert_eq!(
        dropped.unwrap()["jwks"]["keys"].as_array().unwrap().len(),
        1
    );
    assert!(!accepts(&server, &id, &old).await && accepts(&server, &id, &new).await);

    // The old key cannot bring in another one.
    let attacker = es256("attacker");
    let refused = rotate(&server, &id, &old, &[&attacker]).await;
    assert_error(&refused, 401, "invalid_client");
    assert!(!accepts(&server, &id, &attacker).await);
}

#[tokio::test]
async fn only_accepts_assertions_for_this_endpoint() {
    let server = Server::with(config(rotating())).await;
    let old = es256("old");
    let id = client(&server, &old).await;
    let token = format!("{ISSUER}/oauth2/token");
    let introspect = format!("{ISSUER}/oauth2/introspect");
    let audiences = [
        json!(token),
        json!(introspect),
        json!(ISSUER),
        json!(ORIGIN),
        json!([ISSUER, ORIGIN, token]),
    ];
    let send = |audience: Value| {
        let mut claims = assertion_claims(&id, "");
        claims["aud"] = audience;
        let assertion = old.sign(claims);
        let server = &server;
        async move { rotate_with(server, &assertion, es256("new").jwks()).await }
    };
    for audience in audiences {
        assert_error(&send(audience).await, 401, "invalid_client");
    }
    assert!(accepts(&server, &id, &old).await);
    assert_ok(&send(json!([ISSUER, *URL])).await);
}

#[tokio::test]
async fn rejects_unusable_keys_before_touching_the_client() {
    let server = Server::with(config(rotating())).await;
    let old = es256("old");
    let id = client(&server, &old).await;
    let private = serde_json::to_value(&old.private).unwrap();
    for keys in [
        json!([]),
        json!([{ "kty": "oct", "k": "c2VjcmV0" }]),
        json!([private]),
    ] {
        let assertion = old.assertion(&id, &URL);
        let response = rotate_with(&server, &assertion, json!({ "keys": keys })).await;
        assert_error(&response, 400, "invalid_client_metadata");
    }
    assert!(accepts(&server, &id, &old).await);
}

#[tokio::test]
async fn refuses_clients_without_inline_keys() {
    let server = Server::with(config(rotating())).await;
    let (signer, next) = (es256("signer"), es256("next"));
    for extra in [
        json!({}),
        json!({
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks_uri": "https://trusted.example.com/jwks.json",
        }),
    ] {
        let mut body = json!({
            "redirect_uris": ["http://localhost:5000/callback"],
            "application_type": "native",
            "skip_consent": true,
        });
        let extra = extra.as_object().unwrap().clone();
        body.as_object_mut().unwrap().extend(extra);
        let client = server.admin_client(body).await;
        let refused = rotate(&server, text(&client, "client_id"), &signer, &[&next]).await;
        assert_error(&refused, 400, "invalid_client");
    }
}

#[tokio::test]
async fn refuses_a_trusted_client_before_spending_its_assertion() {
    const TRUSTED: &str = "trusted-client";
    let server = Server::with(config(OAuthOptions {
        cached_trusted_clients: vec![TRUSTED.into()],
        generate_client_id: Some(Callback(Arc::new(|| TRUSTED.into()))),
        ..rotating()
    }))
    .await;
    let old = es256("old");
    let id = client(&server, &old).await;
    assert_eq!(id, TRUSTED);
    let refused = rotate(&server, &id, &old, &[&es256("new")]).await;
    let description = assert_error(&refused, 400, "invalid_client");
    assert!(description.contains("updated manually"), "{description}");
    assert_eq!(server.records("oauthClientAssertion").await.len(), 0);
}

#[tokio::test]
async fn works_with_a_trailing_slash_in_the_base_url() {
    let server = Server::with(BetterAuthOptions {
        base_url: Some(format!("{ISSUER}/").into()),
        ..config(rotating())
    })
    .await;
    let old = es256("old");
    let id = client(&server, &old).await;
    assert_ok(&rotate(&server, &id, &old, &[&es256("new")]).await);
}

#[tokio::test]
async fn needs_a_database_that_enforces_single_use() {
    let database = MemoryDb::default();
    let memory = BetterAuthOptions {
        database: Some(DatabaseOption::Factory(Callback(Arc::new(
            move |options| Ok(database.adapter(options)? as Arc<dyn DbAdapter>),
        )))),
        ..config(rotating())
    };
    let server = better_auth::BetterAuthBuilder::new(memory).build();
    let error = server.context().await.err().unwrap().to_string();
    assert!(error.contains("single-use"), "{error}");

    let mut advanced = AdvancedOptions::default();
    advanced.database.generate_id = Some(GenerateId::Serial);
    let serial = BetterAuthOptions {
        advanced,
        ..config(rotating())
    };
    let error = startup_error(serial).await;
    assert!(error.contains("single-use"), "{error}");
}

#[tokio::test]
async fn accepts_an_assertion_once() {
    let server = Server::with(config(rotating())).await;
    let (signer, added) = (es256("signer"), es256("added"));
    let id = client(&server, &signer).await;
    let assertion = signer.assertion(&id, &URL);
    assert_ok(&rotate_with(&server, &assertion, key_set(&[&signer, &added])).await);
    let next = key_set(&[&signer, &es256("attacker")]);
    let replayed = rotate_with(&server, &assertion, next).await;
    assert_eq!(replayed.status(), 400);
    let description = replayed.json()["error_description"].to_string();
    assert!(description.contains("already been used"), "{description}");
    assert!(accepts(&server, &id, &added).await);
}

#[tokio::test]
async fn loses_to_a_change_between_verification_and_write() {
    let watch = Watch::default();
    let mut config = config(rotating());
    config.database = Some(watch.sqlite(&config).await);
    let server = Server::with(config).await;
    let (old, new, owner) = (es256("old"), es256("new"), es256("owner"));
    let id = client(&server, &old).await;
    let mut write = watch.hold(AdapterAction::IncrementOne, "oauthClient");
    let next = [&new];
    let (refused, ()) = tokio::join!(rotate(&server, &id, &old, &next), async {
        write.reached().await;
        let keys = json!({ "jwks": owner.jwks().to_string() });
        server
            .update("oauthClient", &[("clientId", &id)], keys)
            .await;
        write.release();
    });
    assert_error(&refused, 409, "invalid_request");
    assert!(
        refused
            .header("cache-control")
            .unwrap()
            .contains("no-store")
    );
    assert!(accepts(&server, &id, &owner).await);
    assert!(!accepts(&server, &id, &new).await);
    assert!(!accepts(&server, &id, &old).await);
}
