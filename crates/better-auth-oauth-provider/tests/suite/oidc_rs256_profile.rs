//! `oidc-rs256-profile.test.ts`

use std::sync::Arc;

use better_auth_oauth2::{Jwks, JwtVerifyOptions, verify_jws_with_jwks};
use better_auth_plugins_auth::jwt::{Algorithm, JwtPlugin};
use serde_json::json;

use super::common::*;

async fn server() -> Server {
    let jwt = JwtPlugin {
        algorithm: Some(Algorithm::RS256),
        rsa_bits: 2048,
        ..Default::default()
    };
    Server::with_plugins(vec![Arc::new(jwt), provider(options())]).await
}

#[tokio::test]
async fn advertises_the_rs256_contract() {
    let server = server().await;
    let metadata = server
        .api("getOpenIdConfig", Default::default())
        .await
        .unwrap();
    for (name, value) in [
        ("issuer", json!(ISSUER)),
        (
            "authorization_endpoint",
            json!(format!("{ISSUER}/oauth2/authorize")),
        ),
        ("token_endpoint", json!(format!("{ISSUER}/oauth2/token"))),
        (
            "userinfo_endpoint",
            json!(format!("{ISSUER}/oauth2/userinfo")),
        ),
        ("jwks_uri", json!(format!("{ISSUER}/jwks"))),
        ("response_types_supported", json!(["code"])),
        ("response_modes_supported", json!(["query"])),
        (
            "grant_types_supported",
            json!(["authorization_code", "client_credentials", "refresh_token"]),
        ),
        ("code_challenge_methods_supported", json!(["S256"])),
        ("subject_types_supported", json!(["public"])),
        ("acr_values_supported", json!(["0"])),
        ("id_token_signing_alg_values_supported", json!(["RS256"])),
    ] {
        assert_eq!(metadata[name], value, "{name}");
    }
    let jwks = server.get("/jwks").await.json();
    let mut keys = jwks["keys"].as_array().unwrap().iter();
    assert!(keys.any(|key| key["alg"] == "RS256" && key["kty"] == "RSA"));
}

#[tokio::test]
async fn issues_an_rs256_id_token_with_the_current_acr() {
    let server = server().await;
    let client = server
        .admin_client(json!({
            "redirect_uris": [CALLBACK],
            "application_type": "native",
            "token_endpoint_auth_method": "client_secret_post",
            "skip_consent": true,
        }))
        .await;
    // The code goes to the registered callback, with the state of the request.
    let params = Params::new(&client, "openid", "oidc-conformance-state");
    let callback = server.authorize(&params).await;
    let (url, expected) = (callback.url(), url::Url::parse(CALLBACK).unwrap());
    assert_eq!(url.origin(), expected.origin());
    assert_eq!(url.path(), expected.path());
    assert_eq!(url.fragment(), None);
    assert_eq!(callback.params("state"), ["oidc-conformance-state"]);
    assert_eq!(callback.params("iss"), [ISSUER]);
    assert!(matches!(&*callback.params("code"), [code] if !code.is_empty()));
    assert_eq!(callback.error(), None);

    let claim = json!({ "id_token": { "acr": { "values": ["1"] } } }).to_string();
    for extra in [("acr_values", "1"), ("claims", claim.as_str())] {
        let nonce = "oidc-conformance-nonce";
        let grant = server
            .code_for(&client, "openid profile email", &[("nonce", nonce), extra])
            .await;
        let response = server.redeem(&client, &grant, &[]).await;
        assert_eq!(response.header("cache-control"), Some("no-store"));
        assert_eq!(response.header("pragma"), Some("no-cache"));
        let tokens = response.json();
        assert_eq!(tokens["scope"], "openid profile email");
        assert_eq!(tokens["token_type"], "Bearer");

        let jwks = server.get("/jwks").await.json();
        let jwks: Jwks = serde_json::from_value(jwks).unwrap();
        let options = JwtVerifyOptions {
            issuer: Some(vec![ISSUER.into()]),
            audience: Some(vec![text(&client, "client_id").into()]),
            algorithms: Some(strings(&["RS256"])),
            ..Default::default()
        };
        let verified = verify_jws_with_jwks(text(&tokens, "id_token"), &jwks, &options).unwrap();
        assert_eq!(verified.protected_header.alg.as_deref(), Some("RS256"));
        let payload = verified.payload;
        assert_eq!(payload["nonce"], nonce);
        assert!(payload["sub"].is_string());
        assert!(payload["auth_time"].is_number());
        assert_eq!(payload["acr"], "0");
        assert!(payload["at_hash"].is_string());
        for claim in ["name", "email", "email_verified"] {
            assert!(!payload.contains_key(claim), "{claim}");
        }

        let info = server.userinfo(text(&tokens, "access_token")).await.json();
        assert_eq!(info["sub"], payload["sub"]);
        assert_eq!(info["name"], server.test_user.name);
        assert_eq!(info["email"], server.test_user.email);
        assert!(info["email_verified"].is_boolean());
    }
}
