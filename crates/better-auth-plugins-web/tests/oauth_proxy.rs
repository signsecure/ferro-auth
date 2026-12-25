//! Integration tests for `oauth_proxy` plugin.
//!
//! Ported from `packages/better-auth/src/plugins/oauth-proxy/oauth-proxy.test.ts`
//! against REAL preview + production Better Auth instances and local `axum` OIDC server!

mod common;

use std::sync::Arc;

use better_auth::test_utils::{TestConfig, get_test_instance, get_test_instance_with};
use better_auth_core::types::{
    AccountLinkingOptions, AccountOptions, BetterAuthOptions, StoreStateStrategy,
};
use better_auth_crypto::{
    EncryptionPurpose, SecretKey, derive_purpose_key, symmetric_decrypt, symmetric_encrypt,
};
use better_auth_plugins_web::generic_oauth::{
    GenericOAuthConfig, GenericOAuthOptions, generic_oauth,
};
use better_auth_plugins_web::oauth_proxy::{OAuthProxyOptions, ProxySecret, oauth_proxy};
use http::HeaderMap;
use serde_json::{Value, json};
use url::Url;

use common::{MockOidcServer, apply_response_cookies};

#[tokio::test]
async fn oauth_proxy_state_packaging_purpose_separation_and_same_origin() {
    let oidc = MockOidcServer::start("proxy-client").await;
    let proxy_secret = "shared-proxy-purpose-test-secret";

    // 1. Packages database state after auth-state: verification namespace
    let preview = get_test_instance(BetterAuthOptions {
        base_url: Some("http://preview.example.com".into()),
        plugins: vec![
            Arc::new(generic_oauth(GenericOAuthOptions {
                config: vec![GenericOAuthConfig {
                    provider_id: "oidc".to_owned(),
                    discovery_url: Some(oidc.discovery_url()),
                    client_id: "proxy-client".to_owned(),
                    client_secret: Some("proxy-secret".to_owned()),
                    pkce: Some(true),
                    ..Default::default()
                }],
            })),
            Arc::new(oauth_proxy(OAuthProxyOptions {
                production_url: Some("http://localhost:3000".to_owned()),
                secret: Some(ProxySecret::from(proxy_secret)),
                ..Default::default()
            })),
        ],
        ..Default::default()
    })
    .await;

    let sign_in = preview
        .post(
            "/sign-in/social",
            json!({ "provider": "oidc", "callbackURL": "/dashboard" }),
        )
        .await;
    assert_eq!(sign_in.status(), 200);
    let auth_url = Url::parse(sign_in.json()["url"].as_str().unwrap()).unwrap();
    let encrypted_pkg = auth_url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .expect("encrypted proxy state");
    let pkg_key = derive_purpose_key(
        &SecretKey::from(proxy_secret),
        EncryptionPurpose::OAuthProxyPackage,
    );
    let decrypted = symmetric_decrypt(&pkg_key, &encrypted_pkg).expect("decrypt package");
    let payload: Value = serde_json::from_str(&decrypted).unwrap();
    assert_eq!(payload["isOAuthProxy"], true);
    let inner_state = payload["state"].as_str().unwrap();

    let ctx = preview.auth.context().await.unwrap();
    let ver = ctx
        .require_internal_adapter()
        .unwrap()
        .find_verification_value(&format!("auth-state:{inner_state}"))
        .await
        .unwrap();
    assert!(ver.is_some());

    // 2. Rejects profile input encrypted for wrong purpose (oauth-state-cookie or raw pre-upgrade secret)
    let standalone = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(oauth_proxy(Default::default()))],
        ..Default::default()
    })
    .await;
    let sctx = standalone.auth.context().await.unwrap();
    let raw_secret = SecretKey::from(sctx.secret.0.as_str());
    let state_cookie_key = derive_purpose_key(&raw_secret, EncryptionPurpose::OAuthStateCookie);
    let wrong_cipher_purpose =
        symmetric_encrypt(&state_cookie_key, r#"{"callbackURL":"/dashboard"}"#).unwrap();
    let wrong_cipher_raw =
        symmetric_encrypt(&raw_secret, r#"{"callbackURL":"/dashboard"}"#).unwrap();

    for path in ["/callback/google/oauth-proxy", "/oauth-proxy-callback"] {
        for bad_profile in [&wrong_cipher_purpose, &wrong_cipher_raw] {
            let r = standalone
                .get(path)
                .query("callbackURL", "/dashboard")
                .query("profile", bad_profile)
                .await;
            assert_eq!(r.status(), 302);
            assert!(
                r.location().contains("error=invalid_profile"),
                "path {path} must reject cross-purpose ciphertext, got {}",
                r.location()
            );
        }
    }

    // 3. Same-origin does NOT redirect to /oauth-proxy
    let same_origin = get_test_instance(BetterAuthOptions {
        base_url: Some("http://localhost:3000".into()),
        plugins: vec![
            Arc::new(generic_oauth(GenericOAuthOptions {
                config: vec![GenericOAuthConfig {
                    provider_id: "oidc".to_owned(),
                    discovery_url: Some(oidc.discovery_url()),
                    client_id: "proxy-client".to_owned(),
                    client_secret: Some("proxy-secret".to_owned()),
                    pkce: Some(true),
                    ..Default::default()
                }],
            })),
            Arc::new(oauth_proxy(OAuthProxyOptions {
                production_url: Some("http://localhost:3000".to_owned()),
                ..Default::default()
            })),
        ],
        ..Default::default()
    })
    .await;
    let same_start = same_origin
        .post(
            "/sign-in/social",
            json!({ "provider": "oidc", "callbackURL": "/dashboard" }),
        )
        .await;
    let mut same_hdrs = HeaderMap::new();
    apply_response_cookies(&mut same_hdrs, &same_start);
    let http_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let prov_resp = http_client
        .get(same_start.json()["url"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    let cb_loc = prov_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let same_cb = same_origin.get(&cb_loc).headers(&same_hdrs).await;
    assert_eq!(same_cb.status(), 302);
    assert!(!same_cb.location().contains("/oauth-proxy"));
    assert!(same_cb.location().contains("/dashboard"));
}

#[tokio::test]
async fn oauth_proxy_cross_environment_preview_production_signin_linking_and_secret_mismatch() {
    let oidc = MockOidcServer::start("cross-env-client").await;
    let proxy_secret = "shared-oauth-proxy-secret-32-bytes";

    let oidc_cfg = || GenericOAuthConfig {
        provider_id: "oidc".to_owned(),
        discovery_url: Some(oidc.discovery_url()),
        client_id: "cross-env-client".to_owned(),
        client_secret: Some("cross-env-secret".to_owned()),
        pkce: Some(true),
        ..Default::default()
    };

    let preview = get_test_instance(BetterAuthOptions {
        base_url: Some("http://preview.example.com".into()),
        secret: Some("preview-main-secret-at-least-32-chars".into()),
        account: AccountOptions {
            account_linking: AccountLinkingOptions {
                allow_different_emails: Some(true),
                ..Default::default()
            },
            ..Default::default()
        },
        plugins: vec![
            Arc::new(generic_oauth(GenericOAuthOptions {
                config: vec![oidc_cfg()],
            })),
            Arc::new(oauth_proxy(OAuthProxyOptions {
                production_url: Some("http://localhost:3000".to_owned()),
                secret: Some(ProxySecret::from(proxy_secret)),
                ..Default::default()
            })),
        ],
        ..Default::default()
    })
    .await;

    let production = get_test_instance_with(
        BetterAuthOptions {
            base_url: Some("http://localhost:3000".into()),
            secret: Some("production-main-secret-at-least-32-chars".into()),
            plugins: vec![
                Arc::new(generic_oauth(GenericOAuthOptions {
                    config: vec![oidc_cfg()],
                })),
                Arc::new(oauth_proxy(OAuthProxyOptions {
                    secret: Some(ProxySecret::from(proxy_secret)),
                    ..Default::default()
                })),
            ],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    let http_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. Full cross-environment sign-in: preview initiates -> provider redirects to production -> production exchanges & forwards encrypted profile to preview -> preview creates user & session (production DB stays clean!)
    let start = preview
        .post(
            "/sign-in/social",
            json!({ "provider": "oidc", "callbackURL": "/dashboard" }),
        )
        .await;
    assert_eq!(start.status(), 200);
    let mut initiating_browser_hdrs = HeaderMap::new();
    apply_response_cookies(&mut initiating_browser_hdrs, &start);
    let auth_url = Url::parse(start.json()["url"].as_str().unwrap()).unwrap();
    let redir_uri = auth_url
        .query_pairs()
        .find(|(k, _)| k == "redirect_uri")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    assert_eq!(redir_uri, "http://localhost:3000/api/auth/callback/oidc");

    let prov_resp = http_client.get(auth_url.as_str()).send().await.unwrap();
    let prod_cb_url = prov_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    // Hit production callback (note: no cookies from preview!)
    let prod_cb = production.get(&prod_cb_url).await;
    assert_eq!(prod_cb.status(), 302);
    let preview_proxy_loc = prod_cb.location().to_owned();
    assert!(
        preview_proxy_loc
            .starts_with("http://preview.example.com/api/auth/callback/oidc/oauth-proxy"),
        "expected preview proxy redirect, got {preview_proxy_loc}"
    );
    assert!(preview_proxy_loc.contains("profile="));

    // Production DB must NOT have created the user!
    let prod_ctx = production.auth.context().await.unwrap();
    assert!(
        prod_ctx
            .require_internal_adapter()
            .unwrap()
            .find_user_by_email("oidc-user@example.com", false)
            .await
            .unwrap()
            .is_none()
    );

    // Hit preview proxy callback WITH initiating-browser proof -> creates user & session on preview!
    let preview_final = preview
        .get(&preview_proxy_loc)
        .headers(&initiating_browser_hdrs)
        .await;
    assert_eq!(preview_final.status(), 302);
    assert_eq!(preview_final.location(), "/dashboard");
    let mut preview_sess_hdrs = HeaderMap::new();
    apply_response_cookies(&mut preview_sess_hdrs, &preview_final);
    let sess = preview
        .get("/get-session")
        .headers(&preview_sess_hdrs)
        .await
        .json();
    assert_eq!(sess["user"]["email"], "oidc-user@example.com");

    // 2. Cross-environment account linking on preview
    let signed = preview.sign_in_with_test_user().await;
    *oidc.state.userinfo.lock().unwrap() = json!({
        "sub": "linked-proxy-sub",
        "email": "different-email@example.com",
        "name": "Linked Proxy",
        "email_verified": true
    });
    let link_start = preview
        .post(
            "/link-social",
            json!({ "provider": "oidc", "callbackURL": "/settings" }),
        )
        .headers(&signed.headers)
        .await;
    assert_eq!(link_start.status(), 200);
    let mut link_browser_hdrs = signed.headers.clone();
    apply_response_cookies(&mut link_browser_hdrs, &link_start);
    let link_auth_url = link_start.json()["url"].as_str().unwrap().to_owned();
    let link_prov = http_client.get(&link_auth_url).send().await.unwrap();
    let link_prod_cb = production
        .get(
            link_prov
                .headers()
                .get("location")
                .unwrap()
                .to_str()
                .unwrap(),
        )
        .await;
    assert_eq!(link_prod_cb.status(), 302);
    let link_preview_final = preview
        .get(link_prod_cb.location())
        .headers(&link_browser_hdrs)
        .await;
    assert_eq!(link_preview_final.status(), 302);
    assert_eq!(link_preview_final.location(), "/settings");

    let prev_ctx = preview.auth.context().await.unwrap();
    let accts = prev_ctx
        .require_internal_adapter()
        .unwrap()
        .find_accounts(signed.user_id())
        .await
        .unwrap();
    assert!(
        accts
            .iter()
            .any(|a| a.provider_id == "oidc" && a.account_id == "linked-proxy-sub")
    );

    // 3. Mismatched proxy secrets fail cleanly
    let wrong_prod = get_test_instance_with(
        BetterAuthOptions {
            base_url: Some("http://localhost:3000".into()),
            plugins: vec![
                Arc::new(generic_oauth(GenericOAuthOptions {
                    config: vec![oidc_cfg()],
                })),
                Arc::new(oauth_proxy(OAuthProxyOptions {
                    secret: Some(ProxySecret::from("wrong-proxy-secret-32-characters!!")),
                    ..Default::default()
                })),
            ],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;
    let mismatch_cb = wrong_prod.get(&prod_cb_url).await;
    assert_eq!(mismatch_cb.status(), 302);
    assert!(mismatch_cb.location().contains("error="));
}

#[tokio::test]
async fn oauth_proxy_cookie_strategy_form_post_and_max_age_expiration() {
    let oidc = MockOidcServer::start("cookie-proxy-client").await;

    let test = get_test_instance(BetterAuthOptions {
        account: AccountOptions {
            store_state_strategy: Some(StoreStateStrategy::Cookie),
            ..Default::default()
        },
        plugins: vec![
            Arc::new(generic_oauth(GenericOAuthOptions {
                config: vec![GenericOAuthConfig {
                    provider_id: "oidc".to_owned(),
                    discovery_url: Some(oidc.discovery_url()),
                    client_id: "cookie-proxy-client".to_owned(),
                    client_secret: Some("cookie-proxy-secret".to_owned()),
                    pkce: Some(true),
                    ..Default::default()
                }],
            })),
            Arc::new(oauth_proxy(OAuthProxyOptions {
                current_url: Some("http://preview-localhost:3000".to_owned()),
                max_age: Some(60),
                ..Default::default()
            })),
        ],
        ..Default::default()
    })
    .await;

    // 1. Cookie state strategy packages state + stateCookie and handles constructor additionalData
    let start = test
        .post(
            "/sign-in/social",
            json!({
                "provider": "oidc",
                "callbackURL": "/dashboard",
                "additionalData": { "constructor": "acme" }
            }),
        )
        .await;
    assert_eq!(start.status(), 200);
    let auth_url = Url::parse(start.json()["url"].as_str().unwrap()).unwrap();
    let enc_state = auth_url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    assert!(enc_state.len() > 50);

    // 2. form_post POST callback forwards code + state cleanly to proxy
    let http_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let prov_resp = http_client.get(auth_url.as_str()).send().await.unwrap();
    let cb_url = Url::parse(
        prov_resp
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap(),
    )
    .unwrap();
    let code = cb_url
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    let form_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("code", &code)
        .append_pair("state", &enc_state)
        .finish();
    let post_cb = test
        .request(http::Method::POST, "/callback/oidc")
        .body("application/x-www-form-urlencoded", form_body)
        .await;
    assert_eq!(post_cb.status(), 302);
    assert!(post_cb.location().contains("/callback/oidc/oauth-proxy"));
    assert!(post_cb.location().contains("profile="));

    // 3. Expired payload (older than maxAge) is rejected with payload_expired
    let ctx = test.auth.context().await.unwrap();
    let profile_key = derive_purpose_key(
        &SecretKey::from(ctx.secret.0.as_str()),
        EncryptionPurpose::OAuthProxyProfile,
    );
    let expired_payload = json!({
        "userInfo": {
            "id": "u1",
            "email": "exp@example.com",
            "name": "Expired",
            "emailVerified": true
        },
        "account": {
            "providerId": "oidc",
            "accountId": "u1"
        },
        "state": "some-state",
        "callbackURL": "/dashboard",
        "timestamp": chrono::Utc::now().timestamp_millis() - 120_000
    });
    let enc_expired = symmetric_encrypt(&profile_key, &expired_payload.to_string()).unwrap();
    let exp_res = test
        .get("/callback/oidc/oauth-proxy")
        .query("callbackURL", "/dashboard")
        .query("profile", &enc_expired)
        .await;
    assert_eq!(exp_res.status(), 302);
    assert!(exp_res.location().contains("error=payload_expired"));
}

/// Regression test for B1: Rejects untrusted nested callbackURL, protocol-relative URLs,
/// and spoofed substring paths in oauth_proxy.
#[tokio::test]
async fn oauth_proxy_rejects_nested_open_redirects_and_protocol_relative_urls() {
    let oidc = MockOidcServer::start("b1-client").await;
    let proxy_secret = "b1-shared-proxy-secret-32-bytes!";

    let preview = get_test_instance_with(
        BetterAuthOptions {
            base_url: Some("http://preview.example.com".into()),
            plugins: vec![
                Arc::new(generic_oauth(GenericOAuthOptions {
                    config: vec![GenericOAuthConfig {
                        provider_id: "oidc".to_owned(),
                        discovery_url: Some(oidc.discovery_url()),
                        client_id: "b1-client".to_owned(),
                        client_secret: Some("b1-secret".to_owned()),
                        pkce: Some(true),
                        ..Default::default()
                    }],
                })),
                Arc::new(oauth_proxy(OAuthProxyOptions {
                    production_url: Some("http://localhost:3000".to_owned()),
                    secret: Some(ProxySecret::from(proxy_secret)),
                    ..Default::default()
                })),
            ],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    // 1. Untrusted nested callbackURL / protocol-relative `//evil.com` rejected at initiation
    for bad_cb in [
        "https://evil.example/steal",
        "//evil.example/steal",
        "/\\evil.example/steal",
        "javascript:alert(1)",
    ] {
        let r = preview
            .post(
                "/sign-in/social",
                json!({ "provider": "oidc", "callbackURL": bad_cb }),
            )
            .await;
        assert_eq!(
            r.status(),
            403,
            "untrusted callbackURL `{bad_cb}` must be rejected with 403"
        );
    }

    // 2. Decrypted profile containing untrusted callbackURL or protocol-relative target is rejected
    let profile_key = derive_purpose_key(
        &SecretKey::from(proxy_secret),
        EncryptionPurpose::OAuthProxyProfile,
    );
    for evil_dest in ["https://evil.example/phish", "//evil.example/phish"] {
        let evil_payload = json!({
            "userInfo": {
                "id": "u1",
                "email": "u1@example.com",
                "name": "U1",
                "emailVerified": true
            },
            "account": {
                "providerId": "oidc",
                "accountId": "u1"
            },
            "state": "any-state",
            "callbackURL": evil_dest,
            "timestamp": chrono::Utc::now().timestamp_millis()
        });
        let enc = symmetric_encrypt(&profile_key, &evil_payload.to_string()).unwrap();
        let res = preview
            .get("/callback/oidc/oauth-proxy")
            .query("callbackURL", "/safe")
            .query("profile", &enc)
            .await;
        assert_eq!(res.status(), 302);
        assert!(
            res.location().contains("error=invalid_callback_url"),
            "decrypted untrusted destination `{evil_dest}` must be rejected, got {}",
            res.location()
        );
    }

    // 3. Query `callbackURL` with untrusted origin on completion endpoint is rejected
    let bad_q = preview
        .get("/callback/oidc/oauth-proxy")
        .query("callbackURL", "//evil.example/bounce")
        .query("profile", "ignored")
        .await;
    assert_eq!(bad_q.status(), 302);
    assert!(bad_q.location().contains("error=invalid_callback_url"));
}

/// Regression tests for B2: Database-mode completion requires initiating-browser proof cookie
/// AND atomically consumes DB state so concurrent completions persist EXACTLY 1 session.
#[tokio::test]
async fn oauth_proxy_database_mode_browser_proof_and_atomic_single_redemption() {
    let oidc = MockOidcServer::start("b2-client").await;
    let proxy_secret = "b2-shared-proxy-secret-32-bytes!";

    let oidc_cfg = || GenericOAuthConfig {
        provider_id: "oidc".to_owned(),
        discovery_url: Some(oidc.discovery_url()),
        client_id: "b2-client".to_owned(),
        client_secret: Some("b2-secret".to_owned()),
        pkce: Some(true),
        ..Default::default()
    };

    let preview = get_test_instance_with(
        BetterAuthOptions {
            base_url: Some("http://preview.example.com".into()),
            plugins: vec![
                Arc::new(generic_oauth(GenericOAuthOptions {
                    config: vec![oidc_cfg()],
                })),
                Arc::new(oauth_proxy(OAuthProxyOptions {
                    production_url: Some("http://localhost:3000".to_owned()),
                    secret: Some(ProxySecret::from(proxy_secret)),
                    ..Default::default()
                })),
            ],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    let production = get_test_instance_with(
        BetterAuthOptions {
            base_url: Some("http://localhost:3000".into()),
            plugins: vec![
                Arc::new(generic_oauth(GenericOAuthOptions {
                    config: vec![oidc_cfg()],
                })),
                Arc::new(oauth_proxy(OAuthProxyOptions {
                    secret: Some(ProxySecret::from(proxy_secret)),
                    ..Default::default()
                })),
            ],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    let http_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let start = preview
        .post(
            "/sign-in/social",
            json!({ "provider": "oidc", "callbackURL": "/dashboard" }),
        )
        .await;
    assert_eq!(start.status(), 200);
    let mut browser_hdrs = HeaderMap::new();
    apply_response_cookies(&mut browser_hdrs, &start);

    let prov_resp = http_client
        .get(start.json()["url"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    let prod_cb = production
        .get(
            prov_resp
                .headers()
                .get("location")
                .unwrap()
                .to_str()
                .unwrap(),
        )
        .await;
    assert_eq!(prod_cb.status(), 302);
    let preview_proxy_loc = prod_cb.location().to_owned();

    // 1. Another browser WITHOUT the initiating-browser proof cookie is REJECTED (state_mismatch)
    let without_proof = preview.get(&preview_proxy_loc).await;
    assert_eq!(without_proof.status(), 302);
    assert!(
        without_proof.location().contains("error=state_mismatch"),
        "completion without browser proof cookie must fail with state_mismatch, got {}",
        without_proof.location()
    );

    // 2. Concurrent completions WITH the proof cookie: EXACTLY 1 succeeds and EXACTLY 1 session persisted!
    let (r1, r2) = tokio::join!(
        preview.get(&preview_proxy_loc).headers(&browser_hdrs),
        preview.get(&preview_proxy_loc).headers(&browser_hdrs),
    );
    let successes = [&r1, &r2]
        .into_iter()
        .filter(|r| r.status() == 302 && r.location() == "/dashboard")
        .count();
    let mismatches = [&r1, &r2]
        .into_iter()
        .filter(|r| r.status() == 302 && r.location().contains("error=state_mismatch"))
        .count();
    assert_eq!(
        successes, 1,
        "exactly one concurrent completion must succeed"
    );
    assert_eq!(
        mismatches, 1,
        "concurrent replay must fail with state_mismatch"
    );

    let sessions = preview
        .db()
        .await
        .find_many(better_auth_core::db::adapter::FindManyArgs {
            model: "session".to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        sessions.len(),
        1,
        "concurrent proxy completions must persist exactly 1 session"
    );
}

/// Regression test for B3: Rejects non-positive / out-of-range `max_age` and safely handles
/// extreme `i64::MIN`/`i64::MAX` timestamps without overflow.
#[tokio::test]
async fn oauth_proxy_defensive_max_age_and_extreme_timestamps() {
    // 1. Non-positive or out-of-range max_age fails plugin initialization
    for bad_max_age in [0, -10, 100_000] {
        let auth = better_auth::better_auth(BetterAuthOptions {
            plugins: vec![Arc::new(oauth_proxy(OAuthProxyOptions {
                max_age: Some(bad_max_age),
                ..Default::default()
            }))],
            ..Default::default()
        });
        assert!(
            auth.context().await.is_err(),
            "max_age={bad_max_age} must be rejected"
        );
    }

    // 2. Extreme timestamps (i64::MIN / i64::MAX) do not overflow/panic and return payload_expired
    let test = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(oauth_proxy(Default::default()))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;
    let ctx = test.auth.context().await.unwrap();
    let profile_key = derive_purpose_key(
        &SecretKey::from(ctx.secret.0.as_str()),
        EncryptionPurpose::OAuthProxyProfile,
    );
    for extreme_ts in [i64::MIN, i64::MAX] {
        let payload = json!({
            "userInfo": {
                "id": "u1",
                "email": "extreme@example.com",
                "name": "Extreme",
                "emailVerified": true
            },
            "account": {
                "providerId": "oidc",
                "accountId": "u1"
            },
            "state": "some-state",
            "callbackURL": "/dashboard",
            "timestamp": extreme_ts
        });
        let enc = symmetric_encrypt(&profile_key, &payload.to_string()).unwrap();
        let res = test
            .get("/callback/oidc/oauth-proxy")
            .query("callbackURL", "/dashboard")
            .query("profile", &enc)
            .await;
        assert_eq!(res.status(), 302);
        assert!(
            res.location().contains("error=payload_expired"),
            "extreme timestamp {extreme_ts} must fail cleanly with payload_expired, got {}",
            res.location()
        );
    }
}
