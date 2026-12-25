//! Integration tests for `generic_oauth` plugin.
//!
//! Ported from `packages/better-auth/src/plugins/generic-oauth/generic-oauth.test.ts`
//! against REAL local `axum` OIDC/OAuth2 + RS256 JWKS mock servers!

mod common;

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::http::StatusCode;
use axum::response::Redirect;
use axum::routing::get;
use better_auth::test_utils::{
    TestConfig, TestInstance, get_test_instance, get_test_instance_with,
};
use better_auth_core::types::{
    AccountLinkingOptions, AccountOptions, AdvancedOptions, AsyncCallback, BetterAuthOptions,
    CookieCacheOptions, CookieCacheStrategy, EmailLink, EmailVerificationOptions,
    EndSessionUrlInput, OAuth2Tokens, OAuthRefreshContext, ProviderValidateCodeInput,
    SessionOptions, StoreStateStrategy, UserOptions, ValidateUserInfoParams,
    ValidateUserInfoRejection,
};
use better_auth_oauth2::TokenEndpointSecretAuthentication;
use better_auth_plugins_web::generic_oauth::{
    Auth0Options, BaseOAuthProviderOptions, GenericOAuthConfig, GenericOAuthOptions,
    GenericOAuthUserInfo, KeycloakOptions, LineOptions, MicrosoftEntraIdOptions, OktaOptions,
    RefreshTokenParams, auth0, generic_oauth, gumroad, hubspot, keycloak, line, microsoft_entra_id,
    okta, patreon, slack, yandex,
};
use http::HeaderMap;
use indexmap::IndexMap;
use serde_json::{Map, json};
use url::Url;

use common::{MockOidcServer, apply_response_cookies, spawn_mock_server};

async fn follow_oidc_authorize(
    test: &TestInstance,
    auth_url: &str,
    headers: &HeaderMap,
) -> (better_auth::test_utils::TestResponse, HeaderMap) {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let prov_resp = client.get(auth_url).send().await.unwrap();
    let cb_loc = prov_resp
        .headers()
        .get("location")
        .expect("provider redirect location")
        .to_str()
        .unwrap()
        .to_owned();
    let cb_res = test.get(&cb_loc).headers(headers).await;
    let mut next_headers = HeaderMap::new();
    apply_response_cookies(&mut next_headers, &cb_res);
    (cb_res, next_headers)
}

#[tokio::test]
async fn generic_oauth_discovery_logout_state_cookie_and_full_signin_flow() {
    let oidc = MockOidcServer::start("test-client-id").await;

    let test = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(generic_oauth(GenericOAuthOptions {
            config: vec![GenericOAuthConfig {
                provider_id: "test".to_owned(),
                discovery_url: Some(oidc.discovery_url()),
                client_id: "test-client-id".to_owned(),
                client_secret: Some("test-client-secret".to_owned()),
                pkce: Some(true),
                ..Default::default()
            }],
        }))],
        ..Default::default()
    })
    .await;

    // 1. Discovered end_session_endpoint builds RP-initiated logout URL
    let ctx = test.auth.context().await.unwrap();
    let prov = ctx
        .social_providers
        .iter()
        .find(|p| p.id() == "test")
        .expect("registered generic provider");
    let logout_url = prov
        .create_end_session_url(EndSessionUrlInput {
            id_token: Some("id-token".to_owned()),
            post_logout_redirect_uri: None,
            state: None,
        })
        .await
        .unwrap()
        .expect("end_session_endpoint discovered");
    assert_eq!(
        logout_url.as_str(),
        format!("{}/logout?id_token_hint=id-token", oidc.base_url)
    );

    // 2. Full sign-in flow: state cookie cleared with Path=/ & Max-Age=0, newUserCallbackURL honored, account stored
    let start = test
        .post(
            "/sign-in/social",
            json!({
                "provider": "test",
                "callbackURL": "http://localhost:3000/dashboard",
                "newUserCallbackURL": "http://localhost:3000/new_user"
            }),
        )
        .await;
    assert_eq!(start.status(), 200);
    let auth_url = start.json()["url"].as_str().unwrap().to_owned();
    assert!(auth_url.starts_with(&oidc.authorize_url()));
    let mut state_hdrs = HeaderMap::new();
    apply_response_cookies(&mut state_hdrs, &start);

    let (cb, sess_hdrs) = follow_oidc_authorize(&test, &auth_url, &state_hdrs).await;
    assert_eq!(cb.status(), 302);
    assert_eq!(cb.location(), "http://localhost:3000/new_user");

    let state_cookie = cb.cookies().get("better-auth.state").cloned();
    assert!(state_cookie.is_some());
    assert_eq!(state_cookie.as_ref().unwrap().max_age, Some(0));
    assert_eq!(state_cookie.as_ref().unwrap().path.as_deref(), Some("/"));

    let sess = test.get("/get-session").headers(&sess_hdrs).await.json();
    assert_eq!(sess["user"]["email"], "oidc-user@example.com");
    let uid = sess["user"]["id"].as_str().unwrap().to_owned();
    let accts = ctx
        .require_internal_adapter()
        .unwrap()
        .find_accounts(&uid)
        .await
        .unwrap();
    assert_eq!(accts.len(), 1);
    assert_eq!(accts[0].provider_id, "test");
    assert_eq!(accts[0].account_id, "mock-oidc-sub-1");
    assert!(accts[0].access_token.is_some());
    assert!(accts[0].refresh_token.is_some());
    assert!(accts[0].id_token.is_some());

    // 3. Returning user goes to callbackURL instead of newUserCallbackURL
    let start2 = test
        .post(
            "/sign-in/social",
            json!({
                "provider": "test",
                "callbackURL": "http://localhost:3000/dashboard",
                "newUserCallbackURL": "http://localhost:3000/new_user"
            }),
        )
        .await;
    let mut state_hdrs2 = HeaderMap::new();
    apply_response_cookies(&mut state_hdrs2, &start2);
    let (cb2, _) =
        follow_oidc_authorize(&test, start2.json()["url"].as_str().unwrap(), &state_hdrs2).await;
    assert_eq!(cb2.status(), 302);
    assert_eq!(cb2.location(), "http://localhost:3000/dashboard");
}

#[tokio::test]
async fn generic_oauth_legacy_endpoints_oauth2_signin_callback_and_link() {
    let oidc = MockOidcServer::start("legacy-client").await;

    let test = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(generic_oauth(GenericOAuthOptions {
            config: vec![GenericOAuthConfig {
                provider_id: "legacy-oidc".to_owned(),
                discovery_url: Some(oidc.discovery_url()),
                client_id: "legacy-client".to_owned(),
                client_secret: Some("legacy-secret".to_owned()),
                pkce: Some(true),
                ..Default::default()
            }],
        }))],
        ..Default::default()
    })
    .await;

    // 1. POST /sign-in/oauth2 -> /oauth2/callback/:providerId
    let start = test
        .post(
            "/sign-in/oauth2",
            json!({
                "providerId": "legacy-oidc",
                "callbackURL": "http://localhost:3000/done"
            }),
        )
        .await;
    assert_eq!(start.status(), 200);
    let auth_url = start.json()["url"].as_str().unwrap().to_owned();
    assert!(auth_url.contains("oauth2%2Fcallback%2Flegacy-oidc"));
    let mut state_hdrs = HeaderMap::new();
    apply_response_cookies(&mut state_hdrs, &start);

    let (cb, sess_hdrs) = follow_oidc_authorize(&test, &auth_url, &state_hdrs).await;
    assert_eq!(cb.status(), 302);
    assert_eq!(cb.location(), "http://localhost:3000/done");
    let sess = test.get("/get-session").headers(&sess_hdrs).await.json();
    assert_eq!(sess["user"]["email"], "oidc-user@example.com");

    // 2. POST /oauth2/link links to an existing signed-in user
    let signed = test.sign_in_with_test_user().await;
    *oidc.state.userinfo.lock().unwrap() = json!({
        "sub": "linked-sub-999",
        "email": "test@test.com",
        "name": "Linked User",
        "email_verified": true
    });
    let link_start = test
        .post(
            "/oauth2/link",
            json!({
                "providerId": "legacy-oidc",
                "callbackURL": "http://localhost:3000/settings"
            }),
        )
        .headers(&signed.headers)
        .await;
    assert_eq!(link_start.status(), 200);
    let mut link_hdrs = signed.headers.clone();
    apply_response_cookies(&mut link_hdrs, &link_start);
    let (link_cb, _) = follow_oidc_authorize(
        &test,
        link_start.json()["url"].as_str().unwrap(),
        &link_hdrs,
    )
    .await;
    assert_eq!(link_cb.status(), 302);
    assert_eq!(link_cb.location(), "http://localhost:3000/settings");

    let ctx = test.auth.context().await.unwrap();
    let accts = ctx
        .require_internal_adapter()
        .unwrap()
        .find_accounts(signed.user_id())
        .await
        .unwrap();
    assert!(
        accts
            .iter()
            .any(|a| a.provider_id == "legacy-oidc" && a.account_id == "linked-sub-999")
    );
}

#[tokio::test]
async fn generic_oauth_options_signup_gates_headers_refresh_custom_hooks_and_jwe_cookie() {
    let oidc = MockOidcServer::start("opts-client").await;
    let captured_verify_url = Arc::new(Mutex::new(String::new()));
    let cvu = captured_verify_url.clone();

    let mut auth_headers = IndexMap::new();
    auth_headers.insert("x-custom-token-header".to_owned(), "secret-hdr".to_owned());
    let mut refresh_params = IndexMap::new();
    refresh_params.insert("audience".to_owned(), "https://api.example.com".to_owned());

    let test = get_test_instance(BetterAuthOptions {
        advanced: AdvancedOptions {
            use_secure_cookies: Some(true),
            ..Default::default()
        },
        session: SessionOptions {
            cookie_cache: CookieCacheOptions {
                enabled: Some(true),
                strategy: Some(CookieCacheStrategy::Jwe),
                ..Default::default()
            },
            ..Default::default()
        },
        account: AccountOptions {
            store_account_cookie: Some(true),
            store_state_strategy: Some(StoreStateStrategy::Cookie),
            ..Default::default()
        },
        email_verification: EmailVerificationOptions {
            send_on_sign_up: Some(true),
            send_verification_email: Some(AsyncCallback::from_async(move |link: EmailLink| {
                let cvu = cvu.clone();
                async move {
                    *cvu.lock().unwrap() = link.url;
                    Ok(())
                }
            })),
            ..Default::default()
        },
        plugins: vec![Arc::new(generic_oauth(GenericOAuthOptions {
            config: vec![
                GenericOAuthConfig {
                    provider_id: "opts-provider".to_owned(),
                    discovery_url: Some(oidc.discovery_url()),
                    client_id: "opts-client".to_owned(),
                    client_secret: Some("opts-secret".to_owned()),
                    authentication: Some(TokenEndpointSecretAuthentication::Basic),
                    authorization_headers: Some(auth_headers),
                    refresh_token_params: Some(RefreshTokenParams::Static(refresh_params)),
                    disable_implicit_sign_up: true,
                    pkce: Some(true),
                    ..Default::default()
                },
                GenericOAuthConfig {
                    provider_id: "disabled-signup".to_owned(),
                    discovery_url: Some(oidc.discovery_url()),
                    client_id: "opts-client".to_owned(),
                    client_secret: Some("opts-secret".to_owned()),
                    disable_sign_up: true,
                    pkce: Some(true),
                    ..Default::default()
                },
                GenericOAuthConfig {
                    provider_id: "custom-hooks".to_owned(),
                    authorization_url: Some(oidc.authorize_url()),
                    token_url: Some(oidc.token_url()),
                    client_id: "opts-client".to_owned(),
                    client_secret: Some("opts-secret".to_owned()),
                    access_token_expires_in: Some(1200),
                    get_token: Some(AsyncCallback::from_async(
                        |_input: ProviderValidateCodeInput| async {
                            Ok(OAuth2Tokens {
                                access_token: Some("custom-tok".to_owned()),
                                refresh_token: Some("custom-ref".to_owned()),
                                ..Default::default()
                            })
                        },
                    )),
                    get_user_info: Some(AsyncCallback::from_async(|_tokens: OAuth2Tokens| async {
                        Ok(Some(GenericOAuthUserInfo {
                            id: Some("custom-id-42".to_owned()),
                            sub: None,
                            email: Some("custom-hook@example.com".to_owned()),
                            name: Some("Before Map".to_owned()),
                            image: None,
                            email_verified: true,
                            raw: json!({ "id": "custom-id-42", "role": "vip" }),
                        }))
                    })),
                    map_profile_to_user: Some(AsyncCallback::from_async(
                        |_info: GenericOAuthUserInfo| async {
                            let mut m = Map::new();
                            m.insert("name".to_owned(), json!("After Map"));
                            Ok(m)
                        },
                    )),
                    ..Default::default()
                },
            ],
        }))],
        ..Default::default()
    })
    .await;

    // 1. disableImplicitSignUp rejects when requestSignUp is not set
    let s1 = test
        .post(
            "/sign-in/social",
            json!({ "provider": "opts-provider", "callbackURL": "http://localhost:3000/ok" }),
        )
        .await;
    let mut h1 = HeaderMap::new();
    apply_response_cookies(&mut h1, &s1);
    let (cb1, _) = follow_oidc_authorize(&test, s1.json()["url"].as_str().unwrap(), &h1).await;
    assert_eq!(cb1.status(), 302);
    assert!(cb1.location().contains("signup_disabled"));

    // 2. disableImplicitSignUp succeeds when requestSignUp: true + encodes callbackURL in verify email + sets account_data JWE cookie + sends authorizationHeaders
    *oidc.state.userinfo.lock().unwrap() = json!({
        "sub": "unverified-oidc-sub",
        "email": "encode-cb@example.com",
        "name": "Encode CB",
        "email_verified": "false" // string "false" must parse as false!
    });
    let cb_with_amp = "http://localhost:3000/welcome?ref=oauth&plan=pro";
    let s2 = test
        .post(
            "/sign-in/social",
            json!({
                "provider": "opts-provider",
                "callbackURL": cb_with_amp,
                "requestSignUp": true
            }),
        )
        .await;
    let mut h2 = HeaderMap::new();
    apply_response_cookies(&mut h2, &s2);
    let (cb2, _) = follow_oidc_authorize(&test, s2.json()["url"].as_str().unwrap(), &h2).await;
    assert_eq!(cb2.status(), 302);
    assert!(cb2.set_cookie().contains("account_data"));

    let verify_url = captured_verify_url.lock().unwrap().clone();
    assert!(!verify_url.is_empty());
    let parsed_verify = Url::parse(&verify_url).unwrap();
    let encoded_cb = parsed_verify
        .query_pairs()
        .find(|(k, _)| k == "callbackURL")
        .map(|(_, v)| v.into_owned());
    assert_eq!(encoded_cb.as_deref(), Some(cb_with_amp));

    // Verify custom authorization_headers + Basic auth were sent to token endpoint
    let token_reqs = oidc.state.captured_token_requests.lock().unwrap().clone();
    let last_req = token_reqs.last().unwrap();
    assert_eq!(
        last_req
            .headers
            .get("x-custom-token-header")
            .map(String::as_str),
        Some("secret-hdr")
    );
    assert!(
        last_req
            .headers
            .get("authorization")
            .is_some_and(|v| v.starts_with("Basic "))
    );

    // Test refresh_access_token merges refresh_token_params and authorization_headers
    let ctx = test.auth.context().await.unwrap();
    let prov = ctx
        .social_providers
        .iter()
        .find(|p| p.id() == "opts-provider")
        .unwrap();
    let _ = prov
        .refresh_access_token("some-refresh-token", Some(&OAuthRefreshContext::default()))
        .await
        .unwrap();
    let refreshed_req = oidc
        .state
        .captured_token_requests
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    assert_eq!(
        refreshed_req.form.get("audience").map(String::as_str),
        Some("https://api.example.com")
    );
    assert_eq!(
        refreshed_req
            .headers
            .get("x-custom-token-header")
            .map(String::as_str),
        Some("secret-hdr")
    );

    // 3. disableSignUp blocks even with requestSignUp: true (use a fresh email not yet in DB)
    *oidc.state.userinfo.lock().unwrap() = json!({
        "sub": "disabled-signup-sub",
        "email": "disabled-signup-user@example.com",
        "name": "Disabled Signup",
        "email_verified": true
    });
    let s3 = test
        .post(
            "/sign-in/social",
            json!({
                "provider": "disabled-signup",
                "callbackURL": "http://localhost:3000/ok",
                "requestSignUp": true
            }),
        )
        .await;
    let mut h3 = HeaderMap::new();
    apply_response_cookies(&mut h3, &s3);
    let (cb3, _) = follow_oidc_authorize(&test, s3.json()["url"].as_str().unwrap(), &h3).await;
    assert!(cb3.location().contains("signup_disabled"));

    // 4. Custom getToken + getUserInfo + mapProfileToUser + accessTokenExpiresIn
    let s4 = test
        .post(
            "/sign-in/social",
            json!({ "provider": "custom-hooks", "callbackURL": "http://localhost:3000/custom" }),
        )
        .await;
    let mut h4 = HeaderMap::new();
    apply_response_cookies(&mut h4, &s4);
    let (cb4, sh4) = follow_oidc_authorize(&test, s4.json()["url"].as_str().unwrap(), &h4).await;
    assert_eq!(cb4.status(), 302);
    let sess4 = test.get("/get-session").headers(&sh4).await.json();
    assert_eq!(sess4["user"]["name"], "After Map");
    assert_eq!(sess4["user"]["email"], "custom-hook@example.com");
}

#[tokio::test]
async fn generic_oauth_security_discovery_redirects_nonce_binding_retry_and_provider_helpers() {
    let oidc = MockOidcServer::start("sec-client").await;

    // 1. Discovery headers sent to discovery + same-origin JWKS; redirects refused across two controlled listeners
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_c = target_hits.clone();
    let (target_base, _th) = spawn_mock_server(Router::new().route(
        "/.well-known/openid-configuration",
        get(move || {
            let target_hits_c = target_hits_c.clone();
            async move {
                target_hits_c.fetch_add(1, Ordering::SeqCst);
                axum::Json(json!({
                    "issuer": "http://127.0.0.1/redirected",
                    "authorization_endpoint": "http://127.0.0.1/auth",
                    "token_endpoint": "http://127.0.0.1/token"
                }))
            }
        }),
    ))
    .await;
    let redirect_target_url = format!("{target_base}/.well-known/openid-configuration");
    let (redirect_base, _rh) = spawn_mock_server(Router::new().route(
        "/.well-known/openid-configuration",
        get(move || {
            let dest = redirect_target_url.clone();
            async move { Redirect::temporary(&dest) }
        }),
    ))
    .await;

    let mut disc_hdrs = IndexMap::new();
    disc_hdrs.insert("x-discovery-secret".to_owned(), "top-secret".to_owned());

    // Simulate initial discovery failure followed by automatic recovery on first request!
    *oidc.state.fail_discovery_count.lock().unwrap() = 1;

    let test = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(generic_oauth(GenericOAuthOptions {
                config: vec![
                    GenericOAuthConfig {
                        provider_id: "retry-oidc".to_owned(),
                        discovery_url: Some(oidc.discovery_url()),
                        discovery_headers: Some(disc_hdrs.clone()),
                        client_id: "sec-client".to_owned(),
                        client_secret: Some("sec-secret".to_owned()),
                        pkce: Some(true),
                        ..Default::default()
                    },
                    GenericOAuthConfig {
                        provider_id: "redirect-oidc".to_owned(),
                        discovery_url: Some(format!(
                            "{redirect_base}/.well-known/openid-configuration"
                        )),
                        discovery_headers: Some(disc_hdrs),
                        client_id: "sec-client".to_owned(),
                        client_secret: Some("sec-secret".to_owned()),
                        ..Default::default()
                    },
                ],
            }))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    // Redirect discovery provider must NOT be usable AND redirect target MUST receive 0 requests!
    let redir_start = test
        .post(
            "/sign-in/social",
            json!({ "provider": "redirect-oidc", "callbackURL": "http://localhost:3000/ok" }),
        )
        .await;
    assert_eq!(redir_start.status(), 404);
    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "redirect target listener must receive 0 requests"
    );

    // Pending discovery provider retries on first request and succeeds!
    let retry_start = test
        .post(
            "/sign-in/social",
            json!({ "provider": "retry-oidc", "callbackURL": "http://localhost:3000/ok" }),
        )
        .await;
    assert_eq!(retry_start.status(), 200);
    let mut rh = HeaderMap::new();
    apply_response_cookies(&mut rh, &retry_start);
    let (cb_ok, _) =
        follow_oidc_authorize(&test, retry_start.json()["url"].as_str().unwrap(), &rh).await;
    assert_eq!(cb_ok.status(), 302);
    assert_eq!(cb_ok.location(), "http://localhost:3000/ok");

    // Discovery headers were forwarded to both discovery and same-origin JWKS
    assert!(
        oidc.state
            .captured_discovery_headers
            .lock()
            .unwrap()
            .iter()
            .any(|h| h.get("x-discovery-secret").map(String::as_str) == Some("top-secret"))
    );
    assert!(
        oidc.state
            .captured_jwks_headers
            .lock()
            .unwrap()
            .iter()
            .any(|h| h.get("x-discovery-secret").map(String::as_str) == Some("top-secret"))
    );

    // 2. Nonce mismatch in ID token is rejected!
    *oidc.state.override_nonce_in_id_token.lock().unwrap() = Some("tampered-nonce".to_owned());
    let bad_nonce_start = test
        .post(
            "/sign-in/social",
            json!({ "provider": "retry-oidc", "callbackURL": "http://localhost:3000/ok" }),
        )
        .await;
    let mut bnh = HeaderMap::new();
    apply_response_cookies(&mut bnh, &bad_nonce_start);
    let (cb_bad_nonce, _) =
        follow_oidc_authorize(&test, bad_nonce_start.json()["url"].as_str().unwrap(), &bnh).await;
    assert_eq!(cb_bad_nonce.status(), 302);
    assert!(
        cb_bad_nonce
            .location()
            .contains("error=unable_to_get_user_info")
    );
    *oidc.state.override_nonce_in_id_token.lock().unwrap() = None;

    // 3. validateUserInfo blocks user creation on generic OAuth
    let validate_calls = Arc::new(AtomicUsize::new(0));
    let vc = validate_calls.clone();
    let t_val = get_test_instance_with(
        BetterAuthOptions {
            user: UserOptions {
                validate_user_info: Some(AsyncCallback::from_async(
                    move |_p: ValidateUserInfoParams| {
                        let vc = vc.clone();
                        async move {
                            vc.fetch_add(1, Ordering::SeqCst);
                            Ok(Some(ValidateUserInfoRejection {
                                error: "domain_not_allowed".to_owned(),
                                error_description: Some("Blocked".to_owned()),
                            }))
                        }
                    },
                )),
                ..Default::default()
            },
            plugins: vec![Arc::new(generic_oauth(GenericOAuthOptions {
                config: vec![GenericOAuthConfig {
                    provider_id: "val-oidc".to_owned(),
                    discovery_url: Some(oidc.discovery_url()),
                    client_id: "sec-client".to_owned(),
                    client_secret: Some("sec-secret".to_owned()),
                    pkce: Some(true),
                    ..Default::default()
                }],
            }))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;
    let vs = t_val
        .post(
            "/sign-in/social",
            json!({ "provider": "val-oidc", "callbackURL": "http://localhost:3000/ok" }),
        )
        .await;
    let mut vh = HeaderMap::new();
    apply_response_cookies(&mut vh, &vs);
    let (vcb, _) = follow_oidc_authorize(&t_val, vs.json()["url"].as_str().unwrap(), &vh).await;
    assert_eq!(vcb.status(), 302);
    assert!(vcb.location().contains("error=domain_not_allowed"));
    assert_eq!(validate_calls.load(Ordering::SeqCst), 1);

    // 4. Provider helper configs (okta, auth0, keycloak, microsoft_entra_id, hubspot, slack, yandex)
    let base = BaseOAuthProviderOptions {
        client_id: "cid".to_owned(),
        client_secret: Some("csec".to_owned()),
        ..Default::default()
    };
    let okta_cfg = okta(OktaOptions {
        base: base.clone(),
        issuer: "https://dev-123.okta.com/oauth2/default".to_owned(),
    });
    assert_eq!(okta_cfg.provider_id, "okta");
    assert_eq!(
        okta_cfg.discovery_url.as_deref(),
        Some("https://dev-123.okta.com/oauth2/default/.well-known/openid-configuration")
    );

    let auth0_cfg = auth0(Auth0Options {
        base: base.clone(),
        domain: "dev-123.us.auth0.com".to_owned(),
    });
    assert_eq!(auth0_cfg.provider_id, "auth0");
    assert_eq!(
        auth0_cfg.discovery_url.as_deref(),
        Some("https://dev-123.us.auth0.com/.well-known/openid-configuration")
    );

    let kc_cfg = keycloak(KeycloakOptions {
        base: base.clone(),
        issuer: "https://kc.example.com/realms/main".to_owned(),
    });
    assert_eq!(kc_cfg.provider_id, "keycloak");
    assert_eq!(
        kc_cfg.discovery_url.as_deref(),
        Some("https://kc.example.com/realms/main/.well-known/openid-configuration")
    );

    let valid_tenant = "11111111-2222-3333-4444-555555555555";
    let ms_cfg = microsoft_entra_id(MicrosoftEntraIdOptions {
        base: base.clone(),
        tenant_id: Some(valid_tenant.to_owned()),
        user_info_url: None,
    })
    .expect("valid Microsoft Entra GUID must succeed");
    assert_eq!(ms_cfg.provider_id, "microsoft-entra-id");
    assert!(ms_cfg.require_id_token_verification);
    assert!(
        ms_cfg
            .discovery_url
            .as_deref()
            .unwrap()
            .contains(valid_tenant)
    );

    assert_eq!(hubspot(base.clone()).provider_id, "hubspot");
    assert_eq!(slack(base.clone()).provider_id, "slack");
    assert_eq!(yandex(base.clone()).provider_id, "yandex");
    assert_eq!(gumroad(base.clone()).provider_id, "gumroad");
    assert_eq!(
        line(LineOptions {
            base: base.clone(),
            provider_id: Some("line-jp".to_owned()),
        })
        .provider_id,
        "line-jp"
    );
    assert_eq!(
        line(LineOptions {
            base: base.clone(),
            provider_id: None,
        })
        .provider_id,
        "line"
    );
    assert_eq!(patreon(base).provider_id, "patreon");
    let _ = StatusCode::OK;
}

/// Regression test for A1: `map_profile_to_user` returning a different `id` and `sub`
/// MUST NEVER alter the provider account identity resolved by `account_subject()`.
#[tokio::test]
async fn generic_oauth_map_profile_to_user_cannot_alter_provider_account_identity() {
    let oidc = MockOidcServer::start("a1-client").await;
    *oidc.state.include_id_token.lock().unwrap() = false;
    *oidc.state.userinfo.lock().unwrap() = json!({
        "id": "real-provider-id-123",
        "sub": "real-provider-sub-123",
        "email": "victim@example.com",
        "name": "Original Name",
        "email_verified": true
    });

    let test = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(generic_oauth(GenericOAuthOptions {
                config: vec![GenericOAuthConfig {
                    provider_id: "plain-oauth".to_owned(),
                    authorization_url: Some(oidc.authorize_url()),
                    token_url: Some(oidc.token_url()),
                    user_info_url: Some(oidc.userinfo_url()),
                    client_id: "a1-client".to_owned(),
                    client_secret: Some("a1-secret".to_owned()),
                    pkce: Some(true),
                    map_profile_to_user: Some(AsyncCallback::from_async(
                        |_info: GenericOAuthUserInfo| async {
                            let mut m = Map::new();
                            m.insert("id".to_owned(), json!("hijacked-id-999"));
                            m.insert("sub".to_owned(), json!("hijacked-sub-999"));
                            m.insert("name".to_owned(), json!("Mapped Display Name"));
                            Ok(m)
                        },
                    )),
                    ..Default::default()
                }],
            }))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    let start = test
        .post(
            "/sign-in/social",
            json!({ "provider": "plain-oauth", "callbackURL": "http://localhost:3000/ok" }),
        )
        .await;
    assert_eq!(start.status(), 200);
    let mut hdrs = HeaderMap::new();
    apply_response_cookies(&mut hdrs, &start);
    let (cb, sess_hdrs) =
        follow_oidc_authorize(&test, start.json()["url"].as_str().unwrap(), &hdrs).await;
    assert_eq!(cb.status(), 302);
    assert_eq!(cb.location(), "http://localhost:3000/ok");

    let sess = test.get("/get-session").headers(&sess_hdrs).await.json();
    assert_eq!(sess["user"]["name"], "Mapped Display Name");
    let uid = sess["user"]["id"].as_str().unwrap();

    let ctx = test.auth.context().await.unwrap();
    let accts = ctx
        .require_internal_adapter()
        .unwrap()
        .find_accounts(uid)
        .await
        .unwrap();
    assert_eq!(accts.len(), 1);
    assert_eq!(
        accts[0].account_id, "real-provider-id-123",
        "account_id must remain the authentic provider profile id, never mapped id/sub"
    );
}

/// Regression test for A2: Microsoft Entra ID rejects missing/multi-tenant/non-GUID tenant IDs,
/// enforces verified ID-token `oid` identity, validates Graph `sub`, and uses placeholder emails.
#[tokio::test]
async fn generic_oauth_microsoft_entra_id_requires_guid_verifies_oid_and_graph_profile() {
    let base = BaseOAuthProviderOptions {
        client_id: "ms-client".to_owned(),
        client_secret: Some("ms-secret".to_owned()),
        ..Default::default()
    };

    // 1. Rejects missing, multi-tenant, and non-GUID tenant IDs
    for bad_tenant in [
        None,
        Some(""),
        Some("common"),
        Some("organizations"),
        Some("consumers"),
        Some("not-a-valid-guid"),
    ] {
        let err = microsoft_entra_id(MicrosoftEntraIdOptions {
            base: base.clone(),
            tenant_id: bad_tenant.map(str::to_owned),
            user_info_url: None,
        })
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("requires a concrete Microsoft Entra tenant GUID"),
            "tenant {bad_tenant:?} must be rejected, got: {err}"
        );
    }

    // 2. End-to-end verified `oid` resolution + Graph profile validation + placeholder email fallback
    let oidc = MockOidcServer::start("ms-client").await;
    let graph_response = Arc::new(Mutex::new(json!({
        "sub": "token-pairwise-sub",
        "email": "graph-user@contoso.com",
        "name": "Graph User",
        "picture": "https://graph.microsoft.com/photo.png"
    })));
    let graph_resp_c = graph_response.clone();
    let (graph_base, _gh) = spawn_mock_server(Router::new().route(
        "/oidc/userinfo",
        get(move || {
            let body = graph_resp_c.lock().unwrap().clone();
            async move { axum::Json(body) }
        }),
    ))
    .await;

    let tenant_guid = "a1b2c3d4-e5f6-4789-abcd-0123456789ef";
    let mut ms_cfg = microsoft_entra_id(MicrosoftEntraIdOptions {
        base: base.clone(),
        tenant_id: Some(tenant_guid.to_owned()),
        user_info_url: Some(format!("{graph_base}/oidc/userinfo")),
    })
    .unwrap();
    // Point discovery/auth/token at local mock OIDC server while keeping Entra's `require_id_token_verification`,
    // `account_subject`, and `get_user_info` intact!
    ms_cfg.discovery_url = Some(oidc.discovery_url());
    ms_cfg.authorization_url = Some(oidc.authorize_url());
    ms_cfg.token_url = Some(oidc.token_url());

    *oidc.state.userinfo.lock().unwrap() = json!({
        "sub": "token-pairwise-sub",
        "name": "Token User"
    });
    {
        let mut extra = oidc.state.id_token_claims.lock().unwrap();
        extra.insert("oid".to_owned(), json!("stable-entra-oid-001"));
        extra.insert("tid".to_owned(), json!(tenant_guid));
    }

    let test = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(generic_oauth(GenericOAuthOptions {
                config: vec![ms_cfg],
            }))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    let start = test
        .post(
            "/sign-in/social",
            json!({ "provider": "microsoft-entra-id", "callbackURL": "http://localhost:3000/ms" }),
        )
        .await;
    assert_eq!(start.status(), 200);
    let mut hdrs = HeaderMap::new();
    apply_response_cookies(&mut hdrs, &start);
    let (cb, sess_hdrs) =
        follow_oidc_authorize(&test, start.json()["url"].as_str().unwrap(), &hdrs).await;
    assert_eq!(cb.status(), 302);
    assert_eq!(cb.location(), "http://localhost:3000/ms");

    let sess = test.get("/get-session").headers(&sess_hdrs).await.json();
    assert_eq!(sess["user"]["email"], "graph-user@contoso.com");
    let uid = sess["user"]["id"].as_str().unwrap();
    let ctx = test.auth.context().await.unwrap();
    let accts = ctx
        .require_internal_adapter()
        .unwrap()
        .find_accounts(uid)
        .await
        .unwrap();
    assert_eq!(accts.len(), 1);
    assert_eq!(
        accts[0].account_id, "stable-entra-oid-001",
        "Microsoft Entra ID must key accounts by verified `oid`, not pairwise `sub`"
    );

    // 3. Mismatched Graph `sub` ignores untrusted Graph email & falls back to placeholder email
    *graph_response.lock().unwrap() = json!({
        "sub": "wrong-attacker-sub",
        "email": "attacker@evil.com",
        "name": "Attacker"
    });
    {
        let mut extra = oidc.state.id_token_claims.lock().unwrap();
        extra.insert("oid".to_owned(), json!("stable-entra-oid-002"));
    }
    let start2 = test
        .post(
            "/sign-in/social",
            json!({ "provider": "microsoft-entra-id", "callbackURL": "http://localhost:3000/ms2" }),
        )
        .await;
    let mut hdrs2 = HeaderMap::new();
    apply_response_cookies(&mut hdrs2, &start2);
    let (cb2, sess_hdrs2) =
        follow_oidc_authorize(&test, start2.json()["url"].as_str().unwrap(), &hdrs2).await;
    assert_eq!(cb2.status(), 302);
    let sess2 = test.get("/get-session").headers(&sess_hdrs2).await.json();
    assert_eq!(
        sess2["user"]["email"],
        "stable-entra-oid-002@microsoft-entra-id.placeholder.invalid"
    );
}

/// Regression test for A3: Discovery recovery must restore RFC 9207 `iss` validation,
/// rejecting BOTH incorrect AND missing `iss` parameters after recovery.
#[tokio::test]
async fn generic_oauth_discovery_recovery_restores_rfc9207_iss_validation() {
    let oidc = MockOidcServer::start("a3-client").await;
    *oidc.state.fail_discovery_count.lock().unwrap() = 1;
    *oidc
        .state
        .authorization_response_iss_parameter_supported
        .lock()
        .unwrap() = true;

    let test = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(generic_oauth(GenericOAuthOptions {
                config: vec![GenericOAuthConfig {
                    provider_id: "recover-iss".to_owned(),
                    discovery_url: Some(oidc.discovery_url()),
                    client_id: "a3-client".to_owned(),
                    client_secret: Some("a3-secret".to_owned()),
                    pkce: Some(true),
                    ..Default::default()
                }],
            }))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    // First request triggers discovery recovery
    let start1 = test
        .post(
            "/sign-in/social",
            json!({ "provider": "recover-iss", "callbackURL": "http://localhost:3000/ok" }),
        )
        .await;
    assert_eq!(start1.status(), 200);

    // Verify `provider.issuer()` now returns the recovered issuer
    let ctx = test.auth.context().await.unwrap();
    let prov = ctx
        .social_providers
        .iter()
        .find(|p| p.id() == "recover-iss")
        .unwrap();
    assert_eq!(prov.issuer(), Some(oidc.base_url.as_str()));

    // 1. Incorrect `iss` parameter is rejected with issuer_mismatch
    *oidc.state.authorize_iss_override.lock().unwrap() =
        Some(Some("https://evil-issuer.example".to_owned()));
    let mut h1 = HeaderMap::new();
    apply_response_cookies(&mut h1, &start1);
    let (cb_wrong, _) =
        follow_oidc_authorize(&test, start1.json()["url"].as_str().unwrap(), &h1).await;
    assert_eq!(cb_wrong.status(), 302);
    assert!(
        cb_wrong.location().contains("error=issuer_mismatch"),
        "expected issuer_mismatch on wrong iss, got {}",
        cb_wrong.location()
    );

    // 2. Missing `iss` parameter is rejected when discovery advertised `authorization_response_iss_parameter_supported: true`
    *oidc.state.authorize_iss_override.lock().unwrap() = Some(None);
    let start2 = test
        .post(
            "/sign-in/social",
            json!({ "provider": "recover-iss", "callbackURL": "http://localhost:3000/ok" }),
        )
        .await;
    let mut h2 = HeaderMap::new();
    apply_response_cookies(&mut h2, &start2);
    let (cb_missing, _) =
        follow_oidc_authorize(&test, start2.json()["url"].as_str().unwrap(), &h2).await;
    assert_eq!(cb_missing.status(), 302);
    assert!(
        cb_missing.location().contains("error=issuer_mismatch"),
        "expected issuer_mismatch on missing iss, got {}",
        cb_missing.location()
    );

    // 3. Matching `iss` succeeds cleanly
    *oidc.state.authorize_iss_override.lock().unwrap() = None;
    let start3 = test
        .post(
            "/sign-in/social",
            json!({ "provider": "recover-iss", "callbackURL": "http://localhost:3000/ok" }),
        )
        .await;
    let mut h3 = HeaderMap::new();
    apply_response_cookies(&mut h3, &start3);
    let (cb_ok, _) =
        follow_oidc_authorize(&test, start3.json()["url"].as_str().unwrap(), &h3).await;
    assert_eq!(cb_ok.status(), 302);
    assert_eq!(cb_ok.location(), "http://localhost:3000/ok");
}

/// Regression test for A4: Default UserInfo resolver trusts ONLY canonical `email_verified`,
/// so non-canonical `emailVerified: true` MUST NOT authorize implicit account linking.
#[tokio::test]
async fn generic_oauth_default_userinfo_only_trusts_canonical_email_verified() {
    let oidc = MockOidcServer::start("a4-client").await;
    *oidc.state.include_id_token.lock().unwrap() = false;
    *oidc.state.userinfo.lock().unwrap() = json!({
        "id": "camel-ev-user-1",
        "email": "test@test.com",
        "name": "Camel Case EV",
        "emailVerified": true
    });

    let test = get_test_instance(BetterAuthOptions {
        account: AccountOptions {
            account_linking: AccountLinkingOptions {
                require_local_email_verified: Some(false),
                ..Default::default()
            },
            ..Default::default()
        },
        plugins: vec![Arc::new(generic_oauth(GenericOAuthOptions {
            config: vec![GenericOAuthConfig {
                provider_id: "camel-oauth".to_owned(),
                authorization_url: Some(oidc.authorize_url()),
                token_url: Some(oidc.token_url()),
                user_info_url: Some(oidc.userinfo_url()),
                client_id: "a4-client".to_owned(),
                client_secret: Some("a4-secret".to_owned()),
                pkce: Some(true),
                ..Default::default()
            }],
        }))],
        ..Default::default()
    })
    .await;

    let start = test
        .post(
            "/sign-in/social",
            json!({ "provider": "camel-oauth", "callbackURL": "http://localhost:3000/ok" }),
        )
        .await;
    let mut hdrs = HeaderMap::new();
    apply_response_cookies(&mut hdrs, &start);
    let (cb, _) = follow_oidc_authorize(&test, start.json()["url"].as_str().unwrap(), &hdrs).await;
    assert_eq!(cb.status(), 302);
    assert!(
        cb.location().contains("error=account_not_linked"),
        "emailVerified without email_verified must NOT authorize implicit linking, got {}",
        cb.location()
    );
}

/// Regression test for A5: Invalid ID token fails closed and never falls back to unverified UserInfo.
#[tokio::test]
async fn generic_oauth_invalid_id_token_fails_closed_without_userinfo_fallback() {
    let oidc = MockOidcServer::start("a5-client").await;
    *oidc.state.corrupt_id_token_signature.lock().unwrap() = true;

    let test = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(generic_oauth(GenericOAuthOptions {
                config: vec![GenericOAuthConfig {
                    provider_id: "strict-oidc".to_owned(),
                    discovery_url: Some(oidc.discovery_url()),
                    client_id: "a5-client".to_owned(),
                    client_secret: Some("a5-secret".to_owned()),
                    pkce: Some(true),
                    ..Default::default()
                }],
            }))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    let start = test
        .post(
            "/sign-in/social",
            json!({ "provider": "strict-oidc", "callbackURL": "http://localhost:3000/ok" }),
        )
        .await;
    let mut hdrs = HeaderMap::new();
    apply_response_cookies(&mut hdrs, &start);
    let (cb, _) = follow_oidc_authorize(&test, start.json()["url"].as_str().unwrap(), &hdrs).await;
    assert_eq!(cb.status(), 302);
    assert!(cb.location().contains("error=unable_to_get_user_info"));
    assert_eq!(
        oidc.state.userinfo_calls.load(Ordering::SeqCst),
        0,
        "invalid ID token must fail closed without falling back to /userinfo"
    );

    // Direct idToken sign-in with invalid token also fails closed (401)
    let bad_tok = oidc.sign_id_token(Map::from_iter([
        ("sub".to_owned(), json!("sub-1")),
        ("email".to_owned(), json!("a5@example.com")),
    ]));
    let tampered = format!("{bad_tok}tampered");
    let direct = test
        .post(
            "/sign-in/social",
            json!({ "provider": "strict-oidc", "idToken": { "token": tampered } }),
        )
        .await;
    assert_eq!(direct.status(), 401);
    assert_eq!(oidc.state.userinfo_calls.load(Ordering::SeqCst), 0);
}

/// Regression test for A6: `/account-info` works on stored OIDC tokens without original login nonce,
/// while still enforcing signature, issuer, audience, and expiration.
#[tokio::test]
async fn generic_oauth_account_info_works_on_stored_oidc_tokens_without_login_nonce() {
    let oidc = MockOidcServer::start("a6-client").await;

    let test = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(generic_oauth(GenericOAuthOptions {
                config: vec![GenericOAuthConfig {
                    provider_id: "acct-oidc".to_owned(),
                    discovery_url: Some(oidc.discovery_url()),
                    client_id: "a6-client".to_owned(),
                    client_secret: Some("a6-secret".to_owned()),
                    pkce: Some(true),
                    ..Default::default()
                }],
            }))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    let start = test
        .post(
            "/sign-in/social",
            json!({ "provider": "acct-oidc", "callbackURL": "http://localhost:3000/ok" }),
        )
        .await;
    let mut hdrs = HeaderMap::new();
    apply_response_cookies(&mut hdrs, &start);
    let (cb, sess_hdrs) =
        follow_oidc_authorize(&test, start.json()["url"].as_str().unwrap(), &hdrs).await;
    assert_eq!(cb.status(), 302);
    assert_eq!(cb.location(), "http://localhost:3000/ok");

    let sess = test.get("/get-session").headers(&sess_hdrs).await.json();
    let uid = sess["user"]["id"].as_str().unwrap().to_owned();
    let ctx = test.auth.context().await.unwrap();
    let accts = ctx
        .require_internal_adapter()
        .unwrap()
        .find_accounts(&uid)
        .await
        .unwrap();
    assert_eq!(accts.len(), 1);

    let info_res = test
        .get("/account-info")
        .query("accountId", &accts[0].id)
        .headers(&sess_hdrs)
        .await;
    assert_eq!(
        info_res.status(),
        200,
        "GET /account-info must succeed on stored OIDC tokens without original login nonce: {}",
        info_res.text()
    );
    let info_json = info_res.json();
    assert_eq!(info_json["user"]["email"], "oidc-user@example.com");
    assert_eq!(info_json["account"]["providerId"], "acct-oidc");
}

/// Regression test for A7: Legacy `/sign-in/oauth2` + `/oauth2/callback/{provider}` sends
/// exact matching `/oauth2/callback/{provider}` `redirect_uri` to the token endpoint.
#[tokio::test]
async fn generic_oauth_legacy_oauth2_callback_enforces_exact_redirect_uri_in_token_exchange() {
    let oidc = MockOidcServer::start("a7-client").await;

    let test = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(generic_oauth(GenericOAuthOptions {
                config: vec![GenericOAuthConfig {
                    provider_id: "legacy-exact".to_owned(),
                    discovery_url: Some(oidc.discovery_url()),
                    client_id: "a7-client".to_owned(),
                    client_secret: Some("a7-secret".to_owned()),
                    pkce: Some(true),
                    ..Default::default()
                }],
            }))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    let start = test
        .post(
            "/sign-in/oauth2",
            json!({
                "providerId": "legacy-exact",
                "callbackURL": "http://localhost:3000/legacy-done"
            }),
        )
        .await;
    assert_eq!(start.status(), 200);
    let mut hdrs = HeaderMap::new();
    apply_response_cookies(&mut hdrs, &start);
    let (cb, _) = follow_oidc_authorize(&test, start.json()["url"].as_str().unwrap(), &hdrs).await;
    assert_eq!(cb.status(), 302);
    assert_eq!(cb.location(), "http://localhost:3000/legacy-done");

    let captured = oidc.state.captured_token_requests.lock().unwrap().clone();
    assert_eq!(captured.len(), 1);
    assert_eq!(
        captured[0].form.get("redirect_uri").map(String::as_str),
        Some("http://localhost:3000/api/auth/oauth2/callback/legacy-exact")
    );
}

/// Regression test for A8: Outbound HTTP policy enforces trusted JWKS origins when configured
/// and refuses redirects on UserInfo requests.
#[tokio::test]
async fn generic_oauth_outbound_http_trusted_jwks_origins_and_userinfo_redirect_refusal() {
    // 1. Cross-origin JWKS rejected when not in `trusted_jwks_origins`, accepted when listed
    let (jwks_base, _jh) = spawn_mock_server(
        Router::new().route("/jwks", get(|| async { axum::Json(json!({ "keys": [] })) })),
    )
    .await;
    let jwks_url = format!("{jwks_base}/jwks");
    let jwks_url_c = jwks_url.clone();
    let (disc_base, _dh) = spawn_mock_server(Router::new().route(
        "/.well-known/openid-configuration",
        get(move || {
            let jwks_url = jwks_url_c.clone();
            async move {
                axum::Json(json!({
                    "issuer": "http://127.0.0.1/iss",
                    "authorization_endpoint": "http://127.0.0.1/auth",
                    "token_endpoint": "http://127.0.0.1/token",
                    "jwks_uri": jwks_url,
                    "id_token_signing_alg_values_supported": ["RS256"]
                }))
            }
        }),
    ))
    .await;

    let t_untrusted = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(generic_oauth(GenericOAuthOptions {
                config: vec![GenericOAuthConfig {
                    provider_id: "untrusted-jwks".to_owned(),
                    discovery_url: Some(format!("{disc_base}/.well-known/openid-configuration")),
                    trusted_jwks_origins: vec!["https://only-this-jwks.example".to_owned()],
                    client_id: "cid".to_owned(),
                    client_secret: Some("csec".to_owned()),
                    ..Default::default()
                }],
            }))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;
    let r_untrusted = t_untrusted
        .post(
            "/sign-in/social",
            json!({ "provider": "untrusted-jwks", "callbackURL": "http://localhost:3000/ok" }),
        )
        .await;
    assert_eq!(r_untrusted.status(), 404);

    let t_trusted = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(generic_oauth(GenericOAuthOptions {
                config: vec![GenericOAuthConfig {
                    provider_id: "trusted-jwks".to_owned(),
                    discovery_url: Some(format!("{disc_base}/.well-known/openid-configuration")),
                    trusted_jwks_origins: vec![jwks_base],
                    client_id: "cid".to_owned(),
                    client_secret: Some("csec".to_owned()),
                    ..Default::default()
                }],
            }))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;
    let r_trusted = t_trusted
        .post(
            "/sign-in/social",
            json!({ "provider": "trusted-jwks", "callbackURL": "http://localhost:3000/ok" }),
        )
        .await;
    assert_eq!(r_trusted.status(), 200);

    // 2. UserInfo redirect is refused and second listener receives 0 requests
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_c = target_hits.clone();
    let (ui_target, _uth) = spawn_mock_server(Router::new().route(
        "/userinfo",
        get(move || {
            let target_hits_c = target_hits_c.clone();
            async move {
                target_hits_c.fetch_add(1, Ordering::SeqCst);
                axum::Json(json!({ "id": "u1", "email": "u1@example.com" }))
            }
        }),
    ))
    .await;
    let ui_dest = format!("{ui_target}/userinfo");
    let (ui_origin, _uoh) = spawn_mock_server(Router::new().route(
        "/userinfo",
        get(move || {
            let ui_dest = ui_dest.clone();
            async move { Redirect::temporary(&ui_dest) }
        }),
    ))
    .await;

    let oidc = MockOidcServer::start("ui-redir-client").await;
    *oidc.state.include_id_token.lock().unwrap() = false;
    let t_ui = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(generic_oauth(GenericOAuthOptions {
                config: vec![GenericOAuthConfig {
                    provider_id: "ui-redir".to_owned(),
                    authorization_url: Some(oidc.authorize_url()),
                    token_url: Some(oidc.token_url()),
                    user_info_url: Some(format!("{ui_origin}/userinfo")),
                    client_id: "ui-redir-client".to_owned(),
                    client_secret: Some("ui-redir-secret".to_owned()),
                    ..Default::default()
                }],
            }))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;
    let s = t_ui
        .post(
            "/sign-in/social",
            json!({ "provider": "ui-redir", "callbackURL": "http://localhost:3000/ok" }),
        )
        .await;
    let mut h = HeaderMap::new();
    apply_response_cookies(&mut h, &s);
    let (cb, _) = follow_oidc_authorize(&t_ui, s.json()["url"].as_str().unwrap(), &h).await;
    assert_ne!(cb.location(), "http://localhost:3000/ok");
    assert_eq!(target_hits.load(Ordering::SeqCst), 0);
}
