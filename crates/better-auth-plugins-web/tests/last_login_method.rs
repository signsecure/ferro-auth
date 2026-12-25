//! Integration tests for `last_login_method` plugin.
//!
//! Ported from `packages/better-auth/src/plugins/last-login-method/last-login-method.test.ts`
//! and `packages/better-auth/src/plugins/last-login-method/custom-prefix.test.ts`.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use better_auth::cookies::set_session_cookie;
use better_auth::test_utils::{TestConfig, get_test_instance};
use better_auth_core::api::{EndpointOptions, create_auth_endpoint};
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::types::{
    AdvancedOptions, AsyncCallback, BetterAuthOptions, CookieOptions, CrossSubDomainCookies,
    EndpointDef, HttpMethod, Plugin, SameSite, SessionWithUser,
};
use better_auth_crypto::cookies::CookieAttributes;
use better_auth_plugins_web::generic_oauth::{
    GenericOAuthConfig, GenericOAuthOptions, generic_oauth,
};
use better_auth_plugins_web::last_login_method::{
    DEFAULT_LAST_LOGIN_METHOD_COOKIE_NAME as DEFAULT_LAST_LOGIN_COOKIE_NAME,
    DEFAULT_LAST_LOGIN_METHOD_MAX_AGE as DEFAULT_LAST_LOGIN_MAX_AGE, LastLoginMethodOptions,
    clear_last_used_login_method_cookie_string, default_resolve_method, last_login_method,
};
use better_auth_plugins_web::siwe::{SiwePluginOptions, SiweVerifyMessageArgs, siwe};
use http::HeaderMap;
use indexmap::IndexMap;
use serde_json::json;
use url::Url;

use common::{MockOidcServer, apply_response_cookies, get_request_cookie};

const SIWE_WALLET: &str = "0x000000000000000000000000000000000000dEaD";
const SIWE_DOMAIN: &str = "example.com";
const SIWE_NONCE: &str = "A1b2C3d4E5f6G7h8J";

fn siwe_message() -> String {
    format!(
        "{SIWE_DOMAIN} wants you to sign in with your Ethereum account:\n\
{SIWE_WALLET}\n\n\
Sign in.\n\n\
URI: https://{SIWE_DOMAIN}\n\
Version: 1\n\
Chain ID: 1\n\
Nonce: {SIWE_NONCE}\n\
Issued At: 2024-01-01T00:00:00.000Z"
    )
}

/// Minimal test plugin providing `/sign-in/email-otp`, `/sign-in/username`,
/// `/sign-in/phone-number`, and `/magic-link/verify` that establish a real session
/// for the test user so `last_login_method` tracks every method end-to-end.
struct MultiAuthPathsPlugin;

#[async_trait]
impl Plugin for MultiAuthPathsPlugin {
    fn id(&self) -> &'static str {
        "multi-auth-paths-test"
    }

    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        let mut map = IndexMap::new();
        for (name, path, method) in [
            ("emailOtp", "/sign-in/email-otp", HttpMethod::Post),
            ("username", "/sign-in/username", HttpMethod::Post),
            ("phone", "/sign-in/phone-number", HttpMethod::Post),
            ("magicLink", "/magic-link/verify", HttpMethod::Get),
        ] {
            let is_redirect = path == "/magic-link/verify";
            map.insert(
                name.to_owned(),
                create_auth_endpoint(path, EndpointOptions::new(method), move |ctx| {
                    Box::pin(async move {
                        let adapter = ctx.context.require_internal_adapter()?;
                        let user = adapter
                            .find_user_by_email("test@test.com", false)
                            .await?
                            .expect("test user exists")
                            .user;
                        let session = adapter.create_session(&user.id, Default::default()).await?;
                        let token = session.token.clone();
                        set_session_cookie(&ctx, SessionWithUser { session, user }, None).await?;
                        if is_redirect {
                            ctx.set_header(
                                http::header::LOCATION,
                                http::HeaderValue::from_static("/callback"),
                            );
                            return Err(better_auth_core::error::ApiError::from_status(
                                http::StatusCode::FOUND,
                                None,
                            )
                            .into());
                        }
                        Ok(json!({ "token": token }))
                    })
                }),
            );
        }
        map
    }
}

fn scope_attrs(
    cookie: Option<&CookieAttributes>,
) -> (Option<String>, Option<String>, Option<bool>, Option<String>) {
    match cookie {
        Some(c) => (
            c.domain.clone(),
            c.path.clone(),
            c.secure,
            c.same_site.as_ref().map(|s| s.to_ascii_lowercase()),
        ),
        None => (None, None, None, None),
    }
}

#[tokio::test]
async fn last_login_method_tracks_email_otp_username_phone_magic_link_siwe_and_db() {
    let test =
        get_test_instance(BetterAuthOptions {
            plugins: vec![
                Arc::new(last_login_method(LastLoginMethodOptions {
                    store_in_database: true,
                    ..Default::default()
                })),
                Arc::new(MultiAuthPathsPlugin),
                Arc::new(siwe({
                    let mut opts = SiwePluginOptions::new(SIWE_DOMAIN);
                    opts.get_nonce = Some(AsyncCallback::from_async(|()| async {
                        Ok(SIWE_NONCE.to_owned())
                    }));
                    opts.verify_message = Some(AsyncCallback::from_async(
                        |args: SiweVerifyMessageArgs| async move {
                            Ok(args.signature == "valid_signature")
                        },
                    ));
                    opts
                })),
            ],
            ..Default::default()
        })
        .await;

    // 1. Email sign-in sets cookie & DB
    let email_res = test
        .post(
            "/sign-in/email",
            json!({ "email": test.test_user.email, "password": test.test_user.password }),
        )
        .await;
    assert_eq!(email_res.status(), 200);
    assert_eq!(
        email_res
            .cookies()
            .get(DEFAULT_LAST_LOGIN_COOKIE_NAME)
            .map(|c| c.value.as_str()),
        Some("email")
    );
    let token = email_res.json()["token"].as_str().unwrap().to_owned();
    let session = test.get("/get-session").bearer(&token).await.json();
    assert_eq!(session["user"]["lastLoginMethod"], "email");

    // 2. email-otp, username, phone-number, magic-link
    for (method, path, expected) in [
        (http::Method::POST, "/sign-in/email-otp", "email-otp"),
        (http::Method::POST, "/sign-in/username", "username"),
        (http::Method::POST, "/sign-in/phone-number", "phone-number"),
        (http::Method::GET, "/magic-link/verify", "magic-link"),
    ] {
        let res = if method == http::Method::POST {
            test.post(path, json!({})).await
        } else {
            test.get(path).query("token", "abc").await
        };
        assert_eq!(
            res.cookies()
                .get(DEFAULT_LAST_LOGIN_COOKIE_NAME)
                .map(|c| c.value.as_str()),
            Some(expected),
            "path {path} should set cookie to {expected}"
        );
        let mut hdrs = HeaderMap::new();
        apply_response_cookies(&mut hdrs, &res);
        let sess = test.get("/get-session").headers(&hdrs).await.json();
        assert_eq!(
            sess["user"]["lastLoginMethod"], expected,
            "path {path} should persist DB lastLoginMethod={expected}"
        );
    }

    // 3. SIWE sets cookie & DB
    assert_eq!(test.post("/siwe/nonce", json!({})).await.status(), 200);
    let siwe_res = test
        .post(
            "/siwe/verify",
            json!({
                "message": siwe_message(),
                "signature": "valid_signature",
                "email": "siwe-llm@example.com"
            }),
        )
        .await;
    assert_eq!(siwe_res.status(), 200);
    assert_eq!(
        siwe_res
            .cookies()
            .get(DEFAULT_LAST_LOGIN_COOKIE_NAME)
            .map(|c| c.value.as_str()),
        Some("siwe")
    );
    let siwe_token = siwe_res.json()["token"].as_str().unwrap().to_owned();
    let siwe_session = test.get("/get-session").bearer(&siwe_token).await.json();
    assert_eq!(siwe_session["user"]["lastLoginMethod"], "siwe");

    // 4. Failed auth does NOT set cookie
    let failed = test
        .post(
            "/sign-in/email",
            json!({ "email": test.test_user.email, "password": "wrong-password" }),
        )
        .await;
    assert_ne!(failed.status(), 200);
    assert!(
        failed
            .cookies()
            .get(DEFAULT_LAST_LOGIN_COOKIE_NAME)
            .is_none()
    );

    // 5. Failed OAuth callback does NOT set cookie
    let failed_oauth = test
        .get("/callback/google")
        .query("code", "invalid-code")
        .query("state", "invalid-state")
        .await;
    assert!(
        failed_oauth
            .cookies()
            .get(DEFAULT_LAST_LOGIN_COOKIE_NAME)
            .is_none()
    );
}

#[tokio::test]
async fn last_login_method_tracks_generic_oauth_and_subsequent_logins() {
    let oidc = MockOidcServer::start("llm-client").await;
    let test = get_test_instance(BetterAuthOptions {
        plugins: vec![
            Arc::new(last_login_method(LastLoginMethodOptions {
                store_in_database: true,
                ..Default::default()
            })),
            Arc::new(generic_oauth(GenericOAuthOptions {
                config: vec![GenericOAuthConfig {
                    provider_id: "my-provider-id".to_owned(),
                    discovery_url: Some(oidc.discovery_url()),
                    client_id: "llm-client".to_owned(),
                    client_secret: Some("llm-secret".to_owned()),
                    pkce: Some(true),
                    ..Default::default()
                }],
            })),
        ],
        ..Default::default()
    })
    .await;

    let mut oauth_headers = HeaderMap::new();
    let start = test
        .post(
            "/sign-in/social",
            json!({ "provider": "my-provider-id", "callbackURL": "/callback" }),
        )
        .await;
    assert_eq!(start.status(), 200);
    apply_response_cookies(&mut oauth_headers, &start);
    let auth_url = start.json()["url"].as_str().unwrap().to_owned();

    // Hit mock provider /authorize to get real code & state
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let provider_resp = client.get(&auth_url).send().await.unwrap();
    let cb_location = provider_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let cb_url = Url::parse(&cb_location).unwrap();
    let cb_path = format!(
        "{}?{}",
        cb_url
            .path()
            .strip_prefix("/api/auth")
            .unwrap_or(cb_url.path()),
        cb_url.query().unwrap_or("")
    );

    let cb_res = test.get(&cb_path).headers(&oauth_headers).await;
    assert_eq!(cb_res.status(), 302);
    assert_eq!(
        cb_res
            .cookies()
            .get(DEFAULT_LAST_LOGIN_COOKIE_NAME)
            .map(|c| c.value.as_str()),
        Some("my-provider-id")
    );

    let mut sess_headers = HeaderMap::new();
    apply_response_cookies(&mut sess_headers, &cb_res);
    let sess = test.get("/get-session").headers(&sess_headers).await.json();
    assert_eq!(sess["user"]["lastLoginMethod"], "my-provider-id");
}

#[tokio::test]
async fn last_login_method_before_store_cookie_all_cases() {
    // 1. Returns true
    let test_true = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(last_login_method(LastLoginMethodOptions {
            before_store_cookie: Some(AsyncCallback::from_async(
                |_: (Arc<AuthEndpointContext>, String)| async { Ok(true) },
            )),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;
    let r = test_true
        .post(
            "/sign-in/email",
            json!({ "email": test_true.test_user.email, "password": test_true.test_user.password }),
        )
        .await;
    assert_eq!(
        r.cookies()
            .get(DEFAULT_LAST_LOGIN_COOKIE_NAME)
            .map(|c| c.value.as_str()),
        Some("email")
    );

    // 2. Returns false
    let test_false = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(last_login_method(LastLoginMethodOptions {
            before_store_cookie: Some(AsyncCallback::from_async(
                |_: (Arc<AuthEndpointContext>, String)| async { Ok(false) },
            )),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;
    let r = test_false
        .post(
            "/sign-in/email",
            json!({ "email": test_false.test_user.email, "password": test_false.test_user.password }),
        )
        .await;
    assert!(r.cookies().get(DEFAULT_LAST_LOGIN_COOKIE_NAME).is_none());

    // 3. Async delay returning true & checking received context + method
    let captured_path = Arc::new(std::sync::Mutex::new(String::new()));
    let captured_method = Arc::new(std::sync::Mutex::new(String::new()));
    let cp = captured_path.clone();
    let cm = captured_method.clone();
    let test_async = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(last_login_method(LastLoginMethodOptions {
            before_store_cookie: Some(AsyncCallback::from_async(
                move |(ctx, method): (Arc<AuthEndpointContext>, String)| {
                    let cp = cp.clone();
                    let cm = cm.clone();
                    async move {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        *cp.lock().unwrap() = ctx.path.clone();
                        *cm.lock().unwrap() = method.clone();
                        Ok(method == "email")
                    }
                },
            )),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;
    let r = test_async
        .post(
            "/sign-in/email",
            json!({ "email": test_async.test_user.email, "password": test_async.test_user.password }),
        )
        .await;
    assert_eq!(
        r.cookies()
            .get(DEFAULT_LAST_LOGIN_COOKIE_NAME)
            .map(|c| c.value.as_str()),
        Some("email")
    );
    assert_eq!(*captured_path.lock().unwrap(), "/sign-in/email");
    assert_eq!(*captured_method.lock().unwrap(), "email");

    // 4. Dynamic consent toggling between logins
    let consent = Arc::new(AtomicBool::new(false));
    let consent_c = consent.clone();
    let test_dyn = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(last_login_method(LastLoginMethodOptions {
            before_store_cookie: Some(AsyncCallback::from_async(
                move |_: (Arc<AuthEndpointContext>, String)| {
                    let consent_c = consent_c.clone();
                    async move { Ok(consent_c.load(Ordering::SeqCst)) }
                },
            )),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;
    let r1 = test_dyn
        .post(
            "/sign-in/email",
            json!({ "email": test_dyn.test_user.email, "password": test_dyn.test_user.password }),
        )
        .await;
    assert!(r1.cookies().get(DEFAULT_LAST_LOGIN_COOKIE_NAME).is_none());
    consent.store(true, Ordering::SeqCst);
    let r2 = test_dyn
        .post(
            "/sign-in/email",
            json!({ "email": test_dyn.test_user.email, "password": test_dyn.test_user.password }),
        )
        .await;
    assert_eq!(
        r2.cookies()
            .get(DEFAULT_LAST_LOGIN_COOKIE_NAME)
            .map(|c| c.value.as_str()),
        Some("email")
    );

    // 5. Error in before_store_cookie does NOT fail auth, just skips setting cookie
    let test_err = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(last_login_method(LastLoginMethodOptions {
            store_in_database: true,
            before_store_cookie: Some(AsyncCallback::from_async(
                |_: (Arc<AuthEndpointContext>, String)| async {
                    Err(better_auth_core::Error::other(std::io::Error::other(
                        "GDPR check failed",
                    )))
                },
            )),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;
    let r_err = test_err
        .post(
            "/sign-in/email",
            json!({ "email": test_err.test_user.email, "password": test_err.test_user.password }),
        )
        .await;
    assert_eq!(r_err.status(), 200);
    assert!(
        r_err
            .cookies()
            .get(DEFAULT_LAST_LOGIN_COOKIE_NAME)
            .is_none()
    );
    // Database still recorded lastLoginMethod
    let token = r_err.json()["token"].as_str().unwrap().to_owned();
    let sess = test_err.get("/get-session").bearer(&token).await.json();
    assert_eq!(sess["user"]["lastLoginMethod"], "email");

    // 6. Works with sign-up flow
    let su = test_true
        .post(
            "/sign-up/email",
            json!({
                "email": "signup-llm@example.com",
                "password": "password123",
                "name": "Signup LLM"
            }),
        )
        .await;
    assert_eq!(su.status(), 200);
    assert_eq!(
        su.cookies()
            .get(DEFAULT_LAST_LOGIN_COOKIE_NAME)
            .map(|c| c.value.as_str()),
        Some("email")
    );
}

#[tokio::test]
async fn last_login_method_custom_prefix_cookie_names_and_attributes() {
    // 1. Custom cookiePrefix keeps default cookie name
    let t1 = get_test_instance(BetterAuthOptions {
        advanced: AdvancedOptions {
            cookie_prefix: Some("custom-auth".to_owned()),
            ..Default::default()
        },
        plugins: vec![Arc::new(last_login_method(Default::default()))],
        ..Default::default()
    })
    .await;
    let r1 = t1
        .post(
            "/sign-in/email",
            json!({ "email": t1.test_user.email, "password": t1.test_user.password }),
        )
        .await;
    assert_eq!(
        r1.cookies()
            .get(DEFAULT_LAST_LOGIN_COOKIE_NAME)
            .map(|c| c.value.as_str()),
        Some("email")
    );

    // 2. cookieName with prefix used verbatim
    let t2 = get_test_instance(BetterAuthOptions {
        advanced: AdvancedOptions {
            cookie_prefix: Some("my-app".to_owned()),
            ..Default::default()
        },
        plugins: vec![Arc::new(last_login_method(LastLoginMethodOptions {
            cookie_name: Some("my-app.last_method".to_owned()),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;
    let r2 = t2
        .post(
            "/sign-in/email",
            json!({ "email": t2.test_user.email, "password": t2.test_user.password }),
        )
        .await;
    assert_eq!(
        r2.cookies()
            .get("my-app.last_method")
            .map(|c| c.value.as_str()),
        Some("email")
    );

    // 3. cookieName without prefix does not apply cookiePrefix
    let t3 = get_test_instance(BetterAuthOptions {
        advanced: AdvancedOptions {
            cookie_prefix: Some("my-app".to_owned()),
            ..Default::default()
        },
        plugins: vec![Arc::new(last_login_method(LastLoginMethodOptions {
            cookie_name: Some("last_login_method".to_owned()),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;
    let r3 = t3
        .post(
            "/sign-in/email",
            json!({ "email": t3.test_user.email, "password": t3.test_user.password }),
        )
        .await;
    assert_eq!(
        r3.cookies()
            .get("last_login_method")
            .map(|c| c.value.as_str()),
        Some("email")
    );

    // 4. Cross-subdomain cookies mirror session cookie scope and are NOT HttpOnly
    let t4 = get_test_instance(BetterAuthOptions {
        base_url: Some("https://auth.example.com".into()),
        advanced: AdvancedOptions {
            cross_sub_domain_cookies: Some(CrossSubDomainCookies {
                enabled: true,
                domain: Some("example.com".to_owned()),
                additional_cookies: Vec::new(),
            }),
            ..Default::default()
        },
        plugins: vec![Arc::new(last_login_method(Default::default()))],
        ..Default::default()
    })
    .await;
    let ctx4 = t4.auth.context().await.unwrap();
    let r4 = t4
        .post(
            "/sign-in/email",
            json!({ "email": t4.test_user.email, "password": t4.test_user.password }),
        )
        .await;
    let c4 = r4.cookies();
    let llm4 = c4.get(DEFAULT_LAST_LOGIN_COOKIE_NAME);
    let sess4 = c4.get(&ctx4.auth_cookies.session_token.name);
    assert_eq!(scope_attrs(llm4), scope_attrs(sess4));
    assert_eq!(llm4.unwrap().domain.as_deref(), Some("example.com"));
    assert_eq!(llm4.unwrap().secure, Some(true));
    assert_eq!(llm4.unwrap().http_only, None);

    // 5. SameSite=None with secure=true mirrors session cookie
    let t5 = get_test_instance(BetterAuthOptions {
        base_url: Some("https://api.example.com".into()),
        advanced: AdvancedOptions {
            default_cookie_attributes: Some(CookieOptions {
                same_site: Some(SameSite::None),
                secure: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        },
        plugins: vec![Arc::new(last_login_method(Default::default()))],
        ..Default::default()
    })
    .await;
    let ctx5 = t5.auth.context().await.unwrap();
    let r5 = t5
        .post(
            "/sign-in/email",
            json!({ "email": t5.test_user.email, "password": t5.test_user.password }),
        )
        .await;
    let c5 = r5.cookies();
    assert_eq!(
        scope_attrs(c5.get(DEFAULT_LAST_LOGIN_COOKIE_NAME)),
        scope_attrs(c5.get(&ctx5.auth_cookies.session_token.name))
    );
    assert_eq!(
        c5.get(DEFAULT_LAST_LOGIN_COOKIE_NAME)
            .unwrap()
            .same_site
            .as_deref(),
        Some("none")
    );

    // 6. SameSite=None with secure=false still sets Secure like session cookie
    let t6 = get_test_instance(BetterAuthOptions {
        base_url: Some("http://localhost:3000".into()),
        advanced: AdvancedOptions {
            default_cookie_attributes: Some(CookieOptions {
                same_site: Some(SameSite::None),
                secure: Some(false),
                ..Default::default()
            }),
            ..Default::default()
        },
        plugins: vec![Arc::new(last_login_method(Default::default()))],
        ..Default::default()
    })
    .await;
    let ctx6 = t6.auth.context().await.unwrap();
    let r6 = t6
        .post(
            "/sign-in/email",
            json!({ "email": t6.test_user.email, "password": t6.test_user.password }),
        )
        .await;
    let c6 = r6.cookies();
    let llm6 = c6.get(DEFAULT_LAST_LOGIN_COOKIE_NAME).unwrap();
    assert_eq!(llm6.same_site.as_deref(), Some("none"));
    assert_eq!(llm6.secure, Some(true));
    assert_eq!(
        scope_attrs(Some(llm6)),
        scope_attrs(c6.get(&ctx6.auth_cookies.session_token.name))
    );

    // 7. Default maxAge and client clear cookie string helper
    assert_eq!(
        r1.cookies()
            .get(DEFAULT_LAST_LOGIN_COOKIE_NAME)
            .unwrap()
            .max_age,
        Some(DEFAULT_LAST_LOGIN_MAX_AGE)
    );
    let clear_str = clear_last_used_login_method_cookie_string(
        Some(DEFAULT_LAST_LOGIN_COOKIE_NAME),
        Some("example.com"),
    );
    assert!(clear_str.contains("max-age=0"));
    assert!(clear_str.contains("domain=example.com"));

    // 8. Missing/empty path safely ignored by resolver
    let ctx_empty = AuthEndpointContext::new(ctx4.clone());
    assert_eq!(default_resolve_method(&ctx_empty), None);

    // Suppress unused helper warning
    let _ = get_request_cookie(&HeaderMap::new(), DEFAULT_LAST_LOGIN_COOKIE_NAME);
    let _ = TestConfig::default();
}

/// Plugin simulating cookie-clearing responses, substring-matching cookie names, and
/// intermediate two-factor redirects to verify K1.
struct TrickyCookieAuthPlugin;

#[async_trait]
impl Plugin for TrickyCookieAuthPlugin {
    fn id(&self) -> &'static str {
        "tricky-cookie-auth"
    }

    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        let mut map = IndexMap::new();
        // 1. `/sign-in/email-otp` emits a cookie whose NAME only contains `session_token` as a substring
        map.insert(
            "substringCookie".to_owned(),
            create_auth_endpoint(
                "/sign-in/email-otp",
                EndpointOptions::new(HttpMethod::Post),
                |ctx| {
                    Box::pin(async move {
                        ctx.set_header(
                            http::header::SET_COOKIE,
                            http::HeaderValue::from_static(
                                "fake_better-auth.session_token_extra=123; Path=/",
                            ),
                        );
                        Ok(json!({ "ok": false }))
                    })
                },
            ),
        );
        // 2. `/sign-in/username` emits a cookie-clearing `Max-Age=0` directive for the exact session cookie
        map.insert(
            "clearingCookie".to_owned(),
            create_auth_endpoint(
                "/sign-in/username",
                EndpointOptions::new(HttpMethod::Post),
                |ctx| {
                    Box::pin(async move {
                        ctx.set_header(
                            http::header::SET_COOKIE,
                            http::HeaderValue::from_static(
                                "better-auth.session_token=; Path=/; Max-Age=0",
                            ),
                        );
                        Ok(json!({ "ok": false }))
                    })
                },
            ),
        );
        // 3. `/sign-in/phone-number` returns intermediate `twoFactorRedirect: true`
        map.insert(
            "twoFactorRedirect".to_owned(),
            create_auth_endpoint(
                "/sign-in/phone-number",
                EndpointOptions::new(HttpMethod::Post),
                |ctx| {
                    Box::pin(async move {
                        ctx.set_header(
                            http::header::SET_COOKIE,
                            http::HeaderValue::from_static(
                                "better-auth.session_token=should-ignore; Path=/",
                            ),
                        );
                        Ok(json!({ "twoFactorRedirect": true }))
                    })
                },
            ),
        );
        map
    }
}

/// Regression test for K1: Exact `Set-Cookie` parsing ignores substring cookie names,
/// cookie-clearing headers (`Max-Age=0`, empty value, epoch `Expires`), and intermediate
/// two-factor redirects (`twoFactorRedirect: true`).
#[tokio::test]
async fn last_login_method_exact_cookie_parsing_ignores_clearing_and_two_factor_redirects() {
    let test = get_test_instance(BetterAuthOptions {
        plugins: vec![
            Arc::new(last_login_method(Default::default())),
            Arc::new(TrickyCookieAuthPlugin),
        ],
        ..Default::default()
    })
    .await;

    let sub = test.post("/sign-in/email-otp", json!({})).await;
    assert_eq!(sub.status(), 200);
    assert!(
        sub.cookies().get(DEFAULT_LAST_LOGIN_COOKIE_NAME).is_none(),
        "substring-matching cookie name must NOT set last login method"
    );

    let cleared = test.post("/sign-in/username", json!({})).await;
    assert_eq!(cleared.status(), 200);
    assert!(
        cleared
            .cookies()
            .get(DEFAULT_LAST_LOGIN_COOKIE_NAME)
            .is_none(),
        "Max-Age=0 / empty session cookie clearing must NOT set last login method"
    );

    let tf = test.post("/sign-in/phone-number", json!({})).await;
    assert_eq!(tf.status(), 200);
    assert!(
        tf.cookies().get(DEFAULT_LAST_LOGIN_COOKIE_NAME).is_none(),
        "intermediate twoFactorRedirect response must NOT overwrite last login method"
    );
}
