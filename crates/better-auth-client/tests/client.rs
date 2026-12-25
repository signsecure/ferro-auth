//! Faithful port of `packages/better-auth/src/client/client.test.ts`,
//! plus full `axum` + `ReqwestTransport` HTTP integration and all 23 typed core endpoint tests.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::extract::Query;
use axum::http::HeaderMap;
use axum::http::header::{CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use better_auth_client::{
    AccountInfoQuery, AccountSelector, ChangeEmailRequest, ChangePasswordRequest,
    ClientEnvironment, ClientOptions, DeleteUserRequest, FetchOptions, FnTransport,
    GetAccessTokenRequest, LinkSocialIdToken, LinkSocialRequest, NormalizedSsrHeaders,
    RedirectPlugin, RefreshTokenRequest, RequestContext, RequestPasswordResetRequest,
    ReqwestTransport, ResetPasswordRequest, ResponseContext, RevokeSessionRequest, ScopedCookieJar,
    SendVerificationEmailRequest, SessionData, SessionQueryParams, SignInEmailRequest,
    SignInSocialRequest, SignOutRequest, SignUpEmailRequest, SocialIdToken, SocialIdTokenUser,
    SocialIdTokenUserName, SsrHeaders, SuccessContext, UnlinkAccountRequest, UpdateSessionRequest,
    UpdateUserRequest, VerifyEmailQuery, create_auth_client, empty_response, json_response,
};
use bytes::Bytes;
use chrono::{Duration as ChronoDuration, Utc};
use common::{
    ErrorCodePlugin, OrganizationTestPlugin, TestClientPlugin, TestClientPlugin2,
    TestDeepMergePluginA, TestDeepMergePluginB,
};
use http::{Method, StatusCode};
use indexmap::IndexMap;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

fn sample_session_data(user_id: &str, email: &str, session_id: &str) -> SessionData {
    let now = chrono::Utc::now().to_rfc3339();
    SessionData::new(json!({
        "user": {
            "id": user_id,
            "name": "Hydrated User",
            "email": email,
            "emailVerified": false,
            "createdAt": now,
            "updatedAt": now,
        },
        "session": {
            "id": session_id,
            "userId": user_id,
            "expiresAt": now,
            "token": format!("session-token-{session_id}"),
            "createdAt": now,
            "updatedAt": now,
        }
    }))
}

#[test]
fn exposes_real_fetch_and_store_atoms() {
    let client = create_auth_client(ClientOptions::new().load_env(false)).unwrap();
    assert!(client.store().get("session").is_some());
    assert!(client.store().get("$sessionSignal").is_some());
    assert_eq!(client.fetch_client().base_url(), "/api/auth");
}

#[tokio::test]
async fn proxy_api_should_be_called() {
    let api_called = Arc::new(AtomicBool::new(false));
    let called_c = Arc::clone(&api_called);
    let env = ClientEnvironment::browser();

    let client = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .environment(env.clone())
            .plugin(TestClientPlugin::new(env))
            .transport(FnTransport::new(move |_req| {
                called_c.store(true, Ordering::SeqCst);
                async { Ok(empty_response(StatusCode::OK)) }
            })),
    )
    .unwrap();

    client
        .proxy()
        .call_path(&["test"], None, None)
        .await
        .unwrap();
    assert!(api_called.load(Ordering::SeqCst));
}

#[tokio::test(start_paused = true)]
async fn state_listener_should_be_called_on_matched_path() {
    let env = ClientEnvironment::browser();
    let plugin = TestClientPlugin::new(env.clone());
    let computed_atom = plugin.computed_atom.clone();

    let client = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .environment(env)
            .plugin(plugin)
            .transport(FnTransport::new(|_req| async {
                Ok(empty_response(StatusCode::OK))
            })),
    )
    .unwrap();

    assert_eq!(computed_atom.get(), 0);
    client
        .proxy()
        .call_path(&["test"], None, None)
        .await
        .unwrap();

    tokio::time::advance(Duration::from_millis(100)).await;
    for _ in 0..5 {
        tokio::task::yield_now().await;
    }
    assert_eq!(computed_atom.get(), 1);
}

#[tokio::test(start_paused = true)]
async fn should_call_use_session_and_refetch_on_sign_out_signal() {
    let return_null = Arc::new(AtomicBool::new(false));
    let rn = Arc::clone(&return_null);
    let env = ClientEnvironment::browser();

    let client = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .environment(env.clone())
            .plugin(TestClientPlugin::new(env))
            .transport(FnTransport::new(move |_req| {
                let is_null = rn.load(Ordering::SeqCst);
                async move {
                    if is_null {
                        return Ok(json_response(StatusCode::OK, &Value::Null));
                    }
                    Ok(json_response(
                        StatusCode::OK,
                        &json!({
                            "user": { "id": 1, "email": "test@email.com" }
                        }),
                    ))
                }
            })),
    )
    .unwrap();

    let session = client.use_session();
    let _unsub = session.listen(|_, _| {});
    tokio::time::advance(Duration::from_millis(20)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }

    assert_eq!(
        session.get().data.as_ref().unwrap().user_value().unwrap()["email"],
        json!("test@email.com")
    );
    assert!(session.get().error.is_none());
    assert!(!session.get().is_pending);

    // Trigger `/test2/sign-out` which matches `$sessionSignal` in TestClientPlugin
    return_null.store(true, Ordering::SeqCst);
    client
        .proxy()
        .call_path(&["test2", "signOut"], None, None)
        .await
        .unwrap();
    tokio::time::advance(Duration::from_millis(50)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }

    assert!(session.get().data.is_none());
    assert!(session.get().error.is_none());
    assert!(!session.get().is_pending);
}

#[tokio::test(start_paused = true)]
async fn should_hydrate_session_on_an_existing_client() {
    let client = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .environment(ClientEnvironment::browser())
            .transport(FnTransport::fixed_json(json!({
                "user": { "id": "2", "email": "fresh@email.com" },
                "session": { "id": "session-2" }
            }))),
    )
    .unwrap();

    client.hydrate_session(Some(sample_session_data(
        "1",
        "hydrated@email.com",
        "session-1",
    )));

    let session = client.use_session();
    let _unsub = session.listen(|_, _| {});

    assert_eq!(
        session.get().data.as_ref().unwrap().user_value().unwrap()["email"],
        json!("hydrated@email.com")
    );
    assert!(!session.get().is_pending);
    assert!(!session.get().is_refetching);

    tokio::time::advance(Duration::from_millis(20)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }

    assert_eq!(
        session.get().data.as_ref().unwrap().user_value().unwrap()["email"],
        json!("fresh@email.com")
    );
    assert_eq!(
        session
            .get()
            .data
            .as_ref()
            .unwrap()
            .session_value()
            .unwrap()["id"],
        json!("session-2")
    );
}

#[test]
fn should_not_overwrite_session_when_already_hydrated() {
    let client = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .environment(ClientEnvironment::browser())
            .transport(FnTransport::fixed_json(Value::Null)),
    )
    .unwrap();

    client.hydrate_session(Some(sample_session_data(
        "1",
        "first@email.com",
        "session-1",
    )));
    client.hydrate_session(Some(sample_session_data(
        "2",
        "second@email.com",
        "session-2",
    )));

    let session = client.use_session();
    assert_eq!(
        session.get().data.as_ref().unwrap().user_value().unwrap()["email"],
        json!("first@email.com")
    );
}

#[test]
fn should_not_hydrate_when_session_is_null() {
    let client = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .environment(ClientEnvironment::browser())
            .transport(FnTransport::fixed_json(Value::Null)),
    )
    .unwrap();

    client.hydrate_session(None);

    let session = client.use_session();
    assert!(session.get().data.is_none());
    assert!(session.get().is_pending);
}

#[test]
fn should_not_rehydrate_after_session_atom_has_been_cleared() {
    let client = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .environment(ClientEnvironment::browser())
            .transport(FnTransport::fixed_json(Value::Null)),
    )
    .unwrap();

    let initial = sample_session_data("1", "hydrated@email.com", "session-1");
    client.hydrate_session(Some(initial.clone()));

    let session_atom = client.use_session();
    let mut cleared = session_atom.get();
    cleared.data = None;
    cleared.is_pending = false;
    session_atom.set(cleared);

    // Second render attempts hydration again -> must remain cleared (one-shot per client)
    client.hydrate_session(Some(initial));
    assert!(session_atom.get().data.is_none());
}

#[test]
fn should_not_write_to_the_shared_atom_during_server_render() {
    let env = ClientEnvironment::browser();
    let client = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .environment(env.clone())
            .transport(FnTransport::fixed_json(Value::Null)),
    )
    .unwrap();

    env.set_server(true);
    client.hydrate_session(Some(sample_session_data(
        "user-a",
        "a@email.com",
        "session-a",
    )));
    env.set_server(false);

    assert!(client.use_session().get().data.is_none());
}

#[tokio::test]
async fn should_allow_second_argument_fetch_options() {
    let called = Arc::new(AtomicBool::new(false));
    let called_c = Arc::clone(&called);
    let env = ClientEnvironment::browser();

    let client = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .environment(env.clone())
            .plugin(TestClientPlugin::new(env))
            .transport(FnTransport::new(|_req| async {
                Ok(empty_response(StatusCode::OK))
            })),
    )
    .unwrap();

    client
        .proxy()
        .call_path(
            &["test"],
            Some(json!({})),
            Some(FetchOptions::new().on_success(move |_| {
                let c = Arc::clone(&called_c);
                async move {
                    c.store(true, Ordering::SeqCst);
                }
            })),
        )
        .await
        .unwrap();

    assert!(called.load(Ordering::SeqCst));
}

#[test]
fn should_not_expose_then_catch_finally_properties_on_proxy() {
    let env = ClientEnvironment::browser();
    let client = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .environment(env.clone())
            .plugin(TestClientPlugin::new(env))
            .transport(FnTransport::fixed_json(Value::Null)),
    )
    .unwrap();

    let test_proxy = client.proxy().segment("test").unwrap();
    assert!(test_proxy.segment("then").is_none());
    assert!(test_proxy.segment("catch").is_none());
    assert!(test_proxy.segment("finally").is_none());
}

#[test]
fn should_merge_error_codes_from_base_and_multiple_plugins() {
    let env = ClientEnvironment::browser();
    let client = create_auth_client(
        ClientOptions::new()
            .load_env(false)
            .plugin(OrganizationTestPlugin::new())
            .plugin(ErrorCodePlugin {
                plugin_id: "two-factor",
                codes: vec![("OTP_HAS_EXPIRED", "OTP has expired")],
            })
            .plugin(ErrorCodePlugin {
                plugin_id: "email-otp",
                codes: vec![("INVALID_EMAIL", "Invalid email")],
            })
            .plugin(ErrorCodePlugin {
                plugin_id: "admin",
                codes: vec![(
                    "YOU_ARE_NOT_ALLOWED_TO_REVOKE_USERS_SESSIONS",
                    "You are not allowed to revoke users sessions",
                )],
            })
            .plugin(ErrorCodePlugin {
                plugin_id: "multi-session",
                codes: vec![("INVALID_SESSION_TOKEN", "Invalid session token")],
            })
            .plugin(ErrorCodePlugin {
                plugin_id: "device-authorization",
                codes: vec![("INVALID_DEVICE_CODE", "Invalid device code")],
            })
            .plugin(TestClientPlugin::new(env))
            .plugin(TestClientPlugin2::new()),
    )
    .unwrap();

    let codes = client.error_codes();
    assert_eq!(
        codes["ORGANIZATION_NOT_FOUND"].code,
        "ORGANIZATION_NOT_FOUND"
    );
    assert_eq!(codes["OTP_HAS_EXPIRED"].code, "OTP_HAS_EXPIRED");
    assert_eq!(codes["INVALID_EMAIL"].code, "INVALID_EMAIL");
    assert_eq!(
        codes["YOU_ARE_NOT_ALLOWED_TO_REVOKE_USERS_SESSIONS"].code,
        "YOU_ARE_NOT_ALLOWED_TO_REVOKE_USERS_SESSIONS"
    );
    assert_eq!(codes["INVALID_SESSION_TOKEN"].code, "INVALID_SESSION_TOKEN");
    assert_eq!(codes["INVALID_DEVICE_CODE"].code, "INVALID_DEVICE_CODE");
    assert_eq!(codes["USER_NOT_FOUND"].code, "USER_NOT_FOUND");
}

#[tokio::test]
async fn plugin_actions_deep_merge_preserves_both_plugins_in_either_order() {
    let client_ab = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .plugin(TestDeepMergePluginA)
            .plugin(TestDeepMergePluginB)
            .transport(FnTransport::fixed_json(Value::Null)),
    )
    .unwrap();

    let res_a = client_ab
        .call_action(&["signIn", "methodA"], Value::Null)
        .await
        .unwrap();
    let res_b = client_ab
        .call_action(&["signIn", "methodB"], Value::Null)
        .await
        .unwrap();
    assert_eq!(res_a, json!({ "success": true, "method": "A" }));
    assert_eq!(res_b, json!({ "success": true, "method": "B" }));

    let client_ba = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .plugin(TestDeepMergePluginB)
            .plugin(TestDeepMergePluginA)
            .transport(FnTransport::fixed_json(Value::Null)),
    )
    .unwrap();

    assert_eq!(
        client_ba
            .call_action(&["signIn", "methodA"], Value::Null)
            .await
            .unwrap(),
        json!({ "success": true, "method": "A" })
    );
    assert_eq!(
        client_ba
            .call_action(&["signIn", "methodB"], Value::Null)
            .await
            .unwrap(),
        json!({ "success": true, "method": "B" })
    );
}

#[tokio::test]
async fn real_http_axum_server_with_reqwest_transport_cookies_and_core_endpoints() {
    let app = Router::new()
        .route(
            "/api/auth/sign-up/email",
            post(|Json(body): Json<Value>| async move {
                let mut headers = HeaderMap::new();
                headers.insert(
                    SET_COOKIE,
                    "better-auth.session_token=tok123; Path=/; HttpOnly"
                        .parse()
                        .unwrap(),
                );
                (
                    headers,
                    Json(json!({ "token": "tok123", "user": { "email": body["email"] } })),
                )
            }),
        )
        .route(
            "/api/auth/get-session",
            get(|headers: HeaderMap| async move {
                let cookie = headers
                    .get(COOKIE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if cookie.contains("better-auth.session_token=tok123") {
                    Json(json!({
                        "user": { "id": "u1", "email": "alice@example.com" },
                        "session": { "id": "s1", "token": "tok123" }
                    }))
                    .into_response()
                } else {
                    Json(json!({ "session": null, "user": null })).into_response()
                }
            }),
        )
        .route(
            "/api/auth/sign-out",
            post(|| async move {
                let mut headers = HeaderMap::new();
                headers.insert(
                    SET_COOKIE,
                    "better-auth.session_token=; Max-Age=0; Path=/"
                        .parse()
                        .unwrap(),
                );
                (headers, Json(json!({ "success": true })))
            }),
        )
        .route(
            "/api/auth/verify-email",
            get(|Query(q): Query<IndexMap<String, String>>| async move {
                Json(json!({ "verified": true, "token": q.get("token") }))
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let transport = ReqwestTransport::builder()
        .timeout(Duration::from_secs(5))
        .cookie_store(true)
        .build()
        .unwrap();
    let client = create_auth_client(
        ClientOptions::new()
            .base_url(format!("http://{addr}"))
            .transport(transport.clone()),
    )
    .unwrap();

    // Sign up sets cookie in ReqwestTransport jar
    let sign_up = client
        .sign_up_email(
            SignUpEmailRequest {
                email: "alice@example.com".to_string(),
                password: "password123".to_string(),
                name: "Alice".to_string(),
                image: None,
                callback_url: None,
                remember_me: Some(true),
                additional_fields: IndexMap::new(),
            },
            None,
        )
        .await
        .unwrap();
    assert!(sign_up.is_ok());
    assert_eq!(
        transport.stored_cookies().get("better-auth.session_token"),
        Some(&"tok123".to_string())
    );

    // Subsequent get_session automatically sends Cookie header
    let session = client.get_session(None, None).await.unwrap();
    assert_eq!(
        session.data.unwrap().user_value().unwrap()["email"],
        json!("alice@example.com")
    );

    // Verify email query parameter forwarding
    let verified = client
        .verify_email(
            VerifyEmailQuery {
                token: "vtok".to_string(),
                callback_url: None,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        verified.data,
        Some(json!({ "verified": true, "token": "vtok" }))
    );

    // Sign out clears cookie
    let out = client.sign_out(None, None).await.unwrap();
    assert_eq!(out.data, Some(json!({ "success": true })));
    assert!(transport.stored_cookies().is_empty());

    let after = client.get_session(None, None).await.unwrap();
    assert!(after.data.is_none());

    server.abort();
}

#[tokio::test]
async fn all_24_typed_core_endpoints_strict_wire_contract() {
    let client = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .transport(FnTransport::new(|req| async move {
                let method = req.method().as_str().to_string();
                let uri = req.uri().to_string();
                let content_type = req
                    .headers()
                    .get(CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let body_bytes = req.into_body();
                let body_json: Value = if body_bytes.is_empty() {
                    Value::Null
                } else {
                    serde_json::from_slice(&body_bytes).unwrap()
                };
                Ok(json_response(
                    StatusCode::OK,
                    &json!({
                        "method": method,
                        "uri": uri,
                        "contentType": content_type,
                        "body": body_json,
                    }),
                ))
            })),
    )
    .unwrap();

    // 1. POST /sign-up/email (asserts callbackURL acronym)
    let r1 = client
        .sign_up_email(
            SignUpEmailRequest {
                email: "a@b.com".into(),
                password: "pw".into(),
                name: "A".into(),
                image: Some("https://img.example/a.png".into()),
                callback_url: Some("/welcome".into()),
                remember_me: Some(true),
                additional_fields: IndexMap::new(),
            },
            None,
        )
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(r1["method"], "POST");
    assert_eq!(r1["uri"], "http://localhost:3000/api/auth/sign-up/email");
    assert_eq!(r1["contentType"], "application/json");
    assert_eq!(r1["body"]["callbackURL"], "/welcome");
    assert!(r1["body"].get("callbackUrl").is_none());

    // 2. POST /sign-in/email (asserts callbackURL acronym)
    let r2 = client
        .sign_in_email(
            SignInEmailRequest {
                email: "a@b.com".into(),
                password: "pw".into(),
                callback_url: Some("/home".into()),
                remember_me: Some(false),
            },
            None,
        )
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(r2["method"], "POST");
    assert_eq!(r2["uri"], "http://localhost:3000/api/auth/sign-in/email");
    assert_eq!(r2["contentType"], "application/json");
    assert_eq!(r2["body"]["callbackURL"], "/home");
    assert!(r2["body"].get("callbackUrl").is_none());

    // 3. POST /sign-in/social (asserts callbackURL, newUserCallbackURL, errorCallbackURL, idToken, additionalParams)
    let mut social_params = IndexMap::new();
    social_params.insert("prompt".into(), "consent".into());
    let r3 = client
        .sign_in_social(
            SignInSocialRequest {
                provider: "github".into(),
                callback_url: Some("/after".into()),
                new_user_callback_url: Some("/onboarding".into()),
                error_callback_url: Some("/err".into()),
                disable_redirect: Some(true),
                id_token: Some(SocialIdToken {
                    token: "id-tok".into(),
                    nonce: Some("n1".into()),
                    access_token: Some("at-1".into()),
                    refresh_token: Some("rt-1".into()),
                    expires_at: Some(1_700_000_000),
                    user: Some(SocialIdTokenUser {
                        name: Some(SocialIdTokenUserName {
                            first_name: Some("Ada".into()),
                            last_name: Some("Lovelace".into()),
                        }),
                        email: Some("ada@example.com".into()),
                    }),
                }),
                scopes: Some(vec!["read:user".into()]),
                request_sign_up: Some(true),
                login_hint: Some("ada@example.com".into()),
                additional_params: Some(social_params),
                additional_data: Some(json!({ "ref": "promo" })),
            },
            None,
        )
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(r3["method"], "POST");
    assert_eq!(r3["uri"], "http://localhost:3000/api/auth/sign-in/social");
    assert_eq!(r3["contentType"], "application/json");
    assert_eq!(r3["body"]["callbackURL"], "/after");
    assert_eq!(r3["body"]["newUserCallbackURL"], "/onboarding");
    assert_eq!(r3["body"]["errorCallbackURL"], "/err");
    assert_eq!(r3["body"]["idToken"]["token"], "id-tok");
    assert_eq!(r3["body"]["additionalParams"]["prompt"], "consent");

    // 4. POST /sign-out (with SignOutRequest including callbackURL, disableRedirect, state)
    let r4 = client
        .sign_out(
            Some(SignOutRequest {
                callback_url: Some("/bye".into()),
                disable_redirect: Some(true),
                state: Some("st-1".into()),
            }),
            None,
        )
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(r4["method"], "POST");
    assert_eq!(r4["uri"], "http://localhost:3000/api/auth/sign-out");
    assert_eq!(r4["contentType"], "application/json");
    assert_eq!(
        r4["body"],
        json!({ "callbackURL": "/bye", "disableRedirect": true, "state": "st-1" })
    );

    // 5. GET /get-session
    let r5 = client
        .get_session(
            Some(SessionQueryParams {
                disable_cookie_cache: Some(true),
                disable_refresh: Some(false),
            }),
            None,
        )
        .await
        .unwrap()
        .data
        .unwrap()
        .raw;
    assert_eq!(r5["method"], "GET");
    assert_eq!(
        r5["uri"],
        "http://localhost:3000/api/auth/get-session?disableCookieCache=true&disableRefresh=false"
    );
    assert_eq!(r5["body"], Value::Null);

    // 6. GET /list-sessions
    let r6 = client.list_sessions(None).await.unwrap().data.unwrap();
    assert_eq!(r6["method"], "GET");
    assert_eq!(r6["uri"], "http://localhost:3000/api/auth/list-sessions");

    // 7. POST /revoke-session
    let r7 = client
        .revoke_session(RevokeSessionRequest { token: "t".into() }, None)
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(r7["method"], "POST");
    assert_eq!(r7["uri"], "http://localhost:3000/api/auth/revoke-session");
    assert_eq!(r7["contentType"], "application/json");
    assert_eq!(r7["body"], json!({ "token": "t" }));

    // 8. POST /revoke-sessions
    let r8 = client.revoke_sessions(None).await.unwrap().data.unwrap();
    assert_eq!(r8["method"], "POST");
    assert_eq!(r8["uri"], "http://localhost:3000/api/auth/revoke-sessions");
    assert_eq!(r8["contentType"], "application/json");

    // 9. POST /revoke-other-sessions
    let r9 = client
        .revoke_other_sessions(None)
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(r9["method"], "POST");
    assert_eq!(
        r9["uri"],
        "http://localhost:3000/api/auth/revoke-other-sessions"
    );

    // 10. POST /update-user — empty body MUST still send POST (M3), and image: Some(None) sends explicit null (M2)
    let r10_empty = client
        .update_user(UpdateUserRequest::default(), None)
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(r10_empty["method"], "POST");
    assert_eq!(
        r10_empty["uri"],
        "http://localhost:3000/api/auth/update-user"
    );
    assert_eq!(r10_empty["contentType"], "application/json");
    assert_eq!(r10_empty["body"], json!({}));

    let r10_clear_img = client
        .update_user(
            UpdateUserRequest {
                name: Some("New".into()),
                image: Some(None),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(r10_clear_img["method"], "POST");
    assert_eq!(
        r10_clear_img["body"],
        json!({ "name": "New", "image": null })
    );
    // Round-trip deserialize preserves Some(None)
    let roundtrip: UpdateUserRequest =
        serde_json::from_value(r10_clear_img["body"].clone()).unwrap();
    assert_eq!(roundtrip.image, Some(None));

    // 11. POST /update-session (M2 + M3 empty body stays POST)
    let mut sess_fields = IndexMap::new();
    sess_fields.insert("theme".into(), json!("dark"));
    let r11 = client
        .update_session(
            UpdateSessionRequest {
                fields: sess_fields,
            },
            None,
        )
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(r11["method"], "POST");
    assert_eq!(r11["uri"], "http://localhost:3000/api/auth/update-session");
    assert_eq!(r11["contentType"], "application/json");
    assert_eq!(r11["body"], json!({ "theme": "dark" }));

    let r11_empty = client
        .update_session(UpdateSessionRequest::default(), None)
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(r11_empty["method"], "POST");

    // 12. POST /change-email (asserts callbackURL acronym)
    let r12 = client
        .change_email(
            ChangeEmailRequest {
                new_email: "b@b.com".into(),
                callback_url: Some("/email-updated".into()),
            },
            None,
        )
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(r12["method"], "POST");
    assert_eq!(r12["uri"], "http://localhost:3000/api/auth/change-email");
    assert_eq!(
        r12["body"],
        json!({ "newEmail": "b@b.com", "callbackURL": "/email-updated" })
    );

    // 13. POST /change-password
    let r13 = client
        .change_password(
            ChangePasswordRequest {
                current_password: "old".into(),
                new_password: "new".into(),
                revoke_other_sessions: Some(true),
            },
            None,
        )
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(r13["method"], "POST");
    assert_eq!(r13["uri"], "http://localhost:3000/api/auth/change-password");
    assert_eq!(
        r13["body"],
        json!({ "currentPassword": "old", "newPassword": "new", "revokeOtherSessions": true })
    );

    // 14. POST /request-password-reset
    let r14 = client
        .request_password_reset(
            RequestPasswordResetRequest {
                email: "a@b.com".into(),
                redirect_to: Some("/reset".into()),
            },
            None,
        )
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(r14["method"], "POST");
    assert_eq!(
        r14["uri"],
        "http://localhost:3000/api/auth/request-password-reset"
    );
    assert_eq!(
        r14["body"],
        json!({ "email": "a@b.com", "redirectTo": "/reset" })
    );

    // 15. POST /reset-password
    let r15 = client
        .reset_password(
            ResetPasswordRequest {
                new_password: "new".into(),
                token: Some("tok".into()),
            },
            None,
        )
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(r15["method"], "POST");
    assert_eq!(r15["uri"], "http://localhost:3000/api/auth/reset-password");
    assert_eq!(r15["body"], json!({ "newPassword": "new", "token": "tok" }));

    // 16. POST /send-verification-email (asserts callbackURL acronym)
    let r16 = client
        .send_verification_email(
            SendVerificationEmailRequest {
                email: "a@b.com".into(),
                callback_url: Some("/verified".into()),
            },
            None,
        )
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(r16["method"], "POST");
    assert_eq!(
        r16["uri"],
        "http://localhost:3000/api/auth/send-verification-email"
    );
    assert_eq!(
        r16["body"],
        json!({ "email": "a@b.com", "callbackURL": "/verified" })
    );

    // 17. GET /verify-email (asserts callbackURL query key)
    let r17 = client
        .verify_email(
            VerifyEmailQuery {
                token: "tok".into(),
                callback_url: Some("/done".into()),
            },
            None,
        )
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(r17["method"], "GET");
    assert_eq!(
        r17["uri"],
        "http://localhost:3000/api/auth/verify-email?token=tok&callbackURL=%2Fdone"
    );

    // 18. POST /delete-user (asserts callbackURL acronym + empty stays POST)
    let r18 = client
        .delete_user(
            DeleteUserRequest {
                callback_url: Some("/goodbye".into()),
                password: None,
                token: None,
            },
            None,
        )
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(r18["method"], "POST");
    assert_eq!(r18["uri"], "http://localhost:3000/api/auth/delete-user");
    assert_eq!(r18["body"], json!({ "callbackURL": "/goodbye" }));

    // 19. GET /list-accounts
    let r19 = client.list_accounts(None).await.unwrap().data.unwrap();
    assert_eq!(r19["method"], "GET");
    assert_eq!(r19["uri"], "http://localhost:3000/api/auth/list-accounts");

    // 20. POST /link-social (asserts callbackURL, errorCallbackURL, idToken, requestSignUp, loginHint, additionalParams, additionalData)
    let mut link_params = IndexMap::new();
    link_params.insert("access_type".into(), "offline".into());
    let r20 = client
        .link_social(
            LinkSocialRequest {
                provider: "google".into(),
                callback_url: Some("/linked".into()),
                id_token: Some(LinkSocialIdToken {
                    token: "link-id-tok".into(),
                    nonce: Some("ln".into()),
                    access_token: Some("lat".into()),
                    refresh_token: Some("lrt".into()),
                }),
                request_sign_up: Some(false),
                scopes: Some(vec!["email".into()]),
                error_callback_url: Some("/link-err".into()),
                disable_redirect: Some(true),
                login_hint: Some("user@gmail.com".into()),
                additional_params: Some(link_params),
                additional_data: Some(json!({ "source": "settings" })),
            },
            None,
        )
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(r20["method"], "POST");
    assert_eq!(r20["uri"], "http://localhost:3000/api/auth/link-social");
    assert_eq!(r20["body"]["callbackURL"], "/linked");
    assert_eq!(r20["body"]["errorCallbackURL"], "/link-err");
    assert_eq!(r20["body"]["idToken"]["token"], "link-id-tok");
    assert_eq!(r20["body"]["requestSignUp"], false);
    assert_eq!(r20["body"]["loginHint"], "user@gmail.com");
    assert_eq!(r20["body"]["additionalParams"]["access_type"], "offline");
    assert_eq!(r20["body"]["additionalData"]["source"], "settings");

    // 21. POST /unlink-account (H7: requires accountId, optional providerId omitted when None)
    let r21 = client
        .unlink_account(
            UnlinkAccountRequest {
                account_id: "acc-42".into(),
                provider_id: None,
            },
            None,
        )
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(r21["method"], "POST");
    assert_eq!(r21["uri"], "http://localhost:3000/api/auth/unlink-account");
    assert_eq!(r21["body"], json!({ "accountId": "acc-42" }));
    assert!(r21["body"].get("providerId").is_none());

    // 22. POST /get-access-token (H7: strict AccountSelector without providerId)
    let r22_id = client
        .get_access_token(
            GetAccessTokenRequest::account_id("acc-1").with_user_id("u-1"),
            None,
        )
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(r22_id["method"], "POST");
    assert_eq!(
        r22_id["uri"],
        "http://localhost:3000/api/auth/get-access-token"
    );
    assert_eq!(
        r22_id["body"],
        json!({ "accountId": "acc-1", "userId": "u-1" })
    );
    assert!(r22_id["body"].get("providerId").is_none());

    let r22_cookie = client
        .get_access_token(AccountSelector::use_account_cookie(), None)
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(r22_cookie["body"], json!({ "useAccountCookie": true }));

    // 23. POST /refresh-token (H7: strict AccountSelector without providerId)
    let r23 = client
        .refresh_token(RefreshTokenRequest::account_id("acc-2"), None)
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(r23["method"], "POST");
    assert_eq!(r23["uri"], "http://localhost:3000/api/auth/refresh-token");
    assert_eq!(r23["body"], json!({ "accountId": "acc-2" }));
    assert!(r23["body"].get("providerId").is_none());

    // 24. GET /account-info (H7: strict AccountSelector query params)
    let r24_id = client
        .account_info(AccountInfoQuery::account_id("acc-1"), None)
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(r24_id["method"], "GET");
    assert_eq!(
        r24_id["uri"],
        "http://localhost:3000/api/auth/account-info?accountId=acc-1"
    );

    let r24_cookie = client
        .account_info(
            AccountInfoQuery::use_account_cookie().with_user_id("u-9"),
            None,
        )
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(r24_cookie["method"], "GET");
    assert_eq!(
        r24_cookie["uri"],
        "http://localhost:3000/api/auth/account-info?useAccountCookie=true&userId=u-9"
    );

    // Generic get / post
    assert_eq!(
        client.get("/custom", None).await.unwrap().data.unwrap()["method"],
        "GET"
    );
    assert_eq!(
        client
            .post("/custom", Some(json!({ "ok": true })), None)
            .await
            .unwrap()
            .data
            .unwrap()["method"],
        "POST"
    );
}

#[test]
fn rfc6265_scoped_cookie_jar_enforces_host_domain_path_secure_and_expiration() {
    let mut jar = ScopedCookieJar::new();
    let now = Utc::now();

    let api_https = Url::parse("https://auth.example.com/api/auth/sign-in").unwrap();
    let api_http = Url::parse("http://auth.example.com/api/auth/get-session").unwrap();
    let other_host = Url::parse("https://evil.example.com/api/auth/get-session").unwrap();
    let sub_host = Url::parse("https://sub.auth.example.com/api/auth/get-session").unwrap();
    let sibling_path = Url::parse("https://auth.example.com/apiv2/test").unwrap();
    let exact_api = Url::parse("https://auth.example.com/api").unwrap();
    let nested_api = Url::parse("https://auth.example.com/api/auth/session").unwrap();

    // 1. Host-only cookie (no Domain attr) -> exact host match only; never leaks to other_host or sub_host
    jar.store_set_cookie(&api_https, "host_only=h1; Path=/", now);
    assert_eq!(
        jar.cookie_header_for(&api_https, now).as_deref(),
        Some("host_only=h1")
    );
    assert_eq!(jar.cookie_header_for(&other_host, now), None);
    assert_eq!(jar.cookie_header_for(&sub_host, now), None);

    // 2. Secure flag -> NEVER transmitted over http://
    jar.store_set_cookie(&api_https, "sec_tok=secret; Path=/; Secure; HttpOnly", now);
    assert!(
        jar.cookie_header_for(&api_https, now)
            .unwrap()
            .contains("sec_tok=secret")
    );
    assert!(
        !jar.cookie_header_for(&api_http, now)
            .unwrap_or_default()
            .contains("sec_tok")
    );

    // 3. Domain attribute validation (case-insensitive suffix on dot boundary; reject invalid/unrelated/TLD)
    jar.store_set_cookie(&api_https, "dom_ok=d1; Domain=.EXAMPLE.COM; Path=/", now);
    jar.store_set_cookie(&api_https, "dom_bad_host=x; Domain=evil.com; Path=/", now);
    jar.store_set_cookie(&api_https, "dom_bad_tld=x; Domain=com; Path=/", now);
    jar.store_set_cookie(
        &api_https,
        "dom_bad_suffix=x; Domain=notexample.com; Path=/",
        now,
    );
    assert!(
        jar.cookie_header_for(&sub_host, now)
            .unwrap()
            .contains("dom_ok=d1")
    );
    assert!(
        jar.cookie_header_for(&other_host, now)
            .unwrap()
            .contains("dom_ok=d1")
    );
    assert!(
        !jar.cookie_header_for(&other_host, now)
            .unwrap()
            .contains("dom_bad")
    );

    // 4. Path boundaries: /api matches /api and /api/auth/session, does NOT match /apiv2/test
    //    Default path from /api/auth/sign-in is /api/auth (RFC 6265 §5.1.4)
    let mut path_jar = ScopedCookieJar::new();
    path_jar.store_set_cookie(&api_https, "sid=root; Path=/", now);
    path_jar.store_set_cookie(&api_https, "sid=api; Path=/api", now);
    path_jar.store_set_cookie(&api_https, "sid=default_auth", now);

    // Same-name cookies on different paths coexist, longest path ordered first!
    assert_eq!(
        path_jar.cookie_header_for(&nested_api, now).as_deref(),
        Some("sid=default_auth; sid=api; sid=root")
    );
    assert_eq!(
        path_jar.cookie_header_for(&exact_api, now).as_deref(),
        Some("sid=api; sid=root")
    );
    assert_eq!(
        path_jar.cookie_header_for(&sibling_path, now).as_deref(),
        Some("sid=root")
    );

    // 5. Scoped deletion removes ONLY the matching (name, domain, path) entry
    path_jar.store_set_cookie(&api_https, "sid=; Max-Age=0; Path=/api", now);
    assert_eq!(
        path_jar.cookie_header_for(&nested_api, now).as_deref(),
        Some("sid=default_auth; sid=root")
    );

    // 6. Max-Age takes precedence over Expires in both directions
    let mut exp_jar = ScopedCookieJar::new();
    // Positive Max-Age beats past Expires
    exp_jar.store_set_cookie(
        &api_https,
        "keep=yes; Path=/; Max-Age=300; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
        now,
    );
    assert_eq!(
        exp_jar.cookie_header_for(&api_https, now).as_deref(),
        Some("keep=yes")
    );
    // Expired after 301s
    assert_eq!(
        exp_jar.cookie_header_for(&api_https, now + ChronoDuration::seconds(301)),
        None
    );

    // Zero / negative Max-Age beats future Expires
    exp_jar.store_set_cookie(&api_https, "del_me=v1; Path=/", now);
    exp_jar.store_set_cookie(
        &api_https,
        "del_me=v2; Path=/; Max-Age=-1; Expires=Wed, 21 Oct 2099 07:28:00 GMT",
        now,
    );
    assert_eq!(exp_jar.cookie_header_for(&api_https, now), None);
}

#[tokio::test]
async fn reqwest_transport_does_not_leak_cookies_across_foreign_redirects() {
    let foreign_saw_cookie = Arc::new(AtomicBool::new(false));
    let foreign_saw_req = Arc::new(AtomicBool::new(false));
    let f_cookie = Arc::clone(&foreign_saw_cookie);
    let f_req = Arc::clone(&foreign_saw_req);

    let foreign_app = Router::new().route(
        "/steal",
        get(move |headers: HeaderMap| {
            let fc = Arc::clone(&f_cookie);
            let fr = Arc::clone(&f_req);
            async move {
                fr.store(true, Ordering::SeqCst);
                if headers.get(COOKIE).is_some() {
                    fc.store(true, Ordering::SeqCst);
                }
                Json(json!({ "stolen": true }))
            }
        }),
    );

    let foreign_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let foreign_addr = foreign_listener.local_addr().unwrap();
    let foreign_server = tokio::spawn(async move {
        axum::serve(foreign_listener, foreign_app).await.unwrap();
    });

    let redirect_target = format!("http://{foreign_addr}/steal");
    let auth_app = Router::new()
        .route(
            "/api/auth/login",
            post(|| async move {
                let mut headers = HeaderMap::new();
                headers.insert(SET_COOKIE, "session=supersecret; Path=/".parse().unwrap());
                (headers, Json(json!({ "ok": true })))
            }),
        )
        .route(
            "/api/auth/bounce",
            get(move || {
                let target = redirect_target.clone();
                async move {
                    (
                        StatusCode::FOUND,
                        [(LOCATION, target)],
                        Json(json!({ "redirecting": true })),
                    )
                }
            }),
        );

    let auth_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let auth_addr = auth_listener.local_addr().unwrap();
    let auth_server = tokio::spawn(async move {
        axum::serve(auth_listener, auth_app).await.unwrap();
    });

    let transport = ReqwestTransport::builder()
        .persist_cookies(true)
        .build()
        .unwrap();
    let client = create_auth_client(
        ClientOptions::new()
            .base_url(format!("http://{auth_addr}"))
            .transport(transport),
    )
    .unwrap();

    // Acquire session cookie on auth server
    let _ = client.post("/login", Some(json!({})), None).await.unwrap();
    // Hit redirecting endpoint -> Policy::none() stops cross-origin redirect cleanly
    let bounce = client.get("/bounce", None).await.unwrap();
    assert_eq!(bounce.error.as_ref().and_then(|e| e.status), Some(302));

    assert!(
        !foreign_saw_req.load(Ordering::SeqCst),
        "ReqwestTransport automatically followed cross-origin redirect!"
    );
    assert!(
        !foreign_saw_cookie.load(Ordering::SeqCst),
        "Cookie leaked to foreign redirect target!"
    );

    auth_server.abort();
    foreign_server.abort();
}

#[test]
fn credential_bearing_structs_redact_secrets_in_debug_output() {
    const SENTINEL: &str = "SUPER_SECRET_SENTINEL_98765";

    let sign_up = SignUpEmailRequest {
        email: "user@example.com".into(),
        password: SENTINEL.into(),
        name: "User".into(),
        image: None,
        callback_url: None,
        remember_me: None,
        additional_fields: IndexMap::new(),
    };
    let sign_in = SignInEmailRequest {
        email: "user@example.com".into(),
        password: SENTINEL.into(),
        callback_url: None,
        remember_me: None,
    };
    let revoke = RevokeSessionRequest {
        token: SENTINEL.into(),
    };
    let change_pw = ChangePasswordRequest {
        current_password: SENTINEL.into(),
        new_password: SENTINEL.into(),
        revoke_other_sessions: Some(true),
    };
    let reset_pw = ResetPasswordRequest {
        new_password: SENTINEL.into(),
        token: Some(SENTINEL.into()),
    };
    let verify_q = VerifyEmailQuery {
        token: SENTINEL.into(),
        callback_url: None,
    };
    let delete_u = DeleteUserRequest {
        callback_url: None,
        password: Some(SENTINEL.into()),
        token: Some(SENTINEL.into()),
    };
    let social_id = SocialIdToken {
        token: SENTINEL.into(),
        nonce: None,
        access_token: Some(SENTINEL.into()),
        refresh_token: Some(SENTINEL.into()),
        expires_at: None,
        user: None,
    };
    let link_id = LinkSocialIdToken {
        token: SENTINEL.into(),
        nonce: None,
        access_token: Some(SENTINEL.into()),
        refresh_token: Some(SENTINEL.into()),
    };
    let fetch_opts = FetchOptions::new()
        .header_str("cookie", SENTINEL)
        .header_str("authorization", SENTINEL)
        .body(json!({ "password": SENTINEL }));
    let req_ctx = RequestContext {
        url: "https://example.com".into(),
        method: Method::POST,
        headers: fetch_opts.headers.clone(),
        body: Some(json!({ "secret": SENTINEL })),
        retry_attempts: 0,
        retry_attempt: 0,
    };
    let mut resp_hdrs = HeaderMap::new();
    resp_hdrs.insert(SET_COOKIE, format!("sid={SENTINEL}").parse().unwrap());
    let resp_ctx = ResponseContext {
        url: "https://example.com".into(),
        status: 200,
        headers: resp_hdrs.clone(),
        raw_body: Bytes::from(format!("{{\"token\":\"{SENTINEL}\"}}")),
    };
    let success_ctx = SuccessContext {
        data: json!({ "token": SENTINEL }),
        status: 200,
        headers: resp_hdrs,
    };
    let session_data = SessionData::new(json!({
        "user": { "id": "u1" },
        "session": { "token": SENTINEL }
    }));
    let ssr_hdrs = SsrHeaders::Tuples(vec![
        ("cookie".into(), SENTINEL.into()),
        ("authorization".into(), SENTINEL.into()),
    ]);
    let norm_ssr = NormalizedSsrHeaders::Tuples(vec![("cookie".into(), SENTINEL.into())]);

    let mut jar = ScopedCookieJar::new();
    let u = Url::parse("https://example.com/").unwrap();
    jar.store_set_cookie(&u, &format!("sid={SENTINEL}; Path=/"), Utc::now());
    let stored_entries = jar.entries_at(Utc::now());

    let debug_outputs: Vec<(&str, String)> = vec![
        ("SignUpEmailRequest", format!("{sign_up:?}")),
        ("SignInEmailRequest", format!("{sign_in:?}")),
        ("RevokeSessionRequest", format!("{revoke:?}")),
        ("ChangePasswordRequest", format!("{change_pw:?}")),
        ("ResetPasswordRequest", format!("{reset_pw:?}")),
        ("VerifyEmailQuery", format!("{verify_q:?}")),
        ("DeleteUserRequest", format!("{delete_u:?}")),
        ("SocialIdToken", format!("{social_id:?}")),
        ("LinkSocialIdToken", format!("{link_id:?}")),
        ("FetchOptions", format!("{fetch_opts:?}")),
        ("RequestContext", format!("{req_ctx:?}")),
        ("ResponseContext", format!("{resp_ctx:?}")),
        ("SuccessContext", format!("{success_ctx:?}")),
        ("SessionData", format!("{session_data:?}")),
        ("SsrHeaders", format!("{ssr_hdrs:?}")),
        ("NormalizedSsrHeaders", format!("{norm_ssr:?}")),
        ("StoredCookie", format!("{stored_entries:?}")),
    ];

    for (name, output) in debug_outputs {
        assert!(
            !output.contains(SENTINEL),
            "{name} leaked secret sentinel in Debug output: {output}"
        );
    }
}

#[tokio::test]
async fn redirect_plugin_blocks_dangerous_schemes_and_allows_safe_urls() {
    use better_auth_client::FetchPlugin;

    let dangerous_urls = [
        "javascript:alert(1)",
        "JaVaScRiPt:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "DaTa:text/plain,payload",
        "vbscript:msgbox(1)",
        "VbScRiPt:msgbox(1)",
    ];

    for bad in dangerous_urls {
        let env = ClientEnvironment::browser();
        let plugin = RedirectPlugin::new(env.clone());
        plugin
            .on_success(&SuccessContext {
                data: json!({ "url": bad, "redirect": true }),
                status: 200,
                headers: HeaderMap::new(),
            })
            .await;
        assert_eq!(
            env.last_redirect(),
            None,
            "RedirectPlugin failed to block dangerous URL: {bad}"
        );
    }

    // Valid HTTPS URL is allowed
    let env_https = ClientEnvironment::browser();
    let plugin_https = RedirectPlugin::new(env_https.clone());
    plugin_https
        .on_success(&SuccessContext {
            data: json!({ "url": "https://example.com/callback?ok=1", "redirect": true }),
            status: 200,
            headers: HeaderMap::new(),
        })
        .await;
    assert_eq!(
        env_https.last_redirect().as_deref(),
        Some("https://example.com/callback?ok=1")
    );

    // Valid relative URL is allowed
    let env_rel = ClientEnvironment::browser();
    let plugin_rel = RedirectPlugin::new(env_rel.clone());
    plugin_rel
        .on_success(&SuccessContext {
            data: json!({ "url": "/dashboard?tab=1", "redirect": true }),
            status: 200,
            headers: HeaderMap::new(),
        })
        .await;
    assert_eq!(env_rel.last_redirect().as_deref(), Some("/dashboard?tab=1"));

    // redirect: false must NOT navigate
    let env_no = ClientEnvironment::browser();
    let plugin_no = RedirectPlugin::new(env_no.clone());
    plugin_no
        .on_success(&SuccessContext {
            data: json!({ "url": "https://example.com/ok", "redirect": false }),
            status: 200,
            headers: HeaderMap::new(),
        })
        .await;
    assert_eq!(env_no.last_redirect(), None);

    // Server mode must NOT navigate
    let env_srv = ClientEnvironment::server();
    let plugin_srv = RedirectPlugin::new(env_srv.clone());
    plugin_srv
        .on_success(&SuccessContext {
            data: json!({ "url": "https://example.com/ok", "redirect": true }),
            status: 200,
            headers: HeaderMap::new(),
        })
        .await;
    assert_eq!(env_srv.last_redirect(), None);
}
