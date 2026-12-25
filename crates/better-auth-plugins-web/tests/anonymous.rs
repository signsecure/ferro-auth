//! Integration tests for `anonymous` plugin.
//!
//! Ported from `packages/better-auth/src/plugins/anonymous/anon.test.ts`
//! and `packages/better-auth/src/plugins/anonymous/two-factor.test.ts`.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use better_auth::cookies::set_signed_cookie;
use better_auth::test_utils::{
    TestConfig, get_test_instance, get_test_instance_with, session_setter,
};
use better_auth_core::api::{EndpointOptions, create_auth_endpoint};
use better_auth_core::db::schema::{BetterAuthPluginDBSchema, DBFieldAttribute, PluginTableSchema};
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::types::{
    AdvancedOptions, AsyncCallback, BetterAuthOptions, Callback, CookieCacheOptions,
    EmailAndPasswordOptions, EmailLink, EmailVerificationOptions, EndpointDef, EndpointResponse,
    HookEndpointContext, HttpMethod, MiddlewareOutcome, Plugin, PluginHook, PluginHooks,
    SessionOptions, UserOptions, ValidateUserInfoAction, ValidateUserInfoMethod,
    ValidateUserInfoParams, ValidateUserInfoRejection,
};
use better_auth_crypto::sign_hmac_base64url_nopad;
use better_auth_plugins_web::anonymous::{AnonymousOptions, LinkAccountData, anonymous};
use better_auth_plugins_web::common::{PluginSchemaOverrides, TableSchemaOverride};
use better_auth_plugins_web::generic_oauth::{
    GenericOAuthConfig, GenericOAuthOptions, generic_oauth,
};
use better_auth_plugins_web::siwe::{SiwePluginOptions, SiweVerifyMessageArgs, siwe};
use chrono::{Duration, Utc};
use http::HeaderMap;
use indexmap::IndexMap;
use serde_json::{Value, json};
use url::Url;

use common::{MockOidcServer, apply_response_cookies, strip_session_cookie};

/// Faithful minimal `two-factor` test plugin mirroring upstream's `twoFactor`
/// (`user.twoFactorEnabled`, `/two-factor/enable`, `after` hook redirecting password sign-in
/// unless a valid `trust_device` signed cookie + verification record is present).
struct MiniTwoFactorPlugin;

#[async_trait]
impl Plugin for MiniTwoFactorPlugin {
    fn id(&self) -> &'static str {
        "two-factor"
    }

    fn schema(&self) -> Option<BetterAuthPluginDBSchema> {
        Some(IndexMap::from([(
            "user".to_owned(),
            PluginTableSchema::new([(
                "twoFactorEnabled",
                DBFieldAttribute::boolean()
                    .required(false)
                    .input(false)
                    .default_value(false),
            )]),
        )]))
    }

    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        let mut map = IndexMap::new();
        map.insert(
            "enableTwoFactor".to_owned(),
            create_auth_endpoint(
                "/two-factor/enable",
                EndpointOptions::new(HttpMethod::Post),
                |ctx| {
                    Box::pin(async move {
                        let session = better_auth::api::routes::session::get_session_from_ctx(
                            &ctx,
                            Default::default(),
                        )
                        .await
                        .expect("session required");
                        let adapter = ctx.context.require_internal_adapter()?;
                        let mut upd = DbRecord::new();
                        upd.insert("twoFactorEnabled".to_owned(), DbValue::Bool(true));
                        adapter.update_user(&session.user.id, upd).await?;
                        Ok(json!({ "status": true }))
                    })
                },
            ),
        );
        map.insert(
            "issueTrustDevice".to_owned(),
            create_auth_endpoint(
                "/two-factor/trust-device",
                EndpointOptions::new(HttpMethod::Post),
                |ctx| {
                    Box::pin(async move {
                        let user_id = ctx
                            .body
                            .get("userId")
                            .and_then(Value::as_str)
                            .expect("userId")
                            .to_owned();
                        let trust_id = format!("trust-device-{}", uuid::Uuid::new_v4());
                        let adapter = ctx.context.require_internal_adapter()?;
                        let mut ver_rec = DbRecord::new();
                        ver_rec.insert("identifier".to_owned(), DbValue::String(trust_id.clone()));
                        ver_rec.insert("value".to_owned(), DbValue::String(user_id.clone()));
                        ver_rec.insert(
                            "expiresAt".to_owned(),
                            DbValue::Date(Utc::now() + Duration::days(30)),
                        );
                        adapter.create_verification_value(ver_rec).await?;
                        let token = sign_hmac_base64url_nopad(
                            &format!("{user_id}!{trust_id}"),
                            ctx.context.secret.0.as_bytes(),
                        );
                        let cookie =
                            ctx.context.create_auth_cookie.as_ref().unwrap()("trust_device", None);
                        set_signed_cookie(&ctx, &cookie, &format!("{token}!{trust_id}"))?;
                        Ok(json!({ "trusted": true }))
                    })
                },
            ),
        );
        map.insert(
            "verifyTotp".to_owned(),
            create_auth_endpoint(
                "/two-factor/verify-totp",
                EndpointOptions::new(HttpMethod::Post),
                |ctx| {
                    Box::pin(async move {
                        let tf_cookie =
                            ctx.context.create_auth_cookie.as_ref().unwrap()("two_factor", None);
                        let key = better_auth::cookies::get_signed_cookie(&ctx, &tf_cookie.name)
                            .expect("two_factor cookie present");
                        let adapter = ctx.context.require_internal_adapter()?;
                        let rec = adapter
                            .consume_verification_value(&key)
                            .await?
                            .expect("2fa verification exists");
                        let user = adapter
                            .find_user_by_id(&rec.value)
                            .await?
                            .expect("user exists");
                        let session = adapter.create_session(&user.id, Default::default()).await?;
                        let token = session.token.clone();
                        let _ = better_auth::cookies::expire_cookie(&ctx, &tf_cookie);
                        better_auth::cookies::set_session_cookie(
                            &ctx,
                            better_auth_core::types::SessionWithUser { session, user },
                            None,
                        )
                        .await?;
                        Ok(json!({ "token": token }))
                    })
                },
            ),
        );
        map
    }

    fn hooks(&self) -> PluginHooks {
        PluginHooks {
            before: Vec::new(),
            after: vec![PluginHook {
                matcher: Callback(Arc::new(|ctx: &HookEndpointContext| {
                    ctx.path == "/sign-in/email"
                })),
                handler: AsyncCallback::from_async(|ctx: HookEndpointContext| {
                    Box::pin(async move {
                        let Some(new_session) = ctx.new_session() else {
                            return Ok(MiddlewareOutcome::Continue);
                        };
                        let enabled = matches!(
                            new_session.user.additional_fields.get("twoFactorEnabled"),
                            Some(Value::Bool(true))
                        ) || new_session
                            .user
                            .additional_fields
                            .get("twoFactorEnabled")
                            .and_then(Value::as_i64)
                            == Some(1);
                        if !enabled {
                            return Ok(MiddlewareOutcome::Continue);
                        }
                        let trust_cookie =
                            ctx.context.create_auth_cookie.as_ref().unwrap()("trust_device", None);
                        if let Some(trust) =
                            better_auth::cookies::get_signed_cookie(&ctx, &trust_cookie.name)
                            && let Some((tok, tid)) = trust.split_once('!')
                        {
                            let expected = sign_hmac_base64url_nopad(
                                &format!("{}!{tid}", new_session.user.id),
                                ctx.context.secret.0.as_bytes(),
                            );
                            if tok == expected {
                                let adapter = ctx.context.require_internal_adapter()?;
                                // Faithfully CONSUME and ROTATE the trust-device verification
                                // record just like real `better-auth-plugins-auth/src/two_factor.rs`!
                                if let Some(rec) = adapter.consume_verification_value(tid).await?
                                    && rec.value == new_session.user.id
                                    && rec.expires_at > Utc::now()
                                {
                                    let new_id = format!("trust-device-{}", uuid::Uuid::new_v4());
                                    let mut ver_rec = DbRecord::new();
                                    ver_rec.insert(
                                        "identifier".to_owned(),
                                        DbValue::String(new_id.clone()),
                                    );
                                    ver_rec.insert(
                                        "value".to_owned(),
                                        DbValue::String(new_session.user.id.clone()),
                                    );
                                    ver_rec.insert(
                                        "expiresAt".to_owned(),
                                        DbValue::Date(Utc::now() + Duration::days(30)),
                                    );
                                    adapter.create_verification_value(ver_rec).await?;
                                    let new_tok = sign_hmac_base64url_nopad(
                                        &format!("{}!{new_id}", new_session.user.id),
                                        ctx.context.secret.0.as_bytes(),
                                    );
                                    set_signed_cookie(
                                        &ctx,
                                        &trust_cookie,
                                        &format!("{new_tok}!{new_id}"),
                                    )?;
                                    return Ok(MiddlewareOutcome::Continue);
                                }
                            }
                        }
                        // Delete session, set pending `two_factor` cookie, & return twoFactorRedirect: true
                        let adapter = ctx.context.require_internal_adapter()?;
                        let _ = adapter.delete_session(&new_session.session.token).await;
                        let _ = better_auth::cookies::delete_session_cookie(&ctx, false);
                        ctx.set_new_session(None);
                        let key = format!("2fa-{}", uuid::Uuid::new_v4());
                        let mut tf_rec = DbRecord::new();
                        tf_rec.insert("identifier".to_owned(), DbValue::String(key.clone()));
                        tf_rec.insert(
                            "value".to_owned(),
                            DbValue::String(new_session.user.id.clone()),
                        );
                        tf_rec.insert(
                            "expiresAt".to_owned(),
                            DbValue::Date(Utc::now() + Duration::minutes(10)),
                        );
                        adapter.create_verification_value(tf_rec).await?;
                        let tf_cookie =
                            ctx.context.create_auth_cookie.as_ref().unwrap()("two_factor", None);
                        set_signed_cookie(&ctx, &tf_cookie, &key)?;
                        Ok(MiddlewareOutcome::Respond(EndpointResponse::Json(json!({
                            "twoFactorRedirect": true
                        }))))
                    })
                }),
            }],
        }
    }
}

#[tokio::test]
async fn anonymous_sign_in_placeholder_email_linking_and_schema_override() {
    let link_calls = Arc::new(AtomicUsize::new(0));
    let link_calls_c = link_calls.clone();

    let mut fields = BTreeMap::new();
    fields.insert("isAnonymous".to_owned(), "is_anon".to_owned());
    let mut schema = PluginSchemaOverrides::new();
    schema.insert(
        "user".to_owned(),
        TableSchemaOverride {
            model_name: None,
            fields,
        },
    );

    let test = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(anonymous(AnonymousOptions {
            on_link_account: Some(AsyncCallback::from_async(move |_data: LinkAccountData| {
                let link_calls_c = link_calls_c.clone();
                async move {
                    link_calls_c.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            })),
            schema: Some(schema),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;

    // 1. Sign in anonymously
    let anon = test.post("/sign-in/anonymous", json!({})).await;
    assert_eq!(anon.status(), 200);
    let anon_body = anon.json();
    assert_eq!(anon_body["user"]["isAnonymous"], true);
    let email = anon_body["user"]["email"].as_str().unwrap();
    assert!(email.ends_with("@anonymous.placeholder.invalid"));
    let anon_user_id = anon_body["user"]["id"].as_str().unwrap().to_owned();

    let mut headers = HeaderMap::new();
    session_setter(&mut headers, &anon);

    let sess = test.get("/get-session").headers(&headers).await;
    assert_eq!(sess.status(), 200);
    assert_eq!(sess.json()["user"]["isAnonymous"], true);

    // 2. Subsequent anonymous sign-in rejected
    let second = test
        .post("/sign-in/anonymous", json!({}))
        .headers(&headers)
        .await;
    assert_eq!(second.status(), 400);
    assert_eq!(
        second.json()["message"],
        "Anonymous users cannot sign in again anonymously"
    );

    // 3. Link anonymous account on email sign-in & delete old anonymous user
    assert_eq!(link_calls.load(Ordering::SeqCst), 0);
    let sign_in = test
        .post(
            "/sign-in/email",
            json!({ "email": test.test_user.email, "password": test.test_user.password }),
        )
        .headers(&headers)
        .await;
    assert_eq!(sign_in.status(), 200);
    assert_eq!(link_calls.load(Ordering::SeqCst), 1);

    let ctx = test.auth.context().await.unwrap();
    let old_user = ctx
        .require_internal_adapter()
        .unwrap()
        .find_user_by_id(&anon_user_id)
        .await
        .unwrap();
    assert!(old_user.is_none());
}

#[tokio::test]
async fn anonymous_rejects_when_validate_user_info_returns_error() {
    let test = get_test_instance_with(
        BetterAuthOptions {
            user: UserOptions {
                validate_user_info: Some(AsyncCallback::from_async(
                    |input: ValidateUserInfoParams| async move {
                        if input.source.method != ValidateUserInfoMethod::Anonymous {
                            return Ok(None);
                        }
                        assert_eq!(input.action, ValidateUserInfoAction::CreateUser);
                        Ok(Some(ValidateUserInfoRejection {
                            error: "anonymous_blocked".to_owned(),
                            error_description: Some("Anonymous users are not allowed".to_owned()),
                        }))
                    },
                )),
                ..Default::default()
            },
            plugins: vec![Arc::new(anonymous(Default::default()))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    let res = test.post("/sign-in/anonymous", json!({})).await;
    assert_eq!(res.status(), 403);
    assert_eq!(res.code(), "anonymous_blocked");
    assert_eq!(res.json()["message"], "Anonymous users are not allowed");
}

#[tokio::test]
async fn anonymous_links_on_generic_oauth_normal_expo_and_ignores_spoofed_id() {
    let oidc = MockOidcServer::start("anon-oidc-client").await;
    let link_calls = Arc::new(AtomicUsize::new(0));
    let link_calls_c = link_calls.clone();

    let test = get_test_instance(BetterAuthOptions {
        plugins: vec![
            Arc::new(anonymous(AnonymousOptions {
                on_link_account: Some(AsyncCallback::from_async(move |_data: LinkAccountData| {
                    let link_calls_c = link_calls_c.clone();
                    async move {
                        link_calls_c.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    }
                })),
                ..Default::default()
            })),
            Arc::new(generic_oauth(GenericOAuthOptions {
                config: vec![GenericOAuthConfig {
                    provider_id: "test-oidc".to_owned(),
                    discovery_url: Some(oidc.discovery_url()),
                    client_id: "anon-oidc-client".to_owned(),
                    client_secret: Some("anon-oidc-secret".to_owned()),
                    pkce: Some(true),
                    ..Default::default()
                }],
            })),
        ],
        ..Default::default()
    })
    .await;

    let http_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. Cookie-less Expo callback links via server-side OAuth state
    let anon = test.post("/sign-in/anonymous", json!({})).await;
    assert_eq!(anon.status(), 200);
    let anon_id = anon.json()["user"]["id"].as_str().unwrap().to_owned();
    let mut anon_headers = HeaderMap::new();
    session_setter(&mut anon_headers, &anon);

    let sign_in = test
        .post(
            "/sign-in/social",
            json!({ "provider": "test-oidc", "callbackURL": "/dashboard" }),
        )
        .headers(&anon_headers)
        .await;
    assert_eq!(sign_in.status(), 200);
    apply_response_cookies(&mut anon_headers, &sign_in);
    let auth_url = sign_in.json()["url"].as_str().unwrap().to_owned();

    let provider_resp = http_client.get(&auth_url).send().await.unwrap();
    let cb_loc = provider_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let cb_url = Url::parse(&cb_loc).unwrap();
    let cb_path = format!(
        "{}?{}",
        cb_url
            .path()
            .strip_prefix("/api/auth")
            .unwrap_or(cb_url.path()),
        cb_url.query().unwrap_or("")
    );

    let expo_headers = strip_session_cookie(&anon_headers, "better-auth.session_token");
    let cb = test.get(&cb_path).headers(&expo_headers).await;
    assert_eq!(cb.status(), 302);
    assert_eq!(link_calls.load(Ordering::SeqCst), 1);

    // 2. Spoofed additionalData.anonymousUserId is ignored and victim survives
    link_calls.store(0, Ordering::SeqCst);
    let victim = test.post("/sign-in/anonymous", json!({})).await;
    let victim_id = victim.json()["user"]["id"].as_str().unwrap().to_owned();

    let mut attacker_headers = HeaderMap::new();
    let attack_start = test
        .post(
            "/sign-in/social",
            json!({
                "provider": "test-oidc",
                "callbackURL": "/dashboard",
                "additionalData": { "anonymousUserId": victim_id }
            }),
        )
        .await;
    apply_response_cookies(&mut attacker_headers, &attack_start);
    let attack_url = attack_start.json()["url"].as_str().unwrap().to_owned();
    let attack_resp = http_client.get(&attack_url).send().await.unwrap();
    let attack_cb_loc = attack_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let attack_cb_url = Url::parse(&attack_cb_loc).unwrap();
    let attack_cb_path = format!(
        "{}?{}",
        attack_cb_url
            .path()
            .strip_prefix("/api/auth")
            .unwrap_or(attack_cb_url.path()),
        attack_cb_url.query().unwrap_or("")
    );
    let _ = test.get(&attack_cb_path).headers(&attacker_headers).await;
    assert_eq!(link_calls.load(Ordering::SeqCst), 0);

    let ctx = test.auth.context().await.unwrap();
    let adapter = ctx.require_internal_adapter().unwrap();
    assert!(adapter.find_user_by_id(&anon_id).await.unwrap().is_none());
    assert!(adapter.find_user_by_id(&victim_id).await.unwrap().is_some());
}

#[tokio::test]
async fn anonymous_links_on_email_verification_and_siwe() {
    // 1. Email verification linking
    let link_calls = Arc::new(AtomicUsize::new(0));
    let link_calls_c = link_calls.clone();
    let verification_token = Arc::new(Mutex::new(String::new()));
    let vt = verification_token.clone();

    let test = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(anonymous(AnonymousOptions {
                on_link_account: Some(AsyncCallback::from_async(move |_data: LinkAccountData| {
                    let link_calls_c = link_calls_c.clone();
                    async move {
                        link_calls_c.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    }
                })),
                ..Default::default()
            }))],
            email_and_password: EmailAndPasswordOptions {
                enabled: Some(true),
                require_email_verification: Some(true),
                ..Default::default()
            },
            email_verification: EmailVerificationOptions {
                auto_sign_in_after_verification: Some(true),
                send_verification_email: Some(AsyncCallback::from_async(
                    move |input: EmailLink| {
                        let vt = vt.clone();
                        async move {
                            let url = Url::parse(&input.url).unwrap();
                            let tok = url
                                .query_pairs()
                                .find(|(k, _)| k == "token")
                                .map(|(_, v)| v.into_owned())
                                .unwrap_or_default();
                            *vt.lock().unwrap() = tok;
                            Ok(())
                        }
                    },
                )),
                ..Default::default()
            },
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    let anon = test.post("/sign-in/anonymous", json!({})).await;
    let mut anon_headers = HeaderMap::new();
    session_setter(&mut anon_headers, &anon);

    let su = test
        .post(
            "/sign-up/email",
            json!({
                "email": "verify-link@example.com",
                "password": "password123",
                "name": "Verify Link"
            }),
        )
        .headers(&anon_headers)
        .await;
    assert_eq!(su.status(), 200);

    let tok = verification_token.lock().unwrap().clone();
    assert!(!tok.is_empty());
    let ver = test
        .get("/verify-email")
        .query("token", &tok)
        .headers(&anon_headers)
        .await;
    assert_eq!(ver.status(), 200);
    assert_eq!(link_calls.load(Ordering::SeqCst), 1);

    // 2. SIWE linking
    let siwe_links = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let sl = siwe_links.clone();
    let nonce = "A1b2C3d4E5f6G7h8J";
    let test_siwe = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![
                Arc::new(anonymous(AnonymousOptions {
                    on_link_account: Some(AsyncCallback::from_async(
                        move |data: LinkAccountData| {
                            let sl = sl.clone();
                            async move {
                                sl.lock()
                                    .unwrap()
                                    .push((data.anonymous_user.user.id, data.new_user.user.id));
                                Ok(())
                            }
                        },
                    )),
                    ..Default::default()
                })),
                Arc::new(siwe({
                    let mut opts = SiwePluginOptions::new("example.com");
                    opts.get_nonce = Some(AsyncCallback::from_async(move |()| async move {
                        Ok(nonce.to_owned())
                    }));
                    opts.verify_message = Some(AsyncCallback::from_async(
                        |_: SiweVerifyMessageArgs| async { Ok(true) },
                    ));
                    opts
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

    let anon2 = test_siwe.post("/sign-in/anonymous", json!({})).await;
    let anon2_id = anon2.json()["user"]["id"].as_str().unwrap().to_owned();
    let mut anon2_headers = HeaderMap::new();
    session_setter(&mut anon2_headers, &anon2);

    assert_eq!(test_siwe.post("/siwe/nonce", json!({})).await.status(), 200);
    let siwe_msg = format!(
        "example.com wants you to sign in with your Ethereum account:\n\
0x000000000000000000000000000000000000dEaD\n\n\
Sign in.\n\n\
URI: https://example.com\n\
Version: 1\n\
Chain ID: 1\n\
Nonce: {nonce}\n\
Issued At: 2024-01-01T00:00:00.000Z"
    );
    let siwe_res = test_siwe
        .post(
            "/siwe/verify",
            json!({ "message": siwe_msg, "signature": "valid_signature" }),
        )
        .headers(&anon2_headers)
        .await;
    assert_eq!(siwe_res.status(), 200);
    let new_user_id = siwe_res.json()["user"]["id"].as_str().unwrap().to_owned();
    assert_eq!(
        *siwe_links.lock().unwrap(),
        vec![(anon2_id.clone(), new_user_id)]
    );
    let ctx2 = test_siwe.auth.context().await.unwrap();
    assert!(
        ctx2.require_internal_adapter()
            .unwrap()
            .find_user_by_id(&anon2_id)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn anonymous_generate_name_generate_random_email_and_disable_delete() {
    // 1. Custom generateName + generateRandomEmail + disableDeleteAnonymousUser
    let test = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(anonymous(AnonymousOptions {
            generate_name: Some(AsyncCallback::from_async(|_| async {
                Ok("i-am-anonymous".to_owned())
            })),
            generate_random_email: Some(AsyncCallback::from_async(|()| async {
                Ok(format!("custom-{}@example.com", uuid::Uuid::new_v4()))
            })),
            disable_delete_anonymous_user: true,
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;

    let res = test.post("/sign-in/anonymous", json!({})).await;
    assert_eq!(res.status(), 200);
    let body = res.json();
    assert_eq!(body["user"]["name"], "i-am-anonymous");
    let email = body["user"]["email"].as_str().unwrap();
    assert!(email.starts_with("custom-") && email.ends_with("@example.com"));
    let anon_id = body["user"]["id"].as_str().unwrap().to_owned();

    let mut hdrs = HeaderMap::new();
    session_setter(&mut hdrs, &res);

    // /delete-anonymous-user fails when disabled
    let del = test
        .post("/delete-anonymous-user", json!({}))
        .headers(&hdrs)
        .await;
    assert_eq!(del.status(), 400);

    // Linking does NOT delete anonymous user when disable_delete_anonymous_user is true
    let sign_in = test
        .post(
            "/sign-in/email",
            json!({ "email": test.test_user.email, "password": test.test_user.password }),
        )
        .headers(&hdrs)
        .await;
    assert_eq!(sign_in.status(), 200);
    let ctx = test.auth.context().await.unwrap();
    assert!(
        ctx.require_internal_adapter()
            .unwrap()
            .find_user_by_id(&anon_id)
            .await
            .unwrap()
            .is_some()
    );

    // 2. Invalid email from generateRandomEmail returns 400
    let test_invalid = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(anonymous(AnonymousOptions {
                generate_random_email: Some(AsyncCallback::from_async(|()| async {
                    Ok("not-an-email".to_owned())
                })),
                ..Default::default()
            }))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;
    let bad = test_invalid.post("/sign-in/anonymous", json!({})).await;
    assert_eq!(bad.status(), 400);
    assert_eq!(
        bad.json()["message"],
        "Email was not generated in a valid format"
    );
}

#[tokio::test]
async fn anonymous_origin_validation() {
    let test = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(anonymous(Default::default()))],
            advanced: AdvancedOptions {
                disable_csrf_check: Some(false),
                disable_origin_check: Some(false),
                ..Default::default()
            },
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    // 1. Untrusted origin with Fetch Metadata -> 403, no Set-Cookie
    let r1 = test
        .post("/sign-in/anonymous", json!({}))
        .header("origin", "https://untrusted.example")
        .header("sec-fetch-site", "cross-site")
        .header("sec-fetch-mode", "no-cors")
        .await;
    assert_eq!(r1.status(), 403);
    assert!(r1.cookies().is_empty());

    // 2. Untrusted origin without Fetch Metadata -> 403
    let r2 = test
        .post("/sign-in/anonymous", json!({}))
        .header("origin", "https://untrusted.example")
        .await;
    assert_eq!(r2.status(), 403);

    // 3. Own origin -> 200
    let r3 = test
        .post("/sign-in/anonymous", json!({}))
        .header("origin", "http://localhost:3000")
        .header("sec-fetch-site", "same-origin")
        .header("sec-fetch-mode", "cors")
        .await;
    assert_eq!(r3.status(), 200);

    // 4. No origin headers -> 200
    let r4 = test.post("/sign-in/anonymous", json!({})).await;
    assert_eq!(r4.status(), 200);
}

#[tokio::test]
async fn anonymous_two_factor_pending_and_trusted_device_both_plugin_orders() {
    for order in ["anonymous-first", "two-factor-first"] {
        let link_calls = Arc::new(AtomicUsize::new(0));
        let link_calls_c = link_calls.clone();
        let anon_plugin: Arc<dyn Plugin> = Arc::new(anonymous(AnonymousOptions {
            on_link_account: Some(AsyncCallback::from_async(move |_data: LinkAccountData| {
                let link_calls_c = link_calls_c.clone();
                async move {
                    link_calls_c.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            })),
            ..Default::default()
        }));
        let tf_plugin: Arc<dyn Plugin> = Arc::new(MiniTwoFactorPlugin);

        let plugins = if order == "anonymous-first" {
            vec![anon_plugin, tf_plugin]
        } else {
            vec![tf_plugin, anon_plugin]
        };

        let test = get_test_instance(BetterAuthOptions {
            plugins,
            ..Default::default()
        })
        .await;

        let signed_in = test.sign_in_with_test_user().await;
        let user_id = signed_in.user_id().to_owned();
        let en = test
            .post("/two-factor/enable", json!({}))
            .headers(&signed_in.headers)
            .await;
        assert_eq!(en.status(), 200);

        // 1. Pending second factor: MUST NOT link or delete anonymous user
        let anon1 = test.post("/sign-in/anonymous", json!({})).await;
        let anon1_id = anon1.json()["user"]["id"].as_str().unwrap().to_owned();
        let mut anon1_headers = HeaderMap::new();
        session_setter(&mut anon1_headers, &anon1);

        let challenge = test
            .post(
                "/sign-in/email",
                json!({ "email": test.test_user.email, "password": test.test_user.password }),
            )
            .headers(&anon1_headers)
            .await;
        assert_eq!(challenge.status(), 200);
        assert_eq!(
            challenge.json()["twoFactorRedirect"],
            true,
            "order {order} must redirect to 2FA"
        );
        assert_eq!(
            link_calls.load(Ordering::SeqCst),
            0,
            "order {order} must not call onLinkAccount while 2FA pending"
        );
        let ctx = test.auth.context().await.unwrap();
        assert!(
            ctx.require_internal_adapter()
                .unwrap()
                .find_user_by_id(&anon1_id)
                .await
                .unwrap()
                .is_some(),
            "order {order} must preserve anonymous user while 2FA pending"
        );

        // 1b. Completing 2FA via `/two-factor/verify-totp` completes deferred anonymous linking & deletion!
        let mut totp_hdrs = anon1_headers.clone();
        apply_response_cookies(&mut totp_hdrs, &challenge);
        let verify_res = test
            .post("/two-factor/verify-totp", json!({ "code": "123456" }))
            .headers(&totp_hdrs)
            .await;
        assert_eq!(verify_res.status(), 200);
        assert_eq!(
            link_calls.load(Ordering::SeqCst),
            1,
            "order {order} completing 2FA via verify-totp should link deferred anonymous user"
        );
        assert!(
            ctx.require_internal_adapter()
                .unwrap()
                .find_user_by_id(&anon1_id)
                .await
                .unwrap()
                .is_none(),
            "order {order} completing 2FA via verify-totp should clean up anonymous user"
        );

        // 2. Trusted device completes sign-in (even when real two-factor consumes & rotates trust_device)
        //    -> DOES link and delete anonymous user in BOTH registration orders!
        let trust_res = test
            .post("/two-factor/trust-device", json!({ "userId": user_id }))
            .await;
        assert_eq!(trust_res.status(), 200);

        let anon2 = test.post("/sign-in/anonymous", json!({})).await;
        let anon2_id = anon2.json()["user"]["id"].as_str().unwrap().to_owned();
        let mut combined_headers = HeaderMap::new();
        apply_response_cookies(&mut combined_headers, &anon2);
        apply_response_cookies(&mut combined_headers, &trust_res);

        let trusted_sign_in = test
            .post(
                "/sign-in/email",
                json!({ "email": test.test_user.email, "password": test.test_user.password }),
            )
            .headers(&combined_headers)
            .await;
        assert_eq!(trusted_sign_in.status(), 200);
        assert!(
            trusted_sign_in.json()["token"].is_string(),
            "order {order} trusted sign-in should return session token"
        );
        assert_eq!(
            link_calls.load(Ordering::SeqCst),
            2,
            "order {order} trusted sign-in should call onLinkAccount"
        );
        assert!(
            ctx.require_internal_adapter()
                .unwrap()
                .find_user_by_id(&anon2_id)
                .await
                .unwrap()
                .is_none(),
            "order {order} trusted sign-in should delete anonymous user"
        );
    }
}

/// Regression test for C2a: Revoked anonymous session with a stale cached session cookie
/// MUST NOT authorize linking or deleting the anonymous user.
#[tokio::test]
async fn anonymous_revoked_session_with_stale_cached_cookie_does_not_delete_user() {
    let link_calls = Arc::new(AtomicUsize::new(0));
    let link_calls_c = link_calls.clone();

    let test = get_test_instance(BetterAuthOptions {
        session: SessionOptions {
            cookie_cache: CookieCacheOptions {
                enabled: Some(true),
                max_age: Some(300),
                ..Default::default()
            },
            ..Default::default()
        },
        plugins: vec![Arc::new(anonymous(AnonymousOptions {
            on_link_account: Some(AsyncCallback::from_async(move |_data: LinkAccountData| {
                let link_calls_c = link_calls_c.clone();
                async move {
                    link_calls_c.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            })),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;

    let anon = test.post("/sign-in/anonymous", json!({})).await;
    assert_eq!(anon.status(), 200);
    let anon_id = anon.json()["user"]["id"].as_str().unwrap().to_owned();
    let anon_tok = anon.json()["token"].as_str().unwrap().to_owned();
    let mut cached_headers = HeaderMap::new();
    apply_response_cookies(&mut cached_headers, &anon);
    // Warm cookie cache
    let warm = test.get("/get-session").headers(&cached_headers).await;
    apply_response_cookies(&mut cached_headers, &warm);

    // Revoke the anonymous session in DB while client retains stale cached cookie
    let ctx = test.auth.context().await.unwrap();
    let adapter = ctx.require_internal_adapter().unwrap();
    adapter.delete_session(&anon_tok).await.unwrap();

    // Sign in with real account using stale cached anonymous cookie
    let sign_in = test
        .post(
            "/sign-in/email",
            json!({ "email": test.test_user.email, "password": test.test_user.password }),
        )
        .headers(&cached_headers)
        .await;
    assert_eq!(sign_in.status(), 200);
    assert_eq!(
        link_calls.load(Ordering::SeqCst),
        0,
        "revoked anonymous session must not trigger onLinkAccount"
    );
    assert!(
        adapter.find_user_by_id(&anon_id).await.unwrap().is_some(),
        "revoked anonymous session must not authorize deleting anonymous user"
    );
}

/// Regression tests for C2b & C2c: Aborts deletion if the user is promoted (isAnonymous = false)
/// either before linking or inside `onLinkAccount`.
#[tokio::test]
async fn anonymous_aborts_deletion_when_promoted_before_or_during_on_link_account() {
    // 1. Promotion inside `onLinkAccount` aborts deletion
    let test = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(anonymous(AnonymousOptions {
            on_link_account: Some(AsyncCallback::from_async(
                |data: LinkAccountData| async move {
                    let adapter = data.ctx.context.require_internal_adapter()?;
                    let mut upd = DbRecord::new();
                    upd.insert("isAnonymous".to_owned(), DbValue::Bool(false));
                    adapter
                        .update_user(&data.anonymous_user.user.id, upd)
                        .await?;
                    Ok(())
                },
            )),
            ..Default::default()
        }))],
        ..Default::default()
    })
    .await;

    let anon = test.post("/sign-in/anonymous", json!({})).await;
    let anon_id = anon.json()["user"]["id"].as_str().unwrap().to_owned();
    let mut hdrs = HeaderMap::new();
    session_setter(&mut hdrs, &anon);

    let sign_in = test
        .post(
            "/sign-in/email",
            json!({ "email": test.test_user.email, "password": test.test_user.password }),
        )
        .headers(&hdrs)
        .await;
    assert_eq!(sign_in.status(), 200);

    let ctx = test.auth.context().await.unwrap();
    let persisted = ctx
        .require_internal_adapter()
        .unwrap()
        .find_user_by_id(&anon_id)
        .await
        .unwrap();
    assert!(
        persisted.is_some(),
        "user promoted inside onLinkAccount MUST NOT be deleted"
    );

    // 2. Concurrent promotion before `/delete-anonymous-user` aborts deletion with 403
    let anon2 = test.post("/sign-in/anonymous", json!({})).await;
    let anon2_id = anon2.json()["user"]["id"].as_str().unwrap().to_owned();
    let mut hdrs2 = HeaderMap::new();
    session_setter(&mut hdrs2, &anon2);

    let mut promote = DbRecord::new();
    promote.insert("isAnonymous".to_owned(), DbValue::Bool(false));
    ctx.require_internal_adapter()
        .unwrap()
        .update_user(&anon2_id, promote)
        .await
        .unwrap();

    let del = test
        .post("/delete-anonymous-user", json!({}))
        .headers(&hdrs2)
        .await;
    assert_eq!(del.status(), 403);
    assert!(
        ctx.require_internal_adapter()
            .unwrap()
            .find_user_by_id(&anon2_id)
            .await
            .unwrap()
            .is_some(),
        "promoted user must survive /delete-anonymous-user"
    );
}

/// Regression test for C3: Anonymous migration works through the full legacy `/sign-in/oauth2`
/// -> `/oauth2/callback/{providerId}` flow.
#[tokio::test]
async fn anonymous_links_through_legacy_oauth2_callback_flow() {
    let oidc = MockOidcServer::start("anon-legacy-client").await;
    let link_calls = Arc::new(AtomicUsize::new(0));
    let link_calls_c = link_calls.clone();

    let test = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![
                Arc::new(anonymous(AnonymousOptions {
                    on_link_account: Some(AsyncCallback::from_async(
                        move |_data: LinkAccountData| {
                            let link_calls_c = link_calls_c.clone();
                            async move {
                                link_calls_c.fetch_add(1, Ordering::SeqCst);
                                Ok(())
                            }
                        },
                    )),
                    ..Default::default()
                })),
                Arc::new(generic_oauth(GenericOAuthOptions {
                    config: vec![GenericOAuthConfig {
                        provider_id: "legacy-anon".to_owned(),
                        discovery_url: Some(oidc.discovery_url()),
                        client_id: "anon-legacy-client".to_owned(),
                        client_secret: Some("anon-legacy-secret".to_owned()),
                        pkce: Some(true),
                        ..Default::default()
                    }],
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

    let anon = test.post("/sign-in/anonymous", json!({})).await;
    assert_eq!(anon.status(), 200);
    let anon_id = anon.json()["user"]["id"].as_str().unwrap().to_owned();
    let mut hdrs = HeaderMap::new();
    session_setter(&mut hdrs, &anon);

    let start = test
        .post(
            "/sign-in/oauth2",
            json!({ "providerId": "legacy-anon", "callbackURL": "http://localhost:3000/done" }),
        )
        .headers(&hdrs)
        .await;
    assert_eq!(start.status(), 200);
    apply_response_cookies(&mut hdrs, &start);

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let prov_resp = client
        .get(start.json()["url"].as_str().unwrap())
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
    assert!(cb_loc.contains("/oauth2/callback/legacy-anon"));

    let cb = test.get(&cb_loc).headers(&hdrs).await;
    assert_eq!(cb.status(), 302);
    assert_eq!(cb.location(), "http://localhost:3000/done");
    assert_eq!(link_calls.load(Ordering::SeqCst), 1);

    let ctx = test.auth.context().await.unwrap();
    assert!(
        ctx.require_internal_adapter()
            .unwrap()
            .find_user_by_id(&anon_id)
            .await
            .unwrap()
            .is_none(),
        "anonymous user should be deleted after legacy oauth2 callback link"
    );
}
