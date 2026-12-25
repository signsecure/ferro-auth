//! Ported from `.upstream/better-auth/packages/api-key/src/session-routes.test.ts`.

use std::sync::{Arc, Mutex};

use better_auth::api::ApiInput;
use better_auth::test_utils::{TestInstance, get_test_instance};
use better_auth_api_key::{ApiKeyConfigurationOptions, api_key};
use better_auth_core::types::{AsyncCallback, BetterAuthOptions};
use better_auth_plugins_auth::totp::Totp;
use better_auth_plugins_auth::{Delivery, EmailOtpPlugin, PhoneNumberPlugin, TwoFactorPlugin};
use better_auth_plugins_org::organization::{OrganizationOptions, organization};
use chrono::Utc;
use http::header::SET_COOKIE;
use http::{HeaderMap, HeaderValue};
use serde_json::json;
use url::Url;

struct Setup {
    instance: TestInstance,
    headers: HeaderMap,
    user_id: String,
    user_email: String,
    api_key_headers: HeaderMap,
    otp: Arc<Mutex<String>>,
    email_code: Arc<Mutex<String>>,
}

async fn setup() -> Setup {
    let otp = Arc::new(Mutex::new(String::new()));
    let email_code = Arc::new(Mutex::new(String::new()));

    let otp_clone = otp.clone();
    let email_clone = email_code.clone();

    let mut options = BetterAuthOptions::default();
    options.session.cookie_cache.enabled = Some(true);
    options.plugins.push(api_key(ApiKeyConfigurationOptions {
        enable_session_for_api_keys: Some(true),
        ..Default::default()
    }));
    options
        .plugins
        .push(organization(OrganizationOptions::default()));
    options.plugins.push(Arc::new(TwoFactorPlugin::default()));
    options.plugins.push(Arc::new(PhoneNumberPlugin {
        send_otp: Some(AsyncCallback::from_async(move |delivery: Delivery| {
            let otp_clone = otp_clone.clone();
            async move {
                *otp_clone.lock().unwrap() = delivery.code;
                Ok(())
            }
        })),
        ..Default::default()
    }));
    options
        .plugins
        .push(Arc::new(EmailOtpPlugin::new(AsyncCallback::from_async(
            move |delivery: Delivery| {
                let email_clone = email_clone.clone();
                async move {
                    *email_clone.lock().unwrap() = delivery.code;
                    Ok(())
                }
            },
        ))));

    let instance = get_test_instance(options).await;
    let signed_in = instance.sign_in_with_test_user().await;
    let user_id = signed_in.user_id().to_owned();
    let user_email = signed_in.user()["email"].as_str().unwrap().to_owned();

    let created = instance
        .call(
            "createApiKey",
            ApiInput::new()
                .body(json!({ "name": "automation" }))
                .headers(signed_in.headers.clone()),
        )
        .await
        .expect("createApiKey succeeds")
        .into_json();

    let mut api_key_headers = HeaderMap::new();
    api_key_headers.insert(
        "x-api-key",
        HeaderValue::from_str(created["key"].as_str().unwrap()).unwrap(),
    );

    Setup {
        instance,
        headers: signed_in.headers,
        user_id,
        user_email,
        api_key_headers,
        otp,
        email_code,
    }
}

fn totp_code_from_uri(uri: &str) -> String {
    let parsed = Url::parse(uri).expect("valid totpURI");
    let secret = parsed
        .query_pairs()
        .find(|(k, _)| k == "secret")
        .map(|(_, v)| v.into_owned())
        .expect("secret query param");
    let raw = Totp::decode(&secret).expect("valid base32 secret");
    Totp::default()
        .generate(&raw, Utc::now().timestamp() as u64)
        .expect("totp generation")
}

#[tokio::test]
async fn invites_an_organization_member() {
    let s = setup().await;
    let org = s
        .instance
        .call(
            "createOrganization",
            ApiInput::new()
                .body(json!({ "name": "Acme", "slug": "acme-api-key" }))
                .headers(s.headers),
        )
        .await
        .expect("createOrganization")
        .into_json();

    let invitation = s
        .instance
        .call(
            "createInvitation",
            ApiInput::new()
                .body(json!({
                    "organizationId": org["id"],
                    "email": "invitee@example.com",
                    "role": "member",
                }))
                .headers(s.api_key_headers),
        )
        .await
        .expect("createInvitation with api key")
        .into_json();

    assert_eq!(invitation["email"], "invitee@example.com");
}

#[tokio::test]
async fn starts_totp_enrollment() {
    let s = setup().await;
    let enrollment = s
        .instance
        .call(
            "enableTwoFactor",
            ApiInput::new()
                .body(json!({ "password": s.instance.test_user.password }))
                .headers(s.api_key_headers),
        )
        .await
        .expect("enableTwoFactor")
        .into_json();

    assert!(enrollment["totpURI"].is_string());
}

#[tokio::test]
async fn finishes_totp_enrollment() {
    let s = setup().await;
    let enrollment = s
        .instance
        .call(
            "enableTwoFactor",
            ApiInput::new()
                .body(json!({ "password": s.instance.test_user.password }))
                .headers(s.api_key_headers.clone()),
        )
        .await
        .expect("enableTwoFactor")
        .into_json();

    let code = totp_code_from_uri(enrollment["totpURI"].as_str().unwrap());
    let verified = s
        .instance
        .call(
            "verifyTOTP",
            ApiInput::new()
                .body(json!({ "code": code }))
                .headers(s.api_key_headers),
        )
        .await
        .expect("verifyTOTP")
        .into_json();

    assert_eq!(verified["user"]["id"], s.user_id);

    let ctx = s.instance.auth.context().await.unwrap();
    let stored = ctx
        .require_internal_adapter()
        .unwrap()
        .find_user_by_id(&s.user_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.additional_fields.get("twoFactorEnabled"),
        Some(&serde_json::Value::Bool(true))
    );
}

#[tokio::test]
async fn keeps_the_key_session_when_totp_enrollment_finishes() {
    let s = setup().await;
    let enrollment = s
        .instance
        .call(
            "enableTwoFactor",
            ApiInput::new()
                .body(json!({ "password": s.instance.test_user.password }))
                .headers(s.api_key_headers.clone()),
        )
        .await
        .expect("enableTwoFactor")
        .into_json();

    let ctx = s.instance.auth.context().await.unwrap();
    let adapter = ctx.require_internal_adapter().unwrap();
    let before: Vec<String> = adapter
        .list_sessions(&s.user_id, false)
        .await
        .unwrap()
        .into_iter()
        .map(|sess| sess.token)
        .collect();

    let code = totp_code_from_uri(enrollment["totpURI"].as_str().unwrap());
    let output = s
        .instance
        .call(
            "verifyTOTP",
            ApiInput::new()
                .body(json!({ "code": code }))
                .headers(s.api_key_headers),
        )
        .await
        .expect("verifyTOTP");

    assert_eq!(output.headers.get_all(SET_COOKIE).iter().count(), 0);

    let after: Vec<String> = adapter
        .list_sessions(&s.user_id, false)
        .await
        .unwrap()
        .into_iter()
        .map(|sess| sess.token)
        .collect();
    assert_eq!(after, before);

    let stored = adapter.find_user_by_id(&s.user_id).await.unwrap().unwrap();
    assert_eq!(
        stored.additional_fields.get("twoFactorEnabled"),
        Some(&serde_json::Value::Bool(true))
    );
}

#[tokio::test]
async fn does_not_write_session_cookies_when_updating_the_user() {
    let s = setup().await;
    let output = s
        .instance
        .call(
            "updateUser",
            ApiInput::new()
                .body(json!({ "name": "Renamed with a key" }))
                .headers(s.api_key_headers),
        )
        .await
        .expect("updateUser");

    assert_eq!(output.headers.get_all(SET_COOKIE).iter().count(), 0);

    let ctx = s.instance.auth.context().await.unwrap();
    let stored = ctx
        .require_internal_adapter()
        .unwrap()
        .find_user_by_id(&s.user_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.name, "Renamed with a key");
}

#[tokio::test]
async fn does_not_write_the_cookie_cache_when_verifying_the_email() {
    let s = setup().await;
    s.instance
        .call(
            "sendVerificationOTP",
            ApiInput::new().body(json!({
                "email": s.user_email,
                "type": "email-verification",
            })),
        )
        .await
        .expect("sendVerificationOTP");

    let code = s.email_code.lock().unwrap().clone();
    let output = s
        .instance
        .call(
            "verifyEmailOTP",
            ApiInput::new()
                .body(json!({
                    "email": s.user_email,
                    "otp": code,
                }))
                .headers(s.api_key_headers),
        )
        .await
        .expect("verifyEmailOTP");

    assert_eq!(output.headers.get_all(SET_COOKIE).iter().count(), 0);

    let ctx = s.instance.auth.context().await.unwrap();
    let stored = ctx
        .require_internal_adapter()
        .unwrap()
        .find_user_by_id(&s.user_id)
        .await
        .unwrap()
        .unwrap();
    assert!(stored.email_verified);
}

#[tokio::test]
async fn generates_backup_codes_once_totp_enrollment_is_finished() {
    let s = setup().await;
    let enrollment = s
        .instance
        .call(
            "enableTwoFactor",
            ApiInput::new()
                .body(json!({ "password": s.instance.test_user.password }))
                .headers(s.api_key_headers.clone()),
        )
        .await
        .expect("enableTwoFactor")
        .into_json();

    let code = totp_code_from_uri(enrollment["totpURI"].as_str().unwrap());
    s.instance
        .call(
            "verifyTOTP",
            ApiInput::new()
                .body(json!({ "code": code }))
                .headers(s.api_key_headers.clone()),
        )
        .await
        .expect("verifyTOTP");

    let result = s
        .instance
        .call(
            "generateBackupCodes",
            ApiInput::new()
                .body(json!({ "password": s.instance.test_user.password }))
                .headers(s.api_key_headers),
        )
        .await
        .expect("generateBackupCodes")
        .into_json();

    assert_eq!(result["status"], true);
    assert!(!result["backupCodes"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn replaces_the_phone_number() {
    let s = setup().await;
    let number = "+15555550123";
    s.instance
        .call(
            "sendPhoneNumberOTP",
            ApiInput::new().body(json!({ "phoneNumber": number })),
        )
        .await
        .expect("sendPhoneNumberOTP");

    let code = s.otp.lock().unwrap().clone();
    s.instance
        .call(
            "verifyPhoneNumber",
            ApiInput::new()
                .body(json!({
                    "phoneNumber": number,
                    "code": code,
                    "updatePhoneNumber": true,
                }))
                .headers(s.api_key_headers),
        )
        .await
        .expect("verifyPhoneNumber");

    let ctx = s.instance.auth.context().await.unwrap();
    let stored = ctx
        .require_internal_adapter()
        .unwrap()
        .find_user_by_id(&s.user_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.additional_fields.get("phoneNumber"),
        Some(&serde_json::Value::String(number.to_owned()))
    );
}
