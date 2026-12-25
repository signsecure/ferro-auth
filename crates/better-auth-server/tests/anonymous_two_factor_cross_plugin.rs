//! Wave 4A cross-crate integration tests verifying real `anonymous` + real `two_factor`
//! coordination in BOTH plugin registration orders:
//! 1. `[two_factor, anonymous]`
//! 2. `[anonymous, two_factor]`
//!
//! Covers:
//! - Deferring anonymous link & deletion during a 2FA TOTP sign-in challenge
//! - Completing TOTP verification (`trustDevice: true`) -> invoking `on_link_account`,
//!   deleting the anonymous user, and issuing a signed `trust_device` cookie
//! - Subsequent anonymous -> 2FA-enabled user sign-in carrying the `trust_device` cookie ->
//!   bypassing 2FA, rotating `trust_device` in `Set-Cookie`, immediately invoking
//!   `on_link_account`, and deleting the second anonymous user.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use better_auth_server::better_auth::{BetterAuthBuilder, BetterAuthOptions};
use better_auth_server::better_auth_adapters::SqliteAdapter;
use better_auth_server::better_auth_core::types::{
    AdvancedOptions, AsyncCallback, BaseUrlConfig, EmailAndPasswordOptions, Plugin,
    RateLimitOptions,
};
use better_auth_server::plugins::auth::totp::Totp;
use better_auth_server::plugins::auth::two_factor::TwoFactorPlugin;
use better_auth_server::plugins::web::anonymous::{AnonymousOptions, LinkAccountData, anonymous};
use reqwest::Client;
use reqwest::header::{COOKIE, HeaderMap, SET_COOKIE};
use serde_json::{Value, json};
use url::Url;

#[derive(Default, Clone)]
struct CookieJar {
    cookies: HashMap<String, String>,
}

impl CookieJar {
    fn update_from(&mut self, headers: &HeaderMap) {
        for raw in headers.get_all(SET_COOKIE) {
            let Ok(text) = raw.to_str() else {
                continue;
            };
            let mut parts = text.split(';');
            let Some(nv) = parts.next() else {
                continue;
            };
            let Some((name, val)) = nv.split_once('=') else {
                continue;
            };
            let name = name.trim().to_owned();
            let val = val.trim().to_owned();
            let expired = val.is_empty()
                || parts.any(|attr| {
                    let attr = attr.trim();
                    attr.eq_ignore_ascii_case("Max-Age=0")
                        || attr.starts_with("Max-Age=-")
                        || attr.starts_with("max-age=0")
                });
            if expired {
                self.cookies.remove(&name);
            } else {
                self.cookies.insert(name, val);
            }
        }
    }

    fn header_value(&self) -> String {
        self.cookies
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

fn extract_totp_secret_from_uri(totp_uri: &str) -> Vec<u8> {
    let parsed = Url::parse(totp_uri).expect("valid otpauth URI");
    let secret = parsed
        .query_pairs()
        .find(|(k, _)| k == "secret")
        .map(|(_, v)| v.into_owned())
        .expect("secret query param in totpURI");
    Totp::decode(&secret).expect("decode base32 TOTP secret")
}

async fn post_json(
    client: &Client,
    jar: &mut CookieJar,
    url: &str,
    body: Value,
) -> (reqwest::StatusCode, HeaderMap, Value) {
    let origin = Url::parse(url)
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_default();
    let mut req = client.post(url).header("origin", origin).json(&body);
    let cookie = jar.header_value();
    if !cookie.is_empty() {
        req = req.header(COOKIE, cookie);
    }
    let resp = req.send().await.expect("POST request");
    let status = resp.status();
    let headers = resp.headers().clone();
    jar.update_from(&headers);
    let text = resp.text().await.expect("read body");
    let json = serde_json::from_str(&text).unwrap_or_else(|_| json!({ "_raw": text }));
    (status, headers, json)
}

async fn run_anonymous_two_factor_scenario(two_factor_first: bool) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let linked_pairs: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let linked_pairs_cb = linked_pairs.clone();

    let tf_plugin: Arc<dyn Plugin> = Arc::new(TwoFactorPlugin {
        issuer: Some("Wave4ATest".to_owned()),
        ..Default::default()
    });
    let anon_plugin: Arc<dyn Plugin> = Arc::new(anonymous(AnonymousOptions {
        on_link_account: Some(AsyncCallback::from_async(move |data: LinkAccountData| {
            let linked = linked_pairs_cb.clone();
            async move {
                linked
                    .lock()
                    .unwrap()
                    .push((data.anonymous_user.user.id, data.new_user.user.id));
                Ok(())
            }
        })),
        ..Default::default()
    }));

    let plugins = if two_factor_first {
        vec![tf_plugin, anon_plugin]
    } else {
        vec![anon_plugin, tf_plugin]
    };

    let options = BetterAuthOptions {
        base_url: Some(BaseUrlConfig::Static(base_url.clone())),
        base_path: Some("/api/auth".to_owned()),
        secret: Some("wave4a-anonymous-two-factor-secret-32-bytes".to_owned()),
        email_and_password: EmailAndPasswordOptions {
            enabled: Some(true),
            ..Default::default()
        },
        rate_limit: RateLimitOptions {
            enabled: Some(false),
            ..Default::default()
        },
        advanced: AdvancedOptions {
            use_secure_cookies: Some(false),
            ..Default::default()
        },
        plugins,
        ..Default::default()
    };

    let db = SqliteAdapter::in_memory().unwrap();
    Box::pin(db.migrate(&options)).await.unwrap();
    let auth = BetterAuthBuilder::new(options).sqlite(db).build();
    let ctx = Box::pin(auth.context()).await.unwrap();

    let router = better_auth_server::better_auth::integrations::axum::better_auth_router(auth);
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();

    // -------------------------------------------------------------------------
    // Step 1: Real user signs up and enrolls TOTP 2FA
    // -------------------------------------------------------------------------
    let mut owner_jar = CookieJar::default();
    let (status, _, signup) = post_json(
        &client,
        &mut owner_jar,
        &format!("{base_url}/api/auth/sign-up/email"),
        json!({
            "email": "mfa-owner@example.com",
            "password": "StrongPassword123!",
            "name": "MFA Owner"
        }),
    )
    .await;
    assert_eq!(status, 200, "owner signup failed: {signup}");
    let owner_id = signup["user"]["id"].as_str().unwrap().to_owned();

    let (status, _, enable_res) = post_json(
        &client,
        &mut owner_jar,
        &format!("{base_url}/api/auth/two-factor/enable"),
        json!({ "password": "StrongPassword123!" }),
    )
    .await;
    assert_eq!(status, 200, "2FA enable failed: {enable_res}");
    let totp_uri = enable_res["totpURI"].as_str().expect("totpURI");
    let totp_secret = extract_totp_secret_from_uri(totp_uri);

    // Use the previous 30s time-step (accepted by default window=1) for initial activation so
    // Step 3 can verify the current time-step without triggering TOTP replay protection.
    let now_secs = chrono::Utc::now().timestamp() as u64;
    let initial_code = Totp::default()
        .generate(&totp_secret, now_secs.saturating_sub(30))
        .unwrap();

    let (status, _, verify_enable) = post_json(
        &client,
        &mut owner_jar,
        &format!("{base_url}/api/auth/two-factor/verify-totp"),
        json!({ "code": initial_code, "trustDevice": false }),
    )
    .await;
    assert_eq!(
        status, 200,
        "2FA activation verify-totp failed: {verify_enable}"
    );

    // -------------------------------------------------------------------------
    // Step 2: Browser signs in anonymously (anon1), then signs into MFA owner
    //         on an untrusted device -> link must be DEFERRED until TOTP passes
    // -------------------------------------------------------------------------
    let mut browser_jar = CookieJar::default();
    let (status, _, anon1) = post_json(
        &client,
        &mut browser_jar,
        &format!("{base_url}/api/auth/sign-in/anonymous"),
        json!({}),
    )
    .await;
    assert_eq!(status, 200, "anon1 sign-in failed: {anon1}");
    let anon1_id = anon1["user"]["id"].as_str().unwrap().to_owned();

    let (status, _, challenge) = post_json(
        &client,
        &mut browser_jar,
        &format!("{base_url}/api/auth/sign-in/email"),
        json!({
            "email": "mfa-owner@example.com",
            "password": "StrongPassword123!"
        }),
    )
    .await;
    assert_eq!(status, 200, "2FA sign-in challenge failed: {challenge}");
    assert_eq!(
        challenge["twoFactorRedirect"], true,
        "expected twoFactorRedirect=true (two_factor_first={two_factor_first}): {challenge}"
    );

    // Crucial Wave 4A invariant: during 2FA challenge, anon1 MUST NOT be linked or deleted yet!
    assert!(
        linked_pairs.lock().unwrap().is_empty(),
        "on_link_account must not fire before 2FA completes (two_factor_first={two_factor_first})"
    );
    let internal = ctx.require_internal_adapter().unwrap();
    assert!(
        internal.find_user_by_id(&anon1_id).await.unwrap().is_some(),
        "anonymous user must still exist while 2FA challenge is pending (two_factor_first={two_factor_first})"
    );

    // -------------------------------------------------------------------------
    // Step 3: Complete TOTP with trustDevice=true -> links anon1 -> owner,
    //         deletes anon1, and sets trust_device cookie
    // -------------------------------------------------------------------------
    let code_step3 = Totp::default()
        .generate(&totp_secret, chrono::Utc::now().timestamp() as u64)
        .unwrap();
    let (status, headers, verified) = post_json(
        &client,
        &mut browser_jar,
        &format!("{base_url}/api/auth/two-factor/verify-totp"),
        json!({ "code": code_step3, "trustDevice": true }),
    )
    .await;
    assert_eq!(status, 200, "TOTP completion failed: {verified}");
    assert_eq!(verified["user"]["id"], owner_id);

    let trust_cookie_1 = browser_jar
        .cookies
        .get("better-auth.trust_device")
        .cloned()
        .expect("trust_device cookie must be set after verify-totp(trustDevice=true)");
    assert!(
        headers
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|s| s.contains("better-auth.trust_device=")),
        "Set-Cookie should include better-auth.trust_device"
    );

    // Verify anon1 was linked and deleted after TOTP completion
    assert_eq!(
        linked_pairs.lock().unwrap().as_slice(),
        &[(anon1_id.clone(), owner_id.clone())],
        "on_link_account should have fired once for anon1 -> owner (two_factor_first={two_factor_first})"
    );
    assert!(
        internal.find_user_by_id(&anon1_id).await.unwrap().is_none(),
        "anon1 should be deleted after TOTP link completion (two_factor_first={two_factor_first})"
    );

    // -------------------------------------------------------------------------
    // Step 4: Trusted device rotation!
    //         Clear session cookie while keeping trust_device cookie, create a
    //         new anonymous session (anon2), then sign into MFA owner.
    //         Must bypass 2FA, rotate trust_device cookie, immediately link
    //         anon2 -> owner, and delete anon2 in BOTH plugin orders!
    // -------------------------------------------------------------------------
    let mut trusted_jar = CookieJar::default();
    trusted_jar.cookies.insert(
        "better-auth.trust_device".to_owned(),
        trust_cookie_1.clone(),
    );

    let (status, _, anon2) = post_json(
        &client,
        &mut trusted_jar,
        &format!("{base_url}/api/auth/sign-in/anonymous"),
        json!({}),
    )
    .await;
    assert_eq!(status, 200, "anon2 sign-in failed: {anon2}");
    let anon2_id = anon2["user"]["id"].as_str().unwrap().to_owned();

    let (status, headers, trusted_signin) = post_json(
        &client,
        &mut trusted_jar,
        &format!("{base_url}/api/auth/sign-in/email"),
        json!({
            "email": "mfa-owner@example.com",
            "password": "StrongPassword123!"
        }),
    )
    .await;
    assert_eq!(
        status, 200,
        "trusted-device sign-in failed: {trusted_signin}"
    );
    assert_ne!(
        trusted_signin["twoFactorRedirect"], true,
        "trusted device must bypass 2FA challenge (two_factor_first={two_factor_first}): {trusted_signin}"
    );
    assert_eq!(trusted_signin["user"]["id"], owner_id);

    // Verify trust_device cookie was rotated
    let trust_cookie_2 = trusted_jar
        .cookies
        .get("better-auth.trust_device")
        .cloned()
        .expect("rotated trust_device cookie must be present");
    assert_ne!(
        trust_cookie_2, trust_cookie_1,
        "trust_device cookie must rotate on trusted-device sign-in (two_factor_first={two_factor_first})"
    );
    assert!(
        headers
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|s| s.contains("better-auth.trust_device=")),
        "Set-Cookie should emit rotated better-auth.trust_device"
    );

    // Verify anon2 was linked immediately and deleted
    assert_eq!(
        linked_pairs.lock().unwrap().as_slice(),
        &[
            (anon1_id, owner_id.clone()),
            (anon2_id.clone(), owner_id.clone()),
        ],
        "on_link_account should fire immediately on trusted-device sign-in (two_factor_first={two_factor_first})"
    );
    assert!(
        internal.find_user_by_id(&anon2_id).await.unwrap().is_none(),
        "anon2 should be deleted after trusted-device link (two_factor_first={two_factor_first})"
    );

    server_handle.abort();
}

#[tokio::test]
async fn anonymous_and_two_factor_order_two_factor_first() {
    Box::pin(run_anonymous_two_factor_scenario(true)).await;
}

#[tokio::test]
async fn anonymous_and_two_factor_order_anonymous_first() {
    Box::pin(run_anonymous_two_factor_scenario(false)).await;
}
