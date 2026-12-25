//! Integration tests for `oauth_popup` plugin (server + client helpers).
//!
//! Ported from `packages/better-auth/src/plugins/oauth-popup/oauth-popup.test.ts`
//! and `packages/better-auth/src/plugins/oauth-popup/oauth-popup.client.test.ts`.

mod common;

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use better_auth::test_utils::get_test_instance;
use better_auth_core::db::adapter::FindManyArgs;
use better_auth_core::types::{BetterAuthOptions, CookieCacheOptions, SessionOptions};
use better_auth_plugins_web::generic_oauth::{
    GenericOAuthConfig, GenericOAuthOptions, generic_oauth,
};
use better_auth_plugins_web::oauth_popup::{
    OAUTH_POPUP_COMPLETE_SCRIPT, OAUTH_POPUP_DATA_ELEMENT_ID, OAUTH_POPUP_MESSAGE_TYPE,
    OAUTH_POPUP_SCRIPT_CSP_HASH, OAuthPopupError, PopupBearerHelper, PopupGateOutcome,
    build_popup_start_url, evaluate_popup_message, oauth_popup,
};
use http::HeaderMap;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use common::{MockOidcServer, apply_response_cookies};

#[test]
fn oauth_popup_pins_script_sha256_in_csp_hash() {
    let digest = Sha256::digest(OAUTH_POPUP_COMPLETE_SCRIPT.as_bytes());
    let expected = format!("sha256-{}", STANDARD.encode(digest));
    assert_eq!(OAUTH_POPUP_SCRIPT_CSP_HASH, expected);
}

#[tokio::test]
async fn oauth_popup_server_flow_and_security_guards() {
    let oidc = MockOidcServer::start("popup-client").await;
    let popup_origin = "http://localhost:3000";

    let test = get_test_instance(BetterAuthOptions {
        base_url: Some(popup_origin.into()),
        session: SessionOptions {
            cookie_cache: CookieCacheOptions {
                enabled: Some(true),
                ..Default::default()
            },
            ..Default::default()
        },
        plugins: vec![
            Arc::new(generic_oauth(GenericOAuthOptions {
                config: vec![GenericOAuthConfig {
                    provider_id: "test".to_owned(),
                    discovery_url: Some(oidc.discovery_url()),
                    client_id: "popup-client".to_owned(),
                    client_secret: Some("popup-secret".to_owned()),
                    pkce: Some(true),
                    ..Default::default()
                }],
            })),
            Arc::new(oauth_popup()),
        ],
        ..Default::default()
    })
    .await;

    let http_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. Full popup flow: start sets marker cookie, callback returns no-store HTML with all Set-Cookies + bearer handoff
    let start_url = build_popup_start_url(
        "http://localhost:3000/api/auth",
        "test",
        popup_origin,
        "n1",
        Some("http://localhost:3000/dashboard"),
        None,
        None,
        None,
        false,
        None,
    )
    .unwrap();
    let start_res = test.get(start_url.as_str()).await;
    assert_eq!(start_res.status(), 302);
    assert!(start_res.set_cookie().contains("better-auth.oauth_popup"));
    let mut cookies = HeaderMap::new();
    apply_response_cookies(&mut cookies, &start_res);

    let provider_resp = http_client.get(start_res.location()).send().await.unwrap();
    let cb_loc = provider_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let cb_res = test.get(&cb_loc).headers(&cookies).await;
    assert_eq!(cb_res.status(), 200);
    assert!(cb_res.header("content-type").unwrap().contains("text/html"));
    assert!(cb_res.header("cache-control").unwrap().contains("no-store"));
    let html = cb_res.text();
    assert!(html.contains(OAUTH_POPUP_DATA_ELEMENT_ID));
    assert!(html.contains("postMessage"));

    // Every callback cookie survives (both session_token and session_data!)
    let set_cookie = cb_res.set_cookie();
    assert!(set_cookie.contains("better-auth.session_token"));
    assert!(set_cookie.contains("better-auth.session_data"));

    // Token authenticates via bearer plugin
    let session_tok = cb_res
        .cookies()
        .get("better-auth.session_token")
        .map(|c| c.value.clone())
        .expect("session token cookie present");
    let sess = test.get("/get-session").bearer(&session_tok).await;
    assert_eq!(sess.status(), 200);
    assert_eq!(sess.json()["user"]["email"], "oidc-user@example.com");

    // 2. Non-popup flow still redirects 302
    let normal_start = test
        .post(
            "/sign-in/social",
            json!({
                "provider": "test",
                "callbackURL": "http://localhost:3000/dashboard",
                "disableRedirect": true
            }),
        )
        .await;
    let mut normal_cookies = HeaderMap::new();
    apply_response_cookies(&mut normal_cookies, &normal_start);
    let normal_auth_url = normal_start.json()["url"].as_str().unwrap().to_owned();
    let normal_prov = http_client.get(&normal_auth_url).send().await.unwrap();
    let normal_cb_loc = normal_prov
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let normal_cb = test.get(&normal_cb_loc).headers(&normal_cookies).await;
    assert_eq!(normal_cb.status(), 302);
    assert_eq!(normal_cb.location(), "http://localhost:3000/dashboard");

    // 3. Relays OAuth error to opener HTML instead of redirecting
    let err_start = test.get(start_url.as_str()).await;
    let mut err_cookies = HeaderMap::new();
    apply_response_cookies(&mut err_cookies, &err_start);
    let state = Url::parse(err_start.location())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    let err_cb = test
        .get("/callback/test")
        .query("state", &state)
        .query("error", "access_denied")
        .headers(&err_cookies)
        .await;
    assert_eq!(err_cb.status(), 200);
    let err_html = err_cb.text();
    assert!(err_html.contains(OAUTH_POPUP_DATA_ELEMENT_ID));
    assert!(err_html.contains("access_denied"));

    // 4. Relays start-stage error (unknown provider)
    let unknown = test
        .get("/oauth-popup/start")
        .query("provider", "nope")
        .query("popupOrigin", popup_origin)
        .query("popupNonce", "n1")
        .await;
    assert_eq!(unknown.status(), 200);
    assert!(unknown.text().contains("provider_not_found"));

    // 5. Strips internal state keys (`link`) from additionalData while preserving custom keys
    let add_url = build_popup_start_url(
        "http://localhost:3000/api/auth",
        "test",
        popup_origin,
        "n1",
        Some("http://localhost:3000/dashboard"),
        None,
        None,
        None,
        false,
        Some(&json!({
            "link": { "email": "popup@test.com", "userId": "some-user-id" },
            "tenant": "acme"
        })),
    )
    .unwrap();
    let add_start = test.get(add_url.as_str()).await;
    assert_eq!(add_start.status(), 302);
    let db = test.db().await;
    let verifications = db
        .find_many(FindManyArgs {
            model: "verification".to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
    let stored_state = verifications
        .iter()
        .filter_map(|row| row.get("value").and_then(|v| v.as_str()))
        .filter_map(|s| serde_json::from_str::<Value>(s).ok())
        .find(|v| v.get("tenant").and_then(Value::as_str) == Some("acme"))
        .expect("stored state with tenant=acme");
    assert!(stored_state.get("link").is_none());

    // 6. Untrusted callbackURL returns completion HTML with invalid_callback_url
    let bad_cb = test
        .get("/oauth-popup/start")
        .query("provider", "test")
        .query("popupOrigin", popup_origin)
        .query("popupNonce", "n1")
        .query("callbackURL", "https://evil.example.com")
        .await;
    assert_eq!(bad_cb.status(), 200);
    assert!(bad_cb.text().contains("invalid_callback_url"));

    // 7. Untrusted popupOrigin returns 403
    let bad_origin = test
        .get("/oauth-popup/start")
        .query("provider", "test")
        .query("popupOrigin", "https://evil.example.com")
        .query("popupNonce", "n1")
        .await;
    assert_eq!(bad_origin.status(), 403);
}

#[test]
fn oauth_popup_client_completion_gate_and_bearer_helper() {
    let auth_origin = "https://auth.example.com";
    let nonce = "nonce-123";

    // Spoofed origin -> ignored
    assert_eq!(
        evaluate_popup_message(
            "https://evil.example.com",
            auth_origin,
            nonce,
            &json!({ "type": OAUTH_POPUP_MESSAGE_TYPE, "nonce": nonce, "token": "evil" })
        ),
        PopupGateOutcome::Ignored
    );

    // Wrong nonce -> ignored
    assert_eq!(
        evaluate_popup_message(
            auth_origin,
            auth_origin,
            nonce,
            &json!({ "type": OAUTH_POPUP_MESSAGE_TYPE, "nonce": "wrong", "token": "bad" })
        ),
        PopupGateOutcome::Ignored
    );

    // Wrong message type -> ignored
    assert_eq!(
        evaluate_popup_message(
            auth_origin,
            auth_origin,
            nonce,
            &json!({ "type": "not-ours", "nonce": nonce, "token": "spoofed" })
        ),
        PopupGateOutcome::Ignored
    );

    // Genuine message -> accepted
    assert_eq!(
        evaluate_popup_message(
            auth_origin,
            auth_origin,
            nonce,
            &json!({ "type": OAUTH_POPUP_MESSAGE_TYPE, "nonce": nonce, "token": "real" })
        ),
        PopupGateOutcome::Success {
            token: "real".to_owned()
        }
    );

    // Completion error relayed
    assert_eq!(
        evaluate_popup_message(
            auth_origin,
            auth_origin,
            nonce,
            &json!({
                "type": OAUTH_POPUP_MESSAGE_TYPE,
                "nonce": nonce,
                "error": { "code": "access_denied", "description": "denied" }
            })
        ),
        PopupGateOutcome::Error(OAuthPopupError {
            code: "access_denied".to_owned(),
            description: Some("denied".to_owned()),
        })
    );

    // PopupBearerHelper: attaches token only when embedded and clears on sign-out
    let mut helper = PopupBearerHelper {
        stored_token: Some("tok".to_owned()),
        embedded: false,
    };
    let mut top_headers = HeaderMap::new();
    helper.on_request(&mut top_headers);
    assert!(!top_headers.contains_key("authorization"));

    helper.embedded = true;
    let mut embedded_headers = HeaderMap::new();
    helper.on_request(&mut embedded_headers);
    assert_eq!(
        embedded_headers
            .get("authorization")
            .and_then(|v| v.to_str().ok()),
        Some("Bearer tok")
    );

    helper.on_success("https://auth.example.com/api/auth/sign-out");
    assert!(helper.stored_token.is_none());
}

fn extract_popup_data_json(html: &str) -> Value {
    let marker = format!("<script type=\"application/json\" id=\"{OAUTH_POPUP_DATA_ELEMENT_ID}\">");
    let start = html.find(&marker).expect("popup data script start") + marker.len();
    let end = html[start..]
        .find("</script>")
        .expect("popup data script end")
        + start;
    serde_json::from_str(&html[start..end]).expect("valid popup JSON payload")
}

/// Regression tests for I1: Popup marker is bound to specific OAuth transaction (`state` & `provider`)
/// and consumed once, verifying embedded JSON payload, unrelated callbacks, simultaneous popups,
/// and stale/replayed markers.
#[tokio::test]
async fn oauth_popup_transaction_binding_simultaneous_flows_unrelated_callbacks_and_single_use() {
    let oidc = MockOidcServer::start("popup-i1-client").await;
    let popup_origin = "http://localhost:3000";

    let test = get_test_instance(BetterAuthOptions {
        base_url: Some(popup_origin.into()),
        plugins: vec![
            Arc::new(generic_oauth(GenericOAuthOptions {
                config: vec![
                    GenericOAuthConfig {
                        provider_id: "prov-a".to_owned(),
                        discovery_url: Some(oidc.discovery_url()),
                        client_id: "popup-i1-client".to_owned(),
                        client_secret: Some("popup-i1-secret".to_owned()),
                        pkce: Some(true),
                        ..Default::default()
                    },
                    GenericOAuthConfig {
                        provider_id: "prov-b".to_owned(),
                        discovery_url: Some(oidc.discovery_url()),
                        client_id: "popup-i1-client".to_owned(),
                        client_secret: Some("popup-i1-secret".to_owned()),
                        pkce: Some(true),
                        ..Default::default()
                    },
                ],
            })),
            Arc::new(oauth_popup()),
        ],
        ..Default::default()
    })
    .await;

    let http_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. Start simultaneous popup flows A (nonce-A) and B (nonce-B) in the SAME browser cookie jar
    let mut browser_cookies = HeaderMap::new();

    let start_a_url = build_popup_start_url(
        "http://localhost:3000/api/auth",
        "prov-a",
        popup_origin,
        "nonce-A",
        Some("http://localhost:3000/after-a"),
        None,
        None,
        None,
        false,
        None,
    )
    .unwrap();
    let start_a = test
        .get(start_a_url.as_str())
        .headers(&browser_cookies)
        .await;
    assert_eq!(start_a.status(), 302);
    apply_response_cookies(&mut browser_cookies, &start_a);

    let start_b_url = build_popup_start_url(
        "http://localhost:3000/api/auth",
        "prov-b",
        popup_origin,
        "nonce-B",
        Some("http://localhost:3000/after-b"),
        None,
        None,
        None,
        false,
        None,
    )
    .unwrap();
    let start_b = test
        .get(start_b_url.as_str())
        .headers(&browser_cookies)
        .await;
    assert_eq!(start_b.status(), 302);
    apply_response_cookies(&mut browser_cookies, &start_b);

    // 2. An unrelated normal (non-popup) sign-in in the same browser MUST stay a 302 redirect
    //    and MUST NOT consume or hijack the in-flight popup markers!
    let normal_start = test
        .post(
            "/sign-in/social",
            json!({
                "provider": "prov-a",
                "callbackURL": "http://localhost:3000/normal-tab",
                "disableRedirect": true
            }),
        )
        .headers(&browser_cookies)
        .await;
    let mut normal_hdrs = browser_cookies.clone();
    apply_response_cookies(&mut normal_hdrs, &normal_start);
    let normal_prov = http_client
        .get(normal_start.json()["url"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    let normal_cb_loc = normal_prov
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let normal_cb = test.get(&normal_cb_loc).headers(&normal_hdrs).await;
    assert_eq!(
        normal_cb.status(),
        302,
        "unrelated non-popup callback must stay a 302 redirect"
    );
    assert_eq!(normal_cb.location(), "http://localhost:3000/normal-tab");

    // 3. Complete simultaneous popup B first, then popup A -> each gets its EXACT nonce & redirectTo!
    let prov_b_resp = http_client.get(start_b.location()).send().await.unwrap();
    let cb_b_loc = prov_b_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let cb_b = test.get(&cb_b_loc).headers(&browser_cookies).await;
    assert_eq!(cb_b.status(), 200);
    let data_b = extract_popup_data_json(&cb_b.text());
    assert_eq!(data_b["type"], OAUTH_POPUP_MESSAGE_TYPE);
    assert_eq!(data_b["targetOrigin"], popup_origin);
    assert_eq!(data_b["nonce"], "nonce-B");
    assert_eq!(data_b["redirectTo"], "http://localhost:3000/after-b");
    assert!(data_b["token"].as_str().is_some_and(|t| !t.is_empty()));

    // Snapshot pre-consumption cookies for stale-marker test below.
    // For flow A, combine `cb_b`'s updated `oauth_popup` marker cookie (which now contains
    // ONLY flow A's binding) with flow A's `better-auth.state` cookie (since Better Auth uses
    // a single `better-auth.state` cookie name that `cb_b` cleared when flow B finished).
    let stale_cookies = browser_cookies.clone();
    let mut flow_a_headers = HeaderMap::new();
    apply_response_cookies(&mut flow_a_headers, &cb_b);
    let mut flow_a_headers = common::strip_session_cookie(&flow_a_headers, "better-auth.state");
    if let Some(st) = start_a.cookies().get("better-auth.state") {
        let existing = flow_a_headers
            .get(http::header::COOKIE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let merged = if existing.is_empty() {
            format!("better-auth.state={}", st.value)
        } else {
            format!("{existing}; better-auth.state={}", st.value)
        };
        flow_a_headers.insert(
            http::header::COOKIE,
            merged.parse().expect("valid cookie header"),
        );
    }

    let prov_a_resp = http_client.get(start_a.location()).send().await.unwrap();
    let cb_a_loc = prov_a_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let cb_a = test.get(&cb_a_loc).headers(&flow_a_headers).await;
    assert_eq!(cb_a.status(), 200);
    let data_a = extract_popup_data_json(&cb_a.text());
    assert_eq!(data_a["nonce"], "nonce-A");
    assert_eq!(data_a["redirectTo"], "http://localhost:3000/after-a");
    assert!(data_a["token"].as_str().is_some_and(|t| !t.is_empty()));

    // 4. Stale/replayed marker cookie for already-consumed state B cannot re-trigger popup HTML
    let state_b = Url::parse(&cb_b_loc)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    let replay = test
        .get("/callback/prov-b")
        .query("state", &state_b)
        .query("error", "access_denied")
        .headers(&stale_cookies)
        .await;
    assert_eq!(
        replay.status(),
        302,
        "stale/already-consumed popup marker must not render popup completion HTML"
    );
}
