//! Faithful port of `packages/better-auth/src/client/client-ssr.test.ts`.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Json;
use axum::Router;
use axum::http::header::SET_COOKIE;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use better_auth_client::{
    BroadcastChannel, ClientEnvironment, ClientOptions, DefaultBroadcastChannel,
    DefaultFocusManager, DefaultOnlineManager, FetchOptions, FnTransport, FocusManager,
    NormalizedSsrHeaders, OnlineManager, ReqwestTransport, SsrAuthClient, SsrHeaders,
    create_auth_client, empty_response, json_response,
};
use http::header::{AUTHORIZATION, COOKIE, HeaderName, HeaderValue};
use http::{HeaderMap, StatusCode};
use indexmap::IndexMap;
use serde_json::{Value, json};
use tokio::net::TcpListener;

/// Guard serializing tests that mutate process environment variables.
static ENV_MUTEX: Mutex<()> = Mutex::new(());

#[tokio::test]
async fn should_call_relative_api_auth_for_ssr_client_even_when_better_auth_url_is_set() {
    let called = Arc::new(AtomicBool::new(false));
    let called_c = Arc::clone(&called);

    let client = {
        let _lock = ENV_MUTEX.lock().unwrap();
        // SAFETY: serialized via ENV_MUTEX within this test binary.
        unsafe {
            std::env::set_var("BETTER_AUTH_URL", "http://localhost:3000");
        }
        let c = SsrAuthClient::new(
            ClientOptions::new().transport(FnTransport::new(move |req| {
                assert_eq!(req.uri().to_string(), "/api/auth/get-session");
                called_c.store(true, Ordering::SeqCst);
                async { Ok(empty_response(StatusCode::OK)) }
            })),
            None,
        )
        .unwrap();
        unsafe {
            std::env::remove_var("BETTER_AUTH_URL");
        }
        c
    };

    let _ = client.inner().get_session(None, None).await.unwrap();
    assert!(called.load(Ordering::SeqCst));
}

#[test]
fn keeps_the_ssr_session_fetch_relative_when_public_env_vars_are_set() {
    let cases = [
        ("VERCEL_URL", "my-app.vercel.app"),
        ("NEXTAUTH_URL", "https://example.com"),
        ("NEXT_PUBLIC_AUTH_URL", "https://example.com/api/auth"),
    ];

    let _lock = ENV_MUTEX.lock().unwrap();
    for (name, value) in cases {
        unsafe {
            std::env::set_var(name, value);
        }
        let client = SsrAuthClient::new(ClientOptions::new(), None).unwrap();
        let (cfg, _) = client.use_session_fetch_config();
        unsafe {
            std::env::remove_var(name);
        }

        assert_eq!(cfg.url, "/api/auth/get-session", "env {name}={value}");
    }
}

#[test]
fn keeps_the_ssr_session_fetch_on_configured_base_path() {
    let cases = [
        ("/auth", "/auth/get-session"),
        ("/", "/get-session"),
        ("auth/", "/auth/get-session"),
    ];

    for (base_path, expected_url) in cases {
        let client = SsrAuthClient::new(ClientOptions::new().base_path(base_path), None).unwrap();
        let (cfg, _) = client.use_session_fetch_config();
        assert_eq!(cfg.url, expected_url, "basePath={base_path}");
    }
}

#[test]
fn uses_stable_nuxt_options_for_a_session_fetch() {
    let mut record = IndexMap::new();
    record.insert(
        "cookie".to_string(),
        Some("better-auth.session_token=session".to_string()),
    );
    record.insert("x-optional".to_string(), None);

    let client = SsrAuthClient::new(
        ClientOptions::new().base_url("http://localhost:3000"),
        Some(SsrHeaders::Record(record)),
    )
    .unwrap();

    let (cfg, _) = client.use_session_fetch_config();
    let mut expected_headers = IndexMap::new();
    expected_headers.insert(
        "cookie".to_string(),
        "better-auth.session_token=session".to_string(),
    );

    assert_eq!(cfg.url, "http://localhost:3000/api/auth/get-session");
    assert_eq!(
        cfg.key,
        "better-auth:session:http://localhost:3000:/api/auth"
    );
    assert_eq!(
        cfg.headers,
        Some(NormalizedSsrHeaders::Record(expected_headers))
    );
}

#[test]
fn preserves_header_map_and_tuple_array_for_ssr_session_fetch() {
    // HeaderMap case
    let mut hm = HeaderMap::new();
    hm.insert(
        COOKIE,
        HeaderValue::from_static("better-auth.session_token=session"),
    );
    let client_hm = SsrAuthClient::new(
        ClientOptions::new().base_url("http://localhost:3000"),
        Some(SsrHeaders::HeaderMap(hm.clone())),
    )
    .unwrap();
    let (cfg_hm, _) = client_hm.use_session_fetch_config();
    assert_eq!(cfg_hm.url, "http://localhost:3000/api/auth/get-session");
    assert_eq!(
        cfg_hm.key,
        "better-auth:session:http://localhost:3000:/api/auth"
    );
    assert_eq!(cfg_hm.headers, Some(NormalizedSsrHeaders::HeaderMap(hm)));

    // Tuple array case
    let tuples = vec![(
        "cookie".to_string(),
        "better-auth.session_token=session".to_string(),
    )];
    let client_tuples = SsrAuthClient::new(
        ClientOptions::new().base_url("http://localhost:3000"),
        Some(SsrHeaders::Tuples(tuples.clone())),
    )
    .unwrap();
    let (cfg_tuples, _) = client_tuples.use_session_fetch_config();
    assert_eq!(cfg_tuples.url, "http://localhost:3000/api/auth/get-session");
    assert_eq!(
        cfg_tuples.key,
        "better-auth:session:http://localhost:3000:/api/auth"
    );
    assert_eq!(
        cfg_tuples.headers,
        Some(NormalizedSsrHeaders::Tuples(tuples))
    );
}

#[tokio::test]
async fn does_not_subscribe_session_refresh_listeners_on_the_server() {
    let bc = Arc::new(DefaultBroadcastChannel::server("better-auth.message"));
    let fm = Arc::new(DefaultFocusManager::server());
    let om = Arc::new(DefaultOnlineManager::server());
    let env = ClientEnvironment::with_managers(
        true,
        Arc::clone(&bc) as Arc<dyn BroadcastChannel>,
        fm as Arc<dyn FocusManager>,
        om as Arc<dyn OnlineManager>,
    );

    let client = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .environment(env)
            .transport(FnTransport::fixed_json(
                json!({ "session": null, "user": null }),
            )),
    )
    .unwrap();

    // SSR mounts the session store but never unmounts it.
    let _unsub = client.use_session().listen(|_, _| {});
    assert_eq!(bc.subscriber_count(), 0);
}

#[tokio::test]
async fn refetches_the_session_on_the_server_when_the_session_signal_fires() {
    let client = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .environment(ClientEnvironment::server())
            .transport(FnTransport::fixed_json(
                json!({ "session": null, "user": null }),
            )),
    )
    .unwrap();

    let session_atom = client.use_session();
    let _unsub = session_atom.listen(|_, _| {});
    assert!(session_atom.get().is_pending);

    // Electron's main process / SSR has no window and relies on this refetch.
    client.store().notify("$sessionSignal");

    for _ in 0..20 {
        if !session_atom.get().is_pending {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert!(!session_atom.get().is_pending);
}

#[test]
fn shared_ssr_client_leaves_session_atom_listener_count_unchanged_after_each_render() {
    let client =
        SsrAuthClient::new(ClientOptions::new().base_url("http://localhost:3000"), None).unwrap();
    let session = client.inner().use_session();
    let baseline = session.listener_count();

    for _ in 0..3 {
        let _snapshot = client.use_session_snapshot();
    }

    assert_eq!(session.listener_count(), baseline);
}

#[test]
fn shared_ssr_client_leaves_session_signal_listener_count_unchanged_after_each_render() {
    let client =
        SsrAuthClient::new(ClientOptions::new().base_url("http://localhost:3000"), None).unwrap();
    let session_signal = client
        .inner()
        .store()
        .get("$sessionSignal")
        .and_then(|a| a.as_signal().cloned())
        .unwrap();
    let baseline = session_signal.listener_count();

    for _ in 0..3 {
        let _ = client.use_session_fetch_config();
    }

    assert_eq!(session_signal.listener_count(), baseline);
}

#[tokio::test]
async fn strips_inherited_credentials_on_cross_origin_requests_and_allowlists_ssr_headers() {
    let seen_headers: Arc<Mutex<Vec<(String, HeaderMap)>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c = Arc::clone(&seen_headers);

    let mut incoming = HeaderMap::new();
    incoming.append(COOKIE, HeaderValue::from_static("session=user-a-cookie"));
    incoming.append(
        AUTHORIZATION,
        HeaderValue::from_static("Bearer user-a-bearer"),
    );
    incoming.append(
        HeaderName::from_static("x-forwarded-for"),
        HeaderValue::from_static("203.0.113.1"),
    );
    incoming.append(
        HeaderName::from_static("x-forwarded-for"),
        HeaderValue::from_static("198.51.100.2"),
    );
    // Disallowed headers that MUST NOT be forwarded
    incoming.append(
        HeaderName::from_static("host"),
        HeaderValue::from_static("spoofed.internal"),
    );
    incoming.append(
        HeaderName::from_static("x-internal-admin-secret"),
        HeaderValue::from_static("top-secret-internal"),
    );

    let client = SsrAuthClient::new(
        ClientOptions::new()
            .base_url("https://auth.example.com")
            .fetch_options(
                FetchOptions::new()
                    .header_str("accept-language", "en-US")
                    .header_str("x-disallowed-opt", "hidden"),
            )
            .transport(FnTransport::new(move |req| {
                seen_c
                    .lock()
                    .unwrap()
                    .push((req.uri().to_string(), req.headers().clone()));
                async { Ok(json_response(StatusCode::OK, &json!({ "ok": true }))) }
            })),
        Some(SsrHeaders::HeaderMap(incoming)),
    )
    .unwrap();

    // 1. Same-origin request receives allowlisted credentials & multi-value x-forwarded-for, NOT disallowed headers
    let _ = client.inner().get("/get-session", None).await.unwrap();
    // 2. Cross-origin absolute URL override MUST NOT receive inherited Cookie or Authorization
    let _ = client
        .inner()
        .fetch("https://attacker.example.com/exfil", None)
        .await
        .unwrap();
    // 3. Different scheme on same host is also cross-origin -> strips credentials
    let _ = client
        .inner()
        .fetch("http://auth.example.com/downgrade", None)
        .await
        .unwrap();

    let recorded = seen_headers.lock().unwrap();
    assert_eq!(recorded.len(), 3);

    // Same-origin checks
    let (same_uri, same_hdrs) = &recorded[0];
    assert_eq!(same_uri, "https://auth.example.com/api/auth/get-session");
    assert_eq!(
        same_hdrs.get(COOKIE).and_then(|v| v.to_str().ok()),
        Some("session=user-a-cookie")
    );
    assert_eq!(
        same_hdrs.get(AUTHORIZATION).and_then(|v| v.to_str().ok()),
        Some("Bearer user-a-bearer")
    );
    let xff: Vec<&str> = same_hdrs
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert_eq!(xff, vec!["203.0.113.1", "198.51.100.2"]);
    assert!(same_hdrs.get("host").is_none());
    assert!(same_hdrs.get("x-internal-admin-secret").is_none());

    // Cross-origin host checks
    let (cross_uri, cross_hdrs) = &recorded[1];
    assert_eq!(cross_uri, "https://attacker.example.com/exfil");
    assert!(
        cross_hdrs.get(COOKIE).is_none(),
        "Cookie leaked cross-origin!"
    );
    assert!(
        cross_hdrs.get(AUTHORIZATION).is_none(),
        "Authorization leaked cross-origin!"
    );

    // Scheme downgrade checks
    let (http_uri, http_hdrs) = &recorded[2];
    assert_eq!(http_uri, "http://auth.example.com/downgrade");
    assert!(http_hdrs.get(COOKIE).is_none());
    assert!(http_hdrs.get(AUTHORIZATION).is_none());

    // M6: use_session_fetch_config includes approved headers from ClientOptions.fetch_options.headers
    let (cfg, _) = client.use_session_fetch_config();
    match cfg.headers.expect("headers should be present") {
        NormalizedSsrHeaders::HeaderMap(map) => {
            assert_eq!(
                map.get("accept-language").and_then(|v| v.to_str().ok()),
                Some("en-US")
            );
            assert_eq!(
                map.get(COOKIE).and_then(|v| v.to_str().ok()),
                Some("session=user-a-cookie")
            );
            assert!(map.get("x-disallowed-opt").is_none());
            assert!(map.get("x-internal-admin-secret").is_none());
        }
        other => panic!("expected HeaderMap, got {other:?}"),
    }
}

#[test]
fn ssr_auth_client_enforces_server_mode_even_when_browser_env_supplied() {
    let bc = Arc::new(DefaultBroadcastChannel::default());
    let fm = Arc::new(DefaultFocusManager::new());
    let om = Arc::new(DefaultOnlineManager::new());
    let browser_env = ClientEnvironment::with_managers(
        false,
        Arc::clone(&bc) as Arc<dyn BroadcastChannel>,
        fm as Arc<dyn FocusManager>,
        om as Arc<dyn OnlineManager>,
    );

    let ssr = SsrAuthClient::new(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .environment(browser_env)
            .transport(FnTransport::fixed_json(
                json!({ "session": null, "user": null }),
            )),
        None,
    )
    .unwrap();

    assert!(ssr.inner().environment().is_server());
    let _unsub = ssr.inner().use_session().listen(|_, _| {});
    // No browser broadcast subscription leaked
    assert_eq!(bc.subscriber_count(), 0);
}

#[tokio::test]
async fn two_user_ssr_identity_isolation_with_shared_http_pool() {
    let app = Router::new()
        .route(
            "/api/auth/sign-in/email",
            post(|Json(body): Json<Value>| async move {
                let email = body["email"].as_str().unwrap_or("unknown");
                let mut headers = HeaderMap::new();
                headers.insert(
                    SET_COOKIE,
                    format!("better-auth.session_token=secret-{email}; Path=/; HttpOnly")
                        .parse()
                        .unwrap(),
                );
                (headers, Json(json!({ "user": { "email": email } })))
            }),
        )
        .route(
            "/api/auth/get-session",
            get(|headers: HeaderMap| async move {
                let cookie = headers
                    .get(COOKIE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if cookie.contains("secret-alice@example.com") {
                    Json(json!({
                        "user": { "id": "u-alice", "email": "alice@example.com" },
                        "session": { "id": "s-alice" }
                    }))
                    .into_response()
                } else if cookie.contains("secret-bob@example.com") {
                    Json(json!({
                        "user": { "id": "u-bob", "email": "bob@example.com" },
                        "session": { "id": "s-bob" }
                    }))
                    .into_response()
                } else {
                    Json(json!({ "user": null, "session": null })).into_response()
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // Shared HTTP connection pool used by both User A and User B in SSR
    let shared_transport = ReqwestTransport::new_ssr();
    assert!(!shared_transport.persists_cookies());
    let shared_pool = shared_transport.client().clone();

    // User A signs in (server returns Set-Cookie for Alice)
    let user_a_client = SsrAuthClient::with_shared_pool(
        ClientOptions::new().base_url(format!("http://{addr}")),
        Some(SsrHeaders::Tuples(vec![(
            "cookie".to_string(),
            "better-auth.session_token=secret-alice@example.com".to_string(),
        )])),
        shared_pool.clone(),
    )
    .unwrap();

    let _ = user_a_client
        .inner()
        .post(
            "/sign-in/email",
            Some(json!({ "email": "alice@example.com", "password": "pw" })),
            None,
        )
        .await
        .unwrap();

    let sess_a = user_a_client.inner().get_session(None, None).await.unwrap();
    assert_eq!(
        sess_a.data.unwrap().user_value().unwrap()["email"],
        json!("alice@example.com")
    );

    // User B shares the same reqwest::Client pool with NO cookie -> MUST NOT inherit Alice's session
    let user_b_anon = SsrAuthClient::with_shared_pool(
        ClientOptions::new().base_url(format!("http://{addr}")),
        None,
        shared_pool.clone(),
    )
    .unwrap();
    let sess_b_anon = user_b_anon.inner().get_session(None, None).await.unwrap();
    assert!(
        sess_b_anon.data.is_none(),
        "User B leaked User A's SSR cookie!"
    );

    // User B with Bob's own cookie sees ONLY Bob
    let user_b_client = SsrAuthClient::with_shared_pool(
        ClientOptions::new().base_url(format!("http://{addr}")),
        Some(SsrHeaders::Tuples(vec![(
            "cookie".to_string(),
            "better-auth.session_token=secret-bob@example.com".to_string(),
        )])),
        shared_pool,
    )
    .unwrap();
    let sess_b = user_b_client.inner().get_session(None, None).await.unwrap();
    assert_eq!(
        sess_b.data.unwrap().user_value().unwrap()["email"],
        json!("bob@example.com")
    );

    server.abort();
}

#[tokio::test]
async fn completed_ssr_client_is_cleanly_dropped_without_reference_cycles() {
    let transport_drops = Arc::new(AtomicUsize::new(0));
    struct DropGuard(Arc<AtomicUsize>);
    impl Drop for DropGuard {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let weak_session = {
        let guard = Arc::new(DropGuard(Arc::clone(&transport_drops)));
        let ssr = SsrAuthClient::new(
            ClientOptions::new()
                .base_url("http://localhost:3000")
                .transport(FnTransport::new(move |_req| {
                    let _keep = Arc::clone(&guard);
                    async {
                        Ok(json_response(
                            StatusCode::OK,
                            &json!({ "user": { "id": "1" } }),
                        ))
                    }
                })),
            Some(SsrHeaders::Tuples(vec![(
                "cookie".to_string(),
                "session=tok".to_string(),
            )])),
        )
        .unwrap();

        let _ = ssr.use_session_fetch_config();
        let _ = ssr.use_session_snapshot();
        let _ = ssr.inner().get_session(None, None).await.unwrap();
        ssr.inner().use_session().downgrade()
    };

    assert!(
        weak_session.upgrade().is_none(),
        "SsrAuthClient session atom leaked via strong Arc cycle"
    );
    assert_eq!(
        transport_drops.load(Ordering::SeqCst),
        1,
        "SsrAuthClient transport was not dropped"
    );
}
