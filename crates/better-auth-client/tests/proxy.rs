//! Faithful port of `packages/better-auth/src/client/proxy.test.ts`.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use better_auth_client::{
    ActionMap, Atom, ClientAtom, ClientAtomListener, ClientEnvironment, ClientOptions, ClientStore,
    DynamicPathProxy, FetchClient, FetchOptions, FnTransport, get_client_config, json_response,
};
use common::OrganizationTestPlugin;
use http::{Method, StatusCode};
use indexmap::IndexMap;
use serde_json::json;

#[test]
fn default_atom_listeners_matcher_covers_session_rotating_endpoints() {
    let cfg = get_client_config(ClientOptions::new().load_env(false)).unwrap();
    assert!(!cfg.atom_listeners.is_empty());
    let matcher = &cfg.atom_listeners[0].matcher;

    // existing entries (regression coverage)
    assert!(matcher("/sign-in/email"));
    assert!(matcher("/sign-up/email"));
    assert!(matcher("/sign-out"));
    assert!(matcher("/change-email"));
    assert!(matcher("/revoke-session"));
    assert!(matcher("/revoke-sessions"));

    // session-rotating endpoints that must trigger a refetch
    assert!(matcher("/change-password"));
    assert!(matcher("/revoke-other-sessions"));

    // non-mutating reads should not toggle the signal
    assert!(!matcher("/get-session"));
    assert!(!matcher("/list-sessions"));
}

#[tokio::test(start_paused = true)]
async fn triggers_session_signal_toggle_through_proxy_on_change_password() {
    let client_calls = Arc::new(AtomicUsize::new(0));
    let client_calls_c = Arc::clone(&client_calls);
    let fetcher = FetchClient::new(
        "http://localhost:3000/api/auth",
        Arc::new(FnTransport::new(move |_req| {
            client_calls_c.fetch_add(1, Ordering::SeqCst);
            async { Ok(json_response(StatusCode::OK, &json!({}))) }
        })),
        FetchOptions::default(),
        Vec::new(),
    );

    let signal = Atom::new(false);
    let signal_sets = Arc::new(AtomicUsize::new(0));
    let signal_sets_c = Arc::clone(&signal_sets);
    let _unsub = signal.listen(move |_, _| {
        signal_sets_c.fetch_add(1, Ordering::SeqCst);
    });

    let mut atoms = IndexMap::new();
    atoms.insert("$sessionSignal".to_string(), ClientAtom::Signal(signal));
    let store = ClientStore::new(atoms);

    let cfg = get_client_config(ClientOptions::new().load_env(false)).unwrap();
    let mut path_methods = IndexMap::new();
    path_methods.insert("/change-password".to_string(), Method::POST);

    let proxy = DynamicPathProxy::new(
        fetcher,
        path_methods,
        store,
        cfg.atom_listeners,
        ActionMap::new(),
    );

    proxy
        .segment("changePassword")
        .unwrap()
        .call(
            Some(json!({
                "currentPassword": "old",
                "newPassword": "new",
                "revokeOtherSessions": true
            })),
            None,
        )
        .await
        .unwrap();

    tokio::time::advance(Duration::from_millis(20)).await;
    tokio::task::yield_now().await;

    assert_eq!(client_calls.load(Ordering::SeqCst), 1);
    assert_eq!(signal_sets.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn should_avoid_duplicate_signal_processing() {
    let client_calls = Arc::new(AtomicUsize::new(0));
    let client_calls_c = Arc::clone(&client_calls);
    let fetcher = FetchClient::new(
        "http://localhost:3000/api/auth",
        Arc::new(FnTransport::new(move |_req| {
            client_calls_c.fetch_add(1, Ordering::SeqCst);
            async { Ok(json_response(StatusCode::OK, &json!({}))) }
        })),
        FetchOptions::default(),
        Vec::new(),
    );

    let signal = Atom::new(false);
    let signal_sets = Arc::new(AtomicUsize::new(0));
    let signal_sets_c = Arc::clone(&signal_sets);
    let _unsub = signal.listen(move |_, _| {
        signal_sets_c.fetch_add(1, Ordering::SeqCst);
    });

    let mut atoms = IndexMap::new();
    atoms.insert("testSignal".to_string(), ClientAtom::Signal(signal));
    let store = ClientStore::new(atoms);

    let mut path_methods = IndexMap::new();
    path_methods.insert("/test".to_string(), Method::POST);

    let atom_listeners = vec![
        ClientAtomListener::new("testSignal", |path| path == "/test"),
        ClientAtomListener::new("testSignal", |path| path == "/test"),
    ];

    let proxy = DynamicPathProxy::new(
        fetcher,
        path_methods,
        store,
        atom_listeners,
        ActionMap::new(),
    );

    proxy
        .segment("test")
        .unwrap()
        .call(None, None)
        .await
        .unwrap();
    assert_eq!(client_calls.load(Ordering::SeqCst), 1);

    tokio::time::advance(Duration::from_millis(20)).await;
    tokio::task::yield_now().await;

    assert_eq!(signal_sets.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn keeps_processing_later_listeners_when_a_signal_is_not_registered() {
    let fetcher = FetchClient::new(
        "http://localhost:3000/api/auth",
        Arc::new(FnTransport::fixed_json(json!({}))),
        FetchOptions::default(),
        Vec::new(),
    );

    let signal = Atom::new(false);
    let signal_sets = Arc::new(AtomicUsize::new(0));
    let signal_sets_c = Arc::clone(&signal_sets);
    let _unsub = signal.listen(move |_, _| {
        signal_sets_c.fetch_add(1, Ordering::SeqCst);
    });

    let callback_paths = Arc::new(Mutex::new(Vec::<String>::new()));
    let cb_paths_c = Arc::clone(&callback_paths);

    let mut atoms = IndexMap::new();
    atoms.insert("$registeredSignal".to_string(), ClientAtom::Signal(signal));
    let store = ClientStore::new(atoms);

    let mut path_methods = IndexMap::new();
    path_methods.insert("/test".to_string(), Method::POST);

    let atom_listeners = vec![
        ClientAtomListener::new("$missingSignal", |path| path == "/test"),
        ClientAtomListener::new("$registeredSignal", |path| path == "/test").with_callback(
            move |path| {
                cb_paths_c.lock().unwrap().push(path.to_string());
            },
        ),
    ];

    let proxy = DynamicPathProxy::new(
        fetcher,
        path_methods,
        store,
        atom_listeners,
        ActionMap::new(),
    );

    proxy
        .segment("test")
        .unwrap()
        .call(None, None)
        .await
        .unwrap();
    tokio::time::advance(Duration::from_millis(20)).await;
    tokio::task::yield_now().await;

    assert_eq!(signal_sets.load(Ordering::SeqCst), 1);
    assert_eq!(*callback_paths.lock().unwrap(), vec!["/test".to_string()]);
}

#[tokio::test(start_paused = true)]
async fn refreshes_the_organization_signal_once_for_auth_and_organization_paths() {
    let cfg = get_client_config(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .environment(ClientEnvironment::browser())
            .transport(FnTransport::fixed_json(json!({})))
            .plugin(OrganizationTestPlugin::new()),
    )
    .unwrap();

    let active_org_signal = cfg
        .store
        .get("$activeOrgSignal")
        .and_then(|a| a.as_signal().cloned())
        .expect("Active org signal missing");

    let updates = Arc::new(AtomicUsize::new(0));
    let updates_c = Arc::clone(&updates);
    let _unsub = active_org_signal.listen(move |_, _| {
        updates_c.fetch_add(1, Ordering::SeqCst);
    });

    let proxy = DynamicPathProxy::new(
        cfg.fetch_client,
        cfg.plugin_path_methods,
        cfg.store,
        cfg.atom_listeners,
        cfg.plugins_actions,
    );

    proxy
        .call_path(&["signIn", "email"], None, None)
        .await
        .unwrap();
    tokio::time::advance(Duration::from_millis(20)).await;
    tokio::task::yield_now().await;
    assert_eq!(updates.load(Ordering::SeqCst), 1);

    proxy
        .call_path(&["signUp", "email"], None, None)
        .await
        .unwrap();
    tokio::time::advance(Duration::from_millis(20)).await;
    tokio::task::yield_now().await;
    assert_eq!(updates.load(Ordering::SeqCst), 2);

    proxy
        .call_path(&["organization", "setActive"], None, None)
        .await
        .unwrap();
    tokio::time::advance(Duration::from_millis(20)).await;
    tokio::task::yield_now().await;
    assert_eq!(updates.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn sends_the_method_passed_in_second_argument_fetch_options() {
    let cfg = get_client_config(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .transport(FnTransport::new(|req| async move {
                let method = req.method().as_str().to_string();
                Ok(json_response(StatusCode::OK, &json!({ "method": method })))
            })),
    )
    .unwrap();

    let proxy = DynamicPathProxy::new(
        cfg.fetch_client,
        cfg.plugin_path_methods,
        cfg.store,
        cfg.atom_listeners,
        cfg.plugins_actions,
    );

    let post = proxy
        .call_path(
            &["probe"],
            Some(json!({})),
            Some(FetchOptions::new().method(Method::POST)),
        )
        .await
        .unwrap();
    let get = proxy
        .call_path(
            &["probe"],
            Some(json!({ "value": "example" })),
            Some(FetchOptions::new().method(Method::GET)),
        )
        .await
        .unwrap();
    let get_lower = proxy
        .call_path(
            &["probe"],
            Some(json!({})),
            Some(FetchOptions::new().method_str("get").unwrap()),
        )
        .await
        .unwrap();

    assert_eq!(post.data, Some(json!({ "method": "POST" })));
    assert_eq!(get.data, Some(json!({ "method": "GET" })));
    assert_eq!(get_lower.data, Some(json!({ "method": "GET" })));
}

#[tokio::test]
async fn extracts_reserved_query_and_fetch_options_before_method_inference() {
    let cfg = get_client_config(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .transport(FnTransport::new(|req| async move {
                let method = req.method().as_str().to_string();
                let uri = req.uri().to_string();
                let custom = req
                    .headers()
                    .get("x-inline")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let body_str = String::from_utf8_lossy(req.body()).to_string();
                Ok(json_response(
                    StatusCode::OK,
                    &json!({
                        "method": method,
                        "uri": uri,
                        "customHeader": custom,
                        "rawBody": body_str,
                    }),
                ))
            })),
    )
    .unwrap();

    let proxy = DynamicPathProxy::new(
        cfg.fetch_client,
        cfg.plugin_path_methods,
        cfg.store,
        cfg.atom_listeners,
        cfg.plugins_actions,
    );

    // Only reserved `query` in first arg -> must infer GET, NOT POST!
    let get_only_query = proxy
        .call_path(
            &["getSession"],
            Some(json!({
                "query": { "disableCookieCache": true, "page": 2 }
            })),
            None,
        )
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(get_only_query["method"], "GET");
    assert_eq!(
        get_only_query["uri"],
        "http://localhost:3000/api/auth/get-session?disableCookieCache=true&page=2"
    );
    assert_eq!(get_only_query["rawBody"], "");

    // Reserved `query` + `fetchOptions` with no other fields -> method from fetchOptions, no reserved keys in body
    let with_fetch_opts = proxy
        .call_path(
            &["customEndpoint"],
            Some(json!({
                "query": { "filter": "active" },
                "fetchOptions": {
                    "method": "DELETE",
                    "headers": { "x-inline": "yes" }
                }
            })),
            None,
        )
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(with_fetch_opts["method"], "DELETE");
    assert_eq!(
        with_fetch_opts["uri"],
        "http://localhost:3000/api/auth/custom-endpoint?filter=active"
    );
    assert_eq!(with_fetch_opts["customHeader"], "yes");
    assert_eq!(with_fetch_opts["rawBody"], "{}");

    // Reserved `query` alongside real body field -> infers POST with only real field in body
    let post_with_query_and_body = proxy
        .call_path(
            &["customCreate"],
            Some(json!({
                "query": { "dryRun": false },
                "name": "Alice"
            })),
            None,
        )
        .await
        .unwrap()
        .data
        .unwrap();
    assert_eq!(post_with_query_and_body["method"], "POST");
    assert_eq!(
        post_with_query_and_body["uri"],
        "http://localhost:3000/api/auth/custom-create?dryRun=false"
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(
            post_with_query_and_body["rawBody"].as_str().unwrap()
        )
        .unwrap(),
        json!({ "name": "Alice" })
    );
}
