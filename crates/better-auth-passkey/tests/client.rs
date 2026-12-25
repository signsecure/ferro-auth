//! Ported from `.upstream/better-auth/packages/passkey/src/client.test.ts`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use better_auth_client::atom::Atom;
use better_auth_client::client::{ClientOptions, create_auth_client};
use better_auth_client::fetch::{FetchClient, FetchOptions};
use better_auth_client::plugin::{ClientAtom, ClientStore, resolve_action};
use better_auth_client::transport::ClientTransport;
use better_auth_passkey::{
    WebAuthnBrowserBridge, WebAuthnCeremonyError, add_passkey_with_fetch_options,
    get_list_passkeys_atom, get_passkey_actions, passkey_client, passkey_client_with_bridge,
    sign_in_passkey_with_fetch_options,
};
use bytes::Bytes;
use chrono::Utc;
use http::{HeaderMap, Request, Response, StatusCode};
use indexmap::IndexMap;
use serde_json::{Value, json};

struct RecordedRequest {
    url: String,
    headers: HeaderMap,
    body: Option<Value>,
}

type MockHandler = Arc<dyn Fn(&str, Option<&Value>) -> (StatusCode, Value) + Send + Sync>;

struct MockTransport {
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    handler: MockHandler,
}

#[async_trait]
impl ClientTransport for MockTransport {
    async fn send(
        &self,
        request: Request<Bytes>,
    ) -> Result<Response<Bytes>, better_auth_client::error::ClientError> {
        let url = request.uri().to_string();
        let parsed_body = if request.body().is_empty() {
            None
        } else {
            serde_json::from_slice::<Value>(request.body()).ok()
        };
        self.requests.lock().unwrap().push(RecordedRequest {
            url: url.clone(),
            headers: request.headers().clone(),
            body: parsed_body.clone(),
        });
        let (status, body) = (self.handler)(&url, parsed_body.as_ref());
        let resp = Response::builder()
            .status(status)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Bytes::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        Ok(resp)
    }
}

struct MockBridge {
    reg_options: Arc<Mutex<Option<Value>>>,
    auth_options: Arc<Mutex<Option<Value>>>,
    reg_result: Mutex<Result<Value, WebAuthnCeremonyError>>,
    auth_result: Mutex<Result<Value, WebAuthnCeremonyError>>,
}

#[async_trait]
impl WebAuthnBrowserBridge for MockBridge {
    async fn start_registration(
        &self,
        options_json: Value,
        _use_auto_register: bool,
    ) -> Result<Value, WebAuthnCeremonyError> {
        *self.reg_options.lock().unwrap() = Some(options_json);
        self.reg_result.lock().unwrap().clone()
    }

    async fn start_authentication(
        &self,
        options_json: Value,
        _use_browser_autofill: bool,
    ) -> Result<Value, WebAuthnCeremonyError> {
        *self.auth_options.lock().unwrap() = Some(options_json);
        self.auth_result.lock().unwrap().clone()
    }
}

fn make_store() -> (ClientStore, Atom<bool>, Atom<bool>) {
    let session_sig = Atom::new(false);
    let list_sig = Atom::new(false);
    let store = ClientStore::new(IndexMap::from([
        (
            "$sessionSignal".to_owned(),
            ClientAtom::Signal(session_sig.clone()),
        ),
        (
            "$listPasskeys".to_owned(),
            ClientAtom::Signal(list_sig.clone()),
        ),
    ]));
    (store, session_sig, list_sig)
}

#[tokio::test]
async fn merges_registration_extensions_and_returns_webauthn_response() {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let transport = Arc::new(MockTransport {
        requests: requests.clone(),
        handler: Arc::new(|url, _| {
            if url.contains("/passkey/generate-register-options") {
                (
                    StatusCode::OK,
                    json!({
                        "challenge": "challenge",
                        "rp": { "name": "Test", "id": "example.com" },
                        "user": { "id": "user", "name": "user" },
                        "pubKeyCredParams": [],
                        "extensions": { "credProps": true }
                    }),
                )
            } else {
                (
                    StatusCode::OK,
                    json!({ "id": "passkey-id", "userId": "user" }),
                )
            }
        }),
    });

    let fetch = FetchClient::new(
        "http://localhost:3000/api/auth",
        transport,
        FetchOptions::default(),
        Vec::new(),
    );
    let (store, _session_sig, list_sig) = make_store();

    let reg_options = Arc::new(Mutex::new(None));
    let bridge = Arc::new(MockBridge {
        reg_options: reg_options.clone(),
        auth_options: Arc::new(Mutex::new(None)),
        reg_result: Mutex::new(Ok(json!({
            "clientExtensionResults": { "credProps": true },
            "response": { "transports": ["internal"] }
        }))),
        auth_result: Mutex::new(Ok(json!({}))),
    });

    let actions = get_passkey_actions(fetch, store, list_sig, bridge);
    let add_fn = resolve_action(&actions, &["passkey", "addPasskey"]).unwrap();

    let res = add_fn(json!({
        "extensions": { "hmacCreateSecret": true },
        "returnWebAuthnResponse": true,
        "context": "onboarding-context",
    }))
    .await
    .unwrap();

    let reqs = requests.lock().unwrap();
    assert!(reqs[0].url.contains("context=onboarding-context"));
    assert_eq!(
        reg_options.lock().unwrap().as_ref().unwrap()["extensions"],
        json!({ "credProps": true, "hmacCreateSecret": true })
    );
    assert_eq!(
        res["webauthn"]["clientExtensionResults"],
        json!({ "credProps": true })
    );
}

#[tokio::test]
async fn merges_authentication_extensions_and_returns_webauthn_response() {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let transport = Arc::new(MockTransport {
        requests: requests.clone(),
        handler: Arc::new(|url, _| {
            if url.contains("/passkey/generate-authenticate-options") {
                (
                    StatusCode::OK,
                    json!({
                        "challenge": "challenge",
                        "rpId": "example.com",
                        "allowCredentials": [],
                        "userVerification": "preferred",
                        "extensions": { "credProps": true }
                    }),
                )
            } else {
                (
                    StatusCode::OK,
                    json!({ "session": { "id": "session" }, "user": { "id": "user" } }),
                )
            }
        }),
    });

    let fetch = FetchClient::new(
        "http://localhost:3000/api/auth",
        transport,
        FetchOptions::default(),
        Vec::new(),
    );
    let (store, _session_sig, list_sig) = make_store();

    let auth_options = Arc::new(Mutex::new(None));
    let bridge = Arc::new(MockBridge {
        reg_options: Arc::new(Mutex::new(None)),
        auth_options: auth_options.clone(),
        reg_result: Mutex::new(Ok(json!({}))),
        auth_result: Mutex::new(Ok(json!({
            "clientExtensionResults": { "credProps": true }
        }))),
    });

    let actions = get_passkey_actions(fetch, store, list_sig, bridge);
    let sign_in_fn = resolve_action(&actions, &["signIn", "passkey"]).unwrap();

    let res = sign_in_fn(json!({
        "extensions": { "hmacGetSecret": true },
        "returnWebAuthnResponse": true,
    }))
    .await
    .unwrap();

    assert_eq!(
        auth_options.lock().unwrap().as_ref().unwrap()["extensions"],
        json!({ "credProps": true, "hmacGetSecret": true })
    );
    assert_eq!(
        res["webauthn"]["clientExtensionResults"],
        json!({ "credProps": true })
    );
}

#[tokio::test]
async fn returns_auth_cancelled_error_without_calling_verify_on_ceremony_failure() {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let transport = Arc::new(MockTransport {
        requests: requests.clone(),
        handler: Arc::new(|url, _| {
            if url.contains("/passkey/generate-authenticate-options") {
                (
                    StatusCode::OK,
                    json!({
                        "challenge": "challenge",
                        "rpId": "example.com",
                        "allowCredentials": [],
                        "userVerification": "preferred",
                    }),
                )
            } else {
                panic!("verify-authentication should not run after ceremony failure");
            }
        }),
    });

    let fetch = FetchClient::new(
        "http://localhost:3000/api/auth",
        transport,
        FetchOptions::default(),
        Vec::new(),
    );
    let (store, _session_sig, list_sig) = make_store();

    let bridge = Arc::new(MockBridge {
        reg_options: Arc::new(Mutex::new(None)),
        auth_options: Arc::new(Mutex::new(None)),
        reg_result: Mutex::new(Ok(json!({}))),
        auth_result: Mutex::new(Err(WebAuthnCeremonyError::generic(
            "Resident credentials not supported",
        ))),
    });

    let actions = get_passkey_actions(fetch, store, list_sig, bridge);
    let sign_in_fn = resolve_action(&actions, &["signIn", "passkey"]).unwrap();

    let res = sign_in_fn(json!({ "autoFill": true })).await.unwrap();
    assert!(res["data"].is_null());
    assert_eq!(res["error"]["code"], "AUTH_CANCELLED");
    assert_eq!(res["error"]["status"], 400);
    assert_eq!(requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn forwards_create_session_and_notifies_session_signal_selectively() {
    // 1. With createSession returning session -> notifies $sessionSignal
    let requests = Arc::new(Mutex::new(Vec::new()));
    let transport = Arc::new(MockTransport {
        requests: requests.clone(),
        handler: Arc::new(|url, _| {
            if url.contains("/passkey/generate-register-options") {
                (StatusCode::OK, json!({ "challenge": "c" }))
            } else {
                (
                    StatusCode::OK,
                    json!({
                        "id": "passkey-id",
                        "userId": "user",
                        "session": { "id": "session-id", "token": "tok" },
                        "user": { "id": "user" }
                    }),
                )
            }
        }),
    });

    let fetch = FetchClient::new(
        "http://localhost:3000/api/auth",
        transport,
        FetchOptions::default(),
        Vec::new(),
    );
    let (store, session_sig, list_sig) = make_store();
    let bridge = Arc::new(MockBridge {
        reg_options: Arc::new(Mutex::new(None)),
        auth_options: Arc::new(Mutex::new(None)),
        reg_result: Mutex::new(Ok(json!({ "response": { "transports": ["internal"] } }))),
        auth_result: Mutex::new(Ok(json!({}))),
    });

    let actions = get_passkey_actions(fetch, store, list_sig.clone(), bridge.clone());
    let add_fn = resolve_action(&actions, &["passkey", "addPasskey"]).unwrap();
    add_fn(json!({ "createSession": true })).await.unwrap();

    assert_eq!(
        requests.lock().unwrap()[1].body.as_ref().unwrap()["createSession"],
        true
    );
    assert!(list_sig.get());
    assert!(session_sig.get());

    // 2. Without session in response -> updates $listPasskeys, does NOT notify $sessionSignal
    let transport2 = Arc::new(MockTransport {
        requests: Arc::new(Mutex::new(Vec::new())),
        handler: Arc::new(|url, _| {
            if url.contains("/passkey/generate-register-options") {
                (StatusCode::OK, json!({ "challenge": "c" }))
            } else {
                (
                    StatusCode::OK,
                    json!({ "id": "passkey-id", "userId": "user" }),
                )
            }
        }),
    });
    let fetch2 = FetchClient::new(
        "http://localhost:3000/api/auth",
        transport2,
        FetchOptions::default(),
        Vec::new(),
    );
    let (store2, session_sig2, list_sig2) = make_store();
    let actions2 = get_passkey_actions(fetch2, store2, list_sig2.clone(), bridge);
    let add_fn2 = resolve_action(&actions2, &["passkey", "addPasskey"]).unwrap();
    add_fn2(json!({})).await.unwrap();

    assert!(list_sig2.get());
    assert!(!session_sig2.get());

    // Sanity check default client plugin metadata
    use better_auth_client::plugin::BetterAuthClientPlugin;
    let p = passkey_client();
    assert_eq!(p.id(), "passkey");
    assert_eq!(p.atom_listeners().len(), 2);
}

#[tokio::test]
async fn reactive_list_passkeys_atom_refreshes_on_register_update_delete_and_sign_out() {
    let list_fetch_count = Arc::new(AtomicUsize::new(0));
    let state = Arc::new(Mutex::new(vec![json!({
        "id": "pk_1",
        "name": "Initial Key",
        "publicKey": "pk_pub_1",
        "userId": "user_1",
        "credentialID": "cred_1",
        "counter": 0,
        "deviceType": "singleDevice",
        "backedUp": false,
        "createdAt": Utc::now().to_rfc3339(),
    })]));
    let signed_out = Arc::new(Mutex::new(false));

    let list_fetch_count_h = list_fetch_count.clone();
    let state_h = state.clone();
    let signed_out_h = signed_out.clone();
    let requests = Arc::new(Mutex::new(Vec::new()));

    let transport = Arc::new(MockTransport {
        requests: requests.clone(),
        handler: Arc::new(move |url, body| {
            if url.contains("/passkey/list-user-passkeys") {
                list_fetch_count_h.fetch_add(1, Ordering::SeqCst);
                if *signed_out_h.lock().unwrap() {
                    return (
                        StatusCode::UNAUTHORIZED,
                        json!({ "code": "UNAUTHORIZED", "message": "Unauthorized" }),
                    );
                }
                return (
                    StatusCode::OK,
                    Value::Array(state_h.lock().unwrap().clone()),
                );
            }
            if url.contains("/passkey/generate-register-options") {
                return (StatusCode::OK, json!({ "challenge": "chal_reg" }));
            }
            if url.contains("/passkey/verify-registration") {
                let new_pk = json!({
                    "id": "pk_2",
                    "name": "Added Key",
                    "publicKey": "pk_pub_2",
                    "userId": "user_1",
                    "credentialID": "cred_2",
                    "counter": 0,
                    "deviceType": "multiDevice",
                    "backedUp": true,
                    "createdAt": Utc::now().to_rfc3339(),
                });
                state_h.lock().unwrap().push(new_pk.clone());
                return (StatusCode::OK, new_pk);
            }
            if url.contains("/passkey/update-passkey") {
                let new_name = body
                    .and_then(|b| b.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("Updated");
                let mut rows = state_h.lock().unwrap();
                if let Some(pk) = rows.iter_mut().find(|r| r["id"] == "pk_2") {
                    pk["name"] = json!(new_name);
                }
                return (StatusCode::OK, json!({ "passkey": rows[1].clone() }));
            }
            if url.contains("/passkey/delete-passkey") {
                let id = body
                    .and_then(|b| b.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                state_h.lock().unwrap().retain(|r| r["id"] != id);
                return (StatusCode::OK, json!({ "status": true }));
            }
            if url.contains("/sign-out") {
                *signed_out_h.lock().unwrap() = true;
                return (StatusCode::OK, json!({ "success": true }));
            }
            (StatusCode::OK, json!({}))
        }),
    });

    let bridge = Arc::new(MockBridge {
        reg_options: Arc::new(Mutex::new(None)),
        auth_options: Arc::new(Mutex::new(None)),
        reg_result: Mutex::new(Ok(json!({ "response": { "transports": ["internal"] } }))),
        auth_result: Mutex::new(Ok(json!({}))),
    });

    let client = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000/api/auth")
            .transport_arc(transport)
            .plugin(passkey_client_with_bridge(bridge)),
    )
    .unwrap();

    let list_atom = get_list_passkeys_atom(client.store())
        .expect("PasskeyClientPlugin must register reactive listPasskeys atom");
    let _unsub = list_atom.subscribe(|_, _| {});

    async fn wait_for<F>(mut pred: F)
    where
        F: FnMut() -> bool,
    {
        for _ in 0..50 {
            if pred() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("timed out waiting for reactive listPasskeys update");
    }

    // 1. Initial mount fetch
    wait_for(|| {
        let s = list_atom.get();
        !s.is_pending && s.data.as_ref().is_some_and(|d| d.len() == 1)
    })
    .await;
    assert_eq!(
        list_atom.get().data.unwrap()[0].name.as_deref(),
        Some("Initial Key")
    );

    // 2. Registration via passkey.addPasskey refreshes listPasskeys automatically
    let add_res = client
        .proxy()
        .call_custom_action(&["passkey", "addPasskey"], json!({ "name": "Added Key" }))
        .await
        .expect("passkey.addPasskey registered")
        .unwrap();
    assert!(add_res["error"].is_null());
    wait_for(|| {
        let s = list_atom.get();
        !s.is_refetching && s.data.as_ref().is_some_and(|d| d.len() == 2)
    })
    .await;

    // 3. Update passkey via client proxy refreshes listPasskeys automatically
    let _ = client
        .proxy()
        .call_route(
            "/passkey/update-passkey",
            Some(json!({ "id": "pk_2", "name": "Renamed Key" })),
            None,
        )
        .await
        .unwrap();
    wait_for(|| {
        let s = list_atom.get();
        !s.is_refetching
            && s.data
                .as_ref()
                .is_some_and(|d| d.iter().any(|p| p.name.as_deref() == Some("Renamed Key")))
    })
    .await;

    // 4. Delete passkey via client proxy refreshes listPasskeys automatically
    let _ = client
        .proxy()
        .call_route(
            "/passkey/delete-passkey",
            Some(json!({ "id": "pk_2" })),
            None,
        )
        .await
        .unwrap();
    wait_for(|| {
        let s = list_atom.get();
        !s.is_refetching && s.data.as_ref().is_some_and(|d| d.len() == 1)
    })
    .await;

    // 5. Sign-out refreshes listPasskeys (401 clears data)
    let _ = client
        .proxy()
        .call_route("/sign-out", Some(json!({})), None)
        .await
        .unwrap();
    wait_for(|| {
        let s = list_atom.get();
        !s.is_refetching
            && s.data.is_none()
            && s.error.as_ref().is_some_and(|e| e.status == Some(401))
    })
    .await;

    assert!(list_fetch_count.load(Ordering::SeqCst) >= 5);
}

#[tokio::test]
async fn forwards_caller_fetch_options_on_registration_and_authentication_verification() {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let transport = Arc::new(MockTransport {
        requests: requests.clone(),
        handler: Arc::new(|url, _| {
            if url.contains("/passkey/generate-register-options") {
                (StatusCode::OK, json!({ "challenge": "reg_chal" }))
            } else if url.contains("/passkey/generate-authenticate-options") {
                (StatusCode::OK, json!({ "challenge": "auth_chal" }))
            } else if url.contains("/passkey/verify-registration") {
                (StatusCode::OK, json!({ "id": "pk_new", "userId": "u1" }))
            } else {
                (
                    StatusCode::OK,
                    json!({ "session": { "id": "s1" }, "user": { "id": "u1" } }),
                )
            }
        }),
    });

    let fetch = FetchClient::new(
        "http://localhost:3000/api/auth",
        transport,
        FetchOptions::default(),
        Vec::new(),
    );
    let (store, _session_sig, list_sig) = make_store();
    let bridge: Arc<dyn WebAuthnBrowserBridge> = Arc::new(MockBridge {
        reg_options: Arc::new(Mutex::new(None)),
        auth_options: Arc::new(Mutex::new(None)),
        reg_result: Mutex::new(Ok(json!({ "id": "cred_1", "response": {} }))),
        auth_result: Mutex::new(Ok(json!({ "id": "cred_1", "response": {} }))),
    });

    // 1. Inline fetchOptions + explicit FetchOptions override on registration verification
    let reg_res = add_passkey_with_fetch_options(
        &fetch,
        &store,
        &list_sig,
        &bridge,
        json!({
            "name": "My Key",
            "fetchOptions": {
                "headers": {
                    "x-inline-header": "from-inline",
                    "x-override-me": "inline-val",
                },
                "query": { "inlineQ": "1" },
            }
        }),
        Some(
            FetchOptions::new()
                .header_str("x-explicit-header", "from-explicit")
                .header_str("x-override-me", "explicit-val"),
        ),
    )
    .await
    .unwrap();
    assert!(reg_res["error"].is_null());

    // 2. Inline fetchOptions + explicit FetchOptions on authentication verification
    let auth_res = sign_in_passkey_with_fetch_options(
        &fetch,
        &store,
        &list_sig,
        &bridge,
        json!({
            "fetchOptions": {
                "headers": {
                    "x-auth-inline": "auth-1",
                }
            }
        }),
        Some(FetchOptions::new().header_str("x-auth-explicit", "auth-2")),
    )
    .await
    .unwrap();
    assert!(auth_res["error"].is_null());

    let reqs = requests.lock().unwrap();
    let reg_verify = reqs
        .iter()
        .find(|r| r.url.contains("/passkey/verify-registration"))
        .expect("verify-registration call recorded");
    assert_eq!(
        reg_verify.headers.get("x-inline-header").unwrap(),
        "from-inline"
    );
    assert_eq!(
        reg_verify.headers.get("x-explicit-header").unwrap(),
        "from-explicit"
    );
    assert_eq!(
        reg_verify.headers.get("x-override-me").unwrap(),
        "explicit-val"
    );
    assert!(reg_verify.url.contains("inlineQ=1"));

    let auth_verify = reqs
        .iter()
        .find(|r| r.url.contains("/passkey/verify-authentication"))
        .expect("verify-authentication call recorded");
    assert_eq!(auth_verify.headers.get("x-auth-inline").unwrap(), "auth-1");
    assert_eq!(
        auth_verify.headers.get("x-auth-explicit").unwrap(),
        "auth-2"
    );
}
