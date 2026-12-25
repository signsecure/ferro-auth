//! Faithful port of `packages/better-auth/src/client/query.test.ts` (all 22 test cases).

mod common;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use better_auth_client::{
    Atom, AuthQueryState, BroadcastChannel, ClientEnvironment, ClientError, ClientOptions,
    DefaultBroadcastChannel, DefaultFocusManager, DefaultOnlineManager, FetchClient, FetchOptions,
    FnTransport, FocusManager, OnlineManager, STORE_UNMOUNT_DELAY, SessionOptions,
    create_auth_client, get_session_atom, json_response, use_auth_query,
};
use better_auth_utils::AbortSignal;
use bytes::Bytes;
use chrono::Utc;
use common::TestClientPlugin;
use http::{Method, Response, StatusCode};
use serde_json::{Value, json};
use tokio::sync::oneshot;

async fn flush_timers(ms: u64) {
    tokio::time::advance(Duration::from_millis(ms)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn should_preserve_stale_data_on_network_error() {
    let should_fail = Arc::new(AtomicBool::new(false));
    let fail_c = Arc::clone(&should_fail);
    let env = ClientEnvironment::browser();

    let client = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .environment(env.clone())
            .plugin(TestClientPlugin::new(env))
            .transport(FnTransport::new(move |_req| {
                let fail = fail_c.load(Ordering::SeqCst);
                async move {
                    if fail {
                        return Err(ClientError::Network("Failed to fetch".to_string()));
                    }
                    Ok(json_response(
                        StatusCode::OK,
                        &json!({
                            "user": { "id": "1", "email": "test@test.com" },
                            "session": { "id": "session-1" }
                        }),
                    ))
                }
            })),
    )
    .unwrap();

    let session = client.use_session();
    let _unsub = session.listen(|_, _| {});
    flush_timers(10).await;

    assert_eq!(
        session.get().data.as_ref().unwrap().user_value().unwrap()["email"],
        json!("test@test.com")
    );
    assert!(session.get().error.is_none());

    // Network failure on refetch
    should_fail.store(true, Ordering::SeqCst);
    session.get().refetch(None).await;
    flush_timers(10).await;

    // Stale data should be preserved
    assert_eq!(
        session.get().data.as_ref().unwrap().user_value().unwrap()["email"],
        json!("test@test.com")
    );
    assert!(session.get().error.is_some());
}

#[tokio::test(start_paused = true)]
async fn should_clear_data_on_401_unauthorized_response() {
    let return_unauthorized = Arc::new(AtomicBool::new(false));
    let unauth_c = Arc::clone(&return_unauthorized);
    let env = ClientEnvironment::browser();

    let client = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .environment(env.clone())
            .plugin(TestClientPlugin::new(env))
            .transport(FnTransport::new(move |req| {
                let unauth = unauth_c.load(Ordering::SeqCst);
                let uri = req.uri().to_string();
                async move {
                    if unauth && uri.contains("/get-session") {
                        return Ok(json_response(
                            StatusCode::UNAUTHORIZED,
                            &json!({ "message": "Unauthorized" }),
                        ));
                    }
                    Ok(json_response(
                        StatusCode::OK,
                        &json!({
                            "user": { "id": "1", "email": "test@test.com" },
                            "session": { "id": "session-1" }
                        }),
                    ))
                }
            })),
    )
    .unwrap();

    let session = client.use_session();
    let _unsub = session.listen(|_, _| {});
    flush_timers(10).await;

    assert!(session.get().data.is_some());

    return_unauthorized.store(true, Ordering::SeqCst);
    session.get().refetch(None).await;
    flush_timers(10).await;

    assert!(session.get().data.is_none());
}

async fn run_latest_result_case(
    initial_outcome: Result<Response<Bytes>, ClientError>,
    refreshed_response: Response<Bytes>,
    expected_data: Option<Value>,
) {
    let (tx, rx) = oneshot::channel::<Result<Response<Bytes>, ClientError>>();
    let first_rx = Arc::new(Mutex::new(Some(rx)));
    let fetch_count = Arc::new(AtomicUsize::new(0));
    let fetch_count_c = Arc::clone(&fetch_count);
    let refreshed_status = refreshed_response.status();
    let refreshed_body = refreshed_response.into_body();

    let fetcher = FetchClient::new(
        "http://localhost:3000",
        Arc::new(FnTransport::new(move |_req| {
            let n = fetch_count_c.fetch_add(1, Ordering::SeqCst);
            let rx_opt = if n == 0 {
                first_rx.lock().unwrap().take()
            } else {
                None
            };
            let body = refreshed_body.clone();
            async move {
                if let Some(rx) = rx_opt {
                    rx.await.unwrap()
                } else {
                    Ok(Response::builder()
                        .status(refreshed_status)
                        .header(http::header::CONTENT_TYPE, "application/json")
                        .body(body)
                        .unwrap())
                }
            }
        })),
        FetchOptions::default(),
        Vec::new(),
    );

    let signal = Atom::new(false);
    let query = use_auth_query::<Value>(
        vec![signal.clone()],
        "/test",
        fetcher,
        Some(FetchOptions::new().method(Method::GET).into()),
        ClientEnvironment::browser(),
    );

    let unsub = query.listen(|_, _| {});
    flush_timers(1).await;
    assert_eq!(fetch_count.load(Ordering::SeqCst), 1);

    signal.set(true);
    flush_timers(1).await;
    assert_eq!(fetch_count.load(Ordering::SeqCst), 2);
    assert_eq!(query.get().data.as_deref().cloned(), expected_data);
    let latest_data = query.get().data.clone();
    let latest_err = query.get().error.clone();

    let _ = tx.send(initial_outcome);
    flush_timers(1).await;

    assert_eq!(query.get().data, latest_data);
    assert_eq!(query.get().error, latest_err);
    unsub.unsubscribe();
}

#[tokio::test(start_paused = true)]
async fn keeps_latest_result_when_earlier_unauthorized_request_finishes_last() {
    run_latest_result_case(
        Ok(json_response(
            StatusCode::UNAUTHORIZED,
            &json!({ "message": "Unauthorized" }),
        )),
        json_response(StatusCode::OK, &json!({ "id": "current" })),
        Some(json!({ "id": "current" })),
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn keeps_latest_result_when_earlier_successful_request_finishes_last() {
    run_latest_result_case(
        Ok(json_response(StatusCode::OK, &json!({ "id": "previous" }))),
        json_response(
            StatusCode::UNAUTHORIZED,
            &json!({ "message": "Unauthorized" }),
        ),
        None,
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn keeps_latest_result_when_earlier_network_failure_finishes_last() {
    run_latest_result_case(
        Err(ClientError::Network("Failed to fetch".to_string())),
        json_response(StatusCode::OK, &json!({ "id": "current" })),
        Some(json!({ "id": "current" })),
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn runs_fetch_callbacks_for_superseded_requests() {
    let (tx, rx) = oneshot::channel::<Result<Response<Bytes>, ClientError>>();
    let first_rx = Arc::new(Mutex::new(Some(rx)));
    let fetch_count = Arc::new(AtomicUsize::new(0));
    let fetch_count_c = Arc::clone(&fetch_count);

    let fetcher = FetchClient::new(
        "http://localhost:3000",
        Arc::new(FnTransport::new(move |_req| {
            let n = fetch_count_c.fetch_add(1, Ordering::SeqCst);
            let rx_opt = if n == 0 {
                first_rx.lock().unwrap().take()
            } else {
                None
            };
            async move {
                if let Some(rx) = rx_opt {
                    rx.await.unwrap()
                } else {
                    Ok(json_response(StatusCode::OK, &json!({ "id": "current" })))
                }
            }
        })),
        FetchOptions::default(),
        Vec::new(),
    );

    let on_success_calls = Arc::new(AtomicUsize::new(0));
    let on_error_calls = Arc::new(AtomicUsize::new(0));
    let s_c = Arc::clone(&on_success_calls);
    let e_c = Arc::clone(&on_error_calls);

    let opts = FetchOptions::new()
        .method(Method::GET)
        .on_success(move |_| {
            let c = Arc::clone(&s_c);
            async move {
                c.fetch_add(1, Ordering::SeqCst);
            }
        })
        .on_error(move |_| {
            let c = Arc::clone(&e_c);
            async move {
                c.fetch_add(1, Ordering::SeqCst);
            }
        });

    let query = use_auth_query::<Value>(
        vec![Atom::new(false)],
        "/test",
        fetcher,
        Some(opts.into()),
        ClientEnvironment::browser(),
    );

    let unsub = query.listen(|_, _| {});
    flush_timers(1).await;
    assert_eq!(fetch_count.load(Ordering::SeqCst), 1);

    query.get().refetch(None).await;
    let _ = tx.send(Ok(json_response(
        StatusCode::UNAUTHORIZED,
        &json!({ "message": "Unauthorized" }),
    )));
    flush_timers(1).await;

    assert_eq!(on_success_calls.load(Ordering::SeqCst), 1);
    assert_eq!(on_error_calls.load(Ordering::SeqCst), 1);
    unsub.unsubscribe();
}

#[tokio::test(start_paused = true)]
async fn should_normalize_null_session_responses_to_null_data() {
    let env = ClientEnvironment::browser();
    let client = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .environment(env.clone())
            .plugin(TestClientPlugin::new(env))
            .transport(FnTransport::fixed_json(
                json!({ "session": null, "user": null }),
            )),
    )
    .unwrap();

    let session = client.use_session();
    let _unsub = session.listen(|_, _| {});
    flush_timers(10).await;

    assert!(session.get().data.is_none());
}

#[tokio::test(start_paused = true)]
async fn should_preserve_non_null_session_responses_without_a_session_object() {
    let env = ClientEnvironment::browser();
    let client = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .environment(env.clone())
            .plugin(TestClientPlugin::new(env))
            .transport(FnTransport::fixed_json(json!({
                "user": { "id": "1", "email": "test@test.com" }
            }))),
    )
    .unwrap();

    let session = client.use_session();
    let _unsub = session.listen(|_, _| {});
    flush_timers(10).await;

    assert_eq!(
        session.get().data.as_ref().unwrap().user_value().unwrap()["email"],
        json!("test@test.com")
    );
}

#[tokio::test(start_paused = true)]
async fn should_defer_remount_refetch_until_initial_fetch_resolves() {
    let (tx, rx) = oneshot::channel::<Response<Bytes>>();
    let first_rx = Arc::new(Mutex::new(Some(rx)));
    let fetch_count = Arc::new(AtomicUsize::new(0));
    let fc = Arc::clone(&fetch_count);

    let fetcher = FetchClient::new(
        "http://localhost:3000",
        Arc::new(FnTransport::new(move |_req| {
            let n = fc.fetch_add(1, Ordering::SeqCst) + 1;
            let rx_opt = if n == 1 {
                first_rx.lock().unwrap().take()
            } else {
                None
            };
            async move {
                if let Some(rx) = rx_opt {
                    Ok(rx.await.unwrap())
                } else {
                    Ok(json_response(StatusCode::OK, &json!({ "data": "fresh" })))
                }
            }
        })),
        FetchOptions::default(),
        Vec::new(),
    );

    let signal = Atom::new(false);
    let query_atom = use_auth_query::<Value>(
        vec![signal],
        "/test",
        fetcher,
        Some(FetchOptions::new().method(Method::GET).into()),
        ClientEnvironment::browser(),
    );

    let unsub1 = query_atom.listen(|_, _| {});
    flush_timers(1).await;
    assert_eq!(fetch_count.load(Ordering::SeqCst), 1);

    // Wait out unmount delay so next listen re-fires mount
    unsub1.unsubscribe();
    flush_timers(1000).await;

    // Second mount must not fire another fetch while the first is in flight
    let unsub2 = query_atom.listen(|_, _| {});
    flush_timers(1).await;
    assert_eq!(fetch_count.load(Ordering::SeqCst), 1);

    let _ = tx.send(json_response(StatusCode::OK, &json!({ "data": "stale" })));
    flush_timers(10).await;
    assert_eq!(fetch_count.load(Ordering::SeqCst), 2);
    unsub2.unsubscribe();
}

#[tokio::test(start_paused = true)]
async fn should_revalidate_and_restore_signal_listeners_after_remount() {
    let fetch_count = Arc::new(AtomicUsize::new(0));
    let fc = Arc::clone(&fetch_count);

    let fetcher = FetchClient::new(
        "http://localhost:3000",
        Arc::new(FnTransport::new(move |_req| {
            let n = fc.fetch_add(1, Ordering::SeqCst) + 1;
            async move {
                Ok(json_response(
                    StatusCode::OK,
                    &json!({ "data": format!("request-{n}") }),
                ))
            }
        })),
        FetchOptions::default(),
        Vec::new(),
    );

    let signal = Atom::new(false);
    let query_atom = use_auth_query::<Value>(
        vec![signal.clone()],
        "/test",
        fetcher,
        Some(FetchOptions::new().method(Method::GET).into()),
        ClientEnvironment::browser(),
    );

    let unsub1 = query_atom.listen(|_, _| {});
    flush_timers(1).await;
    assert_eq!(fetch_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        query_atom.get().data.as_deref(),
        Some(&json!({ "data": "request-1" }))
    );

    unsub1.unsubscribe();
    flush_timers(1000).await;

    // Signals emitted while unmounted are recovered by remount revalidation
    signal.set(true);
    flush_timers(10).await;
    assert_eq!(fetch_count.load(Ordering::SeqCst), 1);

    let unsub2 = query_atom.listen(|_, _| {});
    flush_timers(1).await;
    assert_eq!(fetch_count.load(Ordering::SeqCst), 2);
    assert_eq!(
        query_atom.get().data.as_deref(),
        Some(&json!({ "data": "request-2" }))
    );

    // Signal listener must be active again after remount
    signal.set(false);
    flush_timers(10).await;
    assert_eq!(fetch_count.load(Ordering::SeqCst), 3);
    assert_eq!(
        query_atom.get().data.as_deref(),
        Some(&json!({ "data": "request-3" }))
    );

    unsub2.unsubscribe();
}

#[tokio::test(start_paused = true)]
async fn should_fire_only_one_initial_fetch_when_signals_change_around_mount() {
    let fetch_count = Arc::new(AtomicUsize::new(0));
    let fc = Arc::clone(&fetch_count);

    let fetcher = FetchClient::new(
        "http://localhost:3000",
        Arc::new(FnTransport::new(move |_req| {
            fc.fetch_add(1, Ordering::SeqCst);
            async { std::future::pending().await }
        })),
        FetchOptions::default(),
        Vec::new(),
    );

    let signal = Atom::new(false);
    let query_atom = use_auth_query::<Value>(
        vec![signal.clone()],
        "/test",
        fetcher,
        Some(FetchOptions::new().method(Method::GET).into()),
        ClientEnvironment::browser(),
    );

    // Signals emitted before mount must not create extra initial fetches
    signal.set(true);
    signal.set(false);
    signal.set(true);

    let unsub = query_atom.listen(|_, _| {});
    signal.set(false);
    flush_timers(1).await;

    assert_eq!(fetch_count.load(Ordering::SeqCst), 1);
    unsub.unsubscribe();
}

#[tokio::test(start_paused = true)]
async fn should_clean_up_the_equality_gate_when_query_atom_unmounts() {
    let fetcher = FetchClient::new(
        "http://localhost:3000",
        Arc::new(FnTransport::new(|_req| async {
            std::future::pending().await
        })),
        FetchOptions::default(),
        Vec::new(),
    );

    let signal = Atom::new(false);
    let query_atom = use_auth_query::<Value>(
        vec![signal],
        "/test",
        fetcher,
        Some(FetchOptions::new().method(Method::GET).into()),
        ClientEnvironment::browser(),
    );

    let unsub = query_atom.listen(|_, _| {});
    flush_timers(1).await;
    let previous_arc = query_atom.value_arc();

    // While mounted, setting a structurally equal state is suppressed by the equality gate
    let equal_while_mounted = Arc::new((*previous_arc).clone());
    query_atom.set_arc(Arc::clone(&equal_while_mounted));
    assert!(Arc::ptr_eq(&query_atom.value_arc(), &previous_arc));

    // Unmount and wait past STORE_UNMOUNT_DELAY
    unsub.unsubscribe();
    flush_timers(1000).await;

    // After unmount, the equality gate is cleaned up so a new equal Arc replaces the stored one
    let equal_after_unmount: Arc<AuthQueryState<Value>> = Arc::new((*previous_arc).clone());
    query_atom.set_arc(Arc::clone(&equal_after_unmount));
    assert!(Arc::ptr_eq(&query_atom.value_arc(), &equal_after_unmount));
}

#[tokio::test(start_paused = true)]
async fn should_preserve_stale_data_on_500_server_error() {
    let return_500 = Arc::new(AtomicBool::new(false));
    let r500 = Arc::clone(&return_500);
    let env = ClientEnvironment::browser();

    let client = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .environment(env.clone())
            .plugin(TestClientPlugin::new(env))
            .transport(FnTransport::new(move |req| {
                let fail = r500.load(Ordering::SeqCst);
                let uri = req.uri().to_string();
                async move {
                    if fail && uri.contains("/get-session") {
                        return Ok(json_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            &json!({ "message": "Internal Server Error" }),
                        ));
                    }
                    Ok(json_response(
                        StatusCode::OK,
                        &json!({
                            "user": { "id": "1", "email": "test@test.com" },
                            "session": { "id": "session-1" }
                        }),
                    ))
                }
            })),
    )
    .unwrap();

    let session = client.use_session();
    let _unsub = session.listen(|_, _| {});
    flush_timers(10).await;
    assert_eq!(
        session.get().data.as_ref().unwrap().user_value().unwrap()["email"],
        json!("test@test.com")
    );

    return_500.store(true, Ordering::SeqCst);
    session.get().refetch(None).await;
    flush_timers(10).await;

    // Stale data should be preserved on 500
    assert_eq!(
        session.get().data.as_ref().unwrap().user_value().unwrap()["email"],
        json!("test@test.com")
    );
}

#[tokio::test(start_paused = true)]
async fn should_preserve_session_data_reference_when_refetch_returns_identical_data() {
    let env = ClientEnvironment::browser();
    let client = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .environment(env.clone())
            .plugin(TestClientPlugin::new(env))
            .transport(FnTransport::new(|_req| async {
                Ok(json_response(
                    StatusCode::OK,
                    &json!({
                        "user": { "id": "1", "email": "test@test.com" },
                        "session": { "id": "session-1" }
                    }),
                ))
            })),
    )
    .unwrap();

    let session = client.use_session();
    let _unsub = session.listen(|_, _| {});
    flush_timers(10).await;

    let initial_data = session.get().data.expect("initial session data");

    session.get().refetch(None).await;
    flush_timers(10).await;

    let refetched_data = session.get().data.expect("refetched session data");
    assert!(Arc::ptr_eq(&initial_data, &refetched_data));
}

#[tokio::test(start_paused = true)]
async fn should_allow_an_unmounted_session_request_to_settle() {
    let (tx, rx) = oneshot::channel::<Response<Bytes>>();
    let rx_slot = Arc::new(Mutex::new(Some(rx)));
    let captured_signal: Arc<Mutex<Option<AbortSignal>>> = Arc::new(Mutex::new(None));
    let sig_c = Arc::clone(&captured_signal);

    let fetcher = FetchClient::new(
        "http://localhost:3000",
        Arc::new(FnTransport::new(move |req| {
            *sig_c.lock().unwrap() = req.extensions().get::<AbortSignal>().cloned();
            let rx_opt = rx_slot.lock().unwrap().take();
            async move { Ok(rx_opt.unwrap().await.unwrap()) }
        })),
        FetchOptions::default(),
        Vec::new(),
    );

    let bundle = get_session_atom(
        fetcher,
        SessionOptions::default(),
        ClientEnvironment::browser(),
    );

    let unsub = bundle.session.listen(|_, _| {});
    flush_timers(1).await;

    assert!(bundle.session.get().is_pending);
    assert!(bundle.session.get().is_refetching);

    unsub.unsubscribe();
    flush_timers(STORE_UNMOUNT_DELAY.as_millis() as u64).await;

    assert!(
        !captured_signal
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .is_aborted()
    );
    assert!(bundle.session.get().is_pending);
    assert!(bundle.session.get().is_refetching);

    let _ = tx.send(json_response(
        StatusCode::OK,
        &json!({ "session": null, "user": null }),
    ));
    flush_timers(10).await;

    assert!(!bundle.session.get().is_pending);
    assert!(!bundle.session.get().is_refetching);
}

#[tokio::test(start_paused = true)]
async fn should_abort_a_session_request_superseded_by_refetch() {
    struct PendingReq {
        tx: oneshot::Sender<Response<Bytes>>,
        signal: Option<AbortSignal>,
    }
    let requests: Arc<Mutex<Vec<PendingReq>>> = Arc::new(Mutex::new(Vec::new()));
    let reqs_c = Arc::clone(&requests);

    let fetcher = FetchClient::new(
        "http://localhost:3000",
        Arc::new(FnTransport::new(move |req| {
            let signal = req.extensions().get::<AbortSignal>().cloned();
            let (tx, rx) = oneshot::channel();
            reqs_c.lock().unwrap().push(PendingReq { tx, signal });
            async move { Ok(rx.await.unwrap()) }
        })),
        FetchOptions::default(),
        Vec::new(),
    );

    let bundle = get_session_atom(
        fetcher,
        SessionOptions::default(),
        ClientEnvironment::browser(),
    );
    let unsub = bundle.session.listen(|_, _| {});
    flush_timers(1).await;

    let refetch_fut = bundle.session.get().refetch(None);
    flush_timers(1).await;

    {
        let guard = requests.lock().unwrap();
        assert_eq!(guard.len(), 2);
        assert!(guard[0].signal.as_ref().unwrap().is_aborted());
        assert!(!guard[1].signal.as_ref().unwrap().is_aborted());
    }

    for r in requests.lock().unwrap().drain(..) {
        let _ = r.tx.send(json_response(
            StatusCode::OK,
            &json!({ "session": null, "user": null }),
        ));
    }
    refetch_fut.await;
    unsub.unsubscribe();
}

#[tokio::test(start_paused = true)]
async fn should_let_a_listener_refetch_supersede_the_current_session_request() {
    struct PendingReq {
        tx: oneshot::Sender<Response<Bytes>>,
        signal: Option<AbortSignal>,
    }
    let requests: Arc<Mutex<Vec<PendingReq>>> = Arc::new(Mutex::new(Vec::new()));
    let reqs_c = Arc::clone(&requests);

    let fetcher = FetchClient::new(
        "http://localhost:3000",
        Arc::new(FnTransport::new(move |req| {
            let signal = req.extensions().get::<AbortSignal>().cloned();
            let (tx, rx) = oneshot::channel();
            reqs_c.lock().unwrap().push(PendingReq { tx, signal });
            async move { Ok(rx.await.unwrap()) }
        })),
        FetchOptions::default(),
        Vec::new(),
    );

    let bundle = get_session_atom(
        fetcher,
        SessionOptions::default(),
        ClientEnvironment::browser(),
    );

    type BoxUnitFut = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;
    let refetch_holder: Arc<Mutex<Option<BoxUnitFut>>> = Arc::new(Mutex::new(None));
    let holder_c = Arc::clone(&refetch_holder);

    let unsub = bundle.session.listen(move |current, _| {
        let mut guard = holder_c.lock().unwrap();
        if current.is_refetching && guard.is_none() {
            *guard = Some(current.refetch(None));
        }
    });

    flush_timers(1).await;

    {
        let guard = requests.lock().unwrap();
        assert_eq!(guard.len(), 1);
        assert!(!guard[0].signal.as_ref().unwrap().is_aborted());
    }

    let first = requests.lock().unwrap().remove(0);
    let _ = first.tx.send(json_response(
        StatusCode::OK,
        &json!({ "session": null, "user": null }),
    ));
    let fut = refetch_holder
        .lock()
        .unwrap()
        .take()
        .expect("Listener refetch was not triggered");
    fut.await;
    unsub.unsubscribe();
}

#[tokio::test(start_paused = true)]
async fn should_revalidate_session_after_a_settled_request_is_remounted() {
    let fetch_count = Arc::new(AtomicUsize::new(0));
    let fc = Arc::clone(&fetch_count);

    let fetcher = FetchClient::new(
        "http://localhost:3000",
        Arc::new(FnTransport::new(move |_req| {
            fc.fetch_add(1, Ordering::SeqCst);
            async {
                Ok(json_response(
                    StatusCode::OK,
                    &json!({ "session": null, "user": null }),
                ))
            }
        })),
        FetchOptions::default(),
        Vec::new(),
    );

    let bundle = get_session_atom(
        fetcher,
        SessionOptions::default(),
        ClientEnvironment::browser(),
    );

    let unsub1 = bundle.session.listen(|_, _| {});
    flush_timers(10).await;
    assert_eq!(fetch_count.load(Ordering::SeqCst), 1);

    unsub1.unsubscribe();
    flush_timers(STORE_UNMOUNT_DELAY.as_millis() as u64).await;

    let unsub2 = bundle.session.listen(|_, _| {});
    flush_timers(10).await;
    assert_eq!(fetch_count.load(Ordering::SeqCst), 2);

    unsub2.unsubscribe();
}

#[tokio::test(start_paused = true)]
async fn should_deduplicate_initial_session_request_across_suspense_retries() {
    struct PendingReq {
        tx: oneshot::Sender<Response<Bytes>>,
        signal: Option<AbortSignal>,
    }
    let requests: Arc<Mutex<Vec<PendingReq>>> = Arc::new(Mutex::new(Vec::new()));
    let reqs_c = Arc::clone(&requests);

    let client = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .environment(ClientEnvironment::browser())
            .transport(FnTransport::new(move |req| {
                let signal = req.extensions().get::<AbortSignal>().cloned();
                let (tx, rx) = oneshot::channel();
                reqs_c.lock().unwrap().push(PendingReq { tx, signal });
                async move { Ok(rx.await.unwrap()) }
            })),
    )
    .unwrap();

    // First mount -> starts in-flight request, then Suspense unmounts it
    let unsub1 = client.use_session().listen(|_, _| {});
    flush_timers(1).await;
    unsub1.unsubscribe();
    flush_timers(STORE_UNMOUNT_DELAY.as_millis() as u64).await;

    // Suspense retries mount while first request is still in flight -> reuses it
    let unsub2 = client.use_session().listen(|_, _| {});
    flush_timers(1).await;

    let observed: Vec<bool> = requests
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.signal.as_ref().is_some_and(AbortSignal::is_aborted))
        .collect();

    unsub2.unsubscribe();
    for r in requests.lock().unwrap().drain(..) {
        let _ = r.tx.send(json_response(
            StatusCode::OK,
            &json!({ "session": null, "user": null }),
        ));
    }
    flush_timers(1).await;

    assert_eq!(observed, vec![false]);
}

#[tokio::test(start_paused = true)]
async fn should_not_refetch_a_settled_session_request_on_a_suspense_retry() {
    let request_count = Arc::new(AtomicUsize::new(0));
    let rc = Arc::clone(&request_count);
    let (tx, rx) = oneshot::channel::<Response<Bytes>>();
    let first_rx = Arc::new(Mutex::new(Some(rx)));

    let client = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .environment(ClientEnvironment::browser())
            .transport(FnTransport::new(move |_req| {
                let n = rc.fetch_add(1, Ordering::SeqCst) + 1;
                let rx_opt = if n == 1 {
                    first_rx.lock().unwrap().take()
                } else {
                    None
                };
                async move {
                    if let Some(rx) = rx_opt {
                        Ok(rx.await.unwrap())
                    } else {
                        Ok(json_response(
                            StatusCode::OK,
                            &json!({ "session": null, "user": null }),
                        ))
                    }
                }
            })),
    )
    .unwrap();

    // Initial mount then Suspense unmount
    let unsub1 = client.use_session().listen(|_, _| {});
    flush_timers(1).await;
    unsub1.unsubscribe();
    flush_timers(STORE_UNMOUNT_DELAY.as_millis() as u64).await;

    // In-flight request settles right before Suspense retries
    let _ = tx.send(json_response(
        StatusCode::OK,
        &json!({ "session": null, "user": null }),
    ));
    flush_timers(0).await;
    assert!(!client.use_session().get().is_pending);

    // Suspense retries within the dedupe window -> does not refetch
    let unsub2 = client.use_session().listen(|_, _| {});
    flush_timers(0).await;

    assert_eq!(request_count.load(Ordering::SeqCst), 1);
    unsub2.unsubscribe();
}

#[tokio::test(start_paused = true)]
async fn should_retry_a_failed_session_request_on_remount() {
    let fetch_count = Arc::new(AtomicUsize::new(0));
    let fc = Arc::clone(&fetch_count);
    let (tx, rx) = oneshot::channel::<Response<Bytes>>();
    let first_rx = Arc::new(Mutex::new(Some(rx)));

    let fetcher = FetchClient::new(
        "http://localhost:3000",
        Arc::new(FnTransport::new(move |_req| {
            let n = fc.fetch_add(1, Ordering::SeqCst) + 1;
            let rx_opt = if n == 1 {
                first_rx.lock().unwrap().take()
            } else {
                None
            };
            async move {
                if let Some(rx) = rx_opt {
                    Ok(rx.await.unwrap())
                } else {
                    Ok(json_response(
                        StatusCode::OK,
                        &json!({ "session": null, "user": null }),
                    ))
                }
            }
        })),
        FetchOptions::default(),
        Vec::new(),
    );

    let bundle = get_session_atom(
        fetcher,
        SessionOptions::default(),
        ClientEnvironment::browser(),
    );

    let unsub1 = bundle.session.listen(|_, _| {});
    flush_timers(1).await;
    unsub1.unsubscribe();
    flush_timers(STORE_UNMOUNT_DELAY.as_millis() as u64).await;

    let _ = tx.send(json_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        &json!({ "message": "Internal Server Error" }),
    ));
    flush_timers(0).await;

    let unsub2 = bundle.session.listen(|_, _| {});
    flush_timers(1).await;

    assert_eq!(fetch_count.load(Ordering::SeqCst), 2);
    unsub2.unsubscribe();
}

#[tokio::test(start_paused = true)]
async fn should_retry_an_incomplete_session_refresh_on_remount() {
    let methods: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let methods_c = Arc::clone(&methods);
    let (tx, rx) = oneshot::channel::<Response<Bytes>>();
    let first_rx = Arc::new(Mutex::new(Some(rx)));

    let fetcher = FetchClient::new(
        "http://localhost:3000",
        Arc::new(FnTransport::new(move |req| {
            let method = req.method().as_str().to_string();
            let count = {
                let mut g = methods_c.lock().unwrap();
                g.push(method.clone());
                g.len()
            };
            let rx_opt = if count == 1 {
                first_rx.lock().unwrap().take()
            } else {
                None
            };
            async move {
                if let Some(rx) = rx_opt {
                    return Ok(rx.await.unwrap());
                }
                if method == "POST" {
                    return Err(ClientError::Network("Session refresh failed".to_string()));
                }
                Ok(json_response(
                    StatusCode::OK,
                    &json!({ "session": null, "user": null }),
                ))
            }
        })),
        FetchOptions::default(),
        Vec::new(),
    );

    let bundle = get_session_atom(
        fetcher,
        SessionOptions::default(),
        ClientEnvironment::browser(),
    );

    let unsub1 = bundle.session.listen(|_, _| {});
    flush_timers(1).await;
    unsub1.unsubscribe();
    flush_timers(STORE_UNMOUNT_DELAY.as_millis() as u64).await;

    let expires = (Utc::now() + chrono::Duration::seconds(60)).to_rfc3339();
    let _ = tx.send(json_response(
        StatusCode::OK,
        &json!({
            "needsRefresh": true,
            "session": { "id": "session-1", "expiresAt": expires },
            "user": { "id": "user-1" }
        }),
    ));
    flush_timers(1).await;
    assert_eq!(
        bundle
            .session
            .get()
            .data
            .as_ref()
            .unwrap()
            .session_value()
            .unwrap()["id"],
        json!("session-1")
    );

    let unsub2 = bundle.session.listen(|_, _| {});
    flush_timers(1).await;

    assert_eq!(*methods.lock().unwrap(), vec!["GET", "POST", "GET"]);
    unsub2.unsubscribe();
}

#[tokio::test(start_paused = true)]
async fn should_send_the_session_refresh_post_as_json() {
    struct RecordedReq {
        method: String,
        content_type: Option<String>,
        body: String,
    }
    let recorded: Arc<Mutex<Vec<RecordedReq>>> = Arc::new(Mutex::new(Vec::new()));
    let rec_c = Arc::clone(&recorded);

    let fetcher = FetchClient::new(
        "http://localhost:3000",
        Arc::new(FnTransport::new(move |req| {
            let method = req.method().as_str().to_string();
            let content_type = req
                .headers()
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let body = String::from_utf8_lossy(req.body()).into_owned();
            rec_c.lock().unwrap().push(RecordedReq {
                method: method.clone(),
                content_type,
                body,
            });
            async move {
                if method == "POST" {
                    return Ok(json_response(
                        StatusCode::OK,
                        &json!({ "session": null, "user": null }),
                    ));
                }
                let expires = (Utc::now() + chrono::Duration::seconds(60)).to_rfc3339();
                Ok(json_response(
                    StatusCode::OK,
                    &json!({
                        "needsRefresh": true,
                        "session": { "id": "session-1", "expiresAt": expires },
                        "user": { "id": "user-1" }
                    }),
                ))
            }
        })),
        FetchOptions::default(),
        Vec::new(),
    );

    let bundle = get_session_atom(
        fetcher,
        SessionOptions::default(),
        ClientEnvironment::browser(),
    );

    let unsub = bundle.session.listen(|_, _| {});
    flush_timers(10).await;
    unsub.unsubscribe();

    let guard = recorded.lock().unwrap();
    let refresh = guard
        .iter()
        .find(|r| r.method == "POST")
        .expect("refresh POST request");
    assert_eq!(refresh.content_type.as_deref(), Some("application/json"));
    assert_eq!(refresh.body, "{}");
}

#[tokio::test(start_paused = true)]
async fn should_revalidate_after_the_session_signal_changes() {
    let fetch_count = Arc::new(AtomicUsize::new(0));
    let fc = Arc::clone(&fetch_count);
    let (tx, rx) = oneshot::channel::<Response<Bytes>>();
    let first_rx = Arc::new(Mutex::new(Some(rx)));

    let fetcher = FetchClient::new(
        "http://localhost:3000",
        Arc::new(FnTransport::new(move |_req| {
            let n = fc.fetch_add(1, Ordering::SeqCst) + 1;
            let rx_opt = if n == 1 {
                first_rx.lock().unwrap().take()
            } else {
                None
            };
            async move {
                if let Some(rx) = rx_opt {
                    Ok(rx.await.unwrap())
                } else {
                    Ok(json_response(
                        StatusCode::OK,
                        &json!({ "session": null, "user": null }),
                    ))
                }
            }
        })),
        FetchOptions::default(),
        Vec::new(),
    );

    let bundle = get_session_atom(
        fetcher,
        SessionOptions::default(),
        ClientEnvironment::browser(),
    );

    let unsub1 = bundle.session.listen(|_, _| {});
    flush_timers(1).await;
    unsub1.unsubscribe();
    flush_timers(STORE_UNMOUNT_DELAY.as_millis() as u64).await;

    let _ = tx.send(json_response(
        StatusCode::OK,
        &json!({ "session": null, "user": null }),
    ));
    flush_timers(0).await;
    bundle.session_signal.set(!bundle.session_signal.get());

    let unsub2 = bundle.session.listen(|_, _| {});
    flush_timers(1).await;

    assert_eq!(fetch_count.load(Ordering::SeqCst), 2);
    unsub2.unsubscribe();
}

#[tokio::test(start_paused = true)]
async fn should_avoid_extra_post_focus_session_fetch_when_refreshed_payload_is_unchanged() {
    let fetch_call_count = Arc::new(AtomicUsize::new(0));
    let fcc = Arc::clone(&fetch_call_count);

    let bc = Arc::new(DefaultBroadcastChannel::default());
    let fm = Arc::new(DefaultFocusManager::new());
    let om = Arc::new(DefaultOnlineManager::new());
    let env = ClientEnvironment::with_managers(
        false,
        bc as Arc<dyn BroadcastChannel>,
        Arc::clone(&fm) as Arc<dyn FocusManager>,
        om as Arc<dyn OnlineManager>,
    );

    let client = create_auth_client(
        ClientOptions::new()
            .base_url("http://localhost:3000")
            .environment(env.clone())
            .plugin(TestClientPlugin::new(env))
            .session_options(SessionOptions {
                refetch_on_window_focus: true,
                ..Default::default()
            })
            .transport(FnTransport::new(move |_req| {
                fcc.fetch_add(1, Ordering::SeqCst);
                async {
                    Ok(json_response(
                        StatusCode::OK,
                        &json!({
                            "user": { "id": "1", "email": "test@test.com" },
                            "session": { "id": "session-1" }
                        }),
                    ))
                }
            })),
    )
    .unwrap();

    let session = client.use_session();
    let _unsub = session.listen(|_, _| {});
    flush_timers(10).await;

    let initial_data = session.get().data.expect("initial session");
    assert_eq!(fetch_call_count.load(Ordering::SeqCst), 1);

    fm.set_focused(true);
    flush_timers(10).await;

    // Only 2 fetches: initial + focus refetch (no double-fetch)
    assert_eq!(fetch_call_count.load(Ordering::SeqCst), 2);
    let after_focus = session.get().data.expect("post-focus session");
    assert!(Arc::ptr_eq(&initial_data, &after_focus));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_flight_wait_never_hangs_under_concurrency_or_panics() {
    // 1. Stress concurrent refetches & waiters across multiple worker threads (H3 lost-wakeup guard)
    let counter = Arc::new(AtomicUsize::new(0));
    let counter_c = Arc::clone(&counter);
    let fetcher = FetchClient::new(
        "http://localhost:3000",
        Arc::new(FnTransport::new(move |_req| {
            let n = counter_c.fetch_add(1, Ordering::SeqCst);
            async move {
                tokio::task::yield_now().await;
                Ok(json_response(
                    StatusCode::OK,
                    &json!({ "user": { "id": format!("u-{n}") }, "session": { "id": format!("s-{n}") } }),
                ))
            }
        })),
        FetchOptions::default(),
        Vec::new(),
    );

    let bundle = get_session_atom(
        fetcher,
        SessionOptions::default(),
        ClientEnvironment::browser(),
    );

    let stress = async {
        let mut tasks = Vec::new();
        for _ in 0..64 {
            let session = bundle.session.clone();
            tasks.push(tokio::spawn(async move {
                session.get().refetch(None).await;
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
    };
    tokio::time::timeout(Duration::from_secs(5), stress)
        .await
        .expect("SessionFlight::wait() hung under multithreaded concurrency");

    // 2. Panicking transport must still settle waiters cleanly via Drop guard
    let panic_fetcher = FetchClient::new(
        "http://localhost:3000",
        Arc::new(FnTransport::new(|_req| async move {
            panic!("simulated transport panic");
        })),
        FetchOptions::default(),
        Vec::new(),
    );
    let panic_bundle = get_session_atom(
        panic_fetcher,
        SessionOptions::default(),
        ClientEnvironment::browser(),
    );
    tokio::time::timeout(
        Duration::from_secs(2),
        panic_bundle.session.get().refetch(None),
    )
    .await
    .expect("SessionFlight::wait() hung after panicking transport");
}

#[tokio::test]
async fn real_transport_cancellation_drops_superseded_request_and_prevents_cookie_mutation() {
    use axum::Json;
    use axum::Router;
    use axum::http::header::SET_COOKIE;
    use axum::routing::get;
    use better_auth_client::ReqwestTransport;
    use tokio::net::TcpListener;

    // 1. Unit cancellation test: verify in-flight transport future is actively dropped immediately
    let dropped_first = Arc::new(AtomicBool::new(false));
    let dropped_first_c = Arc::clone(&dropped_first);
    let call_num = Arc::new(AtomicUsize::new(0));
    let call_num_c = Arc::clone(&call_num);
    let (started_tx, started_rx) = oneshot::channel::<()>();
    let started_slot = Arc::new(Mutex::new(Some(started_tx)));

    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let fetcher = FetchClient::new(
        "http://localhost:3000",
        Arc::new(FnTransport::new(move |_req| {
            let n = call_num_c.fetch_add(1, Ordering::SeqCst);
            let started = if n == 0 {
                started_slot.lock().unwrap().take()
            } else {
                None
            };
            let drop_flag = if n == 0 {
                Some(DropFlag(Arc::clone(&dropped_first_c)))
            } else {
                None
            };
            async move {
                let _guard = drop_flag;
                if let Some(tx) = started {
                    let _ = tx.send(());
                    // Hang forever unless cancelled via tokio::select!
                    std::future::pending::<()>().await;
                }
                Ok(json_response(
                    StatusCode::OK,
                    &json!({ "user": { "id": "fresh-user" }, "session": { "id": "fresh-sess" } }),
                ))
            }
        })),
        FetchOptions::default(),
        Vec::new(),
    );

    let bundle = get_session_atom(
        fetcher,
        SessionOptions::default(),
        ClientEnvironment::browser(),
    );

    let first_fut = bundle.session.get().refetch(None);
    started_rx.await.unwrap();
    assert!(!dropped_first.load(Ordering::SeqCst));

    // Superseding refetch immediately cancels and drops the in-flight first request
    let second_fut = bundle.session.get().refetch(None);
    tokio::time::timeout(Duration::from_secs(2), async {
        first_fut.await;
        second_fut.await;
    })
    .await
    .expect("superseded fetch should settle immediately upon cancellation");

    assert!(
        dropped_first.load(Ordering::SeqCst),
        "superseded transport future was NOT dropped via real cancellation"
    );
    assert_eq!(
        bundle.session.get().data.unwrap().user_value().unwrap()["id"],
        json!("fresh-user")
    );

    // 2. Real ReqwestTransport + axum test: superseded request returning Set-Cookie NEVER mutates cookie jar
    let req_idx = Arc::new(AtomicUsize::new(0));
    let req_idx_c = Arc::clone(&req_idx);
    let (req1_entered_tx, req1_entered_rx) = oneshot::channel::<()>();
    let req1_entered = Arc::new(Mutex::new(Some(req1_entered_tx)));

    let app = Router::new().route(
        "/api/auth/get-session",
        get(move || {
            let idx = req_idx_c.fetch_add(1, Ordering::SeqCst);
            let entered = if idx == 0 {
                req1_entered.lock().unwrap().take()
            } else {
                None
            };
            async move {
                let mut headers = axum::http::HeaderMap::new();
                if idx == 0 {
                    if let Some(tx) = entered {
                        let _ = tx.send(());
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    headers.insert(
                        SET_COOKIE,
                        "stale_cookie=must_not_persist; Path=/".parse().unwrap(),
                    );
                    (
                        headers,
                        Json(json!({ "user": { "id": "stale-user" }, "session": { "id": "s0" } })),
                    )
                } else {
                    headers.insert(
                        SET_COOKIE,
                        "fresh_cookie=good_value; Path=/".parse().unwrap(),
                    );
                    (
                        headers,
                        Json(json!({ "user": { "id": "winner-user" }, "session": { "id": "s1" } })),
                    )
                }
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let transport = ReqwestTransport::builder()
        .persist_cookies(true)
        .build()
        .unwrap();
    let client = create_auth_client(
        ClientOptions::new()
            .base_url(format!("http://{addr}"))
            .transport(transport.clone()),
    )
    .unwrap();

    let session = client.use_session();
    let f1 = session.get().refetch(None);
    req1_entered_rx.await.unwrap();

    let f2 = session.get().refetch(None);
    f2.await;
    f1.await;

    // Wait past req1's sleep to ensure late response could never sneak in
    tokio::time::sleep(Duration::from_millis(300)).await;

    let cookies = transport.stored_cookies();
    assert_eq!(
        cookies.get("fresh_cookie").map(String::as_str),
        Some("good_value")
    );
    assert!(
        !cookies.contains_key("stale_cookie"),
        "cancelled request mutated the cookie jar!"
    );
    assert_eq!(
        session.get().data.unwrap().user_value().unwrap()["id"],
        json!("winner-user")
    );

    server.abort();
}

#[tokio::test(start_paused = true)]
async fn unmounted_and_mounted_then_unmounted_clients_drop_cleanly_without_arc_cycles() {
    struct DropCounter(Arc<AtomicUsize>);
    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    // Case 1: Never-mounted AuthClient drops cleanly
    let drops_unmounted = Arc::new(AtomicUsize::new(0));
    let weak_unmounted = {
        let counter = Arc::new(DropCounter(Arc::clone(&drops_unmounted)));
        let client = create_auth_client(
            ClientOptions::new()
                .base_url("http://localhost:3000")
                .environment(ClientEnvironment::browser())
                .transport(FnTransport::new(move |_req| {
                    let _keep = Arc::clone(&counter);
                    async {
                        Ok(json_response(
                            StatusCode::OK,
                            &json!({ "session": null, "user": null }),
                        ))
                    }
                })),
        )
        .unwrap();
        client.use_session().downgrade()
    };
    assert!(weak_unmounted.upgrade().is_none());
    assert_eq!(drops_unmounted.load(Ordering::SeqCst), 1);

    // Case 2: Mounted-then-unmounted AuthClient drops cleanly (including SessionRefreshManager & listeners)
    let drops_mounted = Arc::new(AtomicUsize::new(0));
    let weak_mounted = {
        let counter = Arc::new(DropCounter(Arc::clone(&drops_mounted)));
        let client = create_auth_client(
            ClientOptions::new()
                .base_url("http://localhost:3000")
                .environment(ClientEnvironment::browser())
                .session_options(SessionOptions {
                    refetch_interval: 10,
                    refetch_on_window_focus: true,
                    refetch_when_offline: false,
                })
                .transport(FnTransport::new(move |_req| {
                    let _keep = Arc::clone(&counter);
                    async {
                        Ok(json_response(
                            StatusCode::OK,
                            &json!({ "user": { "id": "1" }, "session": { "id": "s1" } }),
                        ))
                    }
                })),
        )
        .unwrap();

        let session = client.use_session();
        let unsub = session.listen(|_, _| {});
        flush_timers(20).await;
        assert!(session.get().data.is_some());
        unsub.unsubscribe();
        flush_timers(STORE_UNMOUNT_DELAY.as_millis() as u64 + 10).await;
        session.downgrade()
    };
    assert!(
        weak_mounted.upgrade().is_none(),
        "mounted-then-unmounted session atom leaked via Arc cycle"
    );
    assert_eq!(
        drops_mounted.load(Ordering::SeqCst),
        1,
        "mounted-then-unmounted client transport was not dropped"
    );

    // Case 3: use_auth_query atom drops cleanly after mount + unmount
    let drops_query = Arc::new(AtomicUsize::new(0));
    let signal = Atom::new(false);
    let weak_query = {
        let counter = Arc::new(DropCounter(Arc::clone(&drops_query)));
        let fetcher = FetchClient::new(
            "http://localhost:3000",
            Arc::new(FnTransport::new(move |_req| {
                let _keep = Arc::clone(&counter);
                async { Ok(json_response(StatusCode::OK, &json!({ "ok": true }))) }
            })),
            FetchOptions::default(),
            Vec::new(),
        );
        let q = use_auth_query::<Value>(
            vec![signal.clone()],
            "/item",
            fetcher,
            None,
            ClientEnvironment::browser(),
        );
        let unsub = q.listen(|_, _| {});
        flush_timers(20).await;
        unsub.unsubscribe();
        flush_timers(STORE_UNMOUNT_DELAY.as_millis() as u64 + 10).await;
        q.downgrade()
    };
    assert!(weak_query.upgrade().is_none());
    assert_eq!(drops_query.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn atomic_latest_request_commit_prevents_stale_overwrite_under_multithreaded_interleaving() {
    let seq = Arc::new(AtomicUsize::new(0));
    let seq_c = Arc::clone(&seq);

    let fetcher = FetchClient::new(
        "http://localhost:3000",
        Arc::new(FnTransport::new(move |_req| {
            let n = seq_c.fetch_add(1, Ordering::SeqCst) + 1;
            async move {
                // Earlier requests sleep longer so they deliberately finish AFTER later ones
                let delay_ms = 80_u64.saturating_sub((n as u64) * 3);
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                Ok(json_response(StatusCode::OK, &json!({ "version": n })))
            }
        })),
        FetchOptions::default(),
        Vec::new(),
    );

    let query = use_auth_query::<Value>(
        vec![Atom::new(false)],
        "/versioned",
        fetcher,
        Some(FetchOptions::new().method(Method::GET).into()),
        ClientEnvironment::browser(),
    );

    let mut handles = Vec::new();
    for _ in 0..20 {
        let q = query.clone();
        handles.push(tokio::spawn(async move {
            q.get().refetch(None).await;
        }));
        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    // Final request launched strictly after all earlier ones must win
    tokio::time::sleep(Duration::from_millis(5)).await;
    let final_handle = {
        let q = query.clone();
        tokio::spawn(async move {
            q.get().refetch(None).await;
        })
    };

    final_handle.await.unwrap();
    for h in handles {
        h.await.unwrap();
    }

    let final_version = query.get().data.unwrap()["version"].as_u64().unwrap();
    assert_eq!(
        final_version, 21,
        "stale out-of-order response overwrote the latest committed version"
    );
}

#[tokio::test(start_paused = true)]
async fn use_auth_query_surfaces_deserialization_errors_instead_of_ok_none() {
    #[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
    struct ExpectedProfile {
        id: u64,
        name: String,
    }

    let fetcher = FetchClient::new(
        "http://localhost:3000",
        Arc::new(FnTransport::fixed_json(json!({
            "id": "not-a-number",
            "unexpected": true
        }))),
        FetchOptions::default(),
        Vec::new(),
    );

    let query = use_auth_query::<ExpectedProfile>(
        vec![Atom::new(false)],
        "/profile",
        fetcher,
        None,
        ClientEnvironment::browser(),
    );

    query.get().refetch(None).await;
    let state = query.get();
    assert!(state.data.is_none());
    let err = state
        .error
        .expect("deserialization failure must surface as FetchError instead of Ok(None)");
    assert!(
        err.message.as_deref().unwrap_or("").contains("Parse error"),
        "unexpected error message: {err:?}"
    );
    assert!(!state.is_pending);
    assert!(!state.is_refetching);
}
