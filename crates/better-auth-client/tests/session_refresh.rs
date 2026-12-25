//! Faithful port of `packages/better-auth/src/client/session-refresh.test.ts`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use better_auth_client::{
    Atom, BroadcastChannel, BroadcastTrigger, ClientEnvironment, DefaultBroadcastChannel,
    DefaultFocusManager, DefaultOnlineManager, FocusManager, OnlineManager, SessionOptions,
    SessionRefreshEvent, SessionRefreshOptions, StorageEvent, create_session_refresh_manager,
};
use serde_json::json;

fn make_env() -> (
    ClientEnvironment,
    Arc<DefaultBroadcastChannel>,
    Arc<DefaultFocusManager>,
    Arc<DefaultOnlineManager>,
) {
    let bc = Arc::new(DefaultBroadcastChannel::default());
    let fm = Arc::new(DefaultFocusManager::new());
    let om = Arc::new(DefaultOnlineManager::new());
    let env = ClientEnvironment::with_managers(
        false,
        Arc::clone(&bc) as Arc<dyn BroadcastChannel>,
        Arc::clone(&fm) as Arc<dyn better_auth_client::FocusManager>,
        Arc::clone(&om) as Arc<dyn OnlineManager>,
    );
    (env, bc, fm, om)
}

fn counting_fetch() -> (
    Arc<AtomicUsize>,
    better_auth_client::session_refresh::FetchSessionFn,
) {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = Arc::clone(&calls);
    let f: better_auth_client::session_refresh::FetchSessionFn = Arc::new(move || {
        let c = Arc::clone(&calls_c);
        Box::pin(async move {
            c.fetch_add(1, Ordering::SeqCst);
        })
    });
    (calls, f)
}

async fn flush() {
    for _ in 0..5 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn should_call_fetch_session_when_refetch_interval_fires() {
    let (env, _, _, _) = make_env();
    let session_signal = Atom::new(false);
    let (calls, fetch_session) = counting_fetch();

    let manager = create_session_refresh_manager(SessionRefreshOptions {
        fetch_session,
        should_poll_session: None,
        session_signal,
        session_options: SessionOptions {
            refetch_interval: 5,
            ..Default::default()
        },
        environment: env,
    });

    manager.init();
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    tokio::time::advance(Duration::from_secs(5)).await;
    flush().await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    tokio::time::advance(Duration::from_secs(5)).await;
    flush().await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    manager.cleanup();
}

#[tokio::test(start_paused = true)]
async fn should_not_poll_when_should_poll_session_returns_false() {
    let (env, _, _, _) = make_env();
    let session_signal = Atom::new(false);
    let (calls, fetch_session) = counting_fetch();

    let manager = create_session_refresh_manager(SessionRefreshOptions {
        fetch_session,
        should_poll_session: Some(Arc::new(|| false)),
        session_signal,
        session_options: SessionOptions {
            refetch_interval: 5,
            ..Default::default()
        },
        environment: env,
    });

    manager.init();
    tokio::time::advance(Duration::from_secs(5)).await;
    flush().await;
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    manager.cleanup();
}

#[tokio::test(start_paused = true)]
async fn should_rate_limit_refetch_on_focus_if_a_session_request_was_made_recently() {
    let (env, _, _, _) = make_env();
    let session_signal = Atom::new(false);
    let (calls, fetch_session) = counting_fetch();

    let manager = create_session_refresh_manager(SessionRefreshOptions {
        fetch_session,
        should_poll_session: None,
        session_signal,
        session_options: SessionOptions {
            refetch_on_window_focus: true,
            ..Default::default()
        },
        environment: env,
    });

    manager.init();

    manager.trigger_refetch(SessionRefreshEvent::Poll);
    flush().await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    manager.trigger_refetch(SessionRefreshEvent::VisibilityChange);
    flush().await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    manager.cleanup();
}

#[tokio::test(start_paused = true)]
async fn should_allow_refetch_on_focus_after_rate_limit_window_expires() {
    let (env, _, _, _) = make_env();
    let session_signal = Atom::new(false);
    let (calls, fetch_session) = counting_fetch();

    let manager = create_session_refresh_manager(SessionRefreshOptions {
        fetch_session,
        should_poll_session: None,
        session_signal,
        session_options: SessionOptions {
            refetch_on_window_focus: true,
            ..Default::default()
        },
        environment: env,
    });

    manager.init();

    manager.trigger_refetch(SessionRefreshEvent::Poll);
    flush().await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    tokio::time::advance(Duration::from_secs(6)).await;

    manager.trigger_refetch(SessionRefreshEvent::VisibilityChange);
    flush().await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    manager.cleanup();
}

#[tokio::test(start_paused = true)]
async fn should_rate_limit_refetch_on_focus_even_after_a_visibilitychange_fetch() {
    let (env, _, _, _) = make_env();
    let session_signal = Atom::new(false);
    let (calls, fetch_session) = counting_fetch();

    let manager = create_session_refresh_manager(SessionRefreshOptions {
        fetch_session,
        should_poll_session: None,
        session_signal,
        session_options: SessionOptions {
            refetch_on_window_focus: true,
            ..Default::default()
        },
        environment: env,
    });

    manager.init();

    manager.trigger_refetch(SessionRefreshEvent::VisibilityChange);
    flush().await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    manager.trigger_refetch(SessionRefreshEvent::VisibilityChange);
    flush().await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    manager.cleanup();
}

#[tokio::test(start_paused = true)]
async fn should_not_refetch_when_offline_unless_refetch_when_offline_is_true() {
    let (env, _, _, om) = make_env();
    om.set_online(true);
    om.set_online(false);

    let session_signal = Atom::new(false);
    let (calls, fetch_session) = counting_fetch();

    let manager = create_session_refresh_manager(SessionRefreshOptions {
        fetch_session,
        should_poll_session: None,
        session_signal,
        session_options: SessionOptions {
            refetch_when_offline: false,
            ..Default::default()
        },
        environment: env.clone(),
    });

    assert!(!om.is_online());
    manager.trigger_refetch(SessionRefreshEvent::VisibilityChange);
    flush().await;
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    manager.cleanup();

    // When refetch_when_offline = true, refetch proceeds even offline
    let (calls2, fetch_session2) = counting_fetch();
    let manager2 = create_session_refresh_manager(SessionRefreshOptions {
        fetch_session: fetch_session2,
        should_poll_session: None,
        session_signal: Atom::new(false),
        session_options: SessionOptions {
            refetch_when_offline: true,
            ..Default::default()
        },
        environment: env,
    });
    manager2.trigger_refetch(SessionRefreshEvent::VisibilityChange);
    flush().await;
    assert_eq!(calls2.load(Ordering::SeqCst), 1);
    manager2.cleanup();
}

#[tokio::test(start_paused = true)]
async fn should_call_fetch_session_for_storage_events() {
    let (env, _, _, _) = make_env();
    let session_signal = Atom::new(false);
    let (calls, fetch_session) = counting_fetch();

    let manager = create_session_refresh_manager(SessionRefreshOptions {
        fetch_session,
        should_poll_session: None,
        session_signal,
        session_options: SessionOptions::default(),
        environment: env,
    });

    manager.init();
    manager.trigger_refetch(SessionRefreshEvent::Storage);
    flush().await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    manager.cleanup();
}

#[tokio::test(start_paused = true)]
async fn should_call_fetch_session_when_session_signal_is_flipped() {
    let (env, _, _, _) = make_env();
    let session_signal = Atom::new(false);
    let (calls, fetch_session) = counting_fetch();

    let manager = create_session_refresh_manager(SessionRefreshOptions {
        fetch_session,
        should_poll_session: None,
        session_signal: session_signal.clone(),
        session_options: SessionOptions::default(),
        environment: env,
    });

    manager.init();
    session_signal.set(!session_signal.get());
    flush().await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    manager.cleanup();
}

#[tokio::test(start_paused = true)]
async fn should_refetch_on_session_signal_even_when_offline() {
    let (env, _, _, om) = make_env();
    let session_signal = Atom::new(false);
    let (calls, fetch_session) = counting_fetch();

    let manager = create_session_refresh_manager(SessionRefreshOptions {
        fetch_session,
        should_poll_session: None,
        session_signal: session_signal.clone(),
        session_options: SessionOptions {
            refetch_when_offline: false,
            ..Default::default()
        },
        environment: env,
    });

    manager.init();
    om.set_online(false);
    assert!(!om.is_online());
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    session_signal.set(!session_signal.get());
    flush().await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    manager.cleanup();
}

#[tokio::test]
async fn should_broadcast_session_update_with_signout() {
    let (env, bc, _, _) = make_env();
    let (_calls, fetch_session) = counting_fetch();

    let manager = create_session_refresh_manager(SessionRefreshOptions {
        fetch_session,
        should_poll_session: None,
        session_signal: Atom::new(false),
        session_options: SessionOptions::default(),
        environment: env,
    });

    manager.init();
    manager.broadcast_session_update(BroadcastTrigger::SignOut);

    let posted = bc.posted_messages();
    assert_eq!(posted.len(), 1);
    assert_eq!(
        posted[0].data.as_ref().and_then(|d| d.trigger),
        Some(BroadcastTrigger::SignOut)
    );

    manager.cleanup();
}

#[tokio::test]
async fn should_broadcast_session_update_with_update_user() {
    let (env, bc, _, _) = make_env();
    let (_calls, fetch_session) = counting_fetch();

    let manager = create_session_refresh_manager(SessionRefreshOptions {
        fetch_session,
        should_poll_session: None,
        session_signal: Atom::new(false),
        session_options: SessionOptions::default(),
        environment: env,
    });

    manager.init();
    manager.broadcast_session_update(BroadcastTrigger::UpdateUser);

    let posted = bc.posted_messages();
    assert_eq!(posted.len(), 1);
    assert_eq!(
        posted[0].data.as_ref().and_then(|d| d.trigger),
        Some(BroadcastTrigger::UpdateUser)
    );

    manager.cleanup();
}

#[tokio::test(start_paused = true)]
async fn should_clean_up_all_subscriptions() {
    let (env, _, _, _) = make_env();
    let session_signal = Atom::new(false);
    let (calls, fetch_session) = counting_fetch();

    let manager = create_session_refresh_manager(SessionRefreshOptions {
        fetch_session,
        should_poll_session: None,
        session_signal: session_signal.clone(),
        session_options: SessionOptions {
            refetch_interval: 5,
            refetch_on_window_focus: true,
            ..Default::default()
        },
        environment: env,
    });

    manager.init();
    manager.cleanup();

    session_signal.set(!session_signal.get());
    tokio::time::advance(Duration::from_secs(10)).await;
    flush().await;
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn should_remove_global_setup_listeners_on_cleanup() {
    let (env, bc, _, _) = make_env();
    let session_signal = Atom::new(false);
    let (calls, fetch_session) = counting_fetch();

    let first_manager = create_session_refresh_manager(SessionRefreshOptions {
        fetch_session: Arc::clone(&fetch_session),
        should_poll_session: None,
        session_signal: session_signal.clone(),
        session_options: SessionOptions::default(),
        environment: env.clone(),
    });
    first_manager.init();
    first_manager.cleanup();

    let second_manager = create_session_refresh_manager(SessionRefreshOptions {
        fetch_session,
        should_poll_session: None,
        session_signal,
        session_options: SessionOptions::default(),
        environment: env,
    });
    second_manager.init();

    bc.dispatch_storage_event(&StorageEvent {
        key: "better-auth.message".to_string(),
        new_value: Some(
            json!({
                "event": "session",
                "data": { "trigger": "getSession" },
                "clientId": "test-client",
                "timestamp": 1
            })
            .to_string(),
        ),
    });
    flush().await;

    assert_eq!(calls.load(Ordering::SeqCst), 1);
    second_manager.cleanup();
}

#[tokio::test]
async fn cleans_up_after_the_dom_globals_are_torn_down() {
    let (env, bc, fm, om) = make_env();
    let (_calls, fetch_session) = counting_fetch();

    let manager = create_session_refresh_manager(SessionRefreshOptions {
        fetch_session,
        should_poll_session: None,
        session_signal: Atom::new(false),
        session_options: SessionOptions::default(),
        environment: env.clone(),
    });
    manager.init();

    // Simulate DOM teardown removing window & document globals
    env.set_server(true);
    bc.set_server(true);
    fm.set_server(true);
    om.set_server(true);

    // Must not panic and must cleanly remove every attached listener
    manager.cleanup();
    assert_eq!(bc.removed_setup_count(), 1);
    assert_eq!(fm.removed_setup_count(), 1);
    assert_eq!(om.removed_setup_count(), 1);
}

#[tokio::test(start_paused = true)]
async fn connectivity_on_remount_reads_connectivity_again_after_all_clients_unmounted() {
    let (env, _, _, om) = make_env();
    let (_, fetch1) = counting_fetch();
    let first = create_session_refresh_manager(SessionRefreshOptions {
        fetch_session: fetch1,
        should_poll_session: None,
        session_signal: Atom::new(false),
        session_options: SessionOptions::default(),
        environment: env.clone(),
    });
    first.init();
    first.cleanup();

    // Browser went offline while no listener was attached
    om.set_navigator_online(Some(false));

    let (calls2, fetch2) = counting_fetch();
    let second = create_session_refresh_manager(SessionRefreshOptions {
        fetch_session: fetch2,
        should_poll_session: None,
        session_signal: Atom::new(false),
        session_options: SessionOptions::default(),
        environment: env,
    });
    second.init();

    assert!(!om.is_online());
    second.trigger_refetch(SessionRefreshEvent::VisibilityChange);
    flush().await;
    assert_eq!(calls2.load(Ordering::SeqCst), 0);

    second.cleanup();
}

#[tokio::test(start_paused = true)]
async fn connectivity_on_remount_comes_back_online_without_fetching_during_setup() {
    let (env, _, _, om) = make_env();
    let (_, fetch1) = counting_fetch();
    let first = create_session_refresh_manager(SessionRefreshOptions {
        fetch_session: fetch1,
        should_poll_session: None,
        session_signal: Atom::new(false),
        session_options: SessionOptions::default(),
        environment: env.clone(),
    });
    first.init();
    om.dispatch_window_connectivity_event(false);
    assert!(!om.is_online());
    first.cleanup();

    // Browser came back online while no listener was attached
    om.set_navigator_online(Some(true));
    let listener_called = Arc::new(AtomicBool::new(false));
    let lc = Arc::clone(&listener_called);
    let unsub = om.subscribe(Arc::new(move |_| {
        lc.store(true, Ordering::SeqCst);
    }));

    let (calls2, fetch2) = counting_fetch();
    let second = create_session_refresh_manager(SessionRefreshOptions {
        fetch_session: fetch2,
        should_poll_session: None,
        session_signal: Atom::new(false),
        session_options: SessionOptions::default(),
        environment: env,
    });
    second.init();
    flush().await;

    assert!(om.is_online());
    assert!(!listener_called.load(Ordering::SeqCst));
    assert_eq!(calls2.load(Ordering::SeqCst), 0);

    second.trigger_refetch(SessionRefreshEvent::VisibilityChange);
    flush().await;
    assert_eq!(calls2.load(Ordering::SeqCst), 1);

    unsub.unsubscribe();
    second.cleanup();
}

#[tokio::test]
async fn connectivity_on_remount_keeps_last_known_state_when_runtime_does_not_report_connectivity()
{
    let (env, _, _, om) = make_env();
    let (_, fetch1) = counting_fetch();
    let first = create_session_refresh_manager(SessionRefreshOptions {
        fetch_session: fetch1,
        should_poll_session: None,
        session_signal: Atom::new(false),
        session_options: SessionOptions::default(),
        environment: env.clone(),
    });
    first.init();
    om.dispatch_window_connectivity_event(false);
    first.cleanup();

    // React Native defines navigator without onLine (`None`)
    om.set_navigator_online(None);

    let (_, fetch2) = counting_fetch();
    let second = create_session_refresh_manager(SessionRefreshOptions {
        fetch_session: fetch2,
        should_poll_session: None,
        session_signal: Atom::new(false),
        session_options: SessionOptions::default(),
        environment: env,
    });
    second.init();

    assert!(!om.is_online());
    second.cleanup();
}

#[tokio::test(start_paused = true)]
async fn connectivity_on_remount_does_not_change_connectivity_when_another_client_mounts() {
    let (env, _, _, om) = make_env();
    om.set_navigator_online(Some(true));

    let (calls1, fetch1) = counting_fetch();
    let first = create_session_refresh_manager(SessionRefreshOptions {
        fetch_session: fetch1,
        should_poll_session: None,
        session_signal: Atom::new(false),
        session_options: SessionOptions::default(),
        environment: env.clone(),
    });
    first.init();
    om.set_online(false);

    let listener_called = Arc::new(AtomicBool::new(false));
    let lc = Arc::clone(&listener_called);
    let unsub = om.subscribe(Arc::new(move |_| {
        lc.store(true, Ordering::SeqCst);
    }));

    let (calls2, fetch2) = counting_fetch();
    let second = create_session_refresh_manager(SessionRefreshOptions {
        fetch_session: fetch2,
        should_poll_session: None,
        session_signal: Atom::new(false),
        session_options: SessionOptions::default(),
        environment: env,
    });
    second.init();
    flush().await;

    assert!(!om.is_online());
    assert!(!listener_called.load(Ordering::SeqCst));
    assert_eq!(calls1.load(Ordering::SeqCst), 0);
    assert_eq!(calls2.load(Ordering::SeqCst), 0);

    unsub.unsubscribe();
    second.cleanup();
    first.cleanup();
}

#[tokio::test(start_paused = true)]
async fn polls_when_the_runtime_does_not_report_connectivity() {
    let bc = Arc::new(DefaultBroadcastChannel::default());
    let fm = Arc::new(DefaultFocusManager::new());
    // React Native navigator without onLine -> defaults to is_online = true
    let om = Arc::new(DefaultOnlineManager::with_navigator_online(None));
    let env = ClientEnvironment::with_managers(
        false,
        bc as Arc<dyn BroadcastChannel>,
        fm as Arc<dyn better_auth_client::FocusManager>,
        om as Arc<dyn OnlineManager>,
    );

    let (calls, fetch_session) = counting_fetch();
    let manager = create_session_refresh_manager(SessionRefreshOptions {
        fetch_session,
        should_poll_session: None,
        session_signal: Atom::new(false),
        session_options: SessionOptions {
            refetch_interval: 5,
            ..Default::default()
        },
        environment: env,
    });
    manager.init();

    tokio::time::advance(Duration::from_secs(5)).await;
    flush().await;
    manager.cleanup();

    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn init_racing_cleanup_never_leaves_orphaned_listeners_or_polling_tasks() {
    let (env, bc, fm, om) = make_env();
    let session_signal = Atom::new(false);
    let (calls, fetch_session) = counting_fetch();

    let manager = create_session_refresh_manager(SessionRefreshOptions {
        fetch_session,
        should_poll_session: Some(Arc::new(|| true)),
        session_signal: session_signal.clone(),
        session_options: SessionOptions {
            refetch_interval: 1,
            refetch_on_window_focus: true,
            refetch_when_offline: true,
        },
        environment: env,
    });

    let mut handles = Vec::new();
    for i in 0..8 {
        let mgr = manager.clone();
        handles.push(tokio::spawn(async move {
            for step in 0..100 {
                if (i + step) % 2 == 0 {
                    mgr.init();
                } else {
                    mgr.cleanup();
                }
                tokio::task::yield_now().await;
            }
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    // Final deterministic cleanup must leave zero active listeners or polling tasks
    manager.cleanup();
    assert_eq!(session_signal.listener_count(), 0);
    assert_eq!(bc.subscriber_count(), 0);

    let baseline_calls = calls.load(Ordering::SeqCst);
    session_signal.set(!session_signal.get());
    fm.set_focused(true);
    om.set_online(true);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(calls.load(Ordering::SeqCst), baseline_calls);
}
