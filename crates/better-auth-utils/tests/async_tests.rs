//! Port of `packages/core/src/utils/async.test.ts`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use better_auth_utils::async_util::{
    AbortController, MapConcurrentError, MapConcurrentOptions, map_concurrent,
};

async fn wait(ms: u64) {
    tokio::time::sleep(Duration::from_millis(ms)).await;
}

#[tokio::test]
async fn returns_empty_without_invoking_mapper() {
    let calls = AtomicUsize::new(0);
    let result = map_concurrent(
        &[] as &[i32],
        |&x, _| {
            calls.fetch_add(1, Ordering::SeqCst);
            async move { Ok::<_, &str>(x) }
        },
        MapConcurrentOptions::new(4.0),
    )
    .await
    .unwrap();
    assert!(result.is_empty());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn preserves_input_order_regardless_of_completion_order() {
    let result = map_concurrent(
        &[1, 2, 3, 4, 5],
        |&x, _| async move {
            if x == 1 {
                wait(30).await;
            }
            Ok::<_, &str>(x * 10)
        },
        MapConcurrentOptions::new(3.0),
    )
    .await
    .unwrap();
    assert_eq!(result, vec![10, 20, 30, 40, 50]);
}

#[tokio::test]
async fn passes_item_and_index_to_mapper() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_ref = &seen;
    map_concurrent(
        &["a", "b", "c"],
        |&item, index| {
            let seen_clone = Arc::clone(seen_ref);
            async move {
                seen_clone.lock().unwrap().push((item, index));
                Ok::<_, &str>(item)
            }
        },
        MapConcurrentOptions::new(2.0),
    )
    .await
    .unwrap();

    let mut seen = seen.lock().unwrap().clone();
    seen.sort_by_key(|&(_, idx)| idx);
    assert_eq!(seen, vec![("a", 0), ("b", 1), ("c", 2)]);
}

#[tokio::test]
async fn caps_simultaneous_inflight_mappers_at_concurrency() {
    let inflight = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let items: Vec<usize> = (0..20).collect();

    map_concurrent(
        &items,
        |_, _| {
            let inflight = Arc::clone(&inflight);
            let peak = Arc::clone(&peak);
            async move {
                let cur = inflight.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(cur, Ordering::SeqCst);
                wait(5).await;
                inflight.fetch_sub(1, Ordering::SeqCst);
                Ok::<_, &str>(())
            }
        },
        MapConcurrentOptions::new(4.0),
    )
    .await
    .unwrap();

    assert_eq!(peak.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn clamps_concurrency_to_items_len_when_larger() {
    let inflight = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));

    map_concurrent(
        &[1, 2, 3],
        |_, _| {
            let inflight = Arc::clone(&inflight);
            let peak = Arc::clone(&peak);
            async move {
                let cur = inflight.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(cur, Ordering::SeqCst);
                wait(5).await;
                inflight.fetch_sub(1, Ordering::SeqCst);
                Ok::<_, &str>(())
            }
        },
        MapConcurrentOptions::new(100.0),
    )
    .await
    .unwrap();

    assert_eq!(peak.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn clamps_sub_1_concurrency_to_1() {
    for bad in [0.0, -1.0, -10.0, f64::NAN, 0.4] {
        let result = map_concurrent(
            &[1, 2, 3],
            |&x, _| async move { Ok::<_, &str>(x * 2) },
            MapConcurrentOptions::new(bad),
        )
        .await
        .unwrap();
        assert_eq!(result, vec![2, 4, 6]);
    }
}

#[tokio::test]
async fn floors_non_integer_concurrency() {
    let inflight = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let items: Vec<usize> = (0..10).collect();

    map_concurrent(
        &items,
        |_, _| {
            let inflight = Arc::clone(&inflight);
            let peak = Arc::clone(&peak);
            async move {
                let cur = inflight.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(cur, Ordering::SeqCst);
                wait(5).await;
                inflight.fetch_sub(1, Ordering::SeqCst);
                Ok::<_, &str>(())
            }
        },
        MapConcurrentOptions::new(2.5),
    )
    .await
    .unwrap();

    assert_eq!(peak.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn fails_fast_on_first_mapper_rejection() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let res = map_concurrent(
        &[1, 2, 3, 4, 5],
        |&x, _| {
            let calls = Arc::clone(&calls);
            async move {
                calls.lock().unwrap().push(x);
                if x == 2 {
                    return Err("boom");
                }
                wait(20).await;
                Ok(x)
            }
        },
        MapConcurrentOptions::new(2.0),
    )
    .await;

    assert_eq!(res, Err(MapConcurrentError::Mapper("boom")));
    assert!(calls.lock().unwrap().contains(&2));
}

#[tokio::test]
async fn stops_scheduling_new_mappers_after_first_rejection() {
    let scheduled = Arc::new(AtomicUsize::new(0));
    let items: Vec<usize> = (0..50).collect();

    let res = map_concurrent(
        &items,
        |&x, _| {
            let scheduled = Arc::clone(&scheduled);
            async move {
                scheduled.fetch_add(1, Ordering::SeqCst);
                if x == 2 {
                    return Err("boom");
                }
                wait(20).await;
                Ok(x)
            }
        },
        MapConcurrentOptions::new(4.0),
    )
    .await;

    assert_eq!(res, Err(MapConcurrentError::Mapper("boom")));
    wait(100).await;
    assert!(scheduled.load(Ordering::SeqCst) < 50);
}

#[tokio::test]
async fn accepts_sync_mappers() {
    let result = map_concurrent(
        &[1, 2, 3],
        |&x, _| std::future::ready(Ok::<_, &str>(x * 2)),
        MapConcurrentOptions::new(2.0),
    )
    .await
    .unwrap();
    assert_eq!(result, vec![2, 4, 6]);
}

#[tokio::test]
async fn rejects_immediately_when_signal_is_already_aborted() {
    let controller = AbortController::new();
    controller.abort("pre-aborted");
    let called = AtomicUsize::new(0);

    let res = map_concurrent(
        &[1, 2, 3],
        |&x, _| {
            called.fetch_add(1, Ordering::SeqCst);
            async move { Ok::<_, &str>(x) }
        },
        MapConcurrentOptions::new(2.0).with_signal(controller.signal()),
    )
    .await;

    assert_eq!(
        res,
        Err(MapConcurrentError::Aborted("pre-aborted".to_string()))
    );
    assert_eq!(called.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn aborts_at_next_iteration_boundary_when_signal_fires_mid_run() {
    let controller = AbortController::new();
    let processed = Arc::new(Mutex::new(Vec::new()));
    let items: Vec<usize> = (0..20).collect();
    let processed_clone = Arc::clone(&processed);
    let signal = controller.signal();

    let handle = tokio::spawn(async move {
        map_concurrent(
            &items,
            |&x, _| {
                let p = Arc::clone(&processed_clone);
                async move {
                    p.lock().unwrap().push(x);
                    wait(10).await;
                    Ok::<_, &str>(x)
                }
            },
            MapConcurrentOptions::new(2.0).with_signal(signal),
        )
        .await
    });

    wait(15).await;
    controller.abort("cancel");
    let res = handle.await.unwrap();
    assert_eq!(res, Err(MapConcurrentError::Aborted("cancel".to_string())));
    assert!(processed.lock().unwrap().len() < 20);
}

#[tokio::test]
async fn aborts_immediately_on_first_error_even_when_sibling_hangs_forever() {
    // M11: sibling worker never resolves; map_concurrent must drop it and return Err immediately.
    let res = tokio::time::timeout(
        Duration::from_millis(200),
        map_concurrent(
            &[1, 2, 3],
            |&x, _| async move {
                if x == 1 {
                    std::future::pending::<()>().await;
                }
                if x == 2 {
                    return Err("fast-fail");
                }
                Ok(x)
            },
            MapConcurrentOptions::new(3.0),
        ),
    )
    .await
    .expect("map_concurrent should not hang waiting for pending sibling futures");

    assert_eq!(res, Err(MapConcurrentError::Mapper("fast-fail")));
}
