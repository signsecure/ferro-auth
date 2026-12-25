//! Ported from `.upstream/better-auth/packages/api-key/src/adapter.test.ts`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use better_auth_api_key::adapter::{
    REF_LIST_LOCK_HOLD_MS, with_ref_list_lock, with_ref_list_lock_bounded,
};
use tokio::sync::Notify;

#[tokio::test]
async fn serializes_concurrent_tasks_for_the_same_ref_key() {
    let order = Arc::new(Mutex::new(Vec::<u32>::new()));
    let release_first = Arc::new(Notify::new());

    let o1 = order.clone();
    let r1 = release_first.clone();
    let p1 = tokio::spawn(async move {
        with_ref_list_lock("key-1", async move {
            o1.lock().unwrap().push(1);
            r1.notified().await;
            o1.lock().unwrap().push(2);
            "res1"
        })
        .await
    });

    tokio::task::yield_now().await;
    let o2 = order.clone();
    let p2 = tokio::spawn(async move {
        with_ref_list_lock("key-1", async move {
            o2.lock().unwrap().push(3);
            "res2"
        })
        .await
    });

    tokio::task::yield_now().await;
    assert_eq!(*order.lock().unwrap(), vec![1]);
    release_first.notify_one();

    let (res1, res2) = tokio::join!(p1, p2);
    assert_eq!(res1.unwrap(), "res1");
    assert_eq!(res2.unwrap(), "res2");
    assert_eq!(*order.lock().unwrap(), vec![1, 2, 3]);
}

#[tokio::test]
async fn allows_tasks_for_different_ref_keys_to_proceed_independently() {
    let release_a = Arc::new(Notify::new());
    let ra = release_a.clone();
    let p_a = tokio::spawn(async move {
        with_ref_list_lock("key-A", async move {
            ra.notified().await;
            "A"
        })
        .await
    });

    let p_b = with_ref_list_lock("key-B", async { "B" }).await;
    assert_eq!(p_b, "B");

    release_a.notify_one();
    assert_eq!(p_a.await.unwrap(), "A");
}

#[tokio::test]
async fn continues_executing_subsequent_tasks_even_if_previous_task_failed() {
    let p1: Result<&str, &str> =
        with_ref_list_lock("key-fail", async { Err("Task 1 error") }).await;
    let p2: Result<&str, &str> =
        with_ref_list_lock("key-fail", async { Ok("Task 2 success") }).await;

    assert_eq!(p1.unwrap_err(), "Task 1 error");
    assert_eq!(p2.unwrap(), "Task 2 success");
}

#[tokio::test(start_paused = true)]
async fn does_not_wait_forever_on_a_stalled_lock_in_bounded_mode() {
    let hold = Duration::from_millis(REF_LIST_LOCK_HOLD_MS);
    let _stalled = tokio::spawn(async move {
        with_ref_list_lock_bounded("key-stalled", hold, async {
            std::future::pending::<()>().await;
        })
        .await
    });

    tokio::task::yield_now().await;

    let next = tokio::spawn(async move {
        with_ref_list_lock_bounded("key-stalled", hold, async { "executed" }).await
    });

    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(REF_LIST_LOCK_HOLD_MS)).await;

    assert_eq!(next.await.unwrap(), "executed");
}

#[tokio::test]
async fn still_serializes_healthy_concurrent_writers_in_bounded_mode() {
    let hold = Duration::from_millis(REF_LIST_LOCK_HOLD_MS);
    let order = Arc::new(Mutex::new(Vec::<u32>::new()));
    let release_first = Arc::new(Notify::new());

    let o1 = order.clone();
    let r1 = release_first.clone();
    let p1 = tokio::spawn(async move {
        with_ref_list_lock_bounded("key-healthy", hold, async move {
            o1.lock().unwrap().push(1);
            r1.notified().await;
            o1.lock().unwrap().push(2);
            "res1"
        })
        .await
    });

    tokio::task::yield_now().await;
    let o2 = order.clone();
    let p2 = tokio::spawn(async move {
        with_ref_list_lock_bounded("key-healthy", hold, async move {
            o2.lock().unwrap().push(3);
            "res2"
        })
        .await
    });

    tokio::task::yield_now().await;
    assert_eq!(*order.lock().unwrap(), vec![1]);
    release_first.notify_one();

    let (res1, res2) = tokio::join!(p1, p2);
    assert_eq!(res1.unwrap(), "res1");
    assert_eq!(res2.unwrap(), "res2");
    assert_eq!(*order.lock().unwrap(), vec![1, 2, 3]);
}

#[tokio::test(start_paused = true)]
async fn keeps_two_writers_ordered_after_skipping_a_stalled_holder() {
    let hold = Duration::from_millis(REF_LIST_LOCK_HOLD_MS);
    let _stalled = tokio::spawn(async move {
        with_ref_list_lock_bounded("key-queue", hold, async {
            std::future::pending::<()>().await;
        })
        .await
    });

    tokio::task::yield_now().await;

    let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let release_b = Arc::new(Notify::new());

    let ob = order.clone();
    let rb = release_b.clone();
    let p_b = tokio::spawn(async move {
        with_ref_list_lock_bounded("key-queue", hold, async move {
            ob.lock().unwrap().push("B-start");
            rb.notified().await;
            ob.lock().unwrap().push("B-end");
            "B"
        })
        .await
    });

    tokio::task::yield_now().await;

    let oc = order.clone();
    let p_c = tokio::spawn(async move {
        with_ref_list_lock_bounded("key-queue", hold, async move {
            oc.lock().unwrap().push("C");
            "C"
        })
        .await
    });

    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(REF_LIST_LOCK_HOLD_MS)).await;
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;

    assert_eq!(*order.lock().unwrap(), vec!["B-start"]);
    release_b.notify_one();

    let (r_b, r_c) = tokio::join!(p_b, p_c);
    assert_eq!(r_b.unwrap(), "B");
    assert_eq!(r_c.unwrap(), "C");
    assert_eq!(*order.lock().unwrap(), vec!["B-start", "B-end", "C"]);
}

#[tokio::test(start_paused = true)]
async fn keeps_later_writers_moving_when_a_queued_request_ends() {
    let hold = Duration::from_millis(REF_LIST_LOCK_HOLD_MS);
    let _stalled = tokio::spawn(async move {
        with_ref_list_lock_bounded("key-queued-ends", hold, async {
            std::future::pending::<()>().await;
        })
        .await
    });

    tokio::task::yield_now().await;

    let cancelled_b = tokio::spawn(async move {
        with_ref_list_lock_bounded("key-queued-ends", hold, async { "B" }).await
    });
    tokio::task::yield_now().await;
    cancelled_b.abort();

    let p_c = tokio::spawn(async move {
        with_ref_list_lock_bounded("key-queued-ends", hold, async { "C" }).await
    });

    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(REF_LIST_LOCK_HOLD_MS * 2)).await;

    assert_eq!(p_c.await.unwrap(), "C");
}

#[tokio::test(start_paused = true)]
async fn lets_existing_and_new_waiters_pass_a_stalled_writer_after_five_seconds() {
    let hold = Duration::from_millis(REF_LIST_LOCK_HOLD_MS);
    let ref_key = "key-burst-then-stall";

    let mut healthy = Vec::new();
    for idx in 0..20 {
        healthy.push(tokio::spawn(async move {
            with_ref_list_lock_bounded(ref_key, hold, async move { idx }).await
        }));
    }
    for h in healthy {
        h.await.unwrap();
    }

    let _stalled = tokio::spawn(async move {
        with_ref_list_lock_bounded(ref_key, hold, async {
            std::future::pending::<()>().await;
        })
        .await
    });
    tokio::task::yield_now().await;

    let started = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let s1 = started.clone();
    let queued = tokio::spawn(async move {
        with_ref_list_lock_bounded(ref_key, hold, async move {
            s1.lock().unwrap().push("queued");
        })
        .await
    });

    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(2_000)).await;

    let s2 = started.clone();
    let late = tokio::spawn(async move {
        with_ref_list_lock_bounded(ref_key, hold, async move {
            s2.lock().unwrap().push("late");
        })
        .await
    });

    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(2_999)).await;
    tokio::task::yield_now().await;
    assert!(started.lock().unwrap().is_empty());

    tokio::time::advance(Duration::from_millis(1)).await;
    let (r1, r2) = tokio::join!(queued, late);
    r1.unwrap();
    r2.unwrap();
    assert_eq!(*started.lock().unwrap(), vec!["queued", "late"]);
}

#[tokio::test(start_paused = true)]
async fn keeps_lock_budget_independent_of_a_healthy_writers_queue_position() {
    let hold = Duration::from_millis(REF_LIST_LOCK_HOLD_MS);
    let started = Arc::new(Mutex::new(Vec::<usize>::new()));
    let finished = Arc::new(Mutex::new(Vec::<usize>::new()));

    let mut handles = Vec::new();
    for idx in 0..10 {
        let s = started.clone();
        let f = finished.clone();
        handles.push(tokio::spawn(async move {
            with_ref_list_lock_bounded("key-healthy-burst", hold, async move {
                s.lock().unwrap().push(idx);
                tokio::time::sleep(Duration::from_millis(4_999)).await;
                f.lock().unwrap().push(idx);
            })
            .await
        }));
        tokio::task::yield_now().await;
    }

    for idx in 0..10 {
        assert_eq!(started.lock().unwrap().len(), idx + 1);
        assert_eq!(finished.lock().unwrap().len(), idx);
        tokio::time::advance(Duration::from_millis(4_999)).await;
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
    }

    for h in handles {
        h.await.unwrap();
    }
    assert_eq!(*finished.lock().unwrap(), (0..10).collect::<Vec<_>>());
}
