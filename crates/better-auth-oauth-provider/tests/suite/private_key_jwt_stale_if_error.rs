//! `private-key-jwt-stale-if-error.test.ts`
//!
//! The clock of tokio decides about the age of keys, so it stands still in
//! these tests until they advance it. How errors of a connection are classified is up to the
//! transport.

use std::sync::{Arc, mpsc};
use std::time::Duration;

use better_auth_core::types::BetterAuthOptions;
use better_auth_oauth_provider::types::{FetchFailure, FetchedResource};
use serde_json::json;
use tokio::sync::Notify;
use tokio::time::advance;

use super::common::http;
use super::common::*;
use super::private_key_jwt::{Discovered, Outcome, wait_for_fetches};

const HOUR: Option<f64> = Some(3_600.0);
const MINUTE: Duration = Duration::from_secs(60);

type Answer = Result<FetchedResource, FetchFailure>;

struct Setup(Discovered);

/// Keeps the paused clock from skipping to the next timeout while nothing but
/// the database is busy, until the result is dropped.
fn hold_clock() -> mpsc::Sender<()> {
    let (held, release) = mpsc::channel();
    tokio::task::spawn_blocking(move || release.recv());
    held
}

impl Setup {
    /// A server that has loaded the keys of a client.
    async fn new(stale_if_error: Option<f64>) -> Self {
        let setup = Self(Discovered::new(stale_if_error, options()).await);
        setup.assert_accepted().await;
        setup
    }

    fn answer(&self, answer: Answer) {
        self.0.fetch.set(move |_| answer.clone());
    }

    /// Never answers.
    fn hang(&self) {
        self.0
            .fetch
            .set_async(|_| Box::pin(futures::future::pending()));
    }

    fn publish(&self) {
        self.answer(Ok(http::json(&self.0.key.jwks())));
    }

    async fn verify(&self) -> Outcome {
        self.0.verify(&self.0.key).await
    }

    async fn assert_accepted(&self) {
        assert_eq!(self.verify().await, (200, String::new()));
    }

    async fn assert_refused(&self) {
        let expected = "failed to fetch client JWKS".to_owned();
        assert_eq!(self.verify().await, (400, expected));
    }
}

fn unavailable() -> Answer {
    Ok(http::status(503))
}

fn limit_reached() -> Answer {
    Err(FetchFailure::Capacity(
        "metadata DNS lookup limit exceeded".into(),
    ))
}

fn transport_failure() -> Answer {
    Err(FetchFailure::Refused("fetch failed".into()))
}

#[tokio::test(start_paused = true)]
async fn uses_cached_keys_after_a_passing_failure() {
    let mut answers: Vec<_> = [500, 502, 503, 504]
        .map(|status| Some(Ok(http::status(status))))
        .into();
    let reset = FetchFailure::Transient("connection reset".into());
    answers.extend([None, Some(Err(reset))]);
    for answer in answers {
        let setup = Setup::new(HOUR).await;
        advance(11 * MINUTE).await;
        match answer {
            Some(answer) => setup.answer(answer),
            None => setup.hang(),
        }
        setup.assert_accepted().await;
    }
}

#[tokio::test(start_paused = true)]
async fn warns_about_the_use_of_cached_keys() {
    // The logger of the server is that of the context.
    let logs = Logs::default();
    let setup = Setup(
        Discovered::with(
            HOUR,
            options(),
            BetterAuthOptions {
                logger: logs.logger(),
                ..Default::default()
            },
        )
        .await,
    );
    setup.assert_accepted().await;
    logs.clear();
    advance(11 * MINUTE).await;
    setup.answer(unavailable());
    setup.assert_accepted().await;
    let warnings = logs.warnings();
    let uri = "https://client-0.example.com/jwks.json";
    assert!(
        warnings.iter().any(|line| line.contains(uri)),
        "{warnings:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn does_not_use_cached_keys_after_other_failures() {
    let mut answers: Vec<_> = [404, 501, 505, 302]
        .map(|status| Ok(http::status(status)))
        .into();
    answers.push(transport_failure());
    for answer in answers {
        let setup = Setup::new(HOUR).await;
        advance(11 * MINUTE).await;
        setup.answer(answer);
        setup.assert_refused().await;
    }
}

#[tokio::test(start_paused = true)]
async fn cached_keys_are_used_up_to_the_configured_age() {
    let day = 24.0 * 3_600.0;
    for (stale_if_error, age, is_accepted) in [
        (HOUR, 60 * MINUTE, true),
        (HOUR, 60 * MINUTE + Duration::from_millis(1), false),
        // No bound, or one that makes no sense.
        (None, 11 * MINUTE, false),
        (Some(f64::INFINITY), 11 * MINUTE, false),
        (Some(f64::NAN), 11 * MINUTE, false),
        (Some(-1.0), 11 * MINUTE, false),
        // At most a day.
        (Some(2.0 * day), 24 * 60 * MINUTE, true),
        (Some(2.0 * day), 24 * 60 * MINUTE + MINUTE, false),
    ] {
        let setup = Setup::new(stale_if_error).await;
        setup.answer(unavailable());
        advance(age).await;
        if is_accepted {
            setup.assert_accepted().await;
        } else {
            setup.assert_refused().await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn asks_for_the_keys_at_most_once_a_minute() {
    let setup = Setup::new(HOUR).await;
    setup.answer(unavailable());
    advance(11 * MINUTE).await;
    setup.assert_accepted().await;
    advance(Duration::from_millis(59_900)).await;
    setup.assert_accepted().await;
    assert_eq!(setup.0.fetch.count(), 2);
    advance(Duration::from_millis(100)).await;
    setup.assert_accepted().await;
    assert_eq!(setup.0.fetch.count(), 3);
}

#[tokio::test(start_paused = true)]
async fn a_definite_failure_ends_the_use_of_cached_keys() {
    let setup = Setup::new(HOUR).await;
    advance(11 * MINUTE).await;
    setup.answer(unavailable());
    setup.assert_accepted().await;
    advance(MINUTE).await;
    setup.answer(Ok(http::status(404)));
    setup.assert_refused().await;
    advance(MINUTE).await;
    setup.answer(unavailable());
    setup.assert_refused().await;
    // Until the keys are there again.
    setup.publish();
    setup.assert_accepted().await;
    advance(11 * MINUTE).await;
    setup.answer(unavailable());
    setup.assert_accepted().await;

    for answer in [
        json!({ "keys": [], "padding": "x".repeat(64 * 1024) }),
        json!({ "keys": "none" }),
    ] {
        let setup = Setup::new(HOUR).await;
        advance(11 * MINUTE).await;
        setup.answer(unavailable());
        setup.assert_accepted().await;
        advance(MINUTE).await;
        setup.answer(Ok(http::json(&answer)));
        setup.assert_refused().await;
        setup.answer(unavailable());
        setup.assert_refused().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_failure_on_the_way_does_not_end_the_use_of_cached_keys() {
    let setup = Setup::new(HOUR).await;
    advance(11 * MINUTE).await;
    setup.answer(unavailable());
    setup.assert_accepted().await;
    advance(MINUTE).await;
    setup.answer(transport_failure());
    setup.assert_refused().await;
    setup.answer(limit_reached());
    setup.assert_refused().await;
    setup.answer(unavailable());
    setup.assert_accepted().await;
    assert_eq!(setup.0.fetch.count(), 5);
}

#[tokio::test(start_paused = true)]
async fn uses_keys_that_another_request_loaded_meanwhile() {
    let setup = Setup::new(HOUR).await;
    let Setup(it) = &setup;
    advance(61 * MINUTE).await;
    setup.hang();
    let mut first = Box::pin(it.verify(&it.next));
    tokio::select! {
        biased;
        outcome = &mut first => panic!("{outcome:?}"),
        () = wait_for_fetches(&it.fetch, 2) => {}
    }
    // The first request gives up, which its caller learns too late.
    advance(Duration::from_secs(5)).await;
    setup.answer(Ok(http::json(&it.next.jwks())));
    assert_eq!(it.verify(&it.next).await, (200, String::new()));
    assert_eq!(first.await, (200, String::new()));
    assert_eq!(it.fetch.count(), 3);
}

#[tokio::test(start_paused = true)]
async fn the_later_request_decides_about_cached_keys() {
    let _held = hold_clock();
    for is_later_successful in [false, true] {
        let setup = Setup::new(HOUR).await;
        let Setup(it) = &setup;
        advance(MINUTE).await;
        let keys = http::json(&it.key.jwks());
        let (earlier, later) = match is_later_successful {
            true => (http::status(404), keys),
            false => (keys, http::status(404)),
        };
        let release = Arc::new(Notify::new());
        let held = release.clone();
        it.fetch.set_async(move |_| {
            let (held, earlier) = (held.clone(), earlier.clone());
            Box::pin(async move {
                held.notified().await;
                Ok(earlier)
            })
        });
        // Neither has the key of the assertion.
        let (first, ()) = tokio::join!(it.verify(&it.next), async {
            wait_for_fetches(&it.fetch, 2).await;
            setup.answer(Ok(later));
            assert_eq!(it.verify(&it.next).await.0, 401);
            assert_eq!(it.fetch.count(), 3);
            release.notify_one();
        });
        assert_eq!(first.0, 401);

        advance(16 * MINUTE).await;
        setup.answer(unavailable());
        if is_later_successful {
            setup.assert_accepted().await;
        } else {
            setup.assert_refused().await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn an_overloaded_server_uses_cached_keys_for_five_minutes() {
    let setup = Setup::new(HOUR).await;
    advance(11 * MINUTE).await;
    setup.answer(unavailable());
    setup.assert_accepted().await;
    setup.answer(limit_reached());
    advance(5 * MINUTE - Duration::from_secs(1)).await;
    setup.assert_accepted().await;
    advance(Duration::from_secs(2)).await;
    setup.assert_refused().await;
    assert_eq!(setup.0.fetch.count(), 4);

    // Without a failure of the client it does not.
    let setup = Setup::new(HOUR).await;
    advance(11 * MINUTE).await;
    setup.answer(limit_reached());
    setup.assert_refused().await;
}

#[tokio::test(start_paused = true)]
async fn recent_keys_are_used_after_any_failure() {
    for stale_if_error in [None, HOUR] {
        let setup = Setup::new(stale_if_error).await;
        advance(6 * MINUTE).await;
        setup.answer(Ok(http::status(404)));
        setup.assert_accepted().await;
    }
}
