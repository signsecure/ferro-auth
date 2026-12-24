//! Ported from `packages/core/src/context/transaction.test.ts`.
//!
//! Upstream shares its state between copies of the package that queue hooks in
//! different shapes. Here a hook has one shape, [`PendingHook`], so those cases
//! push hooks to the context directly.

use std::sync::atomic::{AtomicUsize, Ordering};

use futures::future::join_all;

use super::*;
use crate::context::run_with_endpoint_context;
use crate::db::adapter::{AdapterOptions, TransactionCallback};
use crate::env::console::capture::Capture;
use crate::env::{Logger, LoggerOptions};
use crate::test_utils::{NullAdapter, db_adapter_stub, endpoint_context_with};

/// An adapter whose transactions use a fixed transaction adapter.
struct Harness {
    transaction_adapter: Arc<dyn DbAdapter>,
    transaction_calls: AtomicUsize,
    /// Calls the callback again when it fails.
    retries: bool,
    options: Option<AdapterOptions>,
}

db_adapter_stub!(Harness {
    async fn transaction<'a>(&'a self, mut callback: TransactionCallback<'a>) -> Result<()> {
        self.transaction_calls.fetch_add(1, Ordering::SeqCst);
        match callback(self.transaction_adapter.clone()).await {
            Err(_) if self.retries => callback(self.transaction_adapter.clone()).await,
            result => result,
        }
    }

    fn options(&self) -> Option<&AdapterOptions> {
        self.options.as_ref()
    }
});

impl Default for Harness {
    fn default() -> Self {
        Self {
            transaction_adapter: Arc::new(NullAdapter),
            transaction_calls: AtomicUsize::new(0),
            retries: false,
            options: None,
        }
    }
}

impl Harness {
    fn new() -> (Arc<Self>, Arc<dyn DbAdapter>) {
        let harness = Arc::new(Self::default());
        (harness.clone(), harness)
    }

    fn is_transaction_adapter(&self, adapter: &Arc<dyn DbAdapter>) -> bool {
        Arc::ptr_eq(adapter, &self.transaction_adapter)
    }

    fn calls(&self) -> usize {
        self.transaction_calls.load(Ordering::SeqCst)
    }
}

fn adapter() -> Arc<dyn DbAdapter> {
    Harness::new().1
}

/// An adapter that applies writes directly, so it cannot roll back.
fn as_is_adapter() -> Arc<dyn DbAdapter> {
    Arc::new(Harness {
        options: Some(AdapterOptions::default()),
        ..Default::default()
    })
}

/// What happened, in order.
#[derive(Clone, Default)]
struct Events(Arc<Mutex<Vec<String>>>);

impl Events {
    fn push(&self, event: impl Into<String>) {
        self.0.lock().unwrap().push(event.into());
    }

    fn list(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }

    /// A hook that records an event.
    fn hook(&self, event: &'static str) -> impl FnOnce() -> HookFuture + Send + use<> {
        let events = self.clone();
        move || {
            Box::pin(async move {
                events.push(event);
                Ok(())
            })
        }
    }

    /// An error handler that records the message.
    fn handler(&self) -> impl Fn(Error) -> HookFuture + Send + Sync + use<> {
        let events = self.clone();
        move |error| {
            events.push(format!("handled: {error}"));
            Box::pin(async { Ok(()) })
        }
    }

    fn options(&self) -> TransactionOptions {
        TransactionOptions {
            on_after_commit_hook_error: Some(Arc::new(self.handler())),
        }
    }
}

fn failing(error: &Error) -> impl FnOnce() -> HookFuture + Send + use<> {
    let error = error.clone();
    move || Box::pin(async { Err(error) })
}

fn failing_with(message: &str) -> impl FnOnce() -> HookFuture + Send + use<> {
    failing(&Error::msg(message))
}

async fn rethrow(error: Error) -> Result<()> {
    Err(error)
}

/// Logs with a handler that records messages and then panics.
async fn with_failing_logger<F: Future>(events: &Events, future: F) -> F::Output {
    let events = events.clone();
    let logger = Logger::new(LoggerOptions {
        log: Some(Arc::new(move |_, message, args| {
            events.push(format!("{message}: {}", args[0]));
            panic!("logger failed");
        })),
        ..Default::default()
    });
    run_with_endpoint_context(endpoint_context_with(Some(logger)), future).await
}

/// See <https://github.com/better-auth/better-auth/issues/9869>.
#[tokio::test]
async fn reuses_the_active_transaction_for_nested_calls() {
    let (harness, adapter) = Harness::new();
    run_with_transaction(&adapter, || async {
        assert!(harness.is_transaction_adapter(&current_adapter(&adapter)));
        run_with_transaction(&adapter, || async {
            assert!(harness.is_transaction_adapter(&current_adapter(&adapter)));
            Ok(())
        })
        .await
    })
    .await
    .unwrap();
    assert_eq!(harness.calls(), 1);
}

#[tokio::test]
async fn still_opens_a_transaction_from_a_plain_adapter_context() {
    let (harness, adapter) = Harness::new();
    let work = run_with_transaction(&adapter, || async { Ok(current_adapter(&adapter)) });
    let active = run_with_adapter(&adapter, work).await.unwrap();
    assert_eq!(harness.calls(), 1);
    assert!(harness.is_transaction_adapter(&active));
}

/// See <https://github.com/better-auth/better-auth/pull/10390#discussion_r3585595438>.
#[tokio::test]
async fn runs_hooks_immediately_in_a_plain_adapter_context() {
    let events = Events::default();
    run_with_adapter(&adapter(), async {
        events.push("before");
        queue_after_transaction_hook(events.hook("hook")).await?;
        events.push("after");
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(events.list(), ["before", "hook", "after"]);
}

#[tokio::test]
async fn runs_hooks_of_nested_calls_after_the_outer_transaction() {
    let (harness, adapter) = Harness::new();
    let events = Events::default();
    run_with_transaction(&adapter, || async {
        run_with_transaction(&adapter, || async {
            queue_after_transaction_hook(events.hook("hook")).await
        })
        .await?;
        events.push("end of transaction");
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(harness.calls(), 1);
    assert_eq!(events.list(), ["end of transaction", "hook"]);
}

#[tokio::test]
async fn discards_queued_hooks_when_the_transaction_rolls_back() {
    let events = Events::default();
    let error = run_with_transaction(&adapter(), || async {
        queue_after_transaction_hook(events.hook("hook")).await?;
        Err::<(), _>(Error::msg("rollback"))
    })
    .await
    .unwrap_err();
    assert_eq!(error.to_string(), "rollback");
    assert!(events.list().is_empty());
}

/// See <https://github.com/better-auth/better-auth/issues/11639>.
mod when_the_transaction_cannot_roll_back {
    use super::*;

    #[tokio::test]
    async fn runs_queued_hooks_before_returning_the_error() {
        let events = Events::default();
        let error = run_with_transaction(&as_is_adapter(), || async {
            queue_after_transaction_hook(events.hook("hook")).await?;
            Err::<(), _>(Error::msg("later step failed"))
        })
        .await
        .unwrap_err();
        assert_eq!(error.to_string(), "later step failed");
        assert_eq!(events.list(), ["hook"]);
    }

    /// Queues a failing hook and a working one, then fails.
    async fn fail_with_hooks(events: &Events, options: TransactionOptions) -> Error {
        let work = || async {
            queue_after_transaction_hook(failing_with("cache unavailable")).await?;
            queue_after_transaction_hook(events.hook("later hook")).await?;
            Err::<(), _>(Error::msg("later step failed"))
        };
        run_with_transaction_options(&as_is_adapter(), work, options)
            .await
            .unwrap_err()
    }

    #[tokio::test]
    async fn logs_a_failing_hook_without_a_handler_and_runs_later_hooks() {
        let console = Capture::start();
        let events = Events::default();
        let error = fail_with_hooks(&events, TransactionOptions::default()).await;
        assert_eq!(error.to_string(), "later step failed");
        assert_eq!(events.list(), ["later hook"]);
        let lines = console.lines();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].1.ends_with("cache unavailable"));
    }

    #[tokio::test]
    async fn runs_later_hooks_when_logging_a_hook_failure_panics() {
        let events = Events::default();
        let work = fail_with_hooks(&events, TransactionOptions::default());
        let error = with_failing_logger(&events, work).await;
        assert_eq!(error.to_string(), "later step failed");
        assert_eq!(
            events.list(),
            [
                "Failed to run an after-commit hook for work that could not roll back: cache unavailable",
                "later hook"
            ]
        );
    }

    #[tokio::test]
    async fn keeps_the_original_error_when_a_queued_hook_also_fails() {
        let events = Events::default();
        let error = fail_with_hooks(&events, events.options()).await;
        assert_eq!(error.to_string(), "later step failed");
        assert_eq!(events.list(), ["handled: cache unavailable", "later hook"]);
    }
}

/// See <https://github.com/better-auth/better-auth/issues/11514>.
#[tokio::test]
async fn runs_only_the_hooks_of_the_attempt_that_commits() {
    let adapter: Arc<dyn DbAdapter> = Arc::new(Harness {
        retries: true,
        ..Default::default()
    });
    let attempts = AtomicUsize::new(0);
    let events = Events::default();
    run_with_transaction(&adapter, || async {
        let attempt = attempts.fetch_add(1, Ordering::SeqCst) + 1;
        if attempt == 1 {
            queue_after_transaction_hook(events.hook("first attempt")).await?;
            return Err(Error::msg("write conflict"));
        }
        queue_after_transaction_hook(events.hook("second attempt")).await
    })
    .await
    .unwrap();
    assert_eq!(attempts.into_inner(), 2);
    assert_eq!(events.list(), ["second attempt"]);
}

#[tokio::test]
async fn reports_a_handled_hook_failure_without_failing_committed_work() {
    let events = Events::default();
    let result = run_with_transaction(&adapter(), || async {
        let hook = failing_with("cache unavailable");
        queue_after_transaction_hook_with_handler(hook, events.handler()).await?;
        Ok("committed")
    })
    .await;
    assert_eq!(result.unwrap(), "committed");
    assert_eq!(events.list(), ["handled: cache unavailable"]);
}

#[tokio::test]
async fn runs_later_hooks_when_a_handler_fails_then_returns_its_error() {
    let events = Events::default();
    let error = run_with_transaction(&adapter(), || async {
        let hook = failing_with("cache unavailable");
        queue_after_transaction_hook_with_handler(hook, rethrow).await?;
        queue_after_transaction_hook(events.hook("later hook")).await
    })
    .await
    .unwrap_err();
    // Upstream decides whether to skip later hooks by whether the hook has a
    // handler, not by whether the handler succeeds.
    assert_eq!(error.to_string(), "cache unavailable");
    assert_eq!(events.list(), ["later hook"]);
}

#[tokio::test]
async fn reports_unhandled_failures_and_continues_later_hooks() {
    let events = Events::default();
    let handler = events.handler();
    let options = TransactionOptions {
        on_after_commit_hook_error: Some(Arc::new(move |error| {
            let handled = handler(error);
            Box::pin(async {
                handled.await?;
                Err(Error::msg("custom logger failed"))
            })
        })),
    };
    let work = || async {
        queue_after_transaction_hook(failing_with("account after-hook failed")).await?;
        queue_after_transaction_hook(events.hook("later hook")).await?;
        Ok("committed")
    };
    let result = run_with_transaction_options(&adapter(), work, options).await;
    assert_eq!(result.unwrap(), "committed");
    assert_eq!(
        events.list(),
        ["handled: account after-hook failed", "later hook"]
    );
}

#[tokio::test]
async fn runs_later_hooks_when_the_error_reporter_panics() {
    let panics_when_called: HookErrorHandler = Arc::new(|_| panic!("reporter failed"));
    let panics_when_awaited: HookErrorHandler = Arc::new(|_| {
        Box::pin(async {
            tokio::task::yield_now().await;
            panic!("reporter failed")
        })
    });
    for reporter in [panics_when_called, panics_when_awaited] {
        let events = Events::default();
        let options = TransactionOptions {
            on_after_commit_hook_error: Some(reporter),
        };
        let work = || async {
            queue_after_transaction_hook(failing_with("first")).await?;
            queue_after_transaction_hook(events.hook("second hook")).await?;
            queue_after_transaction_hook(failing_with("third")).await?;
            queue_after_transaction_hook(events.hook("fourth hook")).await?;
            Ok("committed")
        };
        let result = run_with_transaction_options(&adapter(), work, options.clone()).await;
        assert_eq!(result.unwrap(), "committed");
        assert_eq!(events.list(), ["second hook", "fourth hook"]);

        // Nor does it replace the error of work that could not roll back.
        let events = Events::default();
        let work = || async {
            queue_after_transaction_hook(failing_with("hook failed")).await?;
            queue_after_transaction_hook(events.hook("later hook")).await?;
            Err::<(), _>(Error::msg("original"))
        };
        let result = run_with_transaction_options(&as_is_adapter(), work, options).await;
        assert_eq!(result.unwrap_err().to_string(), "original");
        assert_eq!(events.list(), ["later hook"]);
    }
}

#[tokio::test]
async fn returns_hook_failures_when_no_handler_is_provided() {
    let error = run_with_transaction(&adapter(), || async {
        queue_after_transaction_hook(failing_with("legacy hook failure")).await?;
        Ok("committed")
    })
    .await
    .unwrap_err();
    assert_eq!(error.to_string(), "legacy hook failure");
}

#[tokio::test]
async fn runs_hooks_with_their_own_handler_after_an_unhandled_failure() {
    let events = Events::default();
    let first = Error::msg("first hook failed");
    let error = run_with_transaction(&adapter(), || async {
        queue_after_transaction_hook(failing(&first)).await?;
        queue_after_transaction_hook(events.hook("unhandled hook")).await?;
        let hook = failing_with("handled hook failed");
        queue_after_transaction_hook_with_handler(hook, events.handler()).await?;
        Ok("committed")
    })
    .await
    .unwrap_err();
    assert!(error.ptr_eq(&first));
    assert_eq!(events.list(), ["handled: handled hook failed"]);
}

#[tokio::test]
async fn logs_later_failures_before_returning_the_first() {
    let console = Capture::start();
    let first = Error::msg("session hook failed");
    let error = run_with_transaction(&adapter(), || async {
        queue_after_transaction_hook(failing(&first)).await?;
        let hook = failing_with("cache eviction failed");
        queue_after_transaction_hook_with_handler(hook, rethrow).await
    })
    .await
    .unwrap_err();
    assert!(error.ptr_eq(&first));
    let lines = console.lines();
    assert_eq!(lines.len(), 1);
    let expected = "Failed to run an after-commit hook cache eviction failed";
    assert!(lines[0].1.ends_with(expected), "{}", lines[0].1);
}

#[tokio::test]
async fn keeps_the_first_failure_when_logging_a_later_one_panics() {
    let events = Events::default();
    let first = Error::msg("session hook failed");
    let adapter = adapter();
    let work = run_with_transaction(&adapter, || async {
        queue_after_transaction_hook(failing(&first)).await?;
        for message in ["second hook failed", "third hook failed"] {
            queue_after_transaction_hook_with_handler(failing_with(message), rethrow).await?;
        }
        Ok(())
    });
    let error = with_failing_logger(&events, work).await.unwrap_err();
    assert!(error.ptr_eq(&first));
    assert_eq!(
        events.list(),
        [
            "Failed to run an after-commit hook: second hook failed",
            "Failed to run an after-commit hook: third hook failed"
        ]
    );
}

/// See <https://github.com/better-auth/better-auth/issues/12869>.
mod with_hooks_pushed_to_the_context {
    use super::*;

    fn push(hook: PendingHook) {
        current_transaction_context().unwrap().push_hook(hook);
    }

    #[tokio::test]
    async fn runs_a_hook_pushed_directly() {
        let events = Events::default();
        let result = run_with_transaction(&adapter(), || async {
            push(PendingHook::new(events.hook("plain hook"), false));
            Ok("committed")
        })
        .await;
        assert_eq!(result.unwrap(), "committed");
        assert_eq!(events.list(), ["plain hook"]);
    }

    #[tokio::test]
    async fn skips_unhandled_hooks_after_an_unhandled_failure() {
        let events = Events::default();
        let first = Error::msg("plain hook failed");
        let error = run_with_transaction(&adapter(), || async {
            push(PendingHook::new(failing(&first), false));
            push(PendingHook::new(events.hook("later plain hook"), false));
            Ok(())
        })
        .await
        .unwrap_err();
        assert!(error.ptr_eq(&first));
        assert!(events.list().is_empty());
    }

    /// Covers the two upstream cases on hooks that another copy runs.
    #[tokio::test]
    async fn queues_hooks_that_other_code_can_run() {
        let events = Events::default();
        let context = Arc::new(TransactionContext::new(adapter(), true));
        transaction_storage()
            .run(context.clone(), async {
                queue_after_transaction_hook(events.hook("unhandled hook")).await?;
                let hook = events.hook("handled hook");
                queue_after_transaction_hook_with_handler(hook, rethrow).await
            })
            .await
            .unwrap();
        assert!(events.list().is_empty());
        let hooks = context.take_hooks();
        let handled: Vec<_> = hooks.iter().map(PendingHook::is_handled).collect();
        assert_eq!(handled, [false, true]);
        for hook in hooks {
            hook.run().await.unwrap();
        }
        assert_eq!(events.list(), ["unhandled hook", "handled hook"]);
    }

    #[tokio::test]
    async fn keeps_the_handled_flag_of_pushed_hooks() {
        let events = Events::default();
        let first = Error::msg("object hook failed");
        let error = run_with_transaction(&adapter(), || async {
            push(PendingHook::new(failing(&first), false));
            push(PendingHook::new(events.hook("unhandled hook"), false));
            push(PendingHook::new(events.hook("handled hook"), true));
            Ok(())
        })
        .await
        .unwrap_err();
        assert!(error.ptr_eq(&first));
        assert_eq!(events.list(), ["handled hook"]);
    }

    #[tokio::test]
    async fn runs_hooks_left_in_a_plain_adapter_context() {
        let events = Events::default();
        run_with_adapter(&adapter(), async {
            push(PendingHook::new(events.hook("first hook"), false));
            push(PendingHook::new(events.hook("second hook"), true));
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(events.list(), ["first hook", "second hook"]);
    }
}

#[tokio::test]
async fn does_not_retry_an_immediately_executed_hook_when_it_fails() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    let error = queue_after_transaction_hook(move || async move {
        counted.fetch_add(1, Ordering::SeqCst);
        Err(Error::msg("hook failed"))
    })
    .await
    .unwrap_err();
    assert_eq!(error.to_string(), "hook failed");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// See <https://github.com/better-auth/better-auth/issues/10832>.
#[tokio::test]
async fn preserves_each_transaction_adapter_across_concurrent_calls() {
    let harnesses: Vec<_> = (0..32).map(|_| Harness::new()).collect();
    let current = join_all(harnesses.iter().map(|(_, adapter)| {
        run_with_transaction(adapter, move || async move {
            tokio::task::yield_now().await;
            Ok(current_adapter(adapter))
        })
    }))
    .await;
    for (current, (harness, _)) in current.iter().zip(&harnesses) {
        assert!(harness.is_transaction_adapter(current.as_ref().unwrap()));
    }
}
