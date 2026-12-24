//! Ported from `packages/core/src/db/schema-check.test.ts`.
//!
//! The cases about several copies of the module have no counterpart, since a
//! process links one copy of a crate version. A future does nothing before it
//! is polled, so tests with overlapping lookups spawn them.

use std::collections::VecDeque;
use std::sync::atomic::AtomicUsize;

use futures::future::try_join_all;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use super::*;
use crate::test_utils::NullAdapter;

type Findings = Result<Vec<SchemaFinding>>;

/// A lookup that answers with prepared results.
#[derive(Default)]
struct Store {
    calls: AtomicUsize,
    results: Mutex<VecDeque<oneshot::Receiver<Findings>>>,
}

impl Store {
    fn queue(&self) -> oneshot::Sender<Findings> {
        let (sender, receiver) = oneshot::channel();
        self.results.lock().unwrap().push_back(receiver);
        sender
    }

    fn answer(self: &Arc<Self>, findings: Findings) -> Arc<Self> {
        self.queue().send(findings).unwrap();
        self.clone()
    }

    /// Answers with no findings unless a result is queued.
    fn check(self: &Arc<Self>) -> SchemaCheck {
        self.check_on(&RuntimeProbe::default())
    }

    fn check_on(self: &Arc<Self>, probe: &RuntimeProbe<'_>) -> SchemaCheck {
        let store = self.clone();
        let find = move || {
            store.calls.fetch_add(1, Ordering::SeqCst);
            let result = store.results.lock().unwrap().pop_front();
            async move {
                match result {
                    Some(result) => result.await.unwrap(),
                    None => Ok(Vec::new()),
                }
            }
        };
        SchemaCheck::with_runtime_probe(find, SchemaSource::Database, probe)
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

fn issuer_drift() -> SchemaFinding {
    SchemaFinding::UnexpectedRequiredColumn {
        table: "account".into(),
        column: "issuer".into(),
    }
}

async fn settle(check: &Arc<SchemaCheck>) -> Result<()> {
    match check.check() {
        Some(pending) => pending.await,
        None => Ok(()),
    }
}

/// Starts a lookup and waits until it reached the store.
async fn start(check: &Arc<SchemaCheck>) -> JoinHandle<Result<()>> {
    let lookup = tokio::spawn(check.check().unwrap());
    tokio::task::yield_now().await;
    lookup
}

fn assert_mismatch(result: Result<()>) {
    assert!(
        matches!(result, Err(Error::SchemaMismatch(_))),
        "{result:?}"
    );
}

mod pending_lookups_on_cloudflare_workers {
    //! See <https://github.com/better-auth/better-auth/issues/11651>.

    use super::*;

    fn worker_check(store: &Arc<Store>) -> Arc<SchemaCheck> {
        let probe = RuntimeProbe {
            user_agent: Some("Cloudflare-Workers"),
            // Reported with `nodejs_compat`.
            node_version: Some("22.19.0"),
            ..Default::default()
        };
        store.check_on(&probe).shared()
    }

    #[tokio::test]
    async fn runs_independent_lookups_between_concurrent_first_calls() {
        let store = Arc::new(Store::default());
        let check = worker_check(&store);
        let lookups: Vec<_> = (0..3).map(|_| check.check().unwrap()).collect();
        try_join_all(lookups).await.unwrap();
        assert_eq!(store.calls(), 3);
    }

    #[tokio::test]
    async fn lets_a_later_check_complete_while_an_earlier_lookup_is_pending() {
        let store = Arc::new(Store::default());
        let finish = store.queue();
        let check = worker_check(&store);
        let earlier = start(&check).await;
        check.check().unwrap().await.unwrap();
        assert!(check.check().is_none());
        assert_eq!(store.calls(), 2);
        finish.send(Ok(Vec::new())).unwrap();
        earlier.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn does_not_let_an_older_clean_lookup_overwrite_a_newer_mismatch() {
        let store = Arc::new(Store::default());
        let finish = store.queue();
        store.answer(Ok(vec![issuer_drift()]));
        let check = worker_check(&store);
        let earlier = start(&check).await;
        assert_mismatch(settle(&check).await);
        finish.send(Ok(Vec::new())).unwrap();
        assert_mismatch(earlier.await.unwrap());
        assert_mismatch(settle(&check).await);
        assert_eq!(store.calls(), 2);
    }

    #[tokio::test]
    async fn keeps_a_completed_clean_result_after_an_earlier_lookup_fails() {
        let store = Arc::new(Store::default());
        let finish = store.queue();
        let check = worker_check(&store);
        let earlier = start(&check).await;
        settle(&check).await.unwrap();
        let failure = Error::msg("connection unavailable");
        finish.send(Err(failure.clone())).unwrap();
        assert!(earlier.await.unwrap().unwrap_err().ptr_eq(&failure));
        assert!(check.check().is_none());
        assert_eq!(store.calls(), 2);
    }

    #[tokio::test]
    async fn does_not_hide_a_newer_mismatch_when_an_older_lookup_completes_first() {
        let store = Arc::new(Store::default());
        store.answer(Ok(Vec::new()));
        let finish = store.queue();
        let check = worker_check(&store);
        let earlier = check.check().unwrap();
        let later = check.check().unwrap();
        earlier.await.unwrap();
        finish.send(Ok(vec![issuer_drift()])).unwrap();
        assert_mismatch(later.await);
        assert_mismatch(settle(&check).await);
        assert_eq!(store.calls(), 2);
    }
}

#[tokio::test]
async fn invalidates_only_checks_for_the_migrated_database() {
    let (database, other_database) = (Arc::new(()), Arc::new(()));
    let (store, other_store) = (Arc::new(Store::default()), Arc::new(Store::default()));
    let check = store.check().for_database(&database).shared();
    let other_check = other_store.check().for_database(&other_database).shared();
    settle(&check).await.unwrap();
    settle(&other_check).await.unwrap();
    invalidate_schema_checks(&database);
    settle(&check).await.unwrap();
    settle(&other_check).await.unwrap();
    assert_eq!(store.calls(), 2);
    assert_eq!(other_store.calls(), 1);
}

#[tokio::test]
async fn does_not_let_an_old_lookup_overwrite_a_post_migration_verdict() {
    let database = Arc::new(());
    let store = Arc::new(Store::default());
    let finish = store.queue();
    store.answer(Ok(vec![issuer_drift()]));
    let check = store.check().for_database(&database).shared();
    let older = start(&check).await;
    invalidate_schema_checks(&database);
    assert_mismatch(settle(&check).await);
    finish.send(Ok(Vec::new())).unwrap();
    assert_mismatch(older.await.unwrap());
    assert_mismatch(settle(&check).await);
    assert_eq!(store.calls(), 2);
}

async fn assert_rechecks_after_invalidation(outdated: Vec<SchemaFinding>) {
    let database = Arc::new(());
    let store = Arc::new(Store::default());
    let finish = store.queue();
    let check = store.check().for_database(&database).shared();
    let older = start(&check).await;
    invalidate_schema_checks(&database);
    finish.send(Ok(outdated)).unwrap();
    older.await.unwrap().unwrap();
    assert_eq!(store.calls(), 2);
    assert!(check.check().is_none());
}

#[tokio::test]
async fn rechecks_a_pending_clean_result_after_invalidation() {
    assert_rechecks_after_invalidation(Vec::new()).await;
}

#[tokio::test]
async fn rechecks_a_pending_mismatch_after_invalidation() {
    assert_rechecks_after_invalidation(vec![issuer_drift()]).await;
}

/// Upstream covers a lookup that throws synchronously, which is an error like
/// any other here.
#[tokio::test]
async fn turns_an_immediate_lookup_failure_into_a_retryable_error() {
    let failure = Error::msg("connection unavailable");
    let store = Arc::new(Store::default()).answer(Err(failure.clone()));
    let check = store.check().shared();
    assert!(settle(&check).await.unwrap_err().ptr_eq(&failure));
    check.check().unwrap().await.unwrap();
    assert_eq!(store.calls(), 2);
}

#[tokio::test]
async fn asks_the_store_once_and_then_answers_without_a_future() {
    let store = Arc::new(Store::default());
    let check = store.check().shared();
    settle(&check).await.unwrap();
    assert!(check.check().is_none());
    assert_eq!(store.calls(), 1);
}

#[tokio::test]
async fn shares_one_lookup_between_concurrent_first_calls() {
    let store = Arc::new(Store::default());
    let check = store.check().shared();
    let lookups: Vec<_> = (0..3).map(|_| check.check().unwrap()).collect();
    try_join_all(lookups).await.unwrap();
    assert_eq!(store.calls(), 1);
}

#[tokio::test]
async fn shares_lookups_on_every_other_runtime() {
    let node = RuntimeProbe {
        node_version: Some("22.19.0"),
        ..Default::default()
    };
    let deno = RuntimeProbe {
        has_deno_global: true,
        ..node
    };
    for probe in [RuntimeProbe::default(), node, deno] {
        let store = Arc::new(Store::default());
        let check = store.check_on(&probe).shared();
        let lookups: Vec<_> = (0..3).map(|_| check.check().unwrap()).collect();
        try_join_all(lookups).await.unwrap();
        assert_eq!(store.calls(), 1);
    }
}

#[tokio::test]
async fn shares_lookups_by_default_in_a_native_binary() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let find = move || {
        counter.fetch_add(1, Ordering::SeqCst);
        async { Ok(Vec::new()) }
    };
    let check = SchemaCheck::new(find, SchemaSource::Database).shared();
    let lookups: Vec<_> = (0..3).map(|_| check.check().unwrap()).collect();
    try_join_all(lookups).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn starts_over_when_every_caller_gave_up() {
    let store = Arc::new(Store::default());
    let _never = store.queue();
    let check = store.check().shared();
    let mut lookup = check.check().unwrap();
    assert!(futures::poll!(&mut lookup).is_pending());
    drop(lookup);
    settle(&check).await.unwrap();
    assert_eq!(store.calls(), 2);
}

#[tokio::test]
async fn keeps_one_mismatch_and_returns_it_without_asking_again() {
    let store = Arc::new(Store::default()).answer(Ok(vec![issuer_drift()]));
    let check = store.check().shared();
    let first = settle(&check).await.unwrap_err();
    let second = settle(&check).await.unwrap_err();
    assert!(first.ptr_eq(&second));
    let Error::SchemaMismatch(error) = first else {
        panic!("{first:?}");
    };
    assert_eq!(error.findings, [issuer_drift()]);
    assert_eq!(store.calls(), 1);
}

#[tokio::test]
async fn asks_again_after_the_store_could_not_be_reached() {
    let store = Arc::new(Store::default()).answer(Err(Error::msg("ECONNREFUSED")));
    let check = store.check().shared();
    let error = settle(&check).await.unwrap_err();
    assert_eq!(error.to_string(), "ECONNREFUSED");
    check.check().unwrap().await.unwrap();
    assert_eq!(store.calls(), 2);
}

/// Upstream repeats this for each `NODE_ENV`, which the function never reads.
#[test]
fn checks_the_schema_unless_disabled() {
    let checks = |validate_schema| {
        let mut options = BetterAuthOptions::default();
        options.advanced.database.validate_schema = validate_schema;
        checks_schema(&options)
    };
    assert!(checks(None));
    assert!(checks(Some(true)));
    assert!(!checks(Some(false)));
}

mod registry {
    use super::*;

    fn adapter() -> Arc<dyn DbAdapter> {
        Arc::new(NullAdapter)
    }

    #[test]
    fn finds_the_check_registered_for_an_adapter_and_nothing_for_others() {
        let (adapter, other) = (adapter(), self::adapter());
        let check = Arc::new(Store::default()).check().shared();
        register_schema_check(&adapter, check.clone(), true);
        assert!(Arc::ptr_eq(&schema_check_for(&adapter).unwrap(), &check));
        assert!(runtime_schema_check_for(&adapter).is_some());
        assert!(schema_check_for(&other).is_none());
    }

    #[tokio::test]
    async fn keeps_an_explicit_check_when_runtime_validation_is_disabled() {
        let adapter = adapter();
        let store = Arc::new(Store::default());
        register_schema_check(&adapter, store.check().shared(), false);
        assert!(runtime_schema_check_for(&adapter).is_none());
        settle(&schema_check_for(&adapter).unwrap()).await.unwrap();
        assert_eq!(store.calls(), 1);
    }
}
