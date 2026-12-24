//! A key-value store that lives as long as one request.

use std::any::Any;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::marker::PhantomData;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use futures::future::BoxFuture;

use crate::async_hooks::AsyncLocalStorage;
use crate::error::{Error, Result};

type StoredValue = Arc<dyn Any + Send + Sync>;

/// The value of one [`RequestState`] in one request.
#[derive(Default)]
struct Slot {
    value: Mutex<Option<StoredValue>>,
    /// Held while the initializer runs, so that concurrent readers wait for it
    /// instead of running it again.
    init: tokio::sync::Mutex<()>,
}

impl Slot {
    fn get(&self) -> Option<StoredValue> {
        lock(&self.value).clone()
    }

    fn set(&self, value: StoredValue) {
        *lock(&self.value) = Some(value);
    }
}

/// The values of one request, keyed by the [`RequestState`] that owns them.
#[derive(Default)]
pub struct RequestStateStore {
    slots: Mutex<HashMap<u64, Arc<Slot>>>,
}

impl RequestStateStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn slot(&self, key: u64) -> Arc<Slot> {
        lock(&self.slots).entry(key).or_default().clone()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl fmt::Debug for RequestStateStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestStateStore")
            .field("len", &lock(&self.slots).len())
            .finish()
    }
}

static REQUEST_STATE: AsyncLocalStorage<RequestStateStore> = AsyncLocalStorage::new();

/// The storage behind the functions of this module.
pub fn request_state_storage() -> &'static AsyncLocalStorage<RequestStateStore> {
    &REQUEST_STATE
}

/// Whether the current task runs within [`run_with_request_state`].
pub fn has_request_state() -> bool {
    REQUEST_STATE.get_store().is_some()
}

/// The store of the current request.
///
/// # Errors
///
/// Fails outside of [`run_with_request_state`].
pub fn current_request_state() -> Result<Arc<RequestStateStore>> {
    REQUEST_STATE.get_store().ok_or_else(|| {
        Error::msg(
            "No request state found. Please make sure you are calling this function within a `run_with_request_state` callback.",
        )
    })
}

/// Awaits a future with `store` as the current request's state.
pub async fn run_with_request_state<F: Future>(
    store: Arc<RequestStateStore>,
    future: F,
) -> F::Output {
    REQUEST_STATE.run(store, future).await
}

type Init<T> = Arc<dyn Fn() -> BoxFuture<'static, Result<T>> + Send + Sync>;

/// A request-scoped value, created with [`define_request_state`].
pub struct RequestState<T> {
    key: u64,
    init: Init<T>,
    marker: PhantomData<fn() -> T>,
}

impl<T> Clone for RequestState<T> {
    fn clone(&self) -> Self {
        Self {
            key: self.key,
            init: self.init.clone(),
            marker: PhantomData,
        }
    }
}

impl<T> RequestState<T> {
    /// Identifies this state within a request's store, for debugging.
    pub fn key(&self) -> u64 {
        self.key
    }
}

impl<T: Clone + Send + Sync + 'static> RequestState<T> {
    /// Reads the value, initializing it on the first read of each request.
    ///
    /// Concurrent first reads share one run of the initializer. A value that is
    /// [set](Self::set) in the meantime wins over its result. The initializer
    /// must not read the value it computes, which would wait forever.
    ///
    /// # Errors
    ///
    /// Fails outside of a request, or when the initializer fails. The next read
    /// then runs it again.
    pub async fn get(&self) -> Result<T> {
        let slot = current_request_state()?.slot(self.key);
        if let Some(value) = slot.get() {
            return Self::downcast(&value);
        }
        let _initializing = slot.init.lock().await;
        if let Some(value) = slot.get() {
            return Self::downcast(&value);
        }
        let value: StoredValue = Arc::new((self.init)().await?);
        let value = lock(&slot.value).get_or_insert(value).clone();
        Self::downcast(&value)
    }

    fn downcast(value: &StoredValue) -> Result<T> {
        value
            .downcast_ref::<T>()
            .cloned()
            .ok_or_else(|| Error::msg("Request state holds a value of another type."))
    }

    /// Replaces the value.
    ///
    /// # Errors
    ///
    /// Fails outside of a request.
    pub fn set(&self, value: T) -> Result<()> {
        let slot = current_request_state()?.slot(self.key);
        slot.set(Arc::new(value));
        Ok(())
    }
}

/// Defines a request-scoped value.
///
/// `init` runs on the first [`RequestState::get`] of each request that did not
/// set a value before.
///
/// ```
/// # use std::sync::Arc;
/// # use better_auth_core::context::*;
/// # tokio::runtime::Runtime::new().unwrap().block_on(async {
/// let visits = define_request_state(|| async { Ok(0) });
/// run_with_request_state(Arc::new(RequestStateStore::new()), async {
///     visits.set(visits.get().await? + 1)?;
///     assert_eq!(visits.get().await?, 1);
///     Ok::<_, better_auth_core::Error>(())
/// })
/// .await
/// .unwrap();
/// # });
/// ```
pub fn define_request_state<T, F, Fut>(init: F) -> RequestState<T>
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<T>> + Send + 'static,
{
    static NEXT_KEY: AtomicU64 = AtomicU64::new(0);
    RequestState {
        key: NEXT_KEY.fetch_add(1, Ordering::Relaxed),
        init: Arc::new(move || Box::pin(init())),
        marker: PhantomData,
    }
}

#[cfg(test)]
mod tests {
    //! Ported from `packages/core/src/context/request-state.test.ts`.

    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    use futures::future::join_all;

    use super::*;

    fn store() -> Arc<RequestStateStore> {
        Arc::new(RequestStateStore::new())
    }

    #[tokio::test]
    async fn executes_a_future_within_the_request_state_context() {
        let result = run_with_request_state(store(), async {
            assert!(has_request_state());
            "success"
        })
        .await;
        assert_eq!(result, "success");
    }

    #[tokio::test(start_paused = true)]
    async fn isolates_request_states_between_concurrent_requests() {
        let state = define_request_state(|| async { Ok(String::new()) });
        let request = |id: &'static str, delay| {
            let state = state.clone();
            run_with_request_state(store(), async move {
                state.set(id.to_owned()).unwrap();
                tokio::time::sleep(Duration::from_millis(delay)).await;
                state.get().await.unwrap()
            })
        };
        let (first, second) = tokio::join!(request("store1", 10), request("store2", 5));
        assert_eq!(first, "store1");
        assert_eq!(second, "store2");
    }

    #[tokio::test]
    async fn supports_nested_async_operations() {
        let state = define_request_state(|| async { Ok(1) });
        run_with_request_state(store(), async {
            let nested = async {
                let current = state.get().await.unwrap();
                state.set(current + 1).unwrap();
                state.get().await.unwrap()
            }
            .await;
            assert_eq!(nested, 2);
            assert_eq!(state.get().await.unwrap(), 2);
        })
        .await;
    }

    #[tokio::test]
    async fn initializes_once_per_request() {
        static RUNS: AtomicUsize = AtomicUsize::new(0);
        let state = define_request_state(|| async { Ok(RUNS.fetch_add(1, Ordering::SeqCst)) });
        for expected in 0..2 {
            run_with_request_state(store(), async {
                assert_eq!(state.get().await.unwrap(), expected);
                assert_eq!(state.get().await.unwrap(), expected);
            })
            .await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn initializes_once_for_concurrent_first_reads() {
        let runs = Arc::new(AtomicUsize::new(0));
        let counter = runs.clone();
        let state = define_request_state(move || {
            let run = counter.fetch_add(1, Ordering::SeqCst);
            async move {
                tokio::time::sleep(Duration::from_millis(10)).await;
                Ok(run)
            }
        });
        let store = store();
        let reads = (0..8).map(|_| {
            let state = state.clone();
            let read = async move { state.get().await.unwrap() };
            tokio::spawn(run_with_request_state(store.clone(), read))
        });
        for value in join_all(reads).await {
            assert_eq!(value.unwrap(), 0);
        }
        assert_eq!(runs.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn initializing_one_state_does_not_block_another() {
        let slow = define_request_state(|| async {
            tokio::time::sleep(Duration::from_secs(60)).await;
            Ok("slow")
        });
        // Reads another state, as an initializer may.
        let inner = define_request_state(|| async { Ok("fast") });
        let outer = define_request_state(move || {
            let inner = inner.clone();
            async move { inner.get().await }
        });
        run_with_request_state(store(), async {
            let mut pending = Box::pin(slow.get());
            assert!(futures::poll!(&mut pending).is_pending());
            let read = tokio::time::timeout(Duration::from_secs(1), outer.get());
            assert_eq!(read.await.unwrap().unwrap(), "fast");
            assert_eq!(pending.await.unwrap(), "slow");
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn an_explicit_value_wins_over_a_pending_initializer() {
        let state = define_request_state(|| async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            Ok("initial")
        });
        run_with_request_state(store(), async {
            let mut read = Box::pin(state.get());
            assert!(futures::poll!(&mut read).is_pending());
            state.set("explicit").unwrap();
            // Readers do not wait for an initializer that no longer matters.
            assert_eq!(state.get().await.unwrap(), "explicit");
            assert_eq!(read.await.unwrap(), "explicit");
            assert_eq!(state.get().await.unwrap(), "explicit");
        })
        .await;
    }

    #[tokio::test]
    async fn initializes_again_after_a_failure_or_cancellation() {
        let runs = Arc::new(AtomicUsize::new(0));
        let counter = runs.clone();
        let state = define_request_state(move || {
            let run = counter.fetch_add(1, Ordering::SeqCst);
            async move {
                match run {
                    0 => Err(Error::msg("unavailable")),
                    1 => std::future::pending().await,
                    run => Ok(run),
                }
            }
        });
        run_with_request_state(store(), async {
            let error = state.get().await.unwrap_err();
            assert_eq!(error.to_string(), "unavailable");
            let mut cancelled = Box::pin(state.get());
            assert!(futures::poll!(&mut cancelled).is_pending());
            drop(cancelled);
            assert_eq!(state.get().await.unwrap(), 2);
        })
        .await;
    }

    #[test]
    fn has_no_request_state_outside_of_a_request() {
        assert!(!has_request_state());
    }

    #[tokio::test]
    async fn has_request_state_within_a_request() {
        run_with_request_state(store(), async { assert!(has_request_state()) }).await;
    }

    #[test]
    fn fails_to_return_a_store_outside_of_a_request() {
        let error = current_request_state().unwrap_err();
        assert!(error.to_string().contains("No request state found"));
    }

    #[tokio::test]
    async fn returns_the_current_store_within_a_request() {
        let store = store();
        run_with_request_state(store.clone(), async {
            assert!(Arc::ptr_eq(&current_request_state().unwrap(), &store));
        })
        .await;
    }

    #[tokio::test]
    async fn preserves_each_request_state_across_concurrent_first_calls() {
        let stores: Vec<_> = (0..32).map(|_| store()).collect();
        let current = join_all(stores.iter().map(|store| {
            run_with_request_state(store.clone(), async {
                tokio::task::yield_now().await;
                current_request_state().unwrap()
            })
        }))
        .await;
        for (current, store) in current.iter().zip(&stores) {
            assert!(Arc::ptr_eq(current, store));
        }
    }
}
