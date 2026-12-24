//! Task-scoped storage, the counterpart of Node's `AsyncLocalStorage`.
//!
//! Upstream has to locate an `AsyncLocalStorage` constructor at runtime, warn
//! when there is none, and fall back to a polyfill that mixes up overlapping
//! requests. Tokio's task-locals are always available and never do, so this
//! module only wraps them in a value-based API: a [`AsyncLocalStorage`] can be
//! declared as a `static` for any type.

use std::any::Any;
use std::collections::HashMap;
use std::future::Future;
use std::marker::PhantomData;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

type Frames = Arc<HashMap<u64, Arc<dyn Any + Send + Sync>>>;

tokio::task_local! {
    static FRAMES: Frames;
}

/// Holds a value for the duration of a future and everything it awaits.
///
/// Concurrent runs keep their own stores and nested runs shadow the outer one.
/// Work moved to another task with `tokio::spawn` does not inherit the store.
///
/// ```
/// # use std::sync::Arc;
/// # use better_auth_core::async_hooks::AsyncLocalStorage;
/// static REQUEST_ID: AsyncLocalStorage<String> = AsyncLocalStorage::new();
///
/// # tokio::runtime::Runtime::new().unwrap().block_on(async {
/// let id = REQUEST_ID
///     .run(Arc::new("abc".to_string()), async { REQUEST_ID.get_store() })
///     .await;
/// assert_eq!(id.unwrap().as_str(), "abc");
/// assert!(REQUEST_ID.get_store().is_none());
/// # });
/// ```
pub struct AsyncLocalStorage<T> {
    id: OnceLock<u64>,
    marker: PhantomData<fn() -> T>,
}

impl<T> AsyncLocalStorage<T> {
    /// Creates an empty storage.
    pub const fn new() -> Self {
        Self {
            id: OnceLock::new(),
            marker: PhantomData,
        }
    }

    fn id(&self) -> u64 {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        *self
            .id
            .get_or_init(|| NEXT_ID.fetch_add(1, Ordering::Relaxed))
    }
}

impl<T: Send + Sync + 'static> AsyncLocalStorage<T> {
    fn frames_with(&self, store: Arc<T>) -> Frames {
        let mut frames = FRAMES
            .try_with(|frames| frames.as_ref().clone())
            .unwrap_or_default();
        frames.insert(self.id(), store);
        Arc::new(frames)
    }

    /// Runs a future with `store` installed until it completes.
    pub async fn run<F: Future>(&self, store: Arc<T>, future: F) -> F::Output {
        FRAMES.scope(self.frames_with(store), future).await
    }

    /// Runs a closure with `store` installed until it returns.
    pub fn run_sync<R>(&self, store: Arc<T>, f: impl FnOnce() -> R) -> R {
        FRAMES.sync_scope(self.frames_with(store), f)
    }

    /// The store of the innermost run, or `None` outside of one.
    pub fn get_store(&self) -> Option<Arc<T>> {
        FRAMES
            .try_with(|frames| frames.get(&self.id()).cloned())
            .ok()
            .flatten()
            .and_then(|store| store.downcast().ok())
    }
}

impl<T> Default for AsyncLocalStorage<T> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    //! Ported from `packages/core/src/async_hooks/index.test.ts` and
    //! `pure.index.test.ts`.
    //!
    //! Most upstream cases cover how JavaScript finds a constructor: mocked
    //! module exports, `process.getBuiltinModule`, `globalThis` overrides,
    //! browser detection, and warnings. None of that can occur here, because
    //! the storage is linked into the binary. The cases about how a store
    //! behaves are ported below, including the ones upstream's polyfill cannot
    //! satisfy.

    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::time::Duration;

    use super::*;

    async fn read(storage: &AsyncLocalStorage<String>, store: &str, delay: u64) -> Option<String> {
        storage
            .run(Arc::new(store.to_owned()), async {
                tokio::time::sleep(Duration::from_millis(delay)).await;
                storage.get_store().map(|store| store.as_ref().clone())
            })
            .await
    }

    fn current(storage: &AsyncLocalStorage<String>) -> Option<String> {
        storage.get_store().map(|store| store.as_ref().clone())
    }

    /// Covers the constructor lookup cases: storage works on first use, from
    /// any runtime, with nothing to configure.
    #[tokio::test]
    async fn is_available_on_first_use() {
        let storage = AsyncLocalStorage::new();
        assert_eq!(read(&storage, "store", 0).await.as_deref(), Some("store"));
        assert_eq!(
            futures::executor::block_on(
                storage.run(Arc::new("store".into()), async { current(&storage) })
            )
            .as_deref(),
            Some("store")
        );
    }

    #[test]
    fn restores_nested_synchronous_stores() {
        let storage = AsyncLocalStorage::new();
        assert_eq!(current(&storage), None);
        let result = storage.run_sync(Arc::new("outer".into()), || {
            assert_eq!(current(&storage).as_deref(), Some("outer"));
            let inner = storage.run_sync(Arc::new("inner".into()), || current(&storage));
            assert_eq!(inner.as_deref(), Some("inner"));
            assert_eq!(current(&storage).as_deref(), Some("outer"));
            "result"
        });
        assert_eq!(result, "result");
        assert_eq!(current(&storage), None);
    }

    #[tokio::test]
    async fn keeps_a_store_until_an_asynchronous_callback_settles() {
        let storage = AsyncLocalStorage::new();
        let result = storage
            .run(Arc::new("request".into()), async {
                tokio::task::yield_now().await;
                current(&storage)
            })
            .await;
        assert_eq!(result.as_deref(), Some("request"));
        assert_eq!(current(&storage), None);
    }

    #[test]
    fn restores_the_previous_store_when_a_callback_panics() {
        let storage: AsyncLocalStorage<String> = AsyncLocalStorage::new();
        let fail = |store: &str| {
            catch_unwind(AssertUnwindSafe(|| {
                storage.run_sync(Arc::new(store.to_owned()), || {
                    std::panic::resume_unwind(Box::new("callback failed"))
                })
            }))
            .map(|(): ()| ())
        };
        assert!(fail("top").is_err());
        assert_eq!(current(&storage), None);
        let read = storage.run_sync(Arc::new("outer".into()), || {
            assert!(fail("inner").is_err());
            current(&storage)
        });
        assert_eq!(read.as_deref(), Some("outer"));
        assert_eq!(current(&storage), None);
    }

    #[tokio::test(start_paused = true)]
    async fn leaves_nothing_installed_when_the_later_run_settles_first() {
        let storage = AsyncLocalStorage::new();
        let (first, second) =
            tokio::join!(read(&storage, "first", 10), read(&storage, "second", 0));
        assert_eq!(first.as_deref(), Some("first"));
        assert_eq!(second.as_deref(), Some("second"));
        assert_eq!(current(&storage), None);
    }

    #[tokio::test(start_paused = true)]
    async fn leaves_nothing_installed_when_the_earlier_run_settles_first() {
        let storage = AsyncLocalStorage::new();
        let (first, second) =
            tokio::join!(read(&storage, "first", 0), read(&storage, "second", 10));
        // The polyfill reports "second" for both; task-locals keep them apart.
        assert_eq!(first.as_deref(), Some("first"));
        assert_eq!(second.as_deref(), Some("second"));
        assert_eq!(current(&storage), None);
    }

    #[tokio::test(start_paused = true)]
    async fn keeps_a_reused_store_for_the_run_that_is_still_active() {
        let storage = AsyncLocalStorage::new();
        let (first, other, last) = tokio::join!(
            read(&storage, "same", 0),
            read(&storage, "other", 30),
            read(&storage, "same", 10)
        );
        assert_eq!(first.as_deref(), Some("same"));
        assert_eq!(other.as_deref(), Some("other"));
        assert_eq!(last.as_deref(), Some("same"));
        assert_eq!(current(&storage), None);
    }

    #[tokio::test]
    async fn separate_storages_do_not_share_stores() {
        let first = AsyncLocalStorage::new();
        let second: AsyncLocalStorage<String> = AsyncLocalStorage::new();
        first
            .run(Arc::new("first".to_owned()), async {
                assert_eq!(current(&second), None);
                second
                    .run(Arc::new("second".into()), async {
                        assert_eq!(current(&first).as_deref(), Some("first"));
                        assert_eq!(current(&second).as_deref(), Some("second"));
                    })
                    .await;
            })
            .await;
    }
}
