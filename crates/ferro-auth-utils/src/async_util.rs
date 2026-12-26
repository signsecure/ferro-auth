//! Bounded-concurrency async mapping utilities.
//!
//! Ported from `packages/core/src/utils/async.ts`.

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use thiserror::Error;

/// Cancellation controller similar to Web `AbortController`.
#[derive(Debug, Clone, Default)]
pub struct AbortController {
    state: Arc<AbortState>,
}

/// Read-only view of an [`AbortController`] similar to Web `AbortSignal`.
#[derive(Debug, Clone)]
pub struct AbortSignal {
    state: Arc<AbortState>,
}

#[derive(Debug, Default)]
struct AbortState {
    aborted: AtomicBool,
    reason: Mutex<Option<String>>,
}

impl AbortController {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn signal(&self) -> AbortSignal {
        AbortSignal {
            state: Arc::clone(&self.state),
        }
    }

    pub fn abort(&self, reason: impl Into<String>) {
        if let Ok(mut guard) = self.state.reason.lock()
            && guard.is_none()
        {
            *guard = Some(reason.into());
        }
        self.state.aborted.store(true, Ordering::SeqCst);
    }
}

impl AbortSignal {
    pub fn is_aborted(&self) -> bool {
        self.state.aborted.load(Ordering::SeqCst)
    }

    pub fn reason(&self) -> Option<String> {
        self.state.reason.lock().ok().and_then(|g| g.clone())
    }
}

/// Options for [`map_concurrent`].
#[derive(Debug, Clone)]
pub struct MapConcurrentOptions {
    /// Max in-flight mappers. Non-integer values are floored, then clamped to `[1, items.len()]`.
    /// `NaN`, `0`, or negative values fall back to `1`.
    pub concurrency: f64,
    /// Optional abort signal. Checked before start and at each iteration boundary.
    pub signal: Option<AbortSignal>,
}

impl MapConcurrentOptions {
    pub fn new(concurrency: f64) -> Self {
        Self {
            concurrency,
            signal: None,
        }
    }

    pub fn with_signal(mut self, signal: AbortSignal) -> Self {
        self.signal = Some(signal);
        self
    }
}

/// Error returned by [`map_concurrent`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum MapConcurrentError<E> {
    #[error("{0}")]
    Aborted(String),
    #[error(transparent)]
    Mapper(E),
}

/// Runs an async mapper over `items` with bounded concurrency.
///
/// Preserves input order in the returned `Vec<R>`. Fails fast on the first mapper
/// error or abort signal and stops scheduling new items.
pub async fn map_concurrent<T, R, E, F, Fut>(
    items: &[T],
    f: F,
    options: MapConcurrentOptions,
) -> Result<Vec<R>, MapConcurrentError<E>>
where
    T: Sync,
    R: Send,
    E: Send,
    F: Fn(&T, usize) -> Fut + Sync,
    Fut: Future<Output = Result<R, E>> + Send,
{
    let n = items.len();
    if n == 0 {
        return Ok(Vec::new());
    }

    if let Some(ref sig) = options.signal
        && sig.is_aborted()
    {
        return Err(MapConcurrentError::Aborted(
            sig.reason().unwrap_or_else(|| "Aborted".to_string()),
        ));
    }

    let raw = options.concurrency.floor();
    let clamped = if raw.is_nan() || raw < 1.0 {
        1usize
    } else if raw >= n as f64 {
        n
    } else {
        raw as usize
    };
    let width = clamped.min(n).max(1);

    let results: Vec<Mutex<Option<R>>> = (0..n).map(|_| Mutex::new(None)).collect();
    let next_idx = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);

    let worker = || async {
        loop {
            if failed.load(Ordering::SeqCst) {
                return Ok(());
            }
            if let Some(ref sig) = options.signal
                && sig.is_aborted()
            {
                failed.store(true, Ordering::SeqCst);
                return Err(MapConcurrentError::Aborted(
                    sig.reason().unwrap_or_else(|| "Aborted".to_string()),
                ));
            }

            let i = next_idx.fetch_add(1, Ordering::SeqCst);
            if i >= n {
                return Ok(());
            }

            match f(&items[i], i).await {
                Ok(val) => {
                    if let Ok(mut slot) = results[i].lock() {
                        *slot = Some(val);
                    }
                }
                Err(err) => {
                    failed.store(true, Ordering::SeqCst);
                    return Err(MapConcurrentError::Mapper(err));
                }
            }
        }
    };

    let workers = (0..width).map(|_| worker()).collect::<Vec<_>>();
    try_join_all_workers(workers).await?;

    let mut out = Vec::with_capacity(n);
    for slot in results {
        if let Some(val) = slot.into_inner().ok().flatten() {
            out.push(val);
        }
    }
    Ok(out)
}

/// Polls a vector of worker futures concurrently on the current task (no `'static` bound required),
/// returning immediately on the first `Err` and dropping all remaining in-flight futures.
async fn try_join_all_workers<E, Fut: Future<Output = Result<(), E>>>(
    futs: Vec<Fut>,
) -> Result<(), E> {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct TryJoinAll<Fut> {
        futs: Vec<Option<Pin<Box<Fut>>>>,
    }

    impl<E, Fut: Future<Output = Result<(), E>>> Future for TryJoinAll<Fut> {
        type Output = Result<(), E>;

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let mut all_done = true;
            for slot in &mut self.futs {
                if let Some(fut) = slot.as_mut() {
                    match fut.as_mut().poll(cx) {
                        Poll::Ready(Ok(())) => *slot = None,
                        Poll::Ready(Err(err)) => {
                            // Drop all remaining in-flight futures immediately.
                            self.futs.clear();
                            return Poll::Ready(Err(err));
                        }
                        Poll::Pending => all_done = false,
                    }
                }
            }
            if all_done {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        }
    }

    let boxed = futs.into_iter().map(|f| Some(Box::pin(f))).collect();
    TryJoinAll { futs: boxed }.await
}
