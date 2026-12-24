//! The database transaction of the current task.

use std::fmt;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, PoisonError};

use futures::FutureExt;
use futures::future::BoxFuture;

use crate::async_hooks::AsyncLocalStorage;
use crate::db::adapter::DbAdapter;
use crate::db::schema_check::runtime_schema_check_for;
use crate::env::logger;
use crate::error::{Error, Result};

type HookFuture = BoxFuture<'static, Result<()>>;

/// Work queued to run once the current transaction commits.
pub struct PendingHook {
    run: Box<dyn FnOnce() -> HookFuture + Send>,
    handled: bool,
}

impl PendingHook {
    /// Creates a hook. Pass `handled` when the hook deals with its own errors,
    /// so that it also runs after another hook failed.
    pub fn new<F, Fut>(run: F, handled: bool) -> Self
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        Self {
            run: Box::new(move || Box::pin(run())),
            handled,
        }
    }

    /// Whether the hook deals with its own errors.
    pub fn is_handled(&self) -> bool {
        self.handled
    }

    /// Runs the hook.
    pub fn run(self) -> HookFuture {
        (self.run)()
    }
}

impl fmt::Debug for PendingHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingHook")
            .field("handled", &self.handled)
            .finish_non_exhaustive()
    }
}

/// The adapter of the current task and the hooks waiting on it.
pub struct TransactionContext {
    adapter: Arc<dyn DbAdapter>,
    pending_hooks: Mutex<Vec<PendingHook>>,
    is_transaction_active: bool,
}

impl TransactionContext {
    /// Creates a context with no pending hooks.
    pub fn new(adapter: Arc<dyn DbAdapter>, is_transaction_active: bool) -> Self {
        Self {
            adapter,
            pending_hooks: Mutex::default(),
            is_transaction_active,
        }
    }

    /// The adapter to run queries on.
    pub fn adapter(&self) -> &Arc<dyn DbAdapter> {
        &self.adapter
    }

    /// Whether the adapter is bound to an open transaction.
    pub fn is_transaction_active(&self) -> bool {
        self.is_transaction_active
    }

    /// Queues a hook.
    pub fn push_hook(&self, hook: PendingHook) {
        self.hooks().push(hook);
    }

    /// Removes and returns every queued hook.
    pub fn take_hooks(&self) -> Vec<PendingHook> {
        std::mem::take(&mut self.hooks())
    }

    fn hooks(&self) -> std::sync::MutexGuard<'_, Vec<PendingHook>> {
        self.pending_hooks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl fmt::Debug for TransactionContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransactionContext")
            .field("adapter", &self.adapter.id())
            .field("pending_hooks", &self.hooks())
            .field("is_transaction_active", &self.is_transaction_active)
            .finish()
    }
}

static TRANSACTION: AsyncLocalStorage<TransactionContext> = AsyncLocalStorage::new();

/// The storage behind the functions of this module. Most callers want
/// [`current_adapter`].
pub fn transaction_storage() -> &'static AsyncLocalStorage<TransactionContext> {
    &TRANSACTION
}

/// The adapter context of the current task, if there is one.
pub fn current_transaction_context() -> Option<Arc<TransactionContext>> {
    TRANSACTION.get_store()
}

/// The adapter bound to the current transaction, or `fallback` outside of one.
pub fn current_adapter(fallback: &Arc<dyn DbAdapter>) -> Arc<dyn DbAdapter> {
    current_transaction_context()
        .map_or_else(|| fallback.clone(), |context| context.adapter.clone())
}

/// Awaits a future with `adapter` as the current adapter, outside of any
/// transaction.
///
/// # Errors
///
/// Returns the error of the future, or of a hook left pending in the context.
pub async fn run_with_adapter<T, F>(adapter: &Arc<dyn DbAdapter>, future: F) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    let context = Arc::new(TransactionContext::new(adapter.clone(), false));
    let result = TRANSACTION.run(context.clone(), future).await;
    // Hooks run even if the future failed.
    for hook in context.take_hooks() {
        hook.run().await?;
    }
    result
}

/// Reports failures of after-commit hooks. Its own errors and panics are
/// ignored.
pub type HookErrorHandler = Arc<dyn Fn(Error) -> HookFuture + Send + Sync>;

/// Options of [`run_with_transaction_options`].
#[derive(Clone, Default)]
pub struct TransactionOptions {
    /// Receives the failures of after-commit hooks, which then no longer fail
    /// the transaction call.
    pub on_after_commit_hook_error: Option<HookErrorHandler>,
}

impl fmt::Debug for TransactionOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransactionOptions")
            .field(
                "on_after_commit_hook_error",
                &self
                    .on_after_commit_hook_error
                    .as_ref()
                    .map(|_| "<function>"),
            )
            .finish()
    }
}

/// Runs `f` in a transaction, joining the current one when there is one.
///
/// See [`run_with_transaction_options`].
///
/// # Errors
///
/// Returns the error of `f`, of the transaction, or of an after-commit hook.
pub async fn run_with_transaction<T, F, Fut>(adapter: &Arc<dyn DbAdapter>, f: F) -> Result<T>
where
    T: Send,
    F: Fn() -> Fut + Send + Sync,
    Fut: Future<Output = Result<T>> + Send,
{
    run_with_transaction_options(adapter, f, TransactionOptions::default()).await
}

/// Runs `f` in a transaction, then runs the hooks queued with
/// [`queue_after_transaction_hook`] once the work commits.
///
/// `f` joins the current transaction when there is one. An adapter may call it
/// again after a transient abort, in which case only the hooks of the attempt
/// that commits run.
///
/// When the adapter has no real transaction, writes are applied as they happen
/// and cannot roll back, so queued hooks also run when `f` fails. The original
/// error is still returned. A hook failure on that path goes to
/// `on_after_commit_hook_error`, or is logged when there is none.
///
/// Otherwise, without `on_after_commit_hook_error`, the first hook failure is
/// returned once the queue ends and later failures are logged. A failed hook
/// without its own error handler skips the later hooks that have none.
///
/// # Errors
///
/// Returns the error of `f`, of the transaction, or of an after-commit hook.
pub async fn run_with_transaction_options<T, F, Fut>(
    adapter: &Arc<dyn DbAdapter>,
    f: F,
    options: TransactionOptions,
) -> Result<T>
where
    T: Send,
    F: Fn() -> Fut + Send + Sync,
    Fut: Future<Output = Result<T>> + Send,
{
    if current_transaction_context().is_some_and(|context| context.is_transaction_active) {
        return f().await;
    }
    // Settle the schema verdict before the transaction holds the connection a
    // single-connection store would need for the lookup.
    if let Some(pending) = runtime_schema_check_for(adapter).and_then(|check| check.check()) {
        pending.await?;
    }

    let output = Mutex::new(None);
    let attempt: Mutex<Option<Arc<TransactionContext>>> = Mutex::new(None);
    let result = {
        let (f, output, attempt) = (&f, &output, &attempt);
        adapter
            .transaction(Box::new(move |trx| {
                let context = Arc::new(TransactionContext::new(trx, true));
                *lock(attempt) = Some(context.clone());
                Box::pin(async move {
                    let value = TRANSACTION.run(context, async { f().await }).await?;
                    *lock(output) = Some(value);
                    Ok(())
                })
            }))
            .await
    };
    let hooks = lock(&attempt)
        .take()
        .map(|context| context.take_hooks())
        .unwrap_or_default();

    if let Err(error) = result {
        // Without a real transaction nothing rolled back, so the hooks queued
        // for those writes still have to run. The original error wins.
        let applied_directly = adapter
            .options()
            .is_some_and(|options| options.adapter_config.transaction.is_none());
        if applied_directly {
            run_pending_hooks(hooks, &options, false).await?;
        }
        return Err(error);
    }
    run_pending_hooks(hooks, &options, true).await?;
    lock(&output)
        .take()
        .ok_or_else(|| Error::msg("The adapter completed a transaction without running it."))
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Logs a hook failure. A log handler that panics must not skip later hooks or
/// replace the original error.
fn log_hook_failure(message: &str, error: Error) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        logger().error(message, &[error.into()])
    }));
}

/// Runs hooks in order. Unhandled failures are returned if `committed`, and
/// logged otherwise.
async fn run_pending_hooks(
    hooks: Vec<PendingHook>,
    options: &TransactionOptions,
    committed: bool,
) -> Result<()> {
    let mut first_failure = None;
    let mut later_failures = Vec::new();
    let mut skip_unhandled = false;
    for hook in hooks {
        let handled = hook.handled;
        if skip_unhandled && !handled {
            continue;
        }
        let Err(error) = hook.run().await else {
            continue;
        };
        if let Some(report) = &options.on_after_commit_hook_error {
            // Reporting cannot roll back committed work or suppress later hooks,
            // whether it fails or panics, right away or while it is awaited.
            let _ = AssertUnwindSafe(async { report(error).await })
                .catch_unwind()
                .await;
        } else if committed {
            skip_unhandled |= !handled;
            if first_failure.is_none() {
                first_failure = Some(error);
            } else {
                later_failures.push(error);
            }
        } else {
            log_hook_failure(
                "Failed to run an after-commit hook for work that could not roll back",
                error,
            );
        }
    }
    for failure in later_failures {
        log_hook_failure("Failed to run an after-commit hook", failure);
    }
    first_failure.map_or(Ok(()), Err)
}

/// Queues work to run after the current transaction commits, or runs it now
/// outside of one.
///
/// When the adapter has no real transaction, the hook also runs if the
/// surrounding work fails, since its writes were kept.
///
/// # Errors
///
/// Returns the error of a hook that ran immediately.
pub async fn queue_after_transaction_hook<F, Fut>(hook: F) -> Result<()>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    queue(PendingHook::new(hook, false)).await
}

/// Like [`queue_after_transaction_hook`], with a handler for the hook's
/// failure. Such a hook also runs when an earlier queued hook failed.
///
/// # Errors
///
/// Returns the error of the handler of a hook that ran immediately.
pub async fn queue_after_transaction_hook_with_handler<F, Fut, H, HFut>(
    hook: F,
    on_error: H,
) -> Result<()>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = Result<()>> + Send + 'static,
    H: FnOnce(Error) -> HFut + Send + 'static,
    HFut: Future<Output = Result<()>> + Send + 'static,
{
    let hook = move || async move {
        match hook().await {
            Ok(()) => Ok(()),
            Err(error) => on_error(error).await,
        }
    };
    queue(PendingHook::new(hook, true)).await
}

async fn queue(hook: PendingHook) -> Result<()> {
    match current_transaction_context() {
        Some(context) if context.is_transaction_active => {
            context.push_hook(hook);
            Ok(())
        }
        _ => hook.run().await,
    }
}

#[cfg(test)]
#[path = "transaction_tests.rs"]
mod tests;
