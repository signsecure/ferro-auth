//! A database whose queries can be watched and disturbed.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use better_auth_adapters::sqlite::SqliteAdapter;
use better_auth_core::db::DbRecord;
use better_auth_core::db::adapter::{
    AdapterAction, AdapterOptions, CreateArgs, DbAdapter, FindManyArgs, FindOneArgs, IncrementArgs,
    TransactionCallback, UpdateArgs, WhereArgs,
};
use better_auth_core::error::{Error, Result};
use better_auth_core::types::{BetterAuthOptions, Callback, DatabaseOption};
use futures::future::BoxFuture;
use tokio::sync::oneshot;

type Hook = Arc<dyn Fn(AdapterAction, String) -> BoxFuture<'static, Result<()>> + Send + Sync>;

/// Runs a hook before each query.
#[derive(Clone, Default)]
pub struct Watch {
    hook: Arc<Mutex<Option<Hook>>>,
    queries: Arc<Mutex<Vec<(AdapterAction, String)>>>,
    written: Arc<Mutex<Vec<DbRecord>>>,
    inner: Arc<Mutex<Option<Arc<dyn DbAdapter>>>>,
    holds: Arc<Mutex<Vec<Hold>>>,
    transactions: Arc<AtomicUsize>,
    transaction_error: Arc<Mutex<Option<Error>>>,
    after_rollback: Arc<Mutex<Option<BoxFuture<'static, ()>>>>,
}

/// A query that waits before it runs.
struct Hold {
    action: AdapterAction,
    model: String,
    reached: oneshot::Sender<()>,
    released: oneshot::Receiver<()>,
}

/// Controls a query that waits. Dropping it lets the query run.
pub struct Held {
    reached: oneshot::Receiver<()>,
    released: oneshot::Sender<()>,
}

impl Held {
    /// Waits until the query is about to run.
    pub async fn reached(&mut self) {
        (&mut self.reached).await.expect("the query is made");
    }

    pub fn release(self) {
        let _ = self.released.send(());
    }
}

impl Watch {
    /// A migrated SQLite database that is watched.
    pub async fn sqlite(&self, options: &BetterAuthOptions) -> DatabaseOption {
        let watch = self.clone();
        let database = SqliteAdapter::in_memory().unwrap();
        database.migrate(options).await.unwrap();
        DatabaseOption::Factory(Callback(Arc::new(move |options| {
            let inner = database.adapter(options)?;
            *watch.inner.lock().unwrap() = Some(inner.clone());
            Ok(watch.watched(inner))
        })))
    }

    /// Watches another database too.
    pub fn watched(&self, inner: Arc<dyn DbAdapter>) -> Arc<dyn DbAdapter> {
        Arc::new(Watched {
            inner,
            watch: self.clone(),
        })
    }

    /// Fails queries for which the function returns true.
    pub fn fail(&self, fails: impl Fn(AdapterAction, &str) -> bool + Send + Sync + 'static) {
        self.before(move |action, model| {
            let fails = fails(action, &model);
            Box::pin(async move {
                match fails {
                    true => Err(Error::msg("fetch failed")),
                    false => Ok(()),
                }
            })
        });
    }

    /// Fails the next query of this kind.
    pub fn fail_once(&self, action: AdapterAction, model: &str, error: Error) {
        let model = model.to_owned();
        let error = Mutex::new(Some(error));
        self.before(move |ran, on| {
            let matches = ran == action && on == model;
            let error = matches.then(|| error.lock().unwrap().take()).flatten();
            Box::pin(async { error.map_or(Ok(()), Err) })
        });
    }

    /// Runs before each query.
    pub fn before(
        &self,
        hook: impl Fn(AdapterAction, String) -> BoxFuture<'static, Result<()>> + Send + Sync + 'static,
    ) {
        *self.hook.lock().unwrap() = Some(Arc::new(hook));
    }

    /// Makes the next query of this kind wait.
    pub fn hold(&self, action: AdapterAction, model: &str) -> Held {
        let (reached, on_reached) = oneshot::channel();
        let (release, released) = oneshot::channel();
        self.holds.lock().unwrap().push(Hold {
            action,
            model: model.into(),
            reached,
            released,
        });
        Held {
            reached: on_reached,
            released: release,
        }
    }

    fn next_hold(&self, action: AdapterAction, model: &str) -> Option<Hold> {
        let mut holds = self.holds.lock().unwrap();
        let index = holds
            .iter()
            .position(|hold| hold.action == action && hold.model == model)?;
        Some(holds.remove(index))
    }

    pub fn recover(&self) {
        *self.hook.lock().unwrap() = None;
    }

    /// How often a query ran since [`Watch::clear`].
    pub fn count(&self, action: AdapterAction, model: &str) -> usize {
        let queries = self.queries.lock().unwrap();
        queries
            .iter()
            .filter(|it| it.0 == action && it.1 == model)
            .count()
    }

    /// The database without this wrapper.
    pub fn inner(&self) -> Arc<dyn DbAdapter> {
        self.inner.lock().unwrap().clone().unwrap()
    }

    /// Everything that was created or changed.
    pub fn written(&self) -> Vec<DbRecord> {
        self.written.lock().unwrap().clone()
    }

    fn write(&self, data: &DbRecord) {
        self.written.lock().unwrap().push(data.clone());
    }

    /// Fails the next transaction before it starts.
    pub fn fail_transaction(&self, error: Error) {
        *self.transaction_error.lock().unwrap() = Some(error);
    }

    /// Runs once a transaction was rolled back.
    pub fn after_rollback(&self, run: impl Future<Output = ()> + Send + 'static) {
        *self.after_rollback.lock().unwrap() = Some(Box::pin(run));
    }

    /// How many transactions started since [`Watch::clear`].
    pub fn transactions(&self) -> usize {
        self.transactions.load(Ordering::SeqCst)
    }

    pub fn clear(&self) {
        self.transactions.store(0, Ordering::SeqCst);
        self.queries.lock().unwrap().clear();
    }

    async fn run(&self, action: AdapterAction, model: &str) -> Result<()> {
        self.queries.lock().unwrap().push((action, model.into()));
        if let Some(hold) = self.next_hold(action, model) {
            let _ = hold.reached.send(());
            let _ = hold.released.await;
        }
        let hook = self.hook.lock().unwrap().clone();
        match hook {
            Some(hook) => hook(action, model.into()).await,
            None => Ok(()),
        }
    }
}

struct Watched {
    inner: Arc<dyn DbAdapter>,
    watch: Watch,
}

#[async_trait]
impl DbAdapter for Watched {
    fn id(&self) -> &str {
        self.inner.id()
    }

    async fn create(&self, args: CreateArgs) -> Result<DbRecord> {
        self.watch.run(AdapterAction::Create, &args.model).await?;
        self.watch.write(&args.data);
        self.inner.create(args).await
    }

    async fn find_one(&self, args: FindOneArgs) -> Result<Option<DbRecord>> {
        self.watch.run(AdapterAction::FindOne, &args.model).await?;
        self.inner.find_one(args).await
    }

    async fn find_many(&self, args: FindManyArgs) -> Result<Vec<DbRecord>> {
        self.watch.run(AdapterAction::FindMany, &args.model).await?;
        self.inner.find_many(args).await
    }

    async fn count(&self, args: WhereArgs) -> Result<u64> {
        self.watch.run(AdapterAction::Count, &args.model).await?;
        self.inner.count(args).await
    }

    async fn update(&self, args: UpdateArgs) -> Result<Option<DbRecord>> {
        self.watch.run(AdapterAction::Update, &args.model).await?;
        self.watch.write(&args.update);
        self.inner.update(args).await
    }

    async fn update_many(&self, args: UpdateArgs) -> Result<u64> {
        self.watch
            .run(AdapterAction::UpdateMany, &args.model)
            .await?;
        self.watch.write(&args.update);
        self.inner.update_many(args).await
    }

    async fn delete(&self, args: WhereArgs) -> Result<()> {
        self.watch.run(AdapterAction::Delete, &args.model).await?;
        self.inner.delete(args).await
    }

    async fn delete_many(&self, args: WhereArgs) -> Result<u64> {
        self.watch
            .run(AdapterAction::DeleteMany, &args.model)
            .await?;
        self.inner.delete_many(args).await
    }

    async fn consume_one(&self, args: WhereArgs) -> Result<Option<DbRecord>> {
        self.watch
            .run(AdapterAction::ConsumeOne, &args.model)
            .await?;
        self.inner.consume_one(args).await
    }

    async fn increment_one(&self, args: IncrementArgs) -> Result<Option<DbRecord>> {
        self.watch
            .run(AdapterAction::IncrementOne, &args.model)
            .await?;
        self.inner.increment_one(args).await
    }

    async fn transaction<'a>(&'a self, mut callback: TransactionCallback<'a>) -> Result<()> {
        let watch = self.watch.clone();
        watch.transactions.fetch_add(1, Ordering::SeqCst);
        let error = watch.transaction_error.lock().unwrap().take();
        if let Some(error) = error {
            return Err(error);
        }
        let watched = Box::new(move |inner| callback(watch.watched(inner)));
        let outcome = self.inner.transaction(watched).await;
        if outcome.is_err() {
            let run = self.watch.after_rollback.lock().unwrap().take();
            if let Some(run) = run {
                run.await;
            }
        }
        outcome
    }

    fn options(&self) -> Option<&AdapterOptions> {
        self.inner.options()
    }
}
