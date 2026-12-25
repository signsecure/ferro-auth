//! Databases and key-value stores that can be watched, and made to fail.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use better_auth_adapters::{MemoryDb, SqliteAdapter};
use better_auth_core::db::adapter::{
    AdapterAction, AdapterOptions, CreateArgs, DbAdapter, FindManyArgs, FindOneArgs, IncrementArgs,
    TransactionCallback, UpdateArgs, WhereArgs,
};
use better_auth_core::db::{DbRecord, SecondaryStorage};
use better_auth_core::error::{Error, Result};
use better_auth_core::types::{BetterAuthOptions, Callback, DatabaseOption};
use futures::future::BoxFuture;
use tokio::sync::Notify;

use super::Calls;

/// Keeps values in memory without letting them expire, and records the time
/// each may live.
#[derive(Clone, Default)]
pub struct TestStorage {
    pub values: Arc<Mutex<BTreeMap<String, String>>>,
    pub ttls: Calls<(String, Option<u64>)>,
    /// Refuses to store values while set.
    pub full: Arc<AtomicBool>,
}

impl TestStorage {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn keys(&self) -> Vec<String> {
        self.values.lock().unwrap().keys().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.keys().len()
    }

    pub fn value(&self, key: &str) -> Option<String> {
        self.values.lock().unwrap().get(key).cloned()
    }

    pub fn clear(&self) {
        self.values.lock().unwrap().clear();
    }
}

#[async_trait]
impl SecondaryStorage for TestStorage {
    async fn get(&self, key: &str) -> Result<Option<String>> {
        Ok(self.value(key))
    }

    async fn get_and_delete(&self, key: &str) -> Result<Option<String>> {
        Ok(self.values.lock().unwrap().remove(key))
    }

    async fn increment(&self, key: &str, ttl: u64) -> Result<u64> {
        let mut values = self.values.lock().unwrap();
        let count = values.get(key).map_or(0, |value| value.parse().unwrap()) + 1;
        values.insert(key.into(), count.to_string());
        self.ttls.push((key.into(), Some(ttl)));
        Ok(count)
    }

    async fn set(&self, key: &str, value: &str, ttl: Option<u64>) -> Result<()> {
        if self.full.load(Ordering::Relaxed) {
            return Err(Error::msg("storage unavailable"));
        }
        self.values.lock().unwrap().insert(key.into(), value.into());
        self.ttls.push((key.into(), ttl));
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<()> {
        self.values.lock().unwrap().remove(key);
        Ok(())
    }
}

/// Holds back queries of a kind until it is notified.
type Pause = (AdapterAction, Arc<Notify>);
type Fail = Arc<dyn Fn(AdapterAction, &str) -> Option<Error> + Send + Sync>;

/// What happens to transactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Transactions {
    #[default]
    Commit,
    /// They fail with this message once their work is done.
    Fail(&'static str),
    /// The adapter does not support them.
    Unsupported,
}

/// Watches the queries of a database.
#[derive(Clone, Default)]
pub struct Watch {
    pub queries: Calls<(AdapterAction, String)>,
    fail: Arc<Mutex<Option<Fail>>>,
    /// Holds back queries of a kind until it is notified.
    pub pause: Arc<Mutex<Option<Pause>>>,
    pub transactions: Arc<Mutex<Transactions>>,
    /// What updates of a single row change, by model.
    pub updates: Calls<(String, DbRecord)>,
    /// Changes the rows of `find_many`, given the model.
    pub rewrite: Option<fn(&str, &mut DbRecord)>,
    /// Replaces the id of the adapter.
    pub id: Option<&'static str>,
}

impl Watch {
    /// A database in memory that is watched.
    pub fn memory(&self) -> DatabaseOption {
        let watch = self.clone();
        let database = MemoryDb::default();
        DatabaseOption::Factory(Callback(Arc::new(move |options| {
            Ok(watch.watched(database.adapter(options)?))
        })))
    }

    /// A migrated SQLite database that is watched.
    pub async fn sqlite(&self, options: &BetterAuthOptions) -> DatabaseOption {
        let watch = self.clone();
        let database = SqliteAdapter::in_memory().unwrap();
        database.migrate(options).await.unwrap();
        DatabaseOption::Factory(Callback(Arc::new(move |options| {
            Ok(watch.watched(database.adapter(options)?))
        })))
    }

    pub fn watched(&self, inner: Arc<dyn DbAdapter>) -> Arc<dyn DbAdapter> {
        let mut without_transactions = inner.options().cloned();
        if let Some(options) = &mut without_transactions {
            options.adapter_config.transaction = None;
        }
        Arc::new(Watched {
            inner,
            without_transactions,
            watch: self.clone(),
        })
    }

    /// How often a query ran since the last [`Calls::clear`].
    pub fn count(&self, action: AdapterAction, model: &str) -> usize {
        let queries = self.queries.all().into_iter();
        queries.filter(|it| it.0 == action && it.1 == model).count()
    }

    /// Fails queries for which the function returns an error.
    pub fn fail(
        &self,
        fail: impl Fn(AdapterAction, &str) -> Option<Error> + Send + Sync + 'static,
    ) {
        *self.fail.lock().unwrap() = Some(Arc::new(fail));
    }

    pub fn recover(&self) {
        *self.fail.lock().unwrap() = None;
    }

    async fn run(&self, action: AdapterAction, model: &str) -> Result<()> {
        self.queries.push((action, model.to_owned()));
        let pause = self.pause.lock().unwrap().clone();
        if let Some((paused, resume)) = pause
            && paused == action
        {
            resume.notified().await;
        }
        let fail = self.fail.lock().unwrap().clone();
        fail.and_then(|fail| fail(action, model))
            .map_or(Ok(()), Err)
    }
}

struct Watched {
    inner: Arc<dyn DbAdapter>,
    without_transactions: Option<AdapterOptions>,
    watch: Watch,
}

#[async_trait]
impl DbAdapter for Watched {
    fn id(&self) -> &str {
        self.watch.id.unwrap_or_else(|| self.inner.id())
    }

    async fn create(&self, args: CreateArgs) -> Result<DbRecord> {
        self.watch.run(AdapterAction::Create, &args.model).await?;
        self.inner.create(args).await
    }

    async fn find_one(&self, args: FindOneArgs) -> Result<Option<DbRecord>> {
        self.watch.run(AdapterAction::FindOne, &args.model).await?;
        self.inner.find_one(args).await
    }

    async fn find_many(&self, args: FindManyArgs) -> Result<Vec<DbRecord>> {
        self.watch.run(AdapterAction::FindMany, &args.model).await?;
        let model = args.model.clone();
        let mut rows = self.inner.find_many(args).await?;
        if let Some(rewrite) = self.watch.rewrite {
            rows.iter_mut().for_each(|row| rewrite(&model, row));
        }
        Ok(rows)
    }

    async fn count(&self, args: WhereArgs) -> Result<u64> {
        self.watch.run(AdapterAction::Count, &args.model).await?;
        self.inner.count(args).await
    }

    async fn update(&self, args: UpdateArgs) -> Result<Option<DbRecord>> {
        self.watch.run(AdapterAction::Update, &args.model).await?;
        self.watch
            .updates
            .push((args.model.clone(), args.update.clone()));
        self.inner.update(args).await
    }

    async fn update_many(&self, args: UpdateArgs) -> Result<u64> {
        self.watch
            .run(AdapterAction::UpdateMany, &args.model)
            .await?;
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
        let transactions = *watch.transactions.lock().unwrap();
        let message = match transactions {
            Transactions::Commit => None,
            Transactions::Fail(message) => Some(message),
            Transactions::Unsupported => return callback(watch.watched(self.inner.clone())).await,
        };
        let watched = Box::new(move |inner| -> BoxFuture<'a, Result<()>> {
            let work = callback(watch.watched(inner));
            Box::pin(async move {
                work.await?;
                message.map_or(Ok(()), |message| Err(Error::msg(message)))
            })
        });
        self.inner.transaction(watched).await
    }

    fn options(&self) -> Option<&AdapterOptions> {
        if *self.watch.transactions.lock().unwrap() == Transactions::Unsupported {
            return self.without_transactions.as_ref();
        }
        self.inner.options()
    }
}
