//! What the tests share.

mod browser;
mod plugin;
mod provider;
mod spans;
mod storage;
mod time;

use std::fmt::Debug;
use std::sync::{Arc, Mutex};

use better_auth::BetterAuthOptions;
use better_auth::test_utils::{
    TestConfig, TestDatabase, TestInstance, get_test_instance, get_test_instance_with,
};
use better_auth_core::db::adapter::{FindManyArgs, Where};
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::env::{LogLevel, Logger, LoggerOptions};
use better_auth_core::error::{ApiError, Error, Result};
use better_auth_core::record;
use better_auth_core::types::{
    AsyncCallback, AuthMiddleware, BackgroundTask, Callback, HookEndpointContext,
    MiddlewareOutcome, PasswordOptions, PasswordVerification, TrustedOrigins,
    UserProvisioningSource, ValidateUserInfoMethod,
};
use http::{HeaderMap, HeaderName, HeaderValue};
use serde_json::Value;

pub use browser::{Browser, query_of};
pub use plugin::{TestPlugin, endpoint, endpoint_with};
pub use provider::{
    Altered, MockServer, SigningKey, credentials, github, google, google_claims, with_id_tokens,
    with_profile,
};
pub use spans::{Spans, traced};
pub use storage::{TestStorage, Transactions, Watch};
pub use time::{pass, pass_in_cookie_cache};

/// Changes the default options.
pub fn options(change: impl FnOnce(&mut BetterAuthOptions)) -> BetterAuthOptions {
    let mut options = BetterAuthOptions::default();
    change(&mut options);
    options
}

/// A test instance with changed options.
pub async fn instance(change: impl FnOnce(&mut BetterAuthOptions)) -> TestInstance {
    get_test_instance(options(change)).await
}

/// A test instance without a user.
pub async fn empty_instance(change: impl FnOnce(&mut BetterAuthOptions)) -> TestInstance {
    let config = TestConfig {
        disable_test_user: true,
        ..Default::default()
    };
    get_test_instance_with(options(change), config).await
}

/// What a callback was called with.
pub struct Calls<T>(Arc<Mutex<Vec<T>>>);

impl<T> Clone for Calls<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> Default for Calls<T> {
    fn default() -> Self {
        Self(Arc::default())
    }
}

impl<T: Clone + Send + 'static> Calls<T> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&self, call: T) {
        self.0.lock().unwrap().push(call);
    }

    pub fn all(&self) -> Vec<T> {
        self.0.lock().unwrap().clone()
    }

    pub fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        self.0.lock().unwrap().clear();
    }

    #[track_caller]
    pub fn last(&self) -> T {
        self.all().pop().expect("it was called")
    }

    /// A callback that records what it is called with.
    pub fn callback(&self) -> AsyncCallback<T> {
        let calls = self.clone();
        AsyncCallback::from_async(move |call| {
            calls.push(call);
            async { Ok(()) }
        })
    }
}

/// A message that was logged.
#[derive(Debug, Clone)]
pub struct Logged {
    pub level: LogLevel,
    pub message: String,
}

pub type Logs = Calls<Logged>;

impl Logs {
    pub fn logger(&self) -> Logger {
        self.logger_at(None)
    }

    pub fn logger_at(&self, level: Option<LogLevel>) -> Logger {
        self.logger_with(LoggerOptions {
            level,
            ..Default::default()
        })
    }

    pub fn logger_with(&self, options: LoggerOptions) -> Logger {
        let logs = self.clone();
        Logger::new(LoggerOptions {
            log: Some(Arc::new(move |level, message, _| {
                logs.push(Logged {
                    level,
                    message: message.to_owned(),
                });
            })),
            ..options
        })
    }

    pub fn at(&self, level: LogLevel) -> Vec<String> {
        let logs = self.all().into_iter();
        let logs = logs.filter(|it| it.level == level);
        logs.map(|it| it.message).collect()
    }

    pub fn errors(&self) -> Vec<String> {
        self.at(LogLevel::Error)
    }

    pub fn warnings(&self) -> Vec<String> {
        self.at(LogLevel::Warn)
    }

    pub fn contains(&self, text: &str) -> bool {
        self.all().iter().any(|it| it.message.contains(text))
    }
}

/// A middleware from an async function.
pub fn middleware<F, Fut>(f: F) -> AuthMiddleware
where
    F: Fn(HookEndpointContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<MiddlewareOutcome>> + Send + 'static,
{
    AsyncCallback::from_async(f)
}

/// A middleware that only looks at the context.
pub fn observe(f: impl Fn(&HookEndpointContext) + Send + Sync + 'static) -> AuthMiddleware {
    middleware(move |ctx| {
        f(&ctx);
        async { Ok(MiddlewareOutcome::Continue) }
    })
}

/// Headers from names and values.
pub fn headers<const N: usize>(headers: [(&str, &str); N]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        let name = HeaderName::try_from(name).unwrap();
        map.append(name, HeaderValue::try_from(value).unwrap());
    }
    map
}

/// The API error a call failed with.
#[track_caller]
pub fn api_error<T: Debug>(result: Result<T>) -> ApiError {
    let error = result.expect_err("the call fails");
    match error.as_api_error() {
        Some(error) => error.clone(),
        None => panic!("not an API error: {error}"),
    }
}

/// The error a call failed with.
#[track_caller]
pub fn error_of<T: Debug>(result: Result<T>) -> Error {
    result.expect_err("the call fails")
}

/// Whether `actual` has everything `expected` has.
fn contains(actual: &Value, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::Object(actual), Value::Object(expected)) => expected.iter().all(|(name, value)| {
            actual
                .get(name)
                .is_some_and(|actual| contains(actual, value))
        }),
        (Value::Array(actual), Value::Array(expected)) => {
            actual.len() == expected.len()
                && actual.iter().zip(expected).all(|(a, b)| contains(a, b))
        }
        _ => actual == expected,
    }
}

/// Checks the given fields and ignores others.
#[track_caller]
pub fn assert_matches(actual: &Value, expected: &Value) {
    assert!(
        contains(actual, expected),
        "{actual:#} does not match {expected:#}"
    );
}

/// The rows of a table that match.
pub async fn rows(test: &TestInstance, model: &str, conditions: Vec<Where>) -> Vec<DbRecord> {
    let args = FindManyArgs {
        limit: Some(1000),
        ..FindManyArgs::new(model, conditions)
    };
    test.db().await.find_many(args).await.unwrap()
}

/// The text in a column.
#[track_caller]
pub fn text<'a>(row: &'a DbRecord, column: &str) -> &'a str {
    match row.get(column) {
        Some(DbValue::String(text)) => text,
        other => panic!("{column} is not text: {other:?}"),
    }
}

/// Trusts these origins.
pub fn trusting(origins: &[&str]) -> Option<TrustedOrigins> {
    let origins = origins.iter().map(|&origin| origin.into());
    Some(TrustedOrigins::Static(origins.collect()))
}

/// Changes a user in the database.
pub async fn update_user(test: &TestInstance, id: &str, changes: DbRecord) {
    let context = test.auth.context().await.unwrap();
    let adapter = context.require_internal_adapter().unwrap();
    adapter.update_user(id, changes).await.unwrap();
}

/// Runs background tasks when told to.
#[derive(Clone, Default)]
pub struct Tasks(Arc<Mutex<Vec<BackgroundTask>>>);

impl Tasks {
    pub fn collect(&self, options: &mut BetterAuthOptions) {
        let tasks = self.0.clone();
        let handler = move |task| tasks.lock().unwrap().push(task);
        options.advanced.background_tasks = Some(Callback(Arc::new(handler)));
    }

    /// Runs the tasks, and those they start.
    pub async fn finish(&self) {
        loop {
            let tasks = std::mem::take(&mut *self.0.lock().unwrap());
            if tasks.is_empty() {
                return;
            }
            futures::future::join_all(tasks).await;
        }
    }
}

/// A test instance with a SQLite database that is watched.
pub async fn watched_instance(
    watch: &Watch,
    change: impl FnOnce(&mut BetterAuthOptions),
) -> TestInstance {
    let mut options = options(change);
    options.database = Some(watch.sqlite(&options).await);
    get_test_instance(options).await
}

/// A password hash that records the passwords it is used with.
pub fn recorded_password() -> (PasswordOptions, Calls<String>) {
    let calls = Calls::new();
    let (hashed, verified) = (calls.clone(), calls.clone());
    let password = PasswordOptions {
        hash: Some(AsyncCallback::from_async(move |password: String| {
            hashed.push(password.clone());
            async move { Ok(format!("hashed:{password}")) }
        })),
        verify: Some(AsyncCallback::from_async(
            move |it: PasswordVerification| {
                verified.push(it.password.clone());
                async move { Ok(it.hash == format!("hashed:{}", it.password)) }
            },
        )),
    };
    (password, calls)
}

/// Creates an account of a user, and returns its id.
pub async fn create_account(
    test: &TestInstance,
    user_id: &str,
    provider: &str,
    account_id: &str,
    columns: DbRecord,
) -> String {
    let mut account = record! {
        "userId" => user_id,
        "providerId" => provider,
        "accountId" => account_id,
    };
    account.extend(columns);
    let context = test.auth.context().await.unwrap();
    let adapter = context.require_internal_adapter().unwrap();
    adapter.create_account(account).await.unwrap().id
}

/// Creates a user without a way to sign in, and returns their id.
pub async fn create_user(test: &TestInstance, email: &str) -> String {
    let context = test.auth.context().await.unwrap();
    let adapter = context.require_internal_adapter().unwrap();
    let user = record! { "name" => "Test User", "email" => email };
    let source = UserProvisioningSource {
        method: ValidateUserInfoMethod::Other("test".into()),
        oauth: None,
        sso: None,
    };
    adapter.create_user(user, source).await.unwrap().id
}

/// Revokes a session without its cookies.
pub async fn revoke_session(test: &TestInstance, token: &str) {
    let context = test.auth.context().await.unwrap();
    let adapter = context.require_internal_adapter().unwrap();
    adapter.delete_session(token).await.unwrap();
}

/// A test instance without a database, so that sessions live in cookies.
pub async fn stateless_instance(change: impl FnOnce(&mut BetterAuthOptions)) -> TestInstance {
    let config = TestConfig {
        database: TestDatabase::FromOptions,
        ..Default::default()
    };
    get_test_instance_with(options(change), config).await
}
