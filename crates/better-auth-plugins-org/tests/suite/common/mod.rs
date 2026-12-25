//! What the tests share.

mod plugin;
mod provider;
mod storage;
mod time;

use std::fmt::Debug;
use std::sync::{Arc, Mutex};

use better_auth::BetterAuthOptions;
use better_auth::api::ApiInput;
use better_auth::test_utils::{
    TestConfig, TestInstance, TestResponse, get_test_instance, get_test_instance_with,
    session_setter,
};
use better_auth_adapters::MemoryDb;
use better_auth_core::db::adapter::{FindManyArgs, Where};
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::error::{ApiError, Result};
use better_auth_core::record;
use better_auth_core::types::{AsyncCallback, Callback, DatabaseOption, HookData, HookDecision};
use http::HeaderMap;
use serde_json::{Value, json};

pub use plugin::TestPlugin;
pub use provider::FakeProvider;
pub use storage::TestStorage;
pub use time::pass;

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

impl<T: Clone> Calls<T> {
    pub fn push(&self, call: T) {
        self.0.lock().unwrap().push(call);
    }

    pub fn all(&self) -> Vec<T> {
        self.0.lock().unwrap().clone()
    }

    pub fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }

    pub fn clear(&self) {
        self.0.lock().unwrap().clear();
    }

    #[track_caller]
    pub fn last(&self) -> T {
        self.all().pop().expect("it was called")
    }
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

/// Checks that a request failed with a status and a code.
#[track_caller]
pub fn assert_error(response: &TestResponse, status: u16, code: &str) {
    let actual = (response.status(), response.code());
    assert_eq!(actual, (status, code.to_owned()), "{}", response.text());
}

/// The body of a successful response.
#[track_caller]
pub fn ok(response: TestResponse) -> Value {
    assert!(
        response.is_ok(),
        "{}: {}",
        response.status(),
        response.text()
    );
    response.json()
}

/// Whether `actual` has everything `expected` has.
fn contains(actual: &Value, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::Object(actual), Value::Object(expected)) => expected.iter().all(|(name, value)| {
            let actual = actual.get(name);
            actual.is_some_and(|actual| contains(actual, value))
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
pub async fn rows(
    test: &TestInstance,
    model: &str,
    conditions: impl Into<Vec<Where>>,
) -> Vec<DbRecord> {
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

/// The text of a field.
#[track_caller]
pub fn field(value: &Value, name: &str) -> String {
    match &value[name] {
        Value::String(text) => text.clone(),
        other => panic!("{name} is not text: {other}, in {value:#}"),
    }
}

/// The `id` of a value.
#[track_caller]
pub fn id(value: &Value) -> String {
    field(value, "id")
}

/// How many items a list has.
#[track_caller]
pub fn count(value: &Value) -> usize {
    match value {
        Value::Array(items) => items.len(),
        other => panic!("not a list: {other:#}"),
    }
}

/// A database hook from a function.
pub fn before(
    f: impl Fn(&DbRecord) -> Result<HookDecision> + Send + Sync + 'static,
) -> Option<AsyncCallback<HookData, HookDecision>> {
    Some(AsyncCallback::from_async(move |hook: HookData| {
        let decision = f(&hook.data);
        async { decision }
    }))
}

/// A hook that gives new users the role that goes with their name.
pub fn roles_by_name(
    roles: &'static [(&'static str, &'static str)],
) -> Option<AsyncCallback<HookData, HookDecision>> {
    before(move |user| {
        let mut roles = roles.iter();
        let role = roles.find(|(name, _)| user["name"].as_str() == Some(name));
        Ok(match role {
            Some((_, role)) => HookDecision::Replace(record! { "role" => *role }),
            None => HookDecision::Continue,
        })
    })
}

/// Someone who signed up.
#[derive(Debug, Clone)]
pub struct Person {
    pub id: String,
    pub email: String,
    /// Headers with their session.
    pub headers: HeaderMap,
    /// What signing up returned.
    pub body: Value,
}

/// Signs someone up.
pub async fn sign_up(test: &TestInstance, email: &str, name: &str) -> Person {
    let body = json!({ "email": email, "password": "password123", "name": name });
    let response = test.post("/sign-up/email", body).await;
    assert!(response.is_ok(), "{}", response.text());
    let mut headers = HeaderMap::new();
    session_setter(&mut headers, &response);
    let body = response.json();
    Person {
        id: id(&body["user"]),
        email: email.to_owned(),
        headers,
        body,
    }
}

/// The input of a direct call with a session.
pub fn signed_in(headers: &HeaderMap) -> ApiInput {
    ApiInput::new().headers(headers.clone())
}

/// The session of a client.
pub async fn session(test: &TestInstance, headers: &HeaderMap) -> Value {
    let session = test.call("getSession", signed_in(headers)).await;
    session.expect("the session is found").into_json()
}

/// Stores data in memory, where nothing checks that required columns are set,
/// and nothing deletes the rows that refer to a deleted one.
pub fn memory(options: &mut BetterAuthOptions) {
    let database = MemoryDb::default();
    options.database = Some(DatabaseOption::Factory(Callback(Arc::new(
        move |options| Ok(database.adapter(options)?),
    ))));
}
