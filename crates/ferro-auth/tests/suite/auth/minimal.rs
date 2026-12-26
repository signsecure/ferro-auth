//! Ported from `auth/minimal.test.ts`. The two tests about TypeScript types and
//! about `auth.fetch` have no counterpart.

use std::sync::Arc;

use ferro_auth::{FerroAuth, FerroAuthBuilder, ferro_auth_minimal};
use ferro_auth_adapters::{MemoryDb, SqliteAdapter};
use ferro_auth_core::types::{Callback, DatabaseOption};
use serde_json::{Value, json};

use crate::common::{error_of, options};

fn minimal() -> FerroAuth {
    let database = MemoryDb::default();
    ferro_auth_minimal(options(|options| {
        options.base_url = Some("http://localhost:3000".into());
        options.database = Some(DatabaseOption::Factory(Callback(Arc::new(
            move |options| Ok(database.adapter(options)?),
        ))));
    }))
}

#[tokio::test]
async fn should_initialize_with_adapter() {
    let auth = minimal();
    assert!(auth.api().endpoint("signInEmail").is_some());
    assert!(auth.options().database.is_some());
    let context = auth.context().await.unwrap();
    assert_eq!(context.adapter.id(), "memory");
}

#[tokio::test]
async fn should_throw_error_when_attempting_to_run_migrations() {
    let context = minimal().context().await.unwrap();
    let error = error_of(context.run_migrations.as_ref().unwrap()(()).await);
    let message = "Migrations are not supported in 'ferro-auth/minimal'";
    assert!(error.to_string().contains(message), "{error}");
}

#[tokio::test]
async fn should_handle_requests_through_adapter() {
    let request = http::Request::get("http://localhost:3000/api/auth/ok");
    let response = minimal()
        .handler(request.body(Default::default()).unwrap())
        .await;
    assert_eq!(response.status(), 200);
    let body: Value = serde_json::from_slice(response.body()).unwrap();
    assert_eq!(body, json!({ "ok": true }));
}

#[tokio::test]
async fn should_throw_error_with_direct_database_connection() {
    let auth = FerroAuthBuilder::new(options(|options| {
        options.base_url = Some("http://localhost:3000".into());
    }))
    .sqlite(SqliteAdapter::in_memory().unwrap())
    .minimal()
    .build();
    let error = error_of(auth.context().await);
    let message = "Direct database connection requires Kysely";
    assert!(error.to_string().contains(message), "{error}");
}
