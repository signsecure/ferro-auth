//! Ported from `context/init.test.ts`. The database is SQLite, opened directly
//! instead of through Kysely.

use std::sync::Arc;

use better_auth::BetterAuthBuilder;
use better_auth_adapters::SqliteAdapter;
use better_auth_core::context::run_with_transaction;
use better_auth_core::db::adapter::{CreateArgs, WhereArgs};
use better_auth_core::error::{Error, Result};
use better_auth_core::record;
use better_auth_core::types::AuthContext;

use crate::common::{error_of, options};

async fn init(base_url: &str) -> Result<Arc<AuthContext>> {
    let options = options(|options| options.base_url = Some(base_url.into()));
    let database = SqliteAdapter::in_memory().unwrap();
    let auth = BetterAuthBuilder::new(options).sqlite(database).build();
    auth.context().await
}

const URL: &str = "http://localhost:3000";

#[tokio::test]
async fn should_initialize_with_a_database() {
    let context = init(URL).await.unwrap();
    let options = context.adapter.options().unwrap();
    assert_eq!(options.adapter_config.adapter_id, context.adapter.id());
}

#[tokio::test]
async fn should_support_run_migrations() {
    let context = init(URL).await.unwrap();
    context.run_migrations.as_ref().unwrap()(()).await.unwrap();
    let users = context.adapter.count(WhereArgs::new("user", vec![])).await;
    assert_eq!(users.unwrap(), 0);
}

#[tokio::test]
async fn should_detect_the_dialect_from_the_database_instance() {
    let context = init(URL).await.unwrap();
    assert_eq!(context.adapter.id(), "sqlite");
    let options = context.adapter.options().unwrap();
    assert_eq!(options.adapter_config.adapter_id, "sqlite");
}

async fn assert_rejected(url: &str) {
    let error = error_of(init(url).await);
    let message = format!("Invalid base URL: {url}. URL must include 'http://' or 'https://'");
    assert!(error.to_string().contains(&message), "{error}");
}

#[tokio::test]
async fn should_throw_an_error_if_the_base_url_has_no_protocol() {
    assert_rejected("localhost:6969").await;
}

#[tokio::test]
async fn should_throw_an_error_if_the_base_url_has_another_protocol() {
    assert_rejected("ws://localhost:6969").await;
}

#[tokio::test]
async fn should_support_native_adapter_transactions() {
    let context = init(URL).await.unwrap();
    context.run_migrations.as_ref().unwrap()(()).await.unwrap();
    let database = context.adapter.clone();
    let failed: Result<()> = run_with_transaction(&context.adapter, || {
        let database = database.clone();
        async move {
            let user = record! { "name" => "Ada", "email" => "ada@example.com" };
            let current = better_auth_core::context::current_adapter(&database);
            current.create(CreateArgs::new("user", user)).await?;
            Err(Error::msg("rolled back"))
        }
    })
    .await;
    assert_eq!(error_of(failed).to_string(), "rolled back");
    let users = context.adapter.count(WhereArgs::new("user", vec![])).await;
    assert_eq!(users.unwrap(), 0);
}
