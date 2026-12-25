//! Ported from `context/init-minimal.test.ts`.

use std::sync::Arc;

use better_auth::better_auth_minimal;
use better_auth_adapters::MemoryDb;
use better_auth_core::db::adapter::DbAdapter;
use better_auth_core::db::schema_check::{SchemaCheck, register_schema_check};
use better_auth_core::db::schema_diff::SchemaSource;
use better_auth_core::error::Result;
use better_auth_core::types::{AuthContext, Callback, DatabaseOption};

use crate::common::{error_of, options};

async fn init_minimal(check: Option<(Arc<SchemaCheck>, bool)>) -> Result<Arc<AuthContext>> {
    let database = MemoryDb::default();
    let auth = better_auth_minimal(options(|options| {
        options.base_url = Some("http://localhost:3000".into());
        options.database = Some(DatabaseOption::Factory(Callback(Arc::new(
            move |options| {
                let adapter: Arc<dyn DbAdapter> = database.adapter(options)?;
                if let Some((check, runtime_enabled)) = &check {
                    register_schema_check(&adapter, check.clone(), *runtime_enabled);
                }
                Ok(adapter)
            },
        ))));
    }));
    auth.context().await
}

fn check() -> Arc<SchemaCheck> {
    SchemaCheck::new(|| async { Ok(vec![]) }, SchemaSource::Database).shared()
}

#[tokio::test]
async fn should_initialize_without_a_direct_database() {
    let context = init_minimal(None).await.unwrap();
    assert_eq!(context.adapter.id(), "memory");
}

#[tokio::test]
async fn should_throw_error_when_attempting_to_run_migrations() {
    let context = init_minimal(None).await.unwrap();
    let error = error_of(context.run_migrations.as_ref().unwrap()(()).await);
    let message = "Migrations are not supported in 'better-auth/minimal'";
    assert!(error.to_string().contains(message), "{error}");
}

/// Upstream passes a database with tables that already exist.
#[tokio::test]
async fn should_work_with_the_memory_adapter() {
    let context = init_minimal(None).await.unwrap();
    let options = context.adapter.options().unwrap();
    assert_eq!(options.adapter_config.adapter_id, "memory");
}

#[tokio::test]
async fn exposes_the_schema_check_an_adapter_registers() {
    let check = check();
    let context = init_minimal(Some((check.clone(), true))).await.unwrap();
    assert!(Arc::ptr_eq(context.check_schema.as_ref().unwrap(), &check));
    let explicit = context.explicit_schema_check.as_ref().unwrap();
    assert!(Arc::ptr_eq(explicit, &check));
}

#[tokio::test]
async fn exposes_an_explicit_check_without_enabling_runtime_validation() {
    let check = check();
    let context = init_minimal(Some((check.clone(), false))).await.unwrap();
    assert!(context.check_schema.is_none());
    let explicit = context.explicit_schema_check.as_ref().unwrap();
    assert!(Arc::ptr_eq(explicit, &check));
}
