use super::*;

use better_auth_adapters::{SqliteAdapter, migrations::sqlite_migrations};
#[tokio::test]
async fn idempotent() {
    let db = SqliteAdapter::in_memory().unwrap();
    let cfg = Config::default();
    let plan = sqlite_migrations(&db, &cfg.auth).await.unwrap();
    assert_eq!(plan.to_be_created.len(), 4);
    plan.run_migrations(&db).await.unwrap();
    db.check_schema(&cfg.auth, false).await.unwrap();
    assert!(
        sqlite_migrations(&db, &cfg.auth)
            .await
            .unwrap()
            .compile_migrations()
            .is_empty()
    );
}
#[tokio::test]
async fn compound_only() {
    let db = SqliteAdapter::in_memory().unwrap();
    db.migrate(&Default::default()).await.unwrap();
    let cfg=parse_config(&json!({"plugins":[{"id":"compound","schema":{"user":{"indexes":[{"fields":["email","name"]}]}}}]})).unwrap();
    let plan = sqlite_migrations(&db, &cfg.auth).await.unwrap();
    assert!(plan.compile_migrations().to_lowercase().contains("index"));
    plan.run_migrations(&db).await.unwrap();
    assert!(
        sqlite_migrations(&db, &cfg.auth)
            .await
            .unwrap()
            .compile_migrations()
            .is_empty()
    );
}
#[tokio::test]
async fn ddl_matches_upstream() {
    let expected = SqliteAdapter::in_memory().unwrap();
    expected
        .execute_batch(include_str!("../snapshots/migrations.sql"))
        .await
        .unwrap();
    let actual = SqliteAdapter::in_memory().unwrap();
    actual
        .execute_batch(&generate_sql_schema(&Default::default(), Dialect::Sqlite).unwrap())
        .await
        .unwrap();
    for db in [&actual, &expected] {
        db.check_schema(&Default::default(), false).await.unwrap()
    }
}
