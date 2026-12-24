use crate::common::*;
use better_auth_adapters::*;
use better_auth_core::{db::adapter::*, db::*, error::Error, record};
use std::sync::Arc;

async fn setup() -> (SqliteAdapter, Arc<AdapterFactory>, Arc<AdapterFactory>) {
    let s = SqliteAdapter::in_memory().unwrap().with_atomic_fallback();
    s.execute_batch("CREATE TABLE verification (_id TEXT PRIMARY KEY,identifier TEXT,value TEXT,counter REAL,updatedAt TEXT);
 INSERT INTO verification VALUES ('a','token','secret',NULL,NULL);").await.unwrap();
    let mut o = config();
    o.verification.model.additional_fields.insert(
        "attempts".into(),
        DBFieldAttribute::number()
            .required(false)
            .field_name("counter"),
    );
    let mut c = AdapterFactoryConfig::new("legacy");
    c.map_keys_transform_input.insert("id".into(), "_id".into());
    c.map_keys_transform_output
        .insert("_id".into(), "id".into());
    let a = s.factory(Arc::new(o.clone()), c.clone()).unwrap();
    let b = s.factory(Arc::new(o), c).unwrap();
    (s, a, b)
}
fn request() -> WhereArgs {
    WhereArgs::new("verification", [Where::eq("identifier", "token")])
}
fn inc() -> IncrementArgs {
    IncrementArgs::new("verification", request().where_clause, "attempts", 1.)
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_consumption() {
    let (_s, a, b) = setup().await;
    let one = tokio::spawn(async move { a.consume_one(request()).await.unwrap() });
    let two = tokio::spawn(async move { b.consume_one(request()).await.unwrap() });
    let hits = [one.await.unwrap(), two.await.unwrap()];
    let winners = hits.into_iter().flatten().collect::<Vec<_>>();
    assert_eq!(winners.len(), 1);
    assert_eq!(winners[0]["id"], "a".into());
    assert_eq!(winners[0]["value"], "secret".into())
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_null_increments() {
    let (_s, a, b) = setup().await;
    let one = tokio::spawn(async move { a.increment_one(inc()).await.unwrap().unwrap() });
    let two = tokio::spawn(async move { b.increment_one(inc()).await.unwrap().unwrap() });
    let mut counts = [
        one.await.unwrap()["attempts"].as_i64().unwrap(),
        two.await.unwrap()["attempts"].as_i64().unwrap(),
    ];
    counts.sort();
    assert_eq!(counts, [1, 2]);
}
#[tokio::test]
async fn lost_update_retries_null_guard() {
    let (s, a, _) = setup().await;
    s.execute_batch("CREATE TRIGGER race BEFORE UPDATE ON verification WHEN NEW.counter=1 BEGIN UPDATE verification SET counter=4; SELECT RAISE(IGNORE); END").await.unwrap();
    assert_eq!(
        a.increment_one(inc()).await.unwrap().unwrap()["attempts"],
        5.into()
    );
}
#[tokio::test]
async fn lost_race_rechecks_selector() {
    let (s, a, _) = setup().await;
    s.execute_batch("CREATE TRIGGER race BEFORE UPDATE ON verification BEGIN UPDATE verification SET counter=4; SELECT RAISE(IGNORE); END").await.unwrap();
    let mut args = inc();
    args.where_clause.push(Where::eq("attempts", DbValue::Null));
    assert!(a.increment_one(args).await.unwrap().is_none());
}
#[tokio::test]
async fn unrelated_writes_and_return_own_result() {
    let (s, a, _) = setup().await;
    s.execute_batch("CREATE TRIGGER race AFTER UPDATE ON verification BEGIN UPDATE verification SET value='other',counter=5; END").await.unwrap();
    let r = a.increment_one(inc()).await.unwrap().unwrap();
    assert_eq!(r["attempts"], 1.into());
    assert_eq!(r["value"], "secret".into());
    assert_eq!(
        a.consume_one(request()).await.unwrap().unwrap()["attempts"],
        5.into()
    );
}
#[tokio::test]
async fn replaced_credential_not_returned() {
    let (s, a, _) = setup().await;
    s.execute_batch("CREATE TRIGGER race BEFORE DELETE ON verification BEGIN UPDATE verification SET value='new'; SELECT RAISE(IGNORE); END").await.unwrap();
    assert!(a.consume_one(request()).await.unwrap().is_none());
    assert_eq!(
        a.find_one(FindOneArgs::new("verification", by("a")))
            .await
            .unwrap()
            .unwrap()["value"],
        "new".into()
    );
}
#[tokio::test]
async fn and_or_does_not_widen_guard() {
    let (s, a, _) = setup().await;
    s.execute_batch("INSERT INTO verification VALUES ('b','other','secret',0,NULL),('c','token','secret',3,NULL)").await.unwrap();
    let ws = [
        Where::eq("identifier", "token"),
        Where::eq("id", "b").or(),
        Where::eq("id", "c").or(),
    ];
    assert_eq!(
        a.consume_one(WhereArgs::new("verification", ws))
            .await
            .unwrap()
            .unwrap()["id"],
        "c".into()
    );
    assert_eq!(
        a.count(WhereArgs::new("verification", [])).await.unwrap(),
        2
    )
}
#[tokio::test]
async fn contention_exhaustion() {
    let (s, a, _) = setup().await;
    s.execute_batch(
        "CREATE TRIGGER busy BEFORE UPDATE ON verification BEGIN SELECT RAISE(IGNORE); END",
    )
    .await
    .unwrap();
    assert!(
        a.increment_one(inc())
            .await
            .unwrap_err()
            .to_string()
            .contains("contention")
    )
}
#[tokio::test]
async fn null_and_not_null_affected_counts() {
    let (_, a, _) = setup().await;
    let args = UpdateArgs::new(
        "verification",
        [Where::eq("attempts", DbValue::Null)],
        record! {"attempts"=>2},
    );
    assert_eq!(a.update_many(args.clone()).await.unwrap(), 1);
    assert_eq!(a.update_many(args).await.unwrap(), 0);
    assert_eq!(
        a.delete_many(WhereArgs::new(
            "verification",
            [Where::new("attempts", Operator::Ne, DbValue::Null)]
        ))
        .await
        .unwrap(),
        1
    )
}
#[tokio::test]
async fn missing_read() {
    let (_, a, _) = setup().await;
    a.delete_many(request()).await.unwrap();
    assert!(a.consume_one(request()).await.unwrap().is_none());
    assert!(a.increment_one(inc()).await.unwrap().is_none())
}
#[tokio::test]
async fn invalid_stored_counter() {
    let (s, a, _) = setup().await;
    s.execute_batch("UPDATE verification SET counter='bad'")
        .await
        .unwrap();
    assert!(a.increment_one(inc()).await.is_err());
}
#[tokio::test]
async fn invalid_input() {
    let (_, a, _) = setup().await;
    let mut args = inc();
    args.increment.insert("attempts".into(), f64::NAN);
    assert!(a.increment_one(args).await.is_err());
    assert!(a.consume_one(request()).await.unwrap().unwrap()["attempts"].is_null());
}
#[tokio::test]
async fn zero_change_no_write() {
    let (s, a, _) = setup().await;
    s.execute_batch("UPDATE verification SET counter=3; CREATE TRIGGER fail BEFORE UPDATE ON verification BEGIN SELECT RAISE(FAIL,'write'); END").await.unwrap();
    let mut args = inc();
    args.increment.insert("attempts".into(), 0.);
    assert_eq!(
        a.increment_one(args).await.unwrap().unwrap()["attempts"],
        3.into()
    );
    assert!(a.increment_one(inc()).await.is_err());
}
#[tokio::test]
async fn missing_physical_id() {
    let (s, a, _) = setup().await;
    s.execute_batch("UPDATE verification SET _id=NULL")
        .await
        .unwrap();
    assert!(a.increment_one(inc()).await.is_err());
    assert!(a.consume_one(request()).await.is_err());
}
#[tokio::test]
async fn sqlite_savepoint_and_outer_rollback() {
    let s = SqliteAdapter::in_memory().unwrap();
    let o = config();
    s.migrate(&o).await.unwrap();
    let a = s.adapter(o).unwrap();
    a.transaction(Box::new(|tx| {
        Box::pin(async move {
            seed(&*tx, "ok", 1).await;
            tx.transaction(Box::new(|sub| {
                Box::pin(async move {
                    seed(&*sub, "no", 2).await;
                    Err(Error::msg("rollback"))
                })
            }))
            .await
            .unwrap_err();
            assert_eq!(count(&*tx).await, 1);
            Ok(())
        })
    }))
    .await
    .unwrap();
    a.transaction(Box::new(|tx| {
        Box::pin(async move {
            tx.delete_many(WhereArgs::new("widget", [])).await?;
            Err(Error::msg("rollback"))
        })
    }))
    .await
    .unwrap_err();
    assert_eq!(count(&*a).await, 1)
}
#[tokio::test]
async fn native_increment_consume_and_operator_matrix() {
    let s = SqliteAdapter::in_memory().unwrap();
    s.migrate(&config()).await.unwrap();
    for db in [s.adapter(config()).unwrap(), memory(config())] {
        for (k, n) in [("a%_\\B", 1), ("aXXB", 2), ("'; DROP TABLE widget; --", 3)] {
            seed(&*db, k, n).await;
        }
        for (op, value, n) in [
            (Operator::Eq, 2, 1),
            (Operator::Ne, 2, 2),
            (Operator::Gt, 2, 1),
            (Operator::Gte, 2, 2),
            (Operator::Lt, 2, 1),
            (Operator::Lte, 2, 2),
        ] {
            assert_eq!(
                db.count(WhereArgs::new("widget", [Where::new("count", op, value)]))
                    .await
                    .unwrap(),
                n
            );
        }
        for (op, value, n) in [
            (Operator::Contains, "%_\\", 1),
            (Operator::StartsWith, "a", 2),
            (Operator::EndsWith, "B", 2),
            (Operator::EndsWith, "b", 0),
        ] {
            assert_eq!(
                db.count(WhereArgs::new("widget", [Where::new("name", op, value)]))
                    .await
                    .unwrap(),
                n
            );
        }
        for (op, n) in [(Operator::In, 2), (Operator::NotIn, 1)] {
            assert_eq!(
                db.count(WhereArgs::new(
                    "widget",
                    [Where::new(
                        "count",
                        op,
                        DbValue::Array(vec![1.into(), 3.into()])
                    )]
                ))
                .await
                .unwrap(),
                n
            );
        }
        let mut args = FindManyArgs::new(
            "widget",
            [Where::new("name", Operator::EndsWith, "b").insensitive()],
        );
        args.limit = Some(1);
        args.offset = Some(1);
        args.sort_by = Some(SortBy {
            field: "count".into(),
            direction: SortDirection::Desc,
        });
        let rows = db.find_many(args).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["count"], 1.into());
        let args = IncrementArgs::new("widget", by("aXXB"), "remaining", 1.);
        assert_eq!(
            db.increment_one(args).await.unwrap().unwrap()["remaining"],
            1.into()
        );
        assert_eq!(
            db.consume_one(WhereArgs::new("widget", by("aXXB")))
                .await
                .unwrap()
                .unwrap()["count"],
            2.into()
        );
    }
}

#[tokio::test]
async fn too_large_integer_counter_does_not_write() {
    let (s, a, _) = setup().await;
    s.execute_batch("UPDATE verification SET counter=9007199254740992")
        .await
        .unwrap();
    assert!(a.increment_one(inc()).await.is_err());
    assert_eq!(
        a.consume_one(request()).await.unwrap().unwrap()["attempts"],
        DbValue::Integer(9007199254740992)
    )
}
#[tokio::test]
async fn replacing_a_nullable_column_is_explicit() {
    let (_, a, _) = setup().await;
    let mut args = inc();
    args.set = Some(record! {"value"=>DbValue::Null});
    a.increment_one(args).await.unwrap();
    let actual = a.consume_one(request()).await.unwrap().unwrap();
    assert!(actual["value"].is_null());
    assert_eq!(actual["attempts"], 1.into())
}
#[tokio::test]
async fn reject_affected_count_above_one() {
    let (s, a, _) = setup().await;
    s.execute_batch("CREATE TABLE copy AS SELECT * FROM verification; DROP TABLE verification; ALTER TABLE copy RENAME TO verification; INSERT INTO verification SELECT * FROM verification;").await.unwrap();
    assert!(
        a.consume_one(request())
            .await
            .unwrap_err()
            .to_string()
            .contains("affected row count")
    )
}
#[tokio::test]
async fn sql_cancellation_rolls_back() {
    let s = SqliteAdapter::in_memory().unwrap();
    s.migrate(&config()).await.unwrap();
    let a = s.adapter(config()).unwrap();
    {
        let ready = tokio::sync::Notify::new();
        let future = a.transaction(Box::new(|tx| {
            let ready = &ready;
            Box::pin(async move {
                seed(&*tx, "discard", 1).await;
                ready.notify_one();
                futures::future::pending().await
            })
        }));
        tokio::pin!(future);
        tokio::select! {
            _ = ready.notified() => (),
            _ = &mut future => panic!("transaction completed before cancellation"),
        }
    }
    assert_eq!(count(&*a).await, 0)
}
#[tokio::test]
async fn file_database_reopens() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(format!("{}.sqlite", uuid::Uuid::new_v4()));
    {
        let s = SqliteAdapter::open(&path).unwrap();
        s.migrate(&config()).await.unwrap();
        seed(&*s.adapter(config()).unwrap(), "stored", 3).await;
    }
    let s = SqliteAdapter::open(&path).unwrap();
    assert_eq!(
        row(&*s.adapter(config()).unwrap(), "stored").await["count"],
        3.into()
    );
    drop(s);
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn sqlite_projection_uses_mapped_columns_and_sorts_on_unselected_field() {
    let s = SqliteAdapter::in_memory().unwrap();
    let mut o = config();
    o.user
        .model
        .fields
        .insert("name".into(), "display name".into());
    o.user
        .model
        .fields
        .insert("email".into(), "login address".into());
    s.migrate(&o).await.unwrap();
    let db = s.adapter(o).unwrap();
    for name in ["zoe", "amy"] {
        db.create(CreateArgs::new(
            "user",
            record! {"name"=>name,"email"=>format!("{name}@example.com")},
        ))
        .await
        .unwrap();
    }
    s.execute_batch("ALTER TABLE user ADD COLUMN legacy BLOB; UPDATE user SET legacy=x'00';")
        .await
        .unwrap();
    let rows = db
        .find_many(FindManyArgs {
            model: "user".into(),
            select: Some(vec!["name".into()]),
            sort_by: Some(SortBy {
                field: "email".into(),
                direction: SortDirection::Asc,
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(rows, [record! {"name"=>"amy"}, record! {"name"=>"zoe"}])
}
#[tokio::test]
async fn serial_keys_link_sessions_and_accounts() {
    use better_auth_core::types::*;
    let s = SqliteAdapter::in_memory().unwrap();
    let mut o = config();
    o.advanced.database.generate_id = Some(GenerateId::Serial);
    s.migrate(&o).await.unwrap();
    let db = InternalAdapterImpl::new(s.adapter(o.clone()).unwrap(), o);
    let user = db
        .create_user(record! {"name"=>"user","email"=>"u@example.com"}, source())
        .await
        .unwrap();
    let session = db
        .create_session(&user.id, Default::default())
        .await
        .unwrap();
    assert_eq!(
        db.find_session(&session.token)
            .await
            .unwrap()
            .unwrap()
            .user
            .id,
        user.id
    );
    let account = db
        .create_account(record! {"userId"=>user.id.clone(),"providerId"=>"p","accountId"=>"a"})
        .await
        .unwrap();
    assert_eq!(account.user_id, user.id)
}
#[tokio::test]
async fn sqlite_reentry_rejects_queries_and_transactions() {
    let s = SqliteAdapter::in_memory().unwrap();
    s.migrate(&config()).await.unwrap();
    let a = s.adapter(config()).unwrap();
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        a.transaction(Box::new(|tx| {
            let a = a.clone();
            Box::pin(async move {
                assert!(
                    a.count(WhereArgs::new("widget", []))
                        .await
                        .unwrap_err()
                        .to_string()
                        .contains("re-entry")
                );
                assert!(
                    a.transaction(Box::new(|_| Box::pin(async { Ok(()) })))
                        .await
                        .unwrap_err()
                        .to_string()
                        .contains("re-entry")
                );
                assert_eq!(count(&*tx).await, 0);
                Ok(())
            })
        })),
    )
    .await
    .unwrap()
    .unwrap();
}
#[tokio::test(flavor = "current_thread")]
async fn sqlite_does_not_block_runtime_thread() {
    let s = SqliteAdapter::in_memory().unwrap();
    let runtime = std::thread::current().id();
    let worker = s
        .with_connection(|c| {
            c.execute_batch("SELECT 1").unwrap();
            Ok(std::thread::current().id())
        })
        .await
        .unwrap();
    assert_ne!(runtime, worker);
}
#[tokio::test]
async fn sqlite_recovers_poison_and_abandoned_transaction() {
    let s = SqliteAdapter::in_memory().unwrap();
    s.execute_batch("CREATE TABLE test(n INTEGER)")
        .await
        .unwrap();
    let result = s
        .with_connection::<()>(|c| {
            c.execute_batch("BEGIN; INSERT INTO test VALUES(1)")
                .unwrap();
            panic!("interrupted driver")
        })
        .await;
    assert!(result.is_err());
    s.with_connection(|c| {
        assert!(c.is_autocommit());
        assert_eq!(
            c.query_row("SELECT COUNT(*) FROM test", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
        Ok(())
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn sqlite_empty_update_returns_existing_row() {
    let s = SqliteAdapter::in_memory().unwrap();
    s.migrate(&config()).await.unwrap();
    let a = s.adapter(config()).unwrap();
    let before = seed(&*a, "unchanged", 3).await;
    let after = a
        .update(UpdateArgs::new("widget", by("unchanged"), DbRecord::new()))
        .await
        .unwrap();
    assert_eq!(after, Some(before));
}
