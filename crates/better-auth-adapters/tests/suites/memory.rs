use crate::common::*;
use better_auth_adapters::*;
use better_auth_core::{db::adapter::*, db::*, error::Error, record, types::*};
use chrono::Utc;
use std::sync::Arc;

async fn fixture() -> Arc<AdapterFactory> {
    let db = memory(config());
    for (id, n) in [("b", 2), ("c", 3), ("a", 1)] {
        seed(&*db, id, n).await;
    }
    db
}
#[tokio::test]
async fn sort_by_unselected_column() {
    let db = fixture().await;
    let rows = db
        .find_many(FindManyArgs {
            model: "widget".into(),
            sort_by: Some(SortBy {
                field: "count".into(),
                direction: SortDirection::Asc,
            }),
            select: Some(vec!["name".into()]),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        rows,
        [
            record! {"name"=>"a"},
            record! {"name"=>"b"},
            record! {"name"=>"c"}
        ]
    );
}
async fn joins(collision: bool, sqlite: bool) {
    let mut o = config();
    o.advanced.database.joins = Some(true);
    if collision {
        o.user.model.model_name = Some("account".into());
        o.account.model.model_name = Some("identity".into());
    }
    let db = if sqlite {
        let s = SqliteAdapter::in_memory().unwrap();
        s.migrate(&o).await.unwrap();
        s.adapter(o).unwrap()
    } else {
        memory(o)
    };
    for name in ["ada", "grace"] {
        let u = db
            .create(CreateArgs::new(
                "user",
                record! {"name"=>name,"email"=>format!("{name}@x")},
            ))
            .await
            .unwrap();
        db.create(CreateArgs::new("session",record!{"token"=>name,"userId"=>u["id"].clone(),"expiresAt"=>Utc::now(),"updatedAt"=>Utc::now()})).await.unwrap();
    }
    let sessions = db
        .find_many(FindManyArgs {
            model: "session".into(),
            join: Some(Join::models(["user"])),
            select: Some(vec!["token".into()]),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(sessions.len(), 2);
    for r in sessions {
        assert_eq!(r["token"], r["user"].as_object().unwrap()["name"])
    }
    let users = db
        .find_many(FindManyArgs {
            model: "user".into(),
            join: Some(Join::models(["session"])),
            ..Default::default()
        })
        .await
        .unwrap();
    for r in users {
        assert_eq!(r["session"].as_array().unwrap().len(), 1)
    }
}
#[tokio::test]
async fn joins_without_projected_id() {
    joins(false, false).await
}
#[tokio::test]
async fn custom_table_collides_with_schema_key() {
    joins(true, false).await
}
#[tokio::test]
async fn sqlite_joins_custom_models() {
    joins(true, true).await
}
#[tokio::test]
async fn empty_update_is_noop() {
    let db = fixture().await;
    assert!(
        db.update(UpdateArgs::new("widget", [], record! {"count"=>9}))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(row(&*db, "a").await["count"], 1.into());
}
#[tokio::test]
async fn empty_delete_is_noop() {
    let db = fixture().await;
    db.delete(WhereArgs::new("widget", [])).await.unwrap();
    assert_eq!(count(&*db).await, 3);
}
#[tokio::test]
async fn update_many_returns_count() {
    let db = fixture().await;
    assert_eq!(
        db.update_many(UpdateArgs::new("widget", [], record! {"count"=>9}))
            .await
            .unwrap(),
        3
    );
}
async fn inc(db: &dyn DbAdapter, id: &str, delta: f64) -> Option<DbRecord> {
    db.increment_one(IncrementArgs::new("widget", by(id), "count", delta))
        .await
        .unwrap()
}
#[tokio::test]
async fn positive_delta() {
    assert_eq!(
        inc(&*fixture().await, "a", 3.).await.unwrap()["count"],
        4.into()
    )
}
#[tokio::test]
async fn decrement() {
    assert_eq!(
        inc(&*fixture().await, "a", -3.).await.unwrap()["count"],
        (-2).into()
    )
}
#[tokio::test]
async fn missing_counter() {
    let db = fixture().await;
    let r = db
        .increment_one(IncrementArgs::new("widget", by("a"), "remaining", 2.))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r["remaining"], 2.into())
}
#[tokio::test]
async fn set_with_increment() {
    let db = fixture().await;
    let mut a = IncrementArgs::new("widget", by("a"), "count", 2.);
    a.set = Some(record! {"tag"=>"new"});
    let r = db.increment_one(a).await.unwrap().unwrap();
    assert_eq!(r["count"], 3.into());
    assert_eq!(r["tag"], "new".into());
}
#[tokio::test]
async fn one_row_only() {
    let db = fixture().await;
    db.increment_one(IncrementArgs::new(
        "widget",
        [Where::new("count", Operator::Gt, 0)],
        "count",
        10.,
    ))
    .await
    .unwrap();
    assert_eq!(
        db.count(WhereArgs::new(
            "widget",
            [Where::new("count", Operator::Gt, 10)]
        ))
        .await
        .unwrap(),
        1
    )
}
#[tokio::test]
async fn missed_guard() {
    let db = fixture().await;
    assert!(inc(&*db, "none", 1.).await.is_none());
    assert_eq!(row(&*db, "a").await["count"], 1.into())
}
#[tokio::test]
async fn increment_rolls_back() {
    let db = fixture().await;
    db.transaction(Box::new(|tx| {
        Box::pin(async move {
            inc(&*tx, "a", 4.).await;
            Err(Error::msg("rollback"))
        })
    }))
    .await
    .unwrap_err();
    assert_eq!(row(&*db, "a").await["count"], 1.into())
}
async fn overlap(rollback: bool, delete: bool) {
    let db = fixture().await;
    let outside = db.clone();
    let result = db
        .transaction(Box::new(move |tx| {
            let live = outside.clone();
            Box::pin(async move {
                if delete {
                    tx.delete(WhereArgs::new("widget", by("a"))).await?
                } else {
                    seed(&*tx, "local", 4).await;
                }
                seed(&*live, "outside", 5).await;
                if rollback {
                    Err(Error::msg("rollback"))
                } else {
                    Ok(())
                }
            })
        }))
        .await;
    assert_eq!(rollback, result.is_err());
    assert_eq!(row(&*db, "outside").await["count"], 5.into());
    assert_eq!(
        count(&*db).await,
        if rollback {
            4
        } else if delete {
            3
        } else {
            5
        }
    );
}
#[tokio::test]
async fn rollback_keeps_concurrent_insert() {
    overlap(true, false).await
}
#[tokio::test]
async fn commit_keeps_concurrent_insert() {
    overlap(false, false).await
}
#[tokio::test]
async fn delete_keeps_concurrent_insert() {
    overlap(false, true).await
}
#[tokio::test]
async fn commit_keeps_other_update() {
    let db = fixture().await;
    let outside = db.clone();
    db.transaction(Box::new(move |tx| {
        let live = outside.clone();
        Box::pin(async move {
            inc(&*tx, "a", 1.).await;
            inc(&*live, "b", 2.).await;
            Ok(())
        })
    }))
    .await
    .unwrap();
    assert_eq!(row(&*db, "a").await["count"], 2.into());
    assert_eq!(row(&*db, "b").await["count"], 4.into())
}
#[tokio::test]
async fn uncommitted_invisible() {
    let db = fixture().await;
    let live = db.clone();
    db.transaction(Box::new(move |tx| {
        let outside = live.clone();
        Box::pin(async move {
            seed(&*tx, "new", 5).await;
            assert_eq!(count(&*outside).await, 3);
            Ok(())
        })
    }))
    .await
    .unwrap();
    assert_eq!(count(&*db).await, 4)
}
#[tokio::test]
async fn commit_mutates_original_store() {
    let store = MemoryDb::default();
    let db = store.adapter(config()).unwrap();
    db.transaction(Box::new(|tx| {
        Box::pin(async move {
            seed(&*tx, "a", 1).await;
            Ok(())
        })
    }))
    .await
    .unwrap();
    assert_eq!(store.snapshot()["widget"][0]["id"], "a".into())
}
fn serial() -> BetterAuthOptions {
    let mut o = config();
    o.advanced.database.generate_id = Some(GenerateId::Serial);
    o
}
async fn add(a: &dyn DbAdapter) -> DbValue {
    a.create(CreateArgs::new("widget", record! {"name"=>"x"}))
        .await
        .unwrap()["id"]
        .clone()
}
#[tokio::test]
async fn no_serial_reuse() {
    let db = memory(serial());
    add(&*db).await;
    let b = add(&*db).await;
    db.delete(WhereArgs::new("widget", by("2"))).await.unwrap();
    assert_ne!(add(&*db).await, b)
}
async fn serial_overlap(separate: bool) {
    let store = MemoryDb::default();
    let a = store.adapter(serial()).unwrap();
    let b = if separate {
        store.adapter(serial()).unwrap()
    } else {
        a.clone()
    };
    a.transaction(Box::new(move |tx| {
        let b = b.clone();
        Box::pin(async move {
            let first = add(&*tx).await;
            b.transaction(Box::new(move |other| {
                let first = first.clone();
                Box::pin(async move {
                    assert_ne!(first, add(&*other).await);
                    Ok(())
                })
            }))
            .await
        })
    }))
    .await
    .unwrap();
    assert_eq!(count(&*a).await, 2)
}
#[tokio::test]
async fn overlapping_serial_transactions() {
    serial_overlap(false).await
}
#[tokio::test]
async fn serial_across_adapters() {
    serial_overlap(true).await
}
fn mixed() -> Vec<Where> {
    vec![
        Where::new("count", Operator::Gt, 1),
        Where::eq("name", "a").or(),
        Where::eq("name", "c").or(),
    ]
}
#[tokio::test]
async fn and_or_find_many() {
    let rows = fixture()
        .await
        .find_many(FindManyArgs::new("widget", mixed()))
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], "c".into())
}
#[tokio::test]
async fn and_or_find_one() {
    assert_eq!(
        fixture()
            .await
            .find_one(FindOneArgs::new("widget", mixed()))
            .await
            .unwrap()
            .unwrap()["id"],
        "c".into()
    )
}
#[tokio::test]
async fn and_or_delete_many() {
    let a = fixture().await;
    assert_eq!(
        a.delete_many(WhereArgs::new("widget", mixed()))
            .await
            .unwrap(),
        1
    );
    assert_eq!(count(&*a).await, 2)
}
#[tokio::test]
async fn and_or_update_many() {
    let a = fixture().await;
    assert_eq!(
        a.update_many(UpdateArgs::new(
            "widget",
            mixed(),
            record! {"name"=>"edited"}
        ))
        .await
        .unwrap(),
        1
    );
    assert_eq!(row(&*a, "c").await["name"], "edited".into())
}
#[tokio::test]
async fn or_group_miss() {
    assert_eq!(
        fixture()
            .await
            .count(WhereArgs::new(
                "widget",
                [Where::eq("name", "a"), Where::eq("name", "b").or()]
            ))
            .await
            .unwrap(),
        0
    )
}
#[tokio::test]
async fn all_and() {
    assert_eq!(
        fixture()
            .await
            .count(WhereArgs::new(
                "widget",
                [Where::eq("name", "a"), Where::eq("count", 2)]
            ))
            .await
            .unwrap(),
        0
    )
}
#[tokio::test]
async fn all_or() {
    assert_eq!(
        fixture()
            .await
            .count(WhereArgs::new(
                "widget",
                [Where::eq("name", "a").or(), Where::eq("count", 2).or()]
            ))
            .await
            .unwrap(),
        2
    )
}

#[tokio::test]
async fn unique_violation_aborts_entire_multi_update() {
    let db = memory(config());
    for name in ["a", "b"] {
        db.create(CreateArgs::new(
            "user",
            record! {"name"=>name,"email"=>name},
        ))
        .await
        .unwrap();
    }
    let error = db
        .update_many(UpdateArgs::new("user", [], record! {"email"=>"taken"}))
        .await
        .unwrap_err();
    assert!(is_unique_violation(&error));
    assert_eq!(
        db.count(WhereArgs::new("user", [Where::eq("email", "taken")]))
            .await
            .unwrap(),
        0
    )
}
#[tokio::test]
async fn concurrent_unique_conflict_rolls_back_only_transaction() {
    let db = memory(config());
    let outside = db.clone();
    let err = db
        .transaction(Box::new(move |tx| {
            let live = outside.clone();
            Box::pin(async move {
                tx.create(CreateArgs::new(
                    "user",
                    record! {"name"=>"tx","email"=>"same"},
                ))
                .await?;
                live.create(CreateArgs::new(
                    "user",
                    record! {"name"=>"outside","email"=>"same"},
                ))
                .await?;
                Ok(())
            })
        }))
        .await
        .unwrap_err();
    assert!(is_unique_violation(&err));
    let hit = db
        .find_one(FindOneArgs::new("user", []))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(hit["name"], "outside".into())
}
