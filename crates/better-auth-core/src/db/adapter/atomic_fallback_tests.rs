//! Ported from the `legacy adapter atomic fallbacks` cases of
//! `packages/core/src/db/adapter/factory.test.ts`.
//!
//! An in-memory table stands in for SQLite. Upstream also covers affected
//! counts, rows, and assignments that the types here rule out: negative and
//! fractional counts, a read that returns `false` or `undefined`, and
//! assignments of `undefined`. See
//! <https://cwe.mitre.org/data/definitions/367.html>.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{TimeZone, Utc};

use super::atomic_fallback::is_unchanged;
use super::*;
use crate::db::adapter::DbAdapter;
use crate::db::schema::DBFieldAttribute;
use crate::db::value::{DbRecord, DbValue};
use crate::error::{Error, Result};
use crate::record;
use crate::types::{BetterAuthOptions, Callback, ModelOptions, VerificationOptions};

type Rows = Vec<DbRecord>;
type OnRows = Box<dyn Fn(&mut Rows) + Send + Sync>;

/// An adapter without native atomic operations.
#[derive(Default)]
struct Legacy {
    rows: Arc<Mutex<Rows>>,
    /// Changes what reads return.
    on_read: Option<Box<dyn Fn(DbRecord) -> DbRecord + Send + Sync>>,
    /// Another writer that gets ahead of each write.
    before_write: Option<OnRows>,
    /// Another writer that follows each write.
    after_write: Option<OnRows>,
    /// Replaces writes.
    write: Option<Box<dyn Fn() -> Result<u64> + Send + Sync>>,
}

/// Evaluates conditions as `a AND b OR c`, the way SQL reads them.
fn matches(row: &DbRecord, conditions: &[CleanedWhere]) -> bool {
    let mut any = false;
    let mut all = true;
    for clause in conditions {
        if clause.connector == Connector::Or {
            any |= all;
            all = true;
        }
        let stored = row.get(&clause.field).unwrap_or(&DbValue::Null);
        all &= match clause.operator {
            Operator::Eq => *stored == clause.value,
            Operator::Gt => stored.as_f64() > clause.value.as_f64(),
            operator => panic!("unsupported operator {operator:?}"),
        };
    }
    any || all
}

impl Legacy {
    fn write(&self, apply: impl FnOnce(&mut Rows) -> u64) -> Result<u64> {
        if let Some(write) = &self.write {
            return write();
        }
        let mut rows = self.rows.lock().unwrap();
        if let Some(before) = &self.before_write {
            before(&mut rows);
        }
        let count = apply(&mut rows);
        if let Some(after) = &self.after_write {
            after(&mut rows);
        }
        Ok(count)
    }
}

#[async_trait]
impl CustomAdapter for Legacy {
    async fn create(&self, args: CustomCreateArgs) -> Result<DbRecord> {
        Ok(args.data)
    }

    async fn update(&self, _args: CustomUpdateArgs) -> Result<Option<DbRecord>> {
        Ok(None)
    }

    async fn update_many(&self, args: CustomUpdateArgs) -> Result<u64> {
        tokio::task::yield_now().await;
        self.write(|rows| {
            let mut count = 0;
            for row in rows {
                if matches(row, &args.where_clause) {
                    row.extend(args.update.clone());
                    count += 1;
                }
            }
            count
        })
    }

    async fn find_one(&self, args: CustomFindOneArgs) -> Result<Option<DbRecord>> {
        tokio::task::yield_now().await;
        let rows = self.rows.lock().unwrap();
        let row = rows
            .iter()
            .find(|row| matches(row, &args.where_clause))
            .cloned();
        Ok(match &self.on_read {
            Some(on_read) => row.map(on_read),
            None => row,
        })
    }

    async fn find_many(&self, _args: CustomFindManyArgs) -> Result<Vec<DbRecord>> {
        Ok(Vec::new())
    }

    async fn delete(&self, _args: CustomWhereArgs) -> Result<()> {
        Ok(())
    }

    async fn delete_many(&self, args: CustomWhereArgs) -> Result<u64> {
        tokio::task::yield_now().await;
        self.write(|rows| {
            let before = rows.len();
            rows.retain(|row| !matches(row, &args.where_clause));
            (before - rows.len()) as u64
        })
    }

    async fn count(&self, _args: CustomWhereArgs) -> Result<u64> {
        Ok(0)
    }
}

fn config() -> AdapterFactoryConfig {
    AdapterFactoryConfig {
        map_keys_transform_input: [("id".to_owned(), "_id".to_owned())].into(),
        map_keys_transform_output: [("_id".to_owned(), "id".to_owned())].into(),
        ..AdapterFactoryConfig::new("legacy")
    }
}

fn options() -> Arc<BetterAuthOptions> {
    let attempts = DBFieldAttribute::number()
        .required(false)
        .field_name("counter");
    Arc::new(BetterAuthOptions {
        verification: VerificationOptions {
            model: ModelOptions {
                additional_fields: [("attempts".to_owned(), attempts)].into_iter().collect(),
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    })
}

/// Two adapters on one table.
struct Fixture {
    rows: Arc<Mutex<Rows>>,
    first: Arc<AdapterFactory>,
    second: Arc<AdapterFactory>,
}

fn setup(legacy: Legacy) -> Fixture {
    setup_with(legacy, config())
}

fn setup_with(legacy: Legacy, config: AdapterFactoryConfig) -> Fixture {
    legacy.rows.lock().unwrap().insert(
        0,
        record! {
            "_id" => "a",
            "identifier" => "token",
            "value" => "secret",
            "counter" => DbValue::Null,
            "updatedAt" => DbValue::Null,
        },
    );
    let rows = legacy.rows.clone();
    let legacy: Arc<dyn CustomAdapter> = Arc::new(legacy);
    let create = || AdapterFactory::new(options(), config.clone(), |_| legacy.clone()).unwrap();
    Fixture {
        rows,
        first: create(),
        second: create(),
    }
}

impl Fixture {
    fn count(&self) -> usize {
        self.rows.lock().unwrap().len()
    }

    /// A column of the first row.
    fn stored(&self, column: &str) -> DbValue {
        self.rows.lock().unwrap()[0][column].clone()
    }

    fn store(&self, column: &str, value: impl Into<DbValue>) {
        self.rows.lock().unwrap()[0].insert(column.into(), value.into());
    }
}

fn selector() -> [Where; 1] {
    [Where::eq("identifier", "token")]
}

fn request() -> WhereArgs {
    WhereArgs::new("verification", selector())
}

fn increment(amount: f64) -> IncrementArgs {
    IncrementArgs::new("verification", selector(), "attempts", amount)
}

fn set(values: DbRecord) -> IncrementArgs {
    IncrementArgs {
        model: "verification".into(),
        where_clause: selector().into(),
        set: Some(values),
        ..Default::default()
    }
}

fn assert_fails<T: std::fmt::Debug>(result: Result<T>, text: &str) {
    let error = result.unwrap_err().to_string();
    assert!(error.contains(text), "{error}");
}

#[tokio::test]
async fn lets_only_one_independent_adapter_consume_a_credential() {
    let fixture = setup(Legacy::default());
    let (first, second) = tokio::join!(
        fixture.first.consume_one(request()),
        fixture.second.consume_one(request())
    );
    let rows: Vec<_> = [first.unwrap(), second.unwrap()]
        .into_iter()
        .flatten()
        .collect();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], "a".into());
    assert_eq!(rows[0]["value"], "secret".into());
    assert_eq!(fixture.count(), 0);
}

#[tokio::test]
async fn does_not_lose_concurrent_increments_starting_from_null() {
    let fixture = setup(Legacy::default());
    let (a, b, c) = tokio::join!(
        fixture.first.increment_one(increment(1.0)),
        fixture.second.increment_one(increment(1.0)),
        fixture.first.increment_one(increment(1.0))
    );
    let mut attempts = [a, b, c].map(|row| row.unwrap().unwrap()["attempts"].as_i64());
    attempts.sort_unstable();
    assert_eq!(attempts, [Some(1), Some(2), Some(3)]);
    assert_eq!(fixture.stored("counter"), 3.into());
}

#[tokio::test]
async fn increments_despite_unrelated_concurrent_writes() {
    let fixture = setup(Legacy {
        before_write: Some(Box::new(|rows| {
            rows[0].insert("value".into(), "secret-changed".into());
        })),
        ..Default::default()
    });
    let row = fixture.first.increment_one(increment(1.0)).await.unwrap();
    assert_eq!(row.unwrap()["attempts"], 1.into());
    assert_eq!(fixture.stored("counter"), 1.into());
    assert_eq!(fixture.stored("value"), "secret-changed".into());
}

#[tokio::test]
async fn uses_stored_counters_even_when_output_transformation_is_lossy() {
    let config = AdapterFactoryConfig {
        custom_transform_output: Some(Callback(Arc::new(|args| {
            if args.field == "attempts" {
                Some(0.into())
            } else {
                args.data
            }
        }))),
        ..config()
    };
    let fixture = setup_with(Legacy::default(), config);
    fixture.store("counter", 2);
    let args = FindOneArgs::new("verification", selector());
    let row = fixture.first.find_one(args).await.unwrap().unwrap();
    assert_eq!(row["attempts"], 0.into());
    let row = fixture.first.increment_one(increment(1.0)).await.unwrap();
    assert_eq!(row.unwrap()["attempts"], 0.into());
    assert_eq!(fixture.stored("counter"), 3.into());
}

#[tokio::test]
async fn returns_the_row_produced_by_its_own_update() {
    let fixture = setup(Legacy {
        after_write: Some(Box::new(|rows| {
            rows[0].insert("counter".into(), 99.into());
        })),
        ..Default::default()
    });
    let row = fixture.first.increment_one(increment(1.0)).await.unwrap();
    assert_eq!(row.unwrap()["attempts"], 1.into());
}

#[tokio::test]
async fn does_not_return_a_credential_replaced_between_read_and_delete() {
    let fixture = setup(Legacy {
        before_write: Some(Box::new(|rows| {
            rows[0].insert("value".into(), "replacement".into());
        })),
        ..Default::default()
    });
    assert_eq!(fixture.first.consume_one(request()).await.unwrap(), None);
    assert_eq!(fixture.stored("value"), "replacement".into());
}

#[tokio::test]
async fn keeps_or_selectors_from_widening_the_guarded_deletion() {
    let fixture = setup(Legacy::default());
    fixture.rows.lock().unwrap().push(record! {
        "_id" => "b",
        "identifier" => "other",
        "value" => "other-secret",
        "counter" => 0,
        "updatedAt" => DbValue::Null,
    });
    let args = WhereArgs::new(
        "verification",
        [
            Where::eq("identifier", "token"),
            Where::eq("identifier", "other").or(),
        ],
    );
    fixture.first.consume_one(args).await.unwrap();
    assert_eq!(fixture.count(), 1);
}

#[tokio::test]
async fn rejects_contention_exhaustion_instead_of_reporting_a_missing_row() {
    let fixture = setup(Legacy {
        write: Some(Box::new(|| Ok(0))),
        ..Default::default()
    });
    assert_fails(
        fixture.first.increment_one(increment(1.0)).await,
        "contention",
    );
}

#[tokio::test]
async fn rejects_invalid_affected_counts() {
    let fixture = setup(Legacy {
        write: Some(Box::new(|| Ok(2))),
        ..Default::default()
    });
    assert_fails(fixture.first.consume_one(request()).await, "affected");
    assert_fails(
        fixture.first.increment_one(increment(1.0)).await,
        "affected",
    );
}

#[tokio::test]
async fn identifies_invalid_increment_input_before_writing() {
    let fixture = setup(Legacy::default());
    assert_fails(
        fixture.first.increment_one(increment(f64::NAN)).await,
        "incrementOne requires finite increments",
    );
    assert_eq!(fixture.stored("counter"), DbValue::Null);
}

#[tokio::test]
async fn rejects_integers_beyond_double_precision_without_writes() {
    let fixture = setup(Legacy {
        on_read: Some(Box::new(|mut row| {
            row.insert("counter".into(), 9_007_199_254_740_993_i64.into());
            row
        })),
        ..Default::default()
    });
    assert_fails(
        fixture.first.increment_one(increment(1.0)).await,
        "finite numeric counter",
    );
    assert_eq!(fixture.stored("counter"), DbValue::Null);
}

#[tokio::test]
async fn rejects_invalid_counters_before_writing() {
    let fixture = setup(Legacy::default());
    fixture.store("counter", "invalid");
    assert_fails(fixture.first.increment_one(increment(1.0)).await, "counter");
    assert_eq!(fixture.stored("counter"), "invalid".into());
}

#[tokio::test]
async fn handles_an_absent_nullable_counter_with_the_null_guard() {
    let fixture = setup(Legacy {
        on_read: Some(Box::new(|mut row| {
            if row["counter"].is_null() {
                row.shift_remove("counter");
            }
            row
        })),
        ..Default::default()
    });
    let (first, second) = tokio::join!(
        fixture.first.increment_one(increment(1.0)),
        fixture.second.increment_one(increment(1.0))
    );
    first.unwrap();
    second.unwrap();
    assert_eq!(fixture.stored("counter"), 2.into());
}

#[tokio::test]
async fn honors_a_counter_guard_after_losing_a_race() {
    let fixture = setup(Legacy::default());
    fixture.store("counter", 1);
    let guarded = || {
        let guard = [Where::new("attempts", Operator::Gt, 0)];
        IncrementArgs::new("verification", guard, "attempts", -1.0)
    };
    let (first, second) = tokio::join!(
        fixture.first.increment_one(guarded()),
        fixture.second.increment_one(guarded())
    );
    let rows = [first.unwrap(), second.unwrap()];
    assert_eq!(rows.iter().flatten().count(), 1);
    assert_eq!(fixture.stored("counter"), 0.into());
}

fn rejects_writes() -> Legacy {
    Legacy {
        write: Some(Box::new(|| Err(Error::msg("a no-op should not write")))),
        ..Default::default()
    }
}

#[tokio::test]
async fn completes_a_no_op_without_relying_on_changed_row_counts() {
    let fixture = setup(rejects_writes());
    fixture.store("counter", 1);
    let row = fixture.first.increment_one(increment(0.0)).await.unwrap();
    assert_eq!(row.unwrap()["attempts"], 1.into());
}

#[tokio::test]
async fn compares_date_values_when_a_set_only_update_is_a_no_op() {
    let time = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
    let fixture = setup(rejects_writes());
    fixture.store("updatedAt", time);
    let args = set(record! { "updatedAt" => time });
    let row = fixture.first.increment_one(args).await.unwrap();
    assert_eq!(row.unwrap()["updatedAt"], time.into());
}

#[test]
fn compares_values_the_way_object_is_does() {
    let date = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
    let same: [(DbValue, DbValue); 7] = [
        (DbValue::Null, DbValue::Null),
        (true.into(), true.into()),
        ("a".into(), "a".into()),
        (1.into(), 1.0.into()),
        (f64::NAN.into(), f64::NAN.into()),
        ((-0.0).into(), (-0.0).into()),
        (DbValue::Date(date), DbValue::Date(date)),
    ];
    for (old, new) in same {
        assert!(is_unchanged(&old, &new), "{old:?} and {new:?}");
    }
    let object = || DbValue::from(record! { "a" => 1 });
    let array = || DbValue::from(vec![DbValue::from(1)]);
    let different: [(DbValue, DbValue); 7] = [
        (DbValue::Null, false.into()),
        ("1".into(), 1.into()),
        (0.0.into(), (-0.0).into()),
        (0.into(), (-0.0).into()),
        (object(), object()),
        (array(), array()),
        (DbValue::Date(date), "2026-01-01T00:00:00.000Z".into()),
    ];
    for (old, new) in different {
        assert!(!is_unchanged(&old, &new), "{old:?} and {new:?}");
    }
}

#[tokio::test]
async fn writes_structured_values_even_when_they_look_the_same() {
    let values: [DbValue; 2] = [
        record! { "nested" => "x" }.into(),
        vec![DbValue::from("x")].into(),
    ];
    for value in values {
        let writes = Arc::new(Mutex::new(0));
        let counted = writes.clone();
        let fixture = setup_with(
            Legacy {
                after_write: Some(Box::new(move |_| *counted.lock().unwrap() += 1)),
                ..Default::default()
            },
            without_input_transform(),
        );
        fixture.store("value", value.clone());
        let args = set(record! { "value" => value.clone() });
        let row = fixture.first.increment_one(args).await.unwrap();
        assert!(row.is_some());
        assert_eq!(*writes.lock().unwrap(), 1, "{value:?}");
        assert_eq!(fixture.stored("value"), value);
    }
}

#[tokio::test]
async fn fails_before_writing_when_the_row_id_is_missing() {
    let fixture = setup(Legacy {
        on_read: Some(Box::new(
            |_| record! { "identifier" => "token", "value" => "secret" },
        )),
        ..Default::default()
    });
    assert_fails(fixture.first.consume_one(request()).await, "row id");
    assert_eq!(fixture.count(), 1);
}

#[tokio::test]
async fn allows_unrelated_structured_data_in_returned_rows() {
    let fixture = setup(Legacy {
        on_read: Some(Box::new(|mut row| {
            row.insert("metadata".into(), record! { "locale" => "en" }.into());
            row.insert("tags".into(), vec![DbValue::from("test")].into());
            row
        })),
        ..Default::default()
    });
    let row = fixture.first.consume_one(request()).await.unwrap().unwrap();
    assert_eq!(row["id"], "a".into());
    assert_eq!(row["value"], "secret".into());
    assert_eq!(fixture.count(), 0);
}

#[tokio::test]
async fn propagates_write_failures_without_reporting_success() {
    let failure = Error::msg("backend unavailable");
    let returned = failure.clone();
    let fixture = setup(Legacy {
        write: Some(Box::new(move || Err(returned.clone()))),
        ..Default::default()
    });
    let error = fixture
        .first
        .increment_one(increment(1.0))
        .await
        .unwrap_err();
    assert!(error.ptr_eq(&failure));
    assert_eq!(fixture.stored("counter"), DbValue::Null);
}

#[tokio::test]
async fn uses_adapter_owned_transforms_for_object_ids() {
    let physical_id = || DbValue::from(record! { "encoded" => "a" });
    let config = AdapterFactoryConfig {
        custom_transform_input: Some(Callback(Arc::new(move |args| {
            if args.field == "_id" {
                Some(physical_id())
            } else {
                args.data
            }
        }))),
        custom_transform_output: Some(Callback(Arc::new(|args| {
            if args.field == "id" {
                Some("a".into())
            } else {
                args.data
            }
        }))),
        ..config()
    };
    let fixture = setup_with(Legacy::default(), config);
    // Only a condition on the physical id finds the row.
    fixture.store("_id", physical_id());
    let row = fixture.first.consume_one(request()).await.unwrap().unwrap();
    assert_eq!(row["id"], "a".into());
    assert_eq!(row["value"], "secret".into());
    assert_eq!(fixture.count(), 0);
}

/// The id would be returned as JSON text, which the condition on the row could
/// not convert back.
#[tokio::test]
async fn rejects_object_ids_the_adapter_does_not_convert() {
    let fixture = setup(Legacy::default());
    fixture.store("_id", record! { "encoded" => "a" });
    let text = "must expose a logical string or number id";
    assert_fails(fixture.first.consume_one(request()).await, text);
    assert_fails(fixture.first.increment_one(increment(1.0)).await, text);
    assert_eq!(fixture.count(), 1);
    assert_eq!(fixture.stored("counter"), DbValue::Null);
}

#[tokio::test]
async fn rejects_increments_that_cannot_change_a_large_counter() {
    let fixture = setup(Legacy::default());
    let large = 1_i64 << 53;
    fixture.store("counter", large);
    assert_fails(fixture.first.increment_one(increment(1.0)).await, "safely");
    assert_eq!(fixture.stored("counter"), large.into());
}

/// Upstream passes `undefined` assignments, which are missing keys here.
#[tokio::test]
async fn leaves_out_missing_assignments_when_input_transformation_is_disabled() {
    let fixture = setup_with(Legacy::default(), without_input_transform());
    let row = fixture
        .first
        .increment_one(IncrementArgs {
            set: Some(DbRecord::new()),
            ..increment(1.0)
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row["value"], "secret".into());
    assert_eq!(row["attempts"], 1.into());
    assert_eq!(fixture.stored("value"), "secret".into());
    assert_eq!(fixture.stored("counter"), 1.into());
}

fn without_input_transform() -> AdapterFactoryConfig {
    AdapterFactoryConfig {
        disable_transform_input: true,
        ..config()
    }
}

#[tokio::test]
async fn preserves_explicit_null_assignments() {
    let fixture = setup_with(Legacy::default(), without_input_transform());
    let args = set(record! { "value" => DbValue::Null });
    let row = fixture.first.increment_one(args).await.unwrap().unwrap();
    assert_eq!(row["value"], DbValue::Null);
    assert_eq!(fixture.stored("value"), DbValue::Null);
}

#[tokio::test]
async fn returns_nothing_when_the_selector_does_not_match() {
    let fixture = setup(Legacy::default());
    let missing = [Where::eq("identifier", "missing")];
    let args = WhereArgs::new("verification", missing.clone());
    assert_eq!(fixture.first.consume_one(args).await.unwrap(), None);
    let args = IncrementArgs::new("verification", missing, "attempts", 1.0);
    assert_eq!(fixture.first.increment_one(args).await.unwrap(), None);
}
