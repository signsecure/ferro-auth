//! The first modules are ported from
//! `packages/core/src/db/adapter/factory.test.ts`. Its cases on atomic
//! fallbacks are in `atomic_fallback_tests.rs`. The case of an `updateMany`
//! that returns `NaN` has no counterpart, since counts are integers.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use super::*;
use crate::db::adapter::DbAdapter;
use crate::db::schema::{DBFieldAttribute, DBFieldType, PluginTableSchema};
use crate::db::value::{DbRecord, DbValue};
use crate::env::console::capture::Capture;
use crate::env::{LogLevel, Logger, LoggerOptions};
use crate::error::{Error, Result};
use crate::record;
use crate::test_utils::schema_plugin;
use crate::types::{
    AsyncCallback, BetterAuthOptions, Callback, GenerateId, ModelOptions, UserOptions,
    VerificationOptions,
};

type Handler<A, R> = Option<Box<dyn Fn(A) -> Result<R> + Send + Sync>>;

/// An adapter for an empty database, with replaceable operations.
#[derive(Default)]
struct Mock {
    create: Handler<CustomCreateArgs, DbRecord>,
    find_one: Handler<CustomFindOneArgs, Option<DbRecord>>,
    find_many: Handler<CustomFindManyArgs, Vec<DbRecord>>,
    update: Handler<CustomUpdateArgs, Option<DbRecord>>,
    delete: Handler<CustomWhereArgs, ()>,
    delete_many: Handler<CustomWhereArgs, u64>,
    consume_one: Handler<CustomWhereArgs, Option<DbRecord>>,
    increment_one: Handler<CustomIncrementArgs, Option<DbRecord>>,
}

fn handle<A, R>(handler: &Handler<A, R>, args: A, default: R) -> Result<R> {
    match handler {
        Some(handler) => handler(args),
        None => Ok(default),
    }
}

#[async_trait]
impl CustomAdapter for Mock {
    async fn create(&self, args: CustomCreateArgs) -> Result<DbRecord> {
        let data = args.data.clone();
        handle(&self.create, args, data)
    }

    async fn update(&self, args: CustomUpdateArgs) -> Result<Option<DbRecord>> {
        handle(&self.update, args, None)
    }

    async fn update_many(&self, _args: CustomUpdateArgs) -> Result<u64> {
        Ok(0)
    }

    async fn find_one(&self, args: CustomFindOneArgs) -> Result<Option<DbRecord>> {
        handle(&self.find_one, args, None)
    }

    async fn find_many(&self, args: CustomFindManyArgs) -> Result<Vec<DbRecord>> {
        handle(&self.find_many, args, Vec::new())
    }

    async fn delete(&self, args: CustomWhereArgs) -> Result<()> {
        handle(&self.delete, args, ())
    }

    async fn delete_many(&self, args: CustomWhereArgs) -> Result<u64> {
        handle(&self.delete_many, args, 0)
    }

    async fn count(&self, _args: CustomWhereArgs) -> Result<u64> {
        Ok(0)
    }

    fn supports_consume_one(&self) -> bool {
        true
    }

    async fn consume_one(&self, args: CustomWhereArgs) -> Result<Option<DbRecord>> {
        handle(&self.consume_one, args, None)
    }

    fn supports_increment_one(&self) -> bool {
        true
    }

    async fn increment_one(&self, args: CustomIncrementArgs) -> Result<Option<DbRecord>> {
        handle(&self.increment_one, args, None)
    }
}

/// Records the arguments of an operation and returns a fixed result.
fn record_calls<A: Send + 'static, R: Clone + Send + Sync + 'static>(
    result: R,
) -> (Arc<Mutex<Vec<A>>>, Handler<A, R>) {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let recorded = calls.clone();
    let handler = move |args| {
        recorded.lock().unwrap().push(args);
        Ok(result.clone())
    };
    (calls, Some(Box::new(handler)))
}

fn factory(
    adapter: Mock,
    config: AdapterFactoryConfig,
    options: BetterAuthOptions,
) -> Arc<AdapterFactory> {
    AdapterFactory::new(Arc::new(options), config, |_| Arc::new(adapter)).unwrap()
}

fn config() -> AdapterFactoryConfig {
    AdapterFactoryConfig {
        adapter_name: Some("Test Adapter".into()),
        ..AdapterFactoryConfig::new("test-adapter")
    }
}

/// Mirrors `createTestAdapter`: renamed tables and columns, and custom
/// transforms that leave a trace.
fn test_adapter(adapter: Mock) -> Arc<AdapterFactory> {
    let config = AdapterFactoryConfig {
        use_plural: true,
        custom_transform_input: Some(Callback(Arc::new(|args| match args.data {
            Some(DbValue::String(text)) if args.field == "identifier_text" => {
                Some(format!("{text}:{}", args.action.as_str()).into())
            }
            data => data,
        }))),
        custom_transform_output: Some(Callback(Arc::new(|args| match args.data {
            Some(DbValue::String(text)) if args.field == "identifier" => {
                Some(format!("{text}:output").into())
            }
            data => data,
        }))),
        ..config()
    };
    let options = BetterAuthOptions {
        verification: verification([("identifier", "identifier_text")]),
        ..Default::default()
    };
    factory(adapter, config, options)
}

fn verification<const N: usize>(fields: [(&str, &str); N]) -> VerificationOptions {
    VerificationOptions {
        model: ModelOptions {
            model_name: Some("verificationRecord".into()),
            fields: fields
                .into_iter()
                .map(|(key, column)| (key.to_owned(), column.to_owned()))
                .collect(),
            additional_fields: [(
                "attempts".to_owned(),
                DBFieldAttribute::number()
                    .required(false)
                    .field_name("attempt_count"),
            )]
            .into_iter()
            .collect(),
        },
        ..Default::default()
    }
}

fn user_fields<const N: usize>(fields: [(&str, DBFieldAttribute); N]) -> BetterAuthOptions {
    BetterAuthOptions {
        user: UserOptions {
            model: ModelOptions {
                additional_fields: fields
                    .into_iter()
                    .map(|(key, field)| (key.to_owned(), field))
                    .collect(),
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    }
}

fn renamed(name: &str) -> ModelOptions {
    ModelOptions {
        model_name: Some(name.into()),
        ..Default::default()
    }
}

fn token() -> [Where; 1] {
    [Where::eq("identifier", "token")]
}

mod model_identity {
    use super::*;

    #[tokio::test]
    async fn keeps_the_schema_model_when_its_name_matches_another_schema_key() {
        let (calls, find_one) = record_calls(None);
        let mut options = BetterAuthOptions::default();
        options.user.model = renamed("account");
        options.account.model = renamed("identity");
        options.advanced.database.joins = Some(true);
        let adapter = factory(
            Mock {
                find_one,
                ..Default::default()
            },
            config(),
            options,
        );
        adapter
            .find_one(FindOneArgs {
                join: Some(Join::models(["user"])),
                ..FindOneArgs::new("session", [Where::eq("id", "session-id")])
            })
            .await
            .unwrap();
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].target.model, "session");
        assert_eq!(calls[0].target.model_key, "session");
        let join = calls[0].join.as_ref().and_then(Join::resolved).unwrap();
        assert_eq!(join.len(), 1);
        assert_eq!(join["account"].model_key.as_deref(), Some("user"));
    }
}

mod find_many_select {
    use super::*;

    #[tokio::test]
    async fn omits_unselected_fields_and_skips_their_transforms() {
        let transformed = Arc::new(Mutex::new(Vec::new()));
        let recorded = transformed.clone();
        let config = AdapterFactoryConfig {
            map_keys_transform_output: [("_id".to_owned(), "id".to_owned())].into(),
            custom_transform_output: Some(Callback(Arc::new(move |args| {
                let call = (args.field.to_owned(), args.select.to_vec());
                recorded.lock().unwrap().push(call);
                args.data
            }))),
            ..config()
        };
        let secret =
            DBFieldAttribute::string()
                .required(false)
                .transform_output(AsyncCallback::from_async(|_| async {
                    Err(Error::msg("must not run on unselected fields"))
                }));
        let (_, find_many) = record_calls(vec![
            record! { "_id" => "user-1", "email" => "ada@example.com" },
        ]);
        let adapter = factory(
            Mock {
                find_many,
                ..Default::default()
            },
            config,
            user_fields([("secret", secret)]),
        );
        let rows = adapter
            .find_many(FindManyArgs {
                select: Some(vec!["id".into()]),
                ..FindManyArgs::new("user", [])
            })
            .await
            .unwrap();
        assert_eq!(rows, [record! { "id" => "user-1" }]);
        assert_eq!(
            *transformed.lock().unwrap(),
            [("id".to_owned(), vec!["id".to_owned()])]
        );
    }
}

mod fallback_join {
    use super::*;

    /// See <https://github.com/better-auth/better-auth/issues/12064>.
    #[tokio::test]
    async fn reports_a_failed_query_only_through_the_configured_logger() {
        let console = Capture::start();
        let driver_error = Error::msg("select from \"user\" where id = user-id");
        let failure = driver_error.clone();
        let logged = Arc::new(Mutex::new(Vec::new()));
        let recorded = logged.clone();
        let options = BetterAuthOptions {
            logger: Some(Logger::new(LoggerOptions {
                log: Some(Arc::new(move |level, _, args| {
                    recorded.lock().unwrap().push((level, args.len()));
                })),
                ..Default::default()
            })),
            ..Default::default()
        };
        let adapter = factory(
            Mock {
                find_one: Some(Box::new(move |args| {
                    if args.target.model == "user" {
                        return Err(failure.clone());
                    }
                    Ok(Some(
                        record! { "id" => "session-id", "userId" => "user-id" },
                    ))
                })),
                ..Default::default()
            },
            config(),
            options,
        );
        let error = adapter
            .find_one(FindOneArgs {
                join: Some(Join::models(["user"])),
                ..FindOneArgs::new("session", [Where::eq("id", "session-id")])
            })
            .await
            .unwrap_err();
        assert!(error.ptr_eq(&driver_error));
        assert_eq!(*logged.lock().unwrap(), [(LogLevel::Error, 1)]);
        assert!(console.lines().is_empty());
    }
}

mod atomic_primitives {
    use super::*;

    #[tokio::test]
    async fn delegates_consume_one_with_transformed_conditions_and_output() {
        let (calls, consume_one) = record_calls(Some(record! {
            "id" => "verification-id",
            "identifier_text" => "stored-token",
        }));
        let adapter = test_adapter(Mock {
            consume_one,
            ..Default::default()
        });
        let row = adapter
            .consume_one(WhereArgs::new("verification", token()))
            .await
            .unwrap();
        let expected = record! {
            "id" => "verification-id",
            "identifier" => "stored-token:output",
        };
        assert_eq!(row, Some(expected));
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].target.model, "verificationRecords");
        assert_eq!(
            calls[0].where_clause,
            [Where::eq("identifier_text", "token:consumeOne")]
        );
    }

    #[tokio::test]
    async fn delegates_increment_one_with_mapped_fields() {
        let (calls, increment_one) = record_calls(Some(record! {
            "id" => "verification-id",
            "identifier_text" => "stored-token",
            "attempt_count" => 2,
            "value" => "next",
        }));
        let adapter = test_adapter(Mock {
            increment_one,
            ..Default::default()
        });
        let row = adapter
            .increment_one(IncrementArgs {
                set: Some(record! { "value" => "next" }),
                ..IncrementArgs::new("verification", token(), "attempts", 1.0)
            })
            .await
            .unwrap();
        let expected = record! {
            "id" => "verification-id",
            "identifier" => "stored-token:output",
            "attempts" => 2,
            "value" => "next",
        };
        assert_eq!(row, Some(expected));
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].target.model, "verificationRecords");
        assert_eq!(
            calls[0].where_clause,
            [Where::eq("identifier_text", "token:incrementOne")]
        );
        assert_eq!(
            calls[0].increment,
            [("attempt_count".to_owned(), 1.0)].into()
        );
        let set = calls[0].set.as_ref().unwrap();
        assert_eq!(set.len(), 2);
        assert_eq!(set["value"], "next".into());
        assert!(set["updatedAt"].as_date().is_some());
    }

    #[tokio::test]
    async fn increments_a_mapped_field_that_is_missing_from_the_schema() {
        let (calls, increment_one) = record_calls(None);
        let mock = Mock {
            increment_one,
            ..Default::default()
        };
        let config = AdapterFactoryConfig {
            map_keys_transform_input: [("hits".to_owned(), "hit_count".to_owned())].into(),
            ..config()
        };
        let adapter = factory(mock, config, BetterAuthOptions::default());
        let increment = |field| IncrementArgs::new("verification", token(), field, 2.0);
        adapter.increment_one(increment("hits")).await.unwrap();
        assert_eq!(calls.lock().unwrap()[0].increment["hit_count"], 2.0);
        assert_eq!(calls.lock().unwrap()[0].increment.len(), 1);

        // Without a mapping the schema still decides.
        let error = adapter.increment_one(increment("misses")).await;
        assert!(error.unwrap_err().to_string().contains("misses"));
        assert_eq!(calls.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn fails_when_every_update_field_is_transformed_away() {
        let config = AdapterFactoryConfig {
            custom_transform_input: Some(Callback(Arc::new(|args| {
                args.data.filter(|_| args.action != AdapterAction::Update)
            }))),
            ..config()
        };
        let options = BetterAuthOptions {
            verification: verification([]),
            ..Default::default()
        };
        let (calls, increment_one) = record_calls(None);
        let mock = Mock {
            increment_one,
            ..Default::default()
        };
        let error = factory(mock, config, options)
            .increment_one(IncrementArgs {
                model: "verification".into(),
                where_clause: token().into(),
                set: Some(record! { "attempts" => 1 }),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(error.to_string().contains("resolved to an empty update"));
        assert!(calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn fails_without_anything_to_change() {
        let error = test_adapter(Mock::default())
            .increment_one(IncrementArgs {
                model: "verification".into(),
                where_clause: token().into(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(error.to_string().contains("both were empty"));
    }
}

/// See <https://github.com/better-auth/better-auth/issues/11737>.
mod empty_where {
    use super::*;

    #[tokio::test]
    async fn does_not_call_the_inner_adapter_for_delete() {
        let (calls, delete) = record_calls(());
        let adapter = test_adapter(Mock {
            delete,
            ..Default::default()
        });
        adapter.delete(WhereArgs::new("user", [])).await.unwrap();
        assert!(calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn does_not_call_the_inner_adapter_for_update() {
        let (calls, update) = record_calls(None);
        let adapter = test_adapter(Mock {
            update,
            ..Default::default()
        });
        let args = UpdateArgs::new("user", [], record! { "name" => "Ada" });
        assert_eq!(adapter.update(args).await.unwrap(), None);
        assert!(calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn still_calls_the_inner_adapter_for_delete_many() {
        let (calls, delete_many) = record_calls(0);
        let adapter = test_adapter(Mock {
            delete_many,
            ..Default::default()
        });
        adapter
            .delete_many(WhereArgs::new("user", []))
            .await
            .unwrap();
        assert_eq!(calls.lock().unwrap().len(), 1);
    }
}

/// The conditions an adapter receives for each query.
async fn cleaned(
    config: AdapterFactoryConfig,
    options: BetterAuthOptions,
    model: &str,
    clauses: impl IntoIterator<Item = Where>,
) -> Vec<CleanedWhere> {
    let (calls, find_many) = record_calls(Vec::new());
    let mock = Mock {
        find_many,
        ..Default::default()
    };
    let adapter = factory(mock, config, options);
    for clause in clauses {
        adapter
            .find_many(FindManyArgs::new(model, [clause]))
            .await
            .unwrap();
    }
    let calls = calls.lock().unwrap();
    calls
        .iter()
        .flat_map(|args| args.where_clause.clone())
        .collect()
}

mod where_values {
    use super::*;

    /// Query parameters arrive as strings. SQL engines often cast them, which
    /// can hide missing coercion from integration tests.
    #[tokio::test]
    async fn coerces_strings_to_field_types() {
        let options = user_fields([("age", DBFieldAttribute::number().required(false))]);
        let in_ages = |ages: Vec<DbValue>| Where::new("age", Operator::In, ages);
        let clauses = cleaned(
            config(),
            options,
            "user",
            [
                Where::eq("emailVerified", "false"),
                Where::eq("age", "25"),
                in_ages(vec!["25".into(), "30".into()]),
            ],
        )
        .await;
        assert_eq!(
            clauses,
            [
                Where::eq("emailVerified", false),
                Where::eq("age", 25),
                in_ages(vec![25.into(), 30.into()]),
            ]
        );
    }

    /// See <https://github.com/better-auth/better-auth/pull/12389#discussion_r4531585767>.
    #[tokio::test]
    async fn keeps_null_for_serial_ids_and_references() {
        let mut options = BetterAuthOptions::default();
        options.advanced.database.generate_id = Some(GenerateId::Serial);
        let clauses = cleaned(
            config(),
            options,
            "session",
            [
                Where::new("userId", Operator::Ne, DbValue::Null),
                Where::eq("userId", "2"),
                Where::new("id", Operator::Ne, DbValue::Null),
                Where::eq("id", "3"),
            ],
        )
        .await;
        let values: Vec<_> = clauses.into_iter().map(|clause| clause.value).collect();
        assert_eq!(values, [DbValue::Null, 2.into(), DbValue::Null, 3.into()]);
    }

    #[tokio::test]
    async fn requires_an_array_for_in() {
        let error = factory(Mock::default(), config(), BetterAuthOptions::default())
            .find_many(FindManyArgs::new(
                "user",
                [Where::new("id", Operator::In, "1")],
            ))
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "Value must be an array");
    }
}

/// Behavior upstream covers with integration tests of its database adapters.
mod conversions {
    use super::*;

    fn limited() -> AdapterFactoryConfig {
        AdapterFactoryConfig {
            supports_dates: false,
            supports_booleans: false,
            ..config()
        }
    }

    fn options() -> BetterAuthOptions {
        user_fields([
            ("settings", DBFieldAttribute::json().required(false)),
            (
                "tags",
                DBFieldAttribute::new(crate::db::schema::DBFieldType::StringArray).required(false),
            ),
        ])
    }

    #[tokio::test]
    async fn round_trips_values_the_database_does_not_support() {
        let (calls, _) = record_calls::<CustomCreateArgs, ()>(());
        let recorded = calls.clone();
        let mock = Mock {
            create: Some(Box::new(move |args| {
                recorded.lock().unwrap().push(args.clone());
                Ok(args.data)
            })),
            ..Default::default()
        };
        let settings: DbValue = record! { "theme" => "dark" }.into();
        let tags: DbValue = vec![DbValue::from("a"), "b".into()].into();
        let row = factory(mock, limited(), options())
            .create(CreateArgs::new(
                "user",
                record! {
                    "name" => "Ada",
                    "email" => "ada@example.com",
                    "createdAt" => "2026-01-01T00:00:00.000Z",
                    "settings" => settings.clone(),
                    "tags" => tags.clone(),
                    "unknown" => 1,
                },
            ))
            .await
            .unwrap();
        let stored = calls.lock().unwrap()[0].data.clone();
        assert_eq!(stored["emailVerified"], 0.into());
        assert_eq!(stored["createdAt"], "2026-01-01T00:00:00.000Z".into());
        assert_eq!(stored["settings"], r#"{"theme":"dark"}"#.into());
        assert_eq!(stored["tags"], r#"["a","b"]"#.into());
        assert!(!stored.contains_key("unknown"));
        assert!(stored["id"].as_str().is_some());
        assert_eq!(row["emailVerified"], false.into());
        assert!(row["createdAt"].as_date().is_some());
        assert_eq!(row["settings"], settings);
        assert_eq!(row["tags"], tags);
        assert_eq!(row["id"], stored["id"]);
    }

    #[tokio::test]
    async fn ignores_an_id_with_a_warning_unless_forced() {
        let console = Capture::start();
        let adapter = factory(Mock::default(), config(), BetterAuthOptions::default());
        let args = |force_allow_id| CreateArgs {
            force_allow_id,
            ..CreateArgs::new("user", record! { "id" => "mine", "name" => "Ada" })
        };
        let row = adapter.create(args(false)).await.unwrap();
        assert_ne!(row["id"], "mine".into());
        assert_eq!(console.lines().len(), 1);
        let row = adapter.create(args(true)).await.unwrap();
        assert_eq!(row["id"], "mine".into());
        assert_eq!(console.lines().len(), 1);
    }

    #[tokio::test]
    async fn updates_only_given_fields_and_those_with_an_update_value() {
        let (calls, update) = record_calls(None);
        let mock = Mock {
            update,
            ..Default::default()
        };
        factory(mock, config(), BetterAuthOptions::default())
            .update(UpdateArgs::new(
                "user",
                [Where::eq("id", "1")],
                record! { "name" => "Ada" },
            ))
            .await
            .unwrap();
        let update = calls.lock().unwrap()[0].update.clone();
        let columns: Vec<_> = update.keys().map(String::as_str).collect();
        assert_eq!(columns, ["name", "updatedAt"]);
    }

    #[test]
    fn rejects_serial_ids_the_database_does_not_support() {
        let mut options = BetterAuthOptions::default();
        options.advanced.database.generate_id = Some(GenerateId::Serial);
        let config = AdapterFactoryConfig {
            supports_numeric_ids: false,
            ..config()
        };
        let error = AdapterFactory::new(Arc::new(options), config, |_| Arc::new(Mock::default()))
            .unwrap_err();
        assert!(error.message.starts_with("[Test Adapter] Your database"));
    }
}

mod joins {
    use super::*;

    fn by_id(model: &str, joined: &str) -> FindOneArgs {
        FindOneArgs {
            join: Some(Join::models([joined])),
            ..FindOneArgs::new(model, [Where::eq("id", "1")])
        }
    }

    fn rows() -> Mock {
        Mock {
            find_one: Some(Box::new(|args| {
                assert!(args.join.is_none());
                Ok(Some(match args.target.model.as_str() {
                    "session" => record! { "id" => "1", "userId" => "u", "token" => "t" },
                    _ => record! { "id" => "u", "name" => "Ada" },
                }))
            })),
            find_many: Some(Box::new(|args| {
                assert_eq!(args.where_clause, [Where::eq("userId", "u")]);
                assert_eq!(args.limit, 100);
                Ok(vec![record! { "id" => "1", "userId" => "u" }])
            })),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn loads_joins_with_further_queries() {
        let adapter = factory(rows(), config(), BetterAuthOptions::default());
        let session = adapter.find_one(by_id("session", "user")).await.unwrap();
        let user: DbValue = record! { "id" => "u", "name" => "Ada" }.into();
        assert_eq!(session.unwrap()["user"], user);
        let user = adapter.find_one(by_id("user", "session")).await.unwrap();
        let sessions = vec![DbValue::from(record! { "id" => "1", "userId" => "u" })];
        assert_eq!(user.unwrap()["session"], sessions.into());
    }

    #[tokio::test]
    async fn adds_the_joined_field_to_the_selection() {
        let adapter = factory(rows(), config(), BetterAuthOptions::default());
        let session = adapter
            .find_one(FindOneArgs {
                select: Some(vec!["token".into()]),
                ..by_id("session", "user")
            })
            .await
            .unwrap()
            .unwrap();
        let fields: Vec<_> = session.keys().map(String::as_str).collect();
        assert_eq!(fields, ["token", "userId", "user"]);
    }

    #[tokio::test]
    async fn uses_joined_rows_of_the_adapter() {
        let mut options = BetterAuthOptions::default();
        options.advanced.database.joins = Some(true);
        let mock = Mock {
            find_one: Some(Box::new(|args| {
                assert_eq!(args.target.model, "session", "no further query");
                let join = args.join.as_ref().and_then(Join::resolved).unwrap();
                let join = &join["user"];
                assert_eq!(
                    (join.on.from.as_str(), join.on.to.as_str()),
                    ("userId", "id")
                );
                assert_eq!(join.relation, JoinRelation::OneToOne);
                Ok(Some(record! {
                    "id" => "1",
                    "userId" => "u",
                    "user" => record! { "id" => 7, "emailVerified" => 1 },
                }))
            })),
            ..Default::default()
        };
        let config = AdapterFactoryConfig {
            supports_booleans: false,
            ..config()
        };
        let row = factory(mock, config, options)
            .find_one(by_id("session", "user"))
            .await
            .unwrap();
        let user: DbValue = record! { "emailVerified" => true, "id" => "7" }.into();
        assert_eq!(row.unwrap()["user"], user);
    }

    #[tokio::test]
    async fn returns_null_or_an_empty_list_without_a_value_to_join_on() {
        let mock = Mock {
            find_one: Some(Box::new(|_| Ok(Some(DbRecord::new())))),
            ..Default::default()
        };
        let adapter = factory(mock, config(), BetterAuthOptions::default());
        let session = adapter.find_one(by_id("session", "user")).await.unwrap();
        assert_eq!(session.unwrap()["user"], DbValue::Null);
        let user = adapter.find_one(by_id("user", "session")).await.unwrap();
        assert_eq!(user.unwrap()["session"], Vec::<DbValue>::new().into());
    }

    #[tokio::test]
    async fn requires_exactly_one_foreign_key() {
        let adapter = factory(Mock::default(), config(), BetterAuthOptions::default());
        let error = adapter
            .find_one(by_id("session", "account"))
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("No foreign key found for model account and base model session")
        );

        let to_user = || DBFieldAttribute::string().references("user", "id", Default::default());
        let table = PluginTableSchema::new([("fromId", to_user()), ("toId", to_user())]);
        let options = BetterAuthOptions {
            plugins: vec![schema_plugin("transfers", [("transfer", table)])],
            ..Default::default()
        };
        let error = factory(Mock::default(), config(), options)
            .find_one(by_id("user", "transfer"))
            .await
            .unwrap_err();
        assert!(error.to_string().starts_with("Multiple foreign keys found"));
    }
}

/// Adapters that resolve joins themselves.
mod raw_joins {
    use super::*;

    fn raw_config() -> AdapterFactoryConfig {
        AdapterFactoryConfig {
            disable_transform_join: true,
            supports_booleans: false,
            ..config()
        }
    }

    /// Joins a model of the schema, one that is not part of it, one the row
    /// does not include, and one that is turned off.
    fn join() -> Join {
        Join::Models(
            [
                ("user".to_owned(), JoinSelection::Enabled(true)),
                ("auditLog".to_owned(), JoinSelection::Limit(3)),
                ("missing".to_owned(), JoinSelection::Enabled(true)),
                ("account".to_owned(), JoinSelection::Enabled(false)),
            ]
            .into_iter()
            .collect(),
        )
    }

    fn stored() -> DbRecord {
        record! {
            "id" => 1,
            "userId" => 7,
            "user" => record! { "id" => 7, "emailVerified" => 1 },
            "auditLog" => vec![DbValue::from(record! { "id" => 9, "event" => "login" })],
            "account" => record! { "id" => 3 },
        }
    }

    fn assert_joined(row: &DbRecord) {
        assert_eq!(row["id"], "1".into());
        let user: DbValue = record! { "emailVerified" => true, "id" => "7" }.into();
        assert_eq!(row["user"], user, "models of the schema are converted");
        assert_eq!(row["auditLog"], stored()["auditLog"], "others are not");
        assert!(!row.contains_key("missing"));
        assert!(!row.contains_key("account"));
    }

    #[tokio::test]
    async fn find_one_receives_unresolved_joins_absent_from_the_schema() {
        let (calls, find_one) = record_calls(Some(stored()));
        let mock = Mock {
            find_one,
            ..Default::default()
        };
        let row = factory(mock, raw_config(), BetterAuthOptions::default())
            .find_one(FindOneArgs {
                join: Some(join()),
                ..FindOneArgs::new("session", [Where::eq("id", "1")])
            })
            .await
            .unwrap()
            .unwrap();
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1, "no further query");
        assert_eq!(calls[0].join, Some(join()));
        assert_joined(&row);
    }

    #[tokio::test]
    async fn find_many_receives_unresolved_joins_absent_from_the_schema() {
        let (calls, find_many) = record_calls(vec![stored(), stored()]);
        let mock = Mock {
            find_many,
            ..Default::default()
        };
        let rows = factory(mock, raw_config(), BetterAuthOptions::default())
            .find_many(FindManyArgs {
                join: Some(join()),
                ..FindManyArgs::new("session", [])
            })
            .await
            .unwrap();
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1, "no further query");
        assert_eq!(calls[0].join, Some(join()));
        assert_eq!(rows.len(), 2);
        rows.iter().for_each(assert_joined);
    }

    #[tokio::test]
    async fn leaves_the_selection_as_the_caller_wrote_it() {
        let (calls, find_one) = record_calls(None);
        let mock = Mock {
            find_one,
            ..Default::default()
        };
        let select = Some(vec!["token".to_owned()]);
        factory(mock, raw_config(), BetterAuthOptions::default())
            .find_one(FindOneArgs {
                select: select.clone(),
                join: Some(join()),
                ..FindOneArgs::new("session", [Where::eq("id", "1")])
            })
            .await
            .unwrap();
        assert_eq!(calls.lock().unwrap()[0].select, select);
    }

    #[tokio::test]
    async fn accepts_resolved_joins_absent_from_the_schema() {
        let resolved = |relation| JoinModelConfig {
            model_key: None,
            on: JoinOn {
                from: "id".into(),
                to: "sessionId".into(),
            },
            limit: None,
            relation,
        };
        let join = Join::Resolved(
            [
                ("auditLog".to_owned(), resolved(JoinRelation::OneToMany)),
                ("device".to_owned(), resolved(JoinRelation::OneToOne)),
                ("alert".to_owned(), resolved(JoinRelation::OneToMany)),
            ]
            .into_iter()
            .collect(),
        );
        let (calls, find_one) = record_calls(Some(stored()));
        let mock = Mock {
            find_one,
            ..Default::default()
        };
        let row = factory(mock, raw_config(), BetterAuthOptions::default())
            .find_one(FindOneArgs {
                join: Some(join.clone()),
                ..FindOneArgs::new("session", [Where::eq("id", "1")])
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(calls.lock().unwrap()[0].join, Some(join));
        assert_eq!(row["auditLog"], stored()["auditLog"]);
        assert_eq!(row["device"], DbValue::Null);
        assert_eq!(row["alert"], Vec::<DbValue>::new().into());
    }

    #[tokio::test]
    async fn still_rejects_unknown_joins_by_default() {
        let error = factory(Mock::default(), config(), BetterAuthOptions::default())
            .find_one(FindOneArgs {
                join: Some(join()),
                ..FindOneArgs::new("session", [Where::eq("id", "1")])
            })
            .await
            .unwrap_err();
        assert!(error.to_string().contains("auditLog"), "{error}");
    }
}

/// Databases whose ids are neither strings nor numbers.
mod structured_ids {
    use super::*;

    fn object_id(hex: &str) -> DbValue {
        record! { "$oid" => hex }.into()
    }

    async fn find_session(config: AdapterFactoryConfig, row: DbRecord) -> DbRecord {
        let (_, find_one) = record_calls(Some(row));
        let mock = Mock {
            find_one,
            ..Default::default()
        };
        let to_users = DBFieldAttribute::new(DBFieldType::StringArray).references(
            "user",
            "id",
            Default::default(),
        );
        let options = BetterAuthOptions {
            session: crate::types::SessionOptions {
                model: ModelOptions {
                    additional_fields: [("viewers".to_owned(), to_users)].into_iter().collect(),
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        factory(mock, config, options)
            .find_one(FindOneArgs::new("session", [Where::eq("token", "t")]))
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn primary_keys_become_strings() {
        let row = find_session(config(), record! { "id" => object_id("a") }).await;
        assert_eq!(row["id"], r#"{"$oid":"a"}"#.into());
        let bytes = vec![DbValue::from(1), 2.into()];
        let row = find_session(config(), record! { "id" => bytes }).await;
        assert_eq!(row["id"], "[1,2]".into());
    }

    #[tokio::test]
    async fn foreign_keys_become_strings() {
        let row = record! {
            "id" => "1",
            "userId" => object_id("u"),
            "viewers" => vec![object_id("v"), 7.into(), "w".into()],
        };
        let row = find_session(config(), row).await;
        assert_eq!(row["userId"], r#"{"$oid":"u"}"#.into());
        let viewers: Vec<DbValue> = vec![r#"{"$oid":"v"}"#.into(), "7".into(), "w".into()];
        assert_eq!(row["viewers"], viewers.into());
    }

    #[tokio::test]
    async fn the_adapter_converts_its_own_ids() {
        let config = AdapterFactoryConfig {
            custom_transform_output: Some(Callback(Arc::new(|args| match args.data {
                Some(DbValue::Object(id)) if id.contains_key("$oid") => id.get("$oid").cloned(),
                data => data,
            }))),
            ..config()
        };
        let row = record! { "id" => object_id("a"), "userId" => object_id("u") };
        let row = find_session(config, row).await;
        assert_eq!(row["id"], "a".into());
        assert_eq!(row["userId"], "u".into());
    }
}

mod transactions {
    use super::*;

    #[tokio::test]
    async fn runs_directly_on_the_same_adapter_without_an_implementation() {
        let adapter: Arc<dyn DbAdapter> =
            factory(Mock::default(), config(), BetterAuthOptions::default());
        let expected = adapter.clone();
        adapter
            .transaction(Box::new(move |trx| {
                assert!(Arc::ptr_eq(&trx, &expected));
                Box::pin(async { Ok(()) })
            }))
            .await
            .unwrap();
        assert!(
            adapter
                .options()
                .unwrap()
                .adapter_config
                .transaction
                .is_none()
        );
    }

    #[tokio::test]
    async fn uses_the_provided_implementation() {
        let calls = Arc::new(Mutex::new(0));
        let counted = calls.clone();
        let config = AdapterFactoryConfig {
            transaction: Some(Callback(Arc::new(move |mut callback| {
                *counted.lock().unwrap() += 1;
                Box::pin(async move { callback(Arc::new(crate::test_utils::NullAdapter)).await })
            }))),
            ..config()
        };
        let adapter = factory(Mock::default(), config, BetterAuthOptions::default());
        adapter
            .transaction(Box::new(|trx| {
                assert_eq!(trx.id(), "null");
                Box::pin(async { Ok(()) })
            }))
            .await
            .unwrap();
        assert_eq!(*calls.lock().unwrap(), 1);
    }
}

#[tokio::test]
async fn records_debug_logs_for_adapter_tests() {
    let console = Capture::start();
    let config = AdapterFactoryConfig {
        debug_logs: DebugLogs::AdapterTests,
        ..config()
    };
    let adapter = factory(Mock::default(), config, BetterAuthOptions::default());
    adapter.count(WhereArgs::new("user", [])).await.unwrap();
    assert!(console.lines().is_empty());
    let logs = adapter.adapter_test_debug_logs().unwrap();
    logs.print_debug_logs();
    let lines = console.lines();
    let text: String = lines.into_iter().map(|(_, line)| line).collect();
    assert!(text.contains("count"), "{text}");
}

#[test]
fn creates_adapters_through_the_database_option() {
    let create = create_adapter_factory(config(), |helpers| {
        assert_eq!(helpers.get_model_name("user").unwrap(), "user");
        Arc::new(Mock::default())
    });
    assert_eq!(create(Arc::default()).unwrap().id(), "test-adapter");
}
