use crate::common::*;
use SqlDialect::*;
use better_auth_adapters::{migrations::*, *};
use better_auth_core::{
    db::adapter::*, db::schema_check::runtime_schema_check_for, db::schema_diff::*, db::*, record,
    types::*,
};
use std::sync::Arc;

async fn migrated(o: &BetterAuthOptions) -> SqliteAdapter {
    let s = SqliteAdapter::in_memory().unwrap();
    s.migrate(o).await.unwrap();
    s
}
async fn populated() -> SqliteAdapter {
    let s = migrated(&config()).await;
    seed(&*s.adapter(config()).unwrap(), "x", 1).await;
    s
}
fn extra(f: DBFieldAttribute) -> BetterAuthOptions {
    let mut o = config();
    o.plugins
        .push(Arc::new(Schema(BetterAuthPluginDBSchema::from([(
            "widget".into(),
            PluginTableSchema::new([("plan", f)]),
        )]))));
    o
}
#[tokio::test]
async fn fresh_schema_roundtrip() {
    let o = config();
    let s = migrated(&o).await;
    s.check_schema(&o, false).await.unwrap();
    let again = sqlite_migrations(&s, &o).await.unwrap();
    assert_eq!(again.compile_migrations(), "");
    assert!(again.warnings.is_empty());
}
#[tokio::test]
async fn adds_static_and_nullable_unique() {
    let s = populated().await;
    let mut o = extra(
        DBFieldAttribute::string()
            .default_value("O'Reilly")
            .required(true),
    );
    o.plugins
        .push(Arc::new(Schema(BetterAuthPluginDBSchema::from([(
            "widget".into(),
            PluginTableSchema::new([(
                "code",
                DBFieldAttribute::string()
                    .unique()
                    .required(false)
                    .default_value("same"),
            )]),
        )]))));
    s.migrate(&o).await.unwrap();
    let r = row(&*s.adapter(o).unwrap(), "x").await;
    assert_eq!(r["plan"], "O'Reilly".into());
    assert!(r["code"].is_null());
}
#[tokio::test]
async fn add_required_unique_single_row() {
    let s = populated().await;
    let o = extra(
        DBFieldAttribute::number()
            .required(true)
            .default_value(8)
            .unique(),
    );
    s.migrate(&o).await.unwrap();
    assert_eq!(row(&*s.adapter(o).unwrap(), "x").await["plan"], 8.into());
}
#[tokio::test]
async fn migration_rolls_back_failed_unique_backfill() {
    let s = populated().await;
    seed(&*s.adapter(config()).unwrap(), "y", 2).await;
    assert!(
        s.migrate(&extra(DBFieldAttribute::number().default_value(8).unique()))
            .await
            .is_err()
    );
    assert!(
        !s.with_connection(inspect)
            .await
            .unwrap()
            .types
            .contains_key(&("widget".into(), "plan".into()))
    );
}
fn indexed(name: &str, unique: bool) -> BetterAuthOptions {
    let mut o = config();
    let mut t = PluginTableSchema::new([
        ("first", DBFieldAttribute::string().field_name("given")),
        ("last", DBFieldAttribute::string().field_name("family")),
    ]);
    t.model_name = Some("people".into());
    let mut i = DBTableIndex::new(["first", "last"]).name(name);
    i.unique = Some(unique);
    t.indexes = Some(vec![i]);
    o.plugins
        .push(Arc::new(Schema(BetterAuthPluginDBSchema::from([(
            "person".into(),
            t,
        )]))));
    o
}
#[tokio::test]
async fn compound_unique_physical_names() {
    let o = indexed("names", true);
    let s = migrated(&o).await;
    let db = s.adapter(o).unwrap();
    let args = CreateArgs::new("person", record! {"first"=>"a","last"=>"b"});
    db.create(args.clone()).await.unwrap();
    assert!(is_unique_violation(&db.create(args).await.unwrap_err()));
    let idx = s
        .with_connection(inspect)
        .await
        .unwrap()
        .indexes
        .into_iter()
        .find(|i| i.name == "names")
        .unwrap();
    assert_eq!(idx.table, "people");
    assert_eq!(idx.columns, ["given", "family"])
}
#[test]
fn reserved_field_index_is_configuration_error() {
    let mut o = config();
    let mut t = PluginTableSchema::new([("code", DBFieldAttribute::string().index())]);
    t.indexes = Some(vec![DBTableIndex::new(["code"])]);
    o.plugins
        .push(Arc::new(Schema(BetterAuthPluginDBSchema::from([(
            "test".into(),
            t,
        )]))));
    let e = get_migrations(&o, Sqlite, &[]).unwrap_err();
    assert!(e.inner().downcast_ref::<UnsafeMigrationError>().is_none())
}
#[tokio::test]
async fn index_case_insensitive() {
    let s = migrated(&indexed("NAMES", true)).await;
    assert_eq!(
        sqlite_migrations(&s, &indexed("names", true))
            .await
            .unwrap()
            .compile_migrations(),
        ""
    )
}
#[tokio::test]
async fn index_conflicting_semantics() {
    let s = migrated(&indexed("names", false)).await;
    assert!(
        sqlite_migrations(&s, &indexed("names", true))
            .await
            .is_err()
    )
}
#[tokio::test]
async fn case_insensitive_index_other_owner() {
    let s = migrated(&config()).await;
    s.execute_batch("CREATE INDEX NAMES ON widget(name)")
        .await
        .unwrap();
    assert!(
        sqlite_migrations(&s, &indexed("names", true))
            .await
            .is_err()
    )
}
#[tokio::test]
async fn partial_index_does_not_guarantee_uniqueness() {
    let s = migrated(&indexed("names", true)).await;
    s.execute_batch(
        "DROP INDEX names; CREATE UNIQUE INDEX names ON people(given,family) WHERE given='a'",
    )
    .await
    .unwrap();
    assert!(
        sqlite_migrations(&s, &indexed("names", true))
            .await
            .is_err()
    )
}
#[tokio::test]
async fn refuses_required_on_populated_table() {
    let s = populated().await;
    let o = extra(
        DBFieldAttribute::string()
            .required(true)
            .field_name("issuer"),
    );
    let p = sqlite_migrations(&s, &o).await.unwrap();
    assert_eq!(p.unsafe_changes.len(), 1);
    assert!(p.unsafe_changes[0].contains("issuer"));
    assert!(
        p.compile_migrations()
            .contains("ADD COLUMN \"issuer\" text NOT NULL")
    );
    assert!(
        p.run_migrations(&s)
            .await
            .unwrap_err()
            .inner()
            .is::<UnsafeMigrationError>()
    );
    assert!(
        !s.with_connection(inspect)
            .await
            .unwrap()
            .types
            .contains_key(&("widget".into(), "issuer".into()))
    );
}
#[tokio::test]
async fn account_required_guard() {
    let mut o = config();
    let s = migrated(&o).await;
    let db = InternalAdapterImpl::new(s.adapter(o.clone()).unwrap(), o.clone());
    user(&db).await;
    db.create_account(record! {"providerId"=>"p","accountId"=>"a","userId"=>"ada"})
        .await
        .unwrap();
    o.account
        .model
        .additional_fields
        .insert("plan".into(), DBFieldAttribute::string().required(true));
    assert!(
        s.migrate(&o)
            .await
            .unwrap_err()
            .to_string()
            .contains("account")
    )
}
#[tokio::test]
async fn empty_table_allows_required() {
    let s = migrated(&config()).await;
    s.migrate(&extra(DBFieldAttribute::string().required(true)))
        .await
        .unwrap()
}
#[tokio::test]
async fn non_text_guard_message() {
    let s = populated().await;
    let p = sqlite_migrations(&s, &extra(DBFieldAttribute::number()))
        .await
        .unwrap();
    assert!(!p.unsafe_changes[0].contains("empty string"));
    assert!(p.unsafe_changes[0].contains("implicit default"))
}
#[tokio::test]
async fn warn_nullable_and_type_drift() {
    let s = populated().await;
    s.execute_batch("ALTER TABLE widget ADD COLUMN seat TEXT")
        .await
        .unwrap();
    let p = sqlite_migrations(
        &s,
        &extra(DBFieldAttribute::number().field_name("seat").required(true)),
    )
    .await
    .unwrap();
    assert_eq!(p.warnings.len(), 2);
    assert!(p.warnings.iter().all(|msg| msg.contains("widget.seat")));
    p.run_migrations(&s).await.unwrap();
}
#[tokio::test]
async fn required_live_not_null() {
    let s = migrated(&extra(DBFieldAttribute::number())).await;
    assert!(
        sqlite_migrations(&s, &extra(DBFieldAttribute::number()))
            .await
            .unwrap()
            .warnings
            .is_empty()
    )
}
#[tokio::test]
async fn unexpected_required_column() {
    let s = migrated(&config()).await;
    s.execute_batch("ALTER TABLE account ADD COLUMN issuer TEXT NOT NULL")
        .await
        .unwrap();
    let p = sqlite_migrations(&s, &config()).await.unwrap();
    assert_eq!(p.schema_problems.len(), 1);
    assert!(p.to_be_added.is_empty());
    let err = s.check_schema(&config(), false).await.unwrap_err();
    assert!(err.to_string().contains("issuer"));
    let db = InternalAdapterImpl::new(s.adapter(config()).unwrap(), config());
    user(&db).await;
    assert!(
        db.link_account(record! {"providerId"=>"test","accountId"=>"1","userId"=>"ada"})
            .await
            .unwrap_err()
            .to_string()
            .contains("NOT NULL")
    );
}
#[tokio::test]
async fn existing_nullable_issuer_compatible() {
    let s = migrated(&config()).await;
    s.execute_batch("ALTER TABLE account ADD COLUMN issuer TEXT")
        .await
        .unwrap();
    let db = InternalAdapterImpl::new(s.adapter(config()).unwrap(), config());
    user(&db).await;
    let a = db
        .link_account(record! {"providerId"=>"test","accountId"=>"1","userId"=>"ada"})
        .await
        .unwrap();
    s.execute_batch("UPDATE account SET issuer='legacy'")
        .await
        .unwrap();
    assert_eq!(
        db.find_account_by_key(&a.key())
            .await
            .unwrap()
            .unwrap()
            .user_id,
        "ada"
    );
    assert!(
        sqlite_migrations(&s, &config())
            .await
            .unwrap()
            .schema_problems
            .is_empty()
    )
}
#[tokio::test]
async fn disabled_validation() {
    let s = SqliteAdapter::in_memory().unwrap();
    let mut o = config();
    o.advanced.database.validate_schema = Some(false);
    s.check_schema(&o, false).await.unwrap();
    let db: Arc<dyn DbAdapter> = s.adapter(o).unwrap();
    assert!(runtime_schema_check_for(&db).is_none())
}
#[tokio::test]
async fn recheck_after_migration() {
    let s = SqliteAdapter::in_memory().unwrap();
    let a: Arc<dyn DbAdapter> = s.adapter(config()).unwrap();
    let check = runtime_schema_check_for(&a).unwrap();
    for _ in 0..2 {
        assert!(check.check().unwrap().await.is_err())
    }
    s.migrate(&config()).await.unwrap();
    check.check().unwrap().await.unwrap();
    assert!(check.check().is_none())
}
#[tokio::test]
async fn plural_names() {
    let s = migrated(&config()).await;
    for t in ["user", "session", "account", "verification", "widget"] {
        s.execute_batch(&format!("ALTER TABLE \"{t}\" RENAME TO \"{t}s\""))
            .await
            .unwrap()
    }
    s.check_schema(&config(), true).await.unwrap()
}
#[tokio::test]
async fn configured_extra_column() {
    let o = extra(DBFieldAttribute::string().required(true));
    let s = migrated(&o).await;
    assert!(
        sqlite_migrations(&s, &o)
            .await
            .unwrap()
            .schema_problems
            .is_empty()
    )
}
#[tokio::test]
async fn adding_index_to_existing_column() {
    let s = populated().await;
    let mut o = config();
    let t = PluginTableSchema {
        indexes: Some(vec![DBTableIndex::new(["count", "remaining"])]),
        ..Default::default()
    };
    o.plugins
        .push(Arc::new(Schema(BetterAuthPluginDBSchema::from([(
            "widget".into(),
            t,
        )]))));
    let plan = sqlite_migrations(&s, &o).await.unwrap();
    assert_eq!(plan.to_be_added.len(), 1);
    assert!(plan.compile_migrations().starts_with("CREATE INDEX"));
    plan.run_migrations(&s).await.unwrap();
    assert!(
        sqlite_migrations(&s, &o)
            .await
            .unwrap()
            .to_be_added
            .is_empty()
    );
}
#[tokio::test]
async fn new_indexed_column_existing_table() {
    let s = populated().await;
    let o = extra(DBFieldAttribute::string().required(false).index());
    let p = sqlite_migrations(&s, &o).await.unwrap();
    let sql = p.compile_migrations();
    assert!(sql.contains("CREATE INDEX"));
    assert!(sql.contains("ADD COLUMN"));
    p.run_migrations(&s).await.unwrap();
    assert!(
        sqlite_migrations(&s, &o)
            .await
            .unwrap()
            .to_be_added
            .is_empty()
    )
}
#[tokio::test]
async fn new_table_with_indexes() {
    let s = populated().await;
    let o = indexed("person_idx", false);
    s.migrate(&o).await.unwrap();
    assert!(
        sqlite_migrations(&s, &o)
            .await
            .unwrap()
            .to_be_created
            .is_empty()
    )
}
#[tokio::test]
async fn unique_index_no_duplicate() {
    let s = migrated(&extra(DBFieldAttribute::string().unique().index())).await;
    assert_eq!(
        s.with_connection(inspect)
            .await
            .unwrap()
            .indexes
            .iter()
            .filter(|i| i.columns == ["plan"])
            .count(),
        1
    )
}
#[tokio::test]
async fn bigint_arrays_rate_limit_roundtrip() {
    let mut o = extra(DBFieldAttribute::number().bigint());
    o.rate_limit.storage = Some(RateLimitStorageKind::Database);
    o.user.model.additional_fields.insert(
        "tags".into(),
        DBFieldAttribute::new(DBFieldType::StringArray),
    );
    let s = migrated(&o).await;
    let p = sqlite_migrations(&s, &o).await.unwrap();
    assert!(p.warnings.is_empty());
    assert_eq!(p.compile_migrations(), "");
}
#[test]
fn pg_uuid() {
    let mut o = config();
    o.advanced.database.generate_id = Some(GenerateId::Uuid);
    let sql = get_migrations(&o, Postgres, &[])
        .unwrap()
        .compile_migrations();
    assert!(sql.contains("\"id\" uuid DEFAULT pg_catalog.gen_random_uuid()"));
    assert!(sql.contains("\"userId\" uuid"))
}
#[test]
fn pg_identity() {
    let mut o = config();
    o.advanced.database.generate_id = Some(GenerateId::Serial);
    let sql = get_migrations(&o, Postgres, &[])
        .unwrap()
        .compile_migrations();
    assert!(sql.contains("GENERATED BY DEFAULT AS IDENTITY"));
    assert!(!sql.contains("SERIAL"))
}
fn existing(schema: &str) -> IntrospectedTable {
    IntrospectedTable {
        name: "widget".into(),
        schema: Some(schema.into()),
        columns: vec![IntrospectedColumn {
            name: "id".into(),
            ..Default::default()
        }],
    }
}
#[test]
fn schema_qualified_statements() {
    let c = Catalog {
        schema: Some("tenant".into()),
        tables: vec![existing("public"), existing("tenant")],
        ..Default::default()
    };
    let sql = plan(&extra(DBFieldAttribute::string().index()), Postgres, &c)
        .unwrap()
        .compile_migrations();
    assert!(sql.starts_with("CREATE SCHEMA IF NOT EXISTS \"tenant\""));
    assert!(sql.contains("ALTER TABLE \"tenant\".\"widget\""));
    assert!(sql.contains("ON \"tenant\".\"widget\""));
    assert!(sql.contains("REFERENCES \"tenant\".\"user\""));
    assert!(!sql.contains("public"))
}
#[test]
fn ignores_other_schemas() {
    let p = get_migrations(&config(), Postgres, &[existing("other")]).unwrap();
    assert_eq!(p.to_be_created.len(), 5);
    assert!(!p.compile_migrations().contains("CREATE SCHEMA"))
}
#[test]
fn custom_schema_ignores_public() {
    let c = Catalog {
        schema: Some("tenant".into()),
        tables: vec![existing("public")],
        ..Default::default()
    };
    assert_eq!(
        plan(&config(), Postgres, &c).unwrap().to_be_created.len(),
        5
    )
}
#[test]
fn renamed_reference_collision() {
    let mut o = config();
    o.user.model.model_name = Some("account".into());
    o.account.model.model_name = Some("identity".into());
    let sql = get_migrations(&o, Postgres, &[])
        .unwrap()
        .compile_migrations();
    assert_eq!(sql.matches("REFERENCES \"account\"").count(), 2)
}
#[test]
fn reference_on_existing_table() {
    let o = extra(DBFieldAttribute::string().references("user", "id", OnDelete::Cascade));
    let sql = get_migrations(&o, Postgres, &[existing("public")])
        .unwrap()
        .compile_migrations();
    assert!(sql.contains("ADD COLUMN \"plan\" text NOT NULL REFERENCES \"user\""))
}
#[test]
fn external_reference() {
    let o = extra(DBFieldAttribute::string().references("outside", "key", OnDelete::Restrict));
    assert!(
        get_migrations(&o, Sqlite, &[])
            .unwrap()
            .compile_migrations()
            .contains("REFERENCES \"outside\" (\"key\") ON DELETE restrict")
    )
}
#[test]
fn pg_populated_refusal() {
    assert_eq!(
        get_migrations(
            &extra(DBFieldAttribute::string()),
            Postgres,
            &[existing("public")]
        )
        .unwrap()
        .unsafe_changes
        .len(),
        1
    )
}
#[test]
fn mysql_populated_refusal() {
    assert_eq!(
        get_migrations(
            &extra(DBFieldAttribute::string()),
            Mysql,
            &[existing("public")]
        )
        .unwrap()
        .unsafe_changes
        .len(),
        1
    )
}
#[test]
fn mysql_serial_and_json() {
    let mut o = extra(DBFieldAttribute::json());
    o.advanced.database.generate_id = Some(GenerateId::Serial);
    let sql = get_migrations(&o, Mysql, &[]).unwrap().compile_migrations();
    assert!(sql.contains("AUTO_INCREMENT"));
    assert!(sql.contains("\u{60}plan\u{60} json"));
    assert!(sql.contains("timestamp(3)"))
}
#[test]
fn postgres_text_string_type() {
    assert!(match_type("text", &DBFieldType::String, Postgres));
}
#[test]
fn postgres_uuid_string_type() {
    assert!(match_type("uuid", &DBFieldType::String, Postgres));
}
#[test]
fn postgres_varchar_string_type() {
    assert!(match_type("varchar", &DBFieldType::String, Postgres));
}
#[test]
fn postgres_int4_number_type() {
    assert!(match_type("int4", &DBFieldType::Number, Postgres));
}
#[test]
fn postgres_bool_boolean_type() {
    assert!(match_type("bool", &DBFieldType::Boolean, Postgres));
}
#[test]
fn postgres_timestamptz_date_type() {
    assert!(match_type("timestamptz", &DBFieldType::Date, Postgres));
}
#[test]
fn postgres_jsonb_json_type() {
    assert!(match_type("jsonb", &DBFieldType::Json, Postgres));
}
#[test]
fn postgres_jsonb_stringarray_type() {
    assert!(match_type("jsonb", &DBFieldType::StringArray, Postgres));
}
#[test]
fn postgres_text_enum_type() {
    assert!(match_type("text", &DBFieldType::Enum(vec![]), Postgres));
}
#[test]
fn postgres_text_number_type() {
    assert!(!match_type("text", &DBFieldType::Number, Postgres));
}
#[test]
fn postgres_int4_boolean_type() {
    assert!(!match_type("int4", &DBFieldType::Boolean, Postgres));
}
#[test]
fn postgres_array_text_stringarray_type() {
    assert!(!match_type("_text", &DBFieldType::StringArray, Postgres));
}
#[test]
fn mysql_text_string_type() {
    assert!(match_type("text", &DBFieldType::String, Mysql));
}
#[test]
fn mysql_varchar_string_type() {
    assert!(match_type("varchar", &DBFieldType::String, Mysql));
}
#[test]
fn mysql_int_number_type() {
    assert!(match_type("int", &DBFieldType::Number, Mysql));
}
#[test]
fn mysql_bigint_number_type() {
    assert!(match_type("bigint", &DBFieldType::Number, Mysql));
}
#[test]
fn mysql_tinyint_boolean_type() {
    assert!(match_type("tinyint", &DBFieldType::Boolean, Mysql));
}
#[test]
fn mysql_timestamp_date_type() {
    assert!(match_type("timestamp", &DBFieldType::Date, Mysql));
}
#[test]
fn mysql_json_json_type() {
    assert!(match_type("json", &DBFieldType::Json, Mysql));
}
#[test]
fn mysql_json_stringarray_type() {
    assert!(match_type("json", &DBFieldType::StringArray, Mysql));
}
#[test]
fn mysql_text_enum_type() {
    assert!(match_type("text", &DBFieldType::Enum(vec![]), Mysql));
}
#[test]
fn mysql_varchar_number_type() {
    assert!(!match_type("varchar", &DBFieldType::Number, Mysql));
}
#[test]
fn mysql_text_json_type() {
    assert!(!match_type("text", &DBFieldType::Json, Mysql));
}
#[test]
fn sqlite_text_string_type() {
    assert!(match_type("TEXT", &DBFieldType::String, Sqlite));
}
#[test]
fn sqlite_integer_number_type() {
    assert!(match_type("INTEGER", &DBFieldType::Number, Sqlite));
}
#[test]
fn sqlite_bigint_number_type() {
    assert!(match_type("bigint", &DBFieldType::Number, Sqlite));
}
#[test]
fn sqlite_integer_boolean_type() {
    assert!(match_type("INTEGER", &DBFieldType::Boolean, Sqlite));
}
#[test]
fn sqlite_date_date_type() {
    assert!(match_type("date", &DBFieldType::Date, Sqlite));
}
#[test]
fn sqlite_text_json_type() {
    assert!(match_type("TEXT", &DBFieldType::Json, Sqlite));
}
#[test]
fn sqlite_text_stringarray_type() {
    assert!(match_type("TEXT", &DBFieldType::StringArray, Sqlite));
}
#[test]
fn sqlite_text_enum_type() {
    assert!(match_type("TEXT", &DBFieldType::Enum(vec![]), Sqlite));
}
#[test]
fn sqlite_text_number_type() {
    assert!(!match_type("TEXT", &DBFieldType::Number, Sqlite));
}
#[test]
fn sqlite_json_stringarray_type() {
    assert!(!match_type("JSON", &DBFieldType::StringArray, Sqlite));
}
#[test]
fn mssql_varchar_string_type() {
    assert!(match_mssql_type("varchar", &DBFieldType::String));
}
#[test]
fn mssql_int_number_type() {
    assert!(match_mssql_type("int", &DBFieldType::Number));
}
#[test]
fn mssql_bigint_number_type() {
    assert!(match_mssql_type("bigint", &DBFieldType::Number));
}
#[test]
fn mssql_smallint_boolean_type() {
    assert!(match_mssql_type("smallint", &DBFieldType::Boolean));
}
#[test]
fn mssql_datetime2_date_type() {
    assert!(match_mssql_type("datetime2", &DBFieldType::Date));
}
#[test]
fn mssql_varchar_json_type() {
    assert!(match_mssql_type("varchar", &DBFieldType::Json));
}
#[test]
fn mssql_json_json_type() {
    assert!(match_mssql_type("json", &DBFieldType::Json));
}
#[test]
fn mssql_varchar_number_type() {
    assert!(!match_mssql_type("varchar", &DBFieldType::Number));
}
#[test]
fn mssql_int_boolean_type() {
    assert!(!match_mssql_type("int", &DBFieldType::Boolean));
}

#[tokio::test]
async fn introspection_retains_metadata_for_core_and_planner() {
    let o = config();
    let db = migrated(&o).await;
    let tables = get_sqlite_introspected_tables(&db).await.unwrap();
    assert!(diff_schema(&get_expected_schema(&o, false).unwrap(), &tables).is_empty());
    assert!(
        get_migrations(&o, Sqlite, &tables)
            .unwrap()
            .compile_migrations()
            .is_empty()
    );
    let next = extra(DBFieldAttribute::number().required(true));
    assert!(
        get_migrations(&next, Sqlite, &tables)
            .unwrap()
            .unsafe_changes
            .is_empty()
    )
}
#[tokio::test]
async fn no_issuer_needed_to_link() {
    let o = config();
    let s = migrated(&o).await;
    let db = InternalAdapterImpl::new(s.adapter(o.clone()).unwrap(), o.clone());
    user(&db).await;
    let a = db
        .link_account(record! {"providerId"=>"p","userId"=>"ada","accountId"=>"key"})
        .await
        .unwrap();
    assert!(db.find_account_by_key(&a.key()).await.unwrap().is_some());
    assert!(
        sqlite_migrations(&s, &o)
            .await
            .unwrap()
            .compile_migrations()
            .is_empty()
    )
}
#[tokio::test]
async fn disabled_validation_propagates_raw_constraint() {
    let mut o = config();
    o.advanced.database.validate_schema = Some(false);
    let s = migrated(&o).await;
    s.execute_batch("ALTER TABLE account ADD COLUMN issuer TEXT NOT NULL")
        .await
        .unwrap();
    let a = s.adapter(o.clone()).unwrap();
    let db = InternalAdapterImpl::new(a, o);
    user(&db).await;
    let err = db
        .link_account(record! {"providerId"=>"p","userId"=>"ada","accountId"=>"key"})
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("NOT NULL constraint failed: account.issuer")
    )
}
#[tokio::test]
async fn check_runs_before_transaction_and_is_reused() {
    let mut o = config();
    o.user
        .model
        .fields
        .insert("name".into(), "full_name".into());
    let s = migrated(&o).await;
    let a: Arc<dyn DbAdapter> = s.adapter(o).unwrap();
    let check = runtime_schema_check_for(&a).unwrap();
    better_auth_core::context::run_with_transaction(&a, || async {
        assert!(check.check().is_none());
        Ok(())
    })
    .await
    .unwrap()
}
#[tokio::test]
async fn first_use_reports_schema_drift() {
    let s = migrated(&config()).await;
    let a: Arc<dyn DbAdapter> = s.adapter(config()).unwrap();
    s.execute_batch("ALTER TABLE account ADD COLUMN issuer TEXT NOT NULL")
        .await
        .unwrap();
    for _ in 0..2 {
        let e = better_auth_core::context::run_with_transaction(&a, || async { Ok(()) })
            .await
            .unwrap_err();
        assert!(e.to_string().contains("issuer"));
    }
}
#[test]
fn shared_table_preserves_reference_key() {
    let mut o = config();
    let mut first = PluginTableSchema::new([("name", DBFieldAttribute::string())]);
    first.model_name = Some("shared".into());
    let mut second =
        PluginTableSchema::new([("code", DBFieldAttribute::string().field_name("shared_code"))]);
    second.model_name = Some("shared".into());
    let audit = PluginTableSchema::new([(
        "sharedCode",
        DBFieldAttribute::string().references("second", "code", OnDelete::Cascade),
    )]);
    o.plugins
        .push(Arc::new(Schema(BetterAuthPluginDBSchema::from([
            ("first".into(), first),
            ("second".into(), second),
            ("audit".into(), audit),
        ]))));
    let sql = get_migrations(&o, Sqlite, &[])
        .unwrap()
        .compile_migrations();
    assert!(sql.contains("REFERENCES \"shared\" (\"shared_code\")"));
    assert_eq!(sql.matches("CREATE TABLE \"shared\"").count(), 1)
}
#[test]
fn mysql_enforce_foreign_keys() {
    let sql = get_migrations(&config(), Mysql, &[])
        .unwrap()
        .compile_migrations();
    assert_eq!(sql.matches("ADD FOREIGN KEY").count(), 2)
}
#[test]
fn pg_bigint_and_mssql_array_aliases() {
    for ty in ["int8", "bigint"] {
        assert!(match_type(ty, &DBFieldType::Number, Postgres))
    }
    for ty in ["varchar", "nvarchar", "json"] {
        assert!(match_mssql_type(ty, &DBFieldType::StringArray))
    }
}
#[test]
fn static_defaults_only_for_added_columns() {
    let o = extra(DBFieldAttribute::string().default_value("free"));
    for d in [Sqlite, Postgres, Mysql] {
        let fresh = get_migrations(&o, d, &[]).unwrap().compile_migrations();
        assert!(!fresh.contains("'free'"));
        let alter = get_migrations(&o, d, &[existing("public")])
            .unwrap()
            .compile_migrations();
        assert!(alter.contains(if d == Mysql {
            "text NOT NULL DEFAULT ('free')"
        } else {
            "text NOT NULL DEFAULT 'free'"
        }));
    }
}
#[test]
fn mysql_reference_and_unique_widths() {
    let o = extra(DBFieldAttribute::string().references("user", "email", OnDelete::Cascade));
    let sql = get_migrations(&o, Mysql, &[]).unwrap().compile_migrations();
    for column in [
        "`email` varchar(255)",
        "`token` varchar(255)",
        "`userId` varchar(36)",
        "`plan` varchar(255)",
    ] {
        assert!(sql.contains(column), "{sql}");
    }
    let sql = get_migrations(&indexed("names", false), Mysql, &[])
        .unwrap()
        .compile_migrations();
    assert!(sql.contains("`given` varchar(191)"));
}
#[tokio::test]
async fn core_snapshot_does_not_recreate_indexes() {
    let o = indexed("names", true);
    let db = migrated(&o).await;
    let snapshot = get_sqlite_introspected_tables(&db).await.unwrap();
    assert!(snapshot.indexes_known);
    assert!(
        get_migrations(&o, Sqlite, &snapshot.tables)
            .unwrap()
            .compile_migrations()
            .is_empty()
    );
}
#[test]
fn mysql_existing_index_budget_and_table_scoped_names() {
    let o = indexed("names", false);
    let mut c = Catalog {
        indexes_known: true,
        tables: vec![IntrospectedTable {
            name: "people".into(),
            columns: ["id", "given", "family"]
                .map(|name| IntrospectedColumn {
                    name: name.into(),
                    ..Default::default()
                })
                .to_vec(),
            ..Default::default()
        }],
        indexes: vec![LiveIndex {
            table: "elsewhere".into(),
            name: "names".into(),
            columns: vec!["id".into()],
            unique: false,
            partial: false,
        }],
        ..Default::default()
    };
    assert!(
        plan(&o, Mysql, &c)
            .unwrap_err()
            .to_string()
            .contains("not bounded")
    );
    for key in ["given", "family"] {
        c.column_bytes.insert(("people".into(), key.into()), 1600);
    }
    assert!(
        plan(&o, Mysql, &c)
            .unwrap_err()
            .to_string()
            .contains("3072")
    );
    c.column_bytes
        .insert(("people".into(), "given".into()), 1472);
    assert!(
        plan(&o, Mysql, &c)
            .unwrap()
            .compile_migrations()
            .contains("CREATE INDEX `names` ON `people`")
    );
    assert!(plan(&o, Postgres, &c).is_err());
}

#[test]
fn mysql_uses_live_referenced_width() {
    let o = extra(DBFieldAttribute::string().references("external", "code", OnDelete::Cascade));
    let mut live = Catalog::default();
    live.types
        .insert(("external".into(), "code".into()), "VARCHAR(64)".into());
    let sql = plan(&o, Mysql, &live).unwrap().compile_migrations();
    assert!(sql.contains("`plan` varchar(64)"));
}
