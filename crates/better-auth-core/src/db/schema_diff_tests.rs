//! Ported from `packages/core/src/db/schema-diff.test.ts`.

use super::*;
use crate::db::schema::{DBFieldAttribute, PluginTableSchema};
use crate::test_utils::schema_plugin;

fn table<const N: usize>(columns: [&str; N]) -> ExpectedTable {
    ExpectedTable {
        fields: columns
            .into_iter()
            .map(|column| (column.to_owned(), DBFieldAttribute::string()))
            .collect(),
        ..Default::default()
    }
}

fn expected() -> ExpectedSchema {
    ExpectedSchema::from([("account".to_owned(), table(["accountId", "providerId"]))])
}

fn column(name: &str) -> IntrospectedColumn {
    IntrospectedColumn {
        name: name.into(),
        ..Default::default()
    }
}

fn actual(name: &str, columns: Vec<IntrospectedColumn>) -> IntrospectedTable {
    IntrospectedTable {
        name: name.into(),
        schema: None,
        columns,
    }
}

fn missing_table(table: &str) -> SchemaFinding {
    SchemaFinding::MissingTable {
        table: table.into(),
    }
}

fn missing_column(table: &str, column: &str) -> SchemaFinding {
    SchemaFinding::MissingColumn {
        table: table.into(),
        column: column.into(),
    }
}

fn required_column(table: &str, column: &str) -> SchemaFinding {
    SchemaFinding::UnexpectedRequiredColumn {
        table: table.into(),
        column: column.into(),
    }
}

fn issuer_drift() -> SchemaFinding {
    required_column("account", "issuer")
}

mod diff {
    use super::*;

    #[test]
    fn reports_a_missing_table() {
        assert_eq!(diff_schema(&expected(), &[]), [missing_table("account")]);
    }

    #[test]
    fn reports_a_missing_column_including_the_implicit_id() {
        let actual = [actual("account", vec![column("accountId")])];
        assert_eq!(
            diff_schema(&expected(), &actual),
            [
                missing_column("account", "id"),
                missing_column("account", "providerId")
            ]
        );
    }

    #[test]
    fn reports_a_required_column_better_auth_never_writes() {
        let columns = ["id", "accountId", "providerId", "issuer"].map(column);
        assert_eq!(
            diff_schema(&expected(), &[actual("account", columns.into())]),
            [issuer_drift()]
        );
    }

    #[test]
    fn tolerates_an_extra_column_that_is_nullable_or_has_a_default() {
        let columns = vec![
            column("id"),
            column("accountId"),
            column("providerId"),
            IntrospectedColumn {
                nullable: true,
                ..column("issuer")
            },
            IntrospectedColumn {
                has_default: true,
                ..column("tier")
            },
        ];
        assert_eq!(diff_schema(&expected(), &[actual("account", columns)]), []);
    }

    #[test]
    fn matches_a_schema_qualified_table_only_in_that_schema() {
        let mut qualified = expected();
        qualified["account"].schema = Some("auth".into());
        let in_schema = |schema: &str| {
            [IntrospectedTable {
                schema: Some(schema.into()),
                ..actual(
                    "account",
                    ["id", "accountId", "providerId"].map(column).into(),
                )
            }]
        };
        assert_eq!(
            diff_schema(&qualified, &in_schema("public")),
            [missing_table("account")]
        );
        assert_eq!(diff_schema(&qualified, &in_schema("auth")), []);
        assert_eq!(diff_schema(&expected(), &in_schema("auth")), []);
    }

    #[test]
    fn skips_a_table_that_manages_its_own_storage() {
        let mut own = expected();
        own.insert(
            "jwks".into(),
            ExpectedTable {
                disable_migrations: true,
                ..Default::default()
            },
        );
        let columns = ["id", "accountId", "providerId"].map(column);
        assert_eq!(diff_schema(&own, &[actual("account", columns.into())]), []);
    }
}

mod mismatch_error {
    use super::*;

    #[test]
    fn carries_the_findings_as_data_and_the_fixes_as_text() {
        let error = SchemaMismatchError::new(vec![issuer_drift()], SchemaSource::Database);
        assert_eq!(error.code(), "SCHEMA_MISMATCH");
        assert_eq!(error.findings, [issuer_drift()]);
        assert_eq!(error.source, SchemaSource::Database);
        assert_eq!(
            serde_json::to_value(&error.findings[0]).unwrap(),
            serde_json::json!({
                "kind": "unexpected-required-column",
                "table": "account",
                "column": "issuer",
            })
        );
    }

    #[test]
    fn does_not_assume_the_origin_or_index_name_of_an_issuer_column() {
        for table in ["account", "accounts", "plugin_tokens"] {
            let message =
                format_schema_finding(&required_column(table, "issuer"), SchemaSource::Database);
            assert!(
                message.contains("If this column came from Better Auth 1.7.0 through 1.7.2"),
                "{message}"
            );
            assert!(!message.contains(&format!("{table}_issuer_accountId_uidx")));
        }
    }

    #[test]
    fn words_the_fix_for_the_source_that_holds_the_schema() {
        for (source, text) in [
            (SchemaSource::Prisma, "Remove it from the Prisma schema"),
            (SchemaSource::Drizzle, "Remove it from the Drizzle schema"),
        ] {
            assert!(format_schema_finding(&issuer_drift(), source).contains(text));
        }
    }
}

#[test]
fn checks_shared_tables_regardless_of_model_order() {
    for reversed in [false, true] {
        let mut models = [
            (
                "managed",
                PluginTableSchema {
                    model_name: Some("shared".into()),
                    ..PluginTableSchema::new([("value", DBFieldAttribute::string())])
                },
            ),
            (
                "external",
                PluginTableSchema {
                    model_name: Some("shared".into()),
                    disable_migration: Some(true),
                    ..Default::default()
                },
            ),
        ];
        if reversed {
            models.reverse();
        }
        let options = BetterAuthOptions {
            plugins: vec![schema_plugin("shared", models)],
            ..Default::default()
        };
        let mut shared = get_expected_schema(&options, false).unwrap();
        shared.retain(|name, _| name == "shared");
        assert_eq!(diff_schema(&shared, &[]), [missing_table("shared")]);
        assert_eq!(
            diff_schema(&shared, &[actual("shared", vec![column("id")])]),
            [missing_column("shared", "value")]
        );
        let complete = actual("shared", vec![column("id"), column("value")]);
        assert_eq!(diff_schema(&shared, &[complete]), []);
    }
}

mod diagnostic_output {
    use super::*;

    #[test]
    fn groups_missing_tables_with_one_migration_command() {
        let findings = ["user", "session", "account", "verification"].map(missing_table);
        let error = SchemaMismatchError::new(findings.into(), SchemaSource::Database);
        assert_eq!(
            error.to_string(),
            "Database schema mismatch

  Missing tables
    user, session, account, verification

  help: Run `npx auth migrate` to add the missing tables and columns."
        );
    }

    #[test]
    fn groups_mixed_findings_and_presents_repairs_before_migrations() {
        let findings = vec![
            missing_column("user", "email"),
            issuer_drift(),
            missing_table("verification"),
        ];
        let error = SchemaMismatchError::new(findings, SchemaSource::Database);
        assert_eq!(
            error.message(),
            "Database schema mismatch

  Missing tables
    verification

  Missing columns
    user.email

  Required columns Better Auth never writes
    account.issuer

  Inserts into account will fail.

  help: Make the listed columns nullable, give them defaults, or remove them.
        Run `npx auth migrate` to add the missing tables and columns.

  note: If this column came from Better Auth 1.7.0 through 1.7.2,
        follow the upgrade guide before removing it:
        https://www.better-auth.com/docs/guides/1-7-upgrade-guide"
        );
    }

    fn assert_workflow(source: SchemaSource, repair: &str, apply: &str) {
        let findings = vec![
            required_column("account", "legacyKey"),
            required_column("user", "legacyRole"),
        ];
        let error = SchemaMismatchError::new(findings, source);
        let message = error.message();
        assert!(message.contains(repair));
        assert!(message.contains(apply));
        assert_eq!(message.matches("npx auth generate").count(), 1);
        assert!(!message.contains("npx auth migrate"));
    }

    #[test]
    fn uses_the_drizzle_schema_workflow() {
        assert_workflow(
            SchemaSource::Drizzle,
            "nullable in your Drizzle schema",
            "apply it with your migration tool",
        );
    }

    #[test]
    fn uses_the_prisma_schema_workflow() {
        assert_workflow(
            SchemaSource::Prisma,
            "optional in your Prisma schema",
            "prisma migrate",
        );
    }
}
