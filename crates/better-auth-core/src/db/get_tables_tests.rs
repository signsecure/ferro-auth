//! Ported from `packages/core/src/db/test/get-tables.test.ts`.

use std::sync::Arc;

use super::*;
use crate::db::schema::{DBFieldType, PluginTableSchema};
use crate::test_utils::{NullStorage, schema_plugin};
use crate::types::{AccountOptions, SessionOptions, UserOptions, VerificationOptions};

fn tables(options: &BetterAuthOptions) -> BetterAuthDBSchema {
    get_auth_tables(options).unwrap()
}

fn account_fields<const N: usize>(fields: [(&str, &str); N]) -> BetterAuthOptions {
    BetterAuthOptions {
        account: AccountOptions {
            model: ModelOptions {
                fields: fields
                    .into_iter()
                    .map(|(key, column)| (key.to_owned(), column.to_owned()))
                    .collect(),
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    }
}

fn column<'a>(tables: &'a BetterAuthDBSchema, table: &str, field: &str) -> &'a str {
    tables[table].fields[field].field_name.as_deref().unwrap()
}

fn text_table<const N: usize>(fields: [&str; N]) -> PluginTableSchema {
    PluginTableSchema::new(fields.map(|field| (field, DBFieldAttribute::string())))
}

#[test]
fn uses_the_correct_field_name_for_refresh_token_expires_at() {
    let tables = tables(&account_fields([(
        "refreshTokenExpiresAt",
        "custom_refresh_token_expires_at",
    )]));
    assert_eq!(
        column(&tables, "account", "refreshTokenExpiresAt"),
        "custom_refresh_token_expires_at"
    );
}

#[test]
fn does_not_use_the_access_token_expiry_name_for_the_refresh_token() {
    let tables = tables(&account_fields([
        ("accessTokenExpiresAt", "custom_access_token_expires_at"),
        ("refreshTokenExpiresAt", "custom_refresh_token_expires_at"),
    ]));
    assert_eq!(
        column(&tables, "account", "refreshTokenExpiresAt"),
        "custom_refresh_token_expires_at"
    );
    assert_eq!(
        column(&tables, "account", "accessTokenExpiresAt"),
        "custom_access_token_expires_at"
    );
}

#[test]
fn uses_default_field_names_when_no_custom_names_are_provided() {
    let tables = tables(&BetterAuthOptions::default());
    for field in ["refreshTokenExpiresAt", "accessTokenExpiresAt"] {
        assert_eq!(column(&tables, "account", field), field);
    }
}

#[test]
fn keys_accounts_by_provider_id_and_account_id_with_configured_field_names() {
    let tables = tables(&account_fields([
        ("accountId", "provider_subject"),
        ("providerId", "provider_alias"),
    ]));
    assert_eq!(column(&tables, "account", "accountId"), "provider_subject");
    assert_eq!(column(&tables, "account", "providerId"), "provider_alias");
    let account = &tables["account"];
    assert!(!account.fields.contains_key("issuer"));
    assert!(!account.fields.contains_key("providerAccountId"));
    assert!(account.indexes.is_none());
}

#[test]
fn propagates_compound_indexes_from_plugin_schemas() {
    let index = DBTableIndex::new(["connectionId", "externalId"]).unique();
    let tables = tables(&BetterAuthOptions {
        plugins: vec![schema_plugin(
            "directory",
            [(
                "directoryUser",
                PluginTableSchema {
                    indexes: Some(vec![index.clone()]),
                    ..text_table(["connectionId", "externalId"])
                },
            )],
        )],
        ..Default::default()
    });
    assert_eq!(tables["directoryUser"].indexes, Some(vec![index]));
}

#[test]
fn preserves_compound_indexes_when_a_plugin_extends_a_core_table() {
    let index = DBTableIndex::new(["issuer", "accountId"]).unique();
    let tables = tables(&BetterAuthOptions {
        plugins: vec![schema_plugin(
            "account-identity",
            [(
                "account",
                PluginTableSchema {
                    indexes: Some(vec![index.clone()]),
                    ..text_table(["issuer", "accountId"])
                },
            )],
        )],
        ..Default::default()
    });
    assert_eq!(tables["account"].indexes, Some(vec![index]));
}

#[test]
fn rejects_multiple_logical_tables_targeting_one_physical_table() {
    let model_name = Some("directory_identity".to_owned());
    let error = get_auth_tables(&BetterAuthOptions {
        plugins: vec![schema_plugin(
            "ambiguous-schema",
            [
                (
                    "directorySubject",
                    PluginTableSchema {
                        model_name: model_name.clone(),
                        indexes: Some(vec![DBTableIndex::new(["subject"])]),
                        ..text_table(["subject"])
                    },
                ),
                (
                    "directoryIdentity",
                    PluginTableSchema {
                        model_name,
                        ..text_table(["issuer"])
                    },
                ),
            ],
        )],
        ..Default::default()
    })
    .unwrap_err();
    assert!(error.message.contains(
        "Database schema resolves more than one indexed logical table to \"directory_identity\"."
    ));
}

#[test]
fn returns_resolved_indexes_with_the_constructed_tables() {
    let mut table = text_table(["issuer", "subject"]);
    table.fields["issuer"].field_name = Some("issuer_url".into());
    table.model_name = Some("directory_identity".into());
    table.indexes = Some(vec![DBTableIndex::new(["issuer", "subject"]).unique()]);
    let resolved = get_auth_tables_with_resolved_indexes(&BetterAuthOptions {
        plugins: vec![schema_plugin(
            "resolved-indexes",
            [("directoryIdentity", table)],
        )],
        ..Default::default()
    })
    .unwrap();
    let indexes = resolved.tables["directoryIdentity"].indexes.as_ref();
    assert_eq!(indexes.unwrap().len(), 1);
    assert_eq!(
        resolved.indexes_by_table["directory_identity"],
        [ResolvedDBTableIndex {
            columns: vec!["issuer_url".into(), "subject".into()],
            name: "directory_identity_issuer_url_subject_uidx".into(),
            unique: Some(true),
        }]
    );
}

#[test]
fn merges_additional_fields_into_verification_table_metadata() {
    let field = DBFieldAttribute::string().field_name("new_field");
    let tables = tables(&BetterAuthOptions {
        verification: VerificationOptions {
            model: ModelOptions {
                additional_fields: DBFields::from([("newField".into(), field)]),
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    });
    let field = &tables["verification"].fields["newField"];
    assert_eq!(field.field_name.as_deref(), Some("new_field"));
    assert_eq!(field.field_type, DBFieldType::String);
}

#[test]
fn excludes_the_verification_table_when_secondary_storage_is_configured() {
    let tables = tables(&BetterAuthOptions {
        secondary_storage: Some(Arc::new(NullStorage)),
        ..Default::default()
    });
    assert!(!tables.contains_key("verification"));
    assert!(!tables.contains_key("session"));
}

#[test]
fn includes_the_verification_table_when_store_in_database_is_true() {
    let tables = tables(&BetterAuthOptions {
        secondary_storage: Some(Arc::new(NullStorage)),
        verification: VerificationOptions {
            store_in_database: Some(true),
            ..Default::default()
        },
        ..Default::default()
    });
    assert!(tables.contains_key("verification"));
    assert!(!tables.contains_key("session"));
}

#[test]
fn includes_the_session_table_when_store_session_in_database_is_true() {
    let tables = tables(&BetterAuthOptions {
        secondary_storage: Some(Arc::new(NullStorage)),
        session: SessionOptions {
            store_session_in_database: Some(true),
            ..Default::default()
        },
        ..Default::default()
    });
    assert!(tables.contains_key("session"));
    assert!(!tables.contains_key("verification"));
}

#[test]
fn includes_the_verification_table_without_secondary_storage() {
    assert!(tables(&BetterAuthOptions::default()).contains_key("verification"));
}

#[test]
fn propagates_disable_migration_from_a_plugin_schema() {
    let tables = tables(&BetterAuthOptions {
        plugins: vec![schema_plugin(
            "test",
            [
                (
                    "skipped",
                    PluginTableSchema {
                        disable_migration: Some(true),
                        ..text_table(["name"])
                    },
                ),
                ("kept", text_table(["name"])),
            ],
        )],
        ..Default::default()
    });
    assert_eq!(tables["skipped"].disable_migrations, Some(true));
    assert_eq!(tables["kept"].disable_migrations, None);
}

#[test]
fn keeps_disable_migration_when_plugins_accumulate_the_same_table_key() {
    let tables = tables(&BetterAuthOptions {
        plugins: vec![
            schema_plugin(
                "a",
                [(
                    "shared",
                    PluginTableSchema {
                        disable_migration: Some(true),
                        ..text_table(["a"])
                    },
                )],
            ),
            schema_plugin("b", [("shared", text_table(["b"]))]),
        ],
        ..Default::default()
    });
    assert_eq!(tables["shared"].disable_migrations, Some(true));
}

#[test]
fn merges_distinct_indexes_when_plugins_extend_the_same_table() {
    let connection = DBTableIndex::new(["connectionId", "externalId"]).unique();
    let status = DBTableIndex::new(["connectionId", "status"]);
    let tables = tables(&BetterAuthOptions {
        plugins: vec![
            schema_plugin(
                "a",
                [(
                    "shared",
                    PluginTableSchema {
                        indexes: Some(vec![connection.clone()]),
                        ..text_table(["connectionId", "externalId"])
                    },
                )],
            ),
            schema_plugin(
                "b",
                [(
                    "shared",
                    PluginTableSchema {
                        indexes: Some(vec![connection.clone(), status.clone()]),
                        ..text_table(["status"])
                    },
                )],
            ),
        ],
        ..Default::default()
    });
    assert_eq!(tables["shared"].indexes, Some(vec![connection, status]));
}

/// `user.model_name = "account"` equals the schema key of another table.
fn colliding_model_names() -> BetterAuthDBSchema {
    let model = |name: &str| ModelOptions {
        model_name: Some(name.into()),
        ..Default::default()
    };
    tables(&BetterAuthOptions {
        user: UserOptions {
            model: model("account"),
            ..Default::default()
        },
        account: AccountOptions {
            model: model("identity"),
            ..Default::default()
        },
        ..Default::default()
    })
}

fn assert_user_id_points_at_the_user_table(table: &str) {
    let tables = colliding_model_names();
    let reference = tables[table].fields["userId"].references.as_ref().unwrap();
    let target = &tables[&reference.model];
    assert_eq!(target.model_name, "account");
    assert!(target.fields.contains_key("email"));
}

#[test]
fn points_session_user_id_at_the_user_table_despite_a_model_name_collision() {
    assert_user_id_points_at_the_user_table("session");
}

#[test]
fn points_account_user_id_at_the_user_table_despite_a_model_name_collision() {
    assert_user_id_points_at_the_user_table("account");
}

#[test]
fn adds_the_rate_limit_table_only_for_database_storage() {
    let mut options = BetterAuthOptions::default();
    assert!(!tables(&options).contains_key("rateLimit"));
    options.rate_limit.storage = Some(RateLimitStorageKind::Database);
    options
        .rate_limit
        .fields
        .insert("lastRequest".into(), "last_request".into());
    let tables = tables(&options);
    assert_eq!(column(&tables, "rateLimit", "lastRequest"), "last_request");
    assert_eq!(tables.keys().last().unwrap(), "rateLimit");
}
