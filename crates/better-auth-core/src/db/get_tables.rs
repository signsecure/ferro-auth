//! The tables an auth instance needs.

use std::collections::HashSet;

use chrono::Utc;
use indexmap::IndexMap;

use super::database_index::{
    DBTableIndexSource, ResolvedDBTableIndex, resolve_database_schema_indexes,
};
use super::schema::{
    BetterAuthDBSchema, DBFieldAttribute, DBFields, DBTableIndex, DBTableSchema, OnDelete,
};
use super::value::DbValue;
use crate::error::BetterAuthError;
use crate::types::{BetterAuthOptions, ModelOptions, RateLimitStorageKind};

/// The tables of an auth instance together with their resolved indexes.
#[derive(Debug, Clone)]
pub struct ResolvedAuthTables {
    /// The tables by schema key.
    pub tables: BetterAuthDBSchema,
    /// The indexes by table name, without tables excluded from migrations.
    pub indexes_by_table: IndexMap<String, Vec<ResolvedDBTableIndex>>,
}

/// The tables the options and plugins call for, by schema key.
///
/// The session and verification tables are left out when secondary storage
/// holds that data instead.
///
/// # Errors
///
/// Fails when the indexes are invalid.
pub fn get_auth_tables(options: &BetterAuthOptions) -> Result<BetterAuthDBSchema, BetterAuthError> {
    Ok(get_auth_tables_with_resolved_indexes(options)?.tables)
}

/// Like [`get_auth_tables`], with the resolved indexes.
///
/// # Errors
///
/// Fails when the indexes are invalid.
pub fn get_auth_tables_with_resolved_indexes(
    options: &BetterAuthOptions,
) -> Result<ResolvedAuthTables, BetterAuthError> {
    let tables = build_auth_tables(options);
    let sources: Vec<_> = tables
        .values()
        .filter(|table| table.disable_migrations != Some(true))
        .map(|table| DBTableIndexSource {
            fields: &table.fields,
            indexes: table.indexes.as_deref(),
            table_name: &table.model_name,
        })
        .collect();
    let indexes_by_table = resolve_database_schema_indexes(&sources)?;
    Ok(ResolvedAuthTables {
        tables,
        indexes_by_table,
    })
}

fn now() -> DbValue {
    Utc::now().into()
}

fn non_empty(name: Option<&String>) -> Option<&String> {
    name.filter(|name| !name.is_empty())
}

/// Combines index lists without repeating a definition.
fn merge_table_indexes(
    first: Option<Vec<DBTableIndex>>,
    second: Option<Vec<DBTableIndex>>,
) -> Vec<DBTableIndex> {
    let mut seen = HashSet::new();
    first
        .into_iter()
        .chain(second)
        .flatten()
        .filter(|index| {
            seen.insert((
                index.name.clone(),
                index.fields.clone(),
                index.unique.unwrap_or(false),
            ))
        })
        .collect()
}

/// The tables of all plugins. Plugins may extend the same table.
fn plugin_tables(options: &BetterAuthOptions) -> BetterAuthDBSchema {
    let mut tables = BetterAuthDBSchema::new();
    for plugin in &options.plugins {
        for (key, table) in plugin.schema().unwrap_or_default() {
            let entry = tables.entry(key.clone()).or_default();
            entry.fields.extend(table.fields);
            entry.indexes = Some(merge_table_indexes(entry.indexes.take(), table.indexes));
            entry.model_name = non_empty(table.model_name.as_ref()).cloned().unwrap_or(key);
            entry.disable_migrations = table.disable_migration.or(entry.disable_migrations);
        }
    }
    tables
}

/// Builds a core table from its own fields, those of plugins, and the user's
/// additional ones, in that order.
fn core_table<const N: usize>(
    key: &str,
    order: i32,
    model: &ModelOptions,
    plugin: Option<DBTableSchema>,
    fields: [(&str, DBFieldAttribute); N],
) -> DBTableSchema {
    let plugin = plugin.unwrap_or_default();
    let mut fields = with_column_names(&model.fields, fields);
    fields.extend(plugin.fields);
    fields.extend(model.additional_fields.clone());
    DBTableSchema {
        model_name: non_empty(model.model_name.as_ref())
            .cloned()
            .unwrap_or_else(|| key.to_owned()),
        fields,
        indexes: plugin.indexes,
        disable_migrations: None,
        order: Some(order),
    }
}

fn with_column_names<const N: usize>(
    names: &IndexMap<String, String>,
    fields: [(&str, DBFieldAttribute); N],
) -> DBFields {
    fields
        .into_iter()
        .map(|(key, field)| {
            let column = non_empty(names.get(key)).map_or(key, String::as_str);
            (key.to_owned(), field.field_name(column))
        })
        .collect()
}

fn build_auth_tables(options: &BetterAuthOptions) -> BetterAuthDBSchema {
    use DBFieldAttribute as Field;

    let mut plugins = plugin_tables(options);
    let mut tables = BetterAuthDBSchema::new();
    let no_secondary_storage = options.secondary_storage.is_none();
    // References name the schema key, not `model_name`. A model name may equal
    // the key of another table, which would point the reference there.
    let user_id = || {
        Field::string()
            .references("user", "id", OnDelete::Cascade)
            .required(true)
            .index()
    };

    // Taken out up front so that a plugin's version of a table that is left out
    // does not end up among the plugin tables.
    let user = plugins.shift_remove("user");
    let session = plugins.shift_remove("session");
    let account = plugins.shift_remove("account");
    let verification = plugins.shift_remove("verification");

    tables.insert(
        "user".into(),
        core_table(
            "user",
            1,
            &options.user.model,
            user,
            [
                ("name", Field::string().required(true).sortable()),
                ("email", Field::string().unique().required(true).sortable()),
                (
                    "emailVerified",
                    Field::boolean()
                        .default_value(false)
                        .required(true)
                        .input(false),
                ),
                ("image", Field::string().required(false)),
                ("createdAt", Field::date().default_fn(now).required(true)),
                (
                    "updatedAt",
                    Field::date().default_fn(now).on_update(now).required(true),
                ),
            ],
        ),
    );
    if no_secondary_storage || options.session.store_session_in_database == Some(true) {
        tables.insert(
            "session".into(),
            core_table(
                "session",
                2,
                &options.session.model,
                session,
                [
                    ("expiresAt", Field::date().required(true)),
                    ("token", Field::string().required(true).unique()),
                    ("createdAt", Field::date().required(true).default_fn(now)),
                    ("updatedAt", Field::date().required(true).on_update(now)),
                    ("ipAddress", Field::string().required(false)),
                    ("userAgent", Field::string().required(false)),
                    ("userId", user_id()),
                ],
            ),
        );
    }
    let secret = |field: Field| field.required(false).returned(false);
    tables.insert(
        "account".into(),
        core_table(
            "account",
            3,
            &options.account.model,
            account,
            [
                ("accountId", Field::string().required(true)),
                ("providerId", Field::string().required(true)),
                ("userId", user_id()),
                ("accessToken", secret(Field::string())),
                ("refreshToken", secret(Field::string())),
                ("idToken", secret(Field::string())),
                ("accessTokenExpiresAt", secret(Field::date())),
                ("refreshTokenExpiresAt", secret(Field::date())),
                ("scope", Field::string().required(false)),
                ("password", secret(Field::string())),
                ("createdAt", Field::date().required(true).default_fn(now)),
                ("updatedAt", Field::date().required(true).on_update(now)),
            ],
        ),
    );
    if no_secondary_storage || options.verification.store_in_database == Some(true) {
        tables.insert(
            "verification".into(),
            core_table(
                "verification",
                4,
                &options.verification.model,
                verification,
                [
                    ("identifier", Field::string().required(true).index()),
                    ("value", Field::string().required(true)),
                    ("expiresAt", Field::date().required(true)),
                    ("createdAt", Field::date().required(true).default_fn(now)),
                    (
                        "updatedAt",
                        Field::date().required(true).default_fn(now).on_update(now),
                    ),
                ],
            ),
        );
    }
    tables.extend(plugins);
    if options.rate_limit.storage == Some(RateLimitStorageKind::Database) {
        let last_request = Field::number()
            .bigint()
            .required(true)
            .default_fn(|| Utc::now().timestamp_millis().into());
        let table = DBTableSchema {
            model_name: non_empty(options.rate_limit.model_name.as_ref())
                .cloned()
                .unwrap_or_else(|| "rateLimit".into()),
            fields: with_column_names(
                &options.rate_limit.fields,
                [
                    ("key", Field::string().unique().required(true)),
                    ("count", Field::number().required(true)),
                    ("lastRequest", last_request),
                ],
            ),
            ..Default::default()
        };
        tables.insert("rateLimit".into(), table);
    }
    tables
}

#[cfg(test)]
#[path = "get_tables_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "v1_core_schema_tests.rs"]
mod v1_core_schema_tests;
