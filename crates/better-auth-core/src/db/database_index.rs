//! Resolution and validation of table indexes.
//!
//! Every rule holds on all supported databases, so a schema that passes works
//! on each of them.

use std::collections::{HashMap, HashSet};

use indexmap::IndexMap;

use super::schema::{DBFieldType, DBFields, DBTableIndex};
use crate::error::BetterAuthError;

const MAX_DATABASE_INDEX_NAME_BYTES: usize = 63;
const MAX_DATABASE_INDEX_FIELDS: usize = 16;

type Result<T> = std::result::Result<T, BetterAuthError>;

fn fail<T>(message: impl Into<String>) -> Result<T> {
    Err(BetterAuthError::new(message))
}

/// The form in which two identifiers are the same on some database.
pub fn get_portable_database_identifier_key(identifier: &str) -> String {
    identifier.to_lowercase()
}

/// FNV-1a over UTF-16 code units, which keeps names equal to those of the
/// TypeScript implementation.
fn stable_index_name_hash(value: &str) -> String {
    let hash = value.encode_utf16().fold(0x811c_9dc5_u32, |hash, unit| {
        (hash ^ u32::from(unit)).wrapping_mul(0x0100_0193)
    });
    format!("{hash:08x}")
}

fn truncate_utf8(value: &str, max_bytes: usize) -> &str {
    &value[..value.floor_char_boundary(max_bytes)]
}

/// A table index resolved to database columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDBTableIndex {
    /// The column names, in index order.
    pub columns: Vec<String>,
    /// The index name.
    pub name: String,
    /// Whether the combination of values is unique.
    pub unique: Option<bool>,
}

/// A table whose indexes are to be resolved.
#[derive(Debug, Clone, Copy)]
pub struct DBTableIndexSource<'a> {
    /// The columns.
    pub fields: &'a DBFields,
    /// The indexes.
    pub indexes: Option<&'a [DBTableIndex]>,
    /// The table name.
    pub table_name: &'a str,
}

/// A database that limits the size of an index in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundedDatabaseIndexDialect {
    /// Microsoft SQL Server.
    Mssql,
    /// MySQL.
    Mysql,
}

/// The name of a table index.
///
/// Generated names that exceed the limit are shortened and get a hash.
///
/// # Errors
///
/// Fails when an explicit name is not portable.
pub fn get_database_index_name(table_name: &str, index: &DBTableIndex) -> Result<String> {
    if let Some(name) = &index.name {
        if name.trim().is_empty() {
            return fail("Database index names must contain at least one visible character.");
        }
        let valid = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !valid {
            return fail(
                "Database index names must start with a letter or underscore and contain only letters, numbers, and underscores.",
            );
        }
        if name.len() > MAX_DATABASE_INDEX_NAME_BYTES {
            return fail(format!(
                "Database index names must be at most {MAX_DATABASE_INDEX_NAME_BYTES} UTF-8 bytes."
            ));
        }
        return Ok(name.clone());
    }

    let kind = if index.unique == Some(true) {
        "uidx"
    } else {
        "idx"
    };
    let base = format!("{table_name}_{}", index.fields.join("_"));
    let generated = format!("{base}_{kind}");
    if generated.len() <= MAX_DATABASE_INDEX_NAME_BYTES {
        return Ok(generated);
    }
    let suffix = format!("_{}_{kind}", stable_index_name_hash(&generated));
    let prefix = truncate_utf8(&base, MAX_DATABASE_INDEX_NAME_BYTES - suffix.len());
    Ok(format!("{prefix}{suffix}"))
}

/// The name of the index a field declares with `index` or `unique`.
pub fn get_database_field_index_name(table_name: &str, column_name: &str, unique: bool) -> String {
    let index = DBTableIndex {
        fields: vec![column_name.to_owned()],
        name: None,
        unique: Some(unique),
    };
    get_database_index_name(table_name, &index).expect("generated names are always valid")
}

/// Resolves the fields of table indexes to column names.
///
/// Repeated definitions are dropped.
///
/// # Errors
///
/// Fails when an index is not portable or two of them share a name.
pub fn resolve_database_table_indexes(
    source: DBTableIndexSource<'_>,
) -> Result<Vec<ResolvedDBTableIndex>> {
    let mut resolved: IndexMap<String, ResolvedDBTableIndex> = IndexMap::new();
    let all = source
        .indexes
        .unwrap_or_default()
        .iter()
        .map(|index| resolve_index(source.fields, source.table_name, index))
        .collect::<Result<Vec<_>>>()?;
    for index in all {
        let key = get_portable_database_identifier_key(&index.name);
        if let Some(existing) = resolved.get(&key) {
            let same = existing.columns == index.columns
                && existing.unique.unwrap_or(false) == index.unique.unwrap_or(false);
            if !same {
                return fail(format!(
                    "Database index name \"{}\" identifies more than one index on table \"{}\".",
                    index.name, source.table_name
                ));
            }
            continue;
        }
        resolved.insert(key, index);
    }
    Ok(resolved.into_values().collect())
}

fn resolve_index(
    fields: &DBFields,
    table_name: &str,
    index: &DBTableIndex,
) -> Result<ResolvedDBTableIndex> {
    let table = format!("Index on table \"{table_name}\"");
    if index.fields.is_empty() {
        return fail(format!("{table} must include at least one field."));
    }
    if index.fields.len() > MAX_DATABASE_INDEX_FIELDS {
        return fail(format!(
            "{table} can include at most {MAX_DATABASE_INDEX_FIELDS} fields so it works across supported databases."
        ));
    }
    if index.fields.iter().collect::<HashSet<_>>().len() != index.fields.len() {
        return fail(format!("{table} contains the same field more than once."));
    }
    let optional = |name: &String| {
        fields
            .get(name)
            .is_some_and(|field| field.required == Some(false))
    };
    if index.unique == Some(true) && index.fields.iter().any(optional) {
        return fail(format!(
            "Unique index on table \"{table_name}\" can only include required fields so its behavior is consistent across databases."
        ));
    }
    let unsupported = index.fields.iter().find(|name| {
        fields.get(*name).is_some_and(|field| {
            field.field_type == DBFieldType::Json || field.field_type.is_array()
        })
    });
    if let Some(name) = unsupported {
        return fail(format!(
            "{table} references field \"{name}\", whose type is not portably indexable."
        ));
    }
    let columns = index
        .fields
        .iter()
        .map(|name| match fields.get(name) {
            Some(field) => Ok(field.column_name(name).to_owned()),
            None => fail(format!("{table} references unknown field \"{name}\".")),
        })
        .collect::<Result<Vec<_>>>()?;
    let distinct: HashSet<_> = columns
        .iter()
        .map(|column| get_portable_database_identifier_key(column))
        .collect();
    if distinct.len() != columns.len() {
        return fail(format!(
            "{table} resolves more than one field to the same database column."
        ));
    }
    let name = get_database_index_name(
        table_name,
        &DBTableIndex {
            fields: columns.clone(),
            ..index.clone()
        },
    )?;
    Ok(ResolvedDBTableIndex {
        columns,
        name,
        unique: index.unique,
    })
}

/// The longest text a column can hold so that every index it is part of stays
/// within the size limit of the database. `None` when it is part of none.
pub fn get_database_index_string_length(
    column_name: &str,
    dialect: BoundedDatabaseIndexDialect,
    fields: &DBFields,
    indexes: &[ResolvedDBTableIndex],
) -> Option<usize> {
    let (byte_budget, bytes_per_character, default_length) = match dialect {
        BoundedDatabaseIndexDialect::Mysql => (3072_usize, 4, 191),
        BoundedDatabaseIndexDialect::Mssql => (1700, 1, 255),
    };
    let is_text = |column: &&String| {
        fields
            .iter()
            .rfind(|(name, field)| field.column_name(name) == *column)
            .is_some_and(|(_, field)| field.field_type.is_text())
    };
    let mut containing = indexes
        .iter()
        .filter(|index| index.columns.iter().any(|column| column == column_name))
        .peekable();
    containing.peek()?;
    Some(containing.fold(default_length, |length, index| {
        let text_columns = index.columns.iter().filter(is_text).count();
        if text_columns == 0 {
            return length;
        }
        let other_bytes = (index.columns.len() - text_columns) * 16;
        let available = byte_budget.saturating_sub(other_bytes).max(1);
        length.min(available / bytes_per_character / text_columns)
    }))
}

/// Resolves the indexes of every table, by table name.
///
/// Index names must be unique across the schema, since SQLite and PostgreSQL
/// do not scope them to a table.
///
/// # Errors
///
/// Fails when an index is not portable or names collide.
pub fn resolve_database_schema_indexes(
    sources: &[DBTableIndexSource<'_>],
) -> Result<IndexMap<String, Vec<ResolvedDBTableIndex>>> {
    let mut merged: IndexMap<&str, (DBFields, Vec<DBTableIndex>)> = IndexMap::new();
    for source in sources {
        let indexes = source.indexes.unwrap_or_default();
        if let Some((fields, existing)) = merged.get_mut(source.table_name) {
            if !existing.is_empty() || !indexes.is_empty() {
                return fail(format!(
                    "Database schema resolves more than one indexed logical table to \"{}\". Define table-level indexes through one logical schema key instead of aliasing multiple keys to the same database table.",
                    source.table_name
                ));
            }
            fields.extend(source.fields.clone());
        } else {
            merged.insert(source.table_name, (source.fields.clone(), indexes.to_vec()));
        }
    }

    let table_names: HashSet<_> = merged
        .keys()
        .map(|name| get_portable_database_identifier_key(name))
        .collect();
    let check_table_names = |index_name: &str, key: &str| {
        if table_names.contains(key) {
            return fail(format!(
                "Database index name \"{index_name}\" conflicts with a table name. Index and table names must be unique across the schema."
            ));
        }
        Ok(())
    };

    let mut field_index_owners: HashMap<String, &str> = HashMap::new();
    for (table_name, (fields, _)) in &merged {
        for (name, field) in fields {
            let unique = field.unique == Some(true);
            if !unique && field.index != Some(true) {
                continue;
            }
            let index_name =
                get_database_field_index_name(table_name, field.column_name(name), unique);
            let key = get_portable_database_identifier_key(&index_name);
            check_table_names(&index_name, &key)?;
            if let Some(owner) = field_index_owners.insert(key, table_name) {
                return fail(format!(
                    "Database field-level index name \"{index_name}\" is used by both table \"{owner}\" and table \"{table_name}\"."
                ));
            }
        }
    }

    let mut indexes_by_table = IndexMap::new();
    let mut index_owners: HashMap<String, &str> = HashMap::new();
    for (table_name, (fields, indexes)) in &merged {
        let resolved = resolve_database_table_indexes(DBTableIndexSource {
            fields,
            indexes: Some(indexes),
            table_name,
        })?;
        for index in &resolved {
            let name = &index.name;
            let key = get_portable_database_identifier_key(name);
            check_table_names(name, &key)?;
            if let Some(owner) = field_index_owners.get(&key) {
                return fail(format!(
                    "Database index name \"{name}\" is already reserved by field-level index metadata on table \"{owner}\". Remove the duplicate table-level index or give it a distinct name."
                ));
            }
            if let Some(owner) = index_owners.insert(key, table_name)
                && owner != *table_name
            {
                return fail(format!(
                    "Database index name \"{name}\" is used by both table \"{owner}\" and table \"{table_name}\". Index names must be unique across the schema."
                ));
            }
        }
        indexes_by_table.insert((*table_name).to_owned(), resolved);
    }
    Ok(indexes_by_table)
}

#[cfg(test)]
#[path = "database_index_tests.rs"]
mod tests;
