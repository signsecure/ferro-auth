//! Ported from `packages/core/src/db/database-index.test.ts`.

use super::*;
use crate::db::schema::DBFieldAttribute;

fn text_fields<'a>(names: impl IntoIterator<Item = &'a str>) -> DBFields {
    names
        .into_iter()
        .map(|name| (name.to_owned(), DBFieldAttribute::string()))
        .collect()
}

fn renamed(name: &str, column: &str) -> (String, DBFieldAttribute) {
    (
        name.to_owned(),
        DBFieldAttribute::string().field_name(column),
    )
}

fn resolve(
    table_name: &str,
    fields: &DBFields,
    indexes: &[DBTableIndex],
) -> Result<Vec<ResolvedDBTableIndex>> {
    resolve_database_table_indexes(DBTableIndexSource {
        fields,
        indexes: Some(indexes),
        table_name,
    })
}

/// Resolves a schema of tables with their fields and indexes.
fn resolve_schema(
    tables: &[(&str, DBFields, Option<Vec<DBTableIndex>>)],
) -> Result<IndexMap<String, Vec<ResolvedDBTableIndex>>> {
    let sources: Vec<_> = tables
        .iter()
        .map(|(table_name, fields, indexes)| DBTableIndexSource {
            fields,
            indexes: indexes.as_deref(),
            table_name,
        })
        .collect();
    resolve_database_schema_indexes(&sources)
}

#[track_caller]
fn assert_fails<T: std::fmt::Debug>(result: Result<T>, message: &str) {
    let error = result.unwrap_err();
    assert!(error.message.contains(message), "{}", error.message);
}

#[test]
fn generates_readable_names_within_the_portable_database_limit() {
    let index = DBTableIndex::new(["connection_id", "external_id"]).unique();
    assert_eq!(
        get_database_index_name("directory_user", &index).unwrap(),
        "directory_user_connection_id_external_id_uidx"
    );

    let long = DBTableIndex::new([
        "provisioning_connection_identifier",
        "external_directory_subject_identifier",
    ])
    .unique();
    let first = get_database_index_name("enterprise_directory_user_identity", &long).unwrap();
    let second = get_database_index_name("enterprise_directory_user_identity", &long).unwrap();
    assert!(first.len() <= 63);
    assert_eq!(first, second);
    let hash = first
        .strip_suffix("_uidx")
        .and_then(|rest| rest.rsplit('_').next())
        .unwrap();
    assert_eq!(hash.len(), 8);
    assert!(hash.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));
}

#[test]
fn resolves_logical_fields_and_honors_an_explicit_portable_name() {
    let fields = DBFields::from([
        renamed("connectionId", "connection_id"),
        renamed("externalId", "external_id"),
    ]);
    let index = DBTableIndex::new(["connectionId", "externalId"])
        .name("directory_identity_uidx")
        .unique();
    assert_eq!(
        resolve("directory_user", &fields, &[index]).unwrap(),
        [ResolvedDBTableIndex {
            columns: vec!["connection_id".into(), "external_id".into()],
            name: "directory_identity_uidx".into(),
            unique: Some(true),
        }]
    );
}

#[test]
fn allows_enum_fields_in_compound_indexes() {
    let status = DBFieldType::Enum(vec!["active".into(), "suspended".into()]);
    let fields = DBFields::from([
        renamed("connectionId", "connection_id"),
        (
            "status".into(),
            DBFieldAttribute::new(status).field_name("provisioning_status"),
        ),
    ]);
    let index = DBTableIndex::new(["connectionId", "status"]);
    assert_eq!(
        resolve("directory_user", &fields, &[index]).unwrap(),
        [ResolvedDBTableIndex {
            columns: vec!["connection_id".into(), "provisioning_status".into()],
            name: "directory_user_connection_id_provisioning_status_idx".into(),
            unique: None,
        }]
    );
}

#[test]
fn rejects_malformed_runtime_definitions_before_adapters_use_them() {
    assert_fails(
        resolve(
            "directory_user",
            &text_fields(["connectionId"]),
            &[DBTableIndex::default()],
        ),
        "Index on table \"directory_user\" must include at least one field.",
    );
    let name = |name: &str| {
        get_database_index_name(
            "directory_user",
            &DBTableIndex::new(["connectionId"]).name(name),
        )
    };
    assert_fails(
        name(" "),
        "Database index names must contain at least one visible character.",
    );
    assert_fails(
        name(&"a".repeat(64)),
        "Database index names must be at most 63 UTF-8 bytes.",
    );
    assert_fails(
        name("directory_\"lookup\""),
        "Database index names must start with a letter or underscore and contain only letters, numbers, and underscores.",
    );

    let names: Vec<_> = (0..17).map(|index| format!("field{index}")).collect();
    let fields = text_fields(names.iter().map(String::as_str));
    let sixteen = DBTableIndex::new(names[..16].iter().cloned());
    assert_eq!(
        resolve("portable_lookup", &fields, &[sixteen])
            .unwrap()
            .len(),
        1
    );
    assert_fails(
        resolve("portable_lookup", &fields, &[DBTableIndex::new(names)]),
        "Index on table \"portable_lookup\" can include at most 16 fields so it works across supported databases.",
    );
}

#[test]
fn rejects_index_name_collisions_instead_of_dropping_a_definition() {
    assert_fails(
        resolve(
            "ambiguous",
            &text_fields(["a", "a_b", "b_c", "c"]),
            &[
                DBTableIndex::new(["a_b", "c"]),
                DBTableIndex::new(["a", "b_c"]),
            ],
        ),
        "Database index name \"ambiguous_a_b_c_idx\" identifies more than one index on table \"ambiguous\".",
    );
    assert_fails(
        resolve(
            "directory_user",
            &text_fields(["connectionId", "externalId", "status"]),
            &[
                DBTableIndex::new(["connectionId", "externalId"]).name("directory_lookup"),
                DBTableIndex::new(["connectionId", "status"]).name("directory_lookup"),
            ],
        ),
        "Database index name \"directory_lookup\" identifies more than one index on table \"directory_user\".",
    );
}

#[test]
fn rejects_indexed_logical_aliases_for_the_same_physical_table() {
    assert_fails(
        resolve_schema(&[
            (
                "account",
                text_fields(["issuer"]),
                Some(vec![DBTableIndex::new(["issuer"])]),
            ),
            ("account", text_fields(["accountId"]), None),
        ]),
        "Database schema resolves more than one indexed logical table to \"account\". Define table-level indexes through one logical schema key instead of aliasing multiple keys to the same database table.",
    );
}

#[test]
fn enforces_portable_schema_wide_names_and_unique_index_null_semantics() {
    let named = |name: &str| {
        (
            text_fields(["subject"]),
            Some(vec![DBTableIndex::new(["subject"]).name(name)]),
        )
    };
    for first in ["shared_lookup", "Shared_Lookup"] {
        let (user_fields, user_indexes) = named(first);
        let (group_fields, group_indexes) = named("shared_lookup");
        assert_fails(
            resolve_schema(&[
                ("directory_user", user_fields, user_indexes),
                ("directory_group", group_fields, group_indexes),
            ]),
            "Database index name \"shared_lookup\" is used by both table \"directory_user\" and table \"directory_group\".",
        );
    }
    for name in ["directory_group", "Directory_Group"] {
        let (fields, indexes) = named(name);
        assert_fails(
            resolve_schema(&[
                ("directory_user", fields, indexes),
                ("directory_group", DBFields::new(), None),
            ]),
            &format!("Database index name \"{name}\" conflicts with a table name."),
        );
    }

    let mut fields = text_fields(["issuer", "accountId"]);
    fields["accountId"].required = Some(false);
    assert_fails(
        resolve(
            "account",
            &fields,
            &[DBTableIndex::new(["issuer", "accountId"]).unique()],
        ),
        "Unique index on table \"account\" can only include required fields so its behavior is consistent across databases.",
    );
}

#[test]
fn bounds_generated_string_columns_to_each_dialects_index_budget() {
    let names = ["a", "b", "c", "d", "e"];
    let fields = text_fields(names);
    let indexes = resolve("wide_lookup", &fields, &[DBTableIndex::new(names)]).unwrap();
    let length =
        |dialect| get_database_index_string_length("a", dialect, &fields, &indexes).unwrap();
    assert_eq!(length(BoundedDatabaseIndexDialect::Mysql), 153);
    assert_eq!(length(BoundedDatabaseIndexDialect::Mssql), 255);
}

#[test]
fn rejects_duplicate_field_level_and_table_level_index_metadata() {
    let fields = DBFields::from([("subject".into(), DBFieldAttribute::string().index())]);
    assert_fails(
        resolve_schema(&[(
            "directory_identity",
            fields,
            Some(vec![DBTableIndex::new(["subject"])]),
        )]),
        "Database index name \"directory_identity_subject_idx\" is already reserved by field-level index metadata on table \"directory_identity\".",
    );
}
