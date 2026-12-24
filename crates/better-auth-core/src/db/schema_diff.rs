//! Comparison of the tables Better Auth writes with those a store holds.

use std::fmt;

use indexmap::{IndexMap, IndexSet};
use serde::Serialize;

use super::get_tables::get_auth_tables;
use super::schema::DBFields;
use crate::error::BetterAuthError;
use crate::types::BetterAuthOptions;

const UPGRADE_GUIDE: &str = "https://www.better-auth.com/docs/guides/1-7-upgrade-guide";

/// A column as the database, or an ORM schema definition, reports it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IntrospectedColumn {
    /// The column name.
    pub name: String,
    /// Whether the column accepts null.
    pub nullable: bool,
    /// Whether the store fills the column when an insert omits it.
    pub has_default: bool,
}

/// A table as the database, or an ORM schema definition, reports it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IntrospectedTable {
    /// The table name.
    pub name: String,
    /// The schema the table lives in, when the store has schemas.
    pub schema: Option<String>,
    /// The columns.
    pub columns: Vec<IntrospectedColumn>,
}

/// A table Better Auth writes.
#[derive(Debug, Clone, Default)]
pub struct ExpectedTable {
    /// The fields by column name.
    pub fields: DBFields,
    /// The name of the id column, `id` by default.
    pub id_column: Option<String>,
    /// Whether the table manages its own storage, which excludes it from
    /// migrations and from the comparison.
    pub disable_migrations: bool,
    /// The schema the table is addressed in. Unset when the store has no
    /// schemas or the table is found by name alone.
    pub schema: Option<String>,
}

/// The tables Better Auth writes by table name.
pub type ExpectedSchema = IndexMap<String, ExpectedTable>;

/// The tables a configuration writes, the way the adapter addresses them.
/// Tables that share a name are merged.
///
/// # Errors
///
/// Fails when the options describe an invalid schema.
pub fn get_expected_schema(
    options: &BetterAuthOptions,
    use_plural: bool,
) -> Result<ExpectedSchema, BetterAuthError> {
    let mut expected = ExpectedSchema::new();
    for table in get_auth_tables(options)?.into_values() {
        let mut name = table.model_name;
        if use_plural {
            name.push('s');
        }
        let entry = expected.entry(name).or_insert_with(|| ExpectedTable {
            disable_migrations: true,
            ..Default::default()
        });
        for (key, field) in table.fields {
            let column = field.column_name(&key).to_owned();
            entry.fields.insert(column, field);
        }
        entry.disable_migrations &= table.disable_migrations == Some(true);
    }
    Ok(expected)
}

/// One way in which a store cannot hold what Better Auth writes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum SchemaFinding {
    /// A table does not exist.
    MissingTable {
        /// The table name.
        table: String,
    },
    /// A column does not exist.
    MissingColumn {
        /// The table name.
        table: String,
        /// The column name.
        column: String,
    },
    /// A column Better Auth does not know needs a value.
    UnexpectedRequiredColumn {
        /// The table name.
        table: String,
        /// The column name.
        column: String,
    },
}

/// How the schema reaches the store, which decides the fixes to suggest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SchemaSource {
    /// Better Auth migrates the database itself.
    Database,
    /// A Drizzle schema.
    Drizzle,
    /// A Prisma schema.
    Prisma,
}

impl SchemaSource {
    const fn label(self) -> &'static str {
        match self {
            Self::Database => "Database",
            Self::Drizzle => "Drizzle",
            Self::Prisma => "Prisma",
        }
    }

    const fn apply_hint(self) -> &'static str {
        match self {
            Self::Database => "Run `npx auth migrate` to add it.",
            Self::Drizzle => {
                "Run `npx auth generate` to refresh the Drizzle schema, then apply it with your migration tool."
            }
            Self::Prisma => {
                "Run `npx auth generate` to refresh the Prisma schema, then run `prisma migrate`."
            }
        }
    }

    const fn relax_hint(self) -> &'static str {
        match self {
            Self::Database => "Drop the column, make it nullable, or give it a database default.",
            Self::Drizzle => {
                "Remove it from the Drizzle schema, make it nullable, or give it a default, then apply the change with your migration tool."
            }
            Self::Prisma => {
                "Remove it from the Prisma schema, make it optional, or give it a default, then run `prisma migrate`."
            }
        }
    }

    const fn repair_hint(self) -> &'static str {
        match self {
            Self::Database => {
                "Make the listed columns nullable, give them defaults, or remove them."
            }
            Self::Drizzle => {
                "Make the listed columns nullable in your Drizzle schema, give them defaults, or remove them."
            }
            Self::Prisma => {
                "Make the listed fields optional in your Prisma schema, give them defaults, or remove them."
            }
        }
    }

    const fn migration_hint(self) -> &'static str {
        match self {
            Self::Database => "Run `npx auth migrate` to add the missing tables and columns.",
            source => source.apply_hint(),
        }
    }
}

/// Compares the tables Better Auth writes with what the store holds.
///
/// A table or column Better Auth writes must exist. A column it does not write
/// must accept an insert that omits it, so it is nullable or has a default.
/// Otherwise every insert into that table would fail with a constraint error
/// that says nothing about the cause.
pub fn diff_schema(expected: &ExpectedSchema, actual: &[IntrospectedTable]) -> Vec<SchemaFinding> {
    let mut findings = Vec::new();
    for (name, table) in expected {
        if table.disable_migrations {
            continue;
        }
        let found = actual.iter().find(|candidate| {
            candidate.name == *name && (table.schema.is_none() || candidate.schema == table.schema)
        });
        let Some(found) = found else {
            findings.push(SchemaFinding::MissingTable {
                table: name.clone(),
            });
            continue;
        };
        let written: IndexSet<&str> = std::iter::once(table.id_column.as_deref().unwrap_or("id"))
            .chain(table.fields.keys().map(String::as_str))
            .collect();
        for column in &written {
            if !found.columns.iter().any(|actual| actual.name == *column) {
                findings.push(SchemaFinding::MissingColumn {
                    table: name.clone(),
                    column: (*column).to_owned(),
                });
            }
        }
        for column in &found.columns {
            if !written.contains(column.name.as_str()) && !column.nullable && !column.has_default {
                findings.push(SchemaFinding::UnexpectedRequiredColumn {
                    table: name.clone(),
                    column: column.name.clone(),
                });
            }
        }
    }
    findings
}

/// Describes a finding and the change that resolves it.
pub fn format_schema_finding(finding: &SchemaFinding, source: SchemaSource) -> String {
    let apply = source.apply_hint();
    match finding {
        SchemaFinding::MissingTable { table } => format!("Table \"{table}\" is missing. {apply}"),
        SchemaFinding::MissingColumn { table, column } => {
            format!("Column \"{column}\" is missing from table \"{table}\". {apply}")
        }
        SchemaFinding::UnexpectedRequiredColumn { table, column } => {
            let relax = source.relax_hint();
            let mut text = format!(
                "Column \"{column}\" on table \"{table}\" is required but Better Auth never writes it, so every insert into \"{table}\" fails. {relax}"
            );
            if column == "issuer" {
                text.push_str(" If this column came from Better Auth 1.7.0 through 1.7.2, follow the upgrade guide before removing it: ");
                text.push_str(UPGRADE_GUIDE);
            }
            text
        }
    }
}

fn format_schema_mismatch(findings: &[SchemaFinding], source: SchemaSource) -> String {
    let mut tables = Vec::new();
    let mut columns = Vec::new();
    let mut required = Vec::new();
    let mut affected = IndexSet::new();
    let mut has_issuer = false;
    for finding in findings {
        match finding {
            SchemaFinding::MissingTable { table } => tables.push(table.as_str()),
            SchemaFinding::MissingColumn { table, column } => {
                columns.push(format!("{table}.{column}"));
            }
            SchemaFinding::UnexpectedRequiredColumn { table, column } => {
                required.push(format!("{table}.{column}"));
                affected.insert(table.as_str());
                has_issuer |= column == "issuer";
            }
        }
    }

    let mut sections = vec![format!("{} schema mismatch", source.label())];
    if !tables.is_empty() {
        sections.push(format!("  Missing tables\n    {}", tables.join(", ")));
    }
    if !columns.is_empty() {
        sections.push(format!("  Missing columns\n    {}", columns.join("\n    ")));
    }
    let mut help = Vec::new();
    if !required.is_empty() {
        sections.push(format!(
            "  Required columns Better Auth never writes\n    {}",
            required.join("\n    ")
        ));
        let affected: Vec<_> = affected.into_iter().collect();
        sections.push(format!("  Inserts into {} will fail.", affected.join(", ")));
        help.push(source.repair_hint());
    }
    if !tables.is_empty()
        || !columns.is_empty()
        || (!required.is_empty() && source != SchemaSource::Database)
    {
        help.push(source.migration_hint());
    }
    if !help.is_empty() {
        sections.push(format!("  help: {}", help.join("\n        ")));
    }
    if has_issuer {
        sections.push(format!(
            "  note: If this column came from Better Auth 1.7.0 through 1.7.2,\n        follow the upgrade guide before removing it:\n        {UPGRADE_GUIDE}"
        ));
    }
    sections.join("\n\n")
}

/// The store cannot hold what the configuration writes.
///
/// `findings` carries every problem as data. The message lists each with the
/// change that resolves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaMismatchError {
    /// Every problem found.
    pub findings: Vec<SchemaFinding>,
    /// Where the schema comes from.
    pub source: SchemaSource,
    message: String,
}

impl SchemaMismatchError {
    /// The error code.
    pub const CODE: &'static str = "SCHEMA_MISMATCH";

    /// Creates an error from the findings.
    pub fn new(findings: Vec<SchemaFinding>, source: SchemaSource) -> Self {
        Self {
            message: format_schema_mismatch(&findings, source),
            findings,
            source,
        }
    }

    /// The error code, [`CODE`](Self::CODE).
    pub const fn code(&self) -> &'static str {
        Self::CODE
    }

    /// The formatted report.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for SchemaMismatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SchemaMismatchError {}

#[cfg(test)]
#[path = "schema_diff_tests.rs"]
mod tests;
