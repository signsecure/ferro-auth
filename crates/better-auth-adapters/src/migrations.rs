use super::*;
use crate::sqlite::{quote, sql_error};
use better_auth_core::db::{
    database_index::{ResolvedDBTableIndex, get_database_field_index_name},
    schema_diff::{IntrospectedColumn, IntrospectedTable, get_expected_schema},
    *,
};
use rusqlite::Connection;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SqlDialect {
    Sqlite,
    Postgres,
    Mysql,
}
use SqlDialect::*;

#[derive(Debug, Default, Clone)]
pub struct Catalog {
    pub tables: Vec<IntrospectedTable>,
    pub types: HashMap<(String, String), String>,
    pub empty_tables: HashSet<String>,
    pub indexes: Vec<LiveIndex>,
    /// False for core snapshots, which omit index metadata.
    pub indexes_known: bool,
    /// Maximum encoded bytes of bounded MySQL string columns, by table and column.
    pub column_bytes: HashMap<(String, String), usize>,
    pub schema: Option<String>,
}
// Preserve live index, type and population metadata when feeding a snapshot
// back into migration planning. Core schema comparison needs just the slice.
impl std::ops::Deref for Catalog {
    type Target = [IntrospectedTable];
    fn deref(&self) -> &Self::Target {
        &self.tables
    }
}
impl From<&Catalog> for Catalog {
    fn from(value: &Catalog) -> Self {
        value.clone()
    }
}
impl From<&[IntrospectedTable]> for Catalog {
    fn from(tables: &[IntrospectedTable]) -> Self {
        Self {
            tables: tables.to_vec(),
            ..Default::default()
        }
    }
}
impl<const N: usize> From<&[IntrospectedTable; N]> for Catalog {
    fn from(tables: &[IntrospectedTable; N]) -> Self {
        tables.as_slice().into()
    }
}
impl From<&Vec<IntrospectedTable>> for Catalog {
    fn from(tables: &Vec<IntrospectedTable>) -> Self {
        tables.as_slice().into()
    }
}
#[derive(Debug, Clone)]
pub struct LiveIndex {
    pub table: String,
    pub name: String,
    pub columns: Vec<String>,
    pub unique: bool,
    pub partial: bool,
}

pub fn inspect(c: &Connection) -> Result<Catalog> {
    let mut result = Catalog {
        indexes_known: true,
        ..Default::default()
    };
    let mut q=c.prepare("SELECT name FROM sqlite_master WHERE type='table' AND substr(name,1,7)!='sqlite_' ORDER BY name").map_err(sql_error)?;
    for name in q
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(sql_error)?
    {
        let name = name.map_err(sql_error)?;
        let mut table = IntrospectedTable {
            name: name.clone(),
            ..Default::default()
        };
        let mut cols = c
            .prepare("SELECT name,type,\"notnull\",dflt_value,pk FROM pragma_table_info(?)")
            .map_err(sql_error)?;
        let mut cursor = cols.query([&name]).map_err(sql_error)?;
        while let Some(r) = cursor.next().map_err(sql_error)? {
            let key: String = r.get(0).map_err(sql_error)?;
            let ty: String = r.get(1).map_err(sql_error)?;
            let pk = r.get::<_, i64>(4).map_err(sql_error)? != 0;
            let default: Option<String> = r.get(3).map_err(sql_error)?;
            table.columns.push(IntrospectedColumn {
                name: key.clone(),
                nullable: !pk && !r.get::<_, bool>(2).map_err(sql_error)?,
                has_default: default.is_some_and(|s| !s.eq_ignore_ascii_case("null"))
                    || pk && ty.eq_ignore_ascii_case("integer"),
            });
            result.types.insert((name.clone(), key), ty);
        }
        if !c
            .query_row(
                &format!("SELECT EXISTS(SELECT 1 FROM {})", quote(&name)),
                [],
                |r| r.get::<_, bool>(0),
            )
            .map_err(sql_error)?
        {
            result.empty_tables.insert(name.clone());
        }
        let mut idx = c
            .prepare("SELECT name,\"unique\",partial FROM pragma_index_list(?)")
            .map_err(sql_error)?;
        let mut cursor = idx.query([&name]).map_err(sql_error)?;
        while let Some(r) = cursor.next().map_err(sql_error)? {
            let key: String = r.get(0).map_err(sql_error)?;
            let columns = c
                .prepare("SELECT coalesce(name,'') FROM pragma_index_info(?) ORDER BY seqno")
                .map_err(sql_error)?
                .query_map([&key], |r| r.get(0))
                .map_err(sql_error)?
                .collect::<rusqlite::Result<_>>()
                .map_err(sql_error)?;
            result.indexes.push(LiveIndex {
                table: name.clone(),
                name: key,
                columns,
                unique: r.get(1).map_err(sql_error)?,
                partial: r.get(2).map_err(sql_error)?,
            });
        }
        result.tables.push(table);
    }
    Ok(result)
}
#[derive(Debug)]
pub struct TablePlan {
    pub table: String,
    pub columns: Vec<String>,
    pub indexes: Vec<ResolvedDBTableIndex>,
}
#[derive(Debug)]
pub struct Migrations {
    pub to_be_created: Vec<TablePlan>,
    pub to_be_added: Vec<TablePlan>,
    pub unsafe_changes: Vec<String>,
    pub schema_problems: Vec<String>,
    pub warnings: Vec<String>,
    statements: Vec<String>,
    dialect: SqlDialect,
}
#[derive(Debug, thiserror::Error)]
#[error("Unsafe migration: {0}")]
pub struct UnsafeMigrationError(pub String);
impl Migrations {
    pub fn compile_migrations(&self) -> String {
        self.statements.iter().map(|s| format!("{s};\n")).collect()
    }
    pub async fn run_migrations(&self, db: &SqliteAdapter) -> Result<()> {
        if self.dialect != Sqlite {
            return Err(Error::msg("Can only execute SQLite plans"));
        }
        if !self.unsafe_changes.is_empty() {
            return Err(Error::other(UnsafeMigrationError(
                self.unsafe_changes.join("\n"),
            )));
        }
        let sql = self.compile_migrations();
        db.with_connection(move |c| {
            let tx = c.unchecked_transaction().map_err(sql_error)?;
            tx.execute_batch(&sql).map_err(sql_error)?;
            tx.commit().map_err(sql_error)
        })
        .await?;
        db.invalidate();
        Ok(())
    }
}

impl SqlDialect {
    fn ident(self, name: &str) -> String {
        if self == Mysql {
            format!("\u{60}{}\u{60}", name.replace('\u{60}', "\u{60}\u{60}"))
        } else {
            quote(name)
        }
    }
    fn ty(
        self,
        f: &DBFieldAttribute,
        id: bool,
        strategy: Option<&GenerateId>,
        indexed: bool,
    ) -> &'static str {
        if id || f.references.as_ref().is_some_and(|r| r.field == "id") {
            return match (self, strategy) {
                (Postgres, Some(GenerateId::Uuid)) => "uuid",
                (_, Some(GenerateId::Serial)) => "integer",
                (Mysql, _) => "varchar(36)",
                _ => "text",
            };
        }
        use DBFieldType::*;
        match (&f.field_type, self) {
            (Number, _) if f.bigint == Some(true) => "bigint",
            (Number, _) | (Boolean, Sqlite) => "integer",
            (Boolean, _) => "boolean",
            (Date, Sqlite) => "date",
            (Date, Postgres) => "timestamptz",
            (Date, Mysql) => "timestamp(3)",
            (Json | StringArray | NumberArray, Postgres) => "jsonb",
            (Json | StringArray | NumberArray, Mysql) => "json",
            (String | Enum(_), Mysql) if indexed || f.sortable == Some(true) => "varchar(255)",
            _ => "text",
        }
    }
    fn default_sql(self, f: &DBFieldAttribute, adding: bool) -> Option<String> {
        if !adding && matches!(f.default_value, Some(FieldDefault::Value(_))) {
            return None;
        }
        if f.required == Some(false) && f.unique == Some(true) {
            return None;
        }
        match &f.default_value {
            Some(FieldDefault::Function(_))
                if self != Sqlite && f.field_type == DBFieldType::Date =>
            {
                Some(
                    if self == Mysql {
                        "CURRENT_TIMESTAMP(3)"
                    } else {
                        "CURRENT_TIMESTAMP"
                    }
                    .into(),
                )
            }
            Some(FieldDefault::Value(DbValue::String(v))) => {
                let v = if self == Mysql {
                    v.replace('\\', "\\\\")
                } else {
                    v.clone()
                };
                Some(format!("'{}'", v.replace('\'', "''")))
            }
            Some(FieldDefault::Value(DbValue::Integer(n))) => Some(n.to_string()),
            Some(FieldDefault::Value(DbValue::Float(n))) if n.is_finite() => Some(n.to_string()),
            Some(FieldDefault::Value(DbValue::Bool(b))) => Some(b.to_string()),
            _ => None,
        }
    }
}

pub fn compatible_type(expected: &str, live: &str) -> bool {
    let ty = live
        .split('(')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let ty = ty.as_str();
    match expected {
        t if t == "text" || t.starts_with("varchar(") => matches!(
            ty,
            "varchar" | "character varying" | "text" | "uuid" | "nvarchar"
        ),
        "bigint" | "integer" => matches!(
            ty,
            "bigint"
                | "int8"
                | "integer"
                | "int"
                | "int4"
                | "real"
                | "double precision"
                | "numeric"
                | "smallint"
                | "decimal"
        ),
        "boolean" => matches!(ty, "boolean" | "bool" | "tinyint"),
        "date" | "timestamp(3)" | "timestamptz" => matches!(
            ty,
            "date" | "timestamp" | "datetime" | "timestamptz" | "timestamp with time zone"
        ),
        "json" | "jsonb" => matches!(ty, "json" | "jsonb" | "text" | "varchar" | "nvarchar"),
        _ => ty == expected,
    }
}
pub async fn sqlite_migrations(
    db: &SqliteAdapter,
    options: &BetterAuthOptions,
) -> Result<Migrations> {
    plan(options, Sqlite, &db.with_connection(inspect).await?)
}
/// Core introspection has no row counts or index metadata. Treat tables as
/// populated unless a richer catalog records an empty table.
pub fn get_migrations(
    options: &BetterAuthOptions,
    dialect: SqlDialect,
    tables: impl Into<Catalog>,
) -> Result<Migrations> {
    plan(options, dialect, &tables.into())
}
fn mysql_reference_type(
    reference: &FieldReference,
    tables: &BetterAuthDBSchema,
    widths: &HashMap<(String, String), usize>,
    live: &Catalog,
    strategy: Option<&GenerateId>,
) -> (String, Option<usize>) {
    let table = tables.get(&reference.model);
    let field = table.and_then(|t| t.fields.get(&reference.field));
    let name = table.map_or(&reference.model, |t| &t.model_name);
    let column = field.map_or(reference.field.as_str(), |f| {
        f.column_name(&reference.field)
    });
    let key = (name.clone(), column.to_owned());
    // Only reuse a parsed width. Never interpolate a catalog type into DDL.
    let existing = live.types.get(&key).and_then(|ty| {
        let ty = ty.trim().to_ascii_lowercase();
        ty.strip_prefix("varchar(")?
            .strip_suffix(')')?
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=65535).contains(n))
    });
    let width = if let Some(n) = existing {
        n
    } else if reference.field == "id" {
        if matches!(strategy, Some(GenerateId::Serial)) {
            return ("integer".into(), None);
        }
        36
    } else if let Some(field) = field {
        if !field.field_type.is_text() {
            return (Mysql.ty(field, false, strategy, true).into(), None);
        }
        widths.get(&key).copied().unwrap_or(255)
    } else {
        36
    };
    (format!("varchar({width})"), Some(width))
}

fn mysql_index_fits(
    live: &Catalog,
    table: &IntrospectedTable,
    index: &ResolvedDBTableIndex,
    generated: &HashMap<String, usize>,
) -> Result<()> {
    let mut bytes = 0usize;
    for column in &index.columns {
        let size = match generated.get(column) {
            None => 16,
            Some(width) if !table.columns.iter().any(|c| c.name == *column) => width * 4,
            Some(_) => live
                .column_bytes
                .get(&(table.name.clone(), column.clone()))
                .copied()
                .filter(|n| *n > 0)
                .ok_or_else(|| {
                    Error::msg(format!(
                        "Cannot create index {} on {}: column {column} is not bounded for MySQL",
                        index.name, table.name
                    ))
                })?,
        };
        bytes = bytes.saturating_add(size);
    }
    if bytes > 3072 {
        return Err(Error::msg(format!(
            "Index {} on {} exceeds MySQL's 3072-byte index-key limit",
            index.name, table.name
        )));
    }
    Ok(())
}

pub fn plan(options: &BetterAuthOptions, d: SqlDialect, live: &Catalog) -> Result<Migrations> {
    let mut result = Migrations {
        dialect: d,
        to_be_created: vec![],
        to_be_added: vec![],
        unsafe_changes: vec![],
        schema_problems: vec![],
        warnings: vec![],
        statements: vec![],
    };
    let schema = get_auth_tables_with_resolved_indexes(options)?;
    let expected = get_expected_schema(options, false)?;
    let strategy = options.advanced.database.generate_id.as_ref();
    let q = |x: &str| d.ident(x);
    let qualify = |x: &str| match &live.schema {
        Some(s) => format!("{}.{}", q(s), q(x)),
        None => q(x),
    };
    let mut indexes = vec![];
    let mut foreign_keys = vec![];
    // Only compound indexes share a string length budget. Standalone
    // unique and indexed fields retain their full 255 characters.
    let mut widths = HashMap::new();
    if d == Mysql {
        for (name, table) in &expected {
            let compound: Vec<_> = schema
                .indexes_by_table
                .get(name)
                .into_iter()
                .flatten()
                .filter(|index| index.columns.len() > 1)
                .cloned()
                .collect();
            for (key, field) in &table.fields {
                if field.field_type.is_text() {
                    let n = database_index::get_database_index_string_length(
                        key,
                        database_index::BoundedDatabaseIndexDialect::Mysql,
                        &table.fields,
                        &compound,
                    );
                    if let Some(n) = n {
                        widths.insert((name.clone(), key.clone()), n);
                    }
                }
            }
        }
    }
    for (name, table) in expected {
        if table.disable_migrations {
            continue;
        }
        let actual = live.tables.iter().find(|t| {
            t.name == name
                && match (&live.schema, &t.schema) {
                    (Some(s), Some(t)) => s == t,
                    (None, Some(t)) if d == Postgres => t == "public",
                    (None, _) => true,
                    _ => false,
                }
        });
        let mut planned = TablePlan {
            table: name.clone(),
            columns: vec![],
            indexes: vec![],
        };
        let target = qualify(&name);
        let mut wanted = schema
            .indexes_by_table
            .get(&name)
            .cloned()
            .unwrap_or_default();
        for (k, f) in &table.fields {
            let unique = f.unique == Some(true);
            if unique || f.index == Some(true) {
                wanted.push(ResolvedDBTableIndex {
                    name: get_database_field_index_name(&name, k, unique),
                    columns: vec![k.clone()],
                    unique: Some(unique),
                })
            }
        }
        if let Some(actual) = actual {
            for c in &actual.columns {
                if c.name != "id"
                    && !table.fields.contains_key(&c.name)
                    && !c.nullable
                    && !c.has_default
                {
                    result.schema_problems.push(format!(
                        "Column \"{}\" on table \"{name}\" is required but Better Auth never writes it",
                        c.name
                    ))
                }
            }
        }
        let mut generated = HashMap::new();
        for (key, f) in
            std::iter::once(("id".to_owned(), DBFieldAttribute::string())).chain(table.fields)
        {
            let id = key == "id";
            let ty = d.ty(
                &f,
                id,
                strategy,
                wanted.iter().any(|i| i.columns.contains(&key)),
            );
            let mut ty = ty.to_owned();
            if d == Mysql && !id && f.field_type.is_text() {
                if let Some(reference) = &f.references {
                    let (foreign_type, width) =
                        mysql_reference_type(reference, &schema.tables, &widths, live, strategy);
                    ty = foreign_type;
                    if let Some(width) = width {
                        generated.insert(key.clone(), width);
                    }
                } else if let Some(&width) = widths.get(&(name.clone(), key.clone())) {
                    generated.insert(key.clone(), width);
                    ty = format!("varchar({width})");
                } else if ty == "varchar(255)" {
                    generated.insert(key.clone(), 255);
                }
            }
            let required = id || f.required != Some(false);
            if let Some(col) = actual.and_then(|t| t.columns.iter().find(|c| c.name == key)) {
                if required && col.nullable {
                    result
                        .warnings
                        .push(format!("{name}.{key} is nullable but a required field"))
                }
                if let Some(old) = live.types.get(&(name.clone(), key.clone()))
                    && !(if id || f.references.is_some() {
                        compatible_type(&ty, old)
                    } else {
                        match_type(old, &f.field_type, d)
                    })
                {
                    result.warnings.push(format!(
                        "Type mismatch for {name}.{key}: expected {ty}, found {old}"
                    ))
                }
                continue;
            }
            let mut def = format!("{} {ty}", q(&key));
            if id {
                if matches!(strategy, Some(GenerateId::Serial)) {
                    def.push_str(match d {
                        Postgres => " GENERATED BY DEFAULT AS IDENTITY",
                        Mysql => " AUTO_INCREMENT",
                        Sqlite => "",
                    })
                }
                if d == Postgres && matches!(strategy, Some(GenerateId::Uuid)) {
                    def.push_str(" DEFAULT pg_catalog.gen_random_uuid()")
                }
                def.push_str(" PRIMARY KEY");
                if d == Sqlite && matches!(strategy, Some(GenerateId::Serial)) {
                    def.push_str(" AUTOINCREMENT")
                }
            }
            if required {
                def.push_str(" NOT NULL")
            }
            if let Some(default) = d.default_sql(&f, actual.is_some()) {
                if d == Mysql && matches!(ty.as_str(), "text" | "json") {
                    def.push_str(&format!(" DEFAULT ({default})"))
                } else {
                    def.push_str(&format!(" DEFAULT {default}"))
                }
            } else if required && actual.is_some() && !live.empty_tables.contains(&name) {
                result.unsafe_changes.push(format!("Cannot add required column \"{key}\" to populated table \"{name}\" without a default. The implicit default for the column type{} is unsafe.",if f.field_type.is_text(){" (empty string)"}else{""}))
            }
            if let Some(r) = &f.references {
                let foreign = schema.tables.get(&r.model);
                let target_name = foreign.map_or(&r.model, |x| &x.model_name);
                let column = foreign
                    .and_then(|x| x.fields.get(&r.field))
                    .map_or(r.field.as_str(), |a| a.column_name(&r.field));
                let reference = format!(
                    "REFERENCES {} ({}) ON DELETE {}",
                    qualify(target_name),
                    q(column),
                    r.on_delete.unwrap_or(OnDelete::Cascade).as_str()
                );
                if d == Mysql {
                    // MySQL ignores inline REFERENCES clauses. Add the
                    // constraints after both tables and their keys exist.
                    foreign_keys.push(format!(
                        "ALTER TABLE {target} ADD FOREIGN KEY ({}) {reference}",
                        q(&key)
                    ));
                } else {
                    def.push(' ');
                    def.push_str(&reference);
                }
            }
            if actual.is_some() {
                result
                    .statements
                    .push(format!("ALTER TABLE {target} ADD COLUMN {def}"))
            }
            planned.columns.push(def);
        }
        for idx in wanted {
            let unique = idx.unique == Some(true);
            let same = |x: &LiveIndex| {
                x.table == name && x.columns == idx.columns && x.unique == unique && !x.partial
            };
            if let Some(other) = live
                .indexes
                .iter()
                .find(|i| (d != Mysql || i.table == name) && i.name.eq_ignore_ascii_case(&idx.name))
            {
                if !same(other) {
                    return Err(Error::msg(format!(
                        "Index {} exists with a different definition",
                        idx.name
                    )));
                }
                continue;
            }
            if live.indexes.iter().any(same) {
                continue;
            }
            if let Some(actual) = actual {
                if !live.indexes_known
                    && idx
                        .columns
                        .iter()
                        .all(|key| actual.columns.iter().any(|col| col.name == *key))
                {
                    continue;
                }
                if d == Mysql {
                    mysql_index_fits(live, actual, &idx, &generated)?;
                }
            }
            let cols = idx
                .columns
                .iter()
                .map(|x| q(x))
                .collect::<Vec<_>>()
                .join(", ");
            indexes.push(format!(
                "CREATE {}INDEX {} ON {target} ({cols})",
                if unique { "UNIQUE " } else { "" },
                q(&idx.name)
            ));
            planned.indexes.push(idx);
        }
        if actual.is_none() {
            result.statements.push(format!(
                "CREATE TABLE {target} ({})",
                planned.columns.join(", ")
            ));
            result.to_be_created.push(planned);
        } else if !planned.columns.is_empty() || !planned.indexes.is_empty() {
            result.to_be_added.push(planned)
        }
    }
    if let Some(s) = &live.schema
        && !result.to_be_created.is_empty()
    {
        result
            .statements
            .insert(0, format!("CREATE SCHEMA IF NOT EXISTS {}", q(s)))
    }
    result.statements.extend(indexes);
    result.statements.extend(foreign_keys);
    Ok(result)
}

pub fn match_type(live: &str, field: &DBFieldType, d: SqlDialect) -> bool {
    use DBFieldType::*;
    let name = live
        .split('(')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let ty = name.as_str();
    match (d, field) {
        (Sqlite, String | Enum(_) | StringArray | NumberArray | Json) => ty == "text",
        (Sqlite, Boolean) => matches!(ty, "boolean" | "integer"),
        (Sqlite, Date) => matches!(ty, "date" | "integer"),
        (Sqlite, Number) => matches!(ty, "integer" | "real" | "bigint"),
        (Postgres, String | Enum(_)) => {
            matches!(ty, "text" | "character varying" | "varchar" | "uuid")
        }
        (Postgres, Number) => matches!(
            ty,
            "int4"
                | "int8"
                | "integer"
                | "bigint"
                | "smallint"
                | "numeric"
                | "real"
                | "double precision"
        ),
        (Postgres, Boolean) => matches!(ty, "bool" | "boolean"),
        (Postgres, Date) => matches!(ty, "timestamptz" | "timestamp" | "date"),
        (Postgres, _) => matches!(ty, "json" | "jsonb"),
        (Mysql, String | Enum(_)) => matches!(ty, "text" | "varchar" | "uuid"),
        (Mysql, Number) => matches!(
            ty,
            "integer" | "int" | "bigint" | "smallint" | "decimal" | "float" | "double"
        ),
        (Mysql, Boolean) => matches!(ty, "tinyint" | "boolean"),
        (Mysql, Date) => matches!(ty, "timestamp" | "datetime" | "date"),
        (Mysql, _) => ty == "json",
    }
}

pub fn match_mssql_type(live: &str, field: &DBFieldType) -> bool {
    use DBFieldType::*;
    let name = live.to_ascii_lowercase();
    let ty = name.as_str();
    match field {
        String | Enum(_) => matches!(ty, "varchar" | "nvarchar" | "uniqueidentifier"),
        Number => matches!(
            ty,
            "int" | "bigint" | "smallint" | "decimal" | "float" | "double"
        ),
        Boolean => matches!(ty, "bit" | "smallint"),
        Date => matches!(ty, "datetime2" | "date" | "datetime"),
        _ => matches!(ty, "varchar" | "nvarchar" | "json"),
    }
}
