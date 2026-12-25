use anyhow::{Result, bail, ensure};
use better_auth_adapters::{SqlDialect, get_migrations};
use better_auth_core::{
    db::{database_index::*, *},
    types::{BetterAuthOptions, GenerateId},
};
use clap::ValueEnum;
use heck::{ToSnakeCase, ToUpperCamelCase};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use std::fmt::Write;
mod drizzle;
mod prisma;
pub use drizzle::generate_drizzle_schema;
pub use prisma::generate_prisma_schema;

#[derive(Debug, Clone, Copy, Default, ValueEnum, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Dialect {
    #[default]
    Sqlite,
    #[value(alias = "pg", alias = "postgres")]
    #[serde(alias = "pg", alias = "postgres")]
    Postgresql,
    Mysql,
    Mongodb,
    Cockroachdb,
}
use Dialect::*;
impl Dialect {
    pub fn sql(self) -> Result<SqlDialect> {
        Ok(match self {
            Sqlite => SqlDialect::Sqlite,
            Mysql => SqlDialect::Mysql,
            Postgresql | Cockroachdb => SqlDialect::Postgres,
            Mongodb => bail!("MongoDB requires Prisma"),
        })
    }
}
#[derive(Debug, Clone, Copy, Default, ValueEnum, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Adapter {
    #[default]
    #[value(alias = "kysely")]
    #[serde(alias = "kysely")]
    Sql,
    Drizzle,
    Prisma,
    Seaorm,
    #[value(name = "auth-config")]
    #[serde(rename = "auth-config")]
    AuthConfig,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct GeneratorOptions {
    pub adapter: Adapter,
    pub dialect: Dialect,
    pub use_plural: bool,
    pub camel_case: bool,
    pub joins: bool,
    pub schema_name: Option<String>,
    pub prisma_version: Option<u32>,
}
impl Default for GeneratorOptions {
    fn default() -> Self {
        Self {
            adapter: Adapter::Sql,
            dialect: Sqlite,
            use_plural: false,
            camel_case: false,
            joins: true,
            schema_name: None,
            prisma_version: None,
        }
    }
}
#[derive(Default, Debug)]
pub struct Generation {
    pub code: String,
    pub schema_problems: Vec<String>,
}
pub fn generate_schema(
    auth: &BetterAuthOptions,
    g: &GeneratorOptions,
    existing: &str,
) -> Result<Generation> {
    let code = match g.adapter {
        Adapter::Sql => generate_kysely_schema(auth, g.dialect)?,
        Adapter::Drizzle => generate_drizzle_schema(auth, g)?,
        Adapter::Prisma => return generate_prisma_schema(auth, g, existing),
        Adapter::Seaorm => generate_seaorm_schema(auth, g)?,
        Adapter::AuthConfig => generate_auth_config(auth)?,
    };
    Ok(Generation {
        code,
        ..Default::default()
    })
}
pub fn generate_kysely_schema(auth: &BetterAuthOptions, dialect: Dialect) -> Result<String> {
    Ok(get_migrations(auth, dialect.sql()?, &[])?.compile_migrations())
}
pub use generate_kysely_schema as generate_sql_schema;

struct Model {
    name: String,
    singular: String,
    fields: DBFields,
    indexes: Vec<ResolvedDBTableIndex>,
}
impl Model {
    fn width(&self, col: &str) -> Option<usize> {
        get_database_index_string_length(
            col,
            BoundedDatabaseIndexDialect::Mysql,
            &self.fields,
            &self.indexes,
        )
    }
}
struct Schema {
    models: IndexMap<String, Model>,
    serial: bool,
    uuid: bool,
}
fn identifier(s: &str) -> Result<()> {
    ensure!(
        s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'),
        "Invalid schema identifier {s:?}"
    );
    Ok(())
}
fn upper(s: &str) -> String {
    let mut name = s.to_owned();
    if let Some(c) = name.get_mut(..1) {
        c.make_ascii_uppercase()
    }
    name
}
fn quoted(s: &str) -> String {
    serde_json::to_string(s).unwrap()
}
impl Schema {
    fn new(auth: &BetterAuthOptions, g: &GeneratorOptions) -> Result<Self> {
        let mut tables = get_auth_tables(auth)?;
        tables.retain(|_, t| t.disable_migrations != Some(true));
        let mut names = std::collections::HashSet::new();
        for t in tables.values_mut() {
            if g.use_plural {
                t.model_name.push('s')
            }
            identifier(&t.model_name)?;
            ensure!(
                names.insert(t.model_name.to_ascii_lowercase()),
                "duplicate model"
            );
            let mut cols = std::collections::HashSet::new();
            for (key, f) in &t.fields {
                identifier(key)?;
                identifier(f.column_name(key))?;
                ensure!(cols.insert(f.column_name(key)), "duplicate column")
            }
        }
        let indexes = resolve_database_schema_indexes(
            &tables
                .values()
                .map(|t| DBTableIndexSource {
                    fields: &t.fields,
                    indexes: t.indexes.as_deref(),
                    table_name: &t.model_name,
                })
                .collect::<Vec<_>>(),
        )?;
        let models = tables
            .into_iter()
            .map(|(key, t)| {
                let name = t.model_name;
                let singular = if g.use_plural {
                    name[..name.len() - 1].to_owned()
                } else {
                    name.clone()
                };
                let indexes = indexes.get(&name).cloned().unwrap_or_default();
                (
                    key,
                    Model {
                        name,
                        singular,
                        fields: t.fields,
                        indexes,
                    },
                )
            })
            .collect();
        Ok(Self {
            models,
            serial: matches!(auth.advanced.database.generate_id, Some(GenerateId::Serial)),
            uuid: matches!(auth.advanced.database.generate_id, Some(GenerateId::Uuid)),
        })
    }
    fn target(&self, f: &DBFieldAttribute) -> Option<(&Model, &str)> {
        let r = f.references.as_ref()?;
        let m = self.models.get(&r.model).or_else(|| {
            self.models
                .values()
                .find(|m| m.name == r.model || m.singular == r.model)
        })?;
        let col = m
            .fields
            .iter()
            .find(|(k, _)| **k == r.field)
            .map_or("id", |(k, a)| a.column_name(k));
        Some((m, col))
    }
    fn relations(&self, from: &Model, to: &Model) -> usize {
        from.fields
            .values()
            .filter(|a| self.target(a).is_some_and(|(m, _)| m.name == to.name))
            .count()
    }
}
pub fn generate_auth_config(auth: &BetterAuthOptions) -> Result<String> {
    let app = auth.app_name.as_deref().unwrap_or("Better Auth");
    let mut src = format!(
        "use better_auth_core::types::BetterAuthOptions;\n\npub fn auth_options() -> BetterAuthOptions {{\n    BetterAuthOptions {{\n        app_name: Some({app:?}.into()),\n"
    );
    if let Some(url) = &auth.base_url {
        let better_auth_core::types::BaseUrlConfig::Static(url) = url else {
            bail!("Dynamic base URLs require manual configuration")
        };
        writeln!(src, "        base_url: Some({url:?}.into()),")?;
    }
    if let Some(path) = &auth.base_path {
        writeln!(src, "        base_path: Some({path:?}.into()),")?;
    }
    let p = &auth.email_and_password;
    let mut settings = String::new();
    macro_rules! field {
        ($key:ident) => {
            if let Some(value) = p.$key {
                writeln!(settings, "            {}: Some({value}),", stringify!($key))?;
            }
        };
    }
    field!(enabled);
    field!(require_email_verification);
    field!(disable_sign_up);
    field!(min_password_length);
    field!(max_password_length);
    if !settings.is_empty() {
        writeln!(
            src,
            "        email_and_password: better_auth_core::types::EmailAndPasswordOptions {{\n{settings}            ..Default::default()\n        }},"
        )?;
    }
    src.push_str("        secret: std::env::var(\"BETTER_AUTH_SECRET\").ok(),\n        ..Default::default()\n    }\n}\n");
    Ok(src)
}
fn rust_name(name: &str) -> String {
    let snake = name.to_snake_case();
    match snake.as_str() {
        "self" | "super" | "crate" => format!("db_{snake}"),
        "" => "db_field".into(),
        "as" | "break" | "const" | "continue" | "else" | "enum" | "extern" | "false" | "fn"
        | "for" | "if" | "impl" | "in" | "let" | "loop" | "match" | "mod" | "move" | "mut"
        | "pub" | "ref" | "return" | "static" | "struct" | "trait" | "true" | "type" | "unsafe"
        | "use" | "where" | "while" | "async" | "await" | "dyn" | "abstract" | "become" | "box"
        | "do" | "final" | "macro" | "override" | "priv" | "typeof" | "unsized" | "virtual"
        | "yield" | "try" | "gen" => format!("r#{snake}"),
        _ if snake.starts_with(|c: char| c.is_ascii_digit()) => format!("db_{snake}"),
        _ => snake,
    }
}
fn column_variant(name: &str) -> String {
    rust_name(name)
        .trim_start_matches("r#")
        .to_upper_camel_case()
}

pub fn generate_seaorm_schema(auth: &BetterAuthOptions, g: &GeneratorOptions) -> Result<String> {
    let s = Schema::new(auth, g)?;
    let mut out = String::new();
    let mut modules = std::collections::HashSet::new();
    let schema = if let Some(name) = &g.schema_name {
        identifier(name)?;
        format!(", schema_name = {name:?}")
    } else {
        String::new()
    };
    for m in s.models.values() {
        let module = rust_name(&m.name);
        ensure!(
            modules.insert(module.clone()),
            "duplicate SeaORM module {module}"
        );
        let mut fields = std::collections::HashSet::from([String::from("Id")]);
        let mut relations = String::new();
        let mut related = String::new();
        let table = &m.name;
        let id = if s.serial {
            "i32"
        } else if s.uuid && g.dialect == Postgresql {
            "Uuid"
        } else {
            "String"
        };
        writeln!(
            out,
            "pub mod {module} {{\n    use sea_orm::entity::prelude::*;\n    #[derive(Clone, Debug, PartialEq, DeriveEntityModel)]\n    #[sea_orm(table_name = \"{table}\"{schema})]\n    pub struct Model {{\n        #[sea_orm(primary_key, auto_increment = {})]\n        pub id: {id},",
            s.serial
        )?;
        for (key, a) in &m.fields {
            let name = a.column_name(key);
            if key == "id" && name == "id" {
                continue;
            }
            let field = rust_name(name);
            let variant = column_variant(name);
            ensure!(
                fields.insert(variant.clone()),
                "duplicate SeaORM field {table}.{field}"
            );
            if a.index == Some(true) && a.unique != Some(true) {
                writeln!(out, "        // index: {table}({name})")?;
            }
            if let Some((target, column)) = s.target(a) {
                let module = rust_name(&target.name);
                let to = column_variant(column);
                let action = a
                    .references
                    .as_ref()
                    .unwrap()
                    .on_delete
                    .unwrap_or_default()
                    .as_str()
                    .to_upper_camel_case();
                writeln!(
                    relations,
                    "        #[sea_orm(belongs_to = \"super::{module}::Entity\", from = \"Column::{variant}\", to = \"super::{module}::Column::{to}\", on_delete = \"{action}\")]\n        {variant},"
                )?;
                // Multiple foreign keys to one target have no unambiguous Related::to().
                if s.relations(m, target) == 1 {
                    writeln!(
                        related,
                        "    impl Related<super::{module}::Entity> for Entity {{\n        fn to() -> RelationDef {{ Relation::{variant}.def() }}\n    }}"
                    )?;
                }
            }
            let ty = if a.references.as_ref().is_some_and(|r| r.field == "id") {
                id
            } else {
                match a.field_type {
                    DBFieldType::Number if a.bigint == Some(true) => "i64",
                    DBFieldType::Number => "i32",
                    DBFieldType::Boolean => "bool",
                    DBFieldType::Date => "DateTimeUtc",
                    DBFieldType::Json | DBFieldType::StringArray | DBFieldType::NumberArray => {
                        "Json"
                    }
                    _ => "String",
                }
            };
            let ty = if a.required == Some(false) {
                format!("Option<{ty}>")
            } else {
                ty.into()
            };
            let unique = if a.unique == Some(true) {
                ", unique"
            } else {
                ""
            };
            writeln!(
                out,
                "        #[sea_orm(column_name = \"{name}\"{unique})]\n        pub {field}: {ty},"
            )?;
        }
        out.push_str("    }\n");
        for idx in &m.indexes {
            writeln!(
                out,
                "    // index: {:?}, columns: {:?}, unique: {}",
                idx.name,
                idx.columns,
                idx.unique.unwrap_or(false)
            )?;
        }
        writeln!(
            out,
            "    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]\n    pub enum Relation {{\n{relations}    }}\n{related}    impl ActiveModelBehavior for ActiveModel {{}}\n}}"
        )?;
    }
    Ok(out)
}
