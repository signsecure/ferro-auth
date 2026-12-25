use super::*;
use std::collections::{BTreeSet, HashSet};
fn column_type(
    d: Dialect,
    s: &Schema,
    m: &Model,
    name: &str,
    col: &str,
    a: &DBFieldAttribute,
) -> String {
    let n = quoted(col);
    let mysql = d == Mysql;
    let integer = if mysql { "int" } else { "integer" };
    let text = || format!("text({n})");
    if a.references.as_ref().is_some_and(|r| r.field == "id") {
        return if s.serial {
            format!("{integer}({n})")
        } else if s.uuid && d == Postgresql {
            format!("uuid({n})")
        } else if mysql {
            format!("varchar({n}, {{ length: 36 }})")
        } else {
            text()
        };
    }
    match &a.field_type {
        DBFieldType::String if mysql => {
            let width = m.width(name).or_else(|| {
                if a.unique == Some(true) || a.sortable == Some(true) || a.index == Some(true) {
                    Some(255)
                } else {
                    a.references.as_ref().map(|_| 36)
                }
            });
            width.map_or_else(text, |w| format!("varchar({n}, {{ length: {w} }})"))
        }
        DBFieldType::String => text(),
        DBFieldType::Enum(v) => {
            let variants = v.iter().map(|v| quoted(v)).collect::<Vec<_>>().join(", ");
            if mysql {
                format!("mysqlEnum({n}, [{variants}])")
            } else {
                format!("text({n}, {{ enum: [{variants}] }})")
            }
        }
        DBFieldType::Boolean if d == Sqlite => format!("integer({n}, {{ mode: \"boolean\" }})"),
        DBFieldType::Boolean => format!("boolean({n})"),
        DBFieldType::Date => match d {
            Sqlite => format!("integer({n}, {{ mode: \"timestamp_ms\" }})"),
            Mysql => format!("timestamp({n}, {{ fsp: 3 }})"),
            _ => format!("timestamp({n})"),
        },
        DBFieldType::Json if d == Postgresql => format!("jsonb({n})"),
        DBFieldType::Json if mysql => format!("json({n})"),
        DBFieldType::StringArray if d == Postgresql => format!("text({n}).array()"),
        DBFieldType::Number | DBFieldType::NumberArray
            if !a.field_type.is_array() || d == Postgresql =>
        {
            let mut t = if a.bigint == Some(true) && d != Sqlite {
                format!("bigint({n}, {{ mode: \"number\" }})")
            } else {
                format!("{integer}({n})")
            };
            if a.field_type.is_array() {
                t.push_str(".array()")
            }
            t
        }
        _ => format!("text({n}, {{ mode: \"json\" }})"),
    }
}
fn schema_var(name: &str) -> String {
    let mut result = String::new();
    let mut cap = false;
    for ch in name.chars() {
        if ch == '_' {
            cap = true;
            continue;
        }
        if !ch.is_ascii_alphanumeric() {
            continue;
        }
        if result.is_empty() && ch.is_ascii_digit() {
            result.push('_')
        }
        result.push(if result.is_empty() {
            ch.to_ascii_lowercase()
        } else if cap {
            ch.to_ascii_uppercase()
        } else {
            ch
        });
        cap = false;
    }
    if result.is_empty() {
        result.push_str("schema")
    }
    if result == "pg" {
        result.push_str("Custom")
    }
    result + "Schema"
}
pub fn generate_drizzle_schema(auth: &BetterAuthOptions, g: &GeneratorOptions) -> Result<String> {
    let s = Schema::new(auth, g)?;
    let d = g.dialect;
    let db = match d {
        Sqlite => "sqlite",
        Mysql => "mysql",
        Postgresql => "pg",
        _ => bail!("unsupported Drizzle dialect"),
    };
    let mut code = String::new();
    let mut imports = BTreeSet::new();
    let mut helpers = BTreeSet::new();
    let table = if let Some(schema) = g.schema_name.as_ref().filter(|_| d == Postgresql) {
        imports.insert("pgSchema".to_string());
        let var = schema_var(schema);
        writeln!(code, "\nexport const {var} = pgSchema({});", quoted(schema))?;
        format!("{var}.table")
    } else {
        let table = format!("{db}Table");
        imports.insert(table.clone());
        table
    };
    let physical = |n: &str| {
        if g.camel_case {
            n.to_owned()
        } else {
            n.to_snake_case()
        }
    };
    for m in s.models.values() {
        let name = &m.name;
        writeln!(
            code,
            "\nexport const {name} = {table}({}, {{",
            quoted(&physical(name))
        )?;
        let id = if s.serial {
            match d {
                Mysql => "int(\"id\").autoincrement().primaryKey()",
                Sqlite => {
                    "integer(\"id\", { mode: \"number\" }).primaryKey({ autoIncrement: true })"
                }
                _ => "integer(\"id\").generatedByDefaultAsIdentity().primaryKey()",
            }
        } else if s.uuid && d == Postgresql {
            helpers.insert("sql");
            "uuid(\"id\").default(sql`pg_catalog.gen_random_uuid()`).primaryKey()"
        } else if d == Mysql {
            "varchar(\"id\", { length: 36 }).primaryKey()"
        } else {
            "text(\"id\").primaryKey()"
        };
        imports.insert(id.split('(').next().unwrap().to_string());
        writeln!(code, "  id: {id},")?;
        let mut indexes = m.indexes.clone();
        for (key, a) in &m.fields {
            let field = a.column_name(key);
            if field == "id" {
                continue;
            }
            let mut ty = column_type(d, &s, m, field, &physical(field), a);
            imports.insert(ty.split('(').next().unwrap().to_owned());
            match &a.default_value {
                Some(FieldDefault::Function(_)) if a.field_type == DBFieldType::Date => {
                    if d == Sqlite {
                        helpers.insert("sql");
                        ty.push_str(
                            ".default(sql`(cast(unixepoch('subsecond') * 1000 as integer))`)",
                        )
                    } else {
                        ty.push_str(".defaultNow()")
                    }
                }
                Some(FieldDefault::Value(v)) if !v.is_null() => {
                    let value = serde_json::to_value(v)?;
                    let value = if let Some(arr) = value.as_array() {
                        format!(
                            "[{}]",
                            arr.iter()
                                .map(ToString::to_string)
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                    } else {
                        value.to_string()
                    };
                    write!(ty, ".default({value})")?;
                }
                _ => {}
            }
            if a.on_update.is_some() && a.field_type == DBFieldType::Date {
                ty.push_str(".$onUpdate(() => new Date())")
            }
            if a.required != Some(false) {
                ty.push_str(".notNull()")
            }
            if a.unique == Some(true) {
                ty.push_str(".unique()")
            } else if a.index == Some(true) {
                indexes.push(ResolvedDBTableIndex {
                    name: get_database_field_index_name(name, field, false),
                    columns: vec![field.into()],
                    unique: None,
                })
            }
            if let Some((other, target)) = s.target(a) {
                let action = a
                    .references
                    .as_ref()
                    .unwrap()
                    .on_delete
                    .unwrap_or_default()
                    .as_str();
                write!(
                    ty,
                    ".references(() => {}.{target}, {{ onDelete: \"{action}\" }})",
                    other.name
                )?;
            }
            writeln!(code, "  {field}: {ty},")?;
        }
        code.push('}');
        if !indexes.is_empty() {
            code.push_str(", (table) => [\n");
            for index in indexes {
                let kind = if index.unique == Some(true) {
                    "uniqueIndex"
                } else {
                    "index"
                };
                imports.insert(kind.to_string());
                let columns = index
                    .columns
                    .iter()
                    .map(|c| format!("table.{c}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                writeln!(code, "  {kind}({}).on({columns}),", quoted(&index.name))?;
            }
            code.push(']');
        }
        code.push_str(");\n");
    }
    if g.joins {
        for m in s.models.values() {
            let name = &m.name;
            let mut relations = vec![];
            let mut keys = HashSet::new();
            let mut many = false;
            for (key, a) in &m.fields {
                let Some((other, col)) = s.target(a) else {
                    continue;
                };
                let multi = s.relations(m, other) > 1;
                let mut k = if multi {
                    key.strip_suffix("Id").unwrap_or(key)
                } else {
                    &other.singular
                }
                .to_owned();
                if keys.contains(&k) {
                    k = key.clone()
                }
                let mut n = 2;
                while !keys.insert(k.clone()) {
                    k = format!("{key}_{n}");
                    n += 1
                }
                let suffix = if multi {
                    format!(", relationName: \"{name}_{key}\"")
                } else {
                    String::new()
                };
                relations.push(format!(
                    "{k}: one({}, {{ fields: [{name}.{}], references: [{}.{col}]{suffix} }})",
                    other.name,
                    a.column_name(key),
                    other.name
                ));
            }
            let mut one = !relations.is_empty();
            for other in s.models.values().filter(|o| o.name != *name) {
                for (key, a) in &other.fields {
                    if s.target(a).is_none_or(|(t, _)| t.name != *name) {
                        continue;
                    }
                    let mut k = other.name.clone();
                    let kind = if a.unique == Some(true) {
                        one = true;
                        "one"
                    } else {
                        many = true;
                        if !g.use_plural {
                            k.push('s')
                        }
                        "many"
                    };
                    let extra = if s.relations(other, m) > 1 {
                        write!(k, "By{}", upper(key))?;
                        format!(", {{ relationName: \"{}_{key}\" }}", other.name)
                    } else {
                        String::new()
                    };
                    relations.push(format!("{k}: {kind}({}{extra})", other.name));
                }
            }
            if !relations.is_empty() {
                helpers.insert("relations");
                let args = match (one, many) {
                    (true, true) => "one, many",
                    (true, false) => "one",
                    _ => "many",
                };
                writeln!(
                    code,
                    "\nexport const {name}Relations = relations({name}, ({{ {args} }}) => ({{\n  {},\n}}));",
                    relations.join(",\n  ")
                )?;
            }
        }
    }
    let mut out = String::new();
    if !helpers.is_empty() {
        writeln!(
            out,
            "import {{ {} }} from \"drizzle-orm\";",
            helpers.into_iter().collect::<Vec<_>>().join(", ")
        )?
    }
    writeln!(
        out,
        "import {{ {} }} from \"drizzle-orm/{db}-core\";",
        imports.into_iter().collect::<Vec<_>>().join(", ")
    )?;
    Ok(out + &code)
}
