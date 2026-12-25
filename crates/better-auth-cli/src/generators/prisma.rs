use super::*;
use regex::Regex;
use std::{collections::HashSet, sync::LazyLock};

fn preamble(g: &GeneratorOptions) -> String {
    let v7 = g.prisma_version.unwrap_or_default() >= 7;
    let provider = if v7 {
        "prisma-client"
    } else {
        "prisma-client-js"
    };
    let url = if v7 {
        ""
    } else if g.dialect == Sqlite {
        "\n  url = \"file:./dev.db\""
    } else {
        "\n  url = env(\"DATABASE_URL\")"
    };
    format!(
        "generator client {{\n  provider = \"{provider}\"\n}}\n\ndatasource db {{\n  provider = {}{url}\n}}\n",
        serde_json::to_string(&g.dialect).unwrap()
    )
}

fn scalar(d: Dialect, s: &Schema, m: &Model, key: &str, a: &DBFieldAttribute) -> Result<String> {
    let field = a.column_name(key);
    let fk = a.references.as_ref().is_some_and(|r| r.field == "id");
    let simple = matches!(d, Sqlite | Mysql);
    let ty = match a.field_type {
        _ if fk && s.serial && d != Mongodb => "Int",
        _ if fk => "String",
        DBFieldType::Number if a.bigint == Some(true) => "BigInt",
        DBFieldType::Number => "Int",
        DBFieldType::Boolean => "Boolean",
        DBFieldType::Date => "DateTime",
        DBFieldType::Json if !simple => "Json",
        DBFieldType::StringArray if !simple => "String[]",
        DBFieldType::NumberArray if !simple => "Int[]",
        _ => "String",
    };
    let mut line = format!("{field} {ty}");
    if a.required == Some(false) && !ty.ends_with("[]") {
        line.push('?')
    }
    if a.unique == Some(true) {
        line.push_str(" @unique")
    }
    match &a.default_value {
        Some(FieldDefault::Function(_)) if key == "createdAt" => line.push_str(" @default(now())"),
        Some(FieldDefault::Value(v))
            if !v.is_null() && !(d == Mysql && matches!(v, DbValue::String(_))) =>
        {
            let mut value = serde_json::to_string(v)?;
            if a.field_type == DBFieldType::Json || (a.field_type.is_array() && simple) {
                value = quoted(&value)
            }
            write!(line, " @default({value})")?;
        }
        _ => {}
    }
    if a.on_update.is_some() && key == "updatedAt" {
        line.push_str(" @updatedAt")
    }
    if fk && s.uuid && d == Postgresql {
        line.push_str(" @db.Uuid")
    }
    if d == Mysql && a.field_type.is_text() && !fk {
        if let Some(width) = m.width(field) {
            write!(line, " @db.VarChar({width})")?
        } else if a.unique != Some(true) && a.references.is_none() {
            line.push_str(" @db.Text")
        }
    }
    Ok(line)
}
fn field_type(line: &str) -> &str {
    line.split_whitespace()
        .nth(1)
        .unwrap_or("")
        .trim_end_matches(['?', '[', ']'])
}
fn first(line: &str) -> &str {
    line.split_whitespace().next().unwrap_or("")
}
fn relation_name(line: &str) -> Option<String> {
    static REL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"@relation\(\s*(?:name\s*:\s*)?("(?:[^"\\]|\\.)+")"#).unwrap()
    });
    REL.captures(line).map(|c| c[1].to_owned())
}
fn foreign_keys(line: &str) -> Vec<&str> {
    static KEYS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"fields\s*:\s*\[([^]]*)\]").unwrap());
    KEYS.captures(line)
        .map(|c| {
            c.get(1)
                .unwrap()
                .as_str()
                .split(',')
                .map(str::trim)
                .collect()
        })
        .unwrap_or_default()
}
fn add_field(lines: &mut Vec<String>, line: String) {
    let pos = lines
        .iter()
        .position(|s| s.trim_start().starts_with("@@"))
        .unwrap_or(lines.len());
    lines.insert(pos, format!("  {line}"))
}
fn merge_index(lines: &mut Vec<String>, idx: &ResolvedDBTableIndex) -> Result<()> {
    let kind = if idx.unique == Some(true) {
        "unique"
    } else {
        "index"
    };
    let prefix = format!("@@{kind}([{}]", idx.columns.join(", "));
    let map = format!("map: {}", quoted(&idx.name));
    let compact = |s: &str| s.split_whitespace().collect::<String>().to_lowercase();
    let mut matching = None;
    for (i, line) in lines
        .iter()
        .enumerate()
        .filter(|(_, s)| s.trim_start().starts_with("@@"))
    {
        let l = compact(line);
        if l.contains(&compact(&map)) {
            ensure!(
                l.starts_with(&compact(&prefix)),
                "Prisma index {:?} does not match the configured fields and uniqueness",
                idx.name
            );
            return Ok(());
        }
        if l == compact(&format!("{prefix})")) {
            matching = Some(i)
        }
    }
    let line = format!("  {prefix}, {map})");
    if let Some(i) = matching {
        lines[i] = line
    } else {
        lines.push(line)
    }
    Ok(())
}

fn merge_fields(
    s: &Schema,
    m: &Model,
    g: &GeneratorOptions,
    lines: &mut Vec<String>,
) -> Result<()> {
    let d = g.dialect;
    if !lines.iter().any(|l| first(l) == "id") {
        let id = match d {
            Mongodb => "String @id @map(\"_id\")",
            _ if s.serial => "Int @id @default(autoincrement())",
            Postgresql if s.uuid => {
                "String @id @default(dbgenerated(\"pg_catalog.gen_random_uuid()\")) @db.Uuid"
            }
            _ => "String @id",
        };
        lines.insert(0, format!("  id {id}"))
    }
    for (key, a) in &m.fields {
        let field = a.column_name(key);
        if field == "id" {
            continue;
        }
        let new = scalar(d, s, m, key, a)?;
        if let Some(line) = lines.iter_mut().find(|l| first(l) == field) {
            if matches!(field_type(line), "Int" | "BigInt")
                && matches!(field_type(&new), "Int" | "BigInt")
            {
                let old = line.split_whitespace().nth(1).unwrap();
                let pos = line.find(field).unwrap() + field.len();
                *line = format!(
                    "{}{}",
                    &line[..pos],
                    line[pos..].replacen(old, new.split_whitespace().nth(1).unwrap(), 1)
                );
            }
            if d == Mysql
                && field_type(line) == "String"
                && let Some(w) = m.width(field)
            {
                static NATIVE: LazyLock<Regex> =
                    LazyLock::new(|| Regex::new(r"\s+@db\.\w+(\([^)]*\))?").unwrap());
                // Match quoted strings before looking for a trailing line comment.
                static COMMENT: LazyLock<Regex> =
                    LazyLock::new(|| Regex::new(r#""(?:\\.|[^"\\])*"|//"#).unwrap());
                let end = COMMENT
                    .find_iter(line)
                    .find(|m| m.as_str() == "//")
                    .map_or(line.len(), |m| m.start());
                let field = line[..end].trim_end();
                let suffix = &line[field.len()..];
                *line = format!("{} @db.VarChar({w}){suffix}", NATIVE.replace(field, ""));
            }
        } else {
            add_field(lines, new)
        }
        if a.index == Some(true)
            && a.unique != Some(true)
            && !lines.iter().any(|l| {
                l.trim_start().starts_with("@@index")
                    && (l.contains(&format!("[{field}]")) || l.contains(&format!("[{field}(")))
            })
        {
            let prefix = if d == Mysql
                && a.field_type == DBFieldType::String
                && !(a.references.is_some() && (s.serial || s.uuid))
            {
                "(length: 191)"
            } else {
                ""
            };
            lines.push(format!("  @@index([{field}{prefix}])"));
        }
        if let Some((target, column)) = s.target(a) {
            let target_type = upper(&target.name);
            if lines
                .iter()
                .any(|l| field_type(l) == target_type && foreign_keys(l).contains(&field))
            {
                continue;
            }
            let multi = s.relations(m, target) > 1;
            let rel = if multi {
                format!("\"{}_{key}\", ", m.name)
            } else {
                String::new()
            };
            let rel_field = if multi {
                key.strip_suffix("Id").unwrap_or(key).into()
            } else {
                target.name.to_lowercase()
            };
            ensure!(
                !lines.iter().any(|l| first(l) == rel_field),
                "relation field {rel_field} is already taken"
            );
            let optional = if a.required == Some(false) { "?" } else { "" };
            let action = a
                .references
                .as_ref()
                .unwrap()
                .on_delete
                .unwrap_or_default()
                .as_str()
                .to_upper_camel_case();
            add_field(
                lines,
                format!(
                    "{rel_field} {target_type}{optional} @relation({rel}fields: [{field}], references: [{column}], onDelete: {action})"
                ),
            );
        }
    }
    for idx in &m.indexes {
        merge_index(lines, idx)?
    }
    if !lines.iter().any(|l| l.trim_start().starts_with("@@map(")) {
        lines.push(format!("  @@map({})", quoted(&m.name)))
    }
    Ok(())
}
fn back_relations(
    s: &Schema,
    g: &GeneratorOptions,
    blocks: &mut IndexMap<String, Vec<String>>,
) -> Result<()> {
    for from in s.models.values() {
        let owner = upper(&from.name);
        for (key, a) in &from.fields {
            let Some((to, _)) = s.target(a) else { continue };
            let target = upper(&to.name);
            let col = a.column_name(key);
            let names: Vec<_> = blocks[&owner]
                .iter()
                .filter(|l| field_type(l) == target && foreign_keys(l).contains(&col))
                .map(|l| (foreign_keys(l).len(), relation_name(l)))
                .collect();
            let exact = names.iter().any(|(n, _)| *n == 1);
            let lines = blocks.get_mut(&target).unwrap();
            let paired: HashSet<_> = lines
                .iter()
                .filter(|l| field_type(l) == owner && foreign_keys(l).is_empty())
                .map(|l| relation_name(l))
                .collect();
            let mut missing = names
                .into_iter()
                .filter(|(n, name)| (!exact || *n == 1) && !paired.contains(name));
            let Some((_, name)) = missing.next() else {
                continue;
            };
            ensure!(
                missing.next().is_none(),
                "Model {owner} has several relations to {target} through {col} without a back-relation"
            );
            let single = a.unique == Some(true);
            let mut field = owner.to_lowercase();
            if !single && !g.use_plural {
                field.push('s')
            }
            if s.relations(from, to) > 1 {
                write!(field, "By{}", upper(key))?
            }
            ensure!(
                !lines.iter().any(|l| first(l) == field),
                "Model {target} needs a back-relation from {owner}, but its field {field} is already taken"
            );
            let suffix = if single { "?" } else { "[]" };
            let attr = name.map(|n| format!(" @relation({n})")).unwrap_or_default();
            add_field(lines, format!("{field} {owner}{suffix}{attr}"))
        }
    }
    Ok(())
}

/// Keep user-defined fields, models, comments, relations and generator blocks in place.
pub fn generate_prisma_schema(
    auth: &BetterAuthOptions,
    g: &GeneratorOptions,
    existing: &str,
) -> Result<Generation> {
    let s = Schema::new(auth, g)?;
    let mut code = if existing.trim().is_empty() {
        preamble(g)
    } else {
        existing.to_owned()
    };
    if g.prisma_version.is_some_and(|v| v >= 7) {
        code = Regex::new(r#"(?m)^(\s*provider\s*=\s*)"prisma-client-js""#)?
            .replace_all(&code, "$1\"prisma-client\"")
            .into_owned();
        code = Regex::new(r"(?m)^[ \t]*url\s*=.*\n")?
            .replace_all(&code, "")
            .into_owned();
    }
    let re = Regex::new(
        r#"(?ms)^[ \t]*model\s+(\w+)\s*\{((?:"(?:\\.|[^"\\])*"|//[^\n]*|[^"/}]|/[^/])*)\}"#,
    )?;
    let mut spans = IndexMap::new();
    let mut blocks = IndexMap::new();
    let mut problems = vec![];
    for c in re.captures_iter(&code) {
        let body = c.get(2).unwrap();
        ensure!(
            !body
                .as_str()
                .lines()
                .any(|l| l.trim_start().starts_with("model ")),
            "malformed Prisma schema"
        );
        spans.insert(c[1].to_owned(), body.range());
        blocks.insert(
            c[1].to_owned(),
            body.as_str()
                .lines()
                .skip_while(|s| s.trim().is_empty())
                .map(String::from)
                .collect::<Vec<_>>(),
        );
    }
    ensure!(
        Regex::new(r"(?m)^[ \t]*model\s+\w+\s*\{")?
            .find_iter(&code)
            .count()
            == blocks.len(),
        "unsupported or malformed Prisma model"
    );
    let original = blocks.clone();
    for m in s.models.values() {
        let name = upper(&m.name);
        let lines = blocks.entry(name.clone()).or_default();
        for line in lines.iter() {
            let field = first(line);
            let ty = field_type(line);
            if field == "id"
                || ty.is_empty()
                || field.starts_with(['/', '@'])
                || original.contains_key(ty)
                || line.contains('@')
                    && ["@default", "@updatedAt", "@relation", "@id", "@ignore"]
                        .iter()
                        .any(|a| line.contains(a))
                || line
                    .split_whitespace()
                    .nth(1)
                    .is_some_and(|t| t.ends_with(['?', ']']))
                || m.fields.iter().any(|(k, a)| a.column_name(k) == field)
            {
                continue;
            }
            problems.push(format!("Column \"{field}\" on table \"{name}\" is required but Better Auth never writes it. Remove it from the Prisma schema or make it optional or defaulted."));
        }
        merge_fields(&s, m, g, lines)?;
    }
    back_relations(&s, g, &mut blocks)?;
    for (name, span) in spans.into_iter().rev() {
        if original[&name] != blocks[&name] {
            code.replace_range(span, &format!("\n{}\n", blocks[&name].join("\n")))
        }
    }
    for (name, lines) in blocks {
        if !original.contains_key(&name) {
            write!(code, "\nmodel {name} {{\n{}\n}}\n", lines.join("\n"))?
        }
    }
    Ok(Generation {
        code,
        schema_problems: problems,
    })
}
