use super::*;

#[test]
fn output_dir() {
    let d = tempdir().unwrap();
    let p = d.path();
    config(p, json!({}));
    fs::create_dir(p.join("schema")).unwrap();
    for (adapter, file) in [
        ("prisma", "schema.prisma"),
        ("drizzle", "auth-schema.ts"),
        ("seaorm", "entities.rs"),
        ("auth-config", "auth.rs"),
    ] {
        success(
            p,
            &[
                "generate",
                "--adapter",
                adapter,
                "--output",
                "schema",
                "--yes",
            ],
        );
        assert!(p.join("schema").join(file).is_file())
    }
    success(
        p,
        &[
            "generate",
            "--adapter",
            "kysely",
            "--output",
            "schema",
            "--yes",
        ],
    );
    assert!(
        fs::read_dir(p.join("schema")).unwrap().any(|p| p
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".sql"))
    )
}
#[test]
fn preview() {
    let d = tempdir().unwrap();
    config(d.path(), json!({}));
    let r = success(d.path(), &["generate", "--adapter", "drizzle", "--dry-run"]);
    assert!(r.contains("+export const user"));
    assert!(!d.path().join("auth-schema.ts").exists())
}
#[test]
fn unsupported() {
    assert!(parse_config(&json!({"adapter":"unsupported"})).is_err())
}
#[test]
fn custom_columns() {
    let code = render(
        json!({"adapter":"drizzle","camelCase":true,"user":{"modelName":"siteUser","fields":{"email":"loginEmail"}}}),
    );
    for expected in [
        "siteUser = sqliteTable(\"siteUser\"",
        "loginEmail: text(\"loginEmail\")",
        "references(() => siteUser.id",
        "fields: [session.userId]",
    ] {
        assert!(code.contains(expected))
    }
}
#[test]
fn no_joins() {
    let code = render(json!({"adapter":"drizzle","experimental":{"joins":false}}));
    assert!(!code.contains("relations("));
    assert!(code.contains(".references("))
}
#[test]
fn schema_name() {
    for dialect in ["sqlite", "mysql", "postgresql"] {
        let code =
            render(json!({"adapter":"drizzle","dialect":dialect,"schemaName":"my-auth-schema"}));
        assert_eq!(
            code.contains("myauthschemaSchema.table"),
            dialect == "postgresql"
        );
        assert_eq!(code.contains("pgSchema("), dialect == "postgresql")
    }
}
#[test]
fn arrays_and_defaults() {
    let code = render(
        json!({"adapter":"drizzle","dialect":"pg","user":{"additionalFields":{
 "roles":{"type":"string[]","defaultValue":["customer"]},"values":{"type":"number[]","defaultValue":[1,2]},
 "message":{"type":"string","defaultValue":"say \"hi\"\\done"},"slug":{"type":"string","index":true,"unique":true}}}}),
    );
    for value in [
        r#".default(["customer"])"#,
        ".default([1, 2])",
        r#".default("say \"hi\"\\done")"#,
        r#"slug: text("slug").notNull().unique()"#,
    ] {
        assert!(code.contains(value), "{value}")
    }
    assert!(!code.contains("slug_uidx"))
}
fn compound(adapter: &str) -> Config {
    parse_config(&json!({"adapter":adapter,"dialect":"mysql","plugins":[{"id":"compound","schema":{"directoryUser":{"modelName":"directory_user","fields":{"connectionId":{"type":"string","fieldName":"connection_id"},"externalId":{"type":"string","fieldName":"external_id"},"status":{"type":["active","suspended"],"fieldName":"provisioning_status"}},"indexes":[{"fields":["connectionId","externalId"],"unique":true},{"fields":["connectionId","status"]}]}}}]})).unwrap()
}
#[test]
fn compound_drizzle() {
    let c = compound("drizzle");
    let code = generate_drizzle_schema(&c.auth, &c.generator).unwrap();
    assert!(code.contains("uniqueIndex(\"directory_user_connection_id_external_id_uidx\").on(table.connection_id, table.external_id)"));
    assert!(code.contains(".on(table.connection_id, table.provisioning_status)"))
}
#[test]
fn compound_prisma() {
    let c = compound("prisma");
    let merge = |src: &str| generate_prisma_schema(&c.auth, &c.generator, src);
    let first = merge("").unwrap().code;
    assert!(first.contains("@@unique([connection_id, external_id], map: \"directory_user_connection_id_external_id_uidx\")"));
    let unnamed = first.replace(
        ", map: \"directory_user_connection_id_external_id_uidx\"",
        "",
    );
    assert_eq!(merge(&unnamed).unwrap().code, first);
    let conflict = first.replace(
        "@@unique([connection_id, external_id]",
        "@@index([connection_id, external_id]",
    );
    assert!(merge(&conflict).is_err());
    let text = first.replace("@db.VarChar(191)", "@db.Text");
    assert!(merge(&text).unwrap().code.contains("@db.VarChar(191)"))
}
#[test]
fn unique_reverse_relation() {
    let code = render(
        json!({"adapter":"drizzle","plugins":[{"id":"p","schema":{"profile":{"fields":{"userId":{"type":"string","unique":true,"references":{"model":"user"}}}}}}]}),
    );
    assert!(code.contains("profile: one(profile)"))
}
#[test]
fn disabled_model() {
    for adapter in ["prisma", "drizzle"] {
        let code = render(
            json!({"adapter":adapter,"usePlural":true,"plugins":[{"id":"p","schema":{"skip":{"modelName":"skippedTable","disableMigration":true,"fields":{"value":"string"}},"emittedTable":{"fields":{"skippedTableId":{"type":"string","references":{"model":"skippedTables"}}}}}}]}),
        );
        assert!(code.contains("skippedTableId"));
        assert!(!code.contains("skippedTables") && !code.contains("SkippedTables"))
    }
}
#[test]
fn json_types() {
    for (dialect, expected) in [
        ("mysql", "json("),
        ("postgresql", "jsonb("),
        ("sqlite", "text("),
    ] {
        let code = render(
            json!({"adapter":"drizzle","dialect":dialect,"user":{"additionalFields":{"preferences":{"type":"json"}}}}),
        );
        assert!(code.contains(&format!("preferences: {expected}")))
    }
    let code = render(
        json!({"adapter":"prisma","dialect":"postgresql","user":{"additionalFields":{"preferences":{"type":"json","defaultValue":{"premiumuser":true}}}}}),
    );
    assert!(code.contains(r#"preferences Json @default("{\"premiumuser\":true}")"#))
}
#[test]
fn prisma_versions() {
    for v in [5, 6, 7] {
        let code = render(json!({"adapter":"prisma","prismaVersion":v}));
        assert_eq!(code.contains("prisma-client-js"), v < 7);
        assert_eq!(code.contains("url ="), v < 7)
    }
}
#[test]
fn schema_problems() {
    let c = parse_config(&json!({"adapter":"prisma"})).unwrap();
    for (field, count) in [
        ("issuer String", 1),
        ("issuer String?", 0),
        ("issuer String @default(\"\")", 0),
    ] {
        let result = generate_prisma_schema(
            &c.auth,
            &c.generator,
            &format!("model Account {{\n id String @id\n {field}\n}}\n"),
        )
        .unwrap();
        assert!(result.code.contains(field));
        assert_eq!(result.schema_problems.len(), count);
        if count > 0 {
            assert!(result.schema_problems[0].contains("Remove it from the Prisma schema"))
        }
    }
}
#[test]
fn numeric_update() {
    for (from, to, big) in [("Int", "BigInt", true), ("BigInt", "Int", false)] {
        let c=parse_config(&json!({"adapter":"prisma","user":{"additionalFields":{"visits":{"type":"number","bigint":big}}}})).unwrap();
        let result = generate_prisma_schema(
            &c.auth,
            &c.generator,
            &format!("model User {{\n id String @id\n visits {from}\n}}\n"),
        )
        .unwrap();
        assert!(result.code.contains(&format!("visits {to}")));
    }
}
#[test]
fn preserve_existing_uuid() {
    let cfg = parse_config(&json!({"generateId":"serial"})).unwrap();
    let code = generate_prisma_schema(
        &cfg.auth,
        &cfg.generator,
        "model User {\n  id String @id @db.Uuid\n}\n",
    )
    .unwrap()
    .code;
    assert!(code.contains("id String @id @db.Uuid"))
}
fn relation(back: &str, owner: &str) -> anyhow::Result<Generation> {
    let text = format!(
        "model User {{\n  id String @id\n  {back}\n}}\nmodel Session {{\n  id String @id\n  userId String\n  {owner}\n}}\n"
    );
    generate_prisma_schema(&Default::default(), &Default::default(), &text)
}
#[test]
fn existing_back() {
    for (back, owner) in [
        (
            "mySessions Session[]",
            "user User @relation(fields: [userId], references: [id])",
        ),
        (
            "other Session[] @relation()",
            "user User @relation(fields: [userId], references: [id])",
        ),
        (
            "active Session[] @relation(\"SessionUser\")",
            "user User @relation(\"SessionUser\", fields: [userId], references: [id])",
        ),
    ] {
        let code = relation(back, owner).unwrap().code;
        assert!(code.contains(back));
        assert!(!code.contains("sessions Session[]"))
    }
}
#[test]
fn named_back() {
    let code = relation(
        "",
        "user User @relation(\"UserSessions\", fields: [userId], references: [id])",
    )
    .unwrap()
    .code;
    assert!(code.contains("sessions Session[] @relation(\"UserSessions\")"))
}
#[test]
fn conflicting_back() {
    assert!(
        relation(
            "sessions String",
            "user User @relation(\"Named\", fields: [userId], references: [id])"
        )
        .is_err()
    )
}
#[test]
fn composite_pairing() {
    let owner = "a User @relation(\"A\", fields: [userId, x], references: [id, x])\n  b User @relation(\"B\", fields: [userId, y], references: [id, y])";
    assert!(relation("", owner).is_err());
    let paired = relation("existing Session[] @relation(\"A\")", owner)
        .unwrap()
        .code;
    assert!(paired.contains("sessions Session[] @relation(\"B\")"));
    let exact = relation(
        "",
        &format!("{owner}\n  user User @relation(\"Exact\", fields: [userId], references: [id])"),
    )
    .unwrap()
    .code;
    assert!(exact.contains("sessions Session[] @relation(\"Exact\")"));
}
#[test]
fn prisma_postgresql() {
    let code = render(json!({"adapter":"prisma","dialect":"postgresql"}));
    assert!(code.to_lowercase().contains("model user"));
    assert!(code.contains("provider = \"postgresql\""));
}
#[test]
fn drizzle_postgresql() {
    let code = render(json!({"adapter":"drizzle","dialect":"postgresql"}));
    assert!(code.to_lowercase().contains("export const user"));
}
#[test]
fn sql_postgresql() {
    let code = render(json!({"adapter":"sql","dialect":"postgresql"}));
    assert!(code.to_lowercase().contains("create table"));
}
#[test]
fn prisma_mysql() {
    let code = render(json!({"adapter":"prisma","dialect":"mysql"}));
    assert!(code.to_lowercase().contains("model user"));
    assert!(code.contains("provider = \"mysql\""));
}
#[test]
fn drizzle_mysql() {
    let code = render(json!({"adapter":"drizzle","dialect":"mysql"}));
    assert!(code.to_lowercase().contains("export const user"));
}
#[test]
fn sql_mysql() {
    let code = render(json!({"adapter":"sql","dialect":"mysql"}));
    assert!(code.to_lowercase().contains("create table"));
}
#[test]
fn prisma_sqlite() {
    let code = render(json!({"adapter":"prisma","dialect":"sqlite"}));
    assert!(code.to_lowercase().contains("model user"));
    assert!(code.contains("provider = \"sqlite\""));
}
#[test]
fn drizzle_sqlite() {
    let code = render(json!({"adapter":"drizzle","dialect":"sqlite"}));
    assert!(code.to_lowercase().contains("export const user"));
}
#[test]
fn sql_sqlite() {
    let code = render(json!({"adapter":"sql","dialect":"sqlite"}));
    assert!(code.to_lowercase().contains("create table"));
}
#[test]
fn prisma_mongodb() {
    let code = render(json!({"adapter":"prisma","dialect":"mongodb"}));
    assert!(code.to_lowercase().contains("model user"));
    assert!(code.contains("provider = \"mongodb\""));
}
#[test]
fn prisma_cockroachdb() {
    let code = render(json!({"adapter":"prisma","dialect":"cockroachdb"}));
    assert!(code.to_lowercase().contains("model user"));
    assert!(code.contains("provider = \"cockroachdb\""));
}

#[test]
fn named_unique_back_with_escaped_name() {
    let config=parse_config(&json!({"adapter":"prisma","plugins":[{"id":"profile","schema":{"profile":{"fields":{"userId":{"type":"string","unique":true,"references":{"model":"user","field":"id"}}}}}}]})).unwrap();
    let owning = r#"model Profile {
  id String @id
  userId String @unique
  user User @relation("User \"Profile\"", fields: [userId], references: [id])
}
"#;
    let code = generate_prisma_schema(&config.auth, &config.generator, owning)
        .unwrap()
        .code;
    assert!(code.contains(r#"profile Profile? @relation("User \"Profile\"")"#));
    let custom = code.replace("profile Profile?", "customName Profile?");
    assert_eq!(
        generate_prisma_schema(&config.auth, &config.generator, &custom)
            .unwrap()
            .code,
        custom
    );
}
#[test]
fn compound_back_paired_by_name() {
    let code=relation("userSessions Session[] @relation(\"UserSessions\")","user User @relation(\"UserSessions\", fields: [tenantId, userId], references: [tenantId, id])").unwrap().code;
    assert_eq!(code.matches(" Session[]").count(), 1);
    assert!(code.contains("userSessions Session[]"));
}
#[test]
fn another_relation_can_share_foreign_key() {
    let code=relation("",r#"tenantMember TenantMember? @relation("SessionTenantMember", fields: [tenantId, userId], references: [tenantId, userId])
  user User @relation("UserSessions", fields: [userId], references: [id])"#).unwrap().code;
    assert!(code.contains(r#"sessions Session[] @relation("UserSessions")"#));
    assert_eq!(code.matches(" Session[]").count(), 1);
}
#[test]
fn unrelated_named_back_does_not_hide_missing_relation() {
    for back in [
        r#"alternate Session[] @relation("Alternate")"#,
        r#"alternate Session[] @relation(name: "Alternate")"#,
    ] {
        let code = relation(
            back,
            "user User @relation(fields: [userId], references: [id])",
        )
        .unwrap()
        .code;
        assert!(code.contains("sessions Session[]"));
        assert!(code.contains(back));
    }
}
#[test]
fn custom_and_plural_back_names_are_preserved() {
    for (model, plural, ty) in [
        ("customSession", false, "CustomSession"),
        ("session", true, "Sessions"),
    ] {
        let cfg = parse_config(
            &json!({"adapter":"prisma","usePlural":plural,"session":{"modelName":model}}),
        )
        .unwrap();
        let user = if plural { "Users" } else { "User" };
        let text = format!(
            "model {user} {{\n id String @id\n custom {ty}[] @relation(\"Logins\")\n}}\nmodel {ty} {{\n id String @id\n userId String\n user {user} @relation(\"Logins\", fields: [userId], references: [id])\n}}\n"
        );
        let code = generate_prisma_schema(&cfg.auth, &cfg.generator, &text)
            .unwrap()
            .code;
        assert!(code.contains(&format!("custom {ty}[] @relation(\"Logins\")")));
        assert_eq!(code.matches(&format!(" {ty}[]")).count(), 1);
        assert_eq!(
            generate_prisma_schema(&cfg.auth, &cfg.generator, &code)
                .unwrap()
                .code,
            code
        );
    }
}
#[test]
fn drizzle_prevents_key_collisions_in_both_orders() {
    for keys in [["owner", "ownerId"], ["ownerId", "owner"]] {
        let mut fields = json!({});
        for key in keys {
            fields[key] = json!({"type":"string","required":false,"references":{"model":"user","field":"id","onDelete":"set null"}})
        }
        let code = render(
            json!({"adapter":"drizzle","plugins":[{"id":"collide","schema":{"project":{"fields":fields}}}]}),
        );
        for key in keys {
            assert!(code.contains(&format!("relationName: \"project_{key}\"")))
        }
        let keys = code
            .split("export const projectRelations")
            .nth(1)
            .unwrap()
            .lines()
            .filter(|s| s.contains(": one(user,"))
            .map(|s| s.trim().split(':').next().unwrap())
            .collect::<std::collections::HashSet<_>>();
        assert_eq!(keys.len(), 2);
    }
}
#[test]
fn rejects_duplicate_table_and_field_indexes() {
    let c=parse_config(&json!({"adapter":"drizzle","plugins":[{"id":"directory","schema":{"directoryUser":{"fields":{"subject":{"type":"string","index":true}},"indexes":[{"fields":["subject"]}]}}}]})).unwrap();
    let err = generate_drizzle_schema(&c.auth, &c.generator).unwrap_err();
    assert!(
        err.to_string().contains("directoryUser_subject_idx"),
        "{err}"
    );
}
#[test]
fn drizzle_imports_mysql_enum_only_when_used() {
    let mut c = json!({"adapter":"drizzle","dialect":"mysql"});
    assert!(!render(c.clone()).contains("mysqlEnum"));
    c["user"] = json!({"additionalFields":{"role":{"type":["admin","user","guest"]}}});
    let code = render(c);
    assert!(code.contains(r#"role: mysqlEnum("role", ["admin", "user", "guest"]).notNull()"#));
    assert!(
        code.lines()
            .any(|line| line.starts_with("import") && line.contains("mysqlEnum"))
    );
}
#[test]
fn prisma_array_and_object_json_defaults() {
    let code = render(
        json!({"adapter":"prisma","dialect":"postgresql","user":{"additionalFields":{"tags":{"type":"json","defaultValue":["a","b"]},"prefs":{"type":"json","defaultValue":{"nested":true}}}}}),
    );
    assert!(
        code.contains(r#"tags Json @default("[\"a\",\"b\"]")"#),
        "{code}"
    );
    assert!(code.contains(r#"prefs Json @default("{\"nested\":true}")"#));
}
#[test]
fn prisma_defaults_to_required() {
    let code = render(
        json!({"adapter":"prisma","user":{"additionalFields":{"team":"string","visits":"number","enabled":"boolean","joined":"date"}}}),
    );
    for field in [
        "team String",
        "visits Int",
        "enabled Boolean",
        "joined DateTime",
    ] {
        assert!(code.lines().any(|s| s.trim() == field), "{field}")
    }
}
#[test]
fn unsupported_types_fail_before_migration() {
    assert!(
        parse_config(
            &json!({"adapter":"kysely","user":{"additionalFields":{"bad":{"type":"unsupported"}}}})
        )
        .is_err()
    );
}
#[test]
fn short_cwd_with_custom_output() {
    let root = tempdir().unwrap();
    let cwd = root.path().join("project");
    fs::create_dir(&cwd).unwrap();
    config(&cwd, json!({}));
    success(
        root.path(),
        &[
            "generate",
            "-c",
            "project",
            "--output",
            "schema.ts",
            "--adapter",
            "drizzle",
            "-y",
        ],
    );
    assert!(cwd.join("schema.ts").exists());
    assert!(!root.path().join("schema.ts").exists())
}

#[test]
fn seaorm_relations_indexes_and_rust_names() {
    let code = render(
        json!({"adapter":"seaorm","schemaName":"auth","user":{"modelName":"type","additionalFields":{
        "self":"string","super":"string","crate":"string","match":"string","gen":"string"
    }},"session":{"additionalFields":{"Self":"string"}}}),
    );
    for part in [
        r#"schema_name = "auth""#,
        "pub mod r#type",
        "pub db_self:",
        "pub db_super:",
        "pub db_crate:",
        "pub r#match:",
        "pub r#gen:",
        r#"belongs_to = "super::r#type::Entity""#,
        r#"from = "Column::UserId""#,
        r#"to = "super::r#type::Column::Id""#,
        "impl Related<super::r#type::Entity> for Entity",
        "Relation::UserId.def()",
        "// index: session(userId)",
    ] {
        assert!(code.contains(part), "missing {part}\n{code}");
    }
    for invalid in ["r#self", "r#super", "r#crate", "r#Self"] {
        assert!(!code.contains(invalid));
    }
    let c = compound("seaorm");
    let code = generate_seaorm_schema(&c.auth, &c.generator).unwrap();
    assert!(code.contains(r#"columns: ["connection_id", "external_id"], unique: true"#));
}
#[test]
fn seaorm_rejects_normalized_field_collisions() {
    for fields in [
        json!({"extraField":"string","extra_field":"string"}),
        json!({"self":"string","db_self":"string"}),
    ] {
        let c =
            parse_config(&json!({"adapter":"seaorm","user":{"additionalFields":fields}})).unwrap();
        let e = generate_seaorm_schema(&c.auth, &c.generator).unwrap_err();
        assert!(e.to_string().contains("duplicate SeaORM field"));
    }
}
#[test]
fn seaorm_ambiguous_relations_keep_both_foreign_keys() {
    let code = render(
        json!({"adapter":"seaorm","plugins":[{"id":"project","schema":{"project":{"fields":{
            "ownerId":{"type":"string","references":{"model":"user"}},
            "editorId":{"type":"string","references":{"model":"user","onDelete":"restrict"}}
        }}}}]}),
    );
    let project = code
        .split("pub mod project {")
        .nth(1)
        .unwrap()
        .split("pub mod ")
        .next()
        .unwrap();
    assert_eq!(project.matches("belongs_to").count(), 2);
    assert!(project.contains("Column::OwnerId") && project.contains("Column::EditorId"));
    assert!(!project.contains("impl Related<super::user::Entity>"));
}
#[test]
fn prisma_native_annotation_precedes_trailing_comment() {
    let c = compound("prisma");
    let merge = |src: &str| {
        generate_prisma_schema(&c.auth, &c.generator, src)
            .unwrap()
            .code
    };
    let commented = merge("").replace(
        "@db.VarChar(191)",
        r#"@default("https://site") @db.Text // keep @db.Text"#,
    );
    let code = merge(&commented);
    assert!(code.contains(r#"@default("https://site") @db.VarChar(191) // keep @db.Text"#));
    assert_eq!(merge(&code), code);
}
#[test]
fn prisma_merges_one_line_models_and_preserves_unrelated_models() {
    let c = parse_config(&json!({"adapter":"prisma"})).unwrap();
    let merge = |src: &str| {
        generate_prisma_schema(&c.auth, &c.generator, src)
            .unwrap()
            .code
    };
    let code = merge("model Tiny { id String @id }\nmodel User { id String @id }\n");
    assert!(code.contains("model Tiny { id String @id }"));
    assert_eq!(code.matches("model User {").count(), 1);
    assert!(code.contains("email String @unique"));
    assert_eq!(merge(&code), code);
}
