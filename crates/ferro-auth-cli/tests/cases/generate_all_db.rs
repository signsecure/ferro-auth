use super::*;

fn normalize_drizzle(code: &str) -> String {
    let mut code = code
        .replace("/* @__PURE__ */", "")
        .split_whitespace()
        .collect::<String>();
    for end in [")", "}", "]"] {
        code = code.replace(&format!(",{end}"), end)
    }
    regex::Regex::new(r"import\{([^}]+)\}")
        .unwrap()
        .replace_all(&code, |c: &regex::Captures| {
            let mut names = c[1].split(',').collect::<Vec<_>>();
            names.sort();
            format!("import{{{}}}", names.join(","))
        })
        .into_owned()
}
fn normalize_prisma(code: &str) -> Vec<String> {
    let mut lines = vec![];
    let mut unique = vec![];
    for l in code.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if l.ends_with(" @unique") {
            unique.push(format!(
                "@@unique([{}])",
                l.split_whitespace().next().unwrap()
            ))
        }
        if l.starts_with("@@") || l == "}" {
            lines.append(&mut unique)
        }
        lines.push(l.trim_end_matches(" @unique").split_whitespace().collect())
    }
    lines
}
// The upstream snapshots pin upstream columns: Rust adds `twoFactor.lastTotpStep` and makes `passkey.credentialID` unique.
fn upstream_plugin(plugin: &mut Value) {
    let schema = match plugin.as_str() {
        Some("two-factor") => json!({
            "user":{"fields":{
                "twoFactorEnabled":{"type":"boolean","required":false,"defaultValue":false}
            }},
            "twoFactor":{"fields":{
                "secret":{"type":"string","index":true},
                "backupCodes":"string",
                "userId":{"type":"string","index":true,"references":{"model":"user","field":"id"}},
                "verified":{"type":"boolean","required":false,"defaultValue":true},
                "failedVerificationCount":{"type":"number","required":false,"defaultValue":0},
                "lockedUntil":{"type":"date","required":false}
            }}
        }),
        Some("passkey") => json!({
            "passkey":{"fields":{
                "name":{"type":"string","required":false},
                "publicKey":"string",
                "userId":{"type":"string","index":true,"references":{"model":"user","field":"id"}},
                "credentialID":{"type":"string","index":true},
                "counter":"number",
                "deviceType":"string",
                "backedUp":"boolean",
                "transports":{"type":"string","required":false},
                "createdAt":{"type":"date","required":false},
                "aaguid":{"type":"string","required":false}
            }}
        }),
        _ => return,
    };
    *plugin = json!({"id":plugin,"schema":schema});
}
fn snapshot(mut config: Value, expected: &str) {
    if let Some(plugins) = config.get_mut("plugins").and_then(Value::as_array_mut) {
        plugins.iter_mut().for_each(upstream_plugin);
    }
    let c = parse_config(&config).unwrap();
    let generated = generate_schema(&c.auth, &c.generator, "").unwrap();
    if c.generator.adapter == Adapter::Prisma {
        assert_eq!(
            normalize_prisma(&generated.code),
            normalize_prisma(expected)
        );
        let merged = generate_schema(&c.auth, &c.generator, expected).unwrap();
        assert_eq!(merged.code, expected);
        assert!(
            merged.schema_problems.is_empty(),
            "{:?}",
            merged.schema_problems
        );
    } else {
        let actual = normalize_drizzle(&generated.code);
        let expected = normalize_drizzle(expected);
        if actual != expected {
            let i = actual
                .bytes()
                .zip(expected.bytes())
                .position(|(a, b)| a != b)
                .unwrap_or(actual.len().min(expected.len()));
            panic!(
                "Drizzle mismatch at {i}\nactual {}\nexpected {}",
                &actual[i.saturating_sub(30)..(i + 100).min(actual.len())],
                &expected[i.saturating_sub(30)..(i + 100).min(expected.len())]
            )
        }
    }
}
#[test]
fn auth_schema_drizzle_use_plural_duplicate_relations_txt() {
    snapshot(serde_json::from_str(r#"{"adapter":"drizzle","dialect":"sqlite","usePlural":true,"plugins":[{"id":"duplicate","schema":{"test":{"fields":{"userId":{"type":"string","required":false,"references":{"model":"user","field":"id","onDelete":"set null"}},"managerId":{"type":"string","required":false,"references":{"model":"user","field":"id","onDelete":"set null"}}}}}}]}"#).unwrap(),include_str!("../snapshots/auth-schema-drizzle-use-plural-duplicate-relations.txt"));
}
#[test]
fn auth_schema_drizzle_use_plural_txt() {
    snapshot(
        serde_json::from_str(r#"{"adapter":"drizzle","dialect":"postgresql","usePlural":true}"#)
            .unwrap(),
        include_str!("../snapshots/auth-schema-drizzle-use-plural.txt"),
    );
}
#[test]
fn auth_schema_duplicate_relations_txt() {
    snapshot(serde_json::from_str(r#"{"adapter":"drizzle","dialect":"sqlite","plugins":[{"id":"duplicate","schema":{"test":{"fields":{"userId":{"type":"string","required":false,"references":{"model":"user","field":"id","onDelete":"set null"}},"managerId":{"type":"string","required":false,"references":{"model":"user","field":"id","onDelete":"set null"}}}}}}]}"#).unwrap(),include_str!("../snapshots/auth-schema-duplicate-relations.txt"));
}
#[test]
fn auth_schema_multi_relation_txt() {
    snapshot(serde_json::from_str(r#"{"adapter":"drizzle","dialect":"sqlite","plugins":[{"id":"multiple","schema":{"project":{"fields":{"ownerId":{"type":"string","required":false,"references":{"model":"user","field":"id","onDelete":"set null"}},"sessionId":{"type":"string","required":false,"references":{"model":"session","field":"id","onDelete":"set null"}}}}}}]}"#).unwrap(),include_str!("../snapshots/auth-schema-multi-relation.txt"));
}
#[test]
fn auth_schema_mysql_enum_txt() {
    snapshot(serde_json::from_str(r#"{"adapter":"drizzle","dialect":"mysql","user":{"additionalFields":{"status":{"type":["active","inactive","pending"],"required":false}}}}"#).unwrap(),include_str!("../snapshots/auth-schema-mysql-enum.txt"));
}
#[test]
fn auth_schema_mysql_number_id_txt() {
    snapshot(serde_json::from_str(r#"{"adapter":"drizzle","dialect":"mysql","generateId":"serial","user":{"modelName":"custom_user"},"session":{"modelName":"custom_session"},"account":{"modelName":"custom_account"},"verification":{"modelName":"custom_verification"},"plugins":["two-factor","username"]}"#).unwrap(),include_str!("../snapshots/auth-schema-mysql-number-id.txt"));
}
#[test]
fn auth_schema_mysql_passkey_number_id_txt() {
    snapshot(serde_json::from_str(r#"{"adapter":"drizzle","dialect":"mysql","generateId":"serial","user":{"modelName":"custom_user"},"session":{"modelName":"custom_session"},"account":{"modelName":"custom_account"},"verification":{"modelName":"custom_verification"},"plugins":["passkey"]}"#).unwrap(),include_str!("../snapshots/auth-schema-mysql-passkey-number-id.txt"));
}
#[test]
fn auth_schema_mysql_passkey_txt() {
    snapshot(serde_json::from_str(r#"{"adapter":"drizzle","dialect":"mysql","user":{"modelName":"custom_user"},"session":{"modelName":"custom_session"},"account":{"modelName":"custom_account"},"verification":{"modelName":"custom_verification"},"plugins":["passkey"]}"#).unwrap(),include_str!("../snapshots/auth-schema-mysql-passkey.txt"));
}
#[test]
fn auth_schema_mysql_uuid_txt() {
    snapshot(serde_json::from_str(r#"{"adapter":"drizzle","dialect":"mysql","generateId":"uuid","user":{"modelName":"custom_user"},"session":{"modelName":"custom_session"},"account":{"modelName":"custom_account"},"verification":{"modelName":"custom_verification"},"plugins":["two-factor","username"]}"#).unwrap(),include_str!("../snapshots/auth-schema-mysql-uuid.txt"));
}
#[test]
fn auth_schema_mysql_txt() {
    snapshot(serde_json::from_str(r#"{"adapter":"drizzle","dialect":"mysql","user":{"modelName":"custom_user"},"session":{"modelName":"custom_session"},"account":{"modelName":"custom_account"},"verification":{"modelName":"custom_verification"},"plugins":["two-factor","username"]}"#).unwrap(),include_str!("../snapshots/auth-schema-mysql.txt"));
}
#[test]
fn auth_schema_number_id_txt() {
    snapshot(serde_json::from_str(r#"{"adapter":"drizzle","dialect":"postgresql","generateId":"serial","user":{"modelName":"custom_user"},"session":{"modelName":"custom_session"},"account":{"modelName":"custom_account"},"verification":{"modelName":"custom_verification"},"plugins":["two-factor","username"]}"#).unwrap(),include_str!("../snapshots/auth-schema-number-id.txt"));
}
#[test]
fn auth_schema_pg_enum_txt() {
    snapshot(serde_json::from_str(r#"{"adapter":"drizzle","dialect":"postgresql","user":{"additionalFields":{"role":{"type":["admin","user","guest"]}}}}"#).unwrap(),include_str!("../snapshots/auth-schema-pg-enum.txt"));
}
#[test]
fn auth_schema_pg_passkey_txt() {
    snapshot(serde_json::from_str(r#"{"adapter":"drizzle","dialect":"postgresql","user":{"modelName":"custom_user"},"session":{"modelName":"custom_session"},"account":{"modelName":"custom_account"},"verification":{"modelName":"custom_verification"},"plugins":["passkey"]}"#).unwrap(),include_str!("../snapshots/auth-schema-pg-passkey.txt"));
}
#[test]
fn auth_schema_pg_uuid_txt() {
    snapshot(serde_json::from_str(r#"{"adapter":"drizzle","dialect":"postgresql","generateId":"uuid","user":{"modelName":"custom_user"},"session":{"modelName":"custom_session"},"account":{"modelName":"custom_account"},"verification":{"modelName":"custom_verification"},"plugins":["two-factor","username"]}"#).unwrap(),include_str!("../snapshots/auth-schema-pg-uuid.txt"));
}
#[test]
fn auth_schema_pg_with_schema_name_txt() {
    snapshot(serde_json::from_str(r#"{"adapter":"drizzle","dialect":"postgresql","schemaName":"auth","plugins":["two-factor","username"]}"#).unwrap(),include_str!("../snapshots/auth-schema-pg-with-schema-name.txt"));
}
#[test]
fn auth_schema_sqlite_enum_txt() {
    snapshot(serde_json::from_str(r#"{"adapter":"drizzle","dialect":"sqlite","user":{"additionalFields":{"priority":{"type":["high","medium","low"]}}}}"#).unwrap(),include_str!("../snapshots/auth-schema-sqlite-enum.txt"));
}
#[test]
fn auth_schema_sqlite_number_id_txt() {
    snapshot(serde_json::from_str(r#"{"adapter":"drizzle","dialect":"sqlite","generateId":"serial","user":{"modelName":"custom_user"},"session":{"modelName":"custom_session"},"account":{"modelName":"custom_account"},"verification":{"modelName":"custom_verification"},"plugins":["two-factor","username"]}"#).unwrap(),include_str!("../snapshots/auth-schema-sqlite-number-id.txt"));
}
#[test]
fn auth_schema_sqlite_passkey_number_id_txt() {
    snapshot(serde_json::from_str(r#"{"adapter":"drizzle","dialect":"sqlite","generateId":"serial","user":{"modelName":"custom_user"},"session":{"modelName":"custom_session"},"account":{"modelName":"custom_account"},"verification":{"modelName":"custom_verification"},"plugins":["passkey"]}"#).unwrap(),include_str!("../snapshots/auth-schema-sqlite-passkey-number-id.txt"));
}
#[test]
fn auth_schema_sqlite_passkey_txt() {
    snapshot(serde_json::from_str(r#"{"adapter":"drizzle","dialect":"sqlite","user":{"modelName":"custom_user"},"session":{"modelName":"custom_session"},"account":{"modelName":"custom_account"},"verification":{"modelName":"custom_verification"},"plugins":["passkey"]}"#).unwrap(),include_str!("../snapshots/auth-schema-sqlite-passkey.txt"));
}
#[test]
fn auth_schema_sqlite_uuid_txt() {
    snapshot(serde_json::from_str(r#"{"adapter":"drizzle","dialect":"sqlite","generateId":"uuid","user":{"modelName":"custom_user"},"session":{"modelName":"custom_session"},"account":{"modelName":"custom_account"},"verification":{"modelName":"custom_verification"},"plugins":["two-factor","username"]}"#).unwrap(),include_str!("../snapshots/auth-schema-sqlite-uuid.txt"));
}
#[test]
fn auth_schema_sqlite_txt() {
    snapshot(serde_json::from_str(r#"{"adapter":"drizzle","dialect":"sqlite","user":{"modelName":"custom_user"},"session":{"modelName":"custom_session"},"account":{"modelName":"custom_account"},"verification":{"modelName":"custom_verification"},"plugins":["two-factor","username"]}"#).unwrap(),include_str!("../snapshots/auth-schema-sqlite.txt"));
}
#[test]
fn auth_schema_txt() {
    snapshot(serde_json::from_str(r#"{"adapter":"drizzle","dialect":"postgresql","user":{"modelName":"custom_user"},"session":{"modelName":"custom_session"},"account":{"modelName":"custom_account"},"verification":{"modelName":"custom_verification"},"plugins":["two-factor","username"]}"#).unwrap(),include_str!("../snapshots/auth-schema.txt"));
}
#[test]
fn schema_mongodb_prisma() {
    snapshot(
        serde_json::from_str(
            r#"{"adapter":"prisma","dialect":"mongodb","plugins":["two-factor","username"]}"#,
        )
        .unwrap(),
        include_str!("../snapshots/schema-mongodb.prisma"),
    );
}
#[test]
fn schema_mysql_custom_prisma() {
    snapshot(serde_json::from_str(r#"{"adapter":"prisma","dialect":"mysql","plugins":["two-factor","username",{"id":"organization","schema":{"session":{"fields":{"activeOrganizationId":{"type":"string","required":false}}},"organization":{"modelName":"workspace","fields":{"name":"string","slug":{"type":"string","unique":true},"logo":{"type":"string","required":false},"createdAt":"date","metadata":{"type":"string","required":false}}},"member":{"fields":{"organizationId":{"type":"string","index":true,"references":{"model":"organization","field":"id"}},"userId":{"type":"string","index":true,"references":{"model":"user","field":"id"}},"role":"string","createdAt":"date"}},"invitation":{"modelName":"workspaceInvitation","fields":{"organizationId":{"type":"string","index":true,"references":{"model":"organization","field":"id"}},"email":{"type":"string","index":true},"role":{"type":"string","required":false},"status":"string","expiresAt":"date","createdAt":{"type":"date","defaultNow":true},"inviterId":{"type":"string","index":false,"references":{"model":"user","field":"id"}}}}}}]}"#).unwrap(),include_str!("../snapshots/schema-mysql-custom.prisma"));
}
#[test]
fn schema_mysql_prisma() {
    snapshot(
        serde_json::from_str(
            r#"{"adapter":"prisma","dialect":"mysql","plugins":["two-factor","username"]}"#,
        )
        .unwrap(),
        include_str!("../snapshots/schema-mysql.prisma"),
    );
}
#[test]
fn schema_numberid_prisma() {
    snapshot(serde_json::from_str(r#"{"adapter":"prisma","dialect":"postgresql","generateId":"serial","plugins":["two-factor","username"]}"#).unwrap(),include_str!("../snapshots/schema-numberid.prisma"));
}
#[test]
fn schema_prisma_use_plural_prisma() {
    snapshot(
        serde_json::from_str(r#"{"adapter":"prisma","dialect":"postgresql","usePlural":true}"#)
            .unwrap(),
        include_str!("../snapshots/schema-prisma-use-plural.prisma"),
    );
}
#[test]
fn schema_uuid_prisma() {
    snapshot(serde_json::from_str(r#"{"adapter":"prisma","dialect":"postgresql","generateId":"uuid","plugins":["two-factor","username"]}"#).unwrap(),include_str!("../snapshots/schema-uuid.prisma"));
}
#[test]
fn schema_prisma() {
    snapshot(
        serde_json::from_str(
            r#"{"adapter":"prisma","dialect":"postgresql","plugins":["two-factor","username"]}"#,
        )
        .unwrap(),
        include_str!("../snapshots/schema.prisma"),
    );
}
