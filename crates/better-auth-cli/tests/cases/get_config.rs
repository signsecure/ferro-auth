use super::*;

#[test]
fn missing_explicit() {
    let d = tempdir().unwrap();
    assert!(
        get_config(d.path(), Some(Path::new("missing")))
            .err()
            .unwrap()
            .to_string()
            .contains("missing")
    )
}
#[test]
fn extensionless() {
    let d = tempdir().unwrap();
    config(d.path(), json!({"appName":"a"}));
    assert_eq!(
        get_config(d.path(), Some(Path::new("auth")))
            .unwrap()
            .unwrap()
            .auth
            .app_name
            .unwrap(),
        "a"
    )
}
#[test]
fn circular() {
    let d = tempdir().unwrap();
    config(d.path(), json!({"extends":"other"}));
    fs::write(d.path().join("other.json"), r#"{"extends":"auth"}"#).unwrap();
    assert!(get_config(d.path(), None).is_err())
}
#[test]
fn relative_references() {
    let d = tempdir().unwrap();
    let dir = d.path();
    config(dir, json!({"extends":"lib/settings","appName":"override"}));
    update_file(
        &dir.join("lib/settings.json"),
        r#"{"extends":"../base","appName":"base","user":{"fields":{"name":"displayName"}}}"#,
    )
    .unwrap();
    update_file(&dir.join("base.json"), r#"{"user":{"modelName":"person"}}"#).unwrap();
    let a = get_config(dir, None).unwrap().unwrap().auth;
    assert_eq!(a.app_name.as_deref(), Some("override"));
    assert_eq!(a.user.model.model_name.as_deref(), Some("person"));
    assert_eq!(a.user.model.fields["name"], "displayName")
}
#[test]
fn missing_import() {
    let d = tempdir().unwrap();
    config(d.path(), json!({"extends":"missing"}));
    assert!(get_config(d.path(), None).is_err());
    assert!(!d.path().join("missing.json").exists())
}
#[test]
fn unsupported_type() {
    assert!(
        parse_config(&json!({"user":{"additionalFields":{"field":{"type":"unsupported"}}}}))
            .is_err()
    )
}
#[test]
fn exports() {
    for v in [
        json!({"auth":{"appName":"test"}}),
        json!({"default":{"appName":"test"}}),
        json!({"default":{"auth":{"appName":"test"}}}),
    ] {
        assert_eq!(
            parse_config(&v).unwrap().auth.app_name.as_deref(),
            Some("test")
        )
    }
}
#[test]
fn path_root() {
    let d = tempdir().unwrap();
    let path = d.path().join("auth.json");
    update_file(&path, "{}").unwrap();
    assert_eq!(config_path(d.path(), None).unwrap(), Some(path));
}
#[test]
fn path_lib_() {
    let d = tempdir().unwrap();
    let path = d.path().join("lib/auth.json");
    update_file(&path, "{}").unwrap();
    assert_eq!(config_path(d.path(), None).unwrap(), Some(path));
}
#[test]
fn path_lib_server_() {
    let d = tempdir().unwrap();
    let path = d.path().join("lib/server/auth.json");
    update_file(&path, "{}").unwrap();
    assert_eq!(config_path(d.path(), None).unwrap(), Some(path));
}
#[test]
fn path_server_auth_() {
    let d = tempdir().unwrap();
    let path = d.path().join("server/auth/auth.json");
    update_file(&path, "{}").unwrap();
    assert_eq!(config_path(d.path(), None).unwrap(), Some(path));
}
#[test]
fn path_server_() {
    let d = tempdir().unwrap();
    let path = d.path().join("server/auth.json");
    update_file(&path, "{}").unwrap();
    assert_eq!(config_path(d.path(), None).unwrap(), Some(path));
}
#[test]
fn path_auth_() {
    let d = tempdir().unwrap();
    let path = d.path().join("auth/auth.json");
    update_file(&path, "{}").unwrap();
    assert_eq!(config_path(d.path(), None).unwrap(), Some(path));
}
#[test]
fn path_utils_() {
    let d = tempdir().unwrap();
    let path = d.path().join("utils/auth.json");
    update_file(&path, "{}").unwrap();
    assert_eq!(config_path(d.path(), None).unwrap(), Some(path));
}
#[test]
fn path_src_() {
    let d = tempdir().unwrap();
    let path = d.path().join("src/auth.json");
    update_file(&path, "{}").unwrap();
    assert_eq!(config_path(d.path(), None).unwrap(), Some(path));
}
#[test]
fn path_src_lib_() {
    let d = tempdir().unwrap();
    let path = d.path().join("src/lib/auth.json");
    update_file(&path, "{}").unwrap();
    assert_eq!(config_path(d.path(), None).unwrap(), Some(path));
}
#[test]
fn path_src_lib_server_() {
    let d = tempdir().unwrap();
    let path = d.path().join("src/lib/server/auth.json");
    update_file(&path, "{}").unwrap();
    assert_eq!(config_path(d.path(), None).unwrap(), Some(path));
}
#[test]
fn path_src_server_auth_() {
    let d = tempdir().unwrap();
    let path = d.path().join("src/server/auth/auth.json");
    update_file(&path, "{}").unwrap();
    assert_eq!(config_path(d.path(), None).unwrap(), Some(path));
}
#[test]
fn path_src_server_() {
    let d = tempdir().unwrap();
    let path = d.path().join("src/server/auth.json");
    update_file(&path, "{}").unwrap();
    assert_eq!(config_path(d.path(), None).unwrap(), Some(path));
}
#[test]
fn path_src_auth_() {
    let d = tempdir().unwrap();
    let path = d.path().join("src/auth/auth.json");
    update_file(&path, "{}").unwrap();
    assert_eq!(config_path(d.path(), None).unwrap(), Some(path));
}
#[test]
fn path_src_utils_() {
    let d = tempdir().unwrap();
    let path = d.path().join("src/utils/auth.json");
    update_file(&path, "{}").unwrap();
    assert_eq!(config_path(d.path(), None).unwrap(), Some(path));
}
#[test]
fn path_app_() {
    let d = tempdir().unwrap();
    let path = d.path().join("app/auth.json");
    update_file(&path, "{}").unwrap();
    assert_eq!(config_path(d.path(), None).unwrap(), Some(path));
}
#[test]
fn path_app_lib_() {
    let d = tempdir().unwrap();
    let path = d.path().join("app/lib/auth.json");
    update_file(&path, "{}").unwrap();
    assert_eq!(config_path(d.path(), None).unwrap(), Some(path));
}
#[test]
fn path_app_lib_server_() {
    let d = tempdir().unwrap();
    let path = d.path().join("app/lib/server/auth.json");
    update_file(&path, "{}").unwrap();
    assert_eq!(config_path(d.path(), None).unwrap(), Some(path));
}
#[test]
fn path_app_server_auth_() {
    let d = tempdir().unwrap();
    let path = d.path().join("app/server/auth/auth.json");
    update_file(&path, "{}").unwrap();
    assert_eq!(config_path(d.path(), None).unwrap(), Some(path));
}
#[test]
fn path_app_server_() {
    let d = tempdir().unwrap();
    let path = d.path().join("app/server/auth.json");
    update_file(&path, "{}").unwrap();
    assert_eq!(config_path(d.path(), None).unwrap(), Some(path));
}
#[test]
fn path_app_auth_() {
    let d = tempdir().unwrap();
    let path = d.path().join("app/auth/auth.json");
    update_file(&path, "{}").unwrap();
    assert_eq!(config_path(d.path(), None).unwrap(), Some(path));
}
#[test]
fn path_app_utils_() {
    let d = tempdir().unwrap();
    let path = d.path().join("app/utils/auth.json");
    update_file(&path, "{}").unwrap();
    assert_eq!(config_path(d.path(), None).unwrap(), Some(path));
}

#[test]
fn password_bounds() {
    for p in [
        json!({"enabled":"false"}),
        json!({"minPasswordLength":24,"maxPasswordLength":10}),
        json!({"minPasswordLength":-10}),
    ] {
        assert!(parse_config(&json!({"emailAndPassword":p})).is_err());
    }
}

#[test]
fn builtin_plugin_tables_and_aliases() {
    for (name, table, field) in [
        ("admin", "user", "role"),
        ("admin", "user", "banned"),
        ("admin", "user", "banReason"),
        ("admin", "user", "banExpires"),
        ("admin", "session", "impersonatedBy"),
        ("organization", "member", "organizationId"),
        ("organization", "invitation", "inviterId"),
        ("organization", "session", "activeOrganizationId"),
        ("twoFactor", "twoFactor", "secret"),
        ("two-factor", "twoFactor", "lockedUntil"),
        ("username", "user", "displayUsername"),
        ("phoneNumber", "user", "phoneNumber"),
        ("phone-number", "user", "phoneNumberVerified"),
        ("anonymous", "user", "isAnonymous"),
        ("jwt", "jwks", "privateKey"),
        ("apiKey", "apikey", "key"),
        ("api-key", "apikey", "referenceId"),
        ("passkey", "passkey", "credentialID"),
        ("deviceAuthorization", "deviceCode", "deviceCode"),
        ("device-authorization", "deviceCode", "userCode"),
        ("sso", "ssoProvider", "providerId"),
        ("scim", "scimUser", "linkKey"),
        ("scim", "scimGroup", "nameKey"),
        ("oauthProvider", "oauthClient", "redirectUris"),
        ("oauth-provider", "oauthAccessToken", "clientId"),
        ("stripe", "user", "stripeCustomerId"),
        ("stripe", "subscription", "plan"),
        ("stripe", "stripeWebhookEvent", "eventId"),
        ("siwe", "walletAddress", "address"),
        ("oauthDeviceAuthorization", "deviceCode", "resources"),
    ] {
        let c = parse_config(&json!({"plugins":[name]})).unwrap();
        let schema = c.auth.plugins[0].schema().unwrap();
        assert!(
            schema[table].fields.contains_key(field),
            "{name} {table}.{field}"
        );
        generate_schema(&c.auth, &c.generator, "").unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}
#[test]
fn schemaless_and_unknown_plugins() {
    let c=parse_config(&json!({"plugins":["bearer","magicLink","emailOTP","oneTap","multiSession","openAPI","customSession","haveIBeenPwned","captcha","genericOAuth","lastLoginMethod","oauthProxy","oneTimeToken","i18n","cimd","mcp",{"id":"extension","schema":{}}]})).unwrap();
    assert!(
        c.auth
            .plugins
            .iter()
            .all(|p| p.schema().unwrap().is_empty())
    );
    let err = parse_config(&json!({"plugins":["misspelled"]}))
        .err()
        .unwrap();
    assert_eq!(err.to_string(), "unknown plugin misspelled: provide schema");
}
#[test]
fn plugin_options_select_tables_and_fields() {
    let schema = |plugin: Value| {
        let c = parse_config(&json!({"plugins":[plugin]})).unwrap();
        c.auth.plugins[0].schema().unwrap()
    };
    for enabled in [true, false] {
        let org = schema(json!({"id":"organization","teams":{"enabled":enabled}}));
        assert_eq!(org.contains_key("team"), enabled);
        assert_eq!(org.contains_key("teamMember"), enabled);
        assert_eq!(org["session"].fields.contains_key("activeTeamId"), enabled);
        assert_eq!(org["invitation"].fields.contains_key("teamId"), enabled);
        assert!(!org.contains_key("organizationRole"));

        let org = schema(json!({"id":"organization","dynamicAccessControl":{"enabled":enabled}}));
        assert_eq!(org.contains_key("organizationRole"), enabled);
        assert!(!org.contains_key("team"));

        for id in ["last-login-method", "lastLoginMethod"] {
            let login = schema(json!({"id":id,"storeInDatabase":enabled}));
            assert_eq!(login.contains_key("user"), enabled);
        }

        let stripe = schema(json!({"id":"stripe","organization":{"enabled":enabled}}));
        assert_eq!(stripe.contains_key("organization"), enabled);
        assert!(stripe.contains_key("subscription"));
        let stripe = schema(json!({"id":"stripe","subscription":{"enabled":enabled}}));
        assert_eq!(stripe.contains_key("subscription"), enabled);

        let username = schema(json!({"id":"username","displayUsername":enabled}));
        assert_eq!(
            username["user"].fields.contains_key("displayUsername"),
            enabled
        );
    }
    let two_factor = schema(json!({"id":"two-factor","twoFactorTable":"mfa"}));
    assert_eq!(two_factor["twoFactor"].model_name.as_deref(), Some("mfa"));
}
#[test]
fn malformed_plugin_options_are_errors() {
    for plugin in [
        json!({"id":"organization","teams":true}),
        json!({"id":"organization","teams":{"enabled":"yes"}}),
        json!({"id":"last-login-method","storeInDatabase":1}),
        json!({"id":"two-factor","twoFactorTable":false}),
    ] {
        let id = plugin["id"].as_str().unwrap().to_owned();
        let err = parse_config(&json!({"plugins":[plugin]})).err().unwrap();
        assert!(err.to_string().contains(&id), "{err}");
    }
}
#[test]
fn storage_controls_tables_and_typos_are_errors() {
    use better_auth_core::db::get_auth_tables;
    for store in [true, false] {
        let c = parse_config(&json!({"secondaryStorage":true,"rateLimit":{"storage":"database"},"session":{"storeSessionInDatabase":store},"verification":{"storeInDatabase":!store}})).unwrap();
        let tables = get_auth_tables(&c.auth).unwrap();
        assert!(tables.contains_key("rateLimit"));
        assert_eq!(tables.contains_key("session"), store);
        assert_eq!(tables.contains_key("verification"), !store);
    }
    assert!(
        parse_config(&json!({"adpater":"sql"}))
            .err()
            .unwrap()
            .to_string()
            .contains("adpater")
    );
    assert!(parse_config(&json!({"rateLimit":{"storage":"typo"}})).is_err());
}
