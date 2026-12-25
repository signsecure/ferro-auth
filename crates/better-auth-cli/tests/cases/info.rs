use super::*;

#[test]
fn no_config() {
    let d = tempdir().unwrap();
    let info = project_info(d.path(), None);
    assert!(info["system"]["cpuCount"].is_number());
    assert_eq!(info["runtime"]["name"], "rust");
    assert!(info["betterAuth"]["config"].is_null())
}
#[test]
fn anonymized() {
    let d = tempdir().unwrap();
    config(
        d.path(),
        json!({"database":"do-not-print.db","secret":"do-not-print","secrets":[{"value":"do-not-print"}],"plugins":[{"id":"custom-provider","schema":{},"options":{"private_key":{"d":"do-not-print"},"API_KEY":"do-not-print","authTokens":"do-not-print","client-secret":"do-not-print"}}]}),
    );
    for args in [&["info", "--json", "--copy"][..], &["info"]] {
        let output = success(d.path(), args);
        assert!(!output.contains("do-not-print"));
        assert!(output.contains("custom-provider"));
        if args.len() > 1 {
            serde_json::from_str::<Value>(&output).unwrap();
        }
    }
}
#[test]
fn installed_version() {
    let d = tempdir().unwrap();
    update_file(
        &d.path().join("node_modules/next/package.json"),
        r#"{"version":"12.1.2"}"#,
    )
    .unwrap();
    update_file(
        &d.path().join("package.json"),
        r#"{"dependencies":{"next":"workspace:*","pg":"^8.1.0"}}"#,
    )
    .unwrap();
    let v = project_info(d.path(), None);
    assert_eq!(v["frameworks"][0]["version"], "12.1.2");
    assert_eq!(v["databases"][0]["name"], "pg")
}

#[test]
fn copy_flag_in_ci_keeps_stdout_machine_readable() {
    let d = tempdir().unwrap();
    let output = cli(d.path(), &["info", "-j", "-c"]);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Clipboard unavailable"));
    let parsed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(parsed["runtime"]["name"], "rust")
}
#[test]
fn unknown_dependency_source_does_not_disclose_credentials() {
    let d = tempdir().unwrap();
    update_file(&d.path().join("package.json"),r#"{"dependencies":{"better-auth":"https://admin:secret@host.example.com/private.git","react":"file:/Users/hidden/react"}}"#).unwrap();
    let output = success(d.path(), &["info", "--json"]);
    for part in ["secret", "hidden", "admin", "host.example.com"] {
        assert!(!output.contains(part))
    }
}

#[test]
fn installed_version_when_config_is_invalid() {
    let d = tempdir().unwrap();
    fs::write(d.path().join("auth.json"), "invalid").unwrap();
    update_file(
        &d.path().join("node_modules/better-auth/package.json"),
        r#"{"version":"1.2.3"}"#,
    )
    .unwrap();
    let output = success(d.path(), &["info", "--json"]);
    let report: Value = serde_json::from_str(&output).unwrap();
    assert_eq!(report["betterAuth"]["packages"][0]["version"], "1.2.3");
    assert!(report["betterAuth"]["config"].is_null());
}
#[test]
fn explicit_config_path() {
    let d = tempdir().unwrap();
    update_file(
        &d.path().join("custom.json"),
        r#"{"plugins":["username"],"secret":"private-value"}"#,
    )
    .unwrap();
    let output = success(d.path(), &["info", "--config", "custom.json", "--json"]);
    assert!(!output.contains("private-value"));
    let report: Value = serde_json::from_str(&output).unwrap();
    assert_eq!(
        report["betterAuth"]["config"]["plugins"],
        json!(["username"])
    );
}
