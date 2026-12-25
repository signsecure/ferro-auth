use super::*;

#[test]
fn cwd_errors() {
    let d = tempdir().unwrap();
    let dir = d.path();
    config(dir, json!({}));
    for path in ["missing", "auth.json"] {
        assert!(!cli(dir, &["check", "--cwd", path]).status.success())
    }
}
#[test]
fn unchecked_adapter() {
    let d = tempdir().unwrap();
    config(
        d.path(),
        json!({"adapter":"prisma","database":"postgres://user:password@db"}),
    );
    let output = cli(d.path(), &["check"]);
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("password"))
}
#[test]
fn missing_database() {
    let d = tempdir().unwrap();
    config(d.path(), json!({}));
    assert!(!cli(d.path(), &["check"]).status.success())
}

#[test]
fn explicit_check_overrides_runtime_setting() {
    let d = tempdir().unwrap();
    config(
        d.path(),
        json!({"database":"db","advanced":{"database":{"validateSchema":false}}}),
    );
    success(d.path(), &["migrate", "--yes"]);
    success(d.path(), &["check"]);
    config(
        d.path(),
        json!({"database":"db","advanced":{"database":{"validateSchema":false}},"user":{"additionalFields":{"missing":"string"}}}),
    );
    assert!(!cli(d.path(), &["check", "schema"]).status.success())
}

#[test]
fn check_config_errors_and_no_database_side_effects() {
    let d = tempdir().unwrap();
    for value in [
        json!({}),
        json!({"adpater":"sql"}),
        json!({"adapter":"prisma","database":"db"}),
    ] {
        config(d.path(), value);
        assert_eq!(cli(d.path(), &["check"]).status.code(), Some(2));
    }
    config(d.path(), json!({"database":"missing.db"}));
    for cmd in ["check", "migrate"] {
        assert!(!cli(d.path(), &[cmd]).status.success());
        assert!(!d.path().join("missing.db").exists());
    }
}
