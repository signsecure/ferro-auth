use super::*;

#[test]
fn schema_subcommand() {
    let d = tempdir().unwrap();
    let p = d.path();
    config(p, json!({"database":"db"}));
    assert!(!cli(p, &["check", "schema"]).status.success());
    success(p, &["migrate", "--yes"]);
    success(p, &["check", "schema"]);
    success(p, &["check"]);
}
