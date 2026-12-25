use super::*;

#[test]
fn migrate_requires_yes() {
    let d = tempdir().unwrap();
    config(d.path(), json!({"database":"auth.db"}));
    let res = cli(d.path(), &["migrate"]);
    assert_eq!(res.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&res.stderr).contains("--yes"));
    assert!(!cli(d.path(), &["check"]).status.success())
}
#[test]
fn init_requires_terminal() {
    let d = tempdir().unwrap();
    let res = cli(d.path(), &["init"]);
    assert_eq!(res.status.code(), Some(2));
    assert!(!d.path().join("auth.json").exists())
}
#[test]
fn no_stack() {
    let d = tempdir().unwrap();
    let res = cli(
        d.path(),
        &["migrate", "--database", "missing/file.db", "--yes"],
    );
    assert_eq!(res.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&res.stderr).contains("panicked"))
}
