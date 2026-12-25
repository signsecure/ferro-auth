use super::*;
#[test]
fn priorities() {
    let d = tempdir().unwrap();
    let p = d.path();
    fs::write(p.join("yarn.lock"), "").unwrap();
    fs::write(p.join("package.json"), r#"{"packageManager":"pnpm@7.0.0"}"#).unwrap();
    assert_eq!(detect_package_manager(p, None), "pnpm");
    assert_eq!(detect_package_manager(p, Some("bun/2.0")), "bun");
}
#[test]
fn via_yarn_lock() {
    let d = tempdir().unwrap();
    fs::write(d.path().join("yarn.lock"), "").unwrap();
    assert_eq!(detect_package_manager(d.path(), None), "yarn")
}
#[test]
fn via_package_lock_json() {
    let d = tempdir().unwrap();
    fs::write(d.path().join("package-lock.json"), "").unwrap();
    assert_eq!(detect_package_manager(d.path(), None), "npm")
}
#[test]
fn via_bun_lockb() {
    let d = tempdir().unwrap();
    fs::write(d.path().join("bun.lockb"), "").unwrap();
    assert_eq!(detect_package_manager(d.path(), None), "bun")
}
#[test]
fn via_pnpm_lock_yaml() {
    let d = tempdir().unwrap();
    fs::write(d.path().join("pnpm-lock.yaml"), "").unwrap();
    assert_eq!(detect_package_manager(d.path(), None), "pnpm")
}
#[test]
fn via_pnpm_workspace_yaml() {
    let d = tempdir().unwrap();
    fs::write(d.path().join("pnpm-workspace.yaml"), "").unwrap();
    assert_eq!(detect_package_manager(d.path(), None), "pnpm")
}
#[test]
fn via_yarnrc_yml() {
    let d = tempdir().unwrap();
    fs::write(d.path().join(".yarnrc.yml"), "").unwrap();
    assert_eq!(detect_package_manager(d.path(), None), "yarn")
}
#[test]
fn via_bunfig_toml() {
    let d = tempdir().unwrap();
    fs::write(d.path().join("bunfig.toml"), "").unwrap();
    assert_eq!(detect_package_manager(d.path(), None), "bun")
}
