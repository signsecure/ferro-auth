use super::*;

#[test]
fn scaffold() {
    let d = tempdir().unwrap();
    let p = d.path();
    success(
        p,
        &[
            "init",
            "--yes",
            "--app-name",
            "Sample",
            "--base-url",
            "https://example.org",
            "--plugins",
            "username,two-factor",
        ],
    );
    let conf = get_config(p, None).unwrap().unwrap();
    assert_eq!(conf.auth.app_name.as_deref(), Some("Sample"));
    assert_eq!(conf.auth.plugins.len(), 2);
    assert_eq!(
        env_names(&fs::read_to_string(p.join(".env")).unwrap()),
        ["BETTER_AUTH_SECRET"]
    );
    assert!(!cli(p, &["init", "--yes"]).status.success());
}
#[test]
fn existing_secret() {
    let d = tempdir().unwrap();
    fs::write(d.path().join(".env"), "BETTER_AUTH_SECRET=old").unwrap();
    success(d.path(), &["init", "--yes"]);
    assert_eq!(
        fs::read_to_string(d.path().join(".env")).unwrap(),
        "BETTER_AUTH_SECRET=old"
    )
}

#[test]
fn recognizes_exported_secrets_across_env_files() {
    for file in [".env", ".env.local", ".env.production"] {
        let d = tempdir().unwrap();
        let contents = "  export BETTER_AUTH_SECRET  = old\n";
        fs::write(d.path().join(file), contents).unwrap();
        success(d.path(), &["init", "--yes"]);
        assert_eq!(fs::read_to_string(d.path().join(file)).unwrap(), contents);
        assert_eq!(env_files(d.path()).unwrap().len(), 1);
    }
}
