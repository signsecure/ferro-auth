use super::*;

#[test]
fn only_env_stdout() {
    let d = tempdir().unwrap();
    let out = cli(d.path(), &["secret"]);
    assert!(out.status.success());
    assert!(
        regex::Regex::new(r"^BETTER_AUTH_SECRET=[0-9a-f]{64}\r?\n$")
            .unwrap()
            .is_match(&String::from_utf8(out.stdout).unwrap())
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains(".env"));
    assert_ne!(generate_secret(), generate_secret())
}
