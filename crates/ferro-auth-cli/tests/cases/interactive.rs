use super::*;

#[test]
fn yes_aliases() {
    for flag in ["--yes", "--y", "-y"] {
        assert!(Cli::try_parse_from(["auth", "migrate", flag]).unwrap().yes)
    }
}
#[test]
fn invalid_flags() {
    assert!(Cli::try_parse_from(["auth", "generate", "--adapter", "bad"]).is_err());
    assert!(Cli::try_parse_from(["auth", "generate", "--dialect", "bad"]).is_err())
}
#[test]
fn generate_no_terminal() {
    let d = tempdir().unwrap();
    config(d.path(), json!({}));
    assert_eq!(
        cli(d.path(), &["generate", "--output", "test.sql"])
            .status
            .code(),
        Some(2)
    );
    assert!(!d.path().join("test.sql").exists())
}
