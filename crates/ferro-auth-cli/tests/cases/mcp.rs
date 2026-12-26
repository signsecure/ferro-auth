use super::*;

#[test]
fn bad_json() {
    let d = tempdir().unwrap();
    for (flag, file) in [("--manual", "mcp.json"), ("--open-code", "opencode.json")] {
        let f = d.path().join(file);
        fs::write(&f, "not json").unwrap();
        assert_eq!(cli(d.path(), &["mcp", flag]).status.code(), Some(1));
        assert_eq!(fs::read_to_string(f).unwrap(), "not json")
    }
}
#[test]
fn flags() {
    for flag in [
        "--cursor",
        "--claude-code",
        "--codex",
        "--manual",
        "--open-code",
    ] {
        Cli::try_parse_from(["auth", "mcp", flag]).unwrap();
    }
}
