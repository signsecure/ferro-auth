use super::*;

#[test]
fn merge() {
    let d = tempdir().unwrap();
    let f = d.path().join("mcp.json");
    fs::write(&f, r#"{"mcpServers":{"existing":{}}}"#).unwrap();
    setup_agent(&f).unwrap();
    let v: Value = serde_json::from_slice(&fs::read(f).unwrap()).unwrap();
    assert!(v["mcpServers"]["existing"].is_object());
    assert_eq!(v["mcpServers"]["agent-auth"]["command"], "npx")
}
#[test]
fn malformed_preserved() {
    let d = tempdir().unwrap();
    let path = d.path().join("mcp.json");
    for invalid in [
        "{ /* comment */ }",
        r#"{"a":1,}"#,
        "null",
        r#"{"mcpServers":1}"#,
    ] {
        fs::write(&path, invalid).unwrap();
        assert!(setup_agent(&path).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), invalid)
    }
}
#[test]
fn write_error() {
    assert!(setup_agent(tempdir().unwrap().path()).is_err())
}
