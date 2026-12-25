use super::*;

#[test]
fn missing() {
    let d = tempdir().unwrap();
    assert_eq!(prisma_version(d.path()), None);
    assert_eq!(package_version(d.path(), "better-auth"), None)
}
#[test]
fn versions() {
    let d = tempdir().unwrap();
    for (key, pkg, v) in [
        ("dependencies", "@prisma/client", 7),
        ("devDependencies", "prisma", 5),
        ("dependencies", "prisma", 6),
    ] {
        fs::write(
            d.path().join("package.json"),
            json!({key:{pkg:format!("^{v}.1.0")}}).to_string(),
        )
        .unwrap();
        assert_eq!(prisma_version(d.path()), Some(v))
    }
}
