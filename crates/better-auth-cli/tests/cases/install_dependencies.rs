use super::*;
#[test]
fn unsupported() {
    assert!(install_args("bad", "prod", None).is_err());
    assert!(install_args("npm", "catalog", None).is_err())
}
#[test]
fn catalog() {
    assert_eq!(
        install_args("pnpm", "catalog", Some("abc")).unwrap(),
        ["add", "--save-catalog-name", "abc"]
    );
    assert_eq!(
        install_args("pnpm", "catalog", None).unwrap(),
        ["add", "--save-catalog"]
    )
}
#[test]
fn npm_prod() {
    assert_eq!(
        install_args("npm", "prod", None).unwrap(),
        ["install", "--force"]
    )
}
#[test]
fn npm_dev() {
    assert_eq!(
        install_args("npm", "dev", None).unwrap(),
        ["install", "--force", "--save-dev"]
    )
}
#[test]
fn npm_optional() {
    assert_eq!(
        install_args("npm", "optional", None).unwrap(),
        ["install", "--force", "--save-optional"]
    )
}
#[test]
fn npm_peer() {
    assert_eq!(
        install_args("npm", "peer", None).unwrap(),
        ["install", "--force"]
    )
}
#[test]
fn pnpm_prod() {
    assert_eq!(install_args("pnpm", "prod", None).unwrap(), ["add"])
}
#[test]
fn pnpm_dev() {
    assert_eq!(
        install_args("pnpm", "dev", None).unwrap(),
        ["add", "--save-dev"]
    )
}
#[test]
fn pnpm_optional() {
    assert_eq!(
        install_args("pnpm", "optional", None).unwrap(),
        ["add", "--save-optional"]
    )
}
#[test]
fn pnpm_peer() {
    assert_eq!(
        install_args("pnpm", "peer", None).unwrap(),
        ["add", "--save-peer"]
    )
}
#[test]
fn yarn_prod() {
    assert_eq!(install_args("yarn", "prod", None).unwrap(), ["install"])
}
#[test]
fn yarn_dev() {
    assert_eq!(
        install_args("yarn", "dev", None).unwrap(),
        ["install", "--dev"]
    )
}
#[test]
fn yarn_optional() {
    assert_eq!(
        install_args("yarn", "optional", None).unwrap(),
        ["install", "--optional"]
    )
}
#[test]
fn yarn_peer() {
    assert_eq!(
        install_args("yarn", "peer", None).unwrap(),
        ["install", "--peer"]
    )
}
#[test]
fn bun_prod() {
    assert_eq!(install_args("bun", "prod", None).unwrap(), ["install"])
}
#[test]
fn bun_dev() {
    assert_eq!(
        install_args("bun", "dev", None).unwrap(),
        ["install", "--dev"]
    )
}
#[test]
fn bun_optional() {
    assert_eq!(
        install_args("bun", "optional", None).unwrap(),
        ["install", "--optional"]
    )
}
#[test]
fn bun_peer() {
    assert_eq!(
        install_args("bun", "peer", None).unwrap(),
        ["install", "--peer"]
    )
}
