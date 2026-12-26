use super::*;

#[test]
fn synchronized() {
    for p in FIXED {
        let plan = upgrade_plan(&json!({"dependencies":{(*p):"^1.0.1"}}), "1.2.3").unwrap();
        assert_eq!(plan[0].1, [format!("{p}@1.2.3")])
    }
}
#[test]
fn independent_packages() {
    assert!(upgrade_plan(&json!({"dependencies":{"third-party":"1.0.0","auth":"1.0.0","@ferro-auth/utils":"1.0.0"}}),"2.0.0").unwrap().is_empty())
}
#[test]
fn no_downgrade() {
    assert!(
        upgrade_plan(
            &json!({"dependencies":{"ferro-auth":"2.1.0","@ferro-auth/core":"workspace:*"}}),
            "2.0.0"
        )
        .unwrap()
        .is_empty()
    )
}
#[test]
fn invalid_entries() {
    assert_eq!(
        upgrade_plan(
            &json!({"devDependencies":{"ferro-auth":false,"@ferro-auth/core":"1.0.0"}}),
            "2.0.0"
        )
        .unwrap(),
        [("dev", vec!["@ferro-auth/core@2.0.0".to_string()])]
    )
}
