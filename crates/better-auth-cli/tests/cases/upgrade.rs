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
    assert!(upgrade_plan(&json!({"dependencies":{"third-party":"1.0.0","auth":"1.0.0","@better-auth/utils":"1.0.0"}}),"2.0.0").unwrap().is_empty())
}
#[test]
fn no_downgrade() {
    assert!(
        upgrade_plan(
            &json!({"dependencies":{"better-auth":"2.1.0","@better-auth/core":"workspace:*"}}),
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
            &json!({"devDependencies":{"better-auth":false,"@better-auth/core":"1.0.0"}}),
            "2.0.0"
        )
        .unwrap(),
        [("dev", vec!["@better-auth/core@2.0.0".to_string()])]
    )
}
