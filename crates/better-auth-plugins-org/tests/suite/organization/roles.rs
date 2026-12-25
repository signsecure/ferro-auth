//! Ported from `organization/roles.test.ts`.

use better_auth_plugins_org::organization::{parse_role_list, parse_roles};

mod parse_role_list {
    use super::*;

    const NONE: [&str; 0] = [];

    #[test]
    fn splits_a_comma_separated_string_into_trimmed_roles() {
        assert_eq!(parse_role_list(&["admin, owner"]), ["admin", "owner"]);
        assert_eq!(parse_role_list(&[" admin ,owner "]), ["admin", "owner"]);
        assert_eq!(parse_role_list(&["member"]), ["member"]);
    }

    #[test]
    fn flattens_lists_and_trims_each_entry() {
        assert_eq!(parse_role_list(&["admin", " owner "]), ["admin", "owner"]);
        let roles = parse_role_list(&["admin, member", "owner"]);
        assert_eq!(roles, ["admin", "member", "owner"]);
    }

    #[test]
    fn drops_empty_entries() {
        assert_eq!(parse_role_list(&[""]), NONE);
        assert_eq!(parse_role_list(&[" , ,"]), NONE);
        assert_eq!(parse_role_list(&["", "admin", " "]), ["admin"]);
    }
}

#[test]
fn stores_the_normalized_comma_separated_list() {
    assert_eq!(parse_roles(&["admin, owner"]), "admin,owner");
    assert_eq!(parse_roles(&["admin", " owner"]), "admin,owner");
    assert_eq!(parse_roles(&["member"]), "member");
    assert_eq!(parse_roles::<&str>(&[]), "");
}
