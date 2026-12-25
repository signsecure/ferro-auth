//! Ported from `.upstream/better-auth/packages/passkey/src/authenticator-metadata.test.ts`.

use better_auth_passkey::{common_authenticator_names, get_authenticator_name};

#[test]
fn resolves_known_aaguids() {
    assert_eq!(
        get_authenticator_name(Some("ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4")),
        Some("Google Password Manager")
    );
    assert_eq!(
        get_authenticator_name(Some("fbfc3007-154e-4ecc-8c0b-6e020557d7bd")),
        Some("Apple Passwords")
    );
    assert_eq!(
        get_authenticator_name(Some("bada5566-a7aa-401f-bd96-45619a55120d")),
        Some("1Password")
    );
    assert_eq!(
        get_authenticator_name(Some("d548826e-79b4-db40-a3d8-11116f7e8349")),
        Some("Bitwarden")
    );
    assert_eq!(
        get_authenticator_name(Some("53414d53-554e-4700-0000-000000000000")),
        Some("Samsung Pass")
    );
}

#[test]
fn resolves_every_aaguid_of_a_multi_aaguid_provider() {
    for aaguid in [
        "08987058-cadc-4b81-b6e1-30de50dcbe96",
        "9ddd1817-af5a-4672-a2b9-3e3dd95000a9",
        "6028b017-b1d4-4c02-b4b3-afcdafc96bb2",
    ] {
        assert_eq!(get_authenticator_name(Some(aaguid)), Some("Windows Hello"));
    }
}

#[test]
fn normalizes_casing_and_whitespace() {
    assert_eq!(
        get_authenticator_name(Some("  DD4EC289-E01D-41C9-BB89-70FA845D4BF2  ")),
        Some("iCloud Keychain (Managed)")
    );
}

#[test]
fn returns_none_for_all_zero_aaguid() {
    assert_eq!(
        get_authenticator_name(Some("00000000-0000-0000-0000-000000000000")),
        None
    );
}

#[test]
fn returns_none_for_unknown_empty_missing_or_prototype_keys() {
    assert_eq!(
        get_authenticator_name(Some("11111111-1111-1111-1111-111111111111")),
        None
    );
    assert_eq!(get_authenticator_name(Some("")), None);
    assert_eq!(get_authenticator_name(Some("   ")), None);
    assert_eq!(get_authenticator_name(None), None);
    for key in ["__proto__", "constructor", "toString", "valueOf"] {
        assert_eq!(get_authenticator_name(Some(key)), None);
    }
}

#[test]
fn exposes_raw_map_so_consumers_can_extend_it() {
    let mut extended = common_authenticator_names();
    extended.insert(
        "11111111-1111-1111-1111-111111111111".to_owned(),
        "My Provider".to_owned(),
    );
    assert_eq!(
        extended
            .get("11111111-1111-1111-1111-111111111111")
            .map(String::as_str),
        Some("My Provider")
    );
    assert_eq!(
        extended
            .get("ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4")
            .map(String::as_str),
        Some("Google Password Manager")
    );
}
