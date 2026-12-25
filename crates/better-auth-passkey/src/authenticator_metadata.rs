//! Best-effort AAGUID lookup for common passkey authenticator providers.

use indexmap::IndexMap;

/// Reserved WebAuthn AAGUID reported by privacy-preserving authenticators.
pub const ANONYMOUS_AAGUID: &str = "00000000-0000-0000-0000-000000000000";

/// Best-effort map of common authenticator AAGUIDs to human-readable provider names.
#[must_use]
pub fn common_authenticator_names() -> IndexMap<String, String> {
    IndexMap::from([
        (
            "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4".to_owned(),
            "Google Password Manager".to_owned(),
        ),
        (
            "fbfc3007-154e-4ecc-8c0b-6e020557d7bd".to_owned(),
            "Apple Passwords".to_owned(),
        ),
        (
            "dd4ec289-e01d-41c9-bb89-70fa845d4bf2".to_owned(),
            "iCloud Keychain (Managed)".to_owned(),
        ),
        (
            "08987058-cadc-4b81-b6e1-30de50dcbe96".to_owned(),
            "Windows Hello".to_owned(),
        ),
        (
            "9ddd1817-af5a-4672-a2b9-3e3dd95000a9".to_owned(),
            "Windows Hello".to_owned(),
        ),
        (
            "6028b017-b1d4-4c02-b4b3-afcdafc96bb2".to_owned(),
            "Windows Hello".to_owned(),
        ),
        (
            "bada5566-a7aa-401f-bd96-45619a55120d".to_owned(),
            "1Password".to_owned(),
        ),
        (
            "d548826e-79b4-db40-a3d8-11116f7e8349".to_owned(),
            "Bitwarden".to_owned(),
        ),
        (
            "531126d6-e717-415c-9320-3d9aa6981239".to_owned(),
            "Dashlane".to_owned(),
        ),
        (
            "b78a0a55-6ef8-d246-a042-ba0f6d55050c".to_owned(),
            "LastPass".to_owned(),
        ),
        (
            "b84e4048-15dc-4dd0-8640-f4f60813c8af".to_owned(),
            "NordPass".to_owned(),
        ),
        (
            "50726f74-6f6e-5061-7373-50726f746f6e".to_owned(),
            "Proton Pass".to_owned(),
        ),
        (
            "0ea242b4-43c4-4a1b-8b17-dd6d0b6baec6".to_owned(),
            "Keeper".to_owned(),
        ),
        (
            "53414d53-554e-4700-0000-000000000000".to_owned(),
            "Samsung Pass".to_owned(),
        ),
    ])
}

/// Resolves a best-effort provider name for an authenticator AAGUID.
///
/// Returns `None` when the AAGUID is unknown, empty, or the all-zero anonymous value.
/// Casing and surrounding whitespace are normalized before lookup.
#[must_use]
pub fn get_authenticator_name(aaguid: Option<&str>) -> Option<&'static str> {
    let normalized = aaguid?.trim().to_ascii_lowercase();
    if normalized.is_empty() || normalized == ANONYMOUS_AAGUID {
        return None;
    }
    match normalized.as_str() {
        "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4" => Some("Google Password Manager"),
        "fbfc3007-154e-4ecc-8c0b-6e020557d7bd" => Some("Apple Passwords"),
        "dd4ec289-e01d-41c9-bb89-70fa845d4bf2" => Some("iCloud Keychain (Managed)"),
        "08987058-cadc-4b81-b6e1-30de50dcbe96"
        | "9ddd1817-af5a-4672-a2b9-3e3dd95000a9"
        | "6028b017-b1d4-4c02-b4b3-afcdafc96bb2" => Some("Windows Hello"),
        "bada5566-a7aa-401f-bd96-45619a55120d" => Some("1Password"),
        "d548826e-79b4-db40-a3d8-11116f7e8349" => Some("Bitwarden"),
        "531126d6-e717-415c-9320-3d9aa6981239" => Some("Dashlane"),
        "b78a0a55-6ef8-d246-a042-ba0f6d55050c" => Some("LastPass"),
        "b84e4048-15dc-4dd0-8640-f4f60813c8af" => Some("NordPass"),
        "50726f74-6f6e-5061-7373-50726f746f6e" => Some("Proton Pass"),
        "0ea242b4-43c4-4a1b-8b17-dd6d0b6baec6" => Some("Keeper"),
        "53414d53-554e-4700-0000-000000000000" => Some("Samsung Pass"),
        _ => None,
    }
}
