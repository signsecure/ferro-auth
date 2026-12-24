//! Complete port of `packages/core/src/oauth2/basic-credentials.test.ts`.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use better_auth_oauth2::basic_credentials::{
    BasicCredentials, decode_basic_credentials, encode_basic_credentials,
};

#[test]
fn round_trips_simple_ascii_credentials() {
    let header = encode_basic_credentials("alice", "secret");
    assert!(header.starts_with("Basic "));
    assert_eq!(
        decode_basic_credentials(&header).unwrap(),
        BasicCredentials {
            client_id: "alice".to_string(),
            client_secret: "secret".to_string(),
        }
    );
}

#[test]
fn round_trips_credentials_containing_reserved_characters() {
    let client_id = "id:with/special@chars";
    let client_secret = "secret with spaces & symbols+";
    let header = encode_basic_credentials(client_id, client_secret);
    assert_eq!(
        decode_basic_credentials(&header).unwrap(),
        BasicCredentials {
            client_id: client_id.to_string(),
            client_secret: client_secret.to_string(),
        }
    );
}

#[test]
fn uses_form_urlencoded_for_each_value() {
    let client_id = "alice!*'";
    let client_secret = "p@ss word (1)";
    let header = encode_basic_credentials(client_id, client_secret);

    let expected_client_id = "alice%21*%27";
    let expected_client_secret = "p%40ss+word+%281%29";
    let payload = format!("{expected_client_id}:{expected_client_secret}");
    let expected_header = format!("Basic {}", STANDARD.encode(payload.as_bytes()));

    assert_eq!(header, expected_header);
    assert_eq!(
        decode_basic_credentials(&header).unwrap(),
        BasicCredentials {
            client_id: client_id.to_string(),
            client_secret: client_secret.to_string(),
        }
    );
}

#[test]
fn decodes_plus_and_percent20_symmetrically_as_space() {
    let plus = format!("Basic {}", STANDARD.encode(b"user:hello+world"));
    let pct = format!("Basic {}", STANDARD.encode(b"user:hello%20world"));
    assert_eq!(
        decode_basic_credentials(&plus).unwrap().client_secret,
        "hello world"
    );
    assert_eq!(
        decode_basic_credentials(&pct).unwrap().client_secret,
        "hello world"
    );
}

#[test]
fn round_trips_client_secret_containing_colon() {
    let header = encode_basic_credentials("id", "abc:def:ghi");
    assert_eq!(
        decode_basic_credentials(&header).unwrap(),
        BasicCredentials {
            client_id: "id".to_string(),
            client_secret: "abc:def:ghi".to_string(),
        }
    );
}

#[test]
fn round_trips_non_ascii_credentials() {
    let client_id = "クライアント";
    let client_secret = "🔑secret";
    let header = encode_basic_credentials(client_id, client_secret);
    assert_eq!(
        decode_basic_credentials(&header).unwrap(),
        BasicCredentials {
            client_id: client_id.to_string(),
            client_secret: client_secret.to_string(),
        }
    );
}

#[test]
fn rejects_header_without_basic_prefix() {
    let err = decode_basic_credentials("Bearer abc").unwrap_err();
    assert!(err.to_string().contains("not a Basic credential"));
}

#[test]
fn accepts_basic_scheme_case_insensitively() {
    let payload = STANDARD.encode(b"alice:secret");
    for scheme in ["Basic", "basic", "BASIC", "BaSiC"] {
        assert_eq!(
            decode_basic_credentials(&format!("{scheme} {payload}")).unwrap(),
            BasicCredentials {
                client_id: "alice".to_string(),
                client_secret: "secret".to_string(),
            }
        );
    }
}

#[test]
fn accepts_multiple_spaces_between_scheme_and_credentials() {
    let payload = STANDARD.encode(b"alice:secret");
    assert_eq!(
        decode_basic_credentials(&format!("Basic   {payload}")).unwrap(),
        BasicCredentials {
            client_id: "alice".to_string(),
            client_secret: "secret".to_string(),
        }
    );
}

#[test]
fn rejects_missing_separator_or_empty_halves() {
    let missing = STANDARD.encode(b"missing-colon");
    assert!(
        decode_basic_credentials(&format!("Basic {missing}"))
            .unwrap_err()
            .to_string()
            .contains("separator")
    );

    let empty_id = STANDARD.encode(b":secret");
    assert!(
        decode_basic_credentials(&format!("Basic {empty_id}"))
            .unwrap_err()
            .to_string()
            .contains("non-empty")
    );

    let empty_secret = STANDARD.encode(b"id:");
    assert!(
        decode_basic_credentials(&format!("Basic {empty_secret}"))
            .unwrap_err()
            .to_string()
            .contains("non-empty")
    );
}

#[test]
fn passes_invalid_percent_encoding_through_untouched() {
    let payload = STANDARD.encode(b"id:%ZZ");
    assert_eq!(
        decode_basic_credentials(&format!("Basic {payload}")).unwrap(),
        BasicCredentials {
            client_id: "id".to_string(),
            client_secret: "%ZZ".to_string(),
        }
    );
}
