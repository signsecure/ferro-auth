use better_auth_crypto::*;
use serde_json::json;
const A: &str = "secret-a-at-least-32-chars-long!!";
const B: &str = "secret-b-at-least-32-chars-long!!";

fn config(keys: &[(u64, &str)], legacy: &str) -> SecretKey {
    build_secret_config(
        &keys
            .iter()
            .map(|(v, s)| VersionedSecret {
                version: *v,
                value: s.to_string(),
            })
            .collect::<Vec<_>>(),
        legacy,
    )
    .unwrap()
    .into()
}
fn old() -> SecretKey {
    config(&[(1, A)], "")
}
fn both() -> SecretKey {
    config(&[(2, B), (1, A)], "")
}
fn new() -> SecretKey {
    config(&[(2, B)], "")
}

#[test]
fn bare_hex() {
    assert!(parse_envelope("abcdef1234567890").is_none())
}
#[test]
fn valid_envelope() {
    assert_eq!(
        parse_envelope("$ba$2$abcdef1234567890"),
        Some(Envelope {
            version: 2,
            ciphertext: "abcdef1234567890"
        })
    )
}
#[test]
fn negative_envelope() {
    assert!(parse_envelope("$ba$-1$abc").is_none())
}
#[test]
fn invalid_envelope() {
    assert!(parse_envelope("$ba$abc$abc").is_none());
    assert!(parse_envelope("$ba$2").is_none())
}
#[test]
fn format() {
    assert_eq!(format_envelope(3, "deadbeef"), "$ba$3$deadbeef")
}

fn roundtrip(key: &SecretKey, prefix: &str) {
    let out = symmetric_encrypt(key, "hello world").unwrap();
    assert!(out.starts_with(prefix));
    if prefix.is_empty() {
        assert_eq!(hex::decode(&out).unwrap().len(), 24 + 11 + 16)
    }
    assert_eq!(symmetric_decrypt(key, &out).unwrap(), "hello world");
}
#[test]
fn single() {
    roundtrip(&A.into(), "")
}
#[test]
fn one_key() {
    roundtrip(&old(), "$ba$1$")
}
#[test]
fn rotation() {
    roundtrip(&both(), "$ba$2$")
}
#[test]
fn decrypt_old() {
    assert_eq!(
        symmetric_decrypt(&both(), &symmetric_encrypt(&old(), "old data").unwrap()).unwrap(),
        "old data"
    )
}
#[test]
fn legacy() {
    assert_eq!(
        symmetric_decrypt(
            &config(&[(2, B)], A),
            &symmetric_encrypt(&A.into(), "legacy data").unwrap()
        )
        .unwrap(),
        "legacy data"
    )
}
#[test]
fn missing_legacy() {
    assert!(
        symmetric_decrypt(
            &new(),
            &symmetric_encrypt(&A.into(), "legacy data").unwrap()
        )
        .unwrap_err()
        .to_string()
        .contains("no legacy secret available")
    )
}
#[test]
fn retired() {
    assert_eq!(
        symmetric_decrypt(&new(), &symmetric_encrypt(&old(), "test").unwrap())
            .unwrap_err()
            .to_string(),
        "Secret version 1 not found in keys (key may have been retired)"
    )
}
#[test]
fn gaps() {
    roundtrip(&config(&[(3, B), (1, A)], ""), "$ba$3$")
}

fn encode(key: &SecretKey) -> String {
    symmetric_encode_jwt(&json!({"foo":"bar"}), key, "test-salt", 3600).unwrap()
}
fn decode(token: &str, key: &SecretKey) {
    assert_eq!(
        symmetric_decode_jwt(token, key, "test-salt").unwrap()["foo"],
        "bar"
    )
}
#[test]
fn jwe_single() {
    decode(&encode(&A.into()), &A.into())
}
#[test]
fn jwe_config() {
    decode(&encode(&old()), &old())
}
#[test]
fn jwe_rotated() {
    decode(&encode(&old()), &both())
}
#[test]
fn jwe_no_kid() {
    let key = config(&[(2, B), (1, A)], A);
    decode(&encode(&A.into()), &key);
    // jose EncryptJWT fixture with no kid and a non-current key.
    decode(
        "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2Q0JDLUhTNTEyIn0..iWaY3Z1dHOHQxjAWfN8CbA.lYaATCyfBef-Krh0BTL9LC-hiZxc4NbkEu0O4Ch14LcE1av7Q_kXhFjdGEbjHUI-.i4Tf99MfY4t3mYZPeV-wzyZ54BM3JDo_DZb1Sjk0HIg",
        &key,
    );
}
#[test]
fn jwe_legacy() {
    decode(&encode(&A.into()), &config(&[(2, B)], A))
}
#[test]
fn jwe_mismatch() {
    assert!(symmetric_decode_jwt(&encode(&old()), &new(), "test-salt").is_none());
    let wrong = "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2Q0JDLUhTNTEyIiwia2lkIjoid3JvbmcifQ..0b-zDTLJC2Ud-OtREu5O8g.CNqnFqAJDXBzxxfE8krYmfH5TDjF7QQbbDl2CMmlLniHTtjsCVnQBwQwslBFsmfG.8uKi-LpTVpm7De09Ij7PdOLU76bWm1KdfzXQw3Bk2_A";
    assert!(symmetric_decode_jwt(wrong, &both(), "test-salt").is_none());
}
#[test]
fn empty_env() {
    for s in [None, Some("")] {
        assert!(parse_secrets_env(s).unwrap().is_none())
    }
}
#[test]
fn trim_env() {
    let list = parse_secrets("1: foo , 2:bar ").unwrap();
    assert_eq!(
        list.iter()
            .map(|s| (s.version, s.value.as_str()))
            .collect::<Vec<_>>(),
        [(1, "foo"), (2, "bar")]
    );
}
fn parse_err(s: &str) -> String {
    parse_secrets(s).err().unwrap().to_string()
}
#[test]
fn missing_separator() {
    assert!(parse_err("noseparator").contains("Expected format"))
}
#[test]
fn negative_version() {
    assert!(parse_err("-1:secret").contains("non-negative integer"))
}
#[test]
fn text_version() {
    assert!(parse_err("abc:secret").contains("non-negative integer"))
}
#[test]
fn empty_value() {
    assert!(parse_err("1:").contains("Empty secret value"))
}
#[test]
fn redacted_entry() {
    let secret = "bare-secret-0123456789abcdefghijklmnop";
    let e = parse_err(&format!("1:valid-secret,{secret}"));
    assert!(!e.contains(secret) && e.contains("position 2"));
}
#[test]
fn redacted_version() {
    let prefix = "Zm9vYmFyYmF6cXV4cXV1eA";
    let e = parse_err(&format!("{prefix}:tail"));
    assert!(!e.contains(prefix) && e.contains("position 1"));
}
fn invalid(items: &[(u64, &str)], message: &str) {
    let entries: Vec<_> = items
        .iter()
        .map(|&(version, s)| VersionedSecret {
            version,
            value: s.into(),
        })
        .collect();
    assert!(
        validate_secrets_array(&entries)
            .unwrap_err()
            .to_string()
            .contains(message)
    )
}
#[test]
fn empty_list() {
    invalid(&[], "at least one entry")
}
#[test]
fn duplicate() {
    invalid(&[(1, A), (1, B)], "Duplicate version")
}
#[test]
fn negative_entry() {
    assert!(serde_json::from_value::<VersionedSecret>(json!({"version":-1,"value":A})).is_err());
}
#[test]
fn blank_entry() {
    invalid(&[(1, "")], "Empty secret value")
}
#[test]
fn valid_config() {
    assert!(validate_secrets_array(&parse_secrets(&format!("2:{B},1:{A}")).unwrap()).is_ok())
}
fn strings() -> Vec<VersionedSecret> {
    serde_json::from_value(json!([{"version":"2","value":B},{"version":"1","value":A}])).unwrap()
}
#[test]
fn string_versions() {
    assert!(validate_secrets_array(&strings()).is_ok())
}
fn bad_string(version: &str) {
    assert!(
        serde_json::from_value::<VersionedSecret>(json!({"version":version,"value":A}))
            .err()
            .unwrap()
            .to_string()
            .contains("non-negative integer")
    )
}
#[test]
fn hex_version() {
    bad_string("0x10")
}
#[test]
fn scientific_version() {
    bad_string("1e2")
}
#[test]
fn coerced_duplicate() {
    let list: Vec<VersionedSecret> =
        serde_json::from_value(json!([{"version":"1","value":A},{"version":1,"value":B}])).unwrap();
    assert!(
        validate_secrets_array(&list)
            .unwrap_err()
            .to_string()
            .contains("Duplicate version")
    )
}
#[test]
fn key_map() {
    let SecretKey::Rotated(c) = both() else {
        panic!()
    };
    assert_eq!(c.current_version, 2);
    assert_eq!(c.keys[&1], A);
    assert_eq!(c.keys[&2], B);
    assert!(c.legacy_secret.is_none());
}
#[test]
fn include_legacy() {
    assert_eq!(
        build_secret_config(&strings(), "legacy")
            .unwrap()
            .legacy_secret
            .as_deref(),
        Some("legacy")
    )
}
#[test]
fn normalize_versions() {
    assert!(SecretKey::from(build_secret_config(&strings(), "").unwrap()) == both())
}
#[test]
fn exclude_default() {
    assert!(
        build_secret_config(&strings(), DEFAULT_SECRET)
            .unwrap()
            .legacy_secret
            .is_none()
    )
}
#[test]
fn default_production_and_strength() {
    assert!(validate_secret(DEFAULT_SECRET, true, false).is_err());
    assert!(validate_secret(DEFAULT_SECRET, true, true).is_ok());
    assert!(validate_secret("", false, false).is_err());
    assert_eq!(estimate_entropy("aaaaaaaaaa"), 0.);
    assert_eq!(estimate_entropy("abab"), 4.);
    assert_eq!(config(&[(1, A), (5, B)], "").current().unwrap(), A);
}
#[test]
fn missing_current() {
    let key = SecretKey::Rotated(SecretConfig {
        current_version: 9,
        keys: Default::default(),
        legacy_secret: None,
    });
    assert_eq!(
        symmetric_encrypt(&key, "data").unwrap_err().to_string(),
        "Secret version 9 not found in keys"
    );
}
#[test]
fn noble_ciphertext() {
    assert_eq!(symmetric_decrypt(&A.into(),"070707070707070707070707070707070707070707070707aed6d379f553edab4bb035ab8df9fd95ca6ea775543fe988e400d2").unwrap(),"hello world");
}
#[test]
fn jose_cbc_and_gcm() {
    for fixture in [
        "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2Q0JDLUhTNTEyIiwia2lkIjoiQ2Y0Yk1KcUVzVC11MF9tS3h1ajFuN2tGX0JqNHd0OGNERXp4OHFGRmFGayJ9..93PmkHc2ZYfs0TdJ40DPLA.IgDEcsEtaUSp6JXW4S6u66fA1VlDAGCy5hooWok4H709LiWEB09_feZtZ5rftUoG.Iq6zGIgurP1o6BVwhX_9Xz1nxQLAeIjA68GoxhD7xCU",
        "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoieFBiX3B4WHcyLV9NV0g0NXVUekJScFNyWXI3ZkIyUDl1WGx3NWE3Q3haYyJ9..0bf_9j0zhrO-GbeU.5nr6YidVaaUkQnVUCdXAvN-MIUQq9Orv6TiXve6xiRDE72zQ1qX-P3GH8JBWUcc.4uD-iqI_CXfJMvPHMomfUw",
        "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..pmpBbI2w7LNW0yLV.AX6JtBNz1Jokr_IkC2XFMOqJqQ-Xx2T5hW35P5C1bn5GLE5XLTiqadwgS4QWPdo.WOtS8EQonK-cjEgdlBO1PQ",
    ] {
        decode(fixture, &both());
        assert!(symmetric_decode_jwt(fixture, &both(), "other-salt").is_none())
    }
}

#[test]
fn timestamp_and_safe_integer_versions() {
    for version in [202601011200_u64, 9_007_199_254_740_991] {
        let entries = parse_secrets(&format!("{version}:{A}")).unwrap();
        let entry: VersionedSecret =
            serde_json::from_value(json!({"version":version,"value":A})).unwrap();
        assert_eq!(entries[0], entry);
        let key = build_secret_config(&entries, "").unwrap().into();
        let parsed: SecretKey = serde_json::from_value(json!({
            "currentVersion": version, "keys": { (version.to_string()): A }
        }))
        .unwrap();
        assert_eq!(parsed, key);
        roundtrip(&key, &format!("$ba${version}$"));
        assert_eq!(
            parse_envelope(&format!("$ba${version}$ab"))
                .unwrap()
                .version,
            version
        );
    }
    let invalid_version = 1_u64 << 53;
    invalid(&[(invalid_version, A)], "safe range");
    assert!(parse_secrets("9007199254740992:secret").is_err());
    assert!(parse_envelope("$ba$9007199254740992$ab").is_none());
    for version in [json!(invalid_version), json!(invalid_version.to_string())] {
        assert!(
            serde_json::from_value::<VersionedSecret>(json!({"version":version,"value":A}))
                .is_err()
        );
    }
    assert!(
        serde_json::from_value::<SecretConfig>(
            json!({"currentVersion":1,"keys":{"1":A,"9007199254740992":B}})
        )
        .is_err()
    );
}

#[test]
fn secret_debug_is_redacted() {
    let entries = strings();
    let config = build_secret_config(&entries, "legacy").unwrap();
    assert_eq!(format!("{:?}", entries[0]), "[REDACTED]");
    assert_eq!(format!("{config:?}"), "[REDACTED]");
    assert_eq!(format!("{:?}", SecretKey::Rotated(config)), "[REDACTED]");
    assert_eq!(format!("{:?}", SecretKey::from(A)), "[REDACTED]");
}

#[test]
fn test_env_controls_default_secret_validation() {
    // Set process environment only on isolated test invocations.
    if let Ok(expected) = std::env::var("BA_CRYPTO_EXPECT_TEST_MODE") {
        assert_eq!(
            resolve_secret_config(Some(DEFAULT_SECRET), None).is_ok(),
            expected == "true"
        );
        return;
    }
    for (test, expected) in [("1", "true"), ("false", "false"), ("", "false")] {
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "test_env_controls_default_secret_validation"])
            .env("NODE_ENV", "production")
            .env("TEST", test)
            .env("BA_CRYPTO_EXPECT_TEST_MODE", expected)
            .env_remove("BETTER_AUTH_SECRETS")
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "TEST={test}: {}",
            String::from_utf8_lossy(&result.stdout)
        );
    }
}
