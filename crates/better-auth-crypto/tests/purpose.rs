use EncryptionPurpose::*;
use better_auth_crypto::*;
const A: &str = "old-secret-at-least-32-characters!!";
const B: &str = "new-secret-at-least-32-characters!!";
fn scopes() -> [EncryptionPurpose; 6] {
    [
        OAuthStateCookie,
        OAuthProxyState,
        OAuthProxyPackage,
        OAuthProxyProfile,
        OAuthLinkSessionToken,
        Custom("example".into()),
    ]
}
fn derive(key: &SecretKey, p: &EncryptionPurpose) -> SecretKey {
    derive_purpose_key(key, p.clone())
}
fn keys(current: u64, values: &[(u64, &str)], legacy: Option<&str>) -> SecretKey {
    SecretConfig {
        current_version: current,
        keys: values.iter().map(|&(i, s)| (i, s.into())).collect(),
        legacy_secret: legacy.map(str::to_owned),
    }
    .into()
}
fn assert_scope(cipher: &str, key: &SecretKey, purpose: &EncryptionPurpose, data: &str) {
    for p in scopes() {
        let result = symmetric_decrypt(&derive(key, &p), cipher);
        if p == *purpose {
            assert_eq!(result.unwrap(), data)
        } else {
            assert!(result.is_err())
        }
    }
    assert!(symmetric_decrypt(key, cipher).is_err())
}
macro_rules! purpose_cases {
    ($module:ident,$purpose:expr) => {
        mod $module {
            use super::*;
            #[test]
            fn isolated() {
                let key = "shared-secret-at-least-32-characters".into();
                let cipher =
                    symmetric_encrypt(&derive(&key, &$purpose), "synthetic payload").unwrap();
                assert_scope(&cipher, &key, &$purpose, "synthetic payload")
            }
            #[test]
            fn legacy() {
                let key = keys(2, &[(2, B)], Some(A));
                let cipher =
                    symmetric_encrypt(&derive(&A.into(), &$purpose), "in-flight derived profile")
                        .unwrap();
                assert!(!cipher.starts_with("$ba$"));
                assert_scope(&cipher, &key, &$purpose, "in-flight derived profile");
            }
            #[test]
            fn rotation() {
                let old = keys(1, &[(1, A)], None);
                let rotated = keys(2, &[(1, A), (2, B)], Some(A));
                let cipher = symmetric_encrypt(&derive(&old, &$purpose), "old profile").unwrap();
                assert!(cipher.starts_with("$ba$1$"));
                assert_scope(&cipher, &rotated, &$purpose, "old profile");
                let raw = symmetric_encrypt(&A.into(), "pre-upgrade profile").unwrap();
                assert!(symmetric_decrypt(&derive(&rotated, &$purpose), &raw).is_err());
            }
        }
    };
}
purpose_cases!(state_cookie, OAuthStateCookie);
purpose_cases!(proxy_state, OAuthProxyState);
purpose_cases!(proxy_package, OAuthProxyPackage);
purpose_cases!(proxy_profile, OAuthProxyProfile);
purpose_cases!(link_session_token, OAuthLinkSessionToken);
purpose_cases!(custom, Custom("example".into()));
#[test]
fn javascript_hkdf() {
    let key = "shared-secret-at-least-32-characters".into();
    assert_eq!(
        derive(&key, &OAuthStateCookie).current().unwrap(),
        "01b9f8ed455a13cb2148be83a3a63112ea0dde9bb3f32f8cc00e2746dc0644f5"
    );
}
