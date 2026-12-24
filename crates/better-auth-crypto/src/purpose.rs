use crate::{SecretConfig, SecretKey};
use hkdf::Hkdf;
use sha2::Sha256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncryptionPurpose {
    OAuthStateCookie,
    OAuthProxyState,
    OAuthProxyPackage,
    OAuthProxyProfile,
    OAuthLinkSessionToken,
    Custom(String),
}
impl EncryptionPurpose {
    pub fn as_str(&self) -> &str {
        match self {
            Self::OAuthStateCookie => "oauth-state-cookie",
            Self::OAuthProxyState => "oauth-proxy-state",
            Self::OAuthProxyPackage => "oauth-proxy-package",
            Self::OAuthProxyProfile => "oauth-proxy-profile",
            Self::OAuthLinkSessionToken => "oauth-link-session-token",
            Self::Custom(s) => s,
        }
    }
}

pub fn derive_purpose_key(secret: &SecretKey, purpose: EncryptionPurpose) -> SecretKey {
    let info = format!("better-auth:{}:v1", purpose.as_str());
    let derive = |s: &str| {
        let mut key = [0; 32];
        Hkdf::<Sha256>::new(Some(b"better-auth:oauth-encryption:v1"), s.as_bytes())
            .expand(info.as_bytes(), &mut key)
            .expect("valid HKDF output length");
        hex::encode(key)
    };
    match secret {
        SecretKey::Single(s) => SecretKey::Single(derive(s)),
        SecretKey::Rotated(c) => SecretKey::Rotated(SecretConfig {
            keys: c.keys.iter().map(|(&v, s)| (v, derive(s))).collect(),
            current_version: c.current_version,
            legacy_secret: c
                .legacy_secret
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(derive),
        }),
    }
}
