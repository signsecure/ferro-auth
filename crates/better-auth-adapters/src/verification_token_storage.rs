use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use better_auth_core::types::{StoreIdentifierConfig, StoreIdentifierOption};
use better_auth_crypto::{SecretKey, symmetric_decrypt, symmetric_encrypt};
use sha2::{Digest, Sha256};

pub fn get_storage_option<'a>(
    id: &str,
    config: Option<&'a StoreIdentifierConfig>,
) -> Option<&'a StoreIdentifierOption> {
    let cfg = config?;
    Some(
        cfg.overrides
            .iter()
            .find(|(prefix, _)| id.starts_with(prefix.as_str()))
            .map_or(&cfg.default, |(_, v)| v),
    )
}
pub async fn process_identifier(
    id: &str,
    option: Option<&StoreIdentifierOption>,
) -> Result<String> {
    match option {
        Some(StoreIdentifierOption::Hashed) => Ok(URL_SAFE_NO_PAD.encode(Sha256::digest(id))),
        Some(StoreIdentifierOption::Custom(hash)) => hash(id.into()).await,
        _ => Ok(id.into()),
    }
}
#[derive(Clone, Default)]
pub enum TokenStorage {
    #[default]
    Plain,
    Hashed,
    Encrypted(Arc<SecretKey>),
}
impl TokenStorage {
    pub(crate) fn is_stored_hash(&self, value: &str) -> bool {
        matches!(self, Self::Hashed)
            && value.len() == 43
            && URL_SAFE_NO_PAD
                .decode(value)
                .is_ok_and(|bytes| bytes.len() == 32)
    }
    pub fn store(&self, value: &str) -> Result<String> {
        match self {
            Self::Plain => Ok(value.into()),
            Self::Hashed => Ok(URL_SAFE_NO_PAD.encode(Sha256::digest(value))),
            Self::Encrypted(key) => symmetric_encrypt(key, value).map_err(Error::other),
        }
    }
    pub fn load(&self, value: &str) -> Result<String> {
        match self {
            Self::Encrypted(key) => symmetric_decrypt(key, value).map_err(Error::other),
            _ => Ok(value.into()),
        }
    }
}
