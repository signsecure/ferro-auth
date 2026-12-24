//! Cryptography (scrypt, XChaCha20-Poly1305, HMAC, HKDF, JWS/JWE/JWKS, secret rotation, purpose keys)
//! and Cookie utilities (signing, parsing, chunking, cookie cache) for Better Auth.

pub mod buffer;
pub mod cookies;
pub mod hmac;
pub mod jwt;
pub mod password;
pub mod purpose;
pub mod random;
pub mod secret;
pub mod symmetric;

pub use buffer::*;
pub use hmac::*;
pub use jwt::*;
pub use password::*;
pub use purpose::*;
pub use random::*;
pub use secret::*;
pub use symmetric::*;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("{0}")]
    Config(String),
    #[error("Invalid password hash")]
    InvalidPasswordHash,
    #[error("Password derivation failed")]
    Password,
    #[error("Encryption failed")]
    Encryption,
    #[error("Decryption failed")]
    Decryption,
    #[error("Invalid JSON Web Key or incompatible algorithm")]
    InvalidKey,
    #[error("Invalid token")]
    InvalidToken,
    #[error("Invalid cookie")]
    InvalidCookie,
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

pub(crate) type Result<T> = std::result::Result<T, CryptoError>;
