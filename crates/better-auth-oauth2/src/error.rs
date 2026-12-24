//! Error types for `better-auth-oauth2`.

use std::fmt;

use serde_json::Value;
use thiserror::Error;

/// Structured JOSE / JWS / JWKS verification errors matching upstream `jose` error codes.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum JoseError {
    #[error("{0}")]
    JwsInvalid(String),

    #[error("signature verification failed")]
    JwsSignatureVerificationFailed,

    #[error("token expired")]
    JwtExpired,

    #[error("JWT claim validation failed for \"{claim}\": {message}")]
    JwtClaimValidationFailed { claim: String, message: String },

    #[error("algorithm \"{0}\" is not allowed")]
    AlgNotAllowed(String),

    #[error("{0}")]
    JoseNotSupported(String),

    #[error("JWKS is invalid: {0}")]
    JwksInvalid(String),

    #[error("no applicable key found in the JSON Web Key Set")]
    JwksNoMatchingKey,

    #[error("multiple matching keys found in the JSON Web Key Set")]
    JwksMultipleMatchingKeys,

    #[error("request timed out")]
    JwksTimeout,
}

impl JoseError {
    /// Returns the upstream `jose`-compatible error code string.
    pub fn code(&self) -> &'static str {
        match self {
            Self::JwsInvalid(_) => "ERR_JWS_INVALID",
            Self::JwsSignatureVerificationFailed => "ERR_JWS_SIGNATURE_VERIFICATION_FAILED",
            Self::JwtExpired => "ERR_JWT_EXPIRED",
            Self::JwtClaimValidationFailed { .. } => "ERR_JWT_CLAIM_VALIDATION_FAILED",
            Self::AlgNotAllowed(_) => "ERR_JOSE_ALG_NOT_ALLOWED",
            Self::JoseNotSupported(_) => "ERR_JOSE_NOT_SUPPORTED",
            Self::JwksInvalid(_) => "ERR_JWKS_INVALID",
            Self::JwksNoMatchingKey => "ERR_JWKS_NO_MATCHING_KEY",
            Self::JwksMultipleMatchingKeys => "ERR_JWKS_MULTIPLE_MATCHING_KEYS",
            Self::JwksTimeout => "ERR_JWKS_TIMEOUT",
        }
    }

    /// Returns `true` if this error represents JWKS infrastructure failure rather than a bad token.
    pub fn is_infrastructure_error(&self) -> bool {
        matches!(
            self,
            Self::JwksTimeout | Self::JwksInvalid(_) | Self::JwksMultipleMatchingKeys
        )
    }
}

/// DPoP binding error code per RFC 9449.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DpopBindingErrorCode {
    InvalidToken,
    InvalidDpopProof,
}

impl DpopBindingErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidToken => "invalid_token",
            Self::InvalidDpopProof => "invalid_dpop_proof",
        }
    }
}

/// Unified error type for `better-auth-oauth2`.
#[derive(Error)]
pub enum OAuth2Error {
    /// Server-side OAuth fetch refused an HTTP redirect to prevent SSRF.
    #[error(
        "The OAuth endpoint \"{endpoint}\" returned an HTTP redirect. Server-side OAuth fetches refuse redirects to prevent SSRF; configure the final endpoint URL."
    )]
    RedirectRefused { endpoint: String },

    /// HTTP / transport error.
    #[error("HTTP error: {0}")]
    Http(String),

    /// HTTP error response with status code and optional body.
    #[error("HTTP status {status}: {message}")]
    HttpStatus {
        status: u16,
        message: String,
        body: Option<Value>,
    },

    /// Token endpoint returned 200 OK with an error body or missing access_token.
    #[error("Invalid token response")]
    TokenResponse(Value),

    /// Configuration or input validation error.
    #[error("{0}")]
    InvalidConfig(String),

    /// Operation or algorithm is not supported by this provider/build.
    #[error("Unsupported: {0}")]
    Unsupported(String),

    /// Basic credentials encoding/decoding error.
    #[error("{0}")]
    BasicCredentials(String),

    /// Cryptographic / key material error.
    #[error("Crypto error: {0}")]
    Crypto(String),

    /// JOSE / JWS / JWKS verification error.
    #[error(transparent)]
    Jose(#[from] JoseError),

    /// JWKS fetch infrastructure error (sanitized).
    #[error("{0}")]
    JwksFetchFailed(String),

    /// DPoP proof validation error (`invalid_dpop_proof`).
    #[error("{0}")]
    InvalidDpopProof(String),

    /// DPoP binding error (`invalid_token` or `invalid_dpop_proof`).
    #[error("{message}")]
    DpopBinding {
        code: DpopBindingErrorCode,
        message: String,
    },

    /// Unauthorized API error (HTTP 401), optionally carrying RFC 6750 `error` code.
    #[error("{message}")]
    Unauthorized {
        message: String,
        error: Option<String>,
        error_description: Option<String>,
    },

    /// Forbidden insufficient-scope API error (HTTP 403, RFC 6750 §3.1).
    #[error("{description}")]
    InsufficientScope { scope: String, description: String },

    /// Internal server error (HTTP 500, e.g. introspection endpoint failure).
    #[error("{0}")]
    InternalServerError(String),
}

impl fmt::Debug for OAuth2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RedirectRefused { endpoint } => f
                .debug_struct("RedirectRefused")
                .field("endpoint", endpoint)
                .finish(),
            Self::Http(msg) => f.debug_tuple("Http").field(msg).finish(),
            Self::HttpStatus {
                status,
                message,
                body,
            } => f
                .debug_struct("HttpStatus")
                .field("status", status)
                .field("message", message)
                .field("body", &body.as_ref().map(|_| "[REDACTED]"))
                .finish(),
            Self::TokenResponse(_) => f.debug_tuple("TokenResponse").field(&"[REDACTED]").finish(),
            Self::InvalidConfig(msg) => f.debug_tuple("InvalidConfig").field(msg).finish(),
            Self::Unsupported(msg) => f.debug_tuple("Unsupported").field(msg).finish(),
            Self::BasicCredentials(msg) => f.debug_tuple("BasicCredentials").field(msg).finish(),
            Self::Crypto(msg) => f.debug_tuple("Crypto").field(msg).finish(),
            Self::Jose(err) => f.debug_tuple("Jose").field(err).finish(),
            Self::JwksFetchFailed(msg) => f.debug_tuple("JwksFetchFailed").field(msg).finish(),
            Self::InvalidDpopProof(msg) => f.debug_tuple("InvalidDpopProof").field(msg).finish(),
            Self::DpopBinding { code, message } => f
                .debug_struct("DpopBinding")
                .field("code", code)
                .field("message", message)
                .finish(),
            Self::Unauthorized {
                message,
                error,
                error_description,
            } => f
                .debug_struct("Unauthorized")
                .field("message", message)
                .field("error", error)
                .field("error_description", error_description)
                .finish(),
            Self::InsufficientScope { scope, description } => f
                .debug_struct("InsufficientScope")
                .field("scope", scope)
                .field("description", description)
                .finish(),
            Self::InternalServerError(msg) => {
                f.debug_tuple("InternalServerError").field(msg).finish()
            }
        }
    }
}

impl OAuth2Error {
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::Unauthorized {
            message: message.into(),
            error: None,
            error_description: None,
        }
    }

    pub fn invalid_token(message: impl Into<String>) -> Self {
        let msg = message.into();
        Self::Unauthorized {
            message: msg.clone(),
            error: Some("invalid_token".to_string()),
            error_description: Some(msg),
        }
    }

    pub fn dpop_unauthorized(message: impl Into<String>, code: Option<&str>) -> Self {
        let msg = message.into();
        match code {
            Some(c) => Self::Unauthorized {
                message: msg.clone(),
                error: Some(c.to_string()),
                error_description: Some(msg),
            },
            None => Self::Unauthorized {
                message: msg,
                error: None,
                error_description: None,
            },
        }
    }

    pub fn is_dpop_proof_error(&self) -> bool {
        matches!(self, Self::InvalidDpopProof(_))
    }

    pub fn is_dpop_binding_error(&self) -> bool {
        matches!(self, Self::DpopBinding { .. })
    }

    pub fn is_insufficient_scope(&self) -> bool {
        matches!(self, Self::InsufficientScope { .. })
    }

    pub fn jose_code(&self) -> Option<&'static str> {
        match self {
            Self::Jose(e) => Some(e.code()),
            _ => None,
        }
    }
}
