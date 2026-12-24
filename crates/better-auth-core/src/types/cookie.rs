use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::{Session, User};

/// The `SameSite` attribute of a cookie.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SameSite {
    /// Sent with same-site requests only.
    Strict,
    /// Also sent when a user navigates to the site.
    Lax,
    /// Sent with every request. Requires `Secure`.
    None,
}

impl SameSite {
    /// The attribute value, such as `Lax`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "Strict",
            Self::Lax => "Lax",
            Self::None => "None",
        }
    }
}

/// A cookie name prefix that browsers enforce attributes for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CookiePrefix {
    /// `__Host-`.
    Host,
    /// `__Secure-`.
    Secure,
}

/// The attributes of a cookie. Unset ones are not sent.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CookieOptions {
    /// The hosts the cookie is sent to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// When the cookie expires. `max_age` takes precedence.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<DateTime<Utc>>,
    /// Hides the cookie from scripts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_only: Option<bool>,
    /// Lifetime in seconds. Zero or less expires the cookie immediately.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_age: Option<i64>,
    /// The path that must be part of the requested URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Restricts the cookie to HTTPS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secure: Option<bool>,
    /// Restricts cross-site requests.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub same_site: Option<SameSite>,
    /// Stores the cookie in partitioned storage. Requires `secure`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partitioned: Option<bool>,
    /// Prefixes the cookie name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix: Option<CookiePrefix>,
}

impl CookieOptions {
    /// Applies the attributes `overrides` sets on top of these.
    #[must_use]
    pub fn merge(self, overrides: &Self) -> Self {
        let overrides = overrides.clone();
        Self {
            domain: overrides.domain.or(self.domain),
            expires: overrides.expires.or(self.expires),
            http_only: overrides.http_only.or(self.http_only),
            max_age: overrides.max_age.or(self.max_age),
            path: overrides.path.or(self.path),
            secure: overrides.secure.or(self.secure),
            same_site: overrides.same_site.or(self.same_site),
            partitioned: overrides.partitioned.or(self.partitioned),
            prefix: overrides.prefix.or(self.prefix),
        }
    }
}

/// A cookie Better Auth sets.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct BetterAuthCookie {
    /// The full cookie name, prefixes included.
    pub name: String,
    /// The attributes to set it with.
    pub attributes: CookieOptions,
}

/// The cookies of an auth instance.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct BetterAuthCookies {
    /// Holds the signed session token.
    pub session_token: BetterAuthCookie,
    /// Holds the cached session.
    pub session_data: BetterAuthCookie,
    /// Holds provider account data.
    pub account_data: BetterAuthCookie,
    /// Marks sessions that end with the browser session.
    pub dont_remember_token: BetterAuthCookie,
}

/// How the cookie cache is encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CookieCacheStrategy {
    /// Base64url with an HMAC-SHA256 signature.
    #[default]
    Compact,
    /// A signed JWT.
    Jwt,
    /// A JWE, encrypted with A256CBC-HS512.
    Jwe,
}

/// A validated cookie cache payload.
///
/// Legacy payloads have no version.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CookieCachePayload {
    /// The cached session.
    pub session: Session,
    /// The cached user.
    pub user: User,
    /// When the cache was written, in milliseconds since the Unix epoch.
    pub updated_at: i64,
    /// The configured cache version at that time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn serializes_only_the_attributes_that_are_set() {
        let options = CookieOptions {
            http_only: Some(true),
            max_age: Some(60),
            same_site: Some(SameSite::Lax),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&options).unwrap(),
            json!({ "httpOnly": true, "maxAge": 60, "sameSite": "lax" })
        );
    }

    #[test]
    fn merges_overrides() {
        let base = CookieOptions {
            path: Some("/".into()),
            secure: Some(true),
            ..Default::default()
        };
        let merged = base.merge(&CookieOptions {
            secure: Some(false),
            ..Default::default()
        });
        assert_eq!(merged.path.as_deref(), Some("/"));
        assert_eq!(merged.secure, Some(false));
    }

    #[test]
    fn accepts_a_cache_payload_without_a_version() {
        let payload: CookieCachePayload = serde_json::from_value(json!({
            "session": {
                "id": "s", "userId": "u", "token": "t",
                "createdAt": "2026-01-01T00:00:00.000Z",
                "updatedAt": "2026-01-01T00:00:00.000Z",
                "expiresAt": "2026-01-02T00:00:00.000Z",
            },
            "user": { "id": "u", "email": "Ada@Example.com", "name": "Ada" },
            "updatedAt": 1,
        }))
        .unwrap();
        assert_eq!(payload.version, None);
        assert_eq!(payload.user.email, "ada@example.com");
    }
}
