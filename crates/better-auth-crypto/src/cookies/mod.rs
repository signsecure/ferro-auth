//! Cookie handling.
mod cache;
mod headers;
mod json;
mod store;
use crate::{CryptoError::Config, Result, SecretKey, constant_time_equal, make_signature};
pub use cache::*;
use chrono::{DateTime, Utc};
pub use headers::*;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
pub use store::*;

pub const SECURE_COOKIE_PREFIX: &str = "__Secure-";
pub const HOST_COOKIE_PREFIX: &str = "__Host-";

#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct CookieAttributes {
    pub value: String,
    pub max_age: Option<i64>,
    pub expires: Option<DateTime<Utc>>,
    pub domain: Option<String>,
    pub path: Option<String>,
    pub secure: Option<bool>,
    pub http_only: Option<bool>,
    pub partitioned: Option<bool>,
    pub same_site: Option<String>,
    pub extensions: IndexMap<String, Option<String>>,
}

impl CookieAttributes {
    pub fn overlay(&mut self, other: &Self) {
        macro_rules! fields {
            ($($name:ident),*) => {
                $(if other.$name.is_some() {
                    self.$name.clone_from(&other.$name);
                })*
            };
        }
        fields!(
            max_age,
            expires,
            domain,
            path,
            secure,
            http_only,
            partitioned,
            same_site
        );
        self.extensions.extend(other.extensions.clone());
    }
}

pub fn to_cookie_options(attrs: &CookieAttributes) -> CookieAttributes {
    CookieAttributes {
        value: String::new(),
        extensions: IndexMap::new(),
        ..attrs.clone()
    }
}

#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BetterAuthCookie {
    pub name: String,
    pub attributes: CookieAttributes,
}

#[derive(Clone, Debug)]
pub struct BetterAuthCookies {
    pub session_token: BetterAuthCookie,
    pub session_data: BetterAuthCookie,
    pub account_data: BetterAuthCookie,
    pub dont_remember_token: BetterAuthCookie,
}

#[derive(Clone, Debug, Default)]
pub struct CookieConfig {
    pub base_url: Option<String>,
    /// Use "auto" for dynamic URLs without a fixed protocol.
    pub dynamic_protocol: Option<String>,
    pub use_secure_cookies: Option<bool>,
    pub production: Option<bool>,
    pub cross_subdomain_cookies: bool,
    pub domain: Option<String>,
    pub cookie_prefix: Option<String>,
    pub default_cookie_attributes: CookieAttributes,
    pub cookies: IndexMap<String, BetterAuthCookie>,
    pub session_expires_in: Option<i64>,
    pub cache_max_age: Option<i64>,
}

#[derive(Clone, Debug)]
pub struct CookieFactory {
    prefix: String,
    secure: bool,
    defaults: CookieAttributes,
    cookies: IndexMap<String, BetterAuthCookie>,
}

pub fn create_cookie_factory(config: CookieConfig) -> Result<CookieFactory> {
    let base = config.base_url.as_deref().filter(|s| !s.is_empty());
    let secure = config
        .use_secure_cookies
        .or(match config.dynamic_protocol.as_deref() {
            Some("https") => Some(true),
            Some("http") => Some(false),
            _ => None,
        })
        .or_else(|| base.map(|url| url.starts_with("https://")))
        .or(config.production)
        .unwrap_or_else(|| std::env::var("NODE_ENV").as_deref() == Ok("production"));
    let domain = if config.cross_subdomain_cookies {
        let domain = config
            .domain
            .clone()
            .filter(|d| !d.is_empty())
            .or_else(|| url::Url::parse(base?).ok()?.host_str().map(str::to_owned));
        if domain.is_none() && config.dynamic_protocol.is_none() {
            return Err(Config(
                "baseURL is required when crossSubdomainCookies are enabled.".into(),
            ));
        }
        domain
    } else {
        None
    };
    let prefix = config
        .cookie_prefix
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "better-auth".into());
    let mut defaults = CookieAttributes {
        secure: Some(secure),
        same_site: Some("lax".into()),
        path: Some("/".into()),
        http_only: Some(true),
        domain,
        ..Default::default()
    };
    defaults.overlay(&config.default_cookie_attributes);
    Ok(CookieFactory {
        prefix,
        secure,
        defaults,
        cookies: config.cookies,
    })
}

impl CookieFactory {
    pub fn create(&self, kind: &str, overrides: CookieAttributes) -> BetterAuthCookie {
        let custom = self.cookies.get(kind);
        let mut name = custom
            .map(|c| c.name.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("{}.{kind}", self.prefix));
        if self.secure {
            name.insert_str(0, SECURE_COOKIE_PREFIX)
        }
        let mut attributes = self.defaults.clone();
        attributes.overlay(&overrides);
        if let Some(c) = custom {
            attributes.overlay(&c.attributes)
        }
        BetterAuthCookie { name, attributes }
    }
}

pub fn create_cookie_getter(
    config: &CookieConfig,
) -> Result<impl Fn(&str, CookieAttributes) -> BetterAuthCookie + use<>> {
    let factory = create_cookie_factory(config.clone())?;
    Ok(move |kind: &str, attrs: CookieAttributes| factory.create(kind, attrs))
}

pub fn get_cookies(config: &CookieConfig) -> Result<BetterAuthCookies> {
    let create = create_cookie_getter(config)?;
    let age = |max_age: Option<i64>, default| CookieAttributes {
        max_age: Some(max_age.filter(|&n| n != 0).unwrap_or(default)),
        ..Default::default()
    };
    Ok(BetterAuthCookies {
        session_token: create("session_token", age(config.session_expires_in, 604800)),
        session_data: create("session_data", age(config.cache_max_age, 300)),
        account_data: create("account_data", age(config.cache_max_age, 300)),
        dont_remember_token: create("dont_remember", CookieAttributes::default()),
    })
}

/// Returns the semantic value. The Set-Cookie writer percent-encodes it once.
pub fn sign_cookie_value(value: &str, key: &SecretKey) -> Result<String> {
    Ok(format!(
        "{value}.{}",
        make_signature(value, key.current()?.as_bytes())
    ))
}

pub fn verify_signed_cookie_value<'a>(signed: &'a str, key: &SecretKey) -> Option<&'a str> {
    let (value, signature) = signed.rsplit_once('.')?;
    if value.is_empty() || signature.len() != 44 {
        return None;
    }
    constant_time_equal(
        make_signature(value, key.current().ok()?.as_bytes()).as_bytes(),
        signature.as_bytes(),
    )
    .then_some(value)
}
