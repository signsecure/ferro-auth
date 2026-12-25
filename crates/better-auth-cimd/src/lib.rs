//! OAuth Client ID Metadata Documents.
mod cache;
mod client_store;
mod jwks;
mod resolver;
mod transport;
mod validation;
use better_auth_core::{db::SecondaryStorage, types::Plugin};
pub use cache::{CacheHeaders, cache_ttl, update_cache_headers};
pub use client_store::*;
pub use resolver::*;
use std::{sync::Arc, time::Duration};
pub use transport::*;
use url::Url;
pub use validation::*;

pub const CIMD_CLIENT_DISCOVERY_ID: &str = "cimd";
pub type Result<T> = std::result::Result<T, CimdError>;
#[derive(Debug, Clone, thiserror::Error)]
pub enum CimdError {
    #[error("{0}")]
    Invalid(String),
    #[error("metadata document fetch returned HTTP {0}")]
    Http(u16),
    #[error("{0}")]
    Transport(&'static str),
    #[error("{0}")]
    Transient(&'static str),
    #[error("metadata document exceeds size limit")]
    TooLarge,
    #[error("metadata DNS lookup capacity exceeded")]
    Capacity,
    #[error("metadata fetch refused: {0}")]
    Limited(&'static str),
    #[error("failed to persist metadata")]
    Storage,
}
impl CimdError {
    pub fn is_transient(&self) -> bool {
        matches!(self, Self::Transient(_) | Self::Http(500 | 502 | 503 | 504))
    }
    pub fn code(&self) -> &'static str {
        match self {
            Self::Limited(_) | Self::Capacity => "temporarily_unavailable",
            _ => "invalid_client",
        }
    }
}
#[derive(Clone, Debug)]
pub struct CimdMetadataFetchPolicy {
    pub minimum_fetch_interval: Duration,
    pub maximum_concurrent_fetches: usize,
    pub maximum_concurrent_fetches_per_origin: usize,
    pub maximum_fetches_per_minute: usize,
    pub maximum_fetches_per_origin_per_minute: usize,
}
impl Default for CimdMetadataFetchPolicy {
    fn default() -> Self {
        Self {
            minimum_fetch_interval: Duration::from_secs(1),
            maximum_concurrent_fetches: 16,
            maximum_concurrent_fetches_per_origin: 4,
            maximum_fetches_per_minute: 120,
            maximum_fetches_per_origin_per_minute: 30,
        }
    }
}
pub type UrlPolicy = Arc<dyn Fn(&str) -> bool + Send + Sync>;
pub type JwksPolicy = Arc<dyn Fn(&str, &str) -> bool + Send + Sync>;
#[derive(Clone)]
pub struct CimdOptions {
    pub validation: CimdMetadataValidationOptions,
    pub timeout: Duration,
    pub max_response_bytes: usize,
    pub max_jwks_response_bytes: usize,
    pub min_ttl: Duration,
    pub default_ttl: Duration,
    pub max_ttl: Duration,
    pub metadata_stale_if_error: Option<Duration>,
    pub metadata_fetch_policy: CimdMetadataFetchPolicy,
    pub max_cache_entries: usize,
    pub secondary_storage: Option<Arc<dyn SecondaryStorage>>,
    /// Exact, explicitly trusted hosts exempt from the public address requirement.
    pub allowed_hosts: Vec<String>,
    /// Only for HTTP tests with explicitly allowed loopback literals.
    pub allow_http_loopback: bool,
    pub is_metadata_document_url_allowed: Option<UrlPolicy>,
    pub trusted_origins: Vec<String>,
    pub is_cross_origin_jwks_uri_allowed: Option<JwksPolicy>,
    pub on_client_created: Option<Notification<CimdClientCreatedEvent>>,
    pub on_client_refreshed: Option<Notification<CimdClientRefreshedEvent>>,
}
impl Default for CimdOptions {
    fn default() -> Self {
        Self {
            validation: Default::default(),
            timeout: Duration::from_secs(5),
            max_response_bytes: 5120,
            max_jwks_response_bytes: 65536,
            min_ttl: Duration::ZERO,
            default_ttl: Duration::from_secs(3600),
            max_ttl: Duration::from_secs(3600),
            metadata_stale_if_error: None,
            metadata_fetch_policy: Default::default(),
            max_cache_entries: 1000,
            secondary_storage: None,
            allowed_hosts: vec![],
            allow_http_loopback: false,
            is_metadata_document_url_allowed: None,
            trusted_origins: vec![],
            is_cross_origin_jwks_uri_allowed: None,
            on_client_created: None,
            on_client_refreshed: None,
        }
    }
}
impl CimdOptions {
    fn local_test_url(&self, u: &Url) -> bool {
        self.allow_http_loopback
            && u.scheme() == "http"
            && u.host_str().is_some_and(|h| {
                better_auth_utils::host::is_loopback_ip(h)
                    && self.allowed_hosts.iter().any(|s| s == h)
            })
    }
    pub fn validate_url(&self, id: &str) -> Result<Url> {
        if let Ok(url) = Url::parse(id)
            && self.local_test_url(&url)
        {
            validation::parse_id(&format!("https{}", &id[4..]), &self.allowed_hosts)
                .map_err(CimdError::Invalid)?;
            return Ok(url);
        }
        validation::parse_id(id, &self.allowed_hosts).map_err(CimdError::Invalid)
    }
    pub fn check_jwks_uri(&self, doc: &CimdMetadata) -> Result<()> {
        if let Some(uri) = &doc.jwks_uri {
            let origin = |s: &str| {
                Url::parse(s)
                    .map(|u| u.origin().ascii_serialization())
                    .map_err(|_| CimdError::Invalid("invalid URL".into()))
            };
            let other = origin(uri)?;
            if other != origin(&doc.client_id)?
                && !self
                    .trusted_origins
                    .iter()
                    .any(|pattern| better_auth_utils::matches_origin_pattern(&other, pattern, None))
                && !self
                    .is_cross_origin_jwks_uri_allowed
                    .as_ref()
                    .is_some_and(|cb| {
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            cb(&doc.client_id, uri)
                        }))
                        .unwrap_or(false)
                    })
            {
                return Err(CimdError::Invalid(
                    "jwks_uri must have the same origin as client_id or a trusted origin".into(),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct CimdPlugin {
    pub service: CimdService,
}
#[async_trait::async_trait]
impl Plugin for CimdPlugin {
    fn id(&self) -> &str {
        CIMD_CLIENT_DISCOVERY_ID
    }
    fn version(&self) -> Option<&str> {
        Some(env!("CARGO_PKG_VERSION"))
    }
    async fn init(
        &self,
        ctx: &better_auth_core::types::AuthContext,
    ) -> better_auth_core::Result<better_auth_core::types::PluginInit> {
        let mut options = (*self.service.options).clone();
        options.trusted_origins.extend(ctx.trusted_origins.clone());
        if options.secondary_storage.is_none() {
            options.secondary_storage = ctx.options.secondary_storage.clone()
        }
        // Give each auth context its own governor and local cache.
        let service = CimdService::new(options).map_err(better_auth_core::Error::other)?;
        Ok(better_auth_core::types::PluginInit {
            context: Some(Box::new(move |ctx| {
                ctx.extensions.insert(service);
            })),
            options: None,
        })
    }
}
impl CimdPlugin {
    pub fn discovery_metadata(&self) -> serde_json::Value {
        serde_json::json!({"client_id_metadata_document_supported":true})
    }
}
pub fn cimd(options: CimdOptions) -> Result<CimdPlugin> {
    Ok(CimdPlugin {
        service: CimdService::new(options)?,
    })
}
pub fn create_cimd_client_discovery(options: CimdOptions) -> Result<CimdService> {
    CimdService::new(options)
}
