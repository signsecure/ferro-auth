//! Clients that identify themselves with the URL of a metadata document,
//! resolved by the `better-auth-cimd` crate.

use std::sync::{Arc, Mutex, OnceLock};

use better_auth_cimd::{
    CIMD_CLIENT_DISCOVERY_ID, CimdError, CimdMetadata, CimdOptions, CimdService, ClientStore,
    StoredClient, create_cimd_client_discovery, is_cimd_client_id_url_candidate,
};
use better_auth_core::error::{Error, Result};
use chrono::{DateTime, Utc};
use http::{HeaderMap, StatusCode};
use serde_json::{Value, json};
use url::Url;

use crate::error::oauth_error;
use crate::provider::lock;
use crate::register::{
    RegisterClientMetadataDocumentInput, register_client_metadata_document, schema_to_oauth,
};
use crate::types::{
    Claims, Client, ClientDiscovery, ClientMetadataResourceFetch, FetchFailure, FetchedResource,
    Provider, ResourceFetchRequest, SharedContext,
};

/// Finds clients by the URL of their metadata document.
///
/// The `cimd` plugin adds this discovery on its own. Use it in an
/// [`OAuthProviderExtension`](crate::types::OAuthProviderExtension) to add
/// discovery without the plugin.
#[derive(Clone)]
pub struct CimdClientDiscovery {
    service: CimdService,
    /// The service of the auth instance, which replaces `service`.
    instance: Arc<OnceLock<CimdService>>,
    allows_loopback: bool,
    is_plugin: bool,
}

/// Creates a discovery of clients by the URL of their metadata document.
///
/// # Errors
///
/// Fails when a limit in the options is invalid.
pub fn cimd_client_discovery(options: CimdOptions) -> Result<CimdClientDiscovery> {
    let allows_loopback = options.allow_http_loopback;
    let service = create_cimd_client_discovery(options).map_err(Error::other)?;
    Ok(CimdClientDiscovery {
        service,
        instance: Arc::default(),
        allows_loopback,
        is_plugin: false,
    })
}

impl CimdClientDiscovery {
    /// Uses the service of an installed plugin.
    pub(crate) fn of_plugin(service: CimdService) -> Self {
        Self {
            service,
            instance: Arc::default(),
            allows_loopback: true,
            is_plugin: true,
        }
    }

    fn service(&self, ctx: &SharedContext) -> CimdService {
        if !self.is_plugin {
            return self.service.clone();
        }
        let service =
            self.instance
                .get_or_init(|| match ctx.context.extensions.get::<CimdService>() {
                    Some(service) => service.as_ref().clone(),
                    None => self.service.clone(),
                });
        service.clone()
    }
}

fn to_error(error: &CimdError) -> Error {
    let status = match error {
        CimdError::Limited(_) | CimdError::Capacity => StatusCode::TOO_MANY_REQUESTS,
        _ => StatusCode::BAD_REQUEST,
    };
    oauth_error(status, error.code(), error.to_string())
}

/// The metadata of a client whose keys are at `jwks_uri`.
fn keyed_client(client_id: &str, jwks_uri: &str) -> Option<CimdMetadata> {
    serde_json::from_value(json!({
        "client_id": client_id,
        "token_endpoint_auth_method": "private_key_jwt",
        "jwks_uri": jwks_uri,
    }))
    .ok()
}

fn to_stored(client: &Client) -> Result<StoredClient, CimdError> {
    let mut metadata = schema_to_oauth(client);
    metadata.retain(|_, value| !value.is_null());
    metadata
        .entry("token_endpoint_auth_method")
        .or_insert_with(|| "none".into());
    let metadata =
        serde_json::from_value(Value::Object(metadata)).map_err(|_| CimdError::Storage)?;
    let millis = |date: DateTime<Utc>| u64::try_from(date.timestamp_millis()).unwrap_or(0);
    Ok(StoredClient {
        metadata,
        updated_at: client.updated_at.map_or(0, millis),
        discovery_id: client.client_discovery_id.clone(),
        disabled: client.is_disabled(),
        require_pkce: client.require_pkce != Some(false),
        skip_consent: client.skip_consent == Some(true),
        client_credentials_scopes: client.client_credentials_scopes.clone().unwrap_or_default(),
    })
}

/// Keeps one client in the database during its resolution.
struct Store<'a> {
    ctx: &'a SharedContext,
    provider: &'a Provider,
    current: Mutex<Option<Client>>,
    /// The error behind a [`CimdError::Storage`] or a refused document.
    failure: Mutex<Option<Error>>,
}

#[async_trait::async_trait]
impl ClientStore for Store<'_> {
    async fn get(&self, _id: &str) -> Result<Option<StoredClient>, CimdError> {
        lock(&self.current).as_ref().map(to_stored).transpose()
    }

    async fn save(
        &self,
        doc: CimdMetadata,
        validated: u64,
    ) -> Result<(Option<StoredClient>, StoredClient), CimdError> {
        let existing = lock(&self.current).clone();
        let previous = existing.as_ref().map(to_stored).transpose()?;
        // The database already has what this validation found.
        if let Some(previous) = previous.as_ref().filter(|p| p.updated_at > validated) {
            return Ok((Some(previous.clone()), previous.clone()));
        }
        let client_id = doc.client_id.clone();
        let mut metadata = match serde_json::to_value(doc) {
            Ok(Value::Object(metadata)) => metadata,
            _ => Claims::new(),
        };
        metadata
            .entry("redirect_uris")
            .or_insert_with(|| Value::Array(Vec::new()));
        let input = RegisterClientMetadataDocumentInput {
            metadata,
            client_id,
            client_discovery_id: CIMD_CLIENT_DISCOVERY_ID.to_owned(),
            existing_client: existing,
        };
        let registration = Box::pin(register_client_metadata_document(
            self.ctx,
            self.provider,
            input,
        ))
        .await;
        match registration {
            Ok(result) => {
                let client = to_stored(&result.client)?;
                *lock(&self.current) = Some(result.client);
                Ok((previous.filter(|_| !result.created), client))
            }
            Err(error) => {
                let is_refused = error
                    .as_api_error()
                    .is_some_and(|error| error.status == StatusCode::BAD_REQUEST);
                let message = error.to_string();
                *lock(&self.failure) = Some(error);
                Err(if is_refused {
                    CimdError::Invalid(message)
                } else {
                    CimdError::Storage
                })
            }
        }
    }
}

/// Reads keys under the limits of the service.
struct KeyFetch(CimdClientDiscovery);

#[async_trait::async_trait]
impl ClientMetadataResourceFetch for KeyFetch {
    async fn fetch(&self, request: ResourceFetchRequest) -> Result<FetchedResource, FetchFailure> {
        let service = self.0.instance.get().unwrap_or(&self.0.service);
        let refused = || FetchFailure::Refused("the resource is not a key set".into());
        // The caller has checked the origin.
        let url = request.url.as_str();
        let client = keyed_client(url, url).ok_or_else(refused)?;
        // The keys are cached by the caller only.
        let keys = match service.fetch_client_jwks_raw(&client).await {
            Ok(keys) => serde_json::to_vec(&keys).map_err(|_| refused()),
            // The caller decides what a response means for its cached keys.
            Err(CimdError::Http(status)) => {
                return Ok(FetchedResource {
                    status,
                    headers: HeaderMap::new(),
                    body: Vec::new(),
                });
            }
            // The server answered with something else than a key set.
            Err(CimdError::Invalid(_)) => Ok(Vec::new()),
            Err(error) if error.is_transient() => Err(FetchFailure::Transient(error.to_string())),
            Err(error @ (CimdError::Capacity | CimdError::Limited(_))) => {
                Err(FetchFailure::Capacity(error.to_string()))
            }
            Err(CimdError::TooLarge) => Err(FetchFailure::TooLarge(request.max_bytes)),
            Err(error) => Err(FetchFailure::Refused(error.to_string())),
        };
        let body = keys?;
        if body.len() > request.max_bytes {
            return Err(FetchFailure::TooLarge(request.max_bytes));
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/json"),
        );
        Ok(FetchedResource {
            status: 200,
            headers,
            body,
        })
    }
}

#[async_trait::async_trait]
impl ClientDiscovery for CimdClientDiscovery {
    fn id(&self) -> &str {
        CIMD_CLIENT_DISCOVERY_ID
    }

    fn matches(&self, client_id: &str) -> bool {
        is_cimd_client_id_url_candidate(client_id)
            || (self.allows_loopback
                && Url::parse(client_id).is_ok_and(|url| {
                    url.scheme() == "http"
                        && url
                            .host_str()
                            .is_some_and(better_auth_utils::host::is_loopback_ip)
                }))
    }

    async fn resolve(
        &self,
        ctx: &SharedContext,
        provider: &Provider,
        client_id: &str,
        existing: Option<Client>,
    ) -> Result<Option<Client>> {
        let store = Store {
            ctx,
            provider,
            current: Mutex::new(existing),
            failure: Mutex::default(),
        };
        let service = self.service(ctx);
        match Box::pin(service.discover(client_id, &store)).await {
            Ok(None) => Ok(None),
            Ok(Some(_)) => Ok(lock(&store.current).take()),
            Err(error) => Err(lock(&store.failure)
                .take()
                .unwrap_or_else(|| to_error(&error))),
        }
    }

    fn metadata_resource_fetch(&self) -> Option<Arc<dyn ClientMetadataResourceFetch>> {
        Some(Arc::new(KeyFetch(self.clone())))
    }

    async fn is_cross_origin_jwks_uri_allowed(
        &self,
        ctx: &SharedContext,
        client_id: &str,
        jwks_uri: &str,
    ) -> Result<bool> {
        let Some(client) = keyed_client(client_id, jwks_uri) else {
            return Ok(false);
        };
        Ok(self.service(ctx).options().check_jwks_uri(&client).is_ok())
    }

    fn jwks_stale_if_error(&self) -> Option<f64> {
        let service = self.instance.get().unwrap_or(&self.service);
        let limit = service.options().metadata_stale_if_error;
        limit.map(|limit| limit.as_secs_f64())
    }

    fn discovery_metadata(&self) -> Claims {
        Claims::from_iter([("client_id_metadata_document_supported".into(), true.into())])
    }
}
