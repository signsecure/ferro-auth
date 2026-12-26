use crate::*;
use async_trait::async_trait;
use std::{collections::HashMap, sync::Mutex};

/// Server policy remains outside the self-asserted metadata document.
#[derive(Clone, Debug, PartialEq)]
pub struct StoredClient {
    pub metadata: CimdMetadata,
    pub updated_at: u64,
    pub discovery_id: Option<String>,
    pub disabled: bool,
    pub require_pkce: bool,
    pub skip_consent: bool,
    pub client_credentials_scopes: Vec<String>,
}
impl StoredClient {
    pub fn allows_redirect(&self, uri: &str) -> bool {
        !self.disabled
            && validation::validate_redirects(&self.metadata).is_ok()
            && self
                .metadata
                .redirect_uris
                .iter()
                .flatten()
                .any(|s| s == uri)
    }
}
pub struct CimdClientCreatedEvent {
    pub client: StoredClient,
    pub client_metadata_document: CimdMetadata,
}
pub struct CimdClientRefreshedEvent {
    pub client: StoredClient,
    pub previous_client: StoredClient,
    pub client_metadata_document: CimdMetadata,
}
pub type Notification<T> = Arc<dyn Fn(T) -> Result<()> + Send + Sync>;
#[async_trait]
pub trait ClientStore: Send + Sync {
    async fn get(&self, id: &str) -> Result<Option<StoredClient>>;
    /// Atomically update document-owned fields only. Return the previous and current records.
    async fn save(
        &self,
        doc: CimdMetadata,
        validated: u64,
    ) -> Result<(Option<StoredClient>, StoredClient)>;
}
#[derive(Default)]
pub struct MemoryClientStore(Mutex<HashMap<String, StoredClient>>);
impl MemoryClientStore {
    pub fn insert(&self, client: StoredClient) {
        self.0
            .lock()
            .unwrap()
            .insert(client.metadata.client_id.clone(), client);
    }
}
#[async_trait]
impl ClientStore for MemoryClientStore {
    async fn get(&self, id: &str) -> Result<Option<StoredClient>> {
        Ok(self.0.lock().unwrap().get(id).cloned())
    }
    async fn save(
        &self,
        mut doc: CimdMetadata,
        validated: u64,
    ) -> Result<(Option<StoredClient>, StoredClient)> {
        validation::validate_redirects(&doc).map_err(CimdError::Invalid)?;
        let mut clients = self.0.lock().unwrap();
        let old = clients.get(&doc.client_id).cloned();
        let mut client = old.clone().unwrap_or_else(|| StoredClient {
            metadata: doc.clone(),
            updated_at: validated,
            discovery_id: Some(CIMD_CLIENT_DISCOVERY_ID.into()),
            disabled: false,
            require_pkce: true,
            skip_consent: false,
            client_credentials_scopes: vec![],
        });
        if client.discovery_id.as_deref() != Some(CIMD_CLIENT_DISCOVERY_ID)
            || client.updated_at > validated
        {
            return Ok((old, client));
        }
        if doc.subject_type.is_none() {
            doc.subject_type = client.metadata.subject_type.clone()
        }
        client.metadata = doc;
        client.updated_at = validated;
        clients.insert(client.metadata.client_id.clone(), client.clone());
        Ok((old, client))
    }
}
impl CimdService {
    pub async fn discover(
        &self,
        id: &str,
        store: &dyn ClientStore,
    ) -> Result<Option<StoredClient>> {
        if !is_cimd_client_id_url_candidate(id) && !self.options.allow_http_loopback {
            return Ok(None);
        }
        let existing = store.get(id).await?;
        if let Some(client) = &existing
            && client.discovery_id.as_deref() != Some(CIMD_CLIENT_DISCOVERY_ID)
        {
            return Ok(existing);
        }
        let fallback = |err: Option<&CimdError>| {
            existing.as_ref().is_some_and(|client| {
                client.metadata.client_id == id
                    && validation::validate_redirects(&client.metadata).is_ok()
                    && self.stored_fallback(client, err)
            })
        };
        if fallback(None) {
            return Ok(existing);
        }
        let entry = match self.resolve_entry(id, existing.is_some()).await {
            Ok(entry) => entry,
            Err(e) if fallback(Some(&e)) => return Ok(existing),
            Err(e) => return Err(e),
        };
        if let Some(client) = &existing
            && client.updated_at >= entry.validated
            && client.metadata == entry.metadata
        {
            return Ok(existing);
        }
        let doc = entry.metadata.clone();
        let (previous, client) = match store.save(doc.clone(), entry.validated).await {
            Ok(pair) => pair,
            Err(e) => {
                self.invalidate(id, &entry, matches!(e, CimdError::Invalid(_)))
                    .await;
                return Err(e);
            }
        };
        validation::validate_redirects(&client.metadata).map_err(CimdError::Invalid)?;
        let notified = match previous {
            None => self.options.on_client_created.as_ref().map(|f| {
                f(CimdClientCreatedEvent {
                    client: client.clone(),
                    client_metadata_document: doc,
                })
            }),
            Some(previous_client) if previous_client != client => {
                self.options.on_client_refreshed.as_ref().map(|f| {
                    f(CimdClientRefreshedEvent {
                        previous_client,
                        client: client.clone(),
                        client_metadata_document: doc,
                    })
                })
            }
            _ => None,
        };
        if let Some(Err(_)) = notified {
            tracing::warn!("CIMD client notification failed")
        }
        Ok(Some(client))
    }
}
