use super::*;

#[tokio::test]
async fn field_ownership() {
    let id = "https://example.org/client";
    let store = MemoryClientStore::default();
    let original=validate_cimd_metadata(id,json!({"client_id":id,"client_name":"Old","subject_type":"pairwise","redirect_uris":["https://example.org/redirect"],"post_logout_redirect_uris":["https://example.org/logout"],"jwks":{"keys":[{"kty":"RSA","n":"n","e":"e"}]},"response_types":["code"]}),&Default::default()).unwrap().metadata;
    store.save(original.clone(), 1).await.unwrap();
    let next=validate_cimd_metadata(id,json!({"client_id":id,"jwks_uri":"https://example.org/jwks","grant_types":["client_credentials"]}),&Default::default()).unwrap().metadata;
    let (_, saved) = store.save(next, 2).await.unwrap();
    assert_eq!(saved.metadata.subject_type.as_deref(), Some("pairwise"));
    assert!(
        saved.metadata.client_name.is_none()
            && saved.metadata.post_logout_redirect_uris.is_none()
            && saved.metadata.response_types.is_none()
            && saved.metadata.redirect_uris.is_none()
            && saved.metadata.jwks.is_none()
            && saved.metadata.jwks_uri.is_some()
    );
    assert_eq!(saved, store.save(original, 1).await.unwrap().1);
}

#[tokio::test]
async fn refresh_replaces_all_document_owned_fields() {
    let id = "https://example.org/meta";
    let raw = json!({
 "client_id":id,"client_name":"client","software_statement":"claimed","software_id":"identifier","software_version":"1.2.3",
 "client_uri":"https://example.org","logo_uri":"https://example.org/logo","tos_uri":"https://example.org/terms",
 "policy_uri":"https://example.org/privacy","contacts":["admin@example.org"],"scope":"openid profile","application_type":"web",
 "grant_types":["authorization_code","refresh_token"],"response_types":["code"],"dpop_bound_access_tokens":true,
 "redirect_uris":["https://example.org/login"],"post_logout_redirect_uris":["https://example.org/logout"],
 "token_endpoint_auth_method":"private_key_jwt","jwks_uri":"https://example.org/keys"});
    let store = MemoryClientStore::default();
    let doc = validate_cimd_metadata(id, raw, &Default::default())
        .unwrap()
        .metadata;
    store.save(doc.clone(), 1).await.unwrap();
    let (old, new) = store.save(doc.clone(), 2).await.unwrap();
    assert_eq!(old.unwrap().metadata, doc);
    assert_eq!(new.metadata, doc);
    assert_eq!(new.updated_at, 2);
    let minimal = validate_cimd_metadata(id, json!({"client_id":id}), &Default::default())
        .unwrap()
        .metadata;
    let (_, cleared) = store.save(minimal.clone(), 3).await.unwrap();
    assert_eq!(cleared.metadata, minimal);
    assert!(!cleared.allows_redirect("https://example.org/login"));
}
#[tokio::test]
async fn callbacks_are_informed_of_the_saved_versions() {
    let m = mock(|n, id| {
        Response::builder()
            .header("content-type", "application/json")
            .header("cache-control", "no-store")
            .body(json!({"client_id":id,"client_name":n.to_string()}).to_string())
            .unwrap()
    })
    .await;
    let store = MemoryClientStore::default();
    let mut o = options();
    let changes = Arc::new(Mutex::new(vec![]));
    let list = changes.clone();
    o.on_client_refreshed = Some(Arc::new(move |event| {
        list.lock().unwrap().push((
            event.previous_client.metadata.client_name.unwrap(),
            event.client.metadata.client_name.unwrap(),
        ));
        Err(CimdError::Storage)
    }));
    let service = CimdService::new(o).unwrap();
    for _ in 0..3 {
        service.discover(&m.id, &store).await.unwrap();
    }
    assert_eq!(
        *changes.lock().unwrap(),
        vec![
            ("1".to_owned(), "2".to_owned()),
            ("2".to_owned(), "3".to_owned())
        ]
    );
    assert_eq!(
        store
            .get(&m.id)
            .await
            .unwrap()
            .unwrap()
            .metadata
            .client_name
            .as_deref(),
        Some("3")
    );
}
