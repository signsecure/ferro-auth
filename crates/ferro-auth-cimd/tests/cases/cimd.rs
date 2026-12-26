use super::*;

#[tokio::test]
async fn public_client() {
    let m = mock(|_, id| reply(id, "max-age=100")).await;
    let store = MemoryClientStore::default();
    let s = service();
    let client = s.discover(&m.id, &store).await.unwrap().unwrap();
    assert_eq!(client.metadata.token_endpoint_auth_method, "none");
    assert!(client.metadata.application_type.is_none());
    assert!(client.require_pkce && !client.skip_consent);
    assert_eq!(client, s.discover(&m.id, &store).await.unwrap().unwrap());
    assert_eq!(m.count(), 1);
    service().discover(&m.id, &store).await.unwrap();
    assert_eq!(m.count(), 2);
}
#[tokio::test]
async fn managed_client() {
    let m = mock(|_, id| reply(id, "max-age=100")).await;
    let store = MemoryClientStore::default();
    let mut client = service().discover(&m.id, &store).await.unwrap().unwrap();
    client.discovery_id = None;
    store.insert(client.clone());
    assert_eq!(
        client,
        service().discover(&m.id, &store).await.unwrap().unwrap()
    );
    assert_eq!(m.count(), 1)
}
#[tokio::test]
async fn mismatch() {
    let m = mock(|_, _| reply("https://example.org/other", "")).await;
    assert!(
        service()
            .resolve(&m.id)
            .await
            .unwrap_err()
            .to_string()
            .contains("does not match")
    )
}
#[test]
fn discovery() {
    let plugin = cimd(options()).unwrap();
    assert_eq!(plugin.id(), "cimd");
    assert!(plugin.version().is_some());
    assert_eq!(
        plugin.discovery_metadata()["client_id_metadata_document_supported"],
        true
    );
}

#[test]
fn web_client_cannot_register_native_redirects() {
    let id = "https://example.org/meta";
    for uri in [
        "http://127.0.0.1:5099/callback",
        "https://localhost/callback",
        "org.example.app:/oauth2redirect",
    ] {
        assert!(
            validate_cimd_metadata(
                id,
                json!({"client_id":id,"application_type":"web","redirect_uris":[uri]}),
                &Default::default()
            )
            .is_err()
        );
    }
}
#[test]
fn custom_bound_origins_for_client_uri() {
    let id = "https://example.org/meta";
    let data = json!({"client_id":id,"client_uri":"https://other.example.org/"});
    assert!(validate_cimd_metadata(id, data.clone(), &Default::default()).is_ok());
    let policy = CimdMetadataValidationOptions {
        origin_bound_fields: vec!["client_uri".into()],
        ..Default::default()
    };
    assert!(validate_cimd_metadata(id, data, &policy).is_err());
}
#[tokio::test]
async fn allowed_callback_is_passed_exact_candidate() {
    let m = mock(|_, id| reply(id, "no-store")).await;
    let expected = m.id.clone();
    let mut o = options();
    o.is_metadata_document_url_allowed = Some(Arc::new(move |url| url == expected));
    let s = CimdService::new(o).unwrap();
    s.resolve(&m.id).await.unwrap();
    s.resolve(&format!("{}?changed", m.id)).await.unwrap_err();
    assert_eq!(m.count(), 1);
}
