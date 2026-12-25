use super::*;

#[test]
fn discovery_and_validation() {
    let _: CimdService = create_cimd_client_discovery(CimdOptions::default()).unwrap();
    let _: CimdMetadataFetchPolicy = Default::default();
    let _: CimdMetadataValidationOptions = Default::default();
}
#[tokio::test]
async fn notifications() {
    let m = mock(|_, id| reply(id, "no-store")).await;
    let calls = Arc::new(Mutex::new(vec![]));
    let mut o = options();
    let a = calls.clone();
    let b = calls.clone();
    o.on_client_created = Some(Arc::new(move |event: CimdClientCreatedEvent| {
        assert_eq!(event.client.metadata, event.client_metadata_document);
        a.lock().unwrap().push("created");
        Err(CimdError::Storage)
    }));
    o.on_client_refreshed = Some(Arc::new(move |event: CimdClientRefreshedEvent| {
        assert_eq!(event.previous_client.metadata, event.client.metadata);
        b.lock().unwrap().push("refreshed");
        Ok(())
    }));
    let s = CimdService::new(o).unwrap();
    let store = MemoryClientStore::default();
    s.discover(&m.id, &store).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    s.discover(&m.id, &store).await.unwrap();
    assert_eq!(*calls.lock().unwrap(), ["created", "refreshed"]);
}
