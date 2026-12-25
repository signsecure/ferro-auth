use super::*;
#[tokio::test]
async fn http_500() {
    outage(500, true).await
}
#[tokio::test]
async fn http_502() {
    outage(502, true).await
}
#[tokio::test]
async fn http_503() {
    outage(503, true).await
}
#[tokio::test]
async fn http_504() {
    outage(504, true).await
}
#[tokio::test]
async fn http_400() {
    outage(400, false).await
}
#[tokio::test]
async fn http_401() {
    outage(401, false).await
}
#[tokio::test]
async fn http_403() {
    outage(403, false).await
}
#[tokio::test]
async fn http_404() {
    outage(404, false).await
}
#[tokio::test]
async fn http_410() {
    outage(410, false).await
}
#[tokio::test]
async fn http_429() {
    outage(429, false).await
}
#[tokio::test]
async fn http_501() {
    outage(501, false).await
}
#[tokio::test]
async fn http_505() {
    outage(505, false).await
}
async fn outage(code: u16, allow: bool) {
    let m = mock(move |n, id| {
        if n == 1 {
            reply(id, "max-age=0")
        } else {
            status(code)
        }
    })
    .await;
    let mut o = options();
    o.metadata_stale_if_error = Some(Duration::from_secs(90));
    let s = CimdService::new(o).unwrap();
    let doc = s.resolve(&m.id).await.unwrap();
    let result = s.resolve(&m.id).await;
    assert_eq!(result.is_ok(), allow);
    if allow {
        assert_eq!(doc, s.resolve(&m.id).await.unwrap())
    }
    assert_eq!(m.count(), 2)
}
#[tokio::test]
async fn stale_disabled() {
    let m = mock(|n, id| {
        if n == 1 {
            reply(id, "max-age=0")
        } else {
            status(503)
        }
    })
    .await;
    let s = service();
    s.resolve(&m.id).await.unwrap();
    s.resolve(&m.id).await.unwrap_err();
}
#[tokio::test]
async fn must_revalidate() {
    let m = mock(|n, id| {
        if n == 1 {
            reply(id, "max-age=0,must-revalidate")
        } else {
            status(503)
        }
    })
    .await;
    let mut o = options();
    o.metadata_stale_if_error = Some(Duration::from_secs(90));
    let s = CimdService::new(o).unwrap();
    s.resolve(&m.id).await.unwrap();
    s.resolve(&m.id).await.unwrap_err();
}
#[tokio::test]
async fn terminal_invalidates() {
    let m = mock(|n, id| match n {
        1 => reply(id, "max-age=0"),
        2 => status(403),
        _ => status(503),
    })
    .await;
    let mut o = options();
    o.metadata_stale_if_error = Some(Duration::from_secs(90));
    o.metadata_fetch_policy.minimum_fetch_interval = Duration::ZERO;
    let s = CimdService::new(o).unwrap();
    s.resolve(&m.id).await.unwrap();
    s.resolve(&m.id).await.unwrap_err();
    s.resolve(&m.id).await.unwrap_err();
}

fn with_fallback() -> CimdService {
    let mut o = options();
    o.metadata_stale_if_error = Some(Duration::from_secs(90));
    o.metadata_fetch_policy.minimum_fetch_interval = Duration::ZERO;
    CimdService::new(o).unwrap()
}
#[tokio::test]
async fn stored_after_no_store_and_empty_cache() {
    let m = mock(|n, id| {
        if n == 1 {
            reply(id, "no-store, must-revalidate")
        } else {
            status(503)
        }
    })
    .await;
    let store = MemoryClientStore::default();
    let first = service().discover(&m.id, &store).await.unwrap().unwrap();
    let s = with_fallback();
    for _ in 0..3 {
        assert_eq!(s.discover(&m.id, &store).await.unwrap().unwrap(), first);
    }
    assert_eq!(m.count(), 2)
}
#[tokio::test]
async fn expired_stored_client() {
    let m = mock(|n, id| {
        if n == 1 {
            reply(id, "no-store")
        } else {
            status(503)
        }
    })
    .await;
    let store = MemoryClientStore::default();
    let mut client = service().discover(&m.id, &store).await.unwrap().unwrap();
    client.updated_at = 1;
    store.insert(client);
    assert!(matches!(
        with_fallback().discover(&m.id, &store).await,
        Err(CimdError::Http(503))
    ));
}
#[tokio::test]
async fn terminal_rejects_stored_client_until_success() {
    let m = mock(|n, id| match n {
        1 | 4 => reply(id, "no-store"),
        2 => status(404),
        _ => status(503),
    })
    .await;
    let store = MemoryClientStore::default();
    let s = with_fallback();
    s.discover(&m.id, &store).await.unwrap().unwrap();
    s.discover(&m.id, &store).await.unwrap_err();
    s.discover(&m.id, &store).await.unwrap_err();
    let valid = s.discover(&m.id, &store).await.unwrap();
    assert_eq!(s.discover(&m.id, &store).await.unwrap(), valid);
    assert_eq!(m.count(), 5)
}
#[tokio::test]
async fn stored_client_cannot_override_denied_policy() {
    let m = mock(|_, id| reply(id, "no-store")).await;
    let store = MemoryClientStore::default();
    service().discover(&m.id, &store).await.unwrap().unwrap();
    let mut o = options();
    o.metadata_stale_if_error = Some(Duration::from_secs(90));
    o.is_metadata_document_url_allowed = Some(Arc::new(|_| false));
    CimdService::new(o)
        .unwrap()
        .discover(&m.id, &store)
        .await
        .unwrap_err();
    assert_eq!(m.count(), 1)
}
