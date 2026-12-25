use super::*;

#[tokio::test]
async fn one_fetch_separate_stores() {
    let m = mock(|_, id| reply(id, "no-store")).await;
    let s = service();
    let (a, b) = (MemoryClientStore::default(), MemoryClientStore::default());
    let (ra, rb) = tokio::join!(s.discover(&m.id, &a), s.discover(&m.id, &b));
    assert_eq!(ra.unwrap(), rb.unwrap());
    assert_eq!(m.count(), 1);
    assert!(a.get(&m.id).await.unwrap().is_some());
    assert!(b.get(&m.id).await.unwrap().is_some());
}
struct Reject;
#[async_trait::async_trait]
impl ClientStore for Reject {
    async fn get(&self, _: &str) -> Result<Option<StoredClient>> {
        Ok(None)
    }
    async fn save(&self, _: CimdMetadata, _: u64) -> Result<(Option<StoredClient>, StoredClient)> {
        Err(CimdError::Storage)
    }
}
#[tokio::test]
async fn independent_save_failures() {
    let m = mock(|_, id| reply(id, "max-age=600")).await;
    let s = service();
    let store = MemoryClientStore::default();
    let (bad, ok) = tokio::join!(s.discover(&m.id, &Reject), s.discover(&m.id, &store));
    assert!(matches!(bad, Err(CimdError::Storage)));
    assert!(ok.unwrap().is_some());
    assert_eq!(m.count(), 1);
    assert!(matches!(s.resolve(&m.id).await, Err(CimdError::Limited(_))));
}
#[tokio::test]
async fn policy_once() {
    let m = mock(|_, id| reply(id, "max-age=600")).await;
    let mut o = options();
    let calls = Arc::new(Mutex::new(0));
    let counter = calls.clone();
    o.is_metadata_document_url_allowed = Some(Arc::new(move |_| {
        *counter.lock().unwrap() += 1;
        true
    }));
    let s = CimdService::new(o).unwrap();
    let (a, b) = tokio::join!(s.resolve(&m.id), s.resolve(&m.id));
    assert_eq!(a.unwrap(), b.unwrap());
    s.resolve(&m.id).await.unwrap();
    assert_eq!(*calls.lock().unwrap(), 1);
    assert_eq!(m.count(), 1);
}
#[tokio::test]
async fn one_row() {
    let m = mock(|_, id| reply(id, "max-age=600")).await;
    let s = service();
    let store = MemoryClientStore::default();
    let (a, b) = tokio::join!(s.discover(&m.id, &store), s.discover(&m.id, &store));
    assert_eq!(a.unwrap(), b.unwrap());
    assert_eq!(m.count(), 1);
}
#[tokio::test]
async fn shared_failure() {
    let m = mock(|_, _| status(503)).await;
    let s = service();
    let (a, b) = tokio::join!(s.resolve(&m.id), s.resolve(&m.id));
    assert!(a.unwrap_err().is_transient());
    assert!(b.unwrap_err().is_transient());
    assert_eq!(m.count(), 1)
}

struct NeverSaves;
#[async_trait::async_trait]
impl ClientStore for NeverSaves {
    async fn get(&self, _: &str) -> Result<Option<StoredClient>> {
        Ok(None)
    }
    async fn save(&self, _: CimdMetadata, _: u64) -> Result<(Option<StoredClient>, StoredClient)> {
        std::future::pending().await
    }
}
async fn independent_saves(stall_first: bool) {
    let m = mock(|_, id| reply(id, "max-age=300")).await;
    let s = service();
    let store = MemoryClientStore::default();
    let task = async {
        let pending = s.discover(&m.id, &NeverSaves);
        let success = s.discover(&m.id, &store);
        if stall_first {
            tokio::select! {biased;_ = pending=>panic!("save completed unexpectedly"),result=success=>result}
        } else {
            tokio::select! {biased;result=success=>result,_=pending=>panic!("save completed unexpectedly")}
        }
    };
    let client = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(s.discover(&m.id, &store).await.unwrap().unwrap(), client);
    assert_eq!(m.count(), 1);
}
#[tokio::test]
async fn joined_save_does_not_block_initiator() {
    independent_saves(false).await
}
#[tokio::test]
async fn initiating_save_does_not_block_follower() {
    independent_saves(true).await
}

#[tokio::test]
async fn aborting_initiator_does_not_abort_shared_fetch() {
    let m = mock(|_, id| reply(id, "no-store")).await;
    let s = service();
    let mut first = Box::pin(s.resolve(&m.id));
    tokio::select! {biased;_=first.as_mut()=>panic!("expected pending network request"),_=std::future::ready(())=>{}}
    drop(first);
    assert_eq!(s.resolve(&m.id).await.unwrap().client_id, m.id);
    assert_eq!(m.count(), 1);
}
#[tokio::test]
async fn cached_client_is_not_rewritten() {
    let m = mock(|_, id| reply(id, "max-age=600")).await;
    let store = MemoryClientStore::default();
    let mut o = options();
    let event_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = event_count.clone();
    o.on_client_created = Some(Arc::new(move |event| {
        assert_eq!(event.client.metadata, event.client_metadata_document);
        counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }));
    o.on_client_refreshed = Some(Arc::new(|_| panic!("unexpected refresh")));
    let s = CimdService::new(o).unwrap();
    for _ in 0..3 {
        s.discover(&m.id, &store).await.unwrap().unwrap();
    }
    assert_eq!(event_count.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert_eq!(m.count(), 1);
}
#[tokio::test]
async fn revalidation_persistence_failure_drops_entry() {
    let m = mock(|n, id| {
        if n == 2 {
            status(304)
        } else {
            let mut r = reply(id, "no-cache");
            r.headers_mut().insert("etag", "\"rev1\"".parse().unwrap());
            r
        }
    })
    .await;
    let s = service();
    s.resolve(&m.id).await.unwrap();
    assert!(matches!(
        s.discover(&m.id, &Reject).await,
        Err(CimdError::Storage)
    ));
    assert_eq!(m.header(1, "if-none-match"), "\"rev1\"");
    assert!(matches!(s.resolve(&m.id).await, Err(CimdError::Limited(_))));
    assert_eq!(m.count(), 2);
}

struct PanicOnce(std::sync::atomic::AtomicBool);
#[async_trait::async_trait]
impl better_auth_core::db::SecondaryStorage for PanicOnce {
    async fn get(&self, _: &str) -> better_auth_core::Result<Option<String>> {
        Ok(None)
    }
    async fn get_and_delete(&self, _: &str) -> better_auth_core::Result<Option<String>> {
        Ok(None)
    }
    async fn increment(&self, _: &str, _: u64) -> better_auth_core::Result<u64> {
        Ok(1)
    }
    async fn delete(&self, _: &str) -> better_auth_core::Result<()> {
        Ok(())
    }
    async fn set(&self, _: &str, _: &str, _: Option<u64>) -> better_auth_core::Result<()> {
        if self.0.swap(false, std::sync::atomic::Ordering::SeqCst) {
            panic!("storage failure");
        }
        Ok(())
    }
}
#[tokio::test]
async fn panicking_storage_releases_flight() {
    let m = mock(|_, id| reply(id, "max-age=60")).await;
    let mut o = options();
    o.metadata_fetch_policy.maximum_concurrent_fetches = 1;
    o.secondary_storage = Some(Arc::new(PanicOnce(true.into())));
    let s = CimdService::new(o).unwrap();
    let (a, b) = tokio::join!(s.resolve(&m.id), s.resolve(&m.id));
    assert!(a.is_err() && b.is_err());
    s.resolve(&m.id).await.unwrap();
    assert_eq!(m.count(), 2);
}
