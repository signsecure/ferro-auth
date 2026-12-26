use super::*;

#[test]
fn invalid_limits() {
    for i in 0..8 {
        let mut o = options();
        let p = &mut o.metadata_fetch_policy;
        match i {
            0 => o.max_cache_entries = 0,
            1 => p.maximum_concurrent_fetches = 0,
            2 => p.maximum_concurrent_fetches_per_origin = 0,
            3 => p.maximum_fetches_per_minute = 0,
            4 => p.maximum_fetches_per_origin_per_minute = 0,
            5 => o.timeout = Duration::ZERO,
            6 => o.max_response_bytes = 0,
            _ => o.metadata_stale_if_error = Some(Duration::from_secs(86401)),
        }
        assert!(CimdService::new(o).is_err())
    }
}
#[tokio::test]
async fn budget() {
    for global in [true, false] {
        let mut o = options();
        let p = &mut o.metadata_fetch_policy;
        if global {
            p.maximum_fetches_per_minute = 1
        } else {
            p.maximum_fetches_per_origin_per_minute = 1
        }
        let server = mock(|_, id| reply(id, "no-store")).await;
        let s = CimdService::new(o).unwrap();
        s.resolve(&server.id).await.unwrap();
        assert_eq!(
            s.resolve(&server.id).await.unwrap_err().code(),
            "temporarily_unavailable"
        );
        assert_eq!(server.count(), 1)
    }
}
#[tokio::test]
async fn pacing() {
    for disabled in [true, false] {
        let mut o = options();
        if disabled {
            o.metadata_fetch_policy.minimum_fetch_interval = Duration::ZERO
        }
        let m = mock(|_, _| status(503)).await;
        let s = CimdService::new(o).unwrap();
        assert!(s.resolve(&m.id).await.unwrap_err().is_transient());
        assert_eq!(s.resolve(&m.id).await.unwrap_err().is_transient(), disabled);
        assert_eq!(m.count(), if disabled { 2 } else { 1 })
    }
}
#[tokio::test]
async fn concurrency_limits_and_release() {
    for global in [true, false] {
        let mut o = options();
        let p = &mut o.metadata_fetch_policy;
        if global {
            p.maximum_concurrent_fetches = 1
        } else {
            p.maximum_concurrent_fetches_per_origin = 1
        }
        let m = mock(|_, id| reply(id, "no-store")).await;
        let s = CimdService::new(o).unwrap();
        let second = format!("{}2", m.id);
        let (a, b) = tokio::join!(biased;s.resolve(&m.id),s.resolve(&second));
        a.unwrap();
        assert!(matches!(b, Err(CimdError::Limited(_))));
        s.resolve(&second).await.unwrap();
    }
}

#[tokio::test]
async fn retain_failed_fetch_at_capacity() {
    let m = mock(|_, _| status(503)).await;
    let mut o = options();
    o.max_cache_entries = 1;
    o.metadata_fetch_policy.minimum_fetch_interval = Duration::from_secs(60);
    let s = CimdService::new(o).unwrap();
    assert!(s.resolve(&m.id).await.unwrap_err().is_transient());
    for path in [format!("{}2", m.id), m.id.clone()] {
        assert!(matches!(s.resolve(&path).await, Err(CimdError::Limited(_))))
    }
    assert_eq!(m.count(), 1)
}
#[tokio::test]
async fn retain_origin_budget_at_capacity() {
    let m = mock(|_, id| reply(id, "no-store")).await;
    let other = mock(|_, id| reply(id, "no-store")).await;
    let mut o = options();
    o.max_cache_entries = 1;
    o.metadata_fetch_policy
        .maximum_fetches_per_origin_per_minute = 1;
    let s = CimdService::new(o).unwrap();
    s.resolve(&m.id).await.unwrap();
    for path in [&other.id, &m.id] {
        assert!(matches!(s.resolve(path).await, Err(CimdError::Limited(_))))
    }
    assert_eq!(m.count(), 1);
    assert_eq!(other.count(), 0)
}
#[tokio::test]
async fn failing_fetch_releases_global_permit() {
    let m = mock(|_, _| status(503)).await;
    let other = mock(|_, id| reply(id, "no-store")).await;
    let mut o = options();
    o.metadata_fetch_policy.maximum_concurrent_fetches = 1;
    let s = CimdService::new(o).unwrap();
    let (one, two) = tokio::join!(biased;s.resolve(&m.id),s.resolve(&other.id));
    assert!(one.unwrap_err().is_transient());
    assert!(matches!(two, Err(CimdError::Limited(_))));
    s.resolve(&other.id).await.unwrap();
    assert_eq!(other.count(), 1)
}
