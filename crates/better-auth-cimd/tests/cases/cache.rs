use super::*;
#[test]
fn fresh() {
    let headers = CacheHeaders::from([("cache-control".into(), "max-age=600".into())]);
    assert_eq!(cache_ttl(&headers, &options(), 0), Some(600000))
}
#[test]
fn capped() {
    let headers = CacheHeaders::from([("cache-control".into(), "max-age=99999".into())]);
    assert_eq!(cache_ttl(&headers, &options(), 0), Some(3600000))
}
#[test]
fn shared() {
    let headers = CacheHeaders::from([("cache-control".into(), "max-age=0, s-maxage=600".into())]);
    assert_eq!(cache_ttl(&headers, &options(), 0), Some(600000))
}
#[test]
fn shared_zero() {
    let headers = CacheHeaders::from([("cache-control".into(), "max-age=600, s-maxage=0".into())]);
    assert_eq!(cache_ttl(&headers, &options(), 0), Some(0))
}
#[test]
fn duplicate() {
    let headers = CacheHeaders::from([("cache-control".into(), "s-maxage=0, s-maxage=600".into())]);
    assert_eq!(cache_ttl(&headers, &options(), 0), Some(0))
}
#[test]
fn invalid_shared() {
    let headers = CacheHeaders::from([(
        "cache-control".into(),
        "s-maxage=invalid, max-age=600".into(),
    )]);
    assert_eq!(cache_ttl(&headers, &options(), 0), Some(0))
}
#[test]
fn invalid_max() {
    let headers = CacheHeaders::from([("cache-control".into(), "max-age=invalid".into())]);
    assert_eq!(cache_ttl(&headers, &options(), 0), Some(0))
}
#[test]
fn no_store() {
    let headers = CacheHeaders::from([("cache-control".into(), "no-store".into())]);
    assert_eq!(cache_ttl(&headers, &options(), 0), None)
}
#[test]
fn private() {
    let headers = CacheHeaders::from([("cache-control".into(), "private, max-age=600".into())]);
    assert_eq!(cache_ttl(&headers, &options(), 0), None)
}
#[test]
fn revalidate() {
    let headers = CacheHeaders::from([("cache-control".into(), "no-cache".into())]);
    assert_eq!(cache_ttl(&headers, &options(), 0), Some(0))
}
#[test]
fn quoted() {
    let headers = CacheHeaders::from([("cache-control".into(), "MAX-AGE=\"130\"".into())]);
    assert_eq!(cache_ttl(&headers, &options(), 0), Some(130000))
}
#[test]
fn overflow() {
    let headers = CacheHeaders::from([(
        "cache-control".into(),
        "max-age=999999999999999999999999".into(),
    )]);
    assert_eq!(cache_ttl(&headers, &options(), 0), Some(0))
}
#[test]
fn expires_and_age() {
    let mut h = CacheHeaders::from([
        ("date".into(), "Thu, 01 Jan 1970 00:00:00 GMT".into()),
        ("expires".into(), "Thu, 01 Jan 1970 00:01:00 GMT".into()),
        ("age".into(), "20".into()),
    ]);
    assert_eq!(cache_ttl(&h, &options(), 1000), Some(40000));
    assert_eq!(cache_ttl(&h, &options(), 50000), Some(10000));
    h.insert("vary".into(), "Origin, *".into());
    assert_eq!(cache_ttl(&h, &options(), 0), None);
}
#[test]
fn clamping() {
    let mut o = options();
    o.min_ttl = Duration::from_secs(10);
    o.default_ttl = Duration::from_secs(1);
    assert_eq!(cache_ttl(&Default::default(), &o, 0), Some(10000));
}
#[tokio::test]
async fn conditional() {
    let server = mock(|n, id| {
        if n == 1 {
            let mut r = reply(id, "no-cache");
            r.headers_mut().insert("etag", "\"abc\"".parse().unwrap());
            r.headers_mut().insert(
                "last-modified",
                "Sun, 06 Nov 1994 08:49:37 GMT".parse().unwrap(),
            );
            r
        } else {
            let mut r = status(304);
            r.headers_mut()
                .insert("cache-control", "max-age=300".parse().unwrap());
            r
        }
    })
    .await;
    let s = service();
    let initial = s.resolve(&server.id).await.unwrap();
    for _ in 0..2 {
        assert_eq!(initial, s.resolve(&server.id).await.unwrap())
    }
    assert_eq!(server.count(), 2);
    assert_eq!(server.header(1, "if-none-match"), "\"abc\"");
    assert_eq!(
        server.header(1, "if-modified-since"),
        "Sun, 06 Nov 1994 08:49:37 GMT"
    );
}
#[tokio::test]
async fn unconditional_304() {
    let server = mock(|n, id| {
        if n == 1 {
            reply(id, "max-age=0")
        } else {
            status(304)
        }
    })
    .await;
    let s = service();
    s.resolve(&server.id).await.unwrap();
    assert!(s.resolve(&server.id).await.is_err());
    assert!(service().resolve(&server.id).await.is_err());
}
#[tokio::test]
async fn lru() {
    let server = mock(|_, id| reply(id, "max-age=600")).await;
    let mut o = options();
    o.max_cache_entries = 2;
    let s = CimdService::new(o).unwrap();
    for n in [0, 1, 0, 2, 1] {
        s.resolve(&format!("{}?v={n}", server.id)).await.unwrap();
    }
    assert_eq!(server.count(), 4)
}
#[tokio::test]
async fn shared_storage() {
    for (control, expected) in [("max-age=600", 1), ("no-store", 2), ("private", 2)] {
        let server = mock(move |_, id| reply(id, control)).await;
        let mut o = options();
        o.secondary_storage = Some(Arc::new(better_auth_adapters::MemorySecondaryStorage::new()));
        for _ in 0..2 {
            CimdService::new(o.clone())
                .unwrap()
                .resolve(&server.id)
                .await
                .unwrap();
        }
        assert_eq!(server.count(), expected);
    }
}

#[test]
fn invalid_expires_is_already_expired() {
    let mut o = options();
    o.min_ttl = Duration::from_secs(30);
    for value in ["0", "-1", "invalid", ""] {
        let mut h = CacheHeaders::from([("expires".into(), value.into())]);
        assert_eq!(cache_ttl(&h, &o, 123), Some(0));
        h.insert("cache-control".into(), "max-age=60".into());
        assert_eq!(cache_ttl(&h, &o, 123), Some(60000));
    }
}
