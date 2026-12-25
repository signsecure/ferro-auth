use super::*;
#[tokio::test]
async fn refuse_101() {
    let m = mock(|_, _| status(101)).await;
    assert!(matches!(
        service().resolve(&m.id).await,
        Err(CimdError::Http(101))
    ));
    assert_eq!(m.count(), 1)
}
#[tokio::test]
async fn refuse_201() {
    let m = mock(|_, _| status(201)).await;
    assert!(matches!(
        service().resolve(&m.id).await,
        Err(CimdError::Http(201))
    ));
    assert_eq!(m.count(), 1)
}
#[tokio::test]
async fn refuse_204() {
    let m = mock(|_, _| status(204)).await;
    assert!(matches!(
        service().resolve(&m.id).await,
        Err(CimdError::Http(204))
    ));
    assert_eq!(m.count(), 1)
}
#[tokio::test]
async fn refuse_205() {
    let m = mock(|_, _| status(205)).await;
    assert!(matches!(
        service().resolve(&m.id).await,
        Err(CimdError::Http(205))
    ));
    assert_eq!(m.count(), 1)
}
#[tokio::test]
async fn refuse_300() {
    let m = mock(|_, _| status(300)).await;
    assert!(matches!(
        service().resolve(&m.id).await,
        Err(CimdError::Http(300))
    ));
    assert_eq!(m.count(), 1)
}
#[tokio::test]
async fn refuse_301() {
    let m = mock(|_, _| status(301)).await;
    assert!(matches!(
        service().resolve(&m.id).await,
        Err(CimdError::Http(301))
    ));
    assert_eq!(m.count(), 1)
}
#[tokio::test]
async fn refuse_302() {
    let m = mock(|_, _| status(302)).await;
    assert!(matches!(
        service().resolve(&m.id).await,
        Err(CimdError::Http(302))
    ));
    assert_eq!(m.count(), 1)
}
#[tokio::test]
async fn refuse_303() {
    let m = mock(|_, _| status(303)).await;
    assert!(matches!(
        service().resolve(&m.id).await,
        Err(CimdError::Http(303))
    ));
    assert_eq!(m.count(), 1)
}
#[tokio::test]
async fn refuse_305() {
    let m = mock(|_, _| status(305)).await;
    assert!(matches!(
        service().resolve(&m.id).await,
        Err(CimdError::Http(305))
    ));
    assert_eq!(m.count(), 1)
}
#[tokio::test]
async fn refuse_307() {
    let m = mock(|_, _| status(307)).await;
    assert!(matches!(
        service().resolve(&m.id).await,
        Err(CimdError::Http(307))
    ));
    assert_eq!(m.count(), 1)
}
#[tokio::test]
async fn refuse_308() {
    let m = mock(|_, _| status(308)).await;
    assert!(matches!(
        service().resolve(&m.id).await,
        Err(CimdError::Http(308))
    ));
    assert_eq!(m.count(), 1)
}
#[tokio::test]
async fn refuse_399() {
    let m = mock(|_, _| status(399)).await;
    assert!(matches!(
        service().resolve(&m.id).await,
        Err(CimdError::Http(399))
    ));
    assert_eq!(m.count(), 1)
}
#[tokio::test]
async fn refuse_404() {
    let m = mock(|_, _| status(404)).await;
    assert!(matches!(
        service().resolve(&m.id).await,
        Err(CimdError::Http(404))
    ));
    assert_eq!(m.count(), 1)
}
#[tokio::test]
async fn refuse_429() {
    let m = mock(|_, _| status(429)).await;
    assert!(matches!(
        service().resolve(&m.id).await,
        Err(CimdError::Http(429))
    ));
    assert_eq!(m.count(), 1)
}
#[test]
fn all_addresses_checked() {
    let public = "8.8.8.8:443".parse().unwrap();
    let ipv6 = "[2606:4700:4700::1111]:443".parse().unwrap();
    validate_addresses(&[public, ipv6]).unwrap();
    for addr in [
        "127.0.0.1:443",
        "[::ffff:127.0.0.1]:443",
        "[::1]:443",
        "10.0.0.1:443",
        "169.254.169.254:443",
    ] {
        assert!(validate_addresses(&[public, addr.parse().unwrap()]).is_err())
    }
    assert!(validate_addresses(&[]).is_err())
}
#[tokio::test]
async fn methods() {
    let m = mock(|_, _| status(204)).await;
    let u = url::Url::parse(&m.id).unwrap();
    assert!(
        fetch_client_metadata_resource(&u, http::Method::POST, HeaderMap::new(), &options(), 5120)
            .await
            .is_err()
    );
    assert!(
        fetch_client_metadata_resource(
            &u,
            http::Method::GET,
            HeaderMap::new(),
            &CimdOptions::default(),
            5120
        )
        .await
        .is_err()
    );
    assert_eq!(m.count(), 0);
}
#[tokio::test]
async fn head_and_headers() {
    let m = mock(|_, id| reply(id, "")).await;
    let mut h = HeaderMap::new();
    h.insert("x-test", "ok".parse().unwrap());
    h.insert("host", "evil.com".parse().unwrap());
    let res = fetch_client_metadata_resource(
        &url::Url::parse(&m.id).unwrap(),
        http::Method::HEAD,
        h,
        &options(),
        5120,
    )
    .await
    .unwrap();
    assert!(res.body.is_empty());
    assert_eq!(m.header(0, "x-test"), "ok");
    assert_ne!(m.header(0, "host"), "evil.com")
}
