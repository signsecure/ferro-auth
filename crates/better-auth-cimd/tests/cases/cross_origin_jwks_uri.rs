use super::*;

fn doc(uri: &str) -> std::result::Result<CimdMetadata, String> {
    let id = "HTTPS://example.org/meta";
    validate_cimd_metadata(
        id,
        json!({"client_id":id,"token_endpoint_auth_method":"private_key_jwt","jwks_uri":uri}),
        &Default::default(),
    )
    .map(|v| v.metadata)
}
#[test]
fn same_origin() {
    options()
        .check_jwks_uri(&doc("https://example.org:443/jwks").unwrap())
        .unwrap()
}
#[test]
fn private_host() {
    assert!(doc("https://localhost/keys").is_err())
}
#[test]
fn rejects_cross_origin() {
    options()
        .check_jwks_uri(&doc("https://keys.example.org/jwks").unwrap())
        .unwrap_err();
}
#[test]
fn trusted() {
    let mut o = options();
    o.trusted_origins.push("https://keys.example.org".into());
    o.is_cross_origin_jwks_uri_allowed = Some(Arc::new(|_, _| panic!()));
    o.check_jwks_uri(&doc("https://keys.example.org/jwks").unwrap())
        .unwrap();
}
#[test]
fn explicit_permission() {
    let mut o = options();
    o.is_cross_origin_jwks_uri_allowed = Some(Arc::new(|id, uri| {
        id == "HTTPS://example.org/meta" && uri == "https://keys.example.org/allowed"
    }));
    o.check_jwks_uri(&doc("https://keys.example.org/allowed").unwrap())
        .unwrap();
    o.check_jwks_uri(&doc("https://keys.example.org/other").unwrap())
        .unwrap_err();
}

fn remote(uri: &str) -> CimdMetadata {
    let mut d = doc("https://example.org/jwks").unwrap();
    d.client_id = uri.replace("client.json", "metadata");
    d.jwks_uri = Some(uri.to_owned());
    d
}
fn key_reply(set: Value, cc: &str) -> Reply {
    Response::builder()
        .header("content-type", "application/jwk-set+json")
        .header("cache-control", cc)
        .body(set.to_string())
        .unwrap()
}
#[tokio::test]
async fn coalesces_remote_keys() {
    let (_, public) = better_auth_oauth2::generate_jwk_keypair("ES256").unwrap();
    let m = mock(move |_, _| key_reply(json!({"keys":[public]}), "max-age=600")).await;
    let d = remote(&m.id);
    let s = service();
    let (a, b) = tokio::join!(s.client_jwks(&d), s.client_jwks(&d));
    assert_eq!(a.unwrap(), b.unwrap());
    assert_eq!(m.count(), 1)
}
#[tokio::test]
async fn no_store_uses_fixed_cache_and_explicit_rotation() {
    let (_, a) = better_auth_oauth2::generate_jwk_keypair("ES256").unwrap();
    let (_, b) = better_auth_oauth2::generate_jwk_keypair("ES256").unwrap();
    let m = mock(move |n, _| key_reply(json!({"keys":[if n==1{&a}else{&b}]}), "no-store")).await;
    let d = remote(&m.id);
    let s = service();
    let old = s.client_jwks(&d).await.unwrap();
    assert_eq!(old, s.client_jwks(&d).await.unwrap());
    let (a, b) = tokio::join!(s.client_jwks_refresh(&d), s.client_jwks_refresh(&d));
    let new = a.unwrap();
    assert_ne!(old, new);
    assert_eq!(new, b.unwrap());
    assert_eq!(new, s.client_jwks(&d).await.unwrap());
    assert!(matches!(
        s.client_jwks_refresh(&d).await,
        Err(CimdError::Limited(_))
    ));
    assert_eq!(m.count(), 2)
}
#[tokio::test]
async fn stale_keys_have_a_floor_and_only_transient_extension() {
    for (code, extend) in [(404, false), (503, false), (503, true), (404, true)] {
        let (_, key) = better_auth_oauth2::generate_jwk_keypair("ES256").unwrap();
        let m = mock(move |n, _| {
            if n == 1 {
                key_reply(json!({"keys":[key]}), "no-store")
            } else {
                status(code)
            }
        })
        .await;
        let d = remote(&m.id);
        let mut o = options();
        if extend {
            o.metadata_stale_if_error = Some(Duration::from_secs(900));
        }
        let s = CimdService::new(o).unwrap();
        let first = s.client_jwks(&d).await.unwrap();
        advance_clock(301).await;
        assert_eq!(first, s.client_jwks(&d).await.unwrap());
        assert_eq!(first, s.client_jwks(&d).await.unwrap());
        assert_eq!(m.count(), 2);
        advance_clock(300).await;
        assert_eq!(s.client_jwks(&d).await.is_ok(), code == 503 && extend);
        advance_clock(301).await;
        assert!(s.client_jwks(&d).await.is_err());
    }
}
async fn advance_clock(seconds: u64) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tokio::time::resume();
}
#[tokio::test]
async fn remote_private_key_rejected() {
    let (private, _) = better_auth_oauth2::generate_jwk_keypair("ES256").unwrap();
    let m = mock(move |_, _| key_reply(json!({"keys":[private]}), "max-age=600")).await;
    service().client_jwks(&remote(&m.id)).await.unwrap_err();
}
#[tokio::test]
async fn cross_origin_callback_failure_is_denied() {
    let mut o = options();
    o.is_cross_origin_jwks_uri_allowed = Some(Arc::new(|_, _| panic!("unavailable")));
    let d = doc("https://keys.example.com/keys").unwrap();
    assert!(matches!(
        CimdService::new(o).unwrap().client_jwks(&d).await,
        Err(CimdError::Invalid(_))
    ))
}

#[test]
fn trusted_wildcard_uses_origin_matcher() {
    let mut o = options();
    o.trusted_origins.push("https://*.keys.example".into());
    o.check_jwks_uri(&doc("https://east.keys.example/jwks").unwrap())
        .unwrap();
    o.check_jwks_uri(&doc("https://east.keys.example.evil.com/jwks").unwrap())
        .unwrap_err();
}
#[tokio::test]
async fn jwks_has_separate_body_limit() {
    let (_, key) = better_auth_oauth2::generate_jwk_keypair("ES256").unwrap();
    let m = mock(move |_, _| key_reply(json!({"keys":[key],"padding":"x".repeat(6500)}), "")).await;
    let d = remote(&m.id);
    let mut o = options();
    assert_eq!(
        (o.max_response_bytes, o.max_jwks_response_bytes),
        (5120, 65536)
    );
    service().client_jwks(&d).await.unwrap();
    assert!(matches!(
        service().resolve(&m.id).await,
        Err(CimdError::TooLarge)
    ));
    o.max_jwks_response_bytes = 6000;
    assert!(matches!(
        CimdService::new(o).unwrap().client_jwks(&d).await,
        Err(CimdError::TooLarge)
    ));
}
#[tokio::test]
async fn slow_fetch_coalesces_and_refresh_waits_for_new_keys() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d = remote(&format!("http://{}/keys", listener.local_addr().unwrap()));
    let (_, key) = better_auth_oauth2::generate_jwk_keypair("ES256").unwrap();
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let calls = count.clone();
    let entered = Arc::new(tokio::sync::Notify::new());
    let signal = entered.clone();
    let app = Router::new().fallback(get(move || {
        let n = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        signal.notify_one();
        let mut k = json!(key);
        k["kid"] = json!(n.to_string());
        async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            key_reply(json!({"keys":[k]}), "no-store")
        }
    }));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let s = service();
    let (a, b, c) = tokio::join!(s.client_jwks(&d), s.client_jwks(&d), async {
        entered.notified().await;
        s.client_jwks_refresh(&d).await
    });
    let first = a.unwrap();
    assert_eq!(first, b.unwrap());
    assert_ne!(first, c.unwrap());
    assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);
}
#[tokio::test]
async fn failed_fetch_is_shared_and_backed_off() {
    let m = mock(|_, _| status(503)).await;
    let d = remote(&m.id);
    let s = service();
    let (a, b) = tokio::join!(s.client_jwks(&d), s.client_jwks(&d));
    for result in [a, b, s.client_jwks(&d).await] {
        assert!(matches!(result, Err(CimdError::Http(503))));
    }
    assert_eq!(m.count(), 1);
}
