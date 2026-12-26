use super::*;

#[tokio::test]
async fn tls_required_for_https() {
    let server = mock(|_, id| reply(id, "")).await;
    let url = server.id.replace("http:", "https:");
    assert!(service().resolve(&url).await.is_err());
    assert_eq!(server.count(), 0)
}
#[tokio::test]
async fn never_connect_to_private_ip_by_default() {
    for s in [
        "https://[::1]/metadata",
        "https://127.0.0.1/metadata",
        "https://localhost/metadata",
    ] {
        assert!(
            CimdService::new(CimdOptions::default())
                .unwrap()
                .resolve(s)
                .await
                .unwrap_err()
                .to_string()
                .contains("private")
        )
    }
}
