use super::*;

#[tokio::test]
async fn media_types() {
    for (media, ok) in [
        ("text/plain", false),
        ("application/jsonp", false),
        ("application/json", true),
        ("application/oauth-client+json", true),
        ("Application/JSON; charset=UTF-8", true),
        ("", false),
    ] {
        let server = mock(move |_, id| {
            let mut r = reply(id, "");
            r.headers_mut()
                .insert("content-type", media.parse().unwrap());
            r
        })
        .await;
        assert_eq!(service().resolve(&server.id).await.is_ok(), ok);
        assert_eq!(server.header(0, "accept"), "application/json")
    }
}
#[tokio::test]
async fn oversized() {
    let m = mock(|_, id| reply(id, "")).await;
    let mut o = options();
    o.max_response_bytes = 30;
    assert!(matches!(
        CimdService::new(o).unwrap().resolve(&m.id).await,
        Err(CimdError::TooLarge)
    ));
}
#[tokio::test]
async fn malformed_document() {
    let m = mock(|_, _| {
        Response::builder()
            .header("content-type", "application/json")
            .body("{".into())
            .unwrap()
    })
    .await;
    assert!(
        service()
            .resolve(&m.id)
            .await
            .unwrap_err()
            .to_string()
            .contains("JSON")
    )
}
#[tokio::test]
async fn read_failure_or_deadline() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for (data, stall) in [
        (
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{",
            true,
        ),
        (
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{",
            false,
        ),
        ("HTTP/1.1 999 Nope\r\n\r\n", false),
        ("HTTP/1.1 200 bad\x01phrase\r\n\r\n", false),
        ("", false),
    ] {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let id = format!("http://{}/client", tcp.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut conn, _) = tcp.accept().await.unwrap();
            let mut buf = [0; 512];
            let _ = conn.read(&mut buf).await;
            let _ = conn.write_all(data.as_bytes()).await;
            if stall {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
        let mut o = options();
        o.timeout = Duration::from_millis(200);
        let err = CimdService::new(o).unwrap().resolve(&id).await.unwrap_err();
        assert_eq!(err.code(), "invalid_client");
        if stall {
            assert!(err.is_transient())
        }
    }
}
