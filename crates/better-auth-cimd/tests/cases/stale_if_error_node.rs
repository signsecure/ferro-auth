use super::*;

#[test]
fn transport_classification() {
    assert!(CimdError::Transient("timeout").is_transient());
    for e in [
        CimdError::Transport("DNS"),
        CimdError::Transport("TLS"),
        CimdError::Capacity,
        CimdError::Limited("budget"),
        CimdError::TooLarge,
        CimdError::Storage,
    ] {
        assert!(!e.is_transient())
    }
    assert_eq!(CimdError::Capacity.code(), "temporarily_unavailable");
}
#[tokio::test]
async fn connection_refusal() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let id = format!("http://{}/test", listener.local_addr().unwrap());
    drop(listener);
    assert!(service().resolve(&id).await.unwrap_err().is_transient())
}
