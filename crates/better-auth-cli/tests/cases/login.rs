use super::*;

use axum::{Json, Router, routing::post};
#[tokio::test]
async fn authorization() {
    let dir = tempdir().unwrap();
    let file = dir.path().join(".better-auth/token.json");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app=Router::new().route("/api/auth/device/code",post(||async{Json(json!({"verification_uri":"example","user_code":"code","device_code":"device","interval":0,"expires_in":10}))})).route("/api/auth/device/token",post(||async{Json(json!({"access_token":"session"}))})).route("/api/auth/revoke-session",post(|headers:axum::http::HeaderMap|async move{assert_eq!(headers["authorization"],"Bearer session");Json(json!({"status":true}))}));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    login(&url, "cli", &file).await.unwrap();
    let stored: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert_eq!(stored["access_token"], "session");
    logout(&file).await.unwrap();
    assert!(!file.exists());
}
#[tokio::test]
async fn revocation_failure_removes_token() {
    let d = tempdir().unwrap();
    let f = d.path().join("token.json");
    fs::write(
        &f,
        r#"{"serverUrl":"http://example.org","access_token":"test"}"#,
    )
    .unwrap();
    assert!(logout(&f).await.is_err());
    assert!(!f.exists())
}
