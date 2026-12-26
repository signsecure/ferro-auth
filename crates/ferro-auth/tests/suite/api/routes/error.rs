//! Ported from `api/routes/error.test.ts`.

use crate::common::instance;

#[tokio::test]
async fn should_sanitize_error_description_to_prevent_xss() {
    let test = instance(|_| {}).await;
    let request = test.get("/error").query("error", "TEST");
    let request = request.query("error_description", "<script>alert(1)</script>");
    let text = request.await.text();
    assert!(!text.contains("<script>"), "{text}");
    assert!(text.contains("&lt;script&gt;"), "{text}");
}

#[tokio::test]
async fn should_sanitize_code_parameter() {
    let test = instance(|_| {}).await;
    let text = test.get("/error").query("error", "<script>").await.text();
    assert!(text.contains("UNKNOWN"), "{text}");
}
