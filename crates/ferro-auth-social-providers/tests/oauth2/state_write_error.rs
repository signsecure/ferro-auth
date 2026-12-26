//! `state-write-error.test.ts`

use ferro_auth_core::error::Error;
use ferro_auth_core::types::{AsyncCallback, FerroAuthOptions};
use serde_json::json;

use super::app::{App, Browser};

#[tokio::test]
async fn reports_a_failed_verification_write_as_unable_to_create_verification() {
    let mut options = FerroAuthOptions::default();
    options.database_hooks.verification.create.before =
        Some(AsyncCallback::from_async(|_| async {
            Err(Error::msg("verification write failed"))
        }));
    let app = App::with_google(options).await;

    let body = json!({ "provider": "google", "callbackURL": "/callback" });
    let response = app.sign_in_social(&mut Browser::default(), body).await;

    assert_eq!(response.status, 500);
    assert_eq!(response.body["message"], "Unable to create verification");
}
