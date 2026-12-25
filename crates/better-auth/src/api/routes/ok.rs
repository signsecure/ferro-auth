//! `GET /ok`

use better_auth_core::types::EndpointDef;
use serde_json::json;

use super::builder::Route;

/// Tells that the API works.
pub fn ok() -> EndpointDef {
    Route::get("/ok")
        .hidden()
        .describe("Check if the API is working")
        .handle(|_| async { Ok(json!({ "ok": true })) })
}
