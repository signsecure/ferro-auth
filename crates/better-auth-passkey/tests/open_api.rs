//! Ported from `.upstream/better-auth/packages/passkey/src/open-api.test.ts`.

use std::sync::Arc;

use better_auth::api::ApiInput;
use better_auth::test_utils::get_test_instance;
use better_auth_core::types::BetterAuthOptions;
use better_auth_passkey::{PasskeyOptions, passkey};
use better_auth_plugins_web::open_api::{OpenAPIOptions, open_api};
use serde_json::json;

#[tokio::test]
async fn places_passkey_query_parameters_at_operation_level_and_describes_registration_schema() {
    let mut options = BetterAuthOptions::default();
    options.plugins.push(passkey(PasskeyOptions::default()));
    options
        .plugins
        .push(Arc::new(open_api(OpenAPIOptions::default())));

    let instance = get_test_instance(options).await;
    let schema = instance
        .call("generateOpenAPISchema", ApiInput::new())
        .await
        .expect("generateOpenAPISchema")
        .into_json();

    let paths = &schema["paths"];

    // 1. Query parameters placed at operation level (not under responses["200"])
    let gen_op = &paths["/passkey/generate-register-options"]["get"];
    let params = gen_op["parameters"].as_array().expect("parameters array");
    let att_param = params
        .iter()
        .find(|p| p["name"] == "authenticatorAttachment")
        .expect("authenticatorAttachment param");
    assert_eq!(att_param["in"], "query");
    assert_eq!(att_param["required"], false);
    assert_eq!(att_param["schema"]["type"], "string");
    assert_eq!(
        att_param["schema"]["enum"],
        json!(["platform", "cross-platform"])
    );
    assert!(
        params
            .iter()
            .any(|p| p["name"] == "name" && p["in"] == "query")
    );
    assert!(
        params
            .iter()
            .any(|p| p["name"] == "context" && p["in"] == "query")
    );
    assert!(gen_op["responses"]["200"].get("parameters").is_none());

    // 2. verify-registration requires `response` in request body
    let req_schema = &paths["/passkey/verify-registration"]["post"]["requestBody"]["content"]["application/json"]
        ["schema"];
    let required = req_schema["required"].as_array().expect("required array");
    assert!(required.iter().any(|v| v == "response"));

    // 3. verify-registration 200 response describes optional session + user alongside Passkey
    let resp_schema = &paths["/passkey/verify-registration"]["post"]["responses"]["200"]["content"]
        ["application/json"]["schema"];
    assert_eq!(
        *resp_schema,
        json!({
            "type": "object",
            "allOf": [
                { "$ref": "#/components/schemas/Passkey" },
                {
                    "type": "object",
                    "properties": {
                        "session": { "$ref": "#/components/schemas/Session" },
                        "user": { "$ref": "#/components/schemas/User" }
                    }
                }
            ]
        })
    );
}
