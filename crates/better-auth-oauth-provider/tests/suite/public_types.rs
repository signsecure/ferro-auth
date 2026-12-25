//! `public-types.test.ts`

use better_auth::api::ApiInput;
use better_auth_core::db::schema::{Session, User};
use better_auth_oauth_provider::types::{
    Client, ClientAction, ClientPrivilegesInput, InteractionInput, OAuthOptions, ResourceAction,
    ResourcePrivilegesInput,
};
use better_auth_oauth_provider::{
    OAuthProviderState, RegistrationSource, schema_to_oauth, verify_oauth_query_params,
};
use serde_json::{Value, json};

use super::common::{Server, options, strings};

#[test]
fn exports_the_signed_query_verifier() {
    let verify: fn(&str, &str) -> bool = verify_oauth_query_params;
    assert!(!verify("client_id=a", "secret"));
}

#[tokio::test]
async fn hides_credentials_in_debug_output() {
    let server = Server::new(options()).await;
    let input = ApiInput::new().headers(server.headers());
    let current = server.api("getSession", input).await.unwrap();
    let user: User = serde_json::from_value(current["user"].clone()).unwrap();
    let session: Session = serde_json::from_value(current["session"].clone()).unwrap();
    let mut headers = server.headers();
    headers.insert("authorization", "Bearer secret-token".parse().unwrap());
    let outputs = [
        format!(
            "{:?}",
            InteractionInput {
                headers: headers.clone(),
                user: user.clone(),
                session: session.clone(),
                scopes: strings(&["openid"]),
                is_continuation: true,
            }
        ),
        format!(
            "{:?}",
            ClientPrivilegesInput {
                headers: headers.clone(),
                action: ClientAction::Read,
                user: Some(user.clone()),
                session: Some(session.clone()),
                client_id: Some("client".into()),
            }
        ),
        format!(
            "{:#?}",
            ResourcePrivilegesInput {
                headers: headers.clone(),
                action: ResourceAction::Read,
                user: Some(user.clone()),
                session: Some(session.clone()),
                resource_id: Some("resource".into()),
            }
        ),
    ];
    let cookie = headers["cookie"].to_str().unwrap();
    for output in &outputs {
        assert!(output.contains("authorization") && output.contains(&user.id));
        for secret in ["secret-token", cookie, &*session.token, &*user.email] {
            assert!(!output.contains(secret), "{secret} is in {output}");
        }
    }
    let state = OAuthProviderState {
        query: Some("client_id=a&state=private-state".into()),
        signed_query_issued_at: None,
        post_login_cleared_for_session: Some("private-session".into()),
    };
    let output = format!("{state:?}");
    assert!(!output.contains("private"), "{output}");
    assert!(output.contains("[REDACTED]"), "{output}");
}

/// The types of the options are checked by the compiler. The names on the
/// wire and in the database are not.
#[test]
fn exports_the_types_of_options_and_clients() {
    let options = OAuthOptions::default();
    let _: &Option<Vec<String>> = &options.grant_types;
    let _: &Option<i64> = &options.assertion_clock_tolerance;
    let _: fn(&ClientPrivilegesInput) -> &Option<String> = |input| &input.client_id;
    let _ = ClientAction::ConfigureClientCredentialsScopes;

    let client = Client {
        client_id: "client".into(),
        application_type: Some("native".into()),
        client_credentials_scopes: Some(vec!["read".into()]),
        ..Default::default()
    };
    let stored = serde_json::to_value(&client).unwrap();
    assert_eq!(stored["applicationType"], "native");
    assert_eq!(stored["clientCredentialsScopes"], json!(["read"]));
    let public = Value::Object(schema_to_oauth(&client));
    assert_eq!(public["application_type"], "native");
    for value in [&stored, &public] {
        assert!(value.get("public").is_none());
        assert!(value.get("type").is_none());
    }
    assert!(public.get("client_credentials_scopes").is_none());
    assert_ne!(RegistrationSource::Managed, RegistrationSource::Dynamic);
}
