//! `vercel.test.ts`

use std::sync::{Arc, Mutex};

use better_auth_oauth2::{
    CLIENT_ASSERTION_TYPE, ClientAssertionContext, ClientAssertionGetter, ClientAssertionGrantType,
    OAuth2Error, OAuthProvider, TokenEndpointAuth, TokenEndpointRequestHook,
};
use better_auth_social_providers::SocialOAuthProvider;
use better_auth_social_providers::providers::{Vercel, VercelOptions};

use super::common::{MockServer, Recorded};
use super::{Calls, ProviderAuthUrlInput, ProviderValidateCodeInput, auth_input, authorize, form};

const CLIENT_ID: &str = "vercel-client";
const OIDC_ASSERTION_TYPE: &str = "urn:vercel:params:oauth:client-assertion-type:oidc-bearer";
const REDIRECT_URI: &str = "https://app.example/api/auth/callback/vercel";

fn callback() -> ProviderValidateCodeInput {
    super::code_input(REDIRECT_URI, Some(&"v".repeat(64)))
}

/// A client without a secret.
fn options(server: &MockServer, auth: TokenEndpointAuth) -> VercelOptions {
    let mut options = VercelOptions {
        token_endpoint_auth: Some(auth),
        endpoints: server.endpoints(),
        ..VercelOptions::new(CLIENT_ID, "")
    };
    options.provider.client_secret = None;
    options
}

fn custom(customize_request: TokenEndpointRequestHook) -> TokenEndpointAuth {
    TokenEndpointAuth::Custom { customize_request }
}

fn code_exchange_with(client: &[(&str, &str)]) -> std::collections::BTreeMap<String, String> {
    let verifier = "v".repeat(64);
    let mut fields = vec![
        ("grant_type", "authorization_code"),
        ("code", "authorization-code"),
        ("code_verifier", &verifier),
        ("redirect_uri", REDIRECT_URI),
        ("client_id", CLIENT_ID),
    ];
    fields.extend(client);
    form(&fields)
}

#[tokio::test]
async fn preserves_the_default_client_secret_exchange() {
    let options = VercelOptions::new(CLIENT_ID, "client-secret");
    let production = Vercel::new(options.clone()).unwrap();
    assert_eq!(
        production.endpoints().token.as_deref(),
        Some("https://api.vercel.com/login/oauth/token")
    );
    let server = MockServer::issuing("access-token").await;
    let endpoints = server.endpoints();
    let provider = Vercel::new(VercelOptions {
        endpoints,
        ..options
    })
    .unwrap();

    let tokens = provider.validate_authorization_code(callback()).await;

    let tokens = tokens.unwrap().unwrap();
    assert_eq!(tokens.access_token.as_deref(), Some("access-token"));
    let request = server.request();
    assert_eq!(request.path, "/token");
    assert_eq!(
        request.form(),
        code_exchange_with(&[("client_secret", "client-secret")])
    );
}

#[tokio::test]
async fn awaits_a_current_oidc_assertion_for_every_exchange_and_preserves_pkce() {
    let server = MockServer::issuing("access-token").await;
    let calls = Calls::default();
    let (counter, endpoint) = (calls.clone(), server.endpoints().token.unwrap());
    let auth = custom(Arc::new(move |request| {
        let (counter, endpoint) = (counter.clone(), endpoint.clone());
        Box::pin(async move {
            assert_eq!(request.token_endpoint, endpoint);
            assert_eq!(
                request.grant_type,
                ClientAssertionGrantType::AuthorizationCode
            );
            counter.record();
            let assertion = ["first-oidc-token", "second-oidc-token"][counter.count() - 1];
            request.body.set("client_id", CLIENT_ID);
            request.body.set("client_assertion", assertion);
            request
                .body
                .set("client_assertion_type", OIDC_ASSERTION_TYPE);
            Ok(())
        })
    }));
    let provider = Vercel::new(options(&server, auth)).unwrap();

    let input = ProviderAuthUrlInput {
        state: "oauth-state".into(),
        redirect_uri: REDIRECT_URI.into(),
        ..auth_input()
    };
    let (_, query) = authorize(&provider, input).await;
    assert_eq!(calls.count(), 0);
    assert_eq!(query["state"], "oauth-state");
    assert_eq!(query["code_challenge_method"], "S256");
    assert!(!query["code_challenge"].is_empty());
    assert!(!query.contains_key("client_assertion"));

    for assertion in ["first-oidc-token", "second-oidc-token"] {
        let tokens = provider.validate_authorization_code(callback()).await;
        let tokens = tokens.unwrap().unwrap();
        assert_eq!(tokens.access_token.as_deref(), Some("access-token"));
        let request: Recorded = server.requests().pop().unwrap();
        assert_eq!(request.path, "/token");
        assert_eq!(request.method, http::Method::POST);
        assert_eq!(
            request.form(),
            code_exchange_with(&[
                ("client_assertion", assertion),
                ("client_assertion_type", OIDC_ASSERTION_TYPE),
            ])
        );
        assert_eq!(request.header("authorization"), None);
    }
    assert_eq!(calls.count(), 2);
}

#[tokio::test]
async fn does_not_send_a_token_request_when_the_assertion_callback_fails() {
    let server = MockServer::issuing("access-token").await;
    let auth = custom(Arc::new(|_| {
        let error = OAuth2Error::InvalidConfig("OIDC token is unavailable".into());
        Box::pin(async move { Err(error) })
    }));
    let provider = Vercel::new(options(&server, auth)).unwrap();

    let error = provider.validate_authorization_code(callback()).await;

    let error = error.unwrap_err().to_string();
    assert!(error.contains("OIDC token is unavailable"), "{error}");
    assert!(server.requests().is_empty());
}

/// Returns the same assertion every time and keeps the contexts it got.
fn assertion_getter() -> (
    ClientAssertionGetter,
    Arc<Mutex<Vec<ClientAssertionContext>>>,
) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let contexts = seen.clone();
    let getter: ClientAssertionGetter = Arc::new(move |context| {
        contexts.lock().unwrap().push(context);
        Box::pin(async { Ok("signed-client-assertion".to_owned()) })
    });
    (getter, seen)
}

#[tokio::test]
async fn supports_managed_private_key_assertions_through_the_shared_strategy() {
    let server = MockServer::issuing("access-token").await;
    let (get_client_assertion, seen) = assertion_getter();
    let auth = TokenEndpointAuth::PrivateKeyJwt {
        get_client_assertion,
    };
    let provider = Vercel::new(options(&server, auth)).unwrap();

    provider
        .validate_authorization_code(callback())
        .await
        .unwrap();

    let expected = ClientAssertionContext {
        client_id: CLIENT_ID.into(),
        token_endpoint: server.endpoints().token.unwrap(),
        grant_type: ClientAssertionGrantType::AuthorizationCode,
    };
    assert_eq!(*seen.lock().unwrap(), [expected]);
    let request = server.request();
    let body = request.form();
    assert_eq!(body["client_id"], CLIENT_ID);
    assert_eq!(body["client_assertion"], "signed-client-assertion");
    assert_eq!(body["client_assertion_type"], CLIENT_ASSERTION_TYPE);
    assert!(!body.contains_key("client_secret"));
    assert_eq!(request.header("authorization"), None);
}

async fn creation_fails(auth: TokenEndpointAuth, client_secret: Option<&str>, message: &str) {
    let server = MockServer::issuing("access-token").await;
    let mut options = options(&server, auth);
    options.provider.client_secret = client_secret.map(Into::into);

    let error = Vercel::new(options).err().unwrap().to_string();

    assert!(error.contains(message), "{error}");
    assert!(server.requests().is_empty());
}

#[tokio::test]
async fn rejects_private_key_jwt_combined_with_a_client_secret_when_the_provider_is_created() {
    let (get_client_assertion, seen) = assertion_getter();
    let auth = TokenEndpointAuth::PrivateKeyJwt {
        get_client_assertion,
    };
    let message =
        "Vercel private_key_jwt token endpoint authentication cannot be combined with clientSecret";
    creation_fails(auth, Some("client-secret"), message).await;
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn rejects_none_combined_with_a_client_secret_when_the_provider_is_created() {
    let message = "Vercel none token endpoint authentication cannot be combined with clientSecret";
    creation_fails(TokenEndpointAuth::None, Some("client-secret"), message).await;
}

#[tokio::test]
async fn requires_a_secret_for_explicit_client_secret_basic_authentication() {
    let message = "Vercel client_secret_basic token endpoint authentication requires clientSecret";
    creation_fails(TokenEndpointAuth::ClientSecretBasic, None, message).await;
}

#[tokio::test]
async fn requires_a_secret_for_explicit_client_secret_post_authentication() {
    let message = "Vercel client_secret_post token endpoint authentication requires clientSecret";
    creation_fails(TokenEndpointAuth::ClientSecretPost, None, message).await;
}

#[tokio::test]
async fn rejects_incomplete_custom_assertion_parameters_before_sending_the_request() {
    let server = MockServer::issuing("access-token").await;
    let auth = custom(Arc::new(|request| {
        Box::pin(async move {
            request.body.set("client_id", CLIENT_ID);
            request.body.set("client_assertion", "oidc-token");
            Ok(())
        })
    }));
    let provider = Vercel::new(options(&server, auth)).unwrap();

    let error = provider.validate_authorization_code(callback()).await;

    let error = error.unwrap_err().to_string();
    let expected = "client_assertion and client_assertion_type must both be provided";
    assert!(error.contains(expected), "{error}");
    assert!(server.requests().is_empty());
}
