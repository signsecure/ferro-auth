//! `claims.test.ts`

use std::sync::{Arc, Mutex};

use better_auth::BetterAuthBuilder;
use better_auth_core::context::{AuthEndpointContext, run_with_endpoint_context};
use better_auth_core::env::{LogLevel, Logger, LoggerOptions};
use better_auth_core::types::{AsyncCallback, BetterAuthOptions};
use serde_json::{Value, json};

use crate::claims::{AccessTokenClaimsInput, resolve_access_token_claims};
use crate::types::{
    Claims, Client, CustomAccessTokenClaimsInput, OAuthClaimExtensionInput, OAuthClaimExtensions,
    OAuthOptions, OAuthProviderExtension, Provider,
};

type Seen<T> = Arc<Mutex<Option<T>>>;

fn object(value: Value) -> Claims {
    value.as_object().unwrap().clone()
}

fn with_custom_claims(claims: Value) -> OAuthOptions {
    OAuthOptions {
        custom_access_token_claims: Some(AsyncCallback::from_async(move |_| {
            let claims = object(claims.clone());
            async { Ok(claims) }
        })),
        ..Default::default()
    }
}

fn input<'a>(
    client: &'a Client,
    scopes: &'a [String],
    policy: Value,
) -> AccessTokenClaimsInput<'a> {
    AccessTokenClaimsInput {
        user: None,
        client,
        scopes,
        resources: None,
        reference_id: None,
        grant_type: None,
        session_id: None,
        per_request_claims: None,
        resource_policy_claims: object(policy),
    }
}

/// The claims and the messages that were logged.
async fn resolve(options: OAuthOptions, input: AccessTokenClaimsInput<'_>) -> (Value, Vec<String>) {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let logged = lines.clone();
    let auth_options = BetterAuthOptions {
        secret: Some("better-auth.test-secret-of-the-claims".into()),
        logger: Some(Logger::new(LoggerOptions {
            log: Some(Arc::new(move |level, message, _| {
                assert_eq!(level, LogLevel::Warn);
                if message.starts_with("oauth-provider") {
                    logged.lock().unwrap().push(message.to_owned());
                }
            })),
            ..Default::default()
        })),
        ..Default::default()
    };
    let auth = BetterAuthBuilder::new(auth_options).build();
    let context = auth.context().await.unwrap();
    let ctx = Arc::new(AuthEndpointContext::new(context));
    let provider = Provider::new(options);
    let resolved = resolve_access_token_claims(&ctx, &provider, input);
    let claims = run_with_endpoint_context(ctx.clone(), resolved).await;
    let lines = lines.lock().unwrap().clone();
    (Value::Object(claims.unwrap()), lines)
}

#[tokio::test]
async fn merges_claims_and_lets_resources_win() {
    let (client, scopes) = (Client::default(), vec!["openid".to_owned()]);
    let (claims, _) = resolve(OAuthOptions::default(), input(&client, &scopes, json!({}))).await;
    assert_eq!(claims, json!({}));

    let options = with_custom_claims(json!({ "tier": "free", "region": "eu" }));
    let policy = json!({ "tier": "enterprise", "dept": "ops" });
    let (claims, warnings) = resolve(options, input(&client, &scopes, policy)).await;
    assert_eq!(
        claims,
        json!({ "tier": "enterprise", "region": "eu", "dept": "ops" })
    );
    assert!(warnings.is_empty());
}

#[tokio::test]
async fn strips_reserved_names_and_warns_about_them() {
    let (client, scopes) = (Client::default(), vec!["openid".to_owned()]);
    let options = with_custom_claims(json!({ "sub": "evil", "jti": "evil", "role": "admin" }));
    let policy = json!({ "iss": "evil", "scope": "evil", "dept": "ops" });
    let (claims, warnings) = resolve(options, input(&client, &scopes, policy)).await;
    assert_eq!(claims, json!({ "role": "admin", "dept": "ops" }));
    let [warning] = warnings.as_slice() else {
        panic!("one warning is expected: {warnings:?}");
    };
    assert!(warning.contains("stripped reserved access-token claim"));
    assert!(warning.contains("jti") && warning.contains("iss"));
}

#[tokio::test]
async fn hands_the_token_context_to_custom_claims() {
    let seen: Seen<CustomAccessTokenClaimsInput> = Seen::default();
    let store = seen.clone();
    let options = OAuthOptions {
        custom_access_token_claims: Some(AsyncCallback::from_async(move |input| {
            *store.lock().unwrap() = Some(input);
            async { Ok(Claims::new()) }
        })),
        ..Default::default()
    };
    let client = Client {
        metadata: Some(json!({ "plan": "pro" })),
        ..Default::default()
    };
    let scopes = vec!["openid".to_owned(), "email".to_owned()];
    let resources = vec!["https://api.example.com".to_owned()];
    let input = AccessTokenClaimsInput {
        resources: Some(&resources),
        reference_id: Some("ref-1"),
        ..input(&client, &scopes, json!({}))
    };
    resolve(options, input).await;
    let received = seen.lock().unwrap().take().unwrap();
    assert_eq!(received.scopes, scopes);
    assert_eq!(received.resources, Some(resources));
    assert_eq!(received.reference_id.as_deref(), Some("ref-1"));
    assert_eq!(received.metadata, Some(object(json!({ "plan": "pro" }))));
}

#[tokio::test]
async fn passes_the_session_to_an_extension() {
    let seen: Seen<OAuthClaimExtensionInput> = Seen::default();
    let store = seen.clone();
    let extension = OAuthProviderExtension {
        claims: OAuthClaimExtensions {
            access_token: Some(AsyncCallback::from_async(move |input| {
                *store.lock().unwrap() = Some(input);
                async { Ok(Claims::new()) }
            })),
            ..Default::default()
        },
        ..Default::default()
    };
    let options = OAuthOptions {
        extensions: vec![Arc::new(extension)],
        ..Default::default()
    };
    let (client, scopes) = (Client::default(), vec!["openid".to_owned()]);
    let input = AccessTokenClaimsInput {
        session_id: Some("sess-123"),
        ..input(&client, &scopes, json!({}))
    };
    resolve(options, input).await;
    let received = seen.lock().unwrap().take().unwrap();
    assert_eq!(received.session_id.as_deref(), Some("sess-123"));
}
