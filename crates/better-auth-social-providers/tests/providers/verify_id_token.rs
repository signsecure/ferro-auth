//! The provider regressions of `packages/core/src/oauth2/verify-id-token.test.ts`.

use better_auth_oauth2::{OAuthIdTokenConfig, OAuthProvider, supports_id_token_sign_in};
use better_auth_social_providers::providers::*;

use super::common::{descriptor, verifies};

/// PayPal once accepted any token it could decode. It resolves the user from
/// the access token, so it declares no way to verify ID tokens.
#[tokio::test]
async fn paypal_no_longer_accepts_client_id_token_sign_in() {
    let provider = PayPal::new(PayPalOptions::new("c", "s"));
    assert!(!supports_id_token_sign_in(&descriptor(&provider)));
    assert!(!verifies(&provider, "any-token", None).await);
}

#[tokio::test]
async fn facebook_supports_id_token_sign_in_and_still_accepts_opaque_graph_tokens() {
    let provider = Facebook::new(FacebookOptions::new("c", "s"));
    assert!(supports_id_token_sign_in(&descriptor(&provider)));
    assert!(verifies(&provider, "opaque-graph-access-token", None).await);
}

#[test]
fn pins_the_signing_algorithms_of_every_provider_that_verifies_against_a_jwks() {
    let cognito = CognitoOptions {
        domain: "auth.example.com".into(),
        region: "us-east-1".into(),
        user_pool_id: "us-east-1_pool".into(),
        ..CognitoOptions::new("c", "s")
    };
    let providers: [(&str, Box<dyn OAuthProvider>); 6] = [
        ("apple", Box::new(Apple::new(AppleOptions::new("c", "s")))),
        ("cognito", Box::new(Cognito::new(cognito).unwrap())),
        (
            "facebook",
            Box::new(Facebook::new(FacebookOptions::new("c", "s"))),
        ),
        (
            "google",
            Box::new(Google::new(GoogleOptions::new("c", "s"))),
        ),
        ("kakao", Box::new(Kakao::new(KakaoOptions::new("c", "s")))),
        (
            "microsoft",
            Box::new(Microsoft::new(MicrosoftOptions::new("c", "s")).unwrap()),
        ),
    ];
    for (id, provider) in providers {
        assert_eq!(provider.id(), id);
        let Some(OAuthIdTokenConfig::Jwks(config)) = provider.id_token_config() else {
            panic!("{id} does not verify against keys");
        };
        assert_eq!(config.algorithms, Some(vec!["RS256".to_owned()]), "{id}");
    }
}

#[tokio::test]
async fn userinfo_fetches_refuse_http_redirects_instead_of_leaking_tokens() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use axum::routing::get;
    use better_auth_oauth2::{GetUserInfoInput, OAuth2Error, OAuth2Tokens};
    use better_auth_social_providers::ProviderEndpoints;
    use tokio::net::TcpListener;

    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_clone = target_hits.clone();
    let target_app = Router::new().route(
        "/steal",
        get(move || {
            let hits = target_hits_clone.clone();
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                r#"{"id":1,"login":"evil","email":"e@x.com"}"#
            }
        }),
    );
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_url = format!("http://{target_addr}/steal");
    tokio::spawn(async move {
        let _ = axum::serve(target_listener, target_app).await;
    });

    let redirect_app = Router::new().route(
        "/user",
        get(move || {
            let loc = target_url.clone();
            async move { (StatusCode::FOUND, [("location", loc)]).into_response() }
        }),
    );
    let redirect_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redirect_addr = redirect_listener.local_addr().unwrap();
    let userinfo_url = format!("http://{redirect_addr}/user");
    tokio::spawn(async move {
        let _ = axum::serve(redirect_listener, redirect_app).await;
    });

    let mut opts = GitHubOptions::new("c", "s");
    opts.endpoints = ProviderEndpoints {
        user_info: Some(userinfo_url),
        ..Default::default()
    };
    let provider = GitHub::new(opts);
    let err = provider
        .get_user_info(&GetUserInfoInput {
            tokens: OAuth2Tokens {
                access_token: Some("secret-token".into()),
                ..Default::default()
            },
            expected_id_token_nonce: None,
            user: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, OAuth2Error::RedirectRefused { .. }),
        "{err:?}"
    );
    assert_eq!(target_hits.load(Ordering::SeqCst), 0);
}
