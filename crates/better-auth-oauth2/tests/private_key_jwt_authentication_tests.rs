//! Complete port of `packages/core/src/oauth2/private-key-jwt-authentication.test.ts`
//! running against a real local `axum` HTTP server.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use axum::Router;
use axum::http::HeaderMap;
use axum::routing::post;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use better_auth_oauth2::client_assertion::{
    CLIENT_ASSERTION_TYPE, ClientAssertionContext, ClientAssertionGrantType,
    PrivateKeyJwtClientAssertionGetterOptions, create_private_key_jwt_client_assertion_getter,
};
use better_auth_oauth2::client_credentials_token::{
    ClientCredentialsTokenParams, client_credentials_token,
};
use better_auth_oauth2::jws::{Jwk, decode_jwt_payload, generate_jwk_keypair};
use better_auth_oauth2::oauth_provider::{ClientIdConfig, ProviderOptions};
use better_auth_oauth2::refresh_access_token::{RefreshAccessTokenParams, refresh_access_token};
use better_auth_oauth2::token_endpoint_auth::{
    TokenEndpointAuth, TokenEndpointSecretAuthentication,
};
use better_auth_oauth2::validate_authorization_code::{
    AuthorizationCodeRequestParams, ValidateAuthorizationCodeParams, authorization_code_request,
    validate_authorization_code,
};
use indexmap::IndexMap;
use serde_json::{Value, json};
use tokio::net::TcpListener;

const CLIENT_ID: &str = "test-client-id";

fn rsa_priv() -> &'static Jwk {
    static KEY: OnceLock<Jwk> = OnceLock::new();
    KEY.get_or_init(|| generate_jwk_keypair("RS256").unwrap().0)
}

fn private_key_jwt_auth(kid: &str) -> TokenEndpointAuth {
    TokenEndpointAuth::PrivateKeyJwt {
        get_client_assertion: create_private_key_jwt_client_assertion_getter(
            PrivateKeyJwtClientAssertionGetterOptions {
                private_key_jwk: Some(rsa_priv().clone()),
                kid: Some(kid.to_string()),
                algorithm: Some("RS256".to_string()),
                ..Default::default()
            },
        )
        .unwrap(),
    }
}

#[derive(Debug, Clone)]
struct CapturedRequest {
    headers: HeaderMap,
    form: Vec<(String, String)>,
}

impl CapturedRequest {
    fn get(&self, key: &str) -> Option<&str> {
        self.form
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

async fn spawn_capture_server(response: Value) -> (String, Arc<Mutex<Vec<CapturedRequest>>>) {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap = Arc::clone(&captured);

    let app = Router::new().route(
        "/token",
        post(move |headers: HeaderMap, body: String| {
            let cap = Arc::clone(&cap);
            let resp = response.clone();
            async move {
                let form: Vec<(String, String)> = url::form_urlencoded::parse(body.as_bytes())
                    .map(|(k, v)| (k.into_owned(), v.into_owned()))
                    .collect();
                cap.lock().unwrap().push(CapturedRequest { headers, form });
                axum::Json(resp)
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}/token"), captured)
}

fn assert_assertion_request(req: &CapturedRequest, token_endpoint: &str) {
    assert!(!req.headers.contains_key("authorization"));
    assert_eq!(req.get("client_id"), Some(CLIENT_ID));
    assert_eq!(req.get("client_secret"), None);
    assert_eq!(
        req.get("client_assertion_type"),
        Some(CLIENT_ASSERTION_TYPE)
    );
    let assertion = req
        .get("client_assertion")
        .expect("client_assertion present");
    let payload = decode_jwt_payload(assertion).unwrap();
    assert_eq!(payload["iss"], CLIENT_ID);
    assert_eq!(payload["sub"], CLIENT_ID);
    assert_eq!(payload["aud"], token_endpoint);
}

#[tokio::test]
async fn signs_authorization_code_refresh_and_client_credentials_assertions() {
    // 1. Authorization code
    let (endpoint, captured) = spawn_capture_server(json!({
        "access_token": "access-token",
        "refresh_token": "refresh-token",
        "token_type": "Bearer",
        "expires_in": 3600
    }))
    .await;

    let tokens = validate_authorization_code(&ValidateAuthorizationCodeParams {
        code: "auth-code".to_string(),
        redirect_uri: "https://rp.example.com/callback".to_string(),
        options: ProviderOptions {
            client_id: Some(ClientIdConfig::from(CLIENT_ID)),
            ..Default::default()
        },
        token_endpoint: endpoint.clone(),
        token_endpoint_auth: Some(private_key_jwt_auth("auth-code-key")),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(tokens.access_token.as_deref(), Some("access-token"));
    let req = captured.lock().unwrap()[0].clone();
    assert_assertion_request(&req, &endpoint);
    assert_eq!(req.get("grant_type"), Some("authorization_code"));
    assert_eq!(req.get("code"), Some("auth-code"));
    assert_eq!(
        req.get("redirect_uri"),
        Some("https://rp.example.com/callback")
    );

    // 2. Refresh token
    let (endpoint, captured) = spawn_capture_server(json!({
        "access_token": "new-access-token",
        "refresh_token": "new-refresh-token",
        "token_type": "Bearer",
        "expires_in": 3600
    }))
    .await;
    let tokens = refresh_access_token(&RefreshAccessTokenParams {
        refresh_token: "old-refresh-token".to_string(),
        options: ProviderOptions {
            client_id: Some(ClientIdConfig::from(CLIENT_ID)),
            ..Default::default()
        },
        token_endpoint: endpoint.clone(),
        token_endpoint_auth: Some(private_key_jwt_auth("refresh-key")),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(tokens.access_token.as_deref(), Some("new-access-token"));
    let req = captured.lock().unwrap()[0].clone();
    assert_assertion_request(&req, &endpoint);
    assert_eq!(req.get("grant_type"), Some("refresh_token"));
    assert_eq!(req.get("refresh_token"), Some("old-refresh-token"));

    // 3. Client credentials
    let (endpoint, captured) = spawn_capture_server(json!({
        "access_token": "client-credentials-access-token",
        "token_type": "Bearer",
        "expires_in": 3600,
        "scope": "openid profile"
    }))
    .await;
    let tokens = client_credentials_token(&ClientCredentialsTokenParams {
        options: ProviderOptions {
            client_id: Some(ClientIdConfig::from(CLIENT_ID)),
            ..Default::default()
        },
        token_endpoint: endpoint.clone(),
        scope: "openid profile".to_string(),
        token_endpoint_auth: Some(private_key_jwt_auth("client-credentials-key")),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(
        tokens.access_token.as_deref(),
        Some("client-credentials-access-token")
    );
    let req = captured.lock().unwrap()[0].clone();
    assert_assertion_request(&req, &endpoint);
    assert_eq!(req.get("grant_type"), Some("client_credentials"));
    assert_eq!(req.get("scope"), Some("openid profile"));
}

#[tokio::test]
async fn passes_request_context_to_custom_assertion_getters_and_enforces_conflicts() {
    let token_endpoint = "https://idp.example.com/token";
    let observed_ctx = Arc::new(Mutex::new(None::<ClientAssertionContext>));
    let obs = Arc::clone(&observed_ctx);

    let req = authorization_code_request(&AuthorizationCodeRequestParams {
        code: "auth-code".to_string(),
        redirect_uri: "https://rp.example.com/callback".to_string(),
        options: ProviderOptions {
            client_id: Some(ClientIdConfig::from(CLIENT_ID)),
            ..Default::default()
        },
        token_endpoint: Some(token_endpoint.to_string()),
        authentication: Some(TokenEndpointSecretAuthentication::Basic),
        token_endpoint_auth: Some(TokenEndpointAuth::PrivateKeyJwt {
            get_client_assertion: Arc::new(move |ctx| {
                let obs = Arc::clone(&obs);
                Box::pin(async move {
                    *obs.lock().unwrap() = Some(ctx);
                    Ok("custom-client-assertion".to_string())
                })
            }),
        }),
        ..Default::default()
    })
    .await
    .unwrap();

    assert_eq!(
        observed_ctx.lock().unwrap().clone(),
        Some(ClientAssertionContext {
            client_id: CLIENT_ID.to_string(),
            token_endpoint: token_endpoint.to_string(),
            grant_type: ClientAssertionGrantType::AuthorizationCode,
        })
    );
    assert_eq!(req.body.get("client_id"), Some(CLIENT_ID));
    assert_eq!(req.body.get("client_secret"), None);
    assert_eq!(
        req.body.get("client_assertion"),
        Some("custom-client-assertion")
    );
    assert_eq!(req.headers.get("authorization"), None);

    // Rejects private_key_jwt combined with clientSecret
    let err = authorization_code_request(&AuthorizationCodeRequestParams {
        code: "auth-code".to_string(),
        redirect_uri: "https://rp.example.com/callback".to_string(),
        options: ProviderOptions {
            client_id: Some(ClientIdConfig::from(CLIENT_ID)),
            client_secret: Some("client-secret".to_string()),
            ..Default::default()
        },
        token_endpoint: Some(token_endpoint.to_string()),
        token_endpoint_auth: Some(private_key_jwt_auth("conflict-key")),
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert!(err.to_string().contains(
        "private_key_jwt token endpoint authentication cannot be combined with clientSecret"
    ));

    // Rejects manual client_assertion when tokenEndpointAuth is configured
    let calls = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&calls);
    let mut additional = IndexMap::new();
    additional.insert(
        "client_assertion".to_string(),
        "manual-assertion".to_string(),
    );
    additional.insert(
        "client_assertion_type".to_string(),
        CLIENT_ASSERTION_TYPE.to_string(),
    );
    let err = authorization_code_request(&AuthorizationCodeRequestParams {
        code: "auth-code".to_string(),
        redirect_uri: "https://rp.example.com/callback".to_string(),
        options: ProviderOptions {
            client_id: Some(ClientIdConfig::from(CLIENT_ID)),
            ..Default::default()
        },
        token_endpoint: Some(token_endpoint.to_string()),
        additional_params: additional,
        token_endpoint_auth: Some(TokenEndpointAuth::PrivateKeyJwt {
            get_client_assertion: Arc::new(move |_| {
                c.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok("configured-assertion".to_string()) })
            }),
        }),
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("client_assertion body parameters cannot be combined with tokenEndpointAuth")
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // Rejects private_key_jwt without tokenEndpoint
    let err = authorization_code_request(&AuthorizationCodeRequestParams {
        code: "auth-code".to_string(),
        redirect_uri: "https://rp.example.com/callback".to_string(),
        options: ProviderOptions {
            client_id: Some(ClientIdConfig::from(CLIENT_ID)),
            ..Default::default()
        },
        token_endpoint: None,
        token_endpoint_auth: Some(private_key_jwt_auth("missing-ep")),
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("private_key_jwt token endpoint authentication requires tokenEndpoint")
    );
}

#[tokio::test]
async fn supports_none_basic_post_and_custom_token_endpoint_auth() {
    let token_endpoint = "https://idp.example.com/token";

    // Explicit none
    let req = authorization_code_request(&AuthorizationCodeRequestParams {
        code: "auth-code".to_string(),
        redirect_uri: "https://rp.example.com/callback".to_string(),
        options: ProviderOptions {
            client_id: Some(ClientIdConfig::from(CLIENT_ID)),
            ..Default::default()
        },
        token_endpoint: Some(token_endpoint.to_string()),
        token_endpoint_auth: Some(TokenEndpointAuth::None),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(req.body.get("client_id"), Some(CLIENT_ID));
    assert_eq!(req.body.get("client_secret"), None);
    assert_eq!(req.headers.get("authorization"), None);

    // Default none without clientSecret
    let req = authorization_code_request(&AuthorizationCodeRequestParams {
        code: "auth-code".to_string(),
        redirect_uri: "https://rp.example.com/callback".to_string(),
        options: ProviderOptions {
            client_id: Some(ClientIdConfig::from(CLIENT_ID)),
            ..Default::default()
        },
        token_endpoint: Some(token_endpoint.to_string()),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(req.body.get("client_id"), Some(CLIENT_ID));
    assert_eq!(req.body.get("client_secret"), None);
    assert_eq!(req.headers.get("authorization"), None);

    // Reject none without clientId
    let err = authorization_code_request(&AuthorizationCodeRequestParams {
        code: "auth-code".to_string(),
        redirect_uri: "https://rp.example.com/callback".to_string(),
        options: ProviderOptions::default(),
        token_endpoint: Some(token_endpoint.to_string()),
        token_endpoint_auth: Some(TokenEndpointAuth::None),
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("none token endpoint authentication requires clientId")
    );

    // Reject none with client_credentials
    let err = client_credentials_token(&ClientCredentialsTokenParams {
        options: ProviderOptions {
            client_id: Some(ClientIdConfig::from(CLIENT_ID)),
            ..Default::default()
        },
        token_endpoint: token_endpoint.to_string(),
        scope: "profile".to_string(),
        token_endpoint_auth: Some(TokenEndpointAuth::None),
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert!(err.to_string().contains(
        "none token endpoint authentication cannot be used with client_credentials grant"
    ));

    // Explicit client_secret_basic
    let req = authorization_code_request(&AuthorizationCodeRequestParams {
        code: "auth-code".to_string(),
        redirect_uri: "https://rp.example.com/callback".to_string(),
        options: ProviderOptions {
            client_id: Some(ClientIdConfig::from(CLIENT_ID)),
            client_secret: Some("client-secret".to_string()),
            ..Default::default()
        },
        token_endpoint: Some(token_endpoint.to_string()),
        token_endpoint_auth: Some(TokenEndpointAuth::ClientSecretBasic),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(
        req.headers.get("authorization"),
        Some(
            format!(
                "Basic {}",
                STANDARD.encode(format!("{CLIENT_ID}:client-secret"))
            )
            .as_str()
        )
    );
    assert_eq!(req.body.get("client_id"), None);
    assert_eq!(req.body.get("client_secret"), None);

    // RFC 6749 §2.3.1 form-url-encoding for special characters
    let req = authorization_code_request(&AuthorizationCodeRequestParams {
        code: "auth-code".to_string(),
        redirect_uri: "https://rp.example.com/callback".to_string(),
        options: ProviderOptions {
            client_id: Some(ClientIdConfig::from("alice!*'")),
            client_secret: Some("p@ss word (1)".to_string()),
            ..Default::default()
        },
        token_endpoint: Some(token_endpoint.to_string()),
        token_endpoint_auth: Some(TokenEndpointAuth::ClientSecretBasic),
        ..Default::default()
    })
    .await
    .unwrap();
    let expected = format!(
        "Basic {}",
        STANDARD.encode(b"alice%21*%27:p%40ss+word+%281%29")
    );
    assert_eq!(req.headers.get("authorization"), Some(expected.as_str()));

    // Reject client_secret_basic / client_secret_post without clientId
    for auth in [
        TokenEndpointAuth::ClientSecretBasic,
        TokenEndpointAuth::ClientSecretPost,
    ] {
        let name = auth.method_name();
        let err = authorization_code_request(&AuthorizationCodeRequestParams {
            code: "auth-code".to_string(),
            redirect_uri: "https://rp.example.com/callback".to_string(),
            options: ProviderOptions {
                client_secret: Some("client-secret".to_string()),
                ..Default::default()
            },
            token_endpoint: Some(token_endpoint.to_string()),
            token_endpoint_auth: Some(auth),
            ..Default::default()
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains(&format!(
            "{name} token endpoint authentication requires clientId"
        )));
    }

    // Custom auth hook
    let req = authorization_code_request(&AuthorizationCodeRequestParams {
        code: "auth-code".to_string(),
        redirect_uri: "https://rp.example.com/callback".to_string(),
        options: ProviderOptions::default(),
        token_endpoint: Some(token_endpoint.to_string()),
        token_endpoint_auth: Some(TokenEndpointAuth::Custom {
            customize_request: Arc::new(|ctx| {
                Box::pin(async move {
                    ctx.body.set("client_key", "provider-client-key");
                    ctx.body.set("client_secret", "provider-client-secret");
                    Ok(())
                })
            }),
        }),
        ..Default::default()
    })
    .await
    .unwrap();
    let entries = req.body.to_entries();
    let expected: IndexMap<String, String> = [
        ("grant_type", "authorization_code"),
        ("code", "auth-code"),
        ("redirect_uri", "https://rp.example.com/callback"),
        ("client_key", "provider-client-key"),
        ("client_secret", "provider-client-secret"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    assert_eq!(entries, expected);

    // Redaction in Debug output for secrets on FormBody / PreparedTokenRequest / options
    let debug_req = format!("{req:?}");
    assert!(!debug_req.contains("provider-client-secret"));
    assert!(!debug_req.contains("auth-code"));
    assert!(debug_req.contains("[REDACTED]"));

    let getter_opts = PrivateKeyJwtClientAssertionGetterOptions {
        private_key_jwk: Some(rsa_priv().clone()),
        private_key_pem: Some(
            "-----BEGIN PRIVATE KEY-----\nSUPERSECRET\n-----END PRIVATE KEY-----".into(),
        ),
        kid: Some("k1".into()),
        algorithm: Some("RS256".into()),
        expires_in: Some(120),
    };
    let debug_opts = format!("{getter_opts:?}");
    assert!(!debug_opts.contains("SUPERSECRET"));
    assert!(!debug_opts.contains(rsa_priv().d.as_deref().unwrap()));
    assert!(debug_opts.contains("[REDACTED]"));

    // Reject custom auth with only client_assertion or only client_assertion_type
    for param in ["client_assertion", "client_assertion_type"] {
        let param_owned = param.to_string();
        let err = authorization_code_request(&AuthorizationCodeRequestParams {
            code: "auth-code".to_string(),
            redirect_uri: "https://rp.example.com/callback".to_string(),
            options: ProviderOptions::default(),
            token_endpoint: Some(token_endpoint.to_string()),
            token_endpoint_auth: Some(TokenEndpointAuth::Custom {
                customize_request: Arc::new(move |ctx| {
                    let p = param_owned.clone();
                    Box::pin(async move {
                        ctx.body.set(p, "value");
                        Ok(())
                    })
                }),
            }),
            ..Default::default()
        })
        .await
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("client_assertion and client_assertion_type must both be provided")
        );
    }

    // Configured clientId overrides injected client_id in additional_params
    let mut additional = IndexMap::new();
    additional.insert("client_id".to_string(), "injected-client-id".to_string());
    let req = authorization_code_request(&AuthorizationCodeRequestParams {
        code: "auth-code".to_string(),
        redirect_uri: "https://rp.example.com/callback".to_string(),
        options: ProviderOptions {
            client_id: Some(ClientIdConfig::from(CLIENT_ID)),
            client_secret: Some("client-secret".to_string()),
            ..Default::default()
        },
        token_endpoint: Some(token_endpoint.to_string()),
        additional_params: additional,
        token_endpoint_auth: Some(TokenEndpointAuth::ClientSecretPost),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(req.body.get("client_id"), Some(CLIENT_ID));
}
