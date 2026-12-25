//! `token.test.ts`: DPoP

use std::sync::{Arc, LazyLock};

use ::http::{HeaderMap, Method};
use async_trait::async_trait;
use better_auth::test_utils::TestResponse;
use better_auth_adapters::secondary_storage::MemorySecondaryStorage;
use better_auth_core::api::{EndpointOptions, create_auth_endpoint};
use better_auth_core::types::{
    AdvancedOptions, BetterAuthOptions, EndpointDef, HttpMethod, Plugin, SessionOptions,
};
use better_auth_oauth_provider::types::{OAuthOptions, OAuthResourceInput, OAuthTokenIssueParams};
use better_auth_oauth_provider::{OAuthProviderPlugin, get_oauth_provider_api};
use better_auth_oauth2::{calculate_jwk_thumbprint, generate_code_challenge};
use chrono::{DateTime, Utc};
use indexmap::IndexMap;
use serde_json::{Value, json};

use crate::common::keys::Key;
use crate::common::{
    CALLBACK, Grant, ISSUER, ORIGIN, Server, assert_error, assert_ok, claims, everyone, form_body,
    options, plugins, plugins_for, provider, strings, text,
};
use crate::token_refresh::assert_repeated;

const RESOURCE: &str = "https://dpop-api.example.com";
const REQUIRED: &str = "https://dpop-required.example.com";
const SCOPE: &str = "openid offline_access";
static ENDPOINT: LazyLock<String> = LazyLock::new(|| format!("{ISSUER}/oauth2/token"));

/// Issues tokens from its own endpoints.
struct Issuer(Arc<OAuthProviderPlugin>);

#[async_trait]
impl Plugin for Issuer {
    fn id(&self) -> &str {
        "test-dpop-plugin-issuer"
    }

    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        let paths = [
            ("testDpopIssue", "/test/dpop-issue"),
            ("testTenantDpopIssue", "/test/:tenant/dpop-issue"),
        ];
        paths
            .map(|(name, path)| {
                let plugin = self.0.clone();
                let options = EndpointOptions::new(HttpMethod::Post);
                let endpoint = create_auth_endpoint(path, options, move |ctx| {
                    let plugin = plugin.clone();
                    async move {
                        let grant = Some("client_credentials");
                        let api = get_oauth_provider_api(&ctx, plugin.provider(), grant);
                        let client = api.authenticate_client(Default::default()).await?.client;
                        let params = OAuthTokenIssueParams {
                            client,
                            ..Default::default()
                        };
                        let tokens = api.issue_tokens(params).await?;
                        Ok(Value::Object(tokens))
                    }
                });
                (name.to_owned(), endpoint)
            })
            .into()
    }
}

fn dpop_options() -> OAuthOptions {
    OAuthOptions {
        allow_dynamic_client_registration: true,
        refresh_token_reuse_interval: Some(30),
        resources: vec![
            RESOURCE.into(),
            OAuthResourceInput {
                dpop_bound_access_tokens_required: Some(true),
                ..REQUIRED.into()
            },
        ],
        enforce_per_client_resources: Some(false),
        ..options()
    }
}

struct Setup {
    server: Server,
    client: Value,
    key: Key,
}

async fn client(server: &Server, extra: Value) -> Value {
    let mut body = json!({
        "token_endpoint_auth_method": "client_secret_post",
        "grant_types": ["authorization_code", "refresh_token"],
        "redirect_uris": [CALLBACK],
        "application_type": "native",
        "skip_consent": true,
    });
    for (name, value) in extra.as_object().unwrap() {
        body[name] = value.clone();
    }
    server.admin_client(body).await
}

async fn setup() -> Setup {
    let provider = provider(dpop_options());
    let mut plugins = plugins_for(options(), ORIGIN);
    plugins[0] = provider.clone();
    plugins.push(Arc::new(Issuer(provider)));
    let server = Server::with(BetterAuthOptions {
        base_url: Some(format!("{ISSUER}/").into()),
        advanced: AdvancedOptions {
            skip_trailing_slashes: Some(true),
            ..Default::default()
        },
        plugins,
        ..Default::default()
    })
    .await;
    Setup {
        client: client(&server, json!({})).await,
        key: Key::new("ES256"),
        server,
    }
}

fn thumbprint(key: &Key) -> String {
    calculate_jwk_thumbprint(&key.public).unwrap()
}

fn proof_header(proof: Option<&str>) -> HeaderMap {
    let proof = proof.map(|proof| ("dpop", proof.parse().unwrap()));
    proof
        .into_iter()
        .map(|(name, value)| (::http::HeaderName::from_static(name), value))
        .collect()
}

impl Setup {
    /// A code, bound to the key if there is one.
    async fn code(&self, key: Option<&Key>, resource: &str) -> Grant {
        let jkt = key.map(thumbprint);
        let mut extra = vec![("resource", resource)];
        extra.extend(jkt.iter().map(|jkt| ("dpop_jkt", jkt.as_str())));
        self.server.code_for(&self.client, SCOPE, &extra).await
    }

    fn proof(&self) -> String {
        self.key.proof("POST", &ENDPOINT, None)
    }

    async fn send(&self, url: &str, proof: Option<&str>, form: &[(&str, &str)]) -> TestResponse {
        let credentials = [
            ("client_id", text(&self.client, "client_id")),
            ("client_secret", text(&self.client, "client_secret")),
        ];
        let body = form_body(&[form, &credentials].concat());
        self.server
            .request(Method::POST, url)
            .headers(&proof_header(proof))
            .body("application/x-www-form-urlencoded", body)
            .await
    }

    async fn redeem_at(
        &self,
        url: &str,
        grant: &Grant,
        resource: &str,
        proof: Option<&str>,
    ) -> TestResponse {
        let form = [
            ("grant_type", "authorization_code"),
            ("code", grant.code.as_str()),
            ("code_verifier", grant.verifier.as_str()),
            ("redirect_uri", CALLBACK),
            ("resource", resource),
        ];
        self.send(url, proof, &form).await
    }

    async fn redeem(&self, grant: &Grant, resource: &str, proof: Option<&str>) -> TestResponse {
        self.redeem_at(&ENDPOINT, grant, resource, proof).await
    }

    async fn refresh(&self, token: &str, proof: Option<&str>) -> TestResponse {
        let form = [("grant_type", "refresh_token"), ("refresh_token", token)];
        self.send(&ENDPOINT, proof, &form).await
    }

    /// Tokens bound to the key.
    async fn tokens(&self) -> Value {
        let grant = self.code(Some(&self.key), RESOURCE).await;
        let tokens = self.redeem(&grant, RESOURCE, Some(&self.proof())).await;
        self.bound(&tokens)
    }

    #[track_caller]
    fn bound(&self, response: &TestResponse) -> Value {
        let tokens = assert_ok(response);
        assert_eq!(tokens["token_type"], "DPoP");
        tokens
    }

    #[track_caller]
    fn assert_bound_jwt(&self, tokens: &Value) {
        let token = claims(text(tokens, "access_token"));
        assert_eq!(token["cnf"]["jkt"], thumbprint(&self.key));
    }
}

#[tokio::test]
async fn binds_access_tokens_to_the_key() {
    let it = setup().await;
    it.assert_bound_jwt(&it.tokens().await);
}

#[tokio::test]
async fn compares_the_url_of_plugin_endpoints() {
    let it = setup().await;
    let body = json!({
        "token_endpoint_auth_method": "client_secret_post",
        "grant_types": ["client_credentials"],
    });
    let client = it.server.admin_client(body).await;
    for path in ["/test/dpop-issue", "/test/acme/dpop-issue"] {
        let proof = it.key.proof("POST", &format!("{ISSUER}{path}"), None);
        let body = json!({
            "client_id": client["client_id"],
            "client_secret": client["client_secret"],
        });
        let request = it.server.post(path, body).header("dpop", &proof);
        it.bound(&request.await);
    }
}

#[tokio::test]
async fn keeps_the_trailing_slash_of_the_url() {
    let it = setup().await;
    let grant = it.code(Some(&it.key), RESOURCE).await;
    let url = format!("{}/", *ENDPOINT);
    let proof = it.key.proof("POST", &url, None);
    it.bound(&it.redeem_at(&url, &grant, RESOURCE, Some(&proof)).await);
}

#[tokio::test]
async fn compares_the_public_url() {
    let it = setup().await;
    let internal = "http://auth-service:3000/api/auth/oauth2/token";
    let grant = it.code(Some(&it.key), RESOURCE).await;
    let response = it
        .redeem_at(internal, &grant, RESOURCE, Some(&it.proof()))
        .await;
    it.bound(&response);
    let grant = it.code(Some(&it.key), RESOURCE).await;
    let proof = it.key.proof("POST", internal, None);
    let response = it.redeem_at(internal, &grant, RESOURCE, Some(&proof)).await;
    assert_error(&response, 400, "invalid_dpop_proof");
}

#[tokio::test]
async fn keeps_the_code_when_the_proof_is_missing_or_rejected() {
    let it = setup().await;
    let wrong = Key::new("ES256").proof("POST", &ENDPOINT, None);
    for (resource, key, proof) in [
        (REQUIRED, None, None),
        (RESOURCE, Some(&it.key), Some(wrong.as_str())),
    ] {
        let grant = it.code(key, resource).await;
        let refused = it.redeem(&grant, resource, proof).await;
        assert_error(&refused, 400, "invalid_dpop_proof");
        let tokens = it.bound(&it.redeem(&grant, resource, Some(&it.proof())).await);
        it.assert_bound_jwt(&tokens);
    }
}

#[tokio::test]
async fn issues_once_when_two_requests_share_a_proof() {
    let it = setup().await;
    let grant = it.code(Some(&it.key), RESOURCE).await;
    let proof = it.proof();
    let (first, second) = tokio::join!(
        it.redeem(&grant, RESOURCE, Some(&proof)),
        it.redeem(&grant, RESOURCE, Some(&proof)),
    );
    let (won, lost) = match first.is_ok() {
        true => (first, second),
        false => (second, first),
    };
    it.bound(&won);
    assert_error(&lost, 400, "invalid_grant");
}

#[tokio::test]
async fn keeps_the_binding_when_tokens_are_refreshed() {
    let it = setup().await;
    let tokens = it.tokens().await;
    let refresh = text(&tokens, "refresh_token");
    assert_error(&it.refresh(refresh, None).await, 400, "invalid_dpop_proof");
    let first = it.bound(&it.refresh(refresh, Some(&it.proof())).await);
    it.assert_bound_jwt(&first);

    // Repeating the rotation takes a proof too.
    assert_error(&it.refresh(refresh, None).await, 400, "invalid_dpop_proof");
    let repeated = it.refresh(refresh, Some(&it.proof())).await;
    assert_repeated(&first, it.bound(&repeated));
}

#[tokio::test]
async fn only_the_key_holder_can_revoke_the_family_by_reuse() {
    let it = setup().await;
    let other = Key::new("ES256").proof("POST", &ENDPOINT, None);
    let own = it.proof();
    for (proof, revokes) in [(None, false), (Some(&other), false), (Some(&own), true)] {
        let tokens = it.tokens().await;
        let rotated = text(&tokens, "refresh_token");
        let next = it.bound(&it.refresh(rotated, Some(&it.proof())).await);
        // The digest of a token is computed like an S256 challenge.
        let stored = generate_code_challenge(rotated);
        let past = json!({ "rotationReplayExpiresAt": DateTime::<Utc>::UNIX_EPOCH });
        it.server
            .update("oauthRefreshToken", &[("token", &stored)], past)
            .await;

        let reused = it.refresh(rotated, proof.map(String::as_str)).await;
        let current = text(&next, "refresh_token");
        let refreshed = it.refresh(current, Some(&it.proof())).await;
        if revokes {
            assert_error(&reused, 400, "invalid_grant");
            assert_error(&refreshed, 400, "invalid_grant");
        } else {
            assert_error(&reused, 400, "invalid_dpop_proof");
            let refreshed = it.bound(&refreshed);
            assert!(refreshed["refresh_token"].is_string());
            assert_ne!(refreshed["refresh_token"], current);
        }
    }
}

#[tokio::test]
async fn accepts_a_proof_once() {
    let it = setup().await;
    let proof = it.proof();
    let grant = it.code(Some(&it.key), RESOURCE).await;
    it.bound(&it.redeem(&grant, RESOURCE, Some(&proof)).await);
    let grant = it.code(Some(&it.key), RESOURCE).await;
    let replayed = it.redeem(&grant, RESOURCE, Some(&proof)).await;
    assert_error(&replayed, 400, "invalid_dpop_proof");
}

#[tokio::test]
async fn clients_can_require_proofs() {
    let mut it = setup().await;
    let body = json!({
        "redirect_uris": [CALLBACK],
        "application_type": "native",
        "grant_types": ["authorization_code"],
        "token_endpoint_auth_method": "client_secret_basic",
        "dpop_bound_access_tokens": true,
    });
    let registered = it
        .server
        .post("/oauth2/register", body)
        .headers(&it.server.headers());
    assert_eq!(
        assert_ok(&registered.await)["dpop_bound_access_tokens"],
        true
    );

    it.client = client(&it.server, json!({ "dpop_bound_access_tokens": true })).await;
    let grant = it.code(None, RESOURCE).await;
    let refused = it.redeem(&grant, RESOURCE, None).await;
    assert_error(&refused, 400, "invalid_dpop_proof");
}

#[tokio::test]
async fn remembers_proofs_in_secondary_storage() {
    let options = OAuthOptions {
        scopes: Some(strings(&["read"])),
        client_privileges: everyone(),
        ..options()
    };
    let server = Server::with(BetterAuthOptions {
        secondary_storage: Some(Arc::new(MemorySecondaryStorage::default())),
        session: SessionOptions {
            store_session_in_database: Some(true),
            ..Default::default()
        },
        plugins: plugins(options),
        ..Default::default()
    })
    .await;
    let body = json!({
        "token_endpoint_auth_method": "client_secret_post",
        "grant_types": ["client_credentials"],
        "client_credentials_scopes": ["read"],
    });
    let client = server.admin_client(body).await;
    let proof = Key::new("ES256").proof("POST", &ENDPOINT, None);
    let headers = proof_header(Some(&proof));
    let form = [
        ("grant_type", "client_credentials"),
        ("client_id", text(&client, "client_id")),
        ("client_secret", text(&client, "client_secret")),
        ("scope", "read"),
    ];
    let issued = server.form_with("/oauth2/token", &headers, &form).await;
    assert_eq!(assert_ok(&issued)["token_type"], "DPoP");
    let replayed = server.form_with("/oauth2/token", &headers, &form).await;
    assert_error(&replayed, 400, "invalid_dpop_proof");
}
