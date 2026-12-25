//! `backchannel-logout.test.ts`

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use ::http::{HeaderMap, StatusCode, header};
use axum::Router;
use axum::routing::any;
use better_auth::api::ApiInput;
use better_auth_adapters::secondary_storage::MemorySecondaryStorage;
use better_auth_core::api::{EndpointOptions, create_auth_endpoint};
use better_auth_core::context::{
    AuthEndpointContext, current_adapter, run_with_adapter, run_with_transaction,
};
use better_auth_core::db::adapter::{AdapterAction, CreateArgs};
use better_auth_core::error::{Error, Result};
use better_auth_core::record;
use better_auth_core::types::{
    AsyncCallback, BetterAuthOptions, DatabaseHooks, EndpointDef, HookDecision, HttpMethod,
    ModelHooks, OperationHooks, Plugin, SessionOptions,
};
use better_auth_oauth_provider::HttpFetch;
use better_auth_oauth_provider::types::{
    ClientMetadataResourceFetch, FetchFailure, OAuthOptions, ResourceFetchRequest,
};
use better_auth_oauth2::verify_jws_with_raw_jwks;
use chrono::{Duration, Utc};
use indexmap::IndexMap;
use serde_json::{Value, json};

use super::common::http::{MockFetch, serve, status};
use super::common::storage::Watch;
use super::common::*;

const SCOPE: &str = "openid email profile offline_access";
const LOGOUT_URI: &str = "https://rp.example.com/logout/backchannel";
const ACCESS: &str = "oauthAccessToken";
const REFRESH: &str = "oauthRefreshToken";

/// Ends sessions inside of a transaction.
struct TransactionalRevocation;

impl Plugin for TransactionalRevocation {
    fn id(&self) -> &str {
        "transactional-session-revocation-test"
    }

    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        let endpoint = create_auth_endpoint(
            "/test/transactional-session-revocation",
            EndpointOptions::new(HttpMethod::Post),
            |ctx| Box::pin(end_session(ctx)),
        );
        IndexMap::from([("testTransactionalSessionRevocation".to_owned(), endpoint)])
    }
}

async fn end_session(ctx: Arc<AuthEndpointContext>) -> Result<Value> {
    let watch = Watch::default();
    let is_watched = ctx.body["watch"] == true;
    let end = run_with_transaction(&ctx.context.adapter, || async {
        let sessions = ctx.context.internal_adapter.clone().unwrap();
        let token = text(&ctx.body, "sessionToken");
        if let Some(client_id) = ctx.body["clientId"].as_str() {
            let found = sessions.find_session(token).await?.unwrap();
            let adapter = current_adapter(&ctx.context.adapter);
            let mut args = CreateArgs::new(
                ACCESS,
                record! {
                    "id" => "transaction-only-access-token",
                    "token" => "transaction-only-access-token",
                    "clientId" => client_id,
                    "sessionId" => found.session.id,
                    "userId" => found.user.id,
                    "scopes" => strings(&["openid"]),
                    "expiresAt" => Utc::now() + Duration::minutes(1),
                    "createdAt" => Utc::now(),
                },
            );
            args.force_allow_id = true;
            adapter.create(args).await?;
        }
        sessions.delete_session(token).await?;
        match ctx.body["rollback"] == true {
            true => Err(Error::msg("rollback session revocation")),
            false => Ok(()),
        }
    });
    let ended = match is_watched {
        true => run_with_adapter(&watch.watched(ctx.context.adapter.clone()), end).await,
        false => end.await,
    };
    let updated = [ACCESS, REFRESH, "session"].map(|it| watch.count(AdapterAction::UpdateMany, it));
    Ok(json!({ "committed": ended.is_ok(), "updated": updated }))
}

struct Setup {
    server: Server,
    /// Receives the logout tokens.
    fetch: MockFetch,
    /// Makes a hook cancel the next deletion of a session.
    veto: Arc<AtomicBool>,
}

async fn setup() -> Setup {
    let fetch = MockFetch::new(|_| Ok(status(200)));
    let (server, veto) = server_with(fetch.shared()).await;
    Setup {
        server,
        fetch,
        veto,
    }
}

type Fetch = Option<Arc<dyn better_auth_oauth_provider::types::ClientMetadataResourceFetch>>;

async fn server_with(fetch: Fetch) -> (Server, Arc<AtomicBool>) {
    let veto = Arc::new(AtomicBool::new(false));
    let is_vetoed = veto.clone();
    let before = AsyncCallback::from_async(move |_| {
        let decision = match is_vetoed.swap(false, Ordering::SeqCst) {
            true => HookDecision::Cancel,
            false => HookDecision::Continue,
        };
        async move { Ok(decision) }
    });
    let mut plugins = plugins(OAuthOptions {
        pairwise_secret: Some("test-backchannel-pairwise-secret-32-chars".into()),
        fetch,
        ..options()
    });
    plugins.push(Arc::new(TransactionalRevocation));
    let server = Server::with(BetterAuthOptions {
        plugins,
        database_hooks: DatabaseHooks {
            session: ModelHooks {
                delete: OperationHooks {
                    before: Some(before),
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    })
    .await;
    (server, veto)
}

async fn client(server: &Server, extra: Value) -> Value {
    let mut body = json!({
        "redirect_uris": [CALLBACK],
        "application_type": "native",
        "token_endpoint_auth_method": "client_secret_post",
        "skip_consent": true,
        "enable_end_session": true,
        "backchannel_logout_uri": LOGOUT_URI,
    });
    let fields = body.as_object_mut().unwrap();
    fields.extend(extra.as_object().unwrap().clone());
    fields.retain(|_, value| !value.is_null());
    server.admin_client(body).await
}

async fn sign_out(server: &Server) {
    let response = server.post("/sign-out", json!({}));
    let response = response.headers(&server.headers()).await;
    assert_eq!(assert_ok(&response)["success"], true);
}

/// Ends the session of the user inside of a transaction.
async fn end_in_transaction(server: &Server, mut body: Value) -> Value {
    body["sessionToken"] = server.user.token().into();
    let input = ApiInput::new().body(body);
    let ended = server
        .api("testTransactionalSessionRevocation", input)
        .await;
    ended.unwrap()
}

async fn tokens_of(server: &Server, model: &str, client: &Value) -> Vec<Value> {
    let mut tokens = server.records(model).await;
    tokens.retain(|token| token["clientId"] == client["client_id"]);
    tokens
}

fn is_offline(token: &Value) -> bool {
    let scopes = token["scopes"].as_array().unwrap();
    scopes.iter().any(|scope| scope == "offline_access")
}

fn all_revoked(tokens: &[Value]) -> bool {
    tokens.iter().all(|token| !token["revoked"].is_null())
}

fn none_revoked(tokens: &[Value]) -> bool {
    tokens.iter().all(|token| token["revoked"].is_null())
}

#[tokio::test]
async fn sends_a_conformant_logout_token_at_sign_out() {
    let Setup { server, fetch, .. } = setup().await;
    let client = client(&server, json!({})).await;
    let tokens = server.tokens(&client, SCOPE, &[]).await;
    sign_out(&server).await;
    let requests = fetch.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url.as_str(), LOGOUT_URI);
    let media_type = &requests[0].headers[header::CONTENT_TYPE];
    assert_eq!(media_type, "application/x-www-form-urlencoded");
    let body = requests[0].body.clone().unwrap();
    let token = body.strip_prefix("logout_token=").unwrap();

    let keys = server.api("getJwks", ApiInput::new()).await.unwrap();
    let keys = serde_json::from_value(keys).unwrap();
    let verified = verify_jws_with_raw_jwks(token, &keys, &Default::default());
    let header = verified.expect("the signature is valid").protected_header;
    assert_eq!(header.typ.as_deref(), Some("logout+jwt"));
    let payload = claims(token);
    assert_eq!(payload["iss"], ISSUER);
    assert_eq!(payload["aud"], client["client_id"]);
    let lifetime = payload["exp"].as_i64().unwrap() - payload["iat"].as_i64().unwrap();
    assert!((1..=120).contains(&lifetime));
    assert!(payload["jti"].is_string());
    assert_eq!(payload["sub"], server.user_id());
    assert_eq!(payload.get("nonce"), None);
    let events = json!({ "http://schemas.openid.net/event/backchannel-logout": {} });
    assert_eq!(payload["events"], events);
    let id_token = claims(text(&tokens, "id_token"));
    assert!(payload["sid"].is_string());
    assert_eq!(payload["sid"], id_token["sid"]);
}

#[tokio::test]
async fn waits_until_a_transaction_commits() {
    let Setup { server, fetch, .. } = setup().await;
    let client = client(&server, json!({})).await;
    server.tokens(&client, SCOPE, &[]).await;
    let ended = end_in_transaction(&server, json!({ "rollback": true })).await;
    assert_eq!(ended["committed"], false);
    assert_eq!(fetch.count(), 0);
    assert!(server.has_session().await);
    for model in [ACCESS, REFRESH] {
        let tokens = tokens_of(&server, model, &client).await;
        assert!(!tokens.is_empty() && none_revoked(&tokens), "{model}");
    }

    let body = json!({ "clientId": client["client_id"] });
    let ended = end_in_transaction(&server, body).await;
    assert_eq!(ended["committed"], true);
    assert_eq!(fetch.count(), 1);
    assert!(!server.has_session().await);
    // This includes the token that was created inside of the transaction.
    let access = tokens_of(&server, ACCESS, &client).await;
    assert!(
        access
            .iter()
            .any(|it| it["id"] == "transaction-only-access-token")
    );
    assert!(all_revoked(&access));
    assert!(none_revoked(&tokens_of(&server, REFRESH, &client).await));
}

#[tokio::test]
async fn revokes_through_the_active_adapter() {
    let Setup { server, .. } = setup().await;
    let client = client(&server, json!({})).await;
    server.tokens(&client, "openid email profile", &[]).await;
    let ended = end_in_transaction(&server, json!({ "watch": true })).await;
    assert_eq!(ended, json!({ "committed": true, "updated": [1, 0, 0] }));
}

#[tokio::test]
async fn does_nothing_when_a_hook_keeps_the_session() {
    let Setup {
        server,
        fetch,
        veto,
    } = setup().await;
    let client = client(&server, json!({})).await;
    server.tokens(&client, SCOPE, &[]).await;
    veto.store(true, Ordering::SeqCst);
    let ended = end_in_transaction(&server, json!({})).await;
    assert_eq!(ended["committed"], true);
    assert!(server.has_session().await);
    assert_eq!(fetch.count(), 0);
    for model in [ACCESS, REFRESH] {
        assert!(none_revoked(&tokens_of(&server, model, &client).await));
    }
}

#[tokio::test]
async fn tells_clients_when_another_client_ends_the_session() {
    let Setup { server, fetch, .. } = setup().await;
    let client = client(&server, json!({})).await;
    let tokens = server.tokens(&client, SCOPE, &[]).await;
    let request = server.get("/oauth2/end-session");
    let hint = text(&tokens, "id_token");
    assert!(request.query("id_token_hint", hint).await.is_ok());
    assert_eq!(fetch.count(), 1);
}

#[tokio::test]
async fn revokes_all_tokens_but_offline_refresh_tokens() {
    let Setup { server, .. } = setup().await;
    let client = client(&server, json!({})).await;
    let tokens = server.tokens(&client, SCOPE, &[]).await;
    let form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", text(&tokens, "refresh_token")),
        ("scope", "openid email profile"),
    ];
    assert_ok(&server.token_as(&client, &form).await);
    server.tokens(&client, SCOPE, &[]).await;
    let live_offline = |tokens: &[Value]| -> Vec<Value> {
        let live = tokens
            .iter()
            .filter(|it| is_offline(it) && it["revoked"].is_null());
        live.map(|it| it["id"].clone()).collect()
    };
    let before = tokens_of(&server, REFRESH, &client).await;
    assert!(before.iter().any(|token| !is_offline(token)));
    assert!(!live_offline(&before).is_empty());

    sign_out(&server).await;
    assert!(all_revoked(&tokens_of(&server, ACCESS, &client).await));
    let mut after = tokens_of(&server, REFRESH, &client).await;
    assert_eq!(live_offline(&after), live_offline(&before));
    after.retain(|token| !is_offline(token));
    assert!(!after.is_empty() && all_revoked(&after));
}

#[tokio::test]
async fn revokes_access_tokens_issued_without_a_refresh_token() {
    let Setup { server, fetch, .. } = setup().await;
    let client = client(&server, json!({})).await;
    server.tokens(&client, "openid email profile", &[]).await;
    assert!(tokens_of(&server, REFRESH, &client).await.is_empty());
    let access = tokens_of(&server, ACCESS, &client).await;
    assert!(!access.is_empty() && none_revoked(&access));
    sign_out(&server).await;
    assert_eq!(fetch.count(), 1);
    assert!(all_revoked(&tokens_of(&server, ACCESS, &client).await));
}

#[tokio::test]
async fn sends_nothing_to_clients_without_a_logout_uri() {
    let Setup { server, fetch, .. } = setup().await;
    let client = client(&server, json!({ "backchannel_logout_uri": null })).await;
    server.tokens(&client, SCOPE, &[]).await;
    sign_out(&server).await;
    assert_eq!(fetch.count(), 0);
}

#[tokio::test]
async fn signs_out_even_when_a_client_fails() {
    let Setup { server, fetch, .. } = setup().await;
    fetch.set(|_| Ok(status(500)));
    let client = client(&server, json!({})).await;
    server.tokens(&client, SCOPE, &[]).await;
    sign_out(&server).await;
    assert_eq!(fetch.count(), 1);
    assert!(!server.has_session().await);
}

#[tokio::test]
async fn does_not_follow_redirects() {
    let received = Arc::new(Mutex::new(Vec::new()));
    let log = received.clone();
    let router = Router::new().fallback(any(move |uri: ::http::Uri, body: String| {
        log.lock().unwrap().push((uri.path().to_owned(), body));
        let mut headers = HeaderMap::new();
        headers.insert(header::LOCATION, "/followed".parse().unwrap());
        async move { (StatusCode::TEMPORARY_REDIRECT, headers) }
    }));
    let origin = serve(router).await;
    let fetch = Arc::new(HttpFetch::with_insecure_loopback_for_tests());
    let (server, _) = server_with(Some(fetch)).await;
    let client = client(&server, json!({})).await;
    // Registration only accepts HTTPS.
    let uri = json!({ "backchannelLogoutUri": format!("{origin}/logout") });
    let id = text(&client, "client_id");
    server.update("oauthClient", &[("clientId", id)], uri).await;
    server.tokens(&client, SCOPE, &[]).await;
    sign_out(&server).await;
    let received = received.lock().unwrap().clone();
    let [(path, body)] = received.as_slice() else {
        panic!("one request is expected: {received:?}");
    };
    assert_eq!(path, "/logout");
    assert!(body.starts_with("logout_token="), "{body}");
}

/// Replaces the logout URI in the database, where nothing checks it.
async fn store_logout_uri(server: &Server, client: &Value, uri: &str) {
    let update = json!({ "backchannelLogoutUri": uri });
    let id = text(client, "client_id");
    server
        .update("oauthClient", &[("clientId", id)], update)
        .await;
}

#[tokio::test]
async fn sends_no_logout_token_to_an_unsafe_stored_uri() {
    let Setup { server, fetch, .. } = setup().await;
    let healthy = client(&server, json!({})).await;
    server.tokens(&healthy, SCOPE, &[]).await;
    let mut unsafe_clients = Vec::new();
    for uri in [
        "http://rp.example.com/logout",
        "http://127.0.0.1:9/logout",
        "https://127.0.0.1/logout",
        "https://[::1]/logout",
        "https://localhost/logout",
        "https://10.0.0.8/logout",
        "https://192.168.1.1/logout",
        "https://169.254.169.254/latest/meta-data",
        "https://user:pass@rp.example.com/logout",
        "https://user@rp.example.com/logout",
        "https://rp.example.com/logout#fragment",
        "not a url",
    ] {
        let client = client(&server, json!({})).await;
        store_logout_uri(&server, &client, uri).await;
        server.tokens(&client, SCOPE, &[]).await;
        unsafe_clients.push(client);
    }
    sign_out(&server).await;
    assert_eq!(fetch.urls(), [LOGOUT_URI]);
    for client in &unsafe_clients {
        let tokens = tokens_of(&server, ACCESS, client).await;
        assert!(!tokens.is_empty() && all_revoked(&tokens));
    }
}

#[tokio::test]
async fn the_default_transport_only_reaches_public_servers() {
    let requests = Arc::new(Mutex::new(0));
    let count = requests.clone();
    let router = Router::new().fallback(any(move || {
        *count.lock().unwrap() += 1;
        async { StatusCode::OK }
    }));
    let origin = serve(router).await;
    let port = origin.rsplit(':').next().unwrap().to_owned();
    let (server, _) = server_with(None).await;
    let client = client(&server, json!({})).await;
    store_logout_uri(&server, &client, &format!("{origin}/logout")).await;
    server.tokens(&client, SCOPE, &[]).await;
    sign_out(&server).await;

    let send = async |fetch: HttpFetch, url: String| {
        let request = ResourceFetchRequest {
            url: url::Url::parse(&url).unwrap(),
            method: ::http::Method::POST,
            headers: HeaderMap::new(),
            body: Some("logout_token=token".into()),
            max_bytes: 0,
        };
        fetch.fetch(request).await
    };
    for url in [
        origin.clone(),
        format!("https://127.0.0.1:{port}"),
        format!("https://localhost:{port}"),
        format!("https://user:pass@example.com:{port}"),
    ] {
        let refused = send(HttpFetch::default(), url.clone()).await;
        assert!(matches!(refused, Err(FetchFailure::Refused(_))), "{url}");
    }
    assert_eq!(*requests.lock().unwrap(), 0);
    let fetch = HttpFetch::with_insecure_loopback_for_tests();
    assert_eq!(send(fetch, origin).await.unwrap().status, 200);
    assert_eq!(*requests.lock().unwrap(), 1);
}

#[tokio::test]
async fn isolates_a_malformed_client() {
    let Setup { server, fetch, .. } = setup().await;
    let healthy = client(&server, json!({})).await;
    let malformed = client(&server, json!({ "subject_type": "pairwise" })).await;
    for client in [&healthy, &malformed] {
        server.tokens(client, SCOPE, &[]).await;
    }
    let id = text(&malformed, "client_id");
    let update = json!({ "redirectUris": [] });
    server
        .update("oauthClient", &[("clientId", id)], update)
        .await;
    sign_out(&server).await;
    assert_eq!(fetch.count(), 1);
    for client in [&healthy, &malformed] {
        let tokens = tokens_of(&server, ACCESS, client).await;
        assert!(!tokens.is_empty() && all_revoked(&tokens));
    }
}

#[tokio::test]
async fn revokes_tokens_without_the_jwt_plugin_and_with_kept_sessions() {
    let without_jwt = || {
        vec![provider(OAuthOptions {
            disable_jwt_plugin: true,
            ..options()
        }) as Arc<dyn Plugin>]
    };
    let preserving = BetterAuthOptions {
        secondary_storage: Some(Arc::new(MemorySecondaryStorage::default())),
        session: SessionOptions {
            store_session_in_database: Some(true),
            preserve_session_in_database: Some(true),
            ..Default::default()
        },
        plugins: without_jwt(),
        ..Default::default()
    };
    let usual = BetterAuthOptions {
        plugins: without_jwt(),
        ..Default::default()
    };
    for options in [usual, preserving] {
        let server = Server::with(options).await;
        let client = client(&server, json!({ "backchannel_logout_uri": null })).await;
        server.tokens(&client, "openid profile", &[]).await;
        let before = tokens_of(&server, ACCESS, &client).await;
        assert!(!before.is_empty() && none_revoked(&before));
        sign_out(&server).await;
        assert!(all_revoked(&tokens_of(&server, ACCESS, &client).await));
    }
}
