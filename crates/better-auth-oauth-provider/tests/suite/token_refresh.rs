//! `token.test.ts`: refresh tokens

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use better_auth::test_utils::{SignedIn, TestResponse};
use better_auth_adapters::memory::MemoryDb;
use better_auth_core::db::adapter::{AdapterAction, DbAdapter};
use better_auth_core::error::Error;
use better_auth_core::types::{
    AdvancedOptions, AsyncCallback, BetterAuthOptions, Callback, DatabaseOption, GenerateId,
};
use better_auth_oauth_provider::types::{OAuthOptions, TokenResponseFieldsInput};
use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};

use crate::common::storage::Watch;
use crate::common::{
    Grant, Logs, ORIGIN, Params, Server, assert_error, assert_ok, basic_headers, claims, object,
    options, pkce, plugins, plugins_for, text,
};
use crate::token::client;

const RESOURCE: &str = "https://myapi.example.com";
const OTHER: &str = "https://other-reuse-api.example.com";
const SCOPE: &str = "openid profile offline_access";
const REFRESH: &str = "oauthRefreshToken";
const ACCESS: &str = "oauthAccessToken";

fn with_resource() -> OAuthOptions {
    OAuthOptions {
        resources: vec![RESOURCE.into(), OTHER.into()],
        enforce_per_client_resources: Some(false),
        ..options()
    }
}

async fn setup() -> (Server, Value) {
    let server = Server::with_plugins(plugins_for(with_resource(), ORIGIN)).await;
    let client = client(&server).await;
    (server, client)
}

async fn watched() -> (Server, Watch, Value) {
    let (server, watch) = Server::watched(with_resource()).await;
    let client = client(&server).await;
    (server, watch, client)
}

fn refresh_token(tokens: &Value) -> &str {
    let token = text(tokens, "refresh_token");
    assert!(!token.is_empty(), "{tokens}");
    token
}

#[tokio::test]
async fn requires_a_client_and_a_token() {
    let (server, client) = setup().await;
    let form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", "not-used"),
    ];
    assert_error(&server.token(&form).await, 400, "invalid_request");
    let form = [("grant_type", "refresh_token")];
    assert_error(
        &server.token_as(&client, &form).await,
        400,
        "invalid_request",
    );
}

#[tokio::test]
async fn finds_the_client_before_the_token() {
    let (server, _) = setup().await;
    let form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", "not-a-real-refresh-token"),
        ("client_id", "unknown-client"),
    ];
    let description = assert_error(&server.token(&form).await, 400, "invalid_client");
    assert_eq!(description, "client not found");

    let unknown = json!({ "client_id": "unknown-client", "client_secret": "secret" });
    let headers = basic_headers(&unknown);
    let response = server
        .form_with("/oauth2/token", &headers, &form[..2])
        .await;
    assert_error(&response, 401, "invalid_client");
    assert_eq!(
        response.header("www-authenticate"),
        Some("Basic realm=\"oauth\"")
    );
}

#[tokio::test]
async fn refreshes_tokens_with_the_same_or_fewer_scopes() {
    let (server, client) = setup().await;
    for scope in [SCOPE, "openid offline_access", "openid"] {
        for resource in [None, Some(RESOURCE)] {
            let tokens = server.tokens(&client, SCOPE, &[]).await;
            let mut extra = vec![("scope", scope)];
            extra.extend(resource.map(|resource| ("resource", resource)));
            let response = server
                .refresh(&client, refresh_token(&tokens), &extra)
                .await;
            let next = assert_ok(&response);
            assert!(next["id_token"].is_string());
            assert_eq!(next["scope"], scope);
            assert_ne!(refresh_token(&next), refresh_token(&tokens));
            let token = text(&next, "access_token");
            if resource.is_none() {
                assert!(!token.is_empty() && !token.contains('.'));
                continue;
            }
            let token = server.verified(token).await;
            assert_eq!(token["iss"], ORIGIN);
            assert!(token["aud"].as_array().unwrap().contains(&json!(RESOURCE)));
            assert_eq!(token["azp"], client["client_id"]);
            assert_eq!(token["sub"], server.user_id());
            assert!(token["iat"].is_i64());
            assert_eq!(token["exp"], next["expires_at"]);
            assert_eq!(token["scope"], scope);
        }
    }
    let tokens = server.tokens(&client, SCOPE, &[]).await;
    let more = [("scope", "openid email offline_access")];
    let refused = server.refresh(&client, refresh_token(&tokens), &more).await;
    assert_error(&refused, 400, "invalid_scope");
}

#[tokio::test]
async fn refuses_the_token_of_another_client() {
    let (server, client) = setup().await;
    let tokens = server.tokens(&client, SCOPE, &[]).await;
    let other = crate::token::client(&server).await;
    let refused = server
        .refresh(&other, refresh_token(&tokens), &[("scope", SCOPE)])
        .await;
    assert_eq!(
        assert_error(&refused, 400, "invalid_grant"),
        "invalid refresh token"
    );
}

/// OIDC Core 1.0 section 12.2.
#[tokio::test]
async fn keeps_the_auth_time() {
    let (server, client) = setup().await;
    let tokens = server.tokens(&client, SCOPE, &[]).await;
    let original = claims(text(&tokens, "id_token"));
    assert!(original["auth_time"].is_i64());
    let response = server
        .refresh(&client, refresh_token(&tokens), &[("scope", SCOPE)])
        .await;
    let refreshed = claims(text(&assert_ok(&response), "id_token"));
    assert_eq!(refreshed["auth_time"], original["auth_time"]);
}

#[tokio::test]
async fn revokes_the_family_of_a_reused_token() {
    let (server, client) = setup().await;
    let tokens = server.tokens(&client, SCOPE, &[]).await;
    let next = assert_ok(&server.refresh(&client, refresh_token(&tokens), &[]).await);
    assert_eq!(next["scope"], SCOPE);
    for token in [&tokens, &next] {
        let refused = server.refresh(&client, refresh_token(token), &[]).await;
        assert_error(&refused, 400, "invalid_grant");
    }
}

async fn revoke(server: &Server, client: &Value, token: &str) -> TestResponse {
    let form = [("token", token), ("token_type_hint", "refresh_token")];
    server.form_as(client, "/oauth2/revoke", &form).await
}

#[tokio::test]
async fn refuses_a_revoked_token() {
    let (server, client) = setup().await;
    let tokens = server.tokens(&client, SCOPE, &[]).await;
    assert_ok(&revoke(&server, &client, refresh_token(&tokens)).await);
    let records = server.records(REFRESH).await;
    assert!(records.iter().any(|token| token["revoked"].is_string()));
    let refused = server.refresh(&client, refresh_token(&tokens), &[]).await;
    assert_error(&refused, 400, "invalid_grant");
}

#[tokio::test]
async fn rotates_a_token_once_when_two_requests_race() {
    let (server, watch, client) = watched().await;
    let tokens = server.tokens(&client, SCOPE, &[]).await;
    let parent = refresh_token(&tokens);
    let mut update = watch.hold(AdapterAction::IncrementOne, REFRESH);
    let (lost, rotated) = tokio::join!(server.refresh(&client, parent, &[]), async {
        update.reached().await;
        let rotated = server.refresh(&client, parent, &[]).await;
        update.release();
        rotated
    });
    assert_error(&lost, 400, "invalid_grant");
    // Losing the race is not a reuse, so the winner keeps its tokens.
    let rotated = assert_ok(&rotated);
    let next = server.refresh(&client, refresh_token(&rotated), &[]).await;
    refresh_token(&assert_ok(&next));
    assert_error(
        &server.refresh(&client, parent, &[]).await,
        400,
        "invalid_grant",
    );
}

#[tokio::test]
async fn fails_a_rotation_whose_family_is_revoked_by_reuse() {
    let (server, watch, client) = watched().await;
    let tokens = server.tokens(&client, SCOPE, &[]).await;
    let parent = refresh_token(&tokens);
    let mut insert = watch.hold(AdapterAction::Create, ACCESS);
    let (rotated, reused) = tokio::join!(server.refresh(&client, parent, &[]), async {
        insert.reached().await;
        let reused = server.refresh(&client, parent, &[]).await;
        insert.release();
        reused
    });
    assert_error(&reused, 400, "invalid_grant");
    assert_error(&rotated, 400, "invalid_grant");
}

#[tokio::test]
async fn fails_a_revocation_that_loses_to_a_rotation() {
    let (server, watch, client) = watched().await;
    let tokens = server.tokens(&client, SCOPE, &[]).await;
    let parent = refresh_token(&tokens);
    let mut update = watch.hold(AdapterAction::IncrementOne, REFRESH);
    let (revoked, rotated) = tokio::join!(revoke(&server, &client, parent), async {
        update.reached().await;
        let rotated = server.refresh(&client, parent, &[]).await;
        update.release();
        rotated
    });
    let rotated = assert_ok(&rotated);
    assert_error(&revoked, 400, "invalid_request");
    for token in [refresh_token(&rotated), parent] {
        assert_error(
            &server.refresh(&client, token, &[]).await,
            400,
            "invalid_grant",
        );
    }
}

#[tokio::test]
async fn fails_a_rotation_that_loses_to_a_revocation() {
    let (server, watch, client) = watched().await;
    let tokens = server.tokens(&client, SCOPE, &[]).await;
    let parent = refresh_token(&tokens);
    let mut update = watch.hold(AdapterAction::IncrementOne, REFRESH);
    let (rotated, revoked) = tokio::join!(server.refresh(&client, parent, &[]), async {
        update.reached().await;
        let revoked = revoke(&server, &client, parent).await;
        update.release();
        revoked
    });
    assert_ok(&revoked);
    assert_error(&rotated, 400, "invalid_grant");
    assert_error(
        &server.refresh(&client, parent, &[]).await,
        400,
        "invalid_grant",
    );
}

/// A session with the tokens it authorized.
struct Issued {
    user: SignedIn,
    session: String,
    refresh: String,
}

async fn issue(server: &Server, client: &Value) -> Issued {
    let user = server.sign_in().await;
    let (verifier, challenge) = pkce();
    let params = Params::new(client, SCOPE, "123").set("code_challenge", &challenge);
    let location = server.authorize_with(&user.headers, &params).await;
    let grant = Grant {
        code: location.code(),
        verifier,
    };
    let tokens = assert_ok(&server.redeem(client, &grant, &[]).await);
    let session = server.record("session", &[("token", user.token())]).await;
    Issued {
        session: text(&session.unwrap(), "id").to_owned(),
        refresh: refresh_token(&tokens).to_owned(),
        user,
    }
}

async fn expire(server: &Server, session: &str) {
    let past = json!({ "expiresAt": Utc::now() - Duration::minutes(1) });
    server.update("session", &[("id", session)], past).await;
}

async fn delete(server: &Server, session: &str) {
    let args = better_auth_core::db::adapter::WhereArgs {
        model: "session".into(),
        where_clause: crate::common::conditions(&[("id", session)]),
    };
    server.db().await.delete(args).await.unwrap();
}

/// Refreshes for the resource, which gives a JWT.
async fn refreshed(server: &Server, client: &Value, token: &str) -> TestResponse {
    server
        .refresh(client, token, &[("resource", RESOURCE)])
        .await
}

#[tokio::test]
async fn names_the_session_only_while_it_is_live() {
    let (server, client) = setup().await;
    for end in ["live", "expired", "deleted", "unlinked"] {
        let Issued {
            session, refresh, ..
        } = issue(&server, &client).await;
        match end {
            "expired" => expire(&server, &session).await,
            "deleted" => delete(&server, &session).await,
            "unlinked" => {
                let unlinked = json!({ "sessionId": null });
                server
                    .update(REFRESH, &[("sessionId", &session)], unlinked)
                    .await;
                delete(&server, &session).await;
            }
            _ => {}
        }
        let tokens = assert_ok(&refreshed(&server, &client, &refresh).await);
        let token = text(&tokens, "access_token");
        let expected = (end == "live").then(|| json!(session));
        assert_eq!(claims(token).get("sid"), expected.as_ref(), "{end}");
        let introspected = assert_ok(&server.introspect(&client, token).await);
        assert_eq!(introspected["active"], true, "{end}");
        assert_eq!(introspected.get("sid"), expected.as_ref(), "{end}");
        let userinfo = assert_ok(&server.userinfo(token).await);
        assert_eq!(userinfo["sub"], server.user_id());
    }
}

/// Gives up the `offline_access` scope.
async fn narrow(server: &Server, client: &Value, token: &str) -> String {
    let scope = [("scope", "openid profile"), ("resource", RESOURCE)];
    let tokens = assert_ok(&server.refresh(client, token, &scope).await);
    refresh_token(&tokens).to_owned()
}

#[tokio::test]
async fn ends_tokens_without_offline_access_with_their_session() {
    let (server, client) = setup().await;
    for unlink in [false, true] {
        let Issued {
            session, refresh, ..
        } = issue(&server, &client).await;
        let narrowed = narrow(&server, &client, &refresh).await;
        if unlink {
            let unlinked = json!({ "sessionId": null });
            server
                .update(REFRESH, &[("sessionId", &session)], unlinked)
                .await;
            delete(&server, &session).await;
        } else {
            expire(&server, &session).await;
        }
        let refused = server.refresh(&client, &narrowed, &[]).await;
        assert_error(&refused, 400, "invalid_grant");
        let form = [
            ("token", narrowed.as_str()),
            ("token_type_hint", "refresh_token"),
        ];
        let introspected = server.form_as(&client, "/oauth2/introspect", &form).await;
        assert_eq!(assert_ok(&introspected), json!({ "active": false }));
    }
}

async fn sign_out(server: &Server, user: &SignedIn) {
    let response = server
        .post("/sign-out", json!({}))
        .headers(&user.headers)
        .await;
    assert_ok(&response);
}

#[tokio::test]
async fn refuses_a_refresh_that_overlaps_a_sign_out() {
    let (server, watch, client) = watched().await;
    let issued = issue(&server, &client).await;
    let narrowed = narrow(&server, &client, &issued.refresh).await;
    let mut lookup = watch.hold(AdapterAction::FindOne, "session");
    let (refused, ()) = tokio::join!(refreshed(&server, &client, &narrowed), async {
        lookup.reached().await;
        sign_out(&server, &issued.user).await;
        lookup.release();
    });
    assert_error(&refused, 400, "invalid_grant");
}

#[tokio::test]
async fn keeps_offline_grants_when_a_session_bound_token_is_refused() {
    let (server, client) = setup().await;
    for revoked in [false, true] {
        let offline = issue(&server, &client).await;
        let ended = issue(&server, &client).await;
        let narrowed = narrow(&server, &client, &ended.refresh).await;
        if revoked {
            let revoked = json!({ "revoked": Utc::now() });
            server
                .update(REFRESH, &[("sessionId", &ended.session)], revoked)
                .await;
            expire(&server, &ended.session).await;
        } else {
            sign_out(&server, &ended.user).await;
        }
        let refused = refreshed(&server, &client, &narrowed).await;
        assert_eq!(
            assert_error(&refused, 400, "invalid_grant"),
            "invalid refresh token"
        );
        assert_ok(&refreshed(&server, &client, &offline.refresh).await);
    }
}

#[tokio::test]
async fn keeps_offline_access_after_the_session_ended() {
    let (server, client) = setup().await;
    let Issued {
        session, refresh, ..
    } = issue(&server, &client).await;
    expire(&server, &session).await;
    let narrower = [("scope", "openid profile"), ("resource", RESOURCE)];
    let refused = server.refresh(&client, &refresh, &narrower).await;
    assert_error(&refused, 400, "invalid_grant");
    let tokens = assert_ok(&refreshed(&server, &client, &refresh).await);
    assert!(text(&tokens, "scope").contains("offline_access"));

    // The policy of a resource can drop the scope too.
    let Issued {
        session, refresh, ..
    } = issue(&server, &client).await;
    expire(&server, &session).await;
    let resource = [("identifier", RESOURCE)];
    let allowed = json!({ "allowedScopes": ["openid", "profile"] });
    server.update("oauthResource", &resource, allowed).await;
    let refused = refreshed(&server, &client, &refresh).await;
    assert_error(&refused, 400, "invalid_grant");
    server
        .update("oauthResource", &resource, json!({ "allowedScopes": null }))
        .await;
    let tokens = assert_ok(&refreshed(&server, &client, &refresh).await);
    assert!(text(&tokens, "scope").contains("offline_access"));
}

/// Options that repeat a rotation for a while, and count the responses made.
fn repeating() -> (OAuthOptions, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let fields = move |input: TokenResponseFieldsInput| {
        let fields = match input.grant_type.as_str() {
            "refresh_token" => {
                let call = counter.fetch_add(1, Ordering::SeqCst) + 1;
                json!({ "refresh_call": call.to_string() })
            }
            _ => json!({}),
        };
        async { Ok(object(fields)) }
    };
    let options = OAuthOptions {
        refresh_token_reuse_interval: Some(30),
        custom_token_response_fields: Some(AsyncCallback::from_async(fields)),
        ..with_resource()
    };
    (options, calls)
}

/// Checks that a response repeats another one.
#[track_caller]
pub fn assert_repeated(first: &Value, mut repeated: Value) {
    let left = |tokens: &Value| tokens["expires_in"].as_i64().unwrap();
    assert!(left(&repeated) <= left(first));
    repeated["expires_in"] = first["expires_in"].clone();
    assert_eq!(&repeated, first);
}

#[tokio::test]
async fn repeats_a_rotation_within_the_reuse_interval() {
    let (options, calls) = repeating();
    let server = Server::with_plugins(plugins_for(options, ORIGIN)).await;
    let client = client(&server).await;
    let tokens = server.tokens(&client, SCOPE, &[]).await;
    let first = assert_ok(&server.refresh(&client, refresh_token(&tokens), &[]).await);
    assert_eq!(first["refresh_call"], "1");
    let repeated = server.refresh(&client, refresh_token(&tokens), &[]).await;
    assert_repeated(&first, assert_ok(&repeated));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let next = assert_ok(&server.refresh(&client, refresh_token(&first), &[]).await);
    assert_ne!(refresh_token(&next), refresh_token(&first));

    // The order of scopes and resources does not matter.
    calls.store(0, Ordering::SeqCst);
    let tokens = server.tokens(&client, SCOPE, &[]).await;
    let request = [
        ("scope", "profile openid offline_access"),
        ("resource", RESOURCE),
        ("resource", OTHER),
    ];
    let first = server
        .refresh(&client, refresh_token(&tokens), &request)
        .await;
    let first = assert_ok(&first);
    let request = [
        ("scope", "offline_access profile openid"),
        ("resource", OTHER),
        ("resource", RESOURCE),
    ];
    let repeated = server
        .refresh(&client, refresh_token(&tokens), &request)
        .await;
    assert_repeated(&first, assert_ok(&repeated));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Another resource does.
    let tokens = server.tokens(&client, SCOPE, &[]).await;
    let first = refreshed(&server, &client, refresh_token(&tokens)).await;
    let first = assert_ok(&first);
    let other = [("resource", OTHER)];
    let refused = server
        .refresh(&client, refresh_token(&tokens), &other)
        .await;
    assert_error(&refused, 400, "invalid_grant");
    assert_ok(&server.refresh(&client, refresh_token(&first), &[]).await);
}

#[tokio::test]
async fn returns_the_tokens_when_the_rotation_cannot_be_stored() {
    let (provider, _) = repeating();
    let logs = Logs::default();
    let watch = Watch::default();
    let mut config = BetterAuthOptions {
        plugins: plugins(provider),
        logger: logs.logger(),
        ..Default::default()
    };
    config.database = Some(watch.sqlite(&config).await);
    let server = Server::with(config).await;
    let client = client(&server).await;
    let tokens = server.tokens(&client, SCOPE, &[]).await;
    watch.fail(|action, model| action == AdapterAction::Update && model == REFRESH);
    let first = assert_ok(&server.refresh(&client, refresh_token(&tokens), &[]).await);
    assert_eq!(first["refresh_call"], "1");
    let errors = logs.errors();
    let expected = "failed to store refresh token rotation replay";
    assert!(
        errors.iter().any(|(message, _)| message == expected),
        "{errors:?}"
    );
    let next = assert_ok(&server.refresh(&client, refresh_token(&first), &[]).await);
    assert_eq!(next["refresh_call"], "2");
}

#[tokio::test]
async fn revokes_the_family_after_the_reuse_interval() {
    let (options, _) = repeating();
    let server = Server::with_plugins(plugins_for(options, ORIGIN)).await;
    let client = client(&server).await;
    let tokens = server.tokens(&client, SCOPE, &[]).await;
    let first = assert_ok(&server.refresh(&client, refresh_token(&tokens), &[]).await);
    let rotated = server.records(REFRESH).await;
    let rotated = rotated
        .iter()
        .find(|token| token["rotationReplayResponse"].is_string());
    let past = json!({ "rotationReplayExpiresAt": DateTime::<Utc>::UNIX_EPOCH });
    server
        .update(REFRESH, &[("id", text(rotated.unwrap(), "id"))], past)
        .await;
    for token in [&tokens, &first] {
        let refused = server.refresh(&client, refresh_token(token), &[]).await;
        assert_error(&refused, 400, "invalid_grant");
    }
}

/// A server whose database has no foreign keys.
async fn in_memory(advanced: AdvancedOptions) -> (Server, Watch, Value) {
    let watch = Watch::default();
    let (database, wrapper) = (MemoryDb::default(), watch.clone());
    let server = Server::with(BetterAuthOptions {
        plugins: plugins_for(options(), ORIGIN),
        database: Some(DatabaseOption::Factory(Callback(Arc::new(
            move |options| {
                let adapter: Arc<dyn DbAdapter> = database.adapter(options)?;
                Ok::<_, Error>(wrapper.watched(adapter))
            },
        )))),
        advanced,
        ..Default::default()
    })
    .await;
    let client = client(&server).await;
    (server, watch, client)
}

#[tokio::test]
async fn keeps_no_token_of_a_redemption_a_replay_revoked() {
    let (server, watch, client) = in_memory(Default::default()).await;
    let grant = server.code_for(&client, "openid offline_access", &[]).await;
    let mut insert = watch.hold(AdapterAction::Create, ACCESS);
    let (redeemed, replay) = tokio::join!(server.redeem(&client, &grant, &[]), async {
        insert.reached().await;
        let replay = server.redeem(&client, &grant, &[]).await;
        insert.release();
        replay
    });
    assert_error(&replay, 400, "invalid_grant");
    assert_error(&redeemed, 400, "invalid_grant");
    assert_eq!(server.records(ACCESS).await, [] as [Value; 0]);
    assert_eq!(server.records(REFRESH).await, [] as [Value; 0]);
}

#[tokio::test]
async fn keeps_no_token_of_a_rotation_reuse_revoked() {
    let (server, watch, client) = in_memory(Default::default()).await;
    let tokens = server.tokens(&client, "openid offline_access", &[]).await;
    let parent = refresh_token(&tokens);
    let mut insert = watch.hold(AdapterAction::Create, ACCESS);
    let (rotated, reused) = tokio::join!(server.refresh(&client, parent, &[]), async {
        insert.reached().await;
        let reused = server.refresh(&client, parent, &[]).await;
        insert.release();
        reused
    });
    assert_error(&reused, 400, "invalid_grant");
    assert_error(&rotated, 400, "invalid_grant");
    assert_eq!(server.records(ACCESS).await, [] as [Value; 0]);
}

#[tokio::test]
async fn revokes_families_larger_than_a_page() {
    let (server, _, client) = in_memory(Default::default()).await;
    let tokens = server.tokens(&client, "openid offline_access", &[]).await;
    let now = Utc::now();
    let soon = now + Duration::minutes(1);
    for index in 0..101 {
        let sibling = json!({
            "token": format!("sibling-refresh-{index}"),
            "clientId": client["client_id"],
            "userId": server.user_id(),
            "scopes": ["openid", "offline_access"],
            "createdAt": now,
            "expiresAt": soon,
        });
        let sibling = server.insert(REFRESH, sibling).await;
        let access = json!({
            "token": format!("sibling-access-{index}"),
            "clientId": client["client_id"],
            "userId": server.user_id(),
            "refreshId": sibling["id"],
            "scopes": ["openid"],
            "createdAt": now,
            "expiresAt": soon,
        });
        server.insert(ACCESS, access).await;
    }
    let parent = refresh_token(&tokens);
    assert_ok(&server.refresh(&client, parent, &[]).await);
    assert_error(
        &server.refresh(&client, parent, &[]).await,
        400,
        "invalid_grant",
    );
    assert_eq!(server.records(REFRESH).await.len(), 0);
    assert_eq!(server.records(ACCESS).await.len(), 0);
}

#[tokio::test]
async fn deletes_a_token_stored_during_a_revocation() {
    let (server, watch, client) = in_memory(Default::default()).await;
    let tokens = server.tokens(&client, "openid offline_access", &[]).await;
    let parent = refresh_token(&tokens);
    let mut insert = watch.hold(AdapterAction::Create, ACCESS);
    let mut delete = watch.hold(AdapterAction::DeleteMany, REFRESH);
    let (stored, when_stored) = tokio::sync::oneshot::channel();
    let (reused, rotated) = tokio::join!(
        async {
            insert.reached().await;
            let reused = async { server.refresh(&client, parent, &[]).await };
            let (reused, ()) = tokio::join!(reused, async {
                delete.reached().await;
                insert.release();
                when_stored.await.unwrap();
                delete.release();
            });
            reused
        },
        async {
            let rotated = server.refresh(&client, parent, &[]).await;
            stored.send(()).unwrap();
            rotated
        },
    );
    assert_ok(&rotated);
    assert_error(&reused, 400, "invalid_grant");
    assert_eq!(server.records(ACCESS).await.len(), 0);
    assert_eq!(server.records(REFRESH).await.len(), 0);
}

#[tokio::test]
async fn revokes_only_the_family_with_serial_ids() {
    let mut advanced = AdvancedOptions::default();
    advanced.database.generate_id = Some(GenerateId::Serial);
    let (server, _, client) = in_memory(advanced).await;
    let access_only = server.tokens(&client, "openid", &[]).await;
    assert_eq!(access_only.get("refresh_token"), None);
    let family = server.tokens(&client, "openid offline_access", &[]).await;
    let parent = refresh_token(&family);
    assert_ok(&server.refresh(&client, parent, &[]).await);
    assert_error(
        &server.refresh(&client, parent, &[]).await,
        400,
        "invalid_grant",
    );
    let left = server.records(ACCESS).await;
    assert_eq!(left.len(), 1);
    assert!(left[0]["refreshId"].is_null());
}
