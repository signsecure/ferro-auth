//! `token.test.ts`: client credentials, client authentication and lifetimes

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use better_auth_adapters::memory::MemoryDb;
use better_auth_core::db::DbRecord;
use better_auth_core::db::adapter::{
    AdapterOptions, CreateArgs, DbAdapter, FindManyArgs, FindOneArgs, IncrementArgs,
    TransactionCallback, UpdateArgs, Where, WhereArgs,
};
use better_auth_core::error::{Error, Result};
use better_auth_core::types::{AsyncCallback, BetterAuthOptions, Callback, DatabaseOption, Plugin};
use better_auth_oauth_provider::types::{
    DecodedRefreshToken, Expiration, FormatRefreshToken, OAuthOptions, Prefixes, StoreClientSecret,
};
use indexmap::IndexMap;
use serde_json::{Value, json};

use crate::common::{
    CALLBACK, ORIGIN, Params, Server, assert_error, assert_ok, basic_headers, claims, encoded,
    everyone, form_body, options, plugins, plugins_for, provider, strings, text,
};
use better_auth::api::ApiInput;

const RESOURCE: &str = "https://myapi.example.com";
const GRANT: &[(&str, &str)] = &[("grant_type", "client_credentials")];
const CHALLENGE: Option<&str> = Some("Basic realm=\"oauth\"");

async fn setup() -> (Server, Value) {
    let scopes = ["openid", "profile", "email", "read:posts", "write:posts"];
    let options = OAuthOptions {
        resources: vec![RESOURCE.into()],
        enforce_per_client_resources: Some(false),
        allow_dynamic_client_registration: true,
        scopes: Some(strings(&scopes)),
        client_privileges: everyone(),
        ..options()
    };
    let server = Server::with_plugins(plugins_for(options, ORIGIN)).await;
    let body = json!({
        "grant_types": ["authorization_code", "client_credentials", "refresh_token"],
        "redirect_uris": [CALLBACK],
        "application_type": "native",
        "skip_consent": true,
        "scope": "read:posts write:posts",
        "client_credentials_scopes": ["read:posts", "write:posts"],
    });
    let client = server.admin_client(body).await;
    assert_eq!(client["scope"], "read:posts write:posts");
    (server, client)
}

/// Asks for a token of the client itself.
async fn token(
    server: &Server,
    client: &Value,
    extra: &[(&str, &str)],
) -> better_auth::test_utils::TestResponse {
    server.token_as(client, &[GRANT, extra].concat()).await
}

#[tokio::test]
async fn issues_tokens_to_the_client_itself() {
    let (server, client) = setup().await;
    for (extra, scope) in [
        (&[("scope", "read:posts")][..], "read:posts"),
        (&[], "read:posts write:posts"),
        (
            &[("scope", "read:posts"), ("resource", RESOURCE)],
            "read:posts",
        ),
    ] {
        let tokens = assert_ok(&token(&server, &client, extra).await);
        assert_eq!(tokens.get("id_token"), None);
        assert_eq!(tokens.get("refresh_token"), None);
        assert_eq!(tokens["scope"], scope);
        assert_eq!(tokens["expires_in"], 3600);
        assert!(tokens["expires_at"].is_i64());
        let access_token = text(&tokens, "access_token");
        if extra.len() < 2 {
            assert!(!access_token.is_empty() && !access_token.contains('.'));
            continue;
        }
        let access_token = server.verified(access_token).await;
        assert_eq!(access_token["iss"], ORIGIN);
        assert_eq!(access_token["aud"], RESOURCE);
        assert_eq!(access_token["azp"], client["client_id"]);
        assert_eq!(access_token["sub"], client["client_id"]);
        assert!(access_token["iat"].is_i64());
        assert_eq!(access_token["exp"], tokens["expires_at"]);
        assert_eq!(access_token["scope"], scope);
    }
    let refused = token(&server, &client, &[("scope", "delete:posts")]).await;
    assert_error(&refused, 400, "invalid_scope");
}

#[tokio::test]
async fn admins_can_disable_a_client() {
    let (server, _) = setup().await;
    let body = json!({
        "grant_types": ["client_credentials"],
        "client_credentials_scopes": ["read:posts"],
    });
    let client = server.admin_client(body).await;
    let id = text(&client, "client_id");
    let resource = [("resource", RESOURCE)];
    let issued = assert_ok(&token(&server, &client, &resource).await);
    let issued = text(&issued, "access_token");

    let body = json!({
        "grant_types": ["client_credentials"],
        "token_endpoint_auth_method": "client_secret_post",
    });
    let resource_server = server.admin_client(body).await;
    let link = ApiInput::new()
        .headers(server.headers())
        .param("identifier", encoded(RESOURCE))
        .param("client_id", text(&resource_server, "client_id"));
    server.api("adminLinkClientResource", link).await.unwrap();
    let introspected = assert_ok(&server.introspect(&resource_server, issued).await);
    assert_eq!(introspected["active"], true);

    let set_disabled = |disabled: bool| {
        let body = json!({ "client_id": id, "update": { "disabled": disabled } });
        server.as_user("adminUpdateOAuthClient", body)
    };
    assert_eq!(set_disabled(true).await.unwrap()["disabled"], true);
    let introspected = assert_ok(&server.introspect(&resource_server, issued).await);
    assert_eq!(introspected, json!({ "active": false }));
    assert_error(
        &token(&server, &client, &resource).await,
        401,
        "invalid_client",
    );

    // The owner cannot undo it.
    let body = json!({ "client_id": id, "update": { "disabled": false } });
    let updated = server
        .post("/oauth2/update-client", body)
        .headers(&server.headers());
    assert_eq!(assert_ok(&updated.await)["disabled"], true);

    assert_eq!(set_disabled(false).await.unwrap()["disabled"], false);
    assert_ok(&token(&server, &client, &resource).await);
}

#[tokio::test]
async fn requires_unambiguous_client_credentials() {
    let (server, client) = setup().await;
    assert_error(&server.token(GRANT).await, 400, "invalid_request");
    let repeated = [
        ("grant_type", "client_credentials"),
        ("client_id", "repeated-auth-client"),
        ("client_secret", "first"),
        ("client_secret", "second"),
    ];
    assert_error(&server.token(&repeated).await, 400, "invalid_request");
    let repeated = [
        ("grant_type", "client_credentials"),
        ("client_id", text(&client, "client_id")),
        ("client_id", "duplicate-client"),
        ("scope", "read:posts"),
    ];
    let headers = basic_headers(&client);
    let response = server.form_with("/oauth2/token", &headers, &repeated).await;
    assert_error(&response, 400, "invalid_request");
}

#[tokio::test]
async fn reports_failed_client_authentication() {
    let (server, client) = setup().await;
    let id = text(&client, "client_id");
    let post = |id: &str, secret: &str| {
        let form = [GRANT, &[("client_id", id), ("client_secret", secret)]].concat();
        let body = form_body(&form);
        let request = server.request(::http::Method::POST, "/oauth2/token");
        request.body("application/x-www-form-urlencoded", body)
    };
    let response = post(id, text(&client, "client_secret")).await;
    let description = assert_error(&response, 400, "invalid_client");
    assert!(
        description.contains("registered for client_secret_basic"),
        "{description}"
    );
    let response = post("no-such-client", "no-such-secret").await;
    assert_eq!(
        assert_error(&response, 400, "invalid_client"),
        "client not found"
    );

    let body = json!({
        "grant_types": ["client_credentials"],
        "token_endpoint_auth_method": "client_secret_post",
        "client_credentials_scopes": ["read:posts"],
    });
    let post_client = server.admin_client(body).await;
    let response = post(text(&post_client, "client_id"), "wrong-secret").await;
    assert_error(&response, 400, "invalid_client");
    assert_eq!(response.header("www-authenticate"), None);

    for (id, secret) in [(id, "wrong-secret"), (id, ""), ("unknown-client", "secret")] {
        let headers = basic_headers(&json!({ "client_id": id, "client_secret": secret }));
        let response = server.form_with("/oauth2/token", &headers, GRANT).await;
        assert_error(&response, 401, "invalid_client");
        assert_eq!(response.header("www-authenticate"), CHALLENGE);
    }
}

/// A server with `config` and a client for every grant.
async fn configured(config: OAuthOptions) -> (Server, Value) {
    let scopes = [
        "openid",
        "email",
        "profile",
        "offline_access",
        "read:payments",
        "write:payments",
        "read:profile",
    ];
    let options = OAuthOptions {
        resources: vec![RESOURCE.into()],
        enforce_per_client_resources: Some(false),
        scopes: Some(strings(&scopes)),
        client_privileges: everyone(),
        ..config
    };
    let plugins = match options.disable_jwt_plugin {
        true => vec![provider(options) as Arc<dyn Plugin>],
        false => plugins_for(options, ORIGIN),
    };
    let server = Server::with_plugins(plugins).await;
    let body = json!({
        "token_endpoint_auth_method": "client_secret_post",
        "grant_types": ["authorization_code", "client_credentials", "refresh_token"],
        "redirect_uris": [CALLBACK],
        "application_type": "native",
        "skip_consent": true,
        "client_credentials_scopes": ["read:payments", "write:payments", "read:profile"],
    });
    let client = server.admin_client(body).await;
    (server, client)
}

#[track_caller]
fn assert_lifetime(tokens: &Value, expected: i64) {
    assert_eq!(tokens["expires_in"], expected);
    let token = claims(text(tokens, "access_token"));
    assert_eq!(
        token["exp"].as_i64().unwrap() - token["iat"].as_i64().unwrap(),
        expected
    );
}

#[tokio::test]
async fn shortens_lifetimes_by_scope() {
    let expirations = [("read:payments", "30m"), ("write:payments", "5m")];
    let expirations =
        expirations.map(|(scope, after)| (scope.to_owned(), Expiration::Duration(after.into())));
    let (server, client) = configured(OAuthOptions {
        access_token_expires_in: Some(7200),
        m2m_access_token_expires_in: Some(7200),
        scope_expirations: Some(IndexMap::from(expirations)),
        ..options()
    })
    .await;
    let resource = ("resource", RESOURCE);
    for (scope, expected) in [
        ("read:payments", 1800),
        ("read:payments write:payments", 300),
        ("read:profile", 7200),
    ] {
        let tokens = token(&server, &client, &[("scope", scope), resource]).await;
        assert_lifetime(&assert_ok(&tokens), expected);
    }
    for (scope, expected) in [
        ("read:payments offline_access", 1800),
        ("read:payments write:payments offline_access", 300),
        ("profile offline_access", 7200),
    ] {
        let grant = server.code_for(&client, scope, &[]).await;
        let tokens = assert_ok(&server.redeem(&client, &grant, &[resource]).await);
        assert_lifetime(&tokens, expected);
        let refresh = text(&tokens, "refresh_token");
        let refreshed = server.refresh(&client, refresh, &[resource]).await;
        assert_lifetime(&assert_ok(&refreshed), expected);
    }
}

#[tokio::test]
async fn prefixes_what_it_issues() {
    let (server, client) = configured(OAuthOptions {
        prefix: Prefixes {
            opaque_access_token: Some("hello__ac_".into()),
            refresh_token: Some("hello_rt_".into()),
            client_secret: Some("hello_cs_".into()),
        },
        ..options()
    })
    .await;
    assert!(text(&client, "client_secret").starts_with("hello_cs_"));
    let tokens = assert_ok(&token(&server, &client, &[("scope", "read:profile")]).await);
    assert!(text(&tokens, "access_token").starts_with("hello__ac_"));
    let scope = "openid profile email offline_access";
    let tokens = server.tokens(&client, scope, &[]).await;
    let refreshed = server
        .refresh(&client, text(&tokens, "refresh_token"), &[])
        .await;
    for tokens in [tokens, assert_ok(&refreshed)] {
        assert!(text(&tokens, "access_token").starts_with("hello__ac_"));
        assert!(text(&tokens, "refresh_token").starts_with("hello_rt_"));
    }
}

#[tokio::test]
async fn formats_refresh_tokens() {
    let format = FormatRefreshToken {
        encrypt: AsyncCallback::from_async(|(token, _)| async move { Ok(format!("enc.{token}")) }),
        decrypt: AsyncCallback::from_async(|value: String| async move {
            Ok(DecodedRefreshToken {
                session_id: None,
                token: value.trim_start_matches("enc.").to_owned(),
            })
        }),
    };
    let (server, client) = configured(OAuthOptions {
        prefix: Prefixes {
            refresh_token: Some("hello_rt_".into()),
            ..Default::default()
        },
        format_refresh_token: Some(format),
        ..options()
    })
    .await;
    let tokens = server.tokens(&client, "openid offline_access", &[]).await;
    let refreshed = server
        .refresh(&client, text(&tokens, "refresh_token"), &[])
        .await;
    for tokens in [tokens, assert_ok(&refreshed)] {
        assert!(text(&tokens, "refresh_token").starts_with("hello_rt_enc."));
    }
}

#[tokio::test]
async fn treats_a_secret_without_the_prefix_as_wrong() {
    let (server, client) = configured(OAuthOptions {
        prefix: Prefixes {
            client_secret: Some("hello_cs_".into()),
            ..Default::default()
        },
        ..options()
    })
    .await;
    let mut wrong = client.clone();
    wrong["client_secret"] = "wrong-secret".into();
    let response = token(&server, &wrong, &[]).await;
    assert_error(&response, 400, "invalid_client");
    assert_eq!(response.header("www-authenticate"), None);

    let body = json!({
        "token_endpoint_auth_method": "client_secret_basic",
        "grant_types": ["client_credentials"],
        "client_credentials_scopes": ["read:profile"],
    });
    let mut wrong = server.admin_client(body).await;
    wrong["client_secret"] = "wrong-secret".into();
    let response = token(&server, &wrong, &[]).await;
    assert_error(&response, 401, "invalid_client");
    assert_eq!(response.header("www-authenticate"), CHALLENGE);
}

#[tokio::test]
async fn handles_stored_secrets_it_cannot_decrypt() {
    let (server, client) = configured(OAuthOptions {
        store_client_secret: Some(StoreClientSecret::Encrypted),
        disable_jwt_plugin: true,
        ..options()
    })
    .await;
    let stored = json!({ "clientSecret": "Mda8BIefhR8eFkYfFq8H7XAW-fj8GNjQYKPfN8LZ6u8" });
    let id = text(&client, "client_id");
    server
        .update("oauthClient", &[("clientId", id)], stored)
        .await;
    let response = token(&server, &client, &[("scope", "read:profile")]).await;
    let description = assert_error(&response, 400, "invalid_client");
    assert_eq!(description, "invalid client_secret");

    let (server, client) = configured(OAuthOptions {
        store_client_secret: Some(StoreClientSecret::CustomEncryption {
            encrypt: AsyncCallback::from_async(|secret| async { Ok(secret) }),
            decrypt: AsyncCallback::from_async(|_| async {
                Err(Error::msg("decrypt service unavailable"))
            }),
        }),
        disable_jwt_plugin: true,
        ..options()
    })
    .await;
    let response = token(&server, &client, &[("scope", "read:profile")]).await;
    assert_eq!(response.status(), 500);
}

#[tokio::test]
async fn enforces_the_grants_of_a_client() {
    let scopes = [
        "openid",
        "profile",
        "email",
        "offline_access",
        "m2m:read",
        "m2m:write",
    ];
    let options = OAuthOptions {
        scopes: Some(strings(&scopes)),
        client_privileges: everyone(),
        ..options()
    };
    let server = Server::with_plugins(plugins_for(options, ORIGIN)).await;
    let create = |grant: &str, extra: Value| {
        let mut body = json!({
            "grant_types": [grant],
            "redirect_uris": [CALLBACK],
            "application_type": "native",
            "skip_consent": true,
        });
        for (name, value) in extra.as_object().unwrap() {
            body[name] = value.clone();
        }
        server.admin_client(body)
    };
    let code_only = create("authorization_code", json!({})).await;
    let refused = token(&server, &code_only, &[]).await;
    assert_error(&refused, 400, "unauthorized_client");
    let tokens = server
        .tokens(&code_only, "openid offline_access", &[])
        .await;
    assert!(tokens["refresh_token"].is_string());

    let credentials_only = create("client_credentials", json!({})).await;
    assert_eq!(credentials_only["client_credentials_scopes"], json!([]));
    let refused = token(&server, &credentials_only, &[]).await;
    assert_error(&refused, 400, "unauthorized_client");
    let location = server
        .authorize(&Params::new(&credentials_only, "openid", "state"))
        .await;
    assert_eq!(location.error().as_deref(), Some("unauthorized_client"));

    // Clients from before the scopes were stored.
    let scopes = json!({ "client_credentials_scopes": ["m2m:read"] });
    let legacy = create("client_credentials", scopes).await;
    let id = text(&legacy, "client_id");
    let unset = json!({ "clientCredentialsScopes": null });
    server
        .update("oauthClient", &[("clientId", id)], unset)
        .await;
    assert_error(
        &token(&server, &legacy, &[]).await,
        400,
        "unauthorized_client",
    );

    let body = json!({ "token_endpoint_auth_method": "none" });
    let public = create("client_credentials", body).await;
    let id = text(&public, "client_id");
    let scopes = json!({ "clientCredentialsScopes": ["m2m:read"] });
    server
        .update("oauthClient", &[("clientId", id)], scopes)
        .await;
    let refused = token(&server, &public, &[]).await;
    let description = assert_error(&refused, 400, "unauthorized_client");
    assert_eq!(
        description,
        "public clients cannot use the client_credentials grant"
    );

    let scopes = json!({ "client_credentials_scopes": ["m2m:read", "m2m:read"] });
    let allowed = create("client_credentials", scopes).await;
    assert_eq!(allowed["client_credentials_scopes"], json!(["m2m:read"]));
    let tokens = assert_ok(&token(&server, &allowed, &[]).await);
    assert_eq!(tokens["scope"], "m2m:read");
}

/// A database that refuses NUL characters like PostgreSQL, and records which
/// clients are looked up.
struct Strict {
    inner: Arc<dyn DbAdapter>,
    lookups: Arc<Mutex<Vec<Value>>>,
}

impl Strict {
    fn check(&self, conditions: &[Where]) -> Result<()> {
        let values: Vec<Value> = conditions
            .iter()
            .map(|condition| serde_json::to_value(&condition.value).unwrap())
            .collect();
        match json!(values).to_string().contains("\\u0000") {
            true => Err(Error::msg(
                "invalid byte sequence for encoding \"UTF8\": 0x00",
            )),
            false => Ok(()),
        }
    }
}

#[async_trait]
impl DbAdapter for Strict {
    fn id(&self) -> &str {
        self.inner.id()
    }

    async fn create(&self, args: CreateArgs) -> Result<DbRecord> {
        self.inner.create(args).await
    }

    async fn find_one(&self, args: FindOneArgs) -> Result<Option<DbRecord>> {
        if args.model == "oauthClient" {
            let values = args.where_clause.iter();
            let values = values.map(|condition| serde_json::to_value(&condition.value).unwrap());
            self.lookups.lock().unwrap().extend(values);
        }
        self.check(&args.where_clause)?;
        self.inner.find_one(args).await
    }

    async fn find_many(&self, args: FindManyArgs) -> Result<Vec<DbRecord>> {
        self.check(&args.where_clause)?;
        self.inner.find_many(args).await
    }

    async fn count(&self, args: WhereArgs) -> Result<u64> {
        self.inner.count(args).await
    }

    async fn update(&self, args: UpdateArgs) -> Result<Option<DbRecord>> {
        self.inner.update(args).await
    }

    async fn update_many(&self, args: UpdateArgs) -> Result<u64> {
        self.inner.update_many(args).await
    }

    async fn delete(&self, args: WhereArgs) -> Result<()> {
        self.inner.delete(args).await
    }

    async fn delete_many(&self, args: WhereArgs) -> Result<u64> {
        self.inner.delete_many(args).await
    }

    async fn consume_one(&self, args: WhereArgs) -> Result<Option<DbRecord>> {
        self.inner.consume_one(args).await
    }

    async fn increment_one(&self, args: IncrementArgs) -> Result<Option<DbRecord>> {
        self.inner.increment_one(args).await
    }

    async fn transaction<'a>(&'a self, callback: TransactionCallback<'a>) -> Result<()> {
        self.inner.transaction(callback).await
    }

    fn options(&self) -> Option<&AdapterOptions> {
        self.inner.options()
    }
}

/// RFC 6749 allows only visible ASCII characters and spaces in client ids.
#[tokio::test]
async fn does_not_look_up_impossible_client_ids() {
    let lookups: Arc<Mutex<Vec<Value>>> = Arc::default();
    let (database, log) = (MemoryDb::default(), lookups.clone());
    let server = Server::with(BetterAuthOptions {
        plugins: plugins(options()),
        database: Some(DatabaseOption::Factory(Callback(Arc::new(
            move |options| {
                let inner: Arc<dyn DbAdapter> = database.adapter(options)?;
                Ok(Arc::new(Strict {
                    inner,
                    lookups: log.clone(),
                }) as Arc<dyn DbAdapter>)
            },
        )))),
        ..Default::default()
    })
    .await;
    for (path, method) in [
        ("/oauth2/token", "client_secret_post"),
        ("/oauth2/token", "client_secret_basic"),
        ("/oauth2/revoke", "client_secret_post"),
        ("/oauth2/introspect", "client_secret_post"),
    ] {
        let send = async |id: &str| {
            let client = json!({
                "client_id": id,
                "client_secret": "secret",
                "token_endpoint_auth_method": method,
            });
            let form = [("grant_type", "client_credentials"), ("token", "token")];
            let response = server.form_as(&client, path, &form).await;
            (response.status(), response.json())
        };
        let unknown = send("ab").await;
        assert_eq!(unknown.1["error"], "invalid_client");
        assert!(lookups.lock().unwrap().contains(&json!("ab")));
        for id in ["a\0b", "a\tb", "a\u{e9}b"] {
            assert_eq!(send(id).await, unknown, "{path} {id:?}");
            assert!(!lookups.lock().unwrap().contains(&json!(id)));
        }
    }
}
