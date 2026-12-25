//! `oauth.test.ts`

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use ::http::{HeaderMap, StatusCode};
use better_auth::BetterAuth;
use better_auth::api::ApiInput;
use better_auth::test_utils::{TestResponse, cookie_setter};
use better_auth_adapters::MemorySecondaryStorage;
use better_auth_core::error::ApiError;
use better_auth_core::types::{
    AsyncCallback, BaseUrlConfig, BaseUrlProtocol, BetterAuthOptions, DynamicBaseUrlConfig,
    GlobalHooks, HookEndpointContext, MiddlewareOutcome, Plugin, RateLimitOptions, SessionOptions,
};
use better_auth_oauth_provider::types::{
    ConsentReferenceInput, EndpointRateLimit, InteractionInput, OAuthOptions, PostLoginOptions,
    RateLimits, SelectAccountOptions, SignupOptions, SignupRedirect, StoreClientSecret,
};
use better_auth_oauth_provider::{ResourceVerifyOptions, oauth_provider_resource_client};
use better_auth_oauth2::{AccessTokenJwtVerifyOptions, VerifyAccessTokenRemote};
use better_auth_plugins_auth::MultiSessionPlugin;
use better_auth_plugins_auth::jwt::JwtPlugin;
use better_auth_plugins_org::organization::organization;
use better_auth_plugins_web::open_api::open_api;
use indexmap::IndexMap;
use serde_json::{Value, json};

use super::common::relying_party::{PROVIDER, RelyingParty, relying_party_config};
use super::common::setup::startup_error;
use super::common::*;

// Startup.

#[tokio::test]
async fn needs_the_jwt_plugin_unless_it_is_disabled() {
    let error = plugin_error(vec![provider(options())]).await;
    assert!(error.contains("jwt_config"), "{error}");
    let disabled = OAuthOptions {
        disable_jwt_plugin: true,
        ..options()
    };
    assert_eq!(plugin_error(vec![provider(disabled)]).await, "");
    assert_eq!(plugin_error(plugins(options())).await, "");
}

#[tokio::test]
async fn needs_sessions_in_the_database() {
    let with_storage = |store_session_in_database| BetterAuthOptions {
        secondary_storage: Some(Arc::new(MemorySecondaryStorage::default())),
        session: SessionOptions {
            store_session_in_database,
            ..Default::default()
        },
        plugins: plugins(options()),
        ..Default::default()
    };
    for setting in [None, Some(false)] {
        let error = startup_error(with_storage(setting)).await;
        let expected = "OAuth Provider requires `session.storeSessionInDatabase: true` when using secondaryStorage";
        assert!(error.contains(expected), "{error}");
    }
    assert_eq!(startup_error(with_storage(Some(true))).await, "");
}

#[tokio::test]
async fn checks_the_issuer_when_it_is_known() {
    let dynamic = BetterAuthOptions {
        base_url: Some(BaseUrlConfig::Dynamic(DynamicBaseUrlConfig {
            allowed_hosts: vec!["localhost:3000".into()],
            fallback: None,
            protocol: Some(BaseUrlProtocol::Http),
        })),
        plugins: plugins(options()),
        ..Default::default()
    };
    assert_eq!(startup_error(dynamic).await, "");
    let error = plugin_error(plugins_for(options(), "not-a-valid-url")).await;
    assert!(error.contains("Invalid URL"), "{error}");
}

#[tokio::test]
async fn documents_the_redirect_of_consent_and_continue() {
    let mut plugins = plugins(options());
    plugins.push(Arc::new(open_api(Default::default())));
    let server = Server::with_plugins(plugins).await;
    let document = server.api("generateOpenAPISchema", ApiInput::new()).await;
    let document = document.unwrap();
    for path in ["/oauth2/consent", "/oauth2/continue"] {
        let content = &document["paths"][path]["post"]["responses"]["200"]["content"];
        let schema = &content["application/json"]["schema"];
        assert_eq!(schema["type"], "object");
        let properties = &schema["properties"];
        assert_eq!(properties["redirect"]["type"], "boolean");
        assert_eq!(properties["redirect"]["enum"], json!([true]));
        assert_eq!(properties["url"]["type"], "string");
        assert_eq!(properties["url"]["format"], "uri-reference");
        assert_eq!(properties.get("redirect_uri"), None);
        let required = schema["required"].as_array().unwrap();
        assert!(required.contains(&json!("redirect")) && required.contains(&json!("url")));
    }
}

// Signing in to another app.

/// Signs in at a page of the server.
async fn sign_in_at(server: &Server, page: &Location, headers: &HeaderMap) -> TestResponse {
    let user = &server.test_user;
    let body = json!({
        "email": user.email,
        "password": user.password,
        "oauth_query": page.query(),
    });
    server.post("/sign-in/email", body).headers(headers).await
}

/// Where a JSON redirect goes.
#[track_caller]
fn redirect(response: &Value) -> Location {
    assert_eq!(response["redirect"], true, "{response}");
    Location(text(response, "url").to_owned())
}

/// Starts to sign in and returns the page the server shows.
async fn start(
    rp: &mut RelyingParty,
    server: &Server,
    client: &Value,
    headers: &HeaderMap,
) -> Location {
    let url = rp.start(PROVIDER).await;
    let endpoint = format!("{}/oauth2/authorize", server.base_url);
    assert!(url.starts_with(&endpoint), "{url}");
    let id = text(client, "client_id");
    assert!(url.contains(&format!("client_id={id}")), "{url}");
    let response = server.get(&url).headers(headers).await;
    Location(response.location().to_owned())
}

#[tokio::test]
async fn signs_in_to_an_app() {
    let server = http_server(plugins(options()), BetterAuthOptions::default()).await;
    let client = server
        .admin_client(native_client("client_secret_post"))
        .await;
    let discovery = format!("{}/.well-known/openid-configuration", server.base_url);
    let configured = relying_party_config(&server, &client);
    let mut discovered = configured.clone();
    discovered.discovery_url = Some(discovery);
    discovered.authorization_url = None;
    discovered.token_url = None;
    discovered.user_info_url = None;
    for config in [configured, discovered] {
        let mut rp = RelyingParty::new(config).await;
        let login = start(&mut rp, &server, &client, &HeaderMap::new()).await;
        assert_eq!(login.path(), "/login");
        assert_eq!(login.param("client_id").unwrap(), client["client_id"]);
        assert_eq!(login.param("redirect_uri").unwrap(), CALLBACK);
        let signed_in = sign_in_at(&server, &login, &HeaderMap::new()).await;
        let callback = redirect(&signed_in.json());
        assert_eq!(callback.base(), CALLBACK);
        rp.finish(&callback).await;
    }
}

#[tokio::test]
async fn answers_scripts_with_json_and_pages_with_a_redirect() {
    let server = Server::new(options()).await;
    let client = server.client(true).await;
    let login = || async {
        let params = Params::new(&client, "openid", "state");
        let login = server.authorize_anonymous(&params).await;
        assert_eq!(login.path(), "/login");
        login
    };
    for sent in [headers(&[("sec-fetch-mode", "cors")]), HeaderMap::new()] {
        let response = sign_in_at(&server, &login().await, &sent).await;
        assert_eq!(response.location(), "");
        assert_eq!(redirect(&response.json()).base(), CALLBACK);
    }
    for sent in [
        headers(&[("sec-fetch-mode", "navigate")]),
        headers(&[("accept", "text/html,application/xhtml+xml")]),
    ] {
        let response = sign_in_at(&server, &login().await, &sent).await;
        assert_eq!(response.status(), 302);
        assert_eq!(Location(response.location().into()).base(), CALLBACK);
    }
}

#[tokio::test]
async fn a_client_can_vanish_while_someone_signs_in() {
    let server = Server::new(options()).await;
    for (is_deleted, error) in [(true, "invalid_client"), (false, "client_disabled")] {
        let client = server.client(true).await;
        let params = Params::new(&client, "openid", "state");
        let login = server.authorize_anonymous(&params).await;
        assert_eq!(login.path(), "/login");
        let id = text(&client, "client_id");
        if is_deleted {
            let body = json!({ "client_id": id });
            server.as_user("deleteOAuthClient", body).await.unwrap();
        } else {
            let disabled = json!({ "disabled": true });
            server
                .update("oauthClient", &[("clientId", id)], disabled)
                .await;
        }
        let response = sign_in_at(&server, &login, &HeaderMap::new()).await;
        assert_eq!(redirect(&response.json()).error().unwrap(), error);
    }
}

// Prompts.

#[derive(Default)]
struct Switches {
    selects_account: AtomicBool,
    is_unregistered: AtomicBool,
    has_post_login: AtomicBool,
    is_post_login_done: AtomicBool,
    forces_post_login: AtomicBool,
    /// Whether consent does not need an organization.
    ignores_organization: AtomicBool,
    authorizations: AtomicUsize,
}

fn is_on(switch: &AtomicBool) -> bool {
    switch.load(Ordering::SeqCst)
}

fn turn_on(switch: &AtomicBool) {
    switch.store(true, Ordering::SeqCst);
}

struct Prompting {
    server: Server,
    client: Value,
    switches: Arc<Switches>,
    organization: Value,
}

fn active_organization(session: &better_auth_core::db::schema::Session) -> Option<String> {
    let session = serde_json::to_value(session).unwrap();
    session["activeOrganizationId"].as_str().map(str::to_owned)
}

fn prompting_options(switches: &Arc<Switches>, auth: &Arc<OnceLock<BetterAuth>>) -> OAuthOptions {
    let (state, api) = (switches.clone(), auth.clone());
    let select_account = AsyncCallback::from_async(move |input: InteractionInput| {
        let (is_on, api) = (is_on(&state.selects_account), api.clone());
        async move {
            if !is_on {
                return Ok(false);
            }
            let request = ApiInput::new().headers(input.headers);
            let api = api.get().unwrap().api();
            let sessions = Box::pin(api.call("listDeviceSessions", request)).await?;
            Ok(!sessions.json().as_array().unwrap().is_empty())
        }
    });
    let state = switches.clone();
    let signup = AsyncCallback::from_async(move |_: InteractionInput| {
        let redirect = match is_on(&state.is_unregistered) {
            true => SignupRedirect::Page("/setup".into()),
            false => SignupRedirect::No,
        };
        async { Ok(redirect) }
    });
    let state = switches.clone();
    let post_login = AsyncCallback::from_async(move |input: InteractionInput| {
        let needs_organization = active_organization(&input.session).is_none();
        let redirects = is_on(&state.has_post_login)
            && !is_on(&state.is_post_login_done)
            && (is_on(&state.forces_post_login) || needs_organization);
        async move { Ok(redirects) }
    });
    let state = switches.clone();
    let reference = AsyncCallback::from_async(move |input: ConsentReferenceInput| {
        let is_needed = is_on(&state.has_post_login)
            && !is_on(&state.is_post_login_done)
            && !is_on(&state.ignores_organization);
        async move {
            let organization = active_organization(&input.session);
            if is_needed && organization.is_none() {
                let body = json!({
                    "error": "set_organization",
                    "error_description": "must set organization for these scopes",
                });
                return Err(ApiError::from_status(StatusCode::BAD_REQUEST, Some(body)).into());
            }
            Ok(organization.filter(|_| is_needed))
        }
    });
    OAuthOptions {
        scopes: Some(strings(&[
            "openid",
            "profile",
            "email",
            "offline_access",
            "read:posts",
        ])),
        signup: Some(SignupOptions {
            page: Some("/signup".into()),
            should_redirect: Some(signup),
        }),
        select_account: Some(SelectAccountOptions {
            page: Some("/select-account".into()),
            should_redirect: select_account,
        }),
        post_login: Some(PostLoginOptions {
            page: "/select-organization".into(),
            consent_reference_id: reference,
            should_redirect: post_login,
        }),
        ..options()
    }
}

impl Prompting {
    async fn new() -> Self {
        let switches = Arc::new(Switches::default());
        let auth = Arc::default();
        let mut plugins = plugins(prompting_options(&switches, &auth));
        plugins.push(Arc::new(MultiSessionPlugin::default()));
        plugins.push(organization(Default::default()));
        let state = switches.clone();
        let before = AsyncCallback::from_async(move |ctx: HookEndpointContext| {
            if ctx.endpoint.path == "/oauth2/authorize" {
                state.authorizations.fetch_add(1, Ordering::SeqCst);
            }
            async { Ok(MiddlewareOutcome::Continue) }
        });
        let config = BetterAuthOptions {
            hooks: GlobalHooks {
                before: Some(before),
                after: None,
            },
            ..Default::default()
        };
        let mut server = http_server(plugins, config).await;
        // The user needs the cookies of all plugins.
        let user = &server.test_user;
        let body = json!({ "email": user.email, "password": user.password });
        let signed_in = server.post("/sign-in/email", body).await;
        cookie_setter(&mut server.user.headers, &signed_in);
        assert!(auth.set(server.auth.clone()).is_ok());
        let client = server
            .admin_client(json!({
                "redirect_uris": [CALLBACK],
                "application_type": "native",
                "token_endpoint_auth_method": "client_secret_post",
            }))
            .await;
        // Without a session the new organization does not become the active one.
        let body = json!({ "name": "my-org", "slug": "my-org", "userId": server.user_id() });
        let organization = server
            .api("createOrganization", ApiInput::new().body(body))
            .await;
        Self {
            organization: organization.unwrap(),
            server,
            client,
            switches,
        }
    }

    fn params(&self, prompt: &str) -> Params {
        let params = Params::new(&self.client, "openid profile email", "state");
        match prompt {
            "" => params,
            prompt => params.set("prompt", prompt),
        }
    }

    /// Where the user goes with a prompt.
    async fn authorize(&self, prompt: &str) -> Location {
        self.server.authorize(&self.params(prompt)).await
    }

    #[track_caller]
    fn assert_page(&self, page: &Location, path: &str) {
        assert_eq!(page.path(), path, "{page:?}");
        assert_eq!(page.param("client_id").unwrap(), self.client["client_id"]);
        assert_eq!(page.param("redirect_uri").unwrap(), CALLBACK);
        assert!(page.param("scope").is_some() && page.param("state").is_some());
    }

    async fn accept_as(&self, headers: &HeaderMap, page: &Location) -> Location {
        let body = json!({ "accept": true, "oauth_query": page.query() });
        let accepted = self.server.call_as(headers, "oauth2Consent", body).await;
        redirect(&accepted.unwrap())
    }

    async fn accept(&self, page: &Location) -> Location {
        self.accept_as(&self.server.headers(), page).await
    }

    /// Continues after a page, the way a script does.
    async fn resume(&self, page: &Location, step: &str) -> Location {
        let body = json!({ step: true, "oauth_query": page.query() });
        let request = self.server.post("/oauth2/continue", body);
        let response = request.headers(&self.server.headers()).await;
        assert_eq!(response.location(), "");
        redirect(&assert_ok(&response))
    }

    /// Selects the organization, which continues the authorization.
    async fn select_organization(&self, page: &Location) -> Location {
        let body = json!({
            "organizationId": self.organization["id"],
            "organizationSlug": self.organization["slug"],
            "oauth_query": page.query(),
        });
        let request = self.server.post("/organization/set-active", body);
        let response = request.headers(&self.server.headers()).await;
        redirect(&assert_ok(&response))
    }

    /// Goes to the page where the user selects an organization.
    async fn post_login(&self, prompt: &str) -> Location {
        turn_on(&self.switches.has_post_login);
        let page = self.authorize(prompt).await;
        self.assert_page(&page, "/select-organization");
        page
    }
}

#[track_caller]
fn assert_code(callback: &Location) {
    assert_eq!(callback.base(), CALLBACK, "{callback:?}");
    assert_ne!(callback.code(), "");
    assert!(callback.param("state").is_some());
}

#[tokio::test]
async fn prompts_for_login_and_signup() {
    let it = Prompting::new().await;
    for (prompt, page) in [("login", "/login"), ("create", "/signup")] {
        let location = it.server.authorize_anonymous(&it.params(prompt)).await;
        it.assert_page(&location, page);
        it.assert_page(&it.authorize(prompt).await, page);
    }
}

#[tokio::test]
async fn completes_a_registration_first() {
    let it = Prompting::new().await;
    turn_on(&it.switches.is_unregistered);
    let setup = it.authorize("").await;
    it.assert_page(&setup, "/setup");
    it.switches.is_unregistered.store(false, Ordering::SeqCst);
    it.assert_page(&it.resume(&setup, "created").await, "/consent");
}

#[tokio::test]
async fn prompts_for_consent() {
    let it = Prompting::new().await;
    let mut config = relying_party_config(&it.server, &it.client);
    config.prompt = Some("consent".into());
    let mut rp = RelyingParty::new(config).await;
    let user = it.server.headers();
    let page = start(&mut rp, &it.server, &it.client, &user).await;
    it.assert_page(&page, "/consent");
    let callback = it.accept(&page).await;
    assert_code(&callback);
    rp.finish(&callback).await;

    // The consent is remembered, but only for its scopes.
    let mut rp = RelyingParty::new(relying_party_config(&it.server, &it.client)).await;
    let callback = start(&mut rp, &it.server, &it.client, &user).await;
    assert_code(&callback);
    rp.finish(&callback).await;
    let more = it
        .params("")
        .set("scope", "openid profile email offline_access");
    it.assert_page(&it.server.authorize(&more).await, "/consent");
}

#[tokio::test]
async fn grants_fewer_scopes_than_requested() {
    let it = Prompting::new().await;
    let mut config = relying_party_config(&it.server, &it.client);
    config.prompt = Some("consent".into());
    config.scopes = strings(&["openid", "profile", "email", "read:posts"]);
    let mut rp = RelyingParty::new(config).await;
    let page = start(&mut rp, &it.server, &it.client, &it.server.headers()).await;
    it.assert_page(&page, "/consent");
    let body = json!({ "accept": true, "scope": "openid profile email" });
    let callback = redirect(&it.server.consent(&page, body).await.unwrap());
    assert_code(&callback);
    rp.finish(&callback).await;
    let tokens = rp.tokens(PROVIDER).await;
    assert!(tokens["accessToken"].is_string());
    assert_eq!(tokens["scopes"], json!(["openid", "profile", "email"]));
}

#[tokio::test]
async fn prompts_for_an_account() {
    let it = Prompting::new().await;
    let consent = it.authorize("").await;
    assert_code(&it.accept(&consent).await);

    turn_on(&it.switches.selects_account);
    let page = it.authorize("").await;
    it.assert_page(&page, "/select-account");
    // Hooks run for the resumed request too.
    let before = it.switches.authorizations.load(Ordering::SeqCst);
    assert!(before > 0);
    assert_code(&it.resume(&page, "selected").await);
    let after = it.switches.authorizations.load(Ordering::SeqCst);
    assert_eq!(after, before + 1);

    let page = it.authorize("select_account consent").await;
    it.assert_page(&page, "/select-account");
    it.assert_page(&it.resume(&page, "selected").await, "/consent");
}

#[tokio::test]
async fn reports_interactions_that_a_client_does_not_want() {
    let it = Prompting::new().await;
    let assert_refused = |callback: Location, error: &str| {
        assert_eq!(callback.base(), CALLBACK);
        assert_eq!(callback.error().unwrap(), error);
        assert_eq!(callback.param("state").unwrap(), "state");
        assert_eq!(callback.param("iss").unwrap(), it.server.base_url);
    };
    assert_code(&it.accept(&it.authorize("").await).await);
    turn_on(&it.switches.selects_account);
    assert_refused(it.authorize("none").await, "account_selection_required");
    it.switches.selects_account.store(false, Ordering::SeqCst);
    turn_on(&it.switches.has_post_login);
    assert_refused(it.authorize("none").await, "interaction_required");
}

#[tokio::test]
async fn prompts_for_login_and_then_for_consent() {
    let it = Prompting::new().await;
    let consent = it.authorize("").await;
    assert_code(&it.accept(&consent).await);

    let login = it.authorize("login consent").await;
    it.assert_page(&login, "/login");
    let signed_in = sign_in_at(&it.server, &login, &it.server.headers()).await;
    let consent = redirect(&signed_in.json());
    it.assert_page(&consent, "/consent");
    assert_eq!(consent.param("prompt").unwrap(), "consent");
    let mut user = HeaderMap::new();
    cookie_setter(&mut user, &signed_in);
    // The query of the login page is fine now as well.
    assert_code(&it.accept_as(&user, &login).await);
}

#[tokio::test]
async fn a_refreshed_cookie_does_not_satisfy_a_login_prompt() {
    let server = Server::new(options()).await;
    let client = server.client(true).await;
    let created = json!({ "createdAt": chrono::Utc::now() - chrono::Duration::hours(1) });
    let user_id = server.user_id();
    server
        .update("session", &[("userId", &user_id)], created)
        .await;
    let params = Params::new(&client, "openid", "state").set("prompt", "login");
    let login = server.authorize(&params).await;
    assert_eq!(login.path(), "/login");

    // Sets the cookie of the old session again.
    let body = json!({ "name": "Renamed", "oauth_query": login.query() });
    let response = server
        .post("/update-user", body)
        .headers(&server.headers())
        .await;
    assert!(!response.set_cookie().is_empty());
    let again = redirect(&assert_ok(&response));
    assert_eq!(again.path(), "/login");
    assert_eq!(again.param("prompt").as_deref(), Some("login"));
    assert_eq!(again.param("code"), None);

    let signed_in = sign_in_at(&server, &login, &HeaderMap::new()).await;
    assert_code(&redirect(&signed_in.json()));
}

#[tokio::test]
async fn an_old_session_does_not_satisfy_a_login_prompt() {
    let it = Prompting::new().await;
    let old = it.server.sign_in().await.headers;
    let params = it.params("login consent");
    let login = it.server.authorize_anonymous(&params).await;
    it.assert_page(&login, "/login");
    assert!(login.param("prompt").unwrap().starts_with("login"));
    let again = it.accept_as(&old, &login).await;
    it.assert_page(&again, "/login");
    assert!(again.param("prompt").unwrap().starts_with("login"));
    assert_eq!(again.param("code"), None);
}

#[tokio::test]
async fn continues_after_the_post_login_page() {
    let it = Prompting::new().await;
    assert_code(&it.accept(&it.authorize("").await).await);
    let page = it.post_login("").await;
    // The client cannot claim that the user is done.
    turn_on(&it.switches.ignores_organization);
    it.assert_page(&it.resume(&page, "postLogin").await, "/select-organization");
    it.switches
        .ignores_organization
        .store(false, Ordering::SeqCst);
    turn_on(&it.switches.is_post_login_done);
    assert_code(&it.resume(&page, "postLogin").await);
}

#[tokio::test]
async fn selects_an_organization_and_consents() {
    let it = Prompting::new().await;
    let page = it.post_login("").await;
    let consent = it.select_organization(&page).await;
    it.assert_page(&consent, "/consent");
    assert_code(&it.accept(&consent).await);
}

#[tokio::test]
async fn consent_does_not_repeat_the_post_login_step() {
    let it = Prompting::new().await;
    let page = it.post_login("consent").await;
    let consent = it.select_organization(&page).await;
    it.assert_page(&consent, "/consent");
    turn_on(&it.switches.forces_post_login);
    assert_code(&it.accept(&consent).await);
}

#[tokio::test]
async fn consent_does_not_skip_the_post_login_step() {
    let it = Prompting::new().await;
    turn_on(&it.switches.ignores_organization);
    let page = it.post_login("consent").await;
    it.assert_page(&it.accept(&page).await, "/select-organization");

    // Another session of the user has not done it either.
    let consent = it.select_organization(&page).await;
    it.assert_page(&consent, "/consent");
    let other = it.server.sign_in().await.headers;
    let again = it.accept_as(&other, &consent).await;
    it.assert_page(&again, "/select-organization");
    assert_eq!(again.param("code"), None);
}

// Configuration.

fn machine_options() -> OAuthOptions {
    OAuthOptions {
        scopes: Some(strings(&["m2m:read"])),
        client_privileges: everyone(),
        ..options()
    }
}

async fn machine_client(server: &Server) -> Value {
    server
        .admin_client(json!({
            "grant_types": ["authorization_code", "client_credentials", "refresh_token"],
            "redirect_uris": [CALLBACK],
            "application_type": "native",
            "token_endpoint_auth_method": "client_secret_post",
            "client_credentials_scopes": ["m2m:read"],
        }))
        .await
}

#[tokio::test]
async fn accepts_forms_over_http() {
    let server = http_server(plugins(machine_options()), BetterAuthOptions::default()).await;
    let client = machine_client(&server).await;
    let form = [
        ("grant_type", "client_credentials"),
        ("client_id", text(&client, "client_id")),
        ("client_secret", text(&client, "client_secret")),
    ];
    let request = reqwest::Client::new()
        .post(format!("{}/oauth2/token", server.base_url))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form_body(&form));
    let response = request.send().await.unwrap();
    assert_eq!(response.status(), 200);
    let tokens: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
    assert!(tokens["access_token"].is_string());
    assert_eq!(
        (&tokens["token_type"], tokens.get("error")),
        (&json!("Bearer"), None)
    );
}

/// Signs the user in to an app that uses a client.
async fn app(server: &Server, client: &Value, params: &[(&str, &str)]) -> RelyingParty {
    let mut config = relying_party_config(server, client);
    let params = params
        .iter()
        .map(|(name, value)| ((*name).into(), (*value).into()));
    config.token_url_params = params.collect::<IndexMap<String, String>>();
    let mut rp = RelyingParty::new(config).await;
    let callback = start(&mut rp, server, client, &server.headers()).await;
    assert_code(&callback);
    rp.finish(&callback).await;
    rp
}

fn native_client(method: &str) -> Value {
    json!({
        "grant_types": ["authorization_code", "client_credentials", "refresh_token"],
        "redirect_uris": [CALLBACK],
        "application_type": "native",
        "token_endpoint_auth_method": method,
        "skip_consent": true,
    })
}

fn configured(options: OAuthOptions) -> Vec<Arc<dyn Plugin>> {
    match options.disable_jwt_plugin {
        true => vec![provider(options)],
        false => plugins(options),
    }
}

#[tokio::test]
async fn signs_in_however_secrets_are_stored() {
    for (store_client_secret, disable_jwt_plugin) in [
        (None, false),
        (Some(StoreClientSecret::Hashed), false),
        (Some(StoreClientSecret::Encrypted), true),
    ] {
        let options = OAuthOptions {
            store_client_secret,
            disable_jwt_plugin,
            ..options()
        };
        let server = http_server(configured(options), BetterAuthOptions::default()).await;
        let client = server
            .admin_client(native_client("client_secret_post"))
            .await;
        assert!(client["client_secret"].is_string());
        app(&server, &client, &[]).await;
    }
}

fn is_signed_with(token: &str, secret: &str) -> bool {
    use base64::Engine;
    use hmac::{Hmac, Mac};
    let (input, signature) = token.rsplit_once('.').unwrap();
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(input.as_bytes());
    mac.verify_slice(&engine.decode(signature).unwrap()).is_ok()
}

const API: &str = "https://api.example.com";

/// Checks the tokens an app gets.
async fn check_tokens(disable_jwt_plugin: bool, is_public: bool, has_resource: bool) {
    let options = OAuthOptions {
        disable_jwt_plugin,
        resources: has_resource.then(|| API.into()).into_iter().collect(),
        enforce_per_client_resources: Some(false),
        ..options()
    };
    let server = http_server(configured(options), BetterAuthOptions::default()).await;
    let issuer = server.base_url.clone();
    let method = if is_public {
        "none"
    } else {
        "client_secret_post"
    };
    let client = server.admin_client(native_client(method)).await;
    assert_eq!(client.get("client_secret").is_none(), is_public);
    let params = [("resource", API)];
    let params = if has_resource { &params[..] } else { &[] };
    let tokens = app(&server, &client, params).await.tokens(PROVIDER).await;

    let is_jwt = has_resource && !disable_jwt_plugin;
    let options = ResourceVerifyOptions {
        verify_options: AccessTokenJwtVerifyOptions::new(vec![issuer.clone()], vec![API.into()]),
        jwks_url: (!disable_jwt_plugin).then(|| format!("{issuer}/jwks")),
        remote_verify: (!is_public).then(|| VerifyAccessTokenRemote {
            introspect_url: format!("{issuer}/oauth2/introspect"),
            client_id: text(&client, "client_id").into(),
            client_secret: text(&client, "client_secret").into(),
            force: false,
            allow_missing_audience: !is_jwt,
        }),
        ..Default::default()
    };
    let api = oauth_provider_resource_client(None);
    let access = text(&tokens, "accessToken");
    let verified = api.verify_bearer_token(Some(access), options).await;
    if is_public && !is_jwt {
        assert!(verified.is_err());
    } else {
        let claims = verified.unwrap();
        assert!(claims["sub"].is_string());
        assert_eq!(claims["iss"], issuer);
        assert_eq!(claims["scope"], "openid profile email");
        assert_eq!(claims["client_id"], client["client_id"]);
        assert!(claims["iat"].is_number() && claims["exp"].is_number());
        let userinfo = format!("{issuer}/oauth2/userinfo");
        let audience = has_resource.then(|| json!([API, userinfo]));
        assert_eq!(claims.get("aud"), audience.as_ref());
    }

    match (disable_jwt_plugin, client["client_secret"].as_str()) {
        (true, Some(secret)) => assert!(is_signed_with(text(&tokens, "idToken"), secret)),
        (true, None) => {}
        (false, _) => {
            server.verified(text(&tokens, "idToken")).await;
        }
    }
}

#[tokio::test]
async fn issues_tokens_an_api_can_verify() {
    for has_resource in [false, true] {
        for is_public in [false, true] {
            for disable_jwt_plugin in [false, true] {
                Box::pin(check_tokens(disable_jwt_plugin, is_public, has_resource)).await;
            }
        }
    }
}

// Rate limits.

/// The window and the limit of a path.
fn limit(limits: RateLimits, path: &str) -> Option<(u64, u64)> {
    let plugin = provider(OAuthOptions {
        rate_limit: limits,
        ..options()
    });
    let rules = plugin.rate_limit().into_iter();
    let mut rules = rules.filter(|rule| (rule.path_matcher.0)(path));
    let rule = rules.next()?.rule;
    assert!(rules.next().is_none(), "{path}");
    Some((rule.window, rule.max))
}

#[test]
fn has_rate_limits() {
    for (path, max) in [
        ("/oauth2/token", 20),
        ("/oauth2/client/rotate-keys", 5),
        ("/oauth2/authorize", 30),
        ("/oauth2/introspect", 100),
        ("/oauth2/revoke", 30),
        ("/oauth2/register", 5),
        ("/oauth2/userinfo", 60),
    ] {
        assert_eq!(
            limit(RateLimits::default(), path),
            Some((60, max)),
            "{path}"
        );
    }
    assert_eq!(provider(options()).rate_limit().len(), 7);

    let custom = |max| EndpointRateLimit::Limit { window: 1, max };
    let limits = || RateLimits {
        token: custom(4),
        introspect: custom(50),
        ..Default::default()
    };
    assert_eq!(limit(limits(), "/oauth2/token"), Some((1, 4)));
    assert_eq!(limit(limits(), "/oauth2/introspect"), Some((1, 50)));
    assert_eq!(limit(limits(), "/oauth2/authorize"), Some((60, 30)));

    let limits = || RateLimits {
        token: EndpointRateLimit::Disabled,
        introspect: EndpointRateLimit::Disabled,
        ..Default::default()
    };
    assert_eq!(limit(limits(), "/oauth2/token"), None);
    assert_eq!(limit(limits(), "/oauth2/introspect"), None);
    assert!(limit(limits(), "/oauth2/authorize").is_some());
    let plugin = provider(OAuthOptions {
        rate_limit: limits(),
        ..options()
    });
    assert_eq!(plugin.rate_limit().len(), 5);
}

#[tokio::test]
async fn enforces_the_rate_limit_of_the_token_endpoint() {
    let limited = EndpointRateLimit::Limit { window: 60, max: 3 };
    for (token, count, expected) in [
        (limited, 5, vec![200, 200, 200, 429, 429]),
        (EndpointRateLimit::Disabled, 10, vec![200; 10]),
    ] {
        let options = OAuthOptions {
            rate_limit: RateLimits {
                token,
                ..Default::default()
            },
            ..machine_options()
        };
        let jwt: Arc<dyn Plugin> = Arc::new(JwtPlugin::default());
        let server = Server::with(BetterAuthOptions {
            rate_limit: RateLimitOptions {
                enabled: Some(true),
                ..Default::default()
            },
            plugins: vec![jwt, provider(options)],
            ..Default::default()
        })
        .await;
        let client = machine_client(&server).await;
        let mut statuses = Vec::new();
        for _ in 0..count {
            let form = [("grant_type", "client_credentials")];
            statuses.push(server.token_as(&client, &form).await.status());
        }
        assert_eq!(statuses, expected);
    }
}
