//! `post-login.test.ts`

use std::sync::{Arc, Mutex, OnceLock};

use ::http::StatusCode;
use better_auth::BetterAuth;
use better_auth::api::ApiInput;
use better_auth_core::error::ApiError;
use better_auth_core::types::AsyncCallback;
use better_auth_oauth_provider::types::{
    ConsentReferenceInput, InteractionInput, OAuthOptions, PostLoginOptions,
};
use better_auth_plugins_auth::jwt::JwtPlugin;
use better_auth_plugins_org::organization::organization;
use chrono::Utc;
use serde_json::{Value, json};

use super::common::*;

const REDIRECT: &str = "https://client.example.com/callback";

fn active_organization(session: &better_auth_core::db::schema::Session) -> Option<String> {
    let session = serde_json::to_value(session).unwrap();
    session["activeOrganizationId"].as_str().map(str::to_owned)
}

struct Selection {
    server: Server,
    organizations: Vec<Value>,
    params: Params,
    continuations: Arc<Mutex<Vec<bool>>>,
}

async fn selection() -> Selection {
    let auth: Arc<OnceLock<BetterAuth>> = Arc::default();
    let continuations: Arc<Mutex<Vec<bool>>> = Arc::default();
    let (api, seen) = (auth.clone(), continuations.clone());
    let should_redirect = AsyncCallback::from_async(move |input: InteractionInput| {
        seen.lock().unwrap().push(input.is_continuation);
        let api = api.clone();
        async move {
            let request = ApiInput::new().headers(input.headers);
            let api = api.get().unwrap().api();
            let output = Box::pin(api.call("listOrganizations", request)).await?;
            let memberships = output.json().as_array().unwrap().clone();
            let active = active_organization(&input.session);
            let is_active = memberships
                .iter()
                .any(|it| it["id"].as_str() == active.as_deref());
            Ok(!is_active || !input.is_continuation && memberships.len() > 1)
        }
    });
    let consent_reference_id =
        AsyncCallback::from_async(|input: ConsentReferenceInput| async move {
            match active_organization(&input.session) {
                Some(id) => Ok(Some(id)),
                None => {
                    let body = json!({ "message": "Select an organization" });
                    Err(ApiError::from_status(StatusCode::BAD_REQUEST, Some(body)).into())
                }
            }
        });
    let server = Server::with_plugins(vec![
        organization(Default::default()),
        Arc::new(JwtPlugin::default()),
        provider(OAuthOptions {
            scopes: Some(strings(&["openid", "read:organization"])),
            post_login: Some(PostLoginOptions {
                page: "/select-organization".into(),
                should_redirect,
                consent_reference_id,
            }),
            ..options()
        }),
    ])
    .await;
    assert!(auth.set(server.auth.clone()).is_ok());
    let mut organizations = Vec::new();
    for slug in ["first", "second"] {
        let body = json!({ "name": slug, "slug": slug, "keepCurrentActiveOrganization": true });
        organizations.push(server.as_user("createOrganization", body).await.unwrap());
    }
    let client = server
        .admin_client(json!({ "redirect_uris": [REDIRECT] }))
        .await;
    let params = Params::new(
        &client,
        "openid read:organization",
        "organization-selection",
    )
    .set("redirect_uri", REDIRECT);
    Selection {
        server,
        organizations,
        params,
        continuations,
    }
}

impl Selection {
    async fn resume(&self, page: &Location) -> Location {
        let body = json!({ "postLogin": true, "oauth_query": page.query() });
        let resumed = self.server.as_user("oauth2Continue", body).await.unwrap();
        Location(text(&resumed, "url").into())
    }

    fn last_continuation(&self) -> Option<bool> {
        self.continuations.lock().unwrap().last().copied()
    }
}

#[tokio::test]
async fn continues_to_consent_and_asks_again_for_a_new_grant() {
    let it = selection().await;
    let page = it.server.authorize(&it.params).await;
    assert_eq!(page.path(), "/select-organization");
    assert_eq!(page.param("ba_pl"), None);

    let second = text(&it.organizations[1], "id");
    let body = json!({ "organizationId": second });
    it.server
        .as_user("setActiveOrganization", body)
        .await
        .unwrap();
    let consent = it.resume(&page).await;
    assert_eq!(consent.path(), "/consent");
    assert_eq!(it.last_continuation(), Some(true));

    let accepted = it
        .server
        .consent(&consent, json!({ "accept": true }))
        .await
        .unwrap();
    let callback = Location(text(&accepted, "url").into());
    assert_eq!(callback.base(), REDIRECT);
    assert!(!callback.code().is_empty());
    assert_eq!(callback.param("state").unwrap(), "organization-selection");
    let saved = it
        .server
        .record("oauthConsent", &[("referenceId", second)])
        .await;
    assert!(saved.is_some());

    let again = it.server.authorize(&it.params).await;
    assert_eq!(again.path(), "/select-organization");
    assert_eq!(it.last_continuation(), Some(false));
}

#[tokio::test]
async fn keeps_the_selection_page_without_a_selected_organization() {
    let it = selection().await;
    let page = it.server.authorize(&it.params).await;
    let redirect = it.resume(&page).await;
    assert_eq!(redirect.path(), "/select-organization");
    assert_eq!(redirect.param("code"), None);
    assert_eq!(redirect.param("ba_pl"), None);
}

/// A server whose consents have no reference, with a consent for another one.
struct NoReference {
    server: Server,
    client: Value,
}

async fn no_reference(reference: Option<&'static str>) -> NoReference {
    let server = Server::new(OAuthOptions {
        scopes: Some(strings(&["openid", "read", "write"])),
        post_login: Some(PostLoginOptions {
            page: "/select-organization".into(),
            should_redirect: AsyncCallback::from_async(|_| async { Ok(false) }),
            consent_reference_id: AsyncCallback::from_async(move |_| async move {
                Ok(reference.map(str::to_owned))
            }),
        }),
        ..options()
    })
    .await;
    let client = server
        .admin_client(json!({ "redirect_uris": [REDIRECT] }))
        .await;
    let it = NoReference { server, client };
    it.store("org_1").await;
    it
}

const REFERENCES: [Option<&str>; 2] = [None, Some("")];

impl NoReference {
    async fn store(&self, reference: &str) {
        let consent = json!({
            "clientId": self.client["client_id"],
            "userId": self.server.user_id(),
            "referenceId": reference,
            "scopes": ["read"],
            "createdAt": Utc::now(),
            "updatedAt": Utc::now(),
        });
        self.server.insert("oauthConsent", consent).await;
    }

    async fn authorize(&self, scope: &str) -> Location {
        let params = Params::new(&self.client, scope, "no-reference").set("redirect_uri", REDIRECT);
        self.server.authorize(&params).await
    }
}

#[tokio::test]
async fn does_not_reuse_the_consent_of_another_reference() {
    for reference in REFERENCES {
        let redirect = no_reference(reference).await.authorize("read").await;
        assert_eq!(redirect.path(), "/consent");
        assert_eq!(redirect.param("code"), None);
    }
}

#[tokio::test]
async fn reuses_a_consent_with_an_empty_reference() {
    for reference in REFERENCES {
        let it = no_reference(reference).await;
        it.store("").await;
        let redirect = it.authorize("read").await;
        assert_eq!(redirect.base(), REDIRECT);
        assert!(!redirect.code().is_empty());
    }
}

#[tokio::test]
async fn finds_a_consent_past_the_first_page() {
    for reference in REFERENCES {
        let it = no_reference(reference).await;
        for index in 0..100 {
            it.store(&format!("org_{index:03}")).await;
        }
        it.store("").await;
        let redirect = it.authorize("read").await;
        assert_eq!(redirect.base(), REDIRECT);
        assert!(!redirect.code().is_empty());
    }
}

#[tokio::test]
async fn stores_the_approval_without_changing_another_consent() {
    for reference in REFERENCES {
        let it = no_reference(reference).await;
        let page = it.authorize("read write").await;
        assert_eq!(page.path(), "/consent");
        let accepted = it
            .server
            .consent(&page, json!({ "accept": true }))
            .await
            .unwrap();
        let callback = Location(text(&accepted, "url").into());
        assert_eq!(callback.base(), REDIRECT);
        assert!(!callback.code().is_empty());

        let consents = it.server.records("oauthConsent").await;
        assert_eq!(consents.len(), 2);
        let scopes = |has_reference: bool| {
            let mut consents = consents.iter();
            let consent = consents.find(|it| text(it, "referenceId").is_empty() != has_reference);
            consent.unwrap()["scopes"].clone()
        };
        assert_eq!(scopes(true), json!(["read"]));
        assert_eq!(scopes(false), json!(["read", "write"]));
    }
}
