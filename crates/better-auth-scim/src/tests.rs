use super::*;
use better_auth::test_utils::{TestInstance, get_test_instance};
use http::Method;
const USERS: &str = "/scim/v2/Users";
const GROUPS: &str = "/scim/v2/Groups";
fn options() -> ScimOptions {
    ScimOptions {
        connections: vec![
            Connection::new("corp", "secret").unwrap(),
            Connection::new("other", "other").unwrap(),
        ],
        ..Default::default()
    }
}
async fn instance(o: ScimOptions) -> TestInstance {
    get_test_instance(BetterAuthOptions {
        plugins: vec![scim(o).unwrap()],
        ..Default::default()
    })
    .await
}
fn user() -> Value {
    json!({"schemas":[USER],"userName":"alice@example.com","externalId":"123"})
}
fn group(id: &str) -> Value {
    json!({"schemas":[GROUP],"displayName":"People","members":[{"value":id}]})
}
fn patch_op(v: Value) -> Value {
    json!({"schemas":[PATCH],"Operations":[v]})
}
async fn create(t: &TestInstance) -> Value {
    let r = t.post(USERS, user()).bearer("secret").await;
    assert_eq!(r.status(), 201, "{}", r.text());
    r.json()
}
#[test]
fn collection_query() {
    assert_eq!(
        filters(
            "User",
            r#"UserName eq "bob and jane" aNd externalId eq "a\"b""#
        )
        .unwrap()
        .len(),
        2
    );
    for f in [
        "name pr",
        "userName eq 1",
        "id ne \"a\"",
        "id eq \"a\" or id eq \"b\"",
        "emails[type eq \"x\"].value eq \"y\"",
    ] {
        assert!(filters("User", f).is_err())
    }
}
#[test]
fn resource_key() {
    assert_ne!(scoped_key(&["a", "b"]), scoped_key(&["ab"]));
    assert_eq!(scoped_key(&["long"; 20]).len(), 43)
}
#[test]
fn resource_attribute_projection() {
    let p = Projection::parse("User", Some(&json!("name.givenName,emails.value")), None).unwrap();
    assert_eq!(p.apply(json!({"schemas":[USER],"id":"1","name":{"givenName":"a","familyName":"b"},"emails":[{"value":"e","primary":true}]})),json!({"schemas":[USER],"id":"1","name":{"givenName":"a"},"emails":[{"value":"e"}]}))
}
#[test]
fn schema_conformance() {
    assert_eq!(SCHEMAS.len(), 3);
    for (s, id) in SCHEMAS.iter().zip([USER, ENTERPRISE, GROUP]) {
        assert_eq!(s["id"], id);
        assert!(!s["attributes"].as_array().unwrap().is_empty())
    }
}
#[test]
fn active_normalization() {
    for (s, v) in [("TRUE", true), ("false", false)] {
        let mut b = user();
        b["active"] = s.into();
        assert_eq!(normalize("User", b).unwrap()["active"], v)
    }
    for x in [json!(null), json!(" true"), json!(1)] {
        let mut b = user();
        b["active"] = x;
        assert!(normalize("User", b).is_err())
    }
}
#[test]
fn attribute_names() {
    let mut b = json!({"SCHEMAS":[USER],"USERNAME":"abc@c.com","NaMe":{"GivenName":"Test"}});
    assert_eq!(
        normalize("User", b.clone()).unwrap()["name"]["givenName"],
        "Test"
    );
    b["userName"] = "second".into();
    assert!(normalize("User", b).is_err())
}
#[test]
fn enterprise_user() {
    let mut b = user();
    b["schemas"] = json!([USER, ENTERPRISE]);
    b[ENTERPRISE] =
        json!({"department":"Research","manager":{"value":"123","displayName":"read only"}});
    let v = normalize("User", b).unwrap();
    assert!(v[ENTERPRISE]["manager"]["displayName"].is_null());
    let r = patch(
        "User",
        &v,
        patch_op(
            json!({"op":"replace","path":format!("{ENTERPRISE}:department"),"value":"Marketing"}),
        ),
    )
    .unwrap();
    assert_eq!(r[ENTERPRISE]["department"], "Marketing")
}
#[test]
fn entra_conformance() {
    let p = patch_op(
        json!({"op":"Replace","path":"phoneNumbers[type eq \"work\"].value","value":"555"}),
    );
    let v = patch("User", &user(), p).unwrap();
    assert_eq!(v["phoneNumbers"][0]["value"], "555")
}
#[test]
fn null_attributes() {
    let mut b = user();
    b["name"] = json!({"givenName":null});
    b["title"] = Value::Null;
    let v = normalize("User", b).unwrap();
    assert!(v.get("title").is_none());
    assert!(v["name"].get("givenName").is_none())
}
#[test]
fn profile() {
    let mut b = user();
    b["emails"] = json!([{"value":"home@example.com"},{"type":"WORK","value":"Work@example.com"}]);
    let v = normalize("User", b).unwrap();
    assert_eq!(profile::primary(&v).unwrap(), "work@example.com")
}
#[test]
fn user_patch() {
    let v = normalize("User", user()).unwrap();
    let b = json!({"schemas":[PATCH],"Operations":[{"op":"Add","path":"name.givenName","value":"A"},{"op":"replace","path":"active","value":"False"},{"op":"Remove","path":"name.givenName"}]});
    let v = patch("User", &v, b).unwrap();
    assert_eq!(v["active"], false);
    assert!(v["name"].get("givenName").is_none())
}
#[test]
fn user_patch_invalid_intermediate_shape() {
    let current = normalize("User", user()).unwrap();
    for (path, value, sub) in [
        ("emails", json!(["invalid"]), "emails.primary"),
        ("name", json!(1), "name.givenName"),
        (ENTERPRISE, json!(true), "department"),
    ] {
        let sub = if path == ENTERPRISE {
            format!("{ENTERPRISE}:{sub}")
        } else {
            sub.to_owned()
        };
        let body = json!({"schemas":[PATCH],"Operations":[{"op":"replace","path":path,"value":value},{"op":"replace","path":sub,"value":"true"}]});
        assert!(patch("User", &current, body).is_err());
    }
}
#[test]
fn group_cardinality() {
    let mut g = group("id");
    g["members"] = json!(vec![json!({"value":"x"}); 1001]);
    assert!(normalize("Group", g).is_err())
}
#[test]
fn group_patch_delta() {
    let current = group("x");
    let p = json!({"schemas":[PATCH],"Operations":[{"op":"add","path":"members","value":[{"value":"y"}]},{"op":"remove","path":"members[value eq \"x\"]"}]});
    assert_eq!(
        patch("Group", &current, p).unwrap()["members"],
        json!([{"value":"y"}])
    )
}
#[tokio::test]
async fn discovery() {
    let t = instance(options()).await;
    for path in ["Schemas", "ResourceTypes", "ServiceProviderConfig"] {
        let r = t.get(&format!("/scim/v2/{path}")).await;
        assert_eq!(r.status(), 200, "{}", r.text());
        assert_eq!(r.header("content-type"), Some(MEDIA_TYPE))
    }
}
#[tokio::test]
async fn connections() {
    let t = instance(options()).await;
    create(&t).await;
    assert_eq!(t.get(USERS).bearer("other").await.json()["totalResults"], 0);
    assert_eq!(t.get(USERS).bearer("invalid").await.status(), 401)
}
#[tokio::test]
async fn create_uniqueness() {
    let t = instance(options()).await;
    create(&t).await;
    let r = t.post(USERS, user()).bearer("secret").await;
    assert_eq!(r.status(), 409);
    assert_eq!(r.json()["scimType"], "uniqueness")
}
#[tokio::test]
async fn http_contract() {
    let t = instance(options()).await;
    let r = t
        .request(Method::POST, USERS)
        .body(MEDIA_TYPE, user().to_string())
        .bearer("secret")
        .await;
    assert_eq!(r.status(), 201, "{}", r.text());
    assert_eq!(r.header("location"), r.json()["meta"]["location"].as_str());
    assert_eq!(r.header("etag"), r.json()["meta"]["version"].as_str());
    assert!(r.header("etag").is_some())
}
#[tokio::test]
async fn attribute_projection() {
    let t = instance(options()).await;
    create(&t).await;
    let v = t
        .get(USERS)
        .bearer("secret")
        .query("attributes", "USERNAME")
        .await
        .json();
    let u = &v["Resources"][0];
    assert!(u["id"].is_string());
    assert!(u.get("name").is_none());
    assert!(u["userName"].is_string())
}
#[tokio::test]
async fn filter_interoperability() {
    let t = instance(options()).await;
    create(&t).await;
    let r = t
        .get(USERS)
        .bearer("secret")
        .query(
            "filter",
            &format!(
                "{USER}:userName eq \"ALICE@example.com\" and emails.value eq \"alice@example.com\""
            ),
        )
        .await;
    assert_eq!(r.json()["totalResults"], 1, "{}", r.text())
}
#[tokio::test]
async fn groups_v2() {
    let t = instance(options()).await;
    let u = create(&t).await;
    let b = group(u["id"].as_str().unwrap());
    assert_eq!(
        t.post(GROUPS, b.clone()).bearer("other").await.status(),
        400
    );
    let r = t.post(GROUPS, b).bearer("secret").await;
    assert_eq!(r.status(), 201, "{}", r.text());
    let g = r.json();
    assert_eq!(g["members"][0]["display"], u["displayName"]);
    let url = format!("{GROUPS}/{}", g["id"].as_str().unwrap());
    let r = t
        .request(Method::PUT, &url)
        .json(&json!({"schemas":[GROUP],"displayName":"new"}))
        .bearer("secret")
        .await;
    assert_eq!(r.json()["members"], json!([]));
    assert_eq!(
        t.request(Method::DELETE, &url)
            .bearer("secret")
            .await
            .status(),
        204
    )
}
#[tokio::test]
async fn google_conformance() {
    let t = instance(options()).await;
    let u = create(&t).await;
    let id = u["id"].as_str().unwrap();
    let r = t.post(GROUPS, group(id)).bearer("secret").await;
    assert_eq!(r.status(), 201, "{}", r.text());
    let r = t
        .request(Method::DELETE, &format!("{USERS}/{id}"))
        .bearer("secret")
        .await;
    assert_eq!(r.status(), 204, "{}", r.text());
    assert_eq!(
        t.get(GROUPS).bearer("secret").await.json()["Resources"][0]["members"],
        json!([])
    )
}
#[tokio::test]
async fn okta_conformance() {
    let t = instance(options()).await;
    let u = create(&t).await;
    let url = format!("{USERS}/{}", u["id"].as_str().unwrap());
    let mut b = user();
    b["active"] = false.into();
    assert_eq!(
        t.request(Method::PUT, &url)
            .json(&b)
            .bearer("secret")
            .await
            .json()["active"],
        false
    );
    assert_eq!(create(&t).await["id"], u["id"])
}
#[tokio::test]
async fn user_fencing() {
    let t = instance(options()).await;
    let u = create(&t).await;
    let url = format!("{USERS}/{}", u["id"].as_str().unwrap());
    let b = patch_op(json!({"op":"replace","path":"active","value":false}));
    for expected in [200, 412] {
        let r = t
            .request(Method::PATCH, &url)
            .header("if-match", u["meta"]["version"].as_str().unwrap())
            .json(&b)
            .bearer("secret")
            .await;
        assert_eq!(r.status(), expected, "{}", r.text())
    }
}
#[tokio::test]
async fn user_concurrency() {
    let t = instance(options()).await;
    let (a, b) = tokio::join!(
        t.post(USERS, user()).bearer("secret").into_future(),
        t.post(USERS, user()).bearer("secret").into_future()
    );
    let mut codes = [a.status(), b.status()];
    codes.sort();
    assert_eq!(codes, [201, 409])
}
#[tokio::test]
async fn group_list_query() {
    let t = instance(options()).await;
    for name in ["one", "two"] {
        assert_eq!(
            t.post(GROUPS, json!({"schemas":[GROUP],"displayName":name}))
                .bearer("secret")
                .await
                .status(),
            201
        )
    }
    let r = t
        .get(GROUPS)
        .query("filter", "displayName eq \"TWO\"")
        .bearer("secret")
        .await;
    assert_eq!(r.json()["totalResults"], 1)
}
#[tokio::test]
async fn read_limits() {
    let t = instance(options()).await;
    create(&t).await;
    let r = t.get(USERS).query("count", "0").bearer("secret").await;
    assert_eq!(r.json()["itemsPerPage"], 0);
    assert_eq!(r.json()["totalResults"], 1)
}
#[tokio::test]
async fn sqlite() {
    let t = instance(options()).await;
    assert!(t.sqlite.is_some());
    let u = create(&t).await;
    assert_eq!(
        t.get(&format!("{USERS}/{}", u["id"].as_str().unwrap()))
            .bearer("secret")
            .await
            .json(),
        u
    )
}

#[path = "regressions.rs"]
mod regressions;

struct Dynamic;
#[async_trait]
impl BearerVerifier for Dynamic {
    async fn verify(&self, token: &str, _method: &str, _path: &str) -> Result<Option<Principal>> {
        Ok((token == "dyn").then(|| Principal {
            connection_id: "dynamic".into(),
            provisioning_domain_id: "tenant".into(),
            credential_id: "oauth".into(),
            scopes: vec!["scim.users.read".into()],
            expires_at: None,
        }))
    }
}
#[tokio::test]
async fn dynamic_authentication() {
    let t = instance(ScimOptions {
        authentication: Some(Arc::new(Dynamic)),
        ..Default::default()
    })
    .await;
    assert_eq!(t.get(USERS).bearer("dyn").await.status(), 200);
    assert_eq!(t.post(USERS, user()).bearer("dyn").await.status(), 403);
}
#[tokio::test]
async fn provisioning_domain() {
    let t = instance(options()).await;
    let ctx = t.auth.context().await.unwrap();
    ctx.adapter.create(CreateArgs::new("scimConnection",record(json!({"connectionId":"corp","provisioningDomainId":"old-domain","active":true,"revision":1})))).await.unwrap();
    assert_eq!(t.get(USERS).bearer("secret").await.status(), 403)
}
#[tokio::test]
async fn managed_connections() {
    use better_auth::api::ApiInput;
    let t = instance(ScimOptions {
        managed_secret: Some("s".repeat(32)),
        ..Default::default()
    })
    .await;
    let r=t.call("createSCIMManagedConnection",ApiInput::new().body(json!({"creationRequestId":"abcdefghijklmnop","provisioningDomainId":"corp","actorId":"admin","scopes":SCOPES,"expiresAt":Utc::now().timestamp()+3600}))).await.unwrap().into_json();
    let token = r["token"].as_str().unwrap();
    assert!(!r["credentials"].to_string().contains("tokenDigest"));
    assert_eq!(t.get(USERS).bearer(token).await.status(), 200);
    t.call("revokeSCIMManagedCredential",ApiInput::new().body(json!({"connectionId":r["connection"]["connectionId"],"credentialId":r["credentialId"],"provisioningDomainId":"corp","actorId":"admin"}))).await.unwrap();
    assert_eq!(t.get(USERS).bearer(token).await.status(), 401);
    let events=t.call("listSCIMManagedConnectionEvents",ApiInput::new().body(json!({"connectionId":r["connection"]["connectionId"],"provisioningDomainId":"corp","limit":2}))).await.unwrap().into_json();
    assert_eq!(events["total"], 3);
    assert_eq!(events["events"][0]["type"], "credential.revoked");
    assert_eq!(events["events"][1]["sequence"], 2);
    assert!(!events.to_string().contains(token));
}
struct Reject;
#[async_trait]
impl IdentityHooks for Reject {
    async fn project(
        &self,
        _: &AuthEndpointContext,
        _: &Principal,
        _: &str,
        _: Option<&Value>,
        _: Option<&Value>,
    ) -> Result<()> {
        Err(invalid())
    }
}
#[tokio::test]
async fn projection() {
    let t = instance(ScimOptions {
        identity: Some(Arc::new(Reject)),
        ..options()
    })
    .await;
    assert_eq!(t.post(USERS, user()).bearer("secret").await.status(), 400);
    let ctx = t.auth.context().await.unwrap();
    assert_eq!(
        ctx.adapter
            .count(WhereArgs::new("scimUser", []))
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        ctx.adapter.count(WhereArgs::new("user", [])).await.unwrap(),
        1
    )
}
struct Link;
#[async_trait]
impl IdentityHooks for Link {
    async fn resolve(
        &self,
        ctx: &AuthEndpointContext,
        _: &Principal,
        _: &Value,
    ) -> Result<Option<String>> {
        Ok(ctx
            .context
            .require_internal_adapter()?
            .find_user_by_email("test@test.com", false)
            .await?
            .map(|u| u.user.id))
    }
}
#[tokio::test]
async fn identity_resolution() {
    let t = instance(ScimOptions {
        identity: Some(Arc::new(Link)),
        ..options()
    })
    .await;
    create(&t).await;
    let ctx = t.auth.context().await.unwrap();
    assert!(
        ctx.require_internal_adapter()
            .unwrap()
            .find_user_by_email("test@test.com", false)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        ctx.adapter.count(WhereArgs::new("user", [])).await.unwrap(),
        1
    )
}
#[tokio::test]
async fn sso_registration() {
    use better_auth_sso::{SsoOptions, sso};
    let t = get_test_instance(BetterAuthOptions {
        trusted_origins: Some(TrustedOrigins::Static(vec![
            "https://idp.example.com".into(),
        ])),
        plugins: vec![scim(options()).unwrap(), sso(SsoOptions::default())],
        ..Default::default()
    })
    .await;
    let h = t.sign_in_with_test_user().await.headers;
    let r=t.post("/sso/register",json!({"providerId":"corp","issuer":"https://idp.example.com","domain":"example.com","oidcConfig":{"clientId":"app","authorizationEndpoint":"https://idp.example.com/auth","tokenEndpoint":"https://idp.example.com/token","jwksEndpoint":"https://idp.example.com/jwks"}})).headers(&h).await;
    assert_eq!(r.status(), 200, "{}", r.text());
    let ctx = t.auth.context().await.unwrap();
    assert_eq!(
        ctx.adapter
            .count(WhereArgs::new("scimConnection", []))
            .await
            .unwrap(),
        0
    )
}
#[tokio::test]
async fn sso_active_link() {
    use better_auth_sso::{UserHooks, provider_reference};
    let t = instance(options()).await;
    let v = create(&t).await;
    let p = json!({"providerId":"corp","issuer":"https://idp.example.com"});
    let hook = ScimSsoLink {
        connection_id: "corp".into(),
        provisioning_domain_id: "corp".into(),
        reference: provider_reference(&p),
    };
    let ctx = AuthEndpointContext::new(t.auth.context().await.unwrap());
    let claims = json!({"sub":"123"});
    assert!(
        hook.resolve_user(&ctx, &p, &claims)
            .await
            .unwrap()
            .is_some()
    );
    let r = t
        .request(
            Method::PATCH,
            &format!("{USERS}/{}", v["id"].as_str().unwrap()),
        )
        .json(&patch_op(
            json!({"op":"Replace","path":"active","value":false}),
        ))
        .bearer("secret")
        .await;
    assert_eq!(r.status(), 200);
    assert!(hook.resolve_user(&ctx, &p, &claims).await.is_err())
}
#[tokio::test]
async fn http_e2e() {
    let t = instance(options()).await;
    let mut b = user();
    b["externalId"] = "new".into();
    let u = t
        .request(Method::POST, USERS)
        .body(MEDIA_TYPE, b.to_string())
        .bearer("secret")
        .await
        .json();
    let url = format!("{USERS}/{}", u["id"].as_str().unwrap());
    assert_eq!(
        t.request(Method::DELETE, &url)
            .bearer("secret")
            .await
            .status(),
        204
    );
    assert_eq!(t.get(&url).bearer("secret").await.status(), 404);
    let restored = t.post(USERS, b).bearer("secret").await;
    assert_eq!(restored.status(), 201, "{}", restored.text());
    assert_ne!(restored.json()["id"], u["id"])
}

#[tokio::test]
async fn http_contract_errors() {
    let t = instance(options()).await;
    for (mime, body, status) in [(MEDIA_TYPE, "{", 400), ("text/plain", "{}", 415)] {
        let r = t
            .request(Method::POST, USERS)
            .body(mime, body)
            .bearer("secret")
            .await;
        assert_eq!(r.status(), status);
        assert_eq!(r.header("content-type"), Some(MEDIA_TYPE));
        assert_eq!(r.json()["status"], status.to_string())
    }
    assert_eq!(
        t.get(USERS).await.header("www-authenticate"),
        Some(r#"Bearer realm="SCIM""#)
    )
}
#[test]
fn enterprise_schema_required() {
    let mut v = user();
    v[ENTERPRISE] = json!({"department":"Sales"});
    assert!(normalize("User", v).is_err());
    let v = patch(
        "User",
        &user(),
        patch_op(json!({"op":"replace","path":format!("{ENTERPRISE}:department"),"value":"Sales"})),
    )
    .unwrap();
    let p = Projection::parse("User", Some(&json!("department")), None).unwrap();
    assert_eq!(p.apply(v)[ENTERPRISE]["department"], "Sales")
}
#[tokio::test]
async fn projection_organization_group_grant() {
    use better_auth_plugins_org::organization::organization;
    let mut o = options();
    o.organizations.insert(
        "corp".into(),
        OrganizationProjection {
            organization_id: "org".into(),
            default_role: None,
            group_roles: IndexMap::from([("engineering".into(), "member".into())]),
        },
    );
    let t = get_test_instance(BetterAuthOptions {
        plugins: vec![organization(Default::default()), scim(o).unwrap()],
        ..Default::default()
    })
    .await;
    let ctx = t.auth.context().await.unwrap();
    let mut row = record(json!({"id":"org","name":"Corp","slug":"corp"}));
    row.insert("createdAt".into(), Utc::now().into());
    let mut args = CreateArgs::new("organization", row);
    args.force_allow_id = true;
    ctx.adapter.create(args).await.unwrap();
    let u = create(&t).await;
    let mut g = group(text(&u, "id").unwrap());
    g["externalId"] = "engineering".into();
    let r = t.post(GROUPS, g).bearer("secret").await;
    assert_eq!(r.status(), 201, "{}", r.text());
    let count = || {
        ctx.adapter.count(WhereArgs::new(
            "member",
            [Where::eq("organizationId", "org")],
        ))
    };
    assert_eq!(count().await.unwrap(), 1);
    let url = format!("{GROUPS}/{}", r.json()["id"].as_str().unwrap());
    assert_eq!(
        t.request(Method::DELETE, &url)
            .bearer("secret")
            .await
            .status(),
        204
    );
    assert_eq!(count().await.unwrap(), 0)
}

#[tokio::test]
async fn http_e2e_axum_listener() {
    use better_auth::integrations::axum::better_auth_router;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let t = get_test_instance(BetterAuthOptions {
        base_url: Some(origin.clone().into()),
        plugins: vec![scim(options()).unwrap()],
        ..Default::default()
    })
    .await;
    let app = better_auth_router(t.auth.clone());
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let post = |path: &str, body: Value| {
        client
            .post(format!("{origin}/api/auth{path}"))
            .bearer_auth("secret")
            .header(header::CONTENT_TYPE, MEDIA_TYPE)
            .body(body.to_string())
            .send()
    };
    let r = post(USERS, user()).await.unwrap();
    assert_eq!(r.status(), 201);
    let created = r.json::<Value>().await.unwrap();
    let id = text(&created, "id").unwrap();
    let r = post(GROUPS, group(id)).await.unwrap();
    assert_eq!(r.status(), 201);
    assert_eq!(r.json::<Value>().await.unwrap()["members"][0]["value"], id);
    let r = client
        .delete(format!("{origin}/api/auth{USERS}/{id}"))
        .bearer_auth("secret")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 204);
    task.abort();
}

#[tokio::test]
async fn sso_http_e2e_session_revocation() {
    use axum::{
        Json, Router,
        routing::{get, post},
    };
    use better_auth::test_utils::cookie_setter;
    use better_auth_crypto::jwt::{JwsAlgorithm, generate_jwk, public_jwk, sign_jws};
    use better_auth_sso::{SsoOptions, provider_reference, sso};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let alg = JwsAlgorithm::ES256;
    let key = generate_jwk(alg).unwrap();
    let public = public_jwk(&key).unwrap();
    let token = Arc::new(std::sync::Mutex::new(String::new()));
    let issuer_token = token.clone();
    let app =
        Router::new()
            .route(
                "/keys",
                get(move || async move { Json(json!({"keys":[public]})) }),
            )
            .route(
                "/token",
                post(move || async move {
                    Json(json!({"id_token":issuer_token.lock().unwrap().clone()}))
                }),
            );
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let provider = json!({"providerId":"sso-corp","domain":"example.com","domainVerified":true,"issuer":origin,
        "oidcConfig":{"issuer":origin,"clientId":"app","authorizationEndpoint":format!("{origin}/authorize"),"tokenEndpoint":format!("{origin}/token"),"jwksEndpoint":format!("{origin}/keys")}});
    let hook = ScimSsoLink {
        reference: provider_reference(&provider),
        connection_id: "corp".into(),
        provisioning_domain_id: "corp".into(),
    };
    let t = get_test_instance(BetterAuthOptions {
        trusted_origins: Some(TrustedOrigins::Static(vec![origin.clone()])),
        plugins: vec![
            scim(options()).unwrap(),
            sso(SsoOptions {
                default_providers: vec![provider],
                hooks: Some(Arc::new(hook)),
                ..Default::default()
            }),
        ],
        ..Default::default()
    })
    .await;
    let u = create(&t).await;
    let mut session = http::HeaderMap::new();
    for active in [true, false] {
        let r = t
            .post(
                "/sign-in/sso",
                json!({"providerId":"sso-corp","callbackURL":"/app"}),
            )
            .await;
        assert!(r.is_ok(), "{}", r.text());
        let url = url::Url::parse(text(&r.json(), "url").unwrap()).unwrap();
        let query = url.query_pairs().into_owned().collect::<IndexMap<_, _>>();
        let claims = json!({"iss":origin,"aud":"app","sub":"123","email":"alice@example.com","name":"Alice","exp":Utc::now().timestamp()+300,"nonce":query["nonce"]});
        *token.lock().unwrap() = sign_jws(&claims, &key, alg, None).unwrap();
        let mut h = http::HeaderMap::new();
        cookie_setter(&mut h, &r);
        let callback = t
            .get("/sso/callback/sso-corp")
            .query("state", &query["state"])
            .query("code", "code")
            .headers(&h)
            .await;
        if active {
            assert_eq!(callback.status(), 302, "{}", callback.text());
            cookie_setter(&mut session, &callback);
            let s = t.get("/get-session").headers(&session).await.json();
            assert_eq!(s["user"]["email"], "alice@example.com");
            let r = t
                .request(
                    Method::PATCH,
                    &format!("{USERS}/{}", text(&u, "id").unwrap()),
                )
                .bearer("secret")
                .json(&patch_op(
                    json!({"op":"replace","path":"active","value":false}),
                ))
                .await;
            assert_eq!(r.status(), 200);
            assert!(
                t.get("/get-session")
                    .headers(&session)
                    .await
                    .json()
                    .is_null()
            );
        } else {
            assert_eq!(callback.status(), 403, "{}", callback.text())
        }
    }
    task.abort()
}
