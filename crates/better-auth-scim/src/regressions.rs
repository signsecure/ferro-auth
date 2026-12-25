use super::*;
use better_auth::api::ApiInput;
use std::sync::atomic::{AtomicUsize, Ordering};

fn resource(v: &Value) -> String {
    format!("{USERS}/{}", text(v, "id").unwrap())
}

async fn session_count(t: &TestInstance, email: &str, create: bool) -> u64 {
    let ctx = t.auth.context().await.unwrap();
    let internal = ctx.require_internal_adapter().unwrap();
    let id = internal
        .find_user_by_email(email, false)
        .await
        .unwrap()
        .unwrap()
        .user
        .id;
    if create {
        internal
            .create_session(&id, Default::default())
            .await
            .unwrap();
    }
    ctx.adapter
        .count(WhereArgs::new("session", [Where::eq("userId", id)]))
        .await
        .unwrap()
}

#[tokio::test]
async fn reused_external_id_delete() {
    let t = instance(options()).await;
    let a = t
        .post(
            USERS,
            json!({"schemas":[USER],"userName":"a@example.com","externalId":"1"}),
        )
        .bearer("secret")
        .await
        .json();
    assert_eq!(
        t.request(Method::DELETE, &resource(&a))
            .bearer("secret")
            .await
            .status(),
        204
    );
    let b = t
        .post(USERS, json!({"schemas":[USER],"userName":"b@example.com"}))
        .bearer("secret")
        .await
        .json();
    let path = resource(&b);
    assert_eq!(session_count(&t, "b@example.com", true).await, 1);
    let r = t
        .request(Method::PATCH, &path)
        .bearer("secret")
        .json(&patch_op(
            json!({"op":"replace","path":"externalId","value":"1"}),
        ))
        .await;
    assert_eq!(r.status(), 200, "{}", r.text());
    assert_eq!(
        t.request(Method::DELETE, &path)
            .bearer("secret")
            .await
            .status(),
        204
    );
    assert_eq!(t.get(&path).bearer("secret").await.status(), 404);
    assert_eq!(session_count(&t, "b@example.com", false).await, 0);
    let mut restored = user();
    restored["externalId"] = "1".into();
    restored["userName"] = "b@example.com".into();
    assert_eq!(t.post(USERS, restored).bearer("secret").await.status(), 201);
}

#[tokio::test]
async fn remove_members_value() {
    let t = instance(options()).await;
    let a = create(&t).await;
    let b = t
        .post(USERS, json!({"schemas":[USER],"userName":"b@example.com"}))
        .bearer("secret")
        .await
        .json();
    let mut g = group(text(&a, "id").unwrap());
    g["members"]
        .as_array_mut()
        .unwrap()
        .push(json!({"value":b["id"]}));
    let group = t.post(GROUPS, g).bearer("secret").await.json();
    let url = format!("{GROUPS}/{}", text(&group, "id").unwrap());
    let send = |v| {
        t.request(Method::PATCH, &url)
            .bearer("secret")
            .json(&patch_op(v))
    };
    for value in [json!({"value":a["id"]}), a["id"].clone(), Value::Null] {
        assert_eq!(
            send(json!({"op":"remove","path":"members","value":value}))
                .await
                .status(),
            400
        );
        assert_eq!(t.get(&url).bearer("secret").await.json(), group);
    }
    let r = send(json!({"op":"remove","path":"members","value":[{"value":a["id"]}]}))
        .await
        .json();
    assert_eq!(r["members"].as_array().unwrap().len(), 1);
    assert_eq!(r["members"][0]["value"], b["id"]);
    assert_eq!(
        send(json!({"op":"remove","path":"members"})).await.json()["members"],
        json!([])
    );
}

#[test]
fn patch_schema_parity() {
    let mut v = user();
    v["name"] = json!({"givenName":"A","familyName":"Smith"});
    v["schemas"] = json!([USER, ENTERPRISE]);
    v[ENTERPRISE] = json!({"manager":" abc "});
    v["active"] = json!(["False"]);
    let v = normalize("User", v).unwrap();
    assert_eq!(v["active"], false);
    assert_eq!(v[ENTERPRISE]["manager"], json!({"value":"abc"}));
    let v=patch("User",&v,json!({"schemas":[PATCH],"Operations":[{"op":"replace","path":"name","value":{"givenName":"B"}},{"op":"remove","path":"active"}]})).unwrap();
    assert_eq!(v["name"]["givenName"], "B");
    assert_eq!(v["name"]["familyName"], "Smith");
    assert_eq!(v["active"], true);
    assert_eq!(
        patch(
            "User",
            &v,
            patch_op(json!({"op":"replace","path":"active","value":["False"]}))
        )
        .unwrap()["active"],
        false
    );
}

#[tokio::test]
async fn shared_user_sessions() {
    let t = instance(ScimOptions {
        identity: Some(Arc::new(Link)),
        ..options()
    })
    .await;
    let a = create(&t).await;
    let b = t.post(USERS, user()).bearer("other").await.json();
    let sessions = session_count(&t, "test@test.com", true).await;
    assert!(sessions > 0);
    let r = t
        .request(Method::PATCH, &resource(&b))
        .bearer("other")
        .json(&patch_op(
            json!({"op":"replace","path":"active","value":false}),
        ))
        .await;
    assert_eq!(r.status(), 200);
    assert_eq!(session_count(&t, "test@test.com", false).await, sessions);
    assert_eq!(
        t.request(Method::DELETE, &resource(&b))
            .bearer("other")
            .await
            .status(),
        204
    );
    assert_eq!(session_count(&t, "test@test.com", false).await, sessions);
    assert_eq!(
        t.request(Method::DELETE, &resource(&a))
            .bearer("secret")
            .await
            .status(),
        204
    );
    assert_eq!(session_count(&t, "test@test.com", false).await, 0);
}

#[tokio::test]
async fn deleted_auth_users() {
    let t = instance(options()).await;
    let ctx = t.auth.context().await.unwrap();
    let delete_user = || {
        ctx.adapter.delete(WhereArgs::new(
            "user",
            [Where::eq("email", "alice@example.com")],
        ))
    };
    let a = create(&t).await;
    assert_eq!(
        t.request(Method::DELETE, &resource(&a))
            .bearer("secret")
            .await
            .status(),
        204
    );
    delete_user().await.unwrap();
    let b = create(&t).await;
    delete_user().await.unwrap();
    let path = resource(&b);
    let r = t
        .request(Method::PATCH, &path)
        .bearer("secret")
        .json(&patch_op(
            json!({"op":"replace","path":"active","value":true}),
        ))
        .await;
    let path = if r.status() == 404 {
        resource(&create(&t).await)
    } else {
        assert_eq!(r.status(), 200, "{}", r.text());
        path
    };
    assert_eq!(
        t.request(Method::DELETE, &path)
            .bearer("secret")
            .await
            .status(),
        204
    );
}

#[tokio::test]
async fn read_only_and_stable_version() {
    let t = instance(options()).await;
    let ctx = t.auth.context().await.unwrap();
    assert_eq!(t.get(USERS).bearer("secret").await.status(), 200);
    assert_eq!(
        ctx.adapter
            .count(WhereArgs::new("scimConnection", []))
            .await
            .unwrap(),
        0
    );
    let a = create(&t).await;
    let path = resource(&a);
    let get = t.get(&path).bearer("secret").await;
    let patch = t
        .request(Method::PATCH, &path)
        .json(&patch_op(
            json!({"op":"replace","path":"active","value":true}),
        ))
        .bearer("secret")
        .await;
    assert_eq!(get.header("etag"), patch.header("etag"));
    assert_eq!(patch.json(), a);
    let put = t
        .request(Method::PUT, &path)
        .json(&user())
        .bearer("secret")
        .await;
    for r in [get, patch, put] {
        assert_eq!(r.header("location"), a["meta"]["location"].as_str());
    }
}

#[tokio::test]
async fn credential_expiration_and_retirement() {
    let t = instance(ScimOptions {
        managed_secret: Some("s".repeat(32)),
        ..Default::default()
    })
    .await;
    let mut body = json!({"creationRequestId":"abcdefghijklmnop","actorId":"admin","provisioningDomainId":"corp","scopes":SCOPES,"expiresAt":Utc::now().timestamp()+3600});
    let c = t
        .call(
            "createSCIMManagedConnection",
            ApiInput::new().body(body.clone()),
        )
        .await
        .unwrap()
        .into_json();
    body["connectionId"] = c["connection"]["connectionId"].clone();
    let rotate = || {
        t.call(
            "rotateSCIMManagedCredential",
            ApiInput::new().body(body.clone()),
        )
    };
    for _ in 0..4 {
        rotate().await.unwrap();
    }
    assert!(rotate().await.is_err());
    let ctx = t.auth.context().await.unwrap();
    ctx.adapter
        .update_many(UpdateArgs::new(
            "scimProvider",
            [Where::eq("credentialId", text(&c, "credentialId").unwrap())],
            record(json!({"expiresAt":Utc::now().timestamp()-1})),
        ))
        .await
        .unwrap();
    let r = rotate().await.unwrap().into_json();
    let token = text(&r, "token").unwrap();
    assert_eq!(t.post(USERS, user()).bearer(token).await.status(), 201);
    let end = t
        .call(
            "decommissionSCIMManagedConnection",
            ApiInput::new().body(body.clone()),
        )
        .await
        .unwrap()
        .into_json();
    assert_eq!(end["processedUsers"], 1);
    assert_eq!(t.get(USERS).bearer(token).await.status(), 401);
}

struct Interrupt(AtomicUsize);
#[async_trait]
impl IdentityHooks for Interrupt {
    async fn project(
        &self,
        _: &AuthEndpointContext,
        _: &Principal,
        _: &str,
        _: Option<&Value>,
        after: Option<&Value>,
    ) -> Result<()> {
        if after.is_some_and(|v| v["active"] == false)
            && self.0.fetch_add(1, Ordering::SeqCst) == 100
        {
            return Err(invalid());
        }
        Ok(())
    }
}
#[tokio::test]
async fn resume_static_decommission() {
    let o = ScimOptions {
        identity: Some(Arc::new(Interrupt(AtomicUsize::new(0)))),
        ..options()
    };
    let t = instance(o).await;
    for i in 0..101 {
        let r = t
            .post(
                USERS,
                json!({"schemas":[USER],"userName":format!("user{i}@example.com")}),
            )
            .bearer("secret")
            .await;
        assert_eq!(r.status(), 201, "{}", r.text());
    }
    let end = || {
        t.call(
            "decommissionSCIMConnection",
            ApiInput::new().body(json!({"connectionId":"corp"})),
        )
    };
    assert!(end().await.is_err());
    assert_eq!(t.get(USERS).bearer("secret").await.status(), 401);
    let ctx = t.auth.context().await.unwrap();
    let active = || {
        ctx.adapter
            .count(WhereArgs::new("scimUser", [Where::eq("active", true)]))
    };
    assert_eq!(active().await.unwrap(), 1);
    for _ in 0..2 {
        let r = end().await.unwrap().into_json();
        assert_eq!(r["processedUsers"], 101);
        assert_eq!(r["status"], "complete");
        assert_eq!(active().await.unwrap(), 0);
    }
}
struct Retry(AtomicUsize);
#[async_trait]
impl IdentityHooks for Retry {
    async fn resolve(
        &self,
        _: &AuthEndpointContext,
        _: &Principal,
        _: &Value,
    ) -> Result<Option<String>> {
        if self.0.fetch_add(1, Ordering::SeqCst) == 0 {
            return Err(concurrent());
        }
        Ok(None)
    }
}
#[tokio::test]
async fn transient_identity_retry() {
    let t = instance(ScimOptions {
        identity: Some(Arc::new(Retry(AtomicUsize::new(0)))),
        ..options()
    })
    .await;
    create(&t).await;
    assert_eq!(
        t.get(USERS).bearer("secret").await.json()["totalResults"],
        1
    );
}
