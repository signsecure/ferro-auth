use super::super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use better_auth_core::{db::SecondaryStorage, error::Result};
use sha2::{Digest, Sha256};

async fn purpose(case: &str) {
    let i = Inbox::default();
    let mut p = MagicLinkPlugin::new(i.send());
    let oauth = case.starts_with("collision")
        || case.starts_with("global")
        || case.starts_with("override")
        || case == "link";
    let hash_token = case.starts_with("global")
        || case.starts_with("override")
        || matches!(case, "legacy_hashed" | "legacy_override" | "hashed");
    p.store_token = if hash_token {
        Storage::Hashed
    } else if case == "custom" {
        custom_hash()
    } else {
        Storage::Plain
    };
    let mut o = options(p);
    if case.ends_with("_cache") {
        secondary(&mut o);
    }
    let mut config: StoreIdentifierConfig = StoreIdentifierOption::Hashed.into();
    if case == "legacy" {
        config.default = StoreIdentifierOption::Plain;
    }
    if case.contains("override") {
        config.default = StoreIdentifierOption::Plain;
        for k in ["auth-state:", "magic-link:"] {
            config
                .overrides
                .insert(k.into(), StoreIdentifierOption::Hashed);
        }
    }
    if case.starts_with("collision") {
        config.default =
            StoreIdentifierOption::Custom(AsyncCallback::from_async(|s: String| async move {
                Ok(s.split_once(':').map_or(s.as_str(), |(_, s)| s).to_owned())
            }))
    }
    o.verification.store_identifier = Some(config);
    let t = Box::pin(get_test_instance(o)).await;
    let email = "new@example.org";
    let name = "2020-02-20T00:00:00.000Z";
    let (token, k) = if oauth {
        let response = if case == "link" {
            let s = t.sign_in_with_test_user().await;
            ok(&t
                .post(
                    "/link-social",
                    json!({"provider":"google","callbackURL":"/callback","disableRedirect":true}),
                )
                .headers(&s.headers)
                .await)
        } else {
            api(&t,"signInSocial",json!({"provider":"github","disableRedirect":true,"additionalData":{"type":"magic-link","email":t.test_user.email}})).await
        };
        let url = url::Url::parse(response["url"].as_str().unwrap()).unwrap();
        let state = url
            .query_pairs()
            .find(|(k, _)| k == "state")
            .unwrap()
            .1
            .into_owned();
        let k = format!("auth-state:{state}");
        assert!(stored(&t, &state).await.is_none() || case.starts_with("collision"));
        (state, k)
    } else {
        let token = "abc";
        let indexed = if hash_token {
            URL_SAFE_NO_PAD.encode(Sha256::digest(token))
        } else {
            token.to_owned()
        };
        let k = if case.starts_with("legacy") {
            indexed
        } else {
            format!("magic-link:{indexed}")
        };
        let value = match case {
            "malformed" => "{".into(),
            "wrong" => json!({"type":"oauth","email":email}).to_string(),
            _ if case.starts_with("legacy") => json!({"email":email}).to_string(),
            _ => json!({"type":"magic-link","email":email,"name":name,"state":"other"}).to_string(),
        };
        seed(&t, &k, &value).await;
        (token.to_owned(), k)
    };
    let original = stored(&t, &k).await.unwrap();
    let r = t.get("/magic-link/verify").query("token", &token).await;
    assert!(r.is_redirect());
    assert!(r.location().contains("INVALID_TOKEN"));
    assert_eq!(stored(&t, &k).await.unwrap().value, original.value);
    for account in [t.test_user.email.as_str(), email] {
        ok(&t
            .post("/sign-in/magic-link", json!({"email":account,"name":name}))
            .await);
        let code = i.code();
        let index = if hash_token {
            URL_SAFE_NO_PAD.encode(Sha256::digest(&code))
        } else if case == "custom" {
            format!("hash:{code}")
        } else {
            code.clone()
        };
        let row = stored(&t, &format!("magic-link:{index}")).await.unwrap();
        let record: Value = serde_json::from_str(&row.value).unwrap();
        assert_eq!(
            record,
            json!({"email":account,"type":"magic-link","name":name})
        );
        let data = ok(&t.get("/magic-link/verify").query("token", &code).await);
        assert_eq!(data["user"]["emailVerified"], true);
        assert_eq!(data["user"]["email"], account);
        if account == email {
            assert_eq!(data["user"]["name"], name);
        }
    }
}
cases!(purpose,
    collision: "collision",
    cache_collision: "collision_cache",
    global: "global",
    cache_global: "global_cache",
    overrides: "override",
    cache_overrides: "override_cache",
    date_name: "date",
    date_in_cache: "date_cache",
    wrong_purpose: "wrong",
    malformed: "malformed",
    legacy: "legacy",
    legacy_hashed: "legacy_hashed",
    legacy_overrides: "legacy_override",
    hashed_tokens: "hashed",
    custom_tokens: "custom",
    plain_tokens: "plain",
    link_social_state: "link",
);

// Simulate a replacement between the initial purpose check and the atomic read.
struct Swapped(better_auth_adapters::MemorySecondaryStorage);
#[async_trait::async_trait]
impl SecondaryStorage for Swapped {
    async fn get(&self, key: &str) -> Result<Option<String>> {
        self.0.get(key).await
    }
    async fn get_and_delete(&self, key: &str) -> Result<Option<String>> {
        let Some(s) = self.0.get_and_delete(key).await? else {
            return Ok(None);
        };
        if !key.contains("magic-link:") {
            return Ok(Some(s));
        }
        let mut v: Value = serde_json::from_str(&s).unwrap();
        let mut data: Value = serde_json::from_str(v["value"].as_str().unwrap()).unwrap();
        data["callbackURL"] = json!("/dashboard");
        v["value"] = json!(data.to_string());
        Ok(Some(v.to_string()))
    }
    async fn increment(&self, key: &str, ttl: u64) -> Result<u64> {
        self.0.increment(key, ttl).await
    }
    async fn set(&self, key: &str, value: &str, ttl: Option<u64>) -> Result<()> {
        self.0.set(key, value, ttl).await
    }
    async fn delete(&self, key: &str) -> Result<()> {
        self.0.delete(key).await
    }
}

#[tokio::test]
async fn revalidates_consumed_value() {
    let i = Inbox::default();
    let mut o = options(MagicLinkPlugin::new(i.send()));
    o.secondary_storage = Some(Arc::new(Swapped(
        better_auth_adapters::MemorySecondaryStorage::new(),
    )));
    let t = Box::pin(get_test_instance(o)).await;
    ok(&t
        .post("/sign-in/magic-link", json!({"email":t.test_user.email}))
        .await);
    let r = t.get("/magic-link/verify").query("token", &i.code()).await;
    assert!(r.is_redirect());
    assert!(r.location().contains("INVALID_TOKEN"));
    assert!(r.header("set-auth-token").is_none());
    assert!(
        stored(&t, &format!("magic-link:{}", i.code()))
            .await
            .is_none()
    );
}
