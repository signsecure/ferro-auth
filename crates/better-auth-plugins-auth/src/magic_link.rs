use crate::common::*;
use url::Url;
#[derive(Clone)]
pub struct MagicLinkPlugin {
    /// Link lifetime in seconds.
    pub expires_in: i64,
    /// Kept for compatibility. Links are always consumed once.
    pub allowed_attempts: Option<f64>,
    pub disable_sign_up: bool,
    pub store_token: Storage,
    pub generate_token: Option<AsyncCallback<String, String>>,
    pub send_magic_link: AsyncCallback<Delivery>,
    pub rate_limit: RateLimitRule,
}
impl MagicLinkPlugin {
    pub fn new(send_magic_link: AsyncCallback<Delivery>) -> Self {
        Self {
            expires_in: 300,
            allowed_attempts: None,
            disable_sign_up: false,
            store_token: Storage::Plain,
            generate_token: None,
            send_magic_link,
            rate_limit: RateLimitRule { window: 60, max: 5 },
        }
    }
    async fn key(&self, t: &str) -> Result<String> {
        Ok(format!("magic-link:{}", self.store_token.index(t).await?))
    }
    async fn send(self, c: Shared) -> Result<Value> {
        let e = email(&c, "email")?;
        let t = match self.generate_token.as_ref() {
            Some(f) => f(e.clone()).await?,
            None => generate_id(None),
        };
        let mut v = json!({"type":"magic-link","email":e});
        if let Some(n) = c.body.get("name") {
            if !n.is_string() {
                return Err(invalid());
            }
            v["name"] = n.clone()
        }
        if !save(&c, &self.key(&t).await?, &v.to_string(), self.expires_in).await? {
            return Err(failed_verification());
        }
        let mut url = Url::parse(&format!(
            "{}/magic-link/verify",
            c.context.base_url.trim_end_matches('/')
        ))
        .map_err(Error::other)?;
        url.query_pairs_mut()
            .append_pair("token", &t)
            .append_pair("callbackURL", c.body["callbackURL"].as_str().unwrap_or("/"));
        for key in ["newUserCallbackURL", "errorCallbackURL"] {
            if let Some(v) = c.body[key].as_str() {
                url.query_pairs_mut().append_pair(key, v);
            }
        }
        let mut data = Delivery::new(&c, &e, t, "magic-link");
        data.url = Some(url.into());
        (self.send_magic_link)(data).await?;
        Ok(json!({"status":true}))
    }
    async fn verify(self, c: Shared) -> Result<Value> {
        let q = |k: &str| {
            c.query
                .get(k)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        };
        let base = Url::parse(&c.context.base_url).map_err(Error::other)?;
        let callback = q("callbackURL").unwrap_or("/");
        let target = |s: &str| base.join(s).map_err(Error::other);
        let success = target(callback)?;
        let new_user = target(q("newUserCallbackURL").unwrap_or(callback))?;
        let failure = target(q("errorCallbackURL").unwrap_or(callback))?;
        let redirect = |url: Url| -> Result<Value> {
            c.set_header(
                http::header::LOCATION,
                url.as_str().parse().map_err(Error::other)?,
            );
            c.set_status(Status::FOUND);
            Ok(Value::Null)
        };
        let reject = |code: &str, desc: Option<&str>| {
            let mut url = failure.clone();
            url.query_pairs_mut().append_pair("error", code);
            if let Some(m) = desc {
                url.query_pairs_mut().append_pair("error_description", m);
            }
            redirect(url)
        };
        let key = self.key(q("token").ok_or_else(invalid)?).await?;
        let adapter = db(&c)?;
        if adapter
            .find_verification_value(&key)
            .await?
            .and_then(parse)
            .is_none()
        {
            return reject("INVALID_TOKEN", None);
        }
        let Some((email, name)) = adapter
            .consume_verification_value(&key)
            .await?
            .and_then(parse)
        else {
            return reject("INVALID_TOKEN", None);
        };
        let found = adapter.find_user_by_email(&email, false).await?;
        let new = found.is_none();
        let user = match found {
            Some(u) => promote(&c, u.user).await?,
            None if self.disable_sign_up => return reject("new_user_signup_disabled", None),
            None => match create_user(
                &c,
                record! {"email"=>email,"name"=>name,"emailVerified"=>true},
                ValidateUserInfoMethod::MagicLink,
            )
            .await
            {
                Ok(u) => u,
                Err(e) => {
                    if let Some(a) = e.as_api_error()
                        && let Some(code) = a.code()
                    {
                        return reject(code, Some(a.message()));
                    }
                    return Err(e);
                }
            },
        };
        let s = issue(&c, user, false).await?;
        if q("callbackURL").is_some() {
            return redirect(if new { new_user } else { success });
        }
        let mut data = output(&c, &s)?;
        data["token"] = s.session.token.into();
        Ok(data)
    }
}
fn parse(v: Verification) -> Option<(String, String)> {
    let value: Value = serde_json::from_str(&v.value).ok()?;
    let email = value["email"].as_str()?;
    if value["type"] != "magic-link"
        || !better_auth_utils::is_valid_email(email)
        || value
            .as_object()?
            .keys()
            .any(|k| !matches!(k.as_str(), "type" | "email" | "name"))
    {
        return None;
    }
    let name = match value.get("name") {
        None => "",
        Some(n) => n.as_str()?,
    };
    Some((email.into(), name.into()))
}
#[async_trait::async_trait]
impl Plugin for MagicLinkPlugin {
    async fn init(&self, c: &AuthContext) -> Result<PluginInit> {
        if self.allowed_attempts.is_some_and(|n| n != 1.) {
            c.logger.warn(
                "Magic Link ignores allowedAttempts. Each link is single-use.",
                &[],
            );
        }
        Ok(PluginInit::default())
    }
    fn id(&self) -> &str {
        "magic-link"
    }
    fn endpoints(&self) -> Routes {
        let mut verify = route(self, "GET /magic-link/verify", Self::verify);
        verify
            .middlewares
            .push(better_auth::api::middlewares::origin_check(|c| {
                ["callbackURL", "newUserCallbackURL", "errorCallbackURL"]
                    .into_iter()
                    .filter_map(|key| c.query.get(key)?.as_str().map(str::to_owned))
                    .collect()
            }));
        Routes::from([
            (
                "signInMagicLink".into(),
                route(self, "/sign-in/magic-link", Self::send),
            ),
            ("magicLinkVerify".into(), verify),
        ])
    }
    fn rate_limit(&self) -> Vec<PluginRateLimitRule> {
        limit(
            &["/sign-in/magic-link", "/magic-link/verify"],
            self.rate_limit.window,
            self.rate_limit.max,
        )
    }
}
