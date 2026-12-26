use crate::common::*;
#[derive(Clone)]
pub struct OneTimeTokenPlugin {
    /// Lifetime in minutes.
    pub expires_in: i64,
    pub disable_client_request: bool,
    pub disable_set_session_cookie: bool,
    pub set_ott_header_on_new_session: bool,
    pub store_token: Storage,
    pub generate_token: Option<AsyncCallback<SessionWithUser, String>>,
}
impl Default for OneTimeTokenPlugin {
    fn default() -> Self {
        Self {
            expires_in: 3,
            disable_client_request: false,
            disable_set_session_cookie: false,
            set_ott_header_on_new_session: false,
            store_token: Storage::Plain,
            generate_token: None,
        }
    }
}
impl OneTimeTokenPlugin {
    async fn key(&self, token: &str) -> Result<String> {
        Ok(format!(
            "one-time-token:{}",
            self.store_token.index(token).await?
        ))
    }
    async fn generate(&self, c: &Ctx, s: SessionWithUser) -> Result<Option<String>> {
        let value = match &self.store_token {
            Storage::Encrypted | Storage::CustomEncryption { .. } => {
                self.store_token.store(c, &s.session.token).await?
            }
            _ => s.session.token.clone(),
        };
        let token = match &self.generate_token {
            Some(f) => f(s).await?,
            None => generate_id(None),
        };
        Ok(
            save(c, &self.key(&token).await?, &value, self.expires_in * 60)
                .await?
                .then_some(token),
        )
    }
}
impl Plugin for OneTimeTokenPlugin {
    fn id(&self) -> &str {
        "one-time-token"
    }
    fn endpoints(&self) -> Routes {
        Routes::from([
            (
                "generateOneTimeToken".into(),
                route(self, "GET /one-time-token/generate", |p, c| async move {
                    let s = active_session(&c).await?;
                    if p.disable_client_request && c.request.is_some() {
                        return Err(bad(RawError::new(
                            "BAD_REQUEST",
                            "Client requests are disabled",
                        )));
                    }
                    Ok(json!({"token":p.generate(&c,s).await?.ok_or_else(failed_verification)?}))
                }),
            ),
            (
                "verifyOneTimeToken".into(),
                route(self, "/one-time-token/verify", |p, c| async move {
                    let key = p.key(field(&c, "token")?).await?;
                    let v = db(&c)?
                        .consume_verification_value(&key)
                        .await?
                        .ok_or_else(|| bad(BASE.INVALID_TOKEN))?;
                    let token = match p.store_token {
                        Storage::Encrypted | Storage::CustomEncryption { .. } => p
                            .store_token
                            .read(&c, &v.value)
                            .await?
                            .ok_or_else(invalid)?,
                        _ => v.value,
                    };
                    let s = db(&c)?
                        .find_session(&token)
                        .await?
                        .filter(|s| s.session.expires_at > Utc::now())
                        .ok_or_else(|| {
                            bad(RawError::new("SESSION_NOT_FOUND", "Session not found"))
                        })?;
                    if !p.disable_set_session_cookie {
                        Box::pin(cookies::set_session_cookie(&c, s.clone(), None)).await?
                    }
                    output(&c, &s)
                }),
            ),
        ])
    }
    fn hooks(&self) -> PluginHooks {
        PluginHooks {
            after: vec![hook(self, &[], |p, c| async move {
                if p.set_ott_header_on_new_session
                    && let Some(s) = c.new_session()
                    && let Some(t) = p.generate(&c, s).await?
                {
                    expose(&c, "set-ott", &t)?
                }
                Ok(Outcome::Continue)
            })],
            ..Default::default()
        }
    }
}
