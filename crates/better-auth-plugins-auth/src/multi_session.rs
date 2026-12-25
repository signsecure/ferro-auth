use crate::common::*;
better_auth_core::define_error_codes! { pub struct MultiSessionErrorCodes; pub const MULTI_SESSION_ERROR_CODES; {
    INVALID_SESSION_TOKEN: "Invalid session token",
}}
use MULTI_SESSION_ERROR_CODES as E;

#[derive(Clone)]
pub struct MultiSessionPlugin {
    pub maximum_sessions: usize,
}
impl Default for MultiSessionPlugin {
    fn default() -> Self {
        Self {
            maximum_sessions: 5,
        }
    }
}
fn multi(c: &Ctx, name: String) -> BetterAuthCookie {
    BetterAuthCookie {
        name,
        ..c.context.auth_cookies.session_token.clone()
    }
}
fn name(c: &Ctx, token: &str) -> String {
    format!(
        "{}_multi-{}",
        c.context.auth_cookies.session_token.name,
        token.to_ascii_lowercase()
    )
}
fn held(c: &Ctx) -> IndexMap<String, String> {
    let prefix = name(c, "");
    c.headers
        .get_all(http::header::COOKIE)
        .iter()
        .filter_map(|h| h.to_str().ok())
        .flat_map(|s| s.split(';'))
        .filter_map(|s| {
            let k = s.trim().split_once('=')?.0;
            if !k.starts_with(&prefix) {
                return None;
            }
            Some((k.to_owned(), cookies::get_signed_cookie(c, k)?))
        })
        .collect()
}
async fn sessions(c: &Ctx) -> Result<Vec<SessionWithUser>> {
    let tokens: Vec<_> = held(c).into_values().collect();
    if tokens.is_empty() {
        return Ok(vec![]);
    }
    let mut all = db(c)?.find_sessions(&tokens, true).await?;
    all.retain(|s| s.session.expires_at > Utc::now());
    all.sort_by_key(|s| tokens.iter().position(|v| v == &s.session.token));
    Ok(all)
}
fn invalid_session() -> Error {
    fail(Status::UNAUTHORIZED, E.INVALID_SESSION_TOKEN)
}
fn proof(c: &Ctx) -> Result<(BetterAuthCookie, String)> {
    let cookie = multi(c, name(c, field(c, "sessionToken")?));
    let token = cookies::get_signed_cookie(c, &cookie.name).ok_or_else(invalid_session)?;
    Ok((cookie, token))
}
impl Plugin for MultiSessionPlugin {
    fn id(&self) -> &str {
        "multi-session"
    }
    fn error_codes(&self) -> &[RawError] {
        MultiSessionErrorCodes::ALL
    }
    fn endpoints(&self) -> Routes {
        Routes::from([
            (
                "listDeviceSessions".into(),
                route(
                    self,
                    "GET /multi-session/list-device-sessions",
                    |_, c| async move {
                        let mut seen = std::collections::HashSet::new();
                        let mut out = vec![];
                        for s in sessions(&c).await? {
                            if seen.insert(s.user.id.clone()) {
                                out.push(output(&c, &s)?)
                            }
                        }
                        Ok(Value::Array(out))
                    },
                ),
            ),
            (
                "setActiveSession".into(),
                route(self, "/multi-session/set-active", |_, c| async move {
                    let (cookie, token) = proof(&c)?;
                    let Some(s) = db(&c)?
                        .find_session(&token)
                        .await?
                        .filter(|s| s.session.expires_at > Utc::now())
                    else {
                        cookies::expire_cookie(&c, &cookie)?;
                        return Err(invalid_session());
                    };
                    let out = output(&c, &s)?;
                    Box::pin(cookies::set_session_cookie(&c, s, None)).await?;
                    Ok(out)
                }),
            ),
            (
                "revokeDeviceSession".into(),
                route(self, "/multi-session/revoke", |_, c| async move {
                    let active = active_session(&c).await?;
                    let (cookie, token) = proof(&c)?;
                    db(&c)?.delete_session(&token).await?;
                    cookies::expire_cookie(&c, &cookie)?;
                    if active.session.token == token {
                        if let Some(s) = sessions(&c)
                            .await?
                            .into_iter()
                            .find(|s| s.session.token != token)
                        {
                            Box::pin(cookies::set_session_cookie(&c, s, None)).await?
                        } else {
                            cookies::delete_session_cookie(&c, false)?
                        }
                    }
                    Ok(json!({"status":true}))
                }),
            ),
        ])
    }
    fn hooks(&self) -> PluginHooks {
        PluginHooks {
            after: vec![hook(self, &[], |p, c| async move {
                let mut old = held(&c);
                let mut remove = vec![];
                if c.path == "/sign-out" {
                    for (k, t) in old {
                        cookies::expire_cookie(&c, &multi(&c, k))?;
                        remove.push(t)
                    }
                } else if let Some(s) = c.new_session() {
                    let k = name(&c, &s.session.token);
                    if old.contains_key(&k) || old.values().any(|t| *t == s.session.token) {
                        return Ok(Outcome::Continue);
                    }
                    for prior in sessions(&c).await? {
                        if prior.user.id == s.user.id {
                            let token = prior.session.token;
                            old.retain(|_, t| *t != token);
                            cookies::expire_cookie(&c, &multi(&c, name(&c, &token)))?;
                            remove.push(token)
                        }
                    }
                    if old.len() < p.maximum_sessions {
                        cookies::set_signed_cookie(&c, &multi(&c, k), &s.session.token)?
                    }
                }
                if !remove.is_empty() {
                    db(&c)?.delete_sessions(&remove).await?
                }
                Ok(Outcome::Continue)
            })],
            ..Default::default()
        }
    }
}
