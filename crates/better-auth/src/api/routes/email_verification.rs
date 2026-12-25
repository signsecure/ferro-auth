//! Verifying and changing email addresses with links.

use std::time::{Duration, Instant};

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::{BASE_ERROR_CODES, Error, RawError, Result};
use better_auth_core::record;
use better_auth_core::types::{
    AsyncCallback, CreateSessionOptions, EmailLink, EndpointDef, SessionWithUser, User, UserEvent,
};
use better_auth_utils::is_valid_email;
use better_auth_utils::url::append_query_params;
use chrono::Utc;
use http::StatusCode;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Map, Value, json};

use super::builder::{Ctx, Route, bad_request, body_str, fail, query_str, redirect};
use super::session::{GetSessionOptions, get_session_from_ctx};
use crate::api::middlewares::origin_check;
use crate::api::validation::{Input, Type, object, optional, required};
use crate::cookies::set_session_cookie;
use crate::db::parse_user_output;

/// How long an unauthenticated `/send-verification-email` takes at least.
const MINIMUM_RESPONSE_TIME: Duration = Duration::from_millis(500);

const URI_COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'!')
    .remove(b'~')
    .remove(b'*')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')');

/// Escapes text the way `encodeURIComponent` does.
pub(crate) fn encode_uri_component(text: &str) -> String {
    utf8_percent_encode(text, URI_COMPONENT).to_string()
}

/// What an email verification token stands for.
#[derive(Debug, Clone, Default)]
pub struct EmailVerificationToken<'a> {
    /// The current address of the user.
    pub email: &'a str,
    /// The address the user wants to change to.
    pub update_to: Option<&'a str>,
    /// How many seconds the token is valid. Defaults to an hour.
    pub expires_in: Option<i64>,
    /// Further claims.
    pub extra: Map<String, Value>,
}

/// Signs a token that verifies an email address.
///
/// # Errors
///
/// Fails when the lifetime is out of range.
pub fn create_email_verification_token(
    secret: &str,
    token: EmailVerificationToken<'_>,
) -> Result<String> {
    let mut claims = json!({ "email": token.email.to_lowercase() });
    if let Some(update_to) = token.update_to {
        claims["updateTo"] = update_to.to_lowercase().into();
    }
    for (name, value) in token.extra {
        claims[name] = value;
    }
    let expires_in = token.expires_in.unwrap_or(3600);
    better_auth_crypto::sign_jwt(&claims, secret, expires_in).map_err(Error::other)
}

/// Signs a token with the secret and lifetime of the application.
fn sign(
    ctx: &AuthEndpointContext,
    email: &str,
    update_to: Option<&str>,
    extra: Value,
) -> Result<String> {
    let token = EmailVerificationToken {
        email,
        update_to,
        expires_in: ctx.context.options.email_verification.expires_in,
        extra: extra.as_object().cloned().unwrap_or_default(),
    };
    create_email_verification_token(&ctx.context.secret.0, token)
}

/// A link to `/verify-email`.
fn verification_link(
    ctx: &AuthEndpointContext,
    user: User,
    token: String,
    callback_url: Option<&str>,
) -> EmailLink {
    let callback_url = encode_uri_component(callback_url.unwrap_or("/"));
    let base_url = &ctx.context.base_url;
    EmailLink {
        url: format!("{base_url}/verify-email?token={token}&callbackURL={callback_url}"),
        user,
        token,
        request: ctx.request.clone(),
    }
}

/// The link that verifies the current address of `user`.
pub(crate) fn link_for(ctx: &AuthEndpointContext, user: User) -> Result<EmailLink> {
    let token = sign(ctx, &user.email, None, json!({ "userId": user.id }))?;
    Ok(verification_link(
        ctx,
        user,
        token,
        body_str(ctx, "callbackURL"),
    ))
}

/// The link that moves `user` to another address.
pub(crate) fn change_link_for(
    ctx: &AuthEndpointContext,
    user: &User,
    new_email: &str,
    request_type: &str,
) -> Result<EmailLink> {
    let extra = json!({ "requestType": request_type, "userId": user.id });
    let token = sign(ctx, &user.email, Some(new_email), extra)?;
    let callback_url = body_str(ctx, "callbackURL");
    Ok(verification_link(ctx, user.clone(), token, callback_url))
}

/// Spends the time that signing a token for a change of address takes.
pub(crate) fn simulate_change_link(
    ctx: &AuthEndpointContext,
    user: &User,
    new_email: &str,
) -> Result<()> {
    sign(
        ctx,
        &user.email,
        Some(new_email),
        json!({ "userId": user.id }),
    )
    .map(|_| ())
}

fn sender(ctx: &AuthEndpointContext) -> Result<&AsyncCallback<EmailLink>> {
    let send = ctx
        .context
        .options
        .email_verification
        .send_verification_email
        .as_ref();
    send.ok_or_else(|| {
        ctx.context
            .logger
            .error("Verification email isn't enabled.", &[]);
        bad_request(BASE_ERROR_CODES.VERIFICATION_EMAIL_NOT_ENABLED)
    })
}

/// Sends the user a link that verifies their address.
///
/// # Errors
///
/// Fails when the application cannot send emails, or when sending fails.
pub async fn send_verification_email_to(ctx: &AuthEndpointContext, user: User) -> Result<()> {
    let send = sender(ctx)?;
    // Failures have to reach the caller, so this does not run in the
    // background.
    send(link_for(ctx, user)?).await
}

/// `POST /send-verification-email`
pub fn send_verification_email() -> EndpointDef {
    Route::post("/send-verification-email")
        .operation("sendVerificationEmail")
        .describe("Send a verification email to the user")
        .input(Input::new().body(object([
            required("email", Type::Email),
            optional("callbackURL", Type::String),
        ])))
        .handle(|ctx| Box::pin(send_to_requested_address(ctx)))
}

async fn send_to_requested_address(ctx: Ctx) -> Result<Value> {
    sender(&ctx)?;
    let email = body_str(&ctx, "email").unwrap_or_default();
    let Some(session) = get_session_from_ctx(&ctx, GetSessionOptions::default()).await else {
        // Whoever asks must not learn from the response time whether the
        // address belongs to a user.
        let start = Instant::now();
        let result = send_to_unverified(&ctx, email).await;
        tokio::time::sleep(MINIMUM_RESPONSE_TIME.saturating_sub(start.elapsed())).await;
        return result.map(|()| json!({ "status": true }));
    };
    if session.user.email.to_lowercase() != email.to_lowercase() {
        return Err(bad_request(BASE_ERROR_CODES.EMAIL_MISMATCH));
    }
    if session.user.email_verified {
        return Err(bad_request(BASE_ERROR_CODES.EMAIL_ALREADY_VERIFIED));
    }
    send_verification_email_to(&ctx, session.user).await?;
    Ok(json!({ "status": true }))
}

async fn send_to_unverified(ctx: &Ctx, email: &str) -> Result<()> {
    let adapter = ctx.context.require_internal_adapter()?;
    match adapter.find_user_by_email(email, false).await? {
        Some(found) if !found.user.email_verified => {
            send_verification_email_to(ctx, found.user).await
        }
        _ => sign(ctx, email, None, json!({})).map(|_| ()),
    }
}

/// Checks the signature and lifetime of a token.
fn read_token(token: &str, secret: &str) -> std::result::Result<Value, RawError> {
    if let Some(claims) = better_auth_crypto::verify_jwt(token, secret) {
        return Ok(claims);
    }
    Err(match expired_claims(token, secret) {
        Some(()) => BASE_ERROR_CODES.TOKEN_EXPIRED,
        None => BASE_ERROR_CODES.INVALID_TOKEN,
    })
}

/// Whether a token that failed verification is authentic, but expired.
fn expired_claims(token: &str, secret: &str) -> Option<()> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let (signed, signature) = token.rsplit_once('.')?;
    let (header, payload) = signed.split_once('.')?;
    let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).ok()?).ok()?;
    let is_authentic = header["alg"] == "HS256"
        && better_auth_crypto::verify_hmac_base64url_nopad(signed, secret.as_bytes(), signature);
    if !is_authentic {
        return None;
    }
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
    let expires_at = claims.get("exp")?.as_f64()?;
    (expires_at <= Utc::now().timestamp() as f64).then_some(())
}

/// The claims of a token this module signed.
struct Claims {
    email: String,
    update_to: Option<String>,
    request_type: Option<String>,
    user_id: Option<String>,
}

impl Claims {
    fn new(claims: &Value) -> Result<Self> {
        let text = |name: &str| claims.get(name).and_then(Value::as_str).map(str::to_owned);
        let email = text("email").filter(|email| is_valid_email(email));
        Ok(Self {
            email: email.ok_or_else(|| Error::msg("The token has no valid email address."))?,
            update_to: text("updateTo").filter(|email| !email.is_empty()),
            request_type: text("requestType"),
            user_id: text("userId").filter(|id| !id.is_empty()),
        })
    }
}

/// `GET /verify-email`
pub fn verify_email() -> EndpointDef {
    Route::get("/verify-email")
        .operation("verifyEmail")
        .describe("Verify the email of the user")
        .input(Input::new().query(object([
            required("token", Type::String),
            optional("callbackURL", Type::String),
        ])))
        .with(origin_check(|ctx| {
            query_str(ctx, "callbackURL")
                .map(str::to_owned)
                .into_iter()
                .collect()
        }))
        .handle(|ctx| Box::pin(verify(ctx)))
}

/// Sends the browser on with the error, or answers with it.
fn reject(ctx: &AuthEndpointContext, error: RawError) -> Error {
    let Some(callback_url) = query_str(ctx, "callbackURL") else {
        return fail(StatusCode::UNAUTHORIZED, error);
    };
    match append_query_params(callback_url, [("error", error.code)]) {
        Ok(url) => redirect(ctx, &url),
        Err(error) => Error::other(error),
    }
}

/// Sends the browser on, or answers with `body`.
fn finish(ctx: &AuthEndpointContext, body: Value) -> Result<Value> {
    match query_str(ctx, "callbackURL") {
        Some(url) => Err(redirect(ctx, url)),
        None => Ok(body),
    }
}

async fn notify(
    ctx: &AuthEndpointContext,
    callback: Option<&AsyncCallback<UserEvent>>,
    user: &User,
) -> Result<()> {
    match callback {
        Some(callback) => {
            callback(UserEvent {
                user: user.clone(),
                request: ctx.request.clone(),
            })
            .await
        }
        None => Ok(()),
    }
}

async fn verify(ctx: Ctx) -> Result<Value> {
    let token = query_str(&ctx, "token").unwrap_or_default();
    let claims = read_token(token, &ctx.context.secret.0).map_err(|error| reject(&ctx, error))?;
    let claims = Claims::new(&claims)?;
    if let Some(new_email) = &claims.update_to {
        return change_address(&ctx, &claims, new_email).await;
    }

    let options = &ctx.context.options.email_verification;
    let adapter = ctx.context.require_internal_adapter()?;
    let Some(found) = adapter.find_user_by_email(&claims.email, false).await? else {
        return Err(reject(&ctx, BASE_ERROR_CODES.USER_NOT_FOUND));
    };
    let user = found.user;
    // A link sent to an earlier owner of the address must not verify the
    // current one. Older links do not name the user.
    if claims.user_id.is_some_and(|id| id != user.id) {
        return Err(reject(&ctx, BASE_ERROR_CODES.INVALID_TOKEN));
    }
    let done = json!({ "status": true, "user": null });
    if user.email_verified {
        return finish(&ctx, done);
    }
    notify(&ctx, options.before_email_verification.as_ref(), &user).await?;
    let changes = record! { "emailVerified" => true };
    let updated = adapter.update_user_by_email(&claims.email, changes).await?;
    notify(&ctx, options.after_email_verification.as_ref(), &updated).await?;

    if options.auto_sign_in_after_verification == Some(true) {
        let current = get_session_from_ctx(&ctx, GetSessionOptions::default()).await;
        let mut session = match current {
            Some(current) if current.user.email == claims.email => current,
            _ => {
                let options = CreateSessionOptions::default();
                let session = adapter.create_session(&user.id, options).await?;
                SessionWithUser { session, user }
            }
        };
        session.user.email_verified = true;
        set_session_cookie(&ctx, session, None).await?;
    }
    finish(&ctx, done)
}

/// Moves a user to another address, or takes the next step towards that.
async fn change_address(ctx: &Ctx, claims: &Claims, new_email: &str) -> Result<Value> {
    // A released address must not transfer links to its next owner.
    let Some(user_id) = &claims.user_id else {
        return Err(reject(ctx, BASE_ERROR_CODES.INVALID_TOKEN));
    };
    let adapter = ctx.context.require_internal_adapter()?;
    let Some(user) = adapter.find_user_by_id(user_id).await? else {
        return Err(reject(ctx, BASE_ERROR_CODES.USER_NOT_FOUND));
    };
    if user.email.to_lowercase() != claims.email {
        return Err(reject(ctx, BASE_ERROR_CODES.INVALID_TOKEN));
    }
    let session = get_session_from_ctx(ctx, GetSessionOptions::default()).await;
    if session
        .as_ref()
        .is_some_and(|session| session.user.id != user.id)
    {
        return Err(reject(ctx, BASE_ERROR_CODES.INVALID_USER));
    }

    let options = &ctx.context.options.email_verification;
    let callback_url = query_str(ctx, "callbackURL");
    let request_type = claims.request_type.as_deref();
    if request_type == Some("change-email-confirmation") {
        let extra = json!({ "requestType": "change-email-verification", "userId": user.id });
        let token = sign(ctx, &claims.email, Some(new_email), extra)?;
        if let Some(send) = &options.send_verification_email {
            let mut user = user;
            user.email = new_email.to_owned();
            let link = verification_link(ctx, user, token, callback_url);
            ctx.context.run_in_background_or_await(send(link)).await;
        }
        return finish(ctx, json!({ "status": true }));
    }

    let is_verification = request_type == Some("change-email-verification");
    // Someone who never proved the current address does not get a verified one
    // from the change.
    let email_verified = is_verification && user.email_verified;
    let changes = record! { "email" => new_email, "emailVerified" => email_verified };
    let updated = adapter.update_user(&user.id, changes).await?;
    if is_verification {
        if email_verified {
            notify(ctx, options.after_email_verification.as_ref(), &updated).await?;
        }
    } else {
        // Links without a type predate the confirmation of the old address.
        let token = EmailVerificationToken {
            email: new_email,
            extra: Map::from_iter([("userId".to_owned(), user.id.into())]),
            ..Default::default()
        };
        let token = create_email_verification_token(&ctx.context.secret.0, token)?;
        if let Some(send) = &options.send_verification_email {
            let link = verification_link(ctx, updated.clone(), token, callback_url);
            ctx.context.run_in_background_or_await(send(link)).await;
        }
    }
    // The link proves that the new inbox belongs to the user, not that this
    // browser does. It updates a session, but does not start one.
    if let Some(mut session) = session {
        session.user.email = new_email.to_owned();
        session.user.email_verified = email_verified;
        set_session_cookie(ctx, session, None).await?;
    }
    let user = parse_user_output(&ctx.context.options, &updated)?;
    finish(ctx, json!({ "status": true, "user": user }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "a-secret-that-is-long-enough-for-tests";

    fn token(expires_in: i64) -> String {
        let token = EmailVerificationToken {
            email: "Ada@Example.com",
            expires_in: Some(expires_in),
            ..Default::default()
        };
        create_email_verification_token(SECRET, token).unwrap()
    }

    #[test]
    fn tells_expired_tokens_from_invalid_ones() {
        let claims = read_token(&token(60), SECRET).unwrap();
        assert_eq!(claims["email"], "ada@example.com");
        assert_eq!(
            read_token(&token(-60), SECRET).unwrap_err().code,
            "TOKEN_EXPIRED"
        );
        for invalid in ["", "a.b.c", &token(-60)[1..]] {
            assert_eq!(
                read_token(invalid, SECRET).unwrap_err().code,
                "INVALID_TOKEN"
            );
        }
        let error = read_token(&token(-60), "another-secret").unwrap_err();
        assert_eq!(error.code, "INVALID_TOKEN");
    }

    #[test]
    fn escapes_like_javascript() {
        assert_eq!(
            encode_uri_component("/a b?c=d&e='f'"),
            "%2Fa%20b%3Fc%3Dd%26e%3D'f'"
        );
    }
}
