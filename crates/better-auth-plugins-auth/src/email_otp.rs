//! Email verification, sign-in, recovery and authenticated email changes.
use crate::{common::*, otp};
better_auth_core::define_error_codes! { pub struct EmailOtpErrorCodes; pub const EMAIL_OTP_ERROR_CODES; {
    OTP_EXPIRED: "OTP expired",
    INVALID_OTP: "Invalid OTP",
    TOO_MANY_ATTEMPTS: "Too many attempts",
}}
use EMAIL_OTP_ERROR_CODES as E;

#[derive(Clone)]
pub struct EmailOtpPlugin {
    pub send_verification_otp: AsyncCallback<Delivery>,
    pub generate_otp: Option<AsyncCallback<(String, String), String>>,
    pub store_otp: Storage,
    pub otp_length: usize,
    pub allowed_attempts: u32,
    /// Code lifetime in seconds.
    pub expires_in: i64,
    pub disable_sign_up: bool,
    pub send_verification_on_sign_up: bool,
    pub override_default_email_verification: bool,
    pub reuse: bool,
    pub change_email: bool,
    pub verify_current_email: bool,
    pub rate_limit: RateLimitRule,
}
fn key(kind: &str, e: &str) -> String {
    format!("{kind}-otp-{e}")
}
fn purpose(t: &str) -> Result<&str> {
    match t {
        "email-verification" | "sign-in" | "forget-password" | "change-email" => Ok(t),
        _ => Err(invalid()),
    }
}
fn success() -> Value {
    json!({"success":true})
}
impl EmailOtpPlugin {
    pub fn new(send_verification_otp: AsyncCallback<Delivery>) -> Self {
        Self {
            send_verification_otp,
            generate_otp: None,
            store_otp: Storage::Plain,
            otp_length: 6,
            allowed_attempts: 3,
            expires_in: 300,
            disable_sign_up: false,
            send_verification_on_sign_up: false,
            override_default_email_verification: false,
            reuse: false,
            change_email: false,
            verify_current_email: false,
            rate_limit: RateLimitRule { window: 60, max: 3 },
        }
    }
    async fn make(
        &self,
        c: &Ctx,
        e: &str,
        t: &str,
        id: &str,
        reuse: bool,
    ) -> Result<Option<String>> {
        let db = db(c)?;
        if reuse
            && self.reuse
            && let Some(v) = db.find_verification_value(id).await?
            && v.expires_at > Utc::now()
        {
            let (stored, attempts) = otp::parts(&v.value);
            if attempts < self.allowed_attempts
                && let Some(code) = self.store_otp.read(c, stored).await?
                && db
                    .update_verification_by_identifier(
                        id,
                        record! {"expiresAt"=>Utc::now()+Duration::seconds(self.expires_in)},
                    )
                    .await?
                    .is_some()
            {
                return Ok(Some(code));
            }
        }
        let code = match &self.generate_otp {
            Some(f) => f((e.into(), t.into())).await?,
            None => otp::digits(self.otp_length)?,
        };
        otp::issue_code(
            c,
            id,
            code,
            &self.store_otp,
            self.expires_in,
            self.allowed_attempts,
        )
        .await
    }
    async fn send(&self, c: &Shared, e: &str, t: &str, signup: bool) -> Result<Value> {
        if t == "change-email" {
            return Err(ApiError::with_message(Status::BAD_REQUEST, "Invalid OTP type").into());
        }
        let id = key(t, e);
        let code = self.make(c, e, t, &id, !signup).await?;
        let allow = t == "sign-in" && !self.disable_sign_up;
        let user = db(c)?.find_user_by_email(e, false).await?;
        if !allow && user.is_none() {
            db(c)?.delete_verification_by_identifier(&id).await?;
            return Ok(success());
        }
        if let Some(code) = code {
            self.deliver(c, user.as_ref().map_or(e, |u| &u.user.email), t, code)
                .await
        } else if allow {
            return Err(failed_verification());
        }
        Ok(success())
    }
    async fn deliver(&self, c: &Shared, e: &str, t: &str, code: String) {
        c.context
            .run_in_background_or_await((self.send_verification_otp)(Delivery::new(c, e, code, t)))
            .await
    }
    fn challenge(&self, c: &Ctx, e: &str, t: &str) -> Result<otp::Challenge> {
        Ok(otp::Challenge {
            key: key(t, e),
            code: field(c, "otp")?.into(),
            storage: self.store_otp.clone(),
            allowed: self.allowed_attempts,
            phone: false,
        })
    }
    async fn update(c: &Ctx, user: User, e: &str) -> Result<User> {
        let opts = &c.context.options.email_verification;
        if let Some(f) = &opts.before_email_verification {
            f(otp::event(c, user.clone())).await?
        }
        let u = db(c)?
            .update_user(&user.id, record! {"email"=>e,"emailVerified"=>true})
            .await?;
        if let Some(f) = &opts.after_email_verification {
            f(otp::event(c, u.clone())).await?
        }
        Ok(u)
    }
    async fn change(&self, c: &Shared) -> Result<Value> {
        let mut s = session(c).await?;
        if !self.change_email {
            return Err(ApiError::with_message(
                Status::BAD_REQUEST,
                "Change email with OTP is disabled",
            )
            .into());
        }
        let e = email(c, "newEmail")?;
        let current = s.user.email.to_lowercase();
        if current == e {
            return Err(ApiError::with_message(Status::BAD_REQUEST, "Email is the same").into());
        }
        let target = format!("{}:{e}", s.user.id);
        if c.path == "/email-otp/request-email-change" {
            if self.verify_current_email {
                if c.body["otp"].as_str().is_none_or(str::is_empty) {
                    return Err(ApiError::with_message(
                        Status::BAD_REQUEST,
                        "OTP is required to verify current email",
                    )
                    .into());
                }
                self.challenge(c, &current, "email-verification")?
                    .verify(c, false)
                    .await?
            }
            let id = key("change-email", &target);
            let code = self.make(c, &e, "change-email", &id, false).await?;
            if db(c)?.find_user_by_email(&e, false).await?.is_some() {
                db(c)?.delete_verification_by_identifier(&id).await?
            } else if let Some(code) = code {
                self.deliver(c, &e, "change-email", code).await
            }
        } else {
            self.challenge(c, &target, "change-email")?
                .verify(c, false)
                .await?;
            if db(c)?.find_user_by_email(&e, false).await?.is_some() {
                return Err(
                    ApiError::with_message(Status::BAD_REQUEST, "Email already in use").into(),
                );
            }
            s.user = Self::update(c, s.user, &e).await?;
            Box::pin(cookies::set_session_cookie(c, s, None)).await?;
        }
        Ok(success())
    }
    async fn handle(self, c: Shared) -> Result<Value> {
        let path = c.path.as_str();
        if matches!(
            path,
            "/email-otp/request-email-change" | "/email-otp/change-email"
        ) {
            return Box::pin(self.change(&c)).await;
        }
        let e = email(&c, "email")?;
        let t = match path {
            "/email-otp/send-verification-otp" | "/email-otp/check-verification-otp" => {
                purpose(field(&c, "type")?)?
            }
            "/email-otp/verify-email" => "email-verification",
            "/sign-in/email-otp" => "sign-in",
            _ => "forget-password",
        };
        if matches!(
            path,
            "/email-otp/send-verification-otp"
                | "/email-otp/request-password-reset"
                | "/forget-password/email-otp"
        ) {
            return Box::pin(self.send(&c, &e, t, false)).await;
        }
        let reset = path == "/email-otp/reset-password";
        if reset {
            otp::checked_password(&c, "password")?;
        }
        let ch = self.challenge(&c, &e, t)?;
        let check = path == "/email-otp/check-verification-otp";
        Box::pin(ch.verify(&c, check || reset)).await?;
        let user = db(&c)?.find_user_by_email(&e, false).await?.map(|r| r.user);
        if path == "/sign-in/email-otp" {
            let u = match user {
                Some(u) => promote(&c, u).await?,
                None if self.disable_sign_up => return Err(bad(E.INVALID_OTP)),
                None => {
                    let mut data = otp::additional(&c, &["email", "otp", "name", "image"]).await?;
                    data.extend(record!{"email"=>e,"emailVerified"=>true,"name"=>c.body["name"].as_str().unwrap_or_default()});
                    if let Some(image) = c.body["image"].as_str() {
                        data.insert("image".into(), image.into());
                    }
                    create_user(&c, data, ValidateUserInfoMethod::EmailOtp).await?
                }
            };
            return signed_in(&c, &issue(&c, u, false).await?);
        }
        let mut user = user.ok_or_else(|| bad(BASE.USER_NOT_FOUND))?;
        if check {
            return Ok(success());
        }
        if reset {
            Box::pin(otp::reset(&c, user, field(&c, "password")?, Some(ch), true)).await?;
            return Ok(success());
        }
        let mut token = None;
        if !user.email_verified {
            user = Self::update(&c, user, &e).await?;
            if c.context
                .options
                .email_verification
                .auto_sign_in_after_verification
                == Some(true)
            {
                token = Some(issue(&c, user.clone(), false).await?.session.token)
            } else if let Ok(mut current) = session(&c).await
                && current.user.id == user.id
            {
                current.user = user.clone();
                let short = cookies::get_signed_cookie(
                    &c,
                    &c.context.auth_cookies.dont_remember_token.name,
                )
                .is_some();
                Box::pin(cookies::set_cookie_cache(&c, &current, short)).await?
            }
        }
        Ok(json!({"status":true,"token":token,"user":parse_user_output(&c.context.options,&user)?}))
    }
}
#[async_trait::async_trait]
impl Plugin for EmailOtpPlugin {
    fn id(&self) -> &str {
        "email-otp"
    }
    fn error_codes(&self) -> &[RawError] {
        EmailOtpErrorCodes::ALL
    }
    fn rate_limit(&self) -> Vec<PluginRateLimitRule> {
        limit(
            &[
                "/email-otp/",
                "/sign-in/email-otp",
                "/forget-password/email-otp",
            ],
            self.rate_limit.window,
            self.rate_limit.max,
        )
    }
    async fn init(&self, _: &AuthContext) -> Result<PluginInit> {
        if !self.override_default_email_verification {
            return Ok(PluginInit::default());
        }
        let mut opts = PartialBetterAuthOptions::default();
        let p = self.clone();
        opts.email_verification.send_verification_email =
            Some(AsyncCallback::from_async(move |link: EmailLink| {
                let p = p.clone();
                async move {
                    let ctx = better_auth_core::context::current_endpoint_context()?;
                    Box::pin(p.send(&ctx, &link.user.email, "email-verification", false)).await?;
                    Ok(())
                }
            }));
        Ok(PluginInit {
            options: Some(opts),
            ..Default::default()
        })
    }
    fn hooks(&self) -> PluginHooks {
        if !self.send_verification_on_sign_up || self.override_default_email_verification {
            return PluginHooks::default();
        }
        let mut signup = hook(self, &[], |p, c| async move {
            if let Some(Ok(EndpointResponse::Json(v))) = &c.returned
                && let Some(e) = v["user"]["email"].as_str()
            {
                Box::pin(p.send(&c.endpoint, e, "email-verification", true)).await?;
            }
            Ok(Outcome::Continue)
        });
        signup.matcher = Callback(Arc::new(|c: &Hook| c.path.starts_with("/sign-up")));
        PluginHooks {
            after: vec![signup],
            ..Default::default()
        }
    }
    fn endpoints(&self) -> Routes {
        let mut routes = Routes::new();
        for (name, path) in [
            ("sendVerificationOTP", "/email-otp/send-verification-otp"),
            ("checkVerificationOTP", "/email-otp/check-verification-otp"),
            ("verifyEmailOTP", "/email-otp/verify-email"),
            ("signInEmailOTP", "/sign-in/email-otp"),
            (
                "requestPasswordResetEmailOTP",
                "/email-otp/request-password-reset",
            ),
            ("forgetPasswordEmailOTP", "/forget-password/email-otp"),
            ("resetPasswordEmailOTP", "/email-otp/reset-password"),
            (
                "requestEmailChangeEmailOTP",
                "/email-otp/request-email-change",
            ),
            ("changeEmailEmailOTP", "/email-otp/change-email"),
        ] {
            let mut def = route(self, path, Self::handle);
            if name == "sendVerificationOTP" {
                def.middlewares
                    .push(better_auth::api::middlewares::form_csrf_middleware())
            }
            routes.insert(name.into(), def);
        }
        routes.insert(
            "createVerificationOTP".into(),
            route(self, "", |p, c| async move {
                let e = email(&c, "email")?;
                let t = purpose(field(&c, "type")?)?;
                Ok(p.make(&c, &e, t, &key(t, &e), false)
                    .await?
                    .ok_or_else(failed_verification)?
                    .into())
            }),
        );
        let mut get = route(self, "", |p, c| async move {
            let q = |k: &str| c.query.get(k).and_then(Value::as_str).ok_or_else(invalid);
            let id = key(purpose(q("type")?)?, &q("email")?.to_lowercase());
            let Some(v) = db(&c)?
                .find_verification_value(&id)
                .await?
                .filter(|v| v.expires_at > Utc::now())
            else {
                return Ok(json!({"otp":null}));
            };
            let code = p
                .store_otp
                .read(&c, otp::parts(&v.value).0)
                .await?
                .ok_or_else(|| {
                    ApiError::with_message(
                        Status::BAD_REQUEST,
                        "OTP is hashed, cannot return the plain text OTP",
                    )
                })?;
            Ok(json!({"otp":code}))
        });
        get.methods = vec![HttpMethod::Get];
        routes.insert("getVerificationOTP".into(), get);
        routes
    }
}
