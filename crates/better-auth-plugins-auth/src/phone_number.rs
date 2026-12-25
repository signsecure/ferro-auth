//! SMS verification, phone-based sign-in and credential recovery.
use crate::{common::*, otp};
better_auth_core::define_error_codes! { pub struct PhoneNumberErrorCodes; pub const PHONE_NUMBER_ERROR_CODES; {
    INVALID_PHONE_NUMBER: "Invalid phone number",
    PHONE_NUMBER_EXIST: "Phone number already exists",
    PHONE_NUMBER_NOT_EXIST: "phone number isn't registered",
    INVALID_PHONE_NUMBER_OR_PASSWORD: "Invalid phone number or password",
    UNEXPECTED_ERROR: "Unexpected error",
    OTP_NOT_FOUND: "OTP not found",
    OTP_EXPIRED: "OTP expired",
    INVALID_OTP: "Invalid OTP",
    PHONE_NUMBER_NOT_VERIFIED: "Phone number not verified",
    PHONE_NUMBER_PENDING_VERIFICATION:
        "Phone number requires account ownership proof",
    PHONE_NUMBER_CANNOT_BE_UPDATED: "Phone number cannot be updated",
    PHONE_NUMBER_CANNOT_BE_SET: "Phone number can only be set by verifying it",
    SEND_OTP_NOT_IMPLEMENTED: "sendOTP not implemented",
    TOO_MANY_ATTEMPTS: "Too many attempts",
}}
use PHONE_NUMBER_ERROR_CODES as E;

pub type TempField = Arc<dyn Fn(&str) -> String + Send + Sync>;
#[derive(Clone)]
pub struct PhoneNumberPlugin {
    pub send_otp: Option<AsyncCallback<Delivery>>,
    pub send_password_reset_otp: Option<AsyncCallback<Delivery>>,
    pub verify_otp: Option<AsyncCallback<Delivery, bool>>,
    pub phone_number_validator: Option<AsyncCallback<String, bool>>,
    pub callback_on_verification: Option<AsyncCallback<UserEvent>>,
    /// Returns a temporary email address for a newly verified number.
    pub sign_up_on_verification: Option<TempField>,
    pub get_temp_name: Option<TempField>,
    pub require_verification: bool,
    pub otp_length: usize,
    /// Code lifetime in seconds.
    pub expires_in: i64,
    pub allowed_attempts: u32,
}
impl Default for PhoneNumberPlugin {
    fn default() -> Self {
        Self {
            send_otp: None,
            send_password_reset_otp: None,
            verify_otp: None,
            phone_number_validator: None,
            callback_on_verification: None,
            sign_up_on_verification: None,
            get_temp_name: None,
            require_verification: false,
            otp_length: 6,
            expires_in: 300,
            allowed_attempts: 3,
        }
    }
}
fn verified(u: &User) -> bool {
    u.additional_fields.get("phoneNumberVerified") == Some(&Value::Bool(true))
}
fn key(n: &str, reset: bool) -> String {
    format!("phone-number-{}-{n}", if reset { "reset" } else { "otp" })
}
impl PhoneNumberPlugin {
    async fn send(&self, c: &Shared, n: &str, reset: bool) -> Result<()> {
        let code = otp::digits(self.otp_length)?;
        let saved = otp::issue_code(
            c,
            &key(n, reset),
            code,
            &Storage::Plain,
            self.expires_in,
            self.allowed_attempts,
        )
        .await?;
        let (f, purpose) = if reset {
            if saved.is_none()
                || find_user(c, "phoneNumber", n)
                    .await?
                    .is_none_or(|u| self.require_verification && !verified(&u))
            {
                return Ok(());
            }
            (&self.send_password_reset_otp, "reset-password")
        } else {
            if saved.is_none() {
                return Err(failed_verification());
            }
            (&self.send_otp, "phone-number")
        };
        if let Some(f) = f {
            let delivery = f(Delivery::new(
                c,
                n,
                saved.ok_or_else(failed_verification)?,
                purpose,
            ));
            if reset
                || c.path == "/sign-in/phone-number"
                || c.context.options.advanced.background_tasks.is_some()
            {
                use futures::FutureExt;
                let dispatch = c.context.run_in_background_or_await(delivery);
                if std::panic::AssertUnwindSafe(dispatch)
                    .catch_unwind()
                    .await
                    .is_err()
                {
                    c.context
                        .logger
                        .error("Could not schedule phone OTP delivery", &[]);
                }
            } else {
                delivery.await?
            }
        }
        Ok(())
    }
    async fn consume(&self, c: &Shared, n: &str, reset: bool) -> Result<Option<otp::Challenge>> {
        let code = field(c, if reset { "otp" } else { "code" })?;
        let key = key(n, reset);
        if let Some(f) = &self.verify_otp {
            if !f(Delivery::new(
                c,
                n,
                code.into(),
                if reset {
                    "reset-password"
                } else {
                    "phone-number"
                },
            ))
            .await?
            {
                return Err(bad(E.INVALID_OTP));
            }
            db(c)?.delete_verification_by_identifier(&key).await?;
            return Ok(None);
        }
        let ch = otp::Challenge {
            key,
            code: code.into(),
            allowed: self.allowed_attempts,
            storage: Storage::Plain,
            phone: true,
        };
        ch.verify(c, reset).await?;
        Ok(Some(ch))
    }
    async fn verify(&self, c: &Shared, n: &str) -> Result<Value> {
        self.consume(c, n, false).await?;
        let mut token = None;
        let update = c.body["updatePhoneNumber"] == true;
        let user = if update {
            let s = active_session(c)
                .await
                .map_err(|_| fail(Status::UNAUTHORIZED, BASE.USER_NOT_FOUND))?;
            if find_user(c, "phoneNumber", n).await?.is_some() {
                return Err(bad(E.PHONE_NUMBER_EXIST));
            }
            token = Some(s.session.token);
            db(c)?
                .update_user(
                    &s.user.id,
                    record! {"phoneNumber"=>n,"phoneNumberVerified"=>true},
                )
                .await?
        } else if let Some(u) = find_user(c, "phoneNumber", n).await? {
            db(c)?
                .update_user(&u.id, record! {"phoneNumberVerified"=>true})
                .await?
        } else {
            let temp = self
                .sign_up_on_verification
                .as_ref()
                .ok_or_else(|| bad(E.PHONE_NUMBER_NOT_EXIST))?;
            let mut data = otp::additional(
                c,
                &["phoneNumber", "code", "disableSession", "updatePhoneNumber"],
            )
            .await?;
            let name = self
                .get_temp_name
                .as_ref()
                .map_or_else(|| n.to_owned(), |f| f(n));
            data.extend(record! {
                "name" => name, "email" => temp(n),
                "phoneNumber" => n, "phoneNumberVerified" => true
            });
            create_user(c, data, ValidateUserInfoMethod::PhoneNumber).await?
        };
        if let Some(f) = &self.callback_on_verification {
            f(otp::event(c, user.clone())).await?
        }
        if !update && c.body["disableSession"] != true {
            token = Some(issue(c, user.clone(), false).await?.session.token)
        }
        Ok(json!({"status":true,"token":token,"user":parse_user_output(&c.context.options,&user)?}))
    }
    async fn handle(self, c: Shared) -> Result<Value> {
        let n = field(&c, "phoneNumber")?;
        if matches!(
            c.path.as_str(),
            "/sign-in/phone-number" | "/phone-number/send-otp"
        ) && let Some(f) = &self.phone_number_validator
            && !f(n.into()).await?
        {
            return Err(bad(E.INVALID_PHONE_NUMBER));
        }
        match c.path.as_str() {
            "/phone-number/send-otp" => {
                if self.send_otp.is_none() {
                    return Err(fail(Status::NOT_IMPLEMENTED, E.SEND_OTP_NOT_IMPLEMENTED));
                }
                self.send(&c, n, false).await?;
                return Ok(json!({"message":"code sent"}));
            }
            "/phone-number/verify" => return Box::pin(self.verify(&c, n)).await,
            "/phone-number/request-password-reset" => self.send(&c, n, true).await?,
            "/phone-number/reset-password" => {
                let pw = otp::checked_password(&c, "newPassword")?;
                let ch = self.consume(&c, n, true).await?;
                let u = find_user(&c, "phoneNumber", n)
                    .await?
                    .ok_or_else(|| bad(E.UNEXPECTED_ERROR))?;
                if self.require_verification && !verified(&u) {
                    return Err(bad(E.PHONE_NUMBER_PENDING_VERIFICATION));
                }
                Box::pin(otp::reset(&c, u, pw, ch, false)).await?
            }
            "/sign-in/phone-number" => {
                let pw = field(&c, "password")?;
                password::assert_password_not_too_long(&c, pw)?;
                let reject = || fail(Status::UNAUTHORIZED, E.INVALID_PHONE_NUMBER_OR_PASSWORD);
                let u = find_user(&c, "phoneNumber", n).await?.ok_or_else(reject)?;
                if self.require_verification && !verified(&u) {
                    self.send(&c, n, false).await?;
                    return Err(fail(Status::UNAUTHORIZED, E.PHONE_NUMBER_NOT_VERIFIED));
                }
                if !password::validate_password(&c, &u.id, pw).await? {
                    return Err(reject());
                }
                return signed_in(&c, &issue(&c, u, c.body["rememberMe"] == false).await?);
            }
            _ => {
                self.consume(&c, n, false).await?;
            }
        }
        Ok(json!({"status":true}))
    }
}
#[async_trait::async_trait]
impl Plugin for PhoneNumberPlugin {
    fn id(&self) -> &str {
        "phone-number"
    }
    fn error_codes(&self) -> &[RawError] {
        PhoneNumberErrorCodes::ALL
    }
    fn schema(&self) -> Option<Schema> {
        Some(Schema::from([(
            "user".into(),
            Table::new([
                (
                    "phoneNumber",
                    Field::string()
                        .required(false)
                        .unique()
                        .sortable()
                        // A profile sync may run before any session exists. Discard
                        // the mapped field before building the partial user update.
                        .transform_input(AsyncCallback::from_async(
                            |value: Option<DbValue>| async move {
                                let discard =
                                    better_auth_core::context::try_current_endpoint_context()
                                        .is_some_and(|ctx| {
                                            matches!(
                                                ctx.path.as_str(),
                                                "/sign-in/social" | "/link-social"
                                            ) || ctx.path.starts_with("/callback/")
                                                || ctx.path.starts_with("/oauth2/callback/")
                                                || (ctx.path == "/update-user"
                                                    && value.as_ref().is_some_and(|v| !v.is_null()))
                                        });
                                Ok(if discard {
                                    None
                                } else {
                                    value.filter(|v| v.as_str() != Some(""))
                                })
                            },
                        ))
                        .returned(true),
                ),
                (
                    "phoneNumberVerified",
                    Field::boolean().required(false).returned(true).input(false),
                ),
            ]),
        )]))
    }
    fn rate_limit(&self) -> Vec<PluginRateLimitRule> {
        limit(&["/phone-number"], 60, 10)
    }
    fn hooks(&self) -> PluginHooks {
        PluginHooks {
            before: vec![hook(
                self,
                &["/update-user", "/sign-up/email"],
                |_, c| async move {
                    if !c.body["phoneNumber"].is_null() {
                        if c.path == "/update-user" {
                            if c.body.as_object().is_some_and(|body| body.len() > 1) {
                                return Ok(Outcome::Continue);
                            }
                            return Err(bad(E.PHONE_NUMBER_CANNOT_BE_UPDATED));
                        }
                        if c.body["phoneNumber"] != "" {
                            return Err(bad(E.PHONE_NUMBER_CANNOT_BE_SET));
                        }
                    }
                    Ok(Outcome::Continue)
                },
            )],
            ..Default::default()
        }
    }
    async fn init(&self, _: &AuthContext) -> Result<PluginInit> {
        let mut hooks = DatabaseHooks::default();
        hooks.user.create.before = Some(AsyncCallback::from_async(|h: HookData| async move {
            if h.data.get("phoneNumber").is_some_and(|v| !v.is_null())
                && h.data.get("phoneNumberVerified") != Some(&DbValue::Bool(true))
            {
                if h.context.is_some_and(|c| {
                    c.body["phoneNumber"]
                        .as_str()
                        .is_some_and(|n| !n.is_empty())
                }) {
                    return Err(bad(E.PHONE_NUMBER_CANNOT_BE_SET));
                }
                return Ok(HookDecision::Replace(
                    record! {"phoneNumber"=>DbValue::Null,"phoneNumberVerified"=>false},
                ));
            }
            Ok(HookDecision::Continue)
        }));
        hooks.user.update.before = Some(AsyncCallback::from_async(|h: HookData| async move {
            if let Some(number) = h.data.get("phoneNumber") {
                if number.is_null() {
                    return Ok(HookDecision::Replace(
                        record! {"phoneNumberVerified"=>false},
                    ));
                }
                if h.data.get("phoneNumberVerified") != Some(&DbValue::Bool(true))
                    && let Some(c) = h.context
                    && c.path != "/admin/update-user"
                {
                    // Replace merges into updates. An empty number is omitted
                    // by the field transform, while null explicitly unlinks it.
                    return Ok(HookDecision::Replace(record! {"phoneNumber"=>""}));
                }
            }
            Ok(HookDecision::Continue)
        }));
        Ok(PluginInit {
            options: Some(PartialBetterAuthOptions {
                database_hooks: Some(hooks),
                ..Default::default()
            }),
            ..Default::default()
        })
    }
    fn endpoints(&self) -> Routes {
        [
            ("signInPhoneNumber", "/sign-in/phone-number"),
            ("sendPhoneNumberOTP", "/phone-number/send-otp"),
            ("consumePhoneNumberOTP", ""),
            ("verifyPhoneNumber", "/phone-number/verify"),
            (
                "requestPasswordResetPhoneNumber",
                "/phone-number/request-password-reset",
            ),
            ("resetPasswordPhoneNumber", "/phone-number/reset-password"),
        ]
        .into_iter()
        .map(|(name, path)| (name.into(), route(self, path, Self::handle)))
        .collect()
    }
}
