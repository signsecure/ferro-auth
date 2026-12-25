//! MFA enrollment, sign-in challenges and trusted devices.
use crate::{common::*, otp, totp::Totp};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use better_auth_core::context::{current_adapter, run_with_transaction};
use better_auth_core::db::{
    OnDelete,
    adapter::{CreateArgs, IncrementArgs, Operator, UpdateArgs, WhereArgs},
};
use hmac::{Hmac, Mac};
better_auth_core::define_error_codes! { pub struct TwoFactorErrorCodes; pub const TWO_FACTOR_ERROR_CODES; {
    OTP_NOT_ENABLED: "OTP not enabled",
    OTP_NOT_CONFIGURED: "OTP is not available",
    OTP_HAS_EXPIRED: "OTP has expired",
    TOTP_NOT_ENABLED: "TOTP not enabled",
    TOTP_ALREADY_ENABLED: "TOTP is already enabled",
    TOTP_NOT_CONFIGURED: "TOTP is not available",
    TWO_FACTOR_NOT_ENABLED: "Two factor isn't enabled",
    BACKUP_CODES_NOT_ENABLED: "Backup codes aren't enabled",
    INVALID_BACKUP_CODE: "Invalid backup code",
    INVALID_CODE: "Invalid code",
    TOO_MANY_ATTEMPTS_REQUEST_NEW_CODE:
        "Too many attempts. Please request a new code.",
    ACCOUNT_TEMPORARILY_LOCKED:
        "Too many failed verification attempts. Your account is temporarily locked. Please try again later.",
    INVALID_TWO_FACTOR_COOKIE: "Invalid two factor cookie",
}}
use TWO_FACTOR_ERROR_CODES as E;

#[derive(Clone)]
pub struct TwoFactorPlugin {
    pub issuer: Option<String>,
    pub table_name: Option<String>,
    pub totp: Totp,
    pub disable_totp: bool,
    pub allow_passwordless: bool,
    pub skip_verification_on_enable: bool,
    pub send_otp: Option<AsyncCallback<(User, Delivery)>>,
    pub otp_digits: usize,
    /// Delivery code lifetime in seconds.
    pub otp_ttl: i64,
    pub store_otp: Storage,
    /// Shared TOTP and backup-code budget for one sign-in challenge.
    pub allowed_attempts: u32,
    /// Attempt budget for a delivered code.
    pub otp_allowed_attempts: u32,
    pub backup_amount: usize,
    pub backup_length: usize,
    pub store_backup_codes: Storage,
    pub generate_backup_codes: Option<AsyncCallback<(), Vec<String>>>,
    pub trust_device_max_age: i64,
    pub two_factor_cookie_max_age: i64,
    pub account_lockout: bool,
    pub max_failed_attempts: u32,
    /// Account lockout duration in seconds.
    pub lockout_duration: i64,
}
impl Default for TwoFactorPlugin {
    fn default() -> Self {
        Self {
            issuer: None,
            table_name: None,
            totp: Totp::default(),
            disable_totp: false,
            allow_passwordless: false,
            skip_verification_on_enable: false,
            send_otp: None,
            otp_digits: 6,
            otp_ttl: 180,
            store_otp: Storage::Plain,
            allowed_attempts: 5,
            otp_allowed_attempts: 5,
            backup_amount: 10,
            backup_length: 10,
            store_backup_codes: Storage::Encrypted,
            generate_backup_codes: None,
            trust_device_max_age: 2592000,
            two_factor_cookie_max_age: 600,
            account_lockout: true,
            max_failed_attempts: 10,
            lockout_duration: 900,
        }
    }
}
const TABLE: &str = "twoFactor";
const COUNT: &str = "failedVerificationCount";
const LOCK: &str = "lockedUntil";
fn counter(value: &DbValue) -> Result<i64> {
    value
        .as_i64()
        .or_else(|| {
            let n = value.as_f64()?;
            (n.fract() == 0.0 && n >= 0.0 && n < i64::MAX as f64).then_some(n as i64)
        })
        .filter(|n| *n >= 0)
        .ok_or_else(|| Error::msg("Invalid two-factor counter"))
}
fn enabled(user: &User) -> bool {
    user.additional_fields.get("twoFactorEnabled") == Some(&Value::Bool(true))
}
fn string<'a>(row: &'a DbRecord, key: &str) -> Result<&'a str> {
    row.get(key)
        .and_then(DbValue::as_str)
        .ok_or_else(|| Error::msg("Missing two-factor field"))
}
fn secret(c: &Ctx, row: &DbRecord) -> Result<Vec<u8>> {
    let s = decrypt(c, string(row, "secret")?)?;
    match s.strip_prefix("base32:") {
        Some(s) => Totp::decode(s),
        None => Ok(s.into_bytes()),
    }
}
async fn row(c: &Ctx, id: &str) -> Result<Option<DbRecord>> {
    c.context
        .adapter
        .find_one(FindOneArgs::new(TABLE, [Where::eq("userId", id)]))
        .await
}
fn cookie(c: &Ctx, name: &str, age: i64) -> Result<BetterAuthCookie> {
    let create = c
        .context
        .create_auth_cookie
        .as_ref()
        .ok_or_else(|| Error::msg("Missing cookie factory"))?;
    Ok(create(
        name,
        Some(&CookieOptions {
            max_age: Some(age),
            ..Default::default()
        }),
    ))
}
fn binding(c: &Ctx, user: &str, id: &str) -> Result<String> {
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(c.context.secret.0.as_bytes())
        .map_err(Error::other)?;
    mac.update(format!("{user}!{id}").as_bytes());
    Ok(B64.encode(mac.finalize().into_bytes()))
}
fn invalid_cookie() -> Error {
    fail(Status::UNAUTHORIZED, E.INVALID_TWO_FACTOR_COOKIE)
}
async fn replace(c: &Ctx, old: Session, user: User) -> Result<SessionWithUser> {
    if better_auth::api::state::is_session_outside_store(&old.token).await {
        return Ok(SessionWithUser { session: old, user });
    }
    let db = db(c)?;
    let session = db
        .create_session(
            &user.id,
            CreateSessionOptions {
                overrides: Some(better_auth_core::db::to_record(&old)?),
                ..Default::default()
            },
        )
        .await?;
    let s = SessionWithUser { session, user };
    db.delete_session(&old.token).await?;
    Box::pin(cookies::set_session_cookie(c, s.clone(), None)).await?;
    Ok(s)
}
async fn enable(c: &Ctx, s: SessionWithUser) -> Result<SessionWithUser> {
    let user = db(c)?
        .update_user(&s.user.id, record! {"twoFactorEnabled"=>true})
        .await?;
    replace(c, s.session, user).await
}
async fn guarded(c: &Ctx, conditions: Vec<Where>, data: DbRecord) -> Result<bool> {
    Ok(c.context
        .adapter
        .increment_one(IncrementArgs {
            model: TABLE.into(),
            where_clause: conditions,
            increment: IndexMap::new(),
            set: Some(data),
        })
        .await?
        .is_some())
}
struct Challenge {
    key: String,
    user: User,
    session: Option<Session>,
}
impl TwoFactorPlugin {
    async fn trust(&self, c: &Ctx, uid: &str) -> Result<bool> {
        let id = format!("trust-device-{}", generate_id(None));
        let cookie = cookie(c, "trust_device", self.trust_device_max_age)?;
        if !save(c, &id, uid, self.trust_device_max_age).await? {
            cookies::expire_cookie(c, &cookie)?;
            return Ok(false);
        }
        cookies::set_signed_cookie(c, &cookie, &format!("{}!{id}", binding(c, uid, &id)?))?;
        Ok(true)
    }
    async fn intercept(self, c: Hook) -> Result<Outcome> {
        let Some(s) = c.new_session().filter(|s| enabled(&s.user)) else {
            return Ok(Outcome::Continue);
        };
        let uid = &s.user.id;
        let db = db(&c)?;
        let trust = cookie(&c, "trust_device", self.trust_device_max_age)?;
        if let Some(v) = cookies::get_signed_cookie(&c, &trust.name) {
            if let Some((mac, id)) = v.split_once('!')
                && id.starts_with("trust-device-")
                && equal(mac, &binding(&c, uid, id)?)
                && let Some(proof) = db.consume_verification_value(id).await?
                && proof.value == *uid
            {
                self.trust(&c, uid).await?;
                return Ok(Outcome::Continue);
            }
            cookies::expire_cookie(&c, &trust)?;
        }
        cookies::delete_session_cookie(&c, true)?;
        c.set_new_session(None);
        for name in ["set-auth-token", "set-ott", "set-auth-jwt", "location"] {
            if c.response_headers().contains_key(name) {
                c.set_header(
                    http::HeaderName::from_static(name),
                    http::HeaderValue::from_static(""),
                )
            }
        }
        let mut multi = c.context.auth_cookies.session_token.clone();
        multi
            .name
            .push_str(&format!("_multi-{}", s.session.token.to_lowercase()));
        if c.context.has_plugin("multi-session") {
            cookies::expire_cookie(&c, &multi)?
        }
        db.delete_session(&s.session.token).await?;
        let key = format!("2fa-{}", generate_id(Some(20)));
        let ttl = self.two_factor_cookie_max_age;
        if !save(&c, &key, uid, ttl).await? {
            return Err(failed_verification());
        }
        let factor = row(&c, uid).await?;
        if !save(&c, &format!("2fa-attempts-{key}"), "0", ttl).await? && factor.is_some() {
            db.delete_verification_by_identifier(&key).await?;
            return Err(failed_verification());
        }
        cookies::set_signed_cookie(&c, &cookie(&c, "two_factor", ttl)?, &key)?;
        let mut methods = vec![];
        if !self.disable_totp
            && factor.is_some_and(|r| r.get("verified") != Some(&DbValue::Bool(false)))
        {
            methods.push("totp")
        }
        if self.send_otp.is_some() {
            methods.push("otp")
        }
        Ok(Outcome::Respond(
            json!({"twoFactorRedirect":true,"twoFactorMethods":methods}).into(),
        ))
    }
    fn codes(&self) -> Result<Vec<String>> {
        (0..self.backup_amount)
            .map(|_| {
                let mut v = better_auth_crypto::generate_random_string(
                    self.backup_length,
                    better_auth_crypto::Alphabet::Alphanumeric,
                )
                .map_err(Error::other)?;
                v.insert(5.min(v.len()), '-');
                Ok(v)
            })
            .collect()
    }
    async fn encode(&self, c: &Ctx, codes: &[String]) -> Result<String> {
        self.store_backup_codes
            .store(c, &json!(codes).to_string())
            .await
    }
    async fn decode(&self, c: &Ctx, r: &DbRecord) -> Result<Vec<String>> {
        let raw = self
            .store_backup_codes
            .read(c, string(r, "backupCodes")?)
            .await?
            .ok_or_else(|| bad(E.INVALID_BACKUP_CODE))?;
        serde_json::from_str(&raw).map_err(|_| bad(E.INVALID_BACKUP_CODE))
    }
    async fn configure(self, c: Shared) -> Result<Value> {
        let s = active_session(&c).await?;
        let uid = &s.user.id;
        let adapter = &c.context.adapter;
        let path = c.path.as_str();
        if path == "/two-factor/generate-backup-codes" && !enabled(&s.user) {
            return Err(bad(E.TWO_FACTOR_NOT_ENABLED));
        }
        if password::should_require_password(&c, uid, self.allow_passwordless).await? {
            let pw = c.body["password"].as_str().unwrap_or_default();
            if pw.is_empty() || !password::validate_password(&c, uid, pw).await? {
                return Err(bad(BASE.INVALID_PASSWORD));
            }
        }
        if path == "/two-factor/disable" {
            // A rejected user update must leave the factor intact even on
            // adapters without rollback support.
            let user = run_with_transaction(adapter, || async {
                let user = db(&c)?
                    .update_user(uid, record! {"twoFactorEnabled"=>false})
                    .await?;
                current_adapter(adapter)
                    .delete_many(WhereArgs::new(TABLE, [Where::eq("userId", uid)]))
                    .await?;
                Ok(user)
            })
            .await?;
            let trust = cookie(&c, "trust_device", self.trust_device_max_age)?;
            if let Some(value) = cookies::get_signed_cookie(&c, &trust.name)
                && let Some((mac, id)) = value.split_once('!')
                && id.starts_with("trust-device-")
                && equal(mac, &binding(&c, uid, id)?)
            {
                db(&c)?.delete_verification_by_identifier(id).await?;
                cookies::expire_cookie(&c, &trust)?
            }
            replace(&c, s.session, user).await?;
            return Ok(json!({"status":true}));
        }
        if path == "/two-factor/enable" {
            match c.body.get("method").map(Value::as_str) {
                Some(Some("otp")) => {
                    if self.send_otp.is_none() {
                        return Err(bad(E.OTP_NOT_CONFIGURED));
                    }
                    enable(&c, s).await?;
                    return Ok(json!({"method":"otp"}));
                }
                None | Some(Some("totp")) => {}
                _ => return Err(invalid()),
            }
        }
        let existing = row(&c, uid).await?;
        let issuer = self.issuer.as_deref().unwrap_or(&c.context.app_name);
        if self.disable_totp && path != "/two-factor/generate-backup-codes" {
            return Err(bad(E.TOTP_NOT_CONFIGURED));
        }
        if path == "/two-factor/get-totp-uri" {
            let r = existing.ok_or_else(|| bad(E.TOTP_NOT_ENABLED))?;
            return Ok(json!({"totpURI":self.totp.uri(&secret(&c,&r)?,issuer,&s.user.email)?}));
        }
        let codes = match &self.generate_backup_codes {
            Some(f) => f(()).await?,
            None => self.codes()?,
        };
        let stored = self.encode(&c, &codes).await?;
        if path == "/two-factor/generate-backup-codes" {
            if existing.is_none() {
                return Err(bad(E.TWO_FACTOR_NOT_ENABLED));
            }
            adapter
                .update(UpdateArgs::new(
                    TABLE,
                    [Where::eq("userId", uid)],
                    record! {"backupCodes"=>stored},
                ))
                .await?;
            return Ok(json!({"status":true,"backupCodes":codes}));
        }
        let secret = generate_id(None);
        let uri = self.totp.uri(
            secret.as_bytes(),
            c.body["issuer"]
                .as_str()
                .filter(|x| !x.is_empty())
                .unwrap_or(issuer),
            &s.user.email,
        )?;
        let mut data = record! {"secret"=>encrypt(&c,&secret)?,"backupCodes"=>stored,"verified"=>self.skip_verification_on_enable};
        if let Some(r) = existing {
            if r.get("verified") != Some(&DbValue::Bool(false))
                || !guarded(
                    &c,
                    vec![
                        Where::eq("id", string(&r, "id")?),
                        Where::eq("verified", false),
                    ],
                    data,
                )
                .await?
            {
                return Err(bad(E.TOTP_ALREADY_ENABLED));
            }
        } else {
            data.insert("userId".into(), uid.into());
            adapter.create(CreateArgs::new(TABLE, data)).await?;
        }
        if self.skip_verification_on_enable {
            enable(&c, s).await?;
        }
        Ok(json!({"method":"totp","totpURI":uri,"backupCodes":codes}))
    }
    async fn challenge(&self, c: &Ctx) -> Result<Challenge> {
        if let Ok(s) = active_session(c).await {
            return Ok(Challenge {
                key: format!("{}!{}", s.user.id, s.session.id),
                user: s.user,
                session: Some(s.session),
            });
        }
        let key = cookies::get_signed_cookie(
            c,
            &cookie(c, "two_factor", self.two_factor_cookie_max_age)?.name,
        )
        .filter(|k| {
            k.starts_with("2fa-")
                && k.len() == 24
                && k[4..].bytes().all(|b| b.is_ascii_alphanumeric())
        })
        .ok_or_else(invalid_cookie)?;
        let v = db(c)?
            .find_verification_value(&key)
            .await?
            .filter(|v| v.expires_at > Utc::now())
            .ok_or_else(invalid_cookie)?;
        let user = db(c)?
            .find_user_by_id(&v.value)
            .await?
            .filter(enabled)
            .ok_or_else(invalid_cookie)?;
        Ok(Challenge {
            key,
            user,
            session: None,
        })
    }
    async fn check_lock(&self, c: &Ctx, r: &DbRecord) -> Result<()> {
        if !self.account_lockout {
            return Ok(());
        }
        if let Some(value) = r.get(COUNT).filter(|v| !v.is_null()) {
            counter(value)?;
        }
        if let Some(until) = r.get(LOCK).and_then(DbValue::as_date) {
            if until > Utc::now() {
                return Err(fail(
                    Status::TOO_MANY_REQUESTS,
                    E.ACCOUNT_TEMPORARILY_LOCKED,
                ));
            }
            guarded(
                c,
                vec![
                    Where::eq("id", string(r, "id")?),
                    Where::new(LOCK, Operator::Lte, Utc::now()),
                ],
                record! {COUNT=>0_i64,LOCK=>DbValue::Null},
            )
            .await?;
        }
        Ok(())
    }
    async fn count(&self, c: &Ctx, r: &DbRecord, valid: bool) -> Result<()> {
        if !self.account_lockout {
            return Ok(());
        }
        let id = Where::eq("id", string(r, "id")?);
        if valid {
            guarded(c, vec![id], record! {COUNT=>0_i64,LOCK=>DbValue::Null}).await?;
            return Ok(());
        }
        let updated = c
            .context
            .adapter
            .increment_one(IncrementArgs::new(TABLE, [id.clone()], COUNT, 1.))
            .await?;
        let max = i64::from(self.max_failed_attempts);
        let count = updated
            .as_ref()
            .and_then(|r| r.get(COUNT))
            .ok_or_else(|| Error::msg("Missing two-factor counter"))?;
        if counter(count)? >= max {
            guarded(
                c,
                vec![id, Where::new(COUNT, Operator::Gte, max)],
                record! {LOCK=>Utc::now()+Duration::seconds(self.lockout_duration)},
            )
            .await?;
        }
        Ok(())
    }
    async fn begin(&self, c: &Ctx, key: &str) -> Result<Verification> {
        let v = db(c)?
            .consume_verification_value(&format!("2fa-attempts-{key}"))
            .await?
            .ok_or_else(invalid_cookie)?;
        if v.value.parse::<u32>().unwrap_or(u32::MAX) >= self.allowed_attempts {
            db(c)?.consume_verification_value(key).await?;
            cookies::expire_cookie(c, &cookie(c, "two_factor", self.two_factor_cookie_max_age)?)?;
            return Err(bad(E.TOO_MANY_ATTEMPTS_REQUEST_NEW_CODE));
        }
        Ok(v)
    }
    async fn verify_factor(&self, c: &Ctx, r: &DbRecord, code: &str, backup: bool) -> Result<bool> {
        if backup {
            let mut codes = self.decode(c, r).await?;
            let len = codes.len();
            codes.retain(|v| !equal(v, code));
            if codes.len() == len {
                return Ok(false);
            }
            let stored = self.encode(c, &codes).await?;
            if !guarded(
                c,
                vec![
                    Where::eq("id", string(r, "id")?),
                    Where::eq("backupCodes", string(r, "backupCodes")?),
                ],
                record! {"backupCodes"=>stored},
            )
            .await?
            {
                return Err(fail(Status::CONFLICT, E.INVALID_BACKUP_CODE));
            }
            return Ok(true);
        }
        let raw = secret(c, r)?;
        let Some(step) = self
            .totp
            .verify(&raw, code, Utc::now().timestamp() as u64)?
        else {
            return Ok(false);
        };
        let step = i64::try_from(step).map_err(Error::other)?;
        let previous = r.get("lastTotpStep").cloned().unwrap_or(DbValue::Null);
        // A valid but already claimed code is not a wrong guess. Return an
        // error so the challenge budget is restored and lockout is unchanged.
        if (!previous.is_null() && counter(&previous)? >= step)
            || !guarded(
                c,
                vec![
                    Where::eq("id", string(r, "id")?),
                    Where::eq("secret", string(r, "secret")?),
                    Where::eq("lastTotpStep", previous),
                ],
                record! {"lastTotpStep"=>step},
            )
            .await?
        {
            return Err(fail(Status::UNAUTHORIZED, E.INVALID_CODE));
        }
        Ok(true)
    }
    async fn verify_otp(&self, c: &Ctx, key: &str, code: &str) -> Result<bool> {
        let key = format!("2fa-otp-{key}");
        let v = db(c)?
            .consume_verification_value(&key)
            .await?
            .ok_or_else(|| bad(E.OTP_HAS_EXPIRED))?;
        let (stored, attempts) = otp::parts(&v.value);
        if attempts >= self.otp_allowed_attempts {
            return Err(bad(E.TOO_MANY_ATTEMPTS_REQUEST_NEW_CODE));
        }
        let valid = self.store_otp.matches(c, stored, code).await?;
        if !valid {
            otp::restore(c, &key, &v, &format!("{stored}:{}", attempts + 1)).await?;
        }
        Ok(valid)
    }
    async fn handle(self, c: Shared) -> Result<Value> {
        let path = c.path.as_str();
        let backup = path == "/two-factor/verify-backup-code";
        let totp = path == "/two-factor/verify-totp";
        if totp && self.disable_totp {
            return Err(bad(E.TOTP_NOT_CONFIGURED));
        }
        let ch = self.challenge(&c).await?;
        let login = ch.session.is_none();
        if path == "/two-factor/send-otp" {
            let send = self
                .send_otp
                .as_ref()
                .ok_or_else(|| bad(E.OTP_NOT_CONFIGURED))?;
            let code = otp::digits(self.otp_digits)?;
            let code = otp::issue_code(
                &c,
                &format!("2fa-otp-{}", ch.key),
                code,
                &self.store_otp,
                self.otp_ttl,
                self.otp_allowed_attempts,
            )
            .await?
            .ok_or_else(failed_verification)?;
            let data = Delivery::new(&c, &ch.user.email, code, "two-factor");
            c.context
                .run_in_background_or_await(send((ch.user, data)))
                .await;
            return Ok(json!({"status":true}));
        }
        let code = field(&c, "code")?;
        let factor = row(&c, &ch.user.id).await?;
        if login && let Some(r) = &factor {
            self.check_lock(&c, r).await?
        }
        let valid = if totp || backup {
            let r = factor.as_ref().ok_or_else(|| {
                bad(if backup {
                    E.BACKUP_CODES_NOT_ENABLED
                } else {
                    E.TOTP_NOT_ENABLED
                })
            })?;
            if login && totp && r.get("verified") == Some(&DbValue::Bool(false)) {
                return Err(bad(E.TOTP_NOT_ENABLED));
            }
            let attempt = if login {
                Some(self.begin(&c, &ch.key).await?)
            } else {
                None
            };
            let result = Box::pin(self.verify_factor(&c, r, code, backup)).await;
            if !matches!(result, Ok(true))
                && let Some(v) = attempt
            {
                let count = v.value.parse::<u32>().unwrap_or_default() + u32::from(result.is_ok());
                otp::restore(
                    &c,
                    &format!("2fa-attempts-{}", ch.key),
                    &v,
                    &count.to_string(),
                )
                .await?;
            }
            result?
        } else {
            Box::pin(self.verify_otp(&c, &ch.key, code)).await?
        };
        if login && let Some(r) = &factor {
            self.count(&c, r, valid).await?
        }
        if !valid {
            return Err(fail(
                Status::UNAUTHORIZED,
                if backup {
                    E.INVALID_BACKUP_CODE
                } else {
                    E.INVALID_CODE
                },
            ));
        }
        if let Some(session) = ch.session {
            if totp
                && let Some(r) = factor
                && r.get("verified") != Some(&DbValue::Bool(true))
                && !guarded(
                    &c,
                    vec![
                        Where::eq("id", string(&r, "id")?),
                        Where::eq("secret", string(&r, "secret")?),
                    ],
                    record! {"verified"=>true},
                )
                .await?
            {
                return Err(bad(E.INVALID_CODE));
            }
            let mut s = SessionWithUser {
                session,
                user: ch.user,
            };
            if !backup && !enabled(&s.user) {
                s = enable(&c, s).await?
            }
            return signed_in(&c, &s);
        }
        let proof = db(&c)?.consume_verification_value(&ch.key).await?;
        cookies::expire_cookie(
            &c,
            &cookie(&c, "two_factor", self.two_factor_cookie_max_age)?,
        )?;
        if proof.is_none_or(|v| v.value != ch.user.id) {
            return Err(invalid_cookie());
        }
        if backup && c.body["disableSession"] == true {
            return Ok(json!({"user":parse_user_output(&c.context.options,&ch.user)?}));
        }
        let marker = &c.context.auth_cookies.dont_remember_token;
        let short = cookies::get_signed_cookie(&c, &marker.name).is_some();
        let s = issue(&c, ch.user, short).await?;
        if c.body["trustDevice"] == true && self.trust(&c, &s.user.id).await? {
            cookies::expire_cookie(&c, marker)?
        }
        signed_in(&c, &s)
    }
}
impl Plugin for TwoFactorPlugin {
    fn id(&self) -> &str {
        "two-factor"
    }
    fn error_codes(&self) -> &[RawError] {
        TwoFactorErrorCodes::ALL
    }
    fn rate_limit(&self) -> Vec<PluginRateLimitRule> {
        limit(&["/two-factor/"], 10, 3)
    }
    fn schema(&self) -> Option<Schema> {
        let mut table = Table::new([
            (
                "secret",
                Field::string().required(true).returned(false).index(),
            ),
            (
                "backupCodes",
                Field::string().required(true).returned(false),
            ),
            (
                "userId",
                Field::string()
                    .required(true)
                    .returned(false)
                    .references("user", "id", OnDelete::Cascade)
                    .index(),
            ),
            (
                "verified",
                Field::boolean()
                    .required(false)
                    .default_value(true)
                    .input(false),
            ),
            // Persist the last accepted step across enrollment and sign-in,
            // including when challenges use secondary storage.
            (
                "lastTotpStep",
                Field::number().required(false).input(false).returned(false),
            ),
            (
                COUNT,
                Field::number()
                    .required(false)
                    .default_value(0_i64)
                    .input(false)
                    .returned(false),
            ),
            (
                LOCK,
                Field::date().required(false).input(false).returned(false),
            ),
        ]);
        table.model_name = self.table_name.clone();
        Some(Schema::from([
            (
                "user".into(),
                Table::new([(
                    "twoFactorEnabled",
                    Field::boolean()
                        .required(false)
                        .default_value(false)
                        .input(false),
                )]),
            ),
            (TABLE.into(), table),
        ]))
    }
    fn hooks(&self) -> PluginHooks {
        PluginHooks {
            after: vec![hook(
                self,
                &[
                    "/sign-in/email",
                    "/sign-in/username",
                    "/sign-in/phone-number",
                ],
                Self::intercept,
            )],
            ..Default::default()
        }
    }
    fn endpoints(&self) -> Routes {
        let mut routes = Routes::new();
        for (name, path) in [
            ("enableTwoFactor", "/two-factor/enable"),
            ("disableTwoFactor", "/two-factor/disable"),
            ("getTOTPURI", "/two-factor/get-totp-uri"),
            ("generateBackupCodes", "/two-factor/generate-backup-codes"),
        ] {
            routes.insert(name.into(), route(self, path, Self::configure));
        }
        for (name, path) in [
            ("verifyTOTP", "/two-factor/verify-totp"),
            ("verifyBackupCode", "/two-factor/verify-backup-code"),
            ("sendTwoFactorOTP", "/two-factor/send-otp"),
            ("verifyTwoFactorOTP", "/two-factor/verify-otp"),
        ] {
            routes.insert(name.into(), route(self, path, Self::handle));
        }
        routes.insert(
            "viewBackupCodes".into(),
            route(self, "", |p, c| async move {
                let r = row(&c, field(&c, "userId")?)
                    .await?
                    .ok_or_else(|| bad(E.BACKUP_CODES_NOT_ENABLED))?;
                Ok(json!({"status":true,"backupCodes":p.decode(&c,&r).await?}))
            }),
        );
        routes.insert(
            "generateTOTP".into(),
            route(self, "", |p, c| async move {
                if p.disable_totp {
                    return Err(bad(E.TOTP_NOT_CONFIGURED));
                }
                let secret = field(&c, "secret")?;
                let code = p
                    .totp
                    .generate(secret.as_bytes(), Utc::now().timestamp() as u64)?;
                Ok(json!({"code":code}))
            }),
        );
        routes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_accept_whole_numbers_only() {
        assert_eq!(counter(&DbValue::Float(12.0)).unwrap(), 12);
        assert_eq!(counter(&DbValue::Integer(12)).unwrap(), 12);
        for value in [
            DbValue::Float(1.5),
            DbValue::Float(f64::INFINITY),
            DbValue::Integer(-1),
            "12".into(),
        ] {
            assert!(counter(&value).is_err());
        }
    }
}
