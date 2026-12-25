//! OTP verification claims the row before comparing a candidate. Reinsertions
//! preserve the original deadline and never replace a newer issuance.
use crate::common::*;
use crate::{
    email_otp::EMAIL_OTP_ERROR_CODES as EMAIL, phone_number::PHONE_NUMBER_ERROR_CODES as PHONE,
};

pub fn digits(n: usize) -> Result<String> {
    better_auth_crypto::generate_random_string(n, better_auth_crypto::Alphabet::Digits)
        .map_err(Error::other)
}
pub fn parts(v: &str) -> (&str, u32) {
    v.rsplit_once(':')
        .map(|(s, n)| (s, n.parse().unwrap_or(0)))
        .unwrap_or((v, 0))
}

async fn lookup(c: &Ctx, key: &str) -> Result<String> {
    use better_auth_adapters::verification_token_storage::{
        get_storage_option, process_identifier,
    };
    process_identifier(
        key,
        get_storage_option(
            key,
            c.context.options.verification.store_identifier.as_ref(),
        ),
    )
    .await
}
async fn insert(c: &Ctx, key: &str, mut data: DbRecord) -> Result<Option<Verification>> {
    let adapter = db(c)?;
    data.insert("identifier".into(), key.into());
    if matches!(
        c.context.options.advanced.database.generate_id,
        None | Some(GenerateId::Uuid)
    ) {
        use sha2::Digest;
        let stored = lookup(c, key).await?;
        let bytes = sha2::Sha256::digest(format!("verification:{stored}"));
        let id = better_auth_core::db::adapter::encode_deterministic_id(
            &bytes[..24],
            &c.context.options,
            Some((c.context.adapter.as_ref(), "verification")),
        );
        data.insert("id".into(), id.into());
    }
    match adapter.create_verification_value(data).await {
        Err(e) if better_auth_core::db::is_unique_violation(&e) => {
            adapter.find_verification_value(key).await
        }
        result => result,
    }
}
pub async fn issue_code(
    c: &Ctx,
    key: &str,
    code: String,
    storage: &Storage,
    ttl: i64,
    allowed: u32,
) -> Result<Option<String>> {
    let stored = storage.store(c, &code).await?;
    let adapter = db(c)?;
    adapter.delete_verification_by_identifier(key).await?;
    let value = format!("{stored}:0");
    let expires = Utc::now() + Duration::seconds(ttl);
    let Some(v) = insert(c, key, record! {"value"=>&value,"expiresAt"=>expires}).await? else {
        return Ok(None);
    };
    if equal(&v.value, &value) {
        return Ok(Some(code));
    }
    let (current, used) = parts(&v.value);
    if used < allowed
        && v.expires_at > Utc::now()
        && let Some(recovered) = storage.read(c, current).await?
    {
        return Ok(Some(recovered));
    }
    Ok(adapter
        .update_verification_by_identifier(
            key,
            record! {"value"=>value,"expiresAt"=>expires,"createdAt"=>Utc::now()},
        )
        .await?
        .map(|_| code))
}
pub async fn restore(
    c: &Ctx,
    key: &str,
    v: &Verification,
    value: &str,
) -> Result<Option<Verification>> {
    if let Some(next) = db(c)?.find_verification_value(key).await?
        && next.identifier == lookup(c, key).await?
        && next.expires_at > Utc::now()
    {
        return Ok(Some(next));
    }
    insert(
        c,
        key,
        record! {"value"=>value,"expiresAt"=>v.expires_at,"createdAt"=>v.created_at},
    )
    .await
}
#[derive(Clone)]
pub struct Challenge {
    pub key: String,
    pub code: String,
    pub storage: Storage,
    pub allowed: u32,
    pub phone: bool,
}
impl Challenge {
    pub async fn verify(&self, c: &Ctx, preflight: bool) -> Result<()> {
        let adapter = db(c)?;
        let invalid = || {
            bad(if self.phone {
                PHONE.INVALID_OTP
            } else {
                EMAIL.INVALID_OTP
            })
        };
        let Some(v) = adapter.find_verification_value(&self.key).await? else {
            return Err(if self.phone {
                bad(PHONE.OTP_NOT_FOUND)
            } else {
                invalid()
            });
        };
        if v.expires_at <= Utc::now() {
            return Err(bad(EMAIL.OTP_EXPIRED));
        }
        let v = adapter
            .consume_verification_value(&self.key)
            .await?
            .ok_or_else(invalid)?;
        let (stored, used) = parts(&v.value);
        if used >= self.allowed {
            return Err(fail(Status::FORBIDDEN, EMAIL.TOO_MANY_ATTEMPTS));
        }
        if !self.storage.matches(c, stored, &self.code).await? {
            restore(c, &self.key, &v, &format!("{stored}:{}", used + 1)).await?;
            return Err(invalid());
        }
        if preflight {
            let row = restore(c, &self.key, &v, &v.value)
                .await?
                .ok_or_else(failed_verification)?;
            if !equal(&row.value, &v.value) {
                return Err(invalid());
            }
        }
        Ok(())
    }
}
pub async fn additional(c: &Ctx, skip: &[&str]) -> Result<DbRecord> {
    let mut rest = better_auth_core::db::to_record(&c.body)?;
    for k in skip {
        rest.shift_remove(*k);
    }
    better_auth::db::parse_user_input(&c.context.options, &rest, better_auth::db::Action::Create)
        .await
}
pub fn event(c: &Ctx, user: User) -> UserEvent {
    UserEvent {
        user,
        request: c.request.clone(),
    }
}
pub fn checked_password<'a>(c: &'a Ctx, k: &str) -> Result<&'a str> {
    let pw = field(c, k)?;
    password::assert_password_not_too_short(c, pw)?;
    password::assert_password_not_too_long(c, pw)?;
    Ok(pw)
}
pub async fn reset(
    c: &Shared,
    user: User,
    pw: &str,
    challenge: Option<Challenge>,
    mark_verified: bool,
) -> Result<()> {
    let hash = password::hash_password(&c.context, pw).await?;
    let updated = better_auth_core::context::run_with_transaction(&c.context.adapter, || async {
        Box::pin(password::reset_credential_password(
            c,
            &user.id,
            &hash,
            || {
                let c = c.clone();
                let challenge = challenge.clone();
                Box::pin(async move {
                    if let Some(ch) = challenge {
                        ch.verify(&c, false).await?
                    }
                    Ok(())
                })
            },
        ))
        .await?;
        if mark_verified && !user.email_verified {
            db(c)?
                .update_user(&user.id, record! {"emailVerified"=>true})
                .await
        } else {
            Ok(user.clone())
        }
    })
    .await?;
    if let Some(f) = &c.context.options.email_and_password.on_password_reset {
        f(event(c, updated)).await?
    }
    Ok(())
}
