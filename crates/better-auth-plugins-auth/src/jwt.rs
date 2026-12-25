//! Asymmetric JWT issuance and local JWKS management.
use crate::common::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use better_auth_core::{
    context::current_adapter,
    db::adapter::{CreateArgs, FindManyArgs},
};
use better_auth_crypto::{
    self as crypto,
    cookies::{
        SESSION_COOKIE_JWT_AUDIENCE as CACHE_AUD, SESSION_COOKIE_JWT_ISSUER as CACHE_ISS,
        SESSION_COOKIE_JWT_TYPE as CACHE_TYPE,
    },
};
use p521::ecdsa::{
    Signature, SigningKey, VerifyingKey,
    signature::{Signer, Verifier},
};
use serde::{Deserialize, Serialize};
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Algorithm {
    #[default]
    EdDSA,
    ES256,
    ES512,
    RS256,
    PS256,
}
impl Algorithm {
    fn native(self) -> Option<crypto::JwsAlgorithm> {
        use crypto::JwsAlgorithm as A;
        Some(match self {
            Self::EdDSA => A::EdDSA,
            Self::ES256 => A::ES256,
            Self::RS256 => A::RS256,
            Self::PS256 => A::PS256,
            Self::ES512 => return None,
        })
    }
}
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SigningOverrides {
    pub signing_key_id: Option<String>,
    pub signing_algorithm: Option<Algorithm>,
    pub typ: Option<String>,
}
#[derive(Clone)]
pub struct SignRequest {
    pub payload: Value,
    pub overrides: SigningOverrides,
}
#[derive(Clone)]
pub struct JwtPlugin {
    pub algorithm: Option<Algorithm>,
    pub additional_algorithms: Vec<Algorithm>,
    pub rsa_bits: usize,
    pub jwks_path: String,
    pub remote_url: Option<String>,
    pub disable_private_key_encryption: bool,
    /// Seconds before a newly minted signing key is retired.
    pub rotation_interval: Option<i64>,
    /// Seconds for which a retired key remains published for verification.
    pub grace_period: i64,
    pub issuer: Option<String>,
    pub audience: Option<String>,
    pub expiration_time: Value,
    pub disable_setting_jwt_header: bool,
    pub session_cookie_cache: bool,
    pub define_payload: Option<AsyncCallback<SessionWithUser, Value>>,
    pub get_subject: Option<AsyncCallback<SessionWithUser, String>>,
    pub sign: Option<AsyncCallback<SignRequest, String>>,
    pub get_jwks: Option<AsyncCallback<(), Vec<DbRecord>>>,
    pub create_jwk: Option<AsyncCallback<DbRecord, DbRecord>>,
}
impl Default for JwtPlugin {
    fn default() -> Self {
        Self {
            algorithm: None,
            additional_algorithms: vec![],
            rsa_bits: 3072,
            jwks_path: "/jwks".into(),
            remote_url: None,
            disable_private_key_encryption: false,
            rotation_interval: None,
            grace_period: 2592000,
            issuer: None,
            audience: None,
            expiration_time: json!("15m"),
            disable_setting_jwt_header: false,
            session_cookie_cache: false,
            define_payload: None,
            get_subject: None,
            sign: None,
            get_jwks: None,
            create_jwk: None,
        }
    }
}
pub fn to_exp_jwt(value: &Value, iat: i64) -> Result<i64> {
    if let Some(n) = value.as_i64() {
        return Ok(n);
    }
    let s = value.as_str().ok_or_else(invalid)?;
    if let Ok(d) = chrono::DateTime::parse_from_rfc3339(s) {
        return Ok(d.timestamp());
    }
    iat.checked_add(better_auth_utils::sec(s).map_err(Error::other)?)
        .ok_or_else(invalid)
}
fn value<'a>(r: &'a DbRecord, k: &str) -> Result<&'a str> {
    r.get(k)
        .and_then(DbValue::as_str)
        .ok_or_else(|| Error::msg(format!("Missing JWK {k}")))
}
fn public(r: &DbRecord) -> Result<Value> {
    let key: Value = serde_json::from_str(value(r, "publicKey")?).map_err(Error::other)?;
    crypto::public_jwk(&key).map_err(Error::other)
}
fn live(r: &DbRecord, grace: i64) -> bool {
    r.get("expiresAt")
        .and_then(DbValue::as_date)
        .is_none_or(|d| d + Duration::seconds(grace) > Utc::now())
}
fn generate(alg: Algorithm, bits: usize) -> Result<Value> {
    if let Some(a) = alg.native() {
        return crypto::generate_jwk_with_rsa_bits(a, bits).map_err(Error::other);
    }
    let sk = SigningKey::random(&mut rand::rngs::OsRng);
    let point = VerifyingKey::from(&sk).to_encoded_point(false);
    Ok(json!({
        "alg": "ES512", "kty": "EC", "crv": "P-521",
        "x": B64.encode(point.x().ok_or_else(invalid)?),
        "y": B64.encode(point.y().ok_or_else(invalid)?),
        "d": B64.encode(sk.to_bytes())
    }))
}
fn sign_key(payload: &Value, key: &Value, alg: Algorithm, typ: Option<&str>) -> Result<String> {
    if let Some(a) = alg.native() {
        return crypto::sign_jws(payload, key, a, typ).map_err(Error::other);
    }
    let mut header = json!({"alg":"ES512","kid":key["kid"]});
    if let Some(t) = typ {
        header["typ"] = t.into()
    }
    let input = format!(
        "{}.{}",
        B64.encode(header.to_string()),
        B64.encode(payload.to_string())
    );
    let raw = B64
        .decode(key["d"].as_str().ok_or_else(invalid)?)
        .map_err(Error::other)?;
    let sk = SigningKey::from_slice(&raw).map_err(Error::other)?;
    let signature: Signature = sk.try_sign(input.as_bytes()).map_err(Error::other)?;
    Ok(format!("{input}.{}", B64.encode(signature.to_bytes())))
}
/// Verifies using the algorithm of the trusted JWK.
pub fn verify_with_key(token: &str, key: &Value) -> Option<Value> {
    let header = crypto::decode_protected_header(token)?;
    if header["kid"] != key["kid"] || header["alg"] != key["alg"] {
        return None;
    }
    let alg: Algorithm = serde_json::from_value(key["alg"].clone()).ok()?;
    if let Some(a) = alg.native() {
        return crypto::verify_jws(token, key, a);
    }
    if key["crv"] != "P-521" || key["kty"] != "EC" {
        return None;
    }
    let mut point = vec![4];
    for k in ["x", "y"] {
        let bytes = B64.decode(key[k].as_str()?).ok()?;
        if bytes.len() != 66 {
            return None;
        }
        point.extend(bytes)
    }
    let vk = VerifyingKey::from_sec1_bytes(&point).ok()?;
    let (input, sig) = token.rsplit_once('.')?;
    vk.verify(
        input.as_bytes(),
        &Signature::from_slice(&B64.decode(sig).ok()?).ok()?,
    )
    .ok()?;
    let data: Value = serde_json::from_slice(&B64.decode(input.split_once('.')?.1).ok()?).ok()?;
    let now = Utc::now().timestamp() as f64;
    if !data.is_object()
        || data.get("iat").is_some_and(|v| !v.is_number())
        || data
            .get("exp")
            .is_some_and(|v| v.as_f64().is_none_or(|n| n <= now))
        || data
            .get("nbf")
            .is_some_and(|v| v.as_f64().is_none_or(|n| n > now))
    {
        return None;
    }
    Some(data)
}
fn base(c: &Ctx) -> &str {
    match &c.context.options.base_url {
        Some(BaseUrlConfig::Static(v)) => v,
        _ => "",
    }
}
fn cookie_issuer(c: &Ctx) -> &str {
    [base(c), &c.context.base_url, CACHE_ISS]
        .into_iter()
        .find(|v| !v.is_empty())
        .unwrap_or(CACHE_ISS)
}
impl JwtPlugin {
    pub fn key_algorithm(&self, r: &DbRecord) -> Result<Algorithm> {
        if let Some(s) = r.get("alg").and_then(DbValue::as_str) {
            return serde_json::from_value(json!(s)).map_err(Error::other);
        }
        let jwk = public(r)?;
        Ok(match jwk["crv"].as_str() {
            Some("Ed25519") => Algorithm::EdDSA,
            Some("P-256") => Algorithm::ES256,
            Some("P-521") => Algorithm::ES512,
            _ if jwk["kty"] == "RSA" => {
                if self.algorithm == Some(Algorithm::PS256) {
                    Algorithm::PS256
                } else {
                    Algorithm::RS256
                }
            }
            _ => self.algorithm.unwrap_or_default(),
        })
    }
    async fn keys(&self, c: &Ctx) -> Result<Vec<DbRecord>> {
        let mut keys = if let Some(f) = &self.get_jwks {
            f(()).await?
        } else {
            let mut query = FindManyArgs::new("jwks", []);
            query.limit = Some(i64::MAX as u64);
            current_adapter(&c.context.adapter).find_many(query).await?
        };
        keys.sort_by_key(|r| {
            std::cmp::Reverse((
                r.get("createdAt").and_then(DbValue::as_date),
                r.get("alg").and_then(DbValue::as_str).is_some(),
            ))
        });
        Ok(keys)
    }
    fn published(&self, r: &DbRecord) -> Result<Value> {
        let mut k = public(r)?;
        k["alg"] = json!(self.key_algorithm(r)?);
        k["kid"] = json!(value(r, "id")?);
        Ok(k)
    }
    pub async fn mint(&self, c: &Ctx, alg: Algorithm) -> Result<DbRecord> {
        let bits = self.rsa_bits;
        let mut key = tokio::task::spawn_blocking(move || generate(alg, bits))
            .await
            .map_err(Error::other)??;
        if let Some(obj) = key.as_object_mut() {
            obj.remove("kid");
            obj.remove("alg");
        }
        let public = crypto::public_jwk(&key).map_err(Error::other)?;
        let mut private = key.to_string();
        if !self.disable_private_key_encryption {
            private = json!(encrypt(c, &private)?).to_string()
        }
        let now = Utc::now();
        let mut data = record! {"alg"=>format!("{alg:?}"),"publicKey"=>public.to_string(),"privateKey"=>private,"createdAt"=>now};
        if let Some(curve) = public["crv"].as_str() {
            data.insert("crv".into(), curve.into());
        }
        if let Some(ttl) = self.rotation_interval {
            data.insert("expiresAt".into(), (now + Duration::seconds(ttl)).into());
        }
        if let Some(f) = &self.create_jwk {
            return f(data).await;
        }
        current_adapter(&c.context.adapter)
            .create(CreateArgs::new("jwks", data))
            .await
    }
    pub async fn resolve_signing_key(&self, c: &Ctx, o: &SigningOverrides) -> Result<DbRecord> {
        let keys = self.keys(c).await?;
        if let Some(id) = &o.signing_key_id {
            let k = keys
                .into_iter()
                .find(|k| k.get("id").and_then(DbValue::as_str) == Some(id))
                .ok_or_else(|| Error::msg(format!("signingKeyId {id} not found in JWKS")))?;
            if !live(&k, 0) {
                return Err(Error::msg("Requested signing key is expired"));
            }
            if let Some(alg) = o.signing_algorithm
                && self.key_algorithm(&k)? != alg
            {
                return Err(Error::msg("signingKeyId conflicts with signingAlgorithm"));
            }
            return Ok(k);
        }
        let primary = self.algorithm.unwrap_or_default();
        let wanted = o.signing_algorithm.unwrap_or(primary);
        let mut newest = None;
        for k in keys.into_iter().filter(|k| live(k, 0)) {
            let alg = self.key_algorithm(&k)?;
            if alg == wanted {
                return Ok(k);
            }
            if newest.is_none() {
                newest = Some((alg, k))
            }
        }
        if o.signing_algorithm.is_none()
            && let Some((alg, k)) = newest
            && (self.get_jwks.is_some() || !self.additional_algorithms.contains(&alg))
        {
            return Ok(k);
        }
        if wanted != primary && !self.additional_algorithms.contains(&wanted) {
            let extras = if self.additional_algorithms.is_empty() {
                "none".into()
            } else {
                format!("{:?}", self.additional_algorithms)
            };
            return Err(Error::msg(format!(
                "No key with alg {wanted:?} found in JWKS. keyPairConfig.alg={primary:?}, keyPairConfigs={extras}"
            )));
        }
        self.mint(c, wanted).await
    }
    async fn sign_local(&self, c: &Ctx, data: &Value, o: &SigningOverrides) -> Result<String> {
        let r = self.resolve_signing_key(c, o).await?;
        let alg = self.key_algorithm(&r)?;
        let raw = value(&r, "privateKey")?;
        let clear = if self.disable_private_key_encryption {
            raw.into()
        } else {
            decrypt(
                c,
                &serde_json::from_str::<String>(raw).map_err(Error::other)?,
            )?
        };
        let mut key: Value = serde_json::from_str(&clear).map_err(Error::other)?;
        key["kid"] = json!(value(&r, "id")?);
        key["alg"] = json!(alg);
        sign_key(data, &key, alg, o.typ.as_deref())
    }
    pub async fn sign_jwt(&self, c: &Ctx, mut data: Value, o: SigningOverrides) -> Result<String> {
        if !data.is_object() || o.typ.as_deref() == Some(CACHE_TYPE) {
            return Err(invalid());
        }
        let iat = data["iat"]
            .as_i64()
            .unwrap_or_else(|| Utc::now().timestamp());
        if data["exp"].is_null() {
            data["exp"] = to_exp_jwt(&self.expiration_time, iat)?.into()
        }
        if data["iss"].is_null() {
            data["iss"] = self.issuer.as_deref().unwrap_or(base(c)).into()
        }
        if data["aud"].is_null() {
            data["aud"] = self.audience.as_deref().unwrap_or(base(c)).into()
        }
        if data["iss"] == "" || data["aud"] == "" {
            c.context.logger.warn(
                "The JWT plugin signed a JWT without an issuer or audience",
                &[],
            )
        }
        if let Some(f) = &self.sign {
            return f(SignRequest {
                payload: data,
                overrides: o,
            })
            .await;
        }
        self.sign_local(c, &data, &o).await
    }
    async fn verify_local(&self, c: &Ctx, token: &str, cache: bool) -> Option<Value> {
        let header = crypto::decode_protected_header(token)?;
        if (header["typ"] == CACHE_TYPE) != cache {
            return None;
        }
        let kid = header["kid"].as_str()?;
        let r = self.keys(c).await.ok()?.into_iter().find(|r| {
            r.get("id").and_then(DbValue::as_str) == Some(kid) && live(r, self.grace_period)
        })?;
        verify_with_key(token, &self.published(&r).ok()?)
    }
    pub async fn verify_jwt(&self, c: &Ctx, token: &str) -> Option<Value> {
        let data = self.verify_local(c, token, false).await?;
        let iss = self.issuer.as_deref().unwrap_or(base(c));
        let aud = self.audience.as_deref().unwrap_or(base(c));
        if iss.is_empty() || aud.is_empty() {
            c.context.logger.warn(
                "The JWT plugin is verifying a JWT without checking its issuer or audience",
                &[],
            )
        }
        if !iss.is_empty() && data["iss"] != iss
            || !aud.is_empty()
                && data["aud"] != aud
                && !data["aud"]
                    .as_array()
                    .is_some_and(|v| v.iter().any(|a| a == aud))
            || data["sub"].as_str().is_none_or(str::is_empty)
            || !match &data["aud"] {
                Value::String(s) => !s.is_empty(),
                Value::Array(values) => !values.is_empty() && values.iter().all(Value::is_string),
                _ => false,
            }
        {
            return None;
        }
        Some(data)
    }
    async fn token(&self, c: &Ctx, s: SessionWithUser) -> Result<String> {
        let mut payload = if let Some(f) = &self.define_payload {
            f(s.clone()).await?
        } else {
            parse_user_output(&c.context.options, &s.user)?
        };
        if !payload.is_object() {
            return Err(invalid());
        }
        if payload["iat"].is_null() {
            payload["iat"] = Utc::now().timestamp().into()
        }
        payload["sub"] = if let Some(f) = &self.get_subject {
            f(s).await?
        } else {
            s.user.id
        }
        .into();
        self.sign_jwt(c, payload, SigningOverrides::default()).await
    }
}
#[async_trait::async_trait]
impl CookieCacheSigner for JwtPlugin {
    async fn sign(&self, c: &Ctx, payload: &CookieCachePayload, expires_in: i64) -> Result<String> {
        let mut data = json!(payload);
        let now = Utc::now().timestamp();
        data["sid"] = json!(payload.session.token);
        data["sub"] = json!(payload.user.id);
        data["iat"] = now.into();
        data["exp"] = (now + expires_in).into();
        data["iss"] = cookie_issuer(c).into();
        data["aud"] = CACHE_AUD.into();
        self.sign_local(
            c,
            &data,
            &SigningOverrides {
                typ: Some(CACHE_TYPE.into()),
                ..Default::default()
            },
        )
        .await
    }
    async fn verify(&self, c: &Ctx, token: &str) -> Result<Option<VerifiedCookieCache>> {
        let Some(data) = self.verify_local(c, token, true).await else {
            return Ok(None);
        };
        if data["iss"] != cookie_issuer(c)
            || data["aud"] != CACHE_AUD
            || data["sid"] != data["session"]["token"]
            || data["sub"] != data["user"]["id"]
            || data["sub"] != data["session"]["userId"]
        {
            return Ok(None);
        }
        let Some(expires_at) = data["exp"].as_i64().and_then(|n| n.checked_mul(1000)) else {
            return Ok(None);
        };
        Ok(crypto::cookies::parse_cookie_cache_payload(data)
            .and_then(|v| serde_json::from_value(v).ok())
            .map(|payload| VerifiedCookieCache {
                payload,
                expires_at,
            }))
    }
}
#[async_trait::async_trait]
impl Plugin for JwtPlugin {
    fn id(&self) -> &str {
        "jwt"
    }
    fn schema(&self) -> Option<Schema> {
        Some(Schema::from([(
            "jwks".into(),
            Table::new([
                ("publicKey", Field::string().required(true)),
                ("privateKey", Field::string().required(true).returned(false)),
                ("createdAt", Field::date().required(true)),
                ("expiresAt", Field::date().required(false)),
                ("alg", Field::string().required(false)),
                ("crv", Field::string().required(false)),
            ]),
        )]))
    }
    async fn init(&self, c: &AuthContext) -> Result<PluginInit> {
        if !self.jwks_path.starts_with('/') || self.jwks_path.contains("..") {
            return Err(Error::msg("Invalid jwksPath"));
        }
        if self.sign.is_some() && self.remote_url.is_none() {
            return Err(Error::msg("remoteUrl is required for custom signing"));
        }
        if let Some(url) = &self.remote_url
            && (url::Url::parse(url).is_err() || self.algorithm.is_none())
        {
            return Err(Error::msg("Set remoteUrl and keyPairConfig.alg"));
        }
        if !self.session_cookie_cache {
            return Ok(PluginInit::default());
        }
        if c.options.session.cookie_cache.strategy != Some(CookieCacheStrategy::Jwt)
            || self.sign.is_some()
        {
            return Err(Error::msg(
                "Session cookie signing requires strategy jwt and local keys",
            ));
        }
        if c.options.session.cookie_cache.max_age.unwrap_or(300) > self.grace_period {
            c.logger
                .warn("Session cache lifetime exceeds JWT key grace period", &[])
        }
        let plugin = self.clone();
        Ok(PluginInit {
            context: Some(Box::new(move |c| {
                c.session_config.cookie_cache_signer = Some(Arc::new(plugin))
            })),
            ..Default::default()
        })
    }
    fn hooks(&self) -> PluginHooks {
        PluginHooks {
            after: vec![hook(self, &["/get-session"], |p, c| async move {
                if !p.disable_setting_jwt_header
                    && matches!(&c.returned, Some(Ok(_)))
                    && let Some(s) = c.session().or_else(|| c.new_session())
                {
                    expose(&c, "set-auth-jwt", &p.token(&c, s).await?)?
                }
                Ok(Outcome::Continue)
            })],
            ..Default::default()
        }
    }
    fn endpoints(&self) -> Routes {
        let jwks = route_with_no_store(
            self,
            &format!("GET {}", self.jwks_path),
            false,
            |p, c| async move {
                if p.remote_url.is_some() {
                    return Err(ApiError::from_status(Status::NOT_FOUND, None).into());
                }
                let mut keys = p.keys(&c).await?;
                if keys.is_empty() {
                    keys.push(p.mint(&c, p.algorithm.unwrap_or_default()).await?)
                }
                let keys = keys
                    .iter()
                    .filter(|r| live(r, p.grace_period))
                    .map(|r| p.published(r))
                    .collect::<Result<Vec<_>>>()?;
                Ok(json!({"keys":keys}))
            },
        );
        Routes::from([
            ("getJwks".into(), jwks),
            (
                "getToken".into(),
                route(self, "GET /token", |p, c| async move {
                    let s = active_session(&c).await?;
                    Ok(json!({"token":p.token(&c,s).await?}))
                }),
            ),
            (
                "signJWT".into(),
                route(self, "", |mut p, c| async move {
                    let overrides = &c.body["overrideOptions"];
                    let opts = &overrides["jwt"];
                    if let Some(s) = opts["issuer"].as_str() {
                        p.issuer = Some(s.into())
                    }
                    if let Some(s) = opts["audience"].as_str() {
                        p.audience = Some(s.into())
                    }
                    if let Some(v) = opts.get("expirationTime") {
                        p.expiration_time = v.clone()
                    }
                    let o = serde_json::from_value(if overrides.is_object() {
                        overrides.clone()
                    } else {
                        c.body.clone()
                    })
                    .map_err(|_| invalid())?;
                    Ok(json!({"token":p.sign_jwt(&c,c.body["payload"].clone(),o).await?}))
                }),
            ),
            (
                "verifyJWT".into(),
                route(self, "", |mut p, c| async move {
                    if let Some(s) = c.body["issuer"].as_str() {
                        p.issuer = Some(s.into())
                    }
                    Ok(json!({"payload":p.verify_jwt(&c,field(&c,"token")?).await}))
                }),
            ),
        ])
    }
}
