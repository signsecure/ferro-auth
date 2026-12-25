//! The token endpoint.

use std::collections::BTreeSet;
use std::sync::Arc;

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::adapter::{
    CreateArgs, FindOneArgs, IncrementArgs, Operator, UpdateArgs, Where, WhereArgs,
};
use better_auth_core::db::schema::User;
use better_auth_core::db::{DbValue, from_record};
use better_auth_core::error::{Error, Result};
use better_auth_core::record;
use better_auth_crypto::{Alphabet, generate_random_string};
use better_auth_oauth2::{
    DpopReplayStore, Jwk, JwtHeader, SigningKeyMaterial, VerifyDpopProofOptions,
    decode_protected_header, generate_code_challenge, sign_jws, verify_dpop_proof,
};
use better_auth_plugins_auth::jwt::SigningOverrides;
use chrono::{DateTime, Utc};
use http::StatusCode;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::authentication_context::{LEVEL_0_ACR, strip_reserved_id_token_claims};
use crate::claims::{AccessTokenClaimsInput, resolve_access_token_claims};
use crate::claims_request::get_requested_user_info_claims;
use crate::dpop::{
    DeferredReplayStore, create_dpop_replay_store, get_dpop_proof_jwt, get_endpoint_url,
};
use crate::error::{bad_request, oauth_error};
use crate::extensions::{
    collect_extension_id_token_claims, get_extension_grant_handler, get_supported_grant_types,
};
use crate::introspect::{require_active_access_token, validate_access_token};
use crate::oauth_client::client_credentials::is_user_delegated_scope;
use crate::resources::{ResolvedResourcePolicy, parse_algorithm, resolve_resource_policy};
use crate::standard_claims::{STANDARD_CLAIM_NAMES, get_supported_claims};
use crate::types::oauth::{AUTHORIZATION_CODE, CLIENT_CREDENTIALS, REFRESH_TOKEN};
use crate::types::zod::verification_value_schema;
use crate::types::{
    Claims, Client, Confirmation, DecodedRefreshToken, IdTokenClaimsInput,
    OAuthAuthenticatedClient, OAuthClaimExtensionInput, OAuthClientAuthenticationRequest,
    OAuthExtensionGrantHandlerInput, OAuthOptions, OAuthRefreshToken, OAuthTokenIssueParams,
    OAuthTokenResponse, Provider, SharedContext, StoreTokenType, TokenResponseFieldsInput,
    VerificationValue,
};
use crate::utils::jwks::{get_jwt_plugin, get_token_issuer, is_invalid_jwt_error};
use crate::utils::{
    ClientCredentials, ClientRequirements, body_fields, client_allows_grant, decrypt,
    decrypt_stored_client_secret, encrypt, extract_client_credentials, find_session_by_id,
    from_seconds, get_auth_endpoint_url, get_client, insert_list, is_pkce_required,
    is_session_bound_refresh_token, non_empty, now_seconds, random_letters,
    resolve_refresh_token_session, resolve_subject_identifier, split_scopes, store_token, text,
    to_resource_list, validate_client_credentials, validate_client_scopes,
};

const ACCESS_TOKEN: &str = "oauthAccessToken";
const REFRESH_TOKEN_MODEL: &str = "oauthRefreshToken";

/// The `token_type` of a token with this confirmation.
pub(crate) fn confirmation_token_type(confirmation: Option<&Confirmation>) -> &'static str {
    match confirmation.and_then(Confirmation::as_jkt) {
        Some(jkt) if !jkt.is_empty() => "DPoP",
        _ => "Bearer",
    }
}

fn unsupported_grant_type(grant_type: &str) -> Error {
    bad_request(
        "unsupported_grant_type",
        format!("unsupported grant_type {grant_type}"),
    )
}

fn invalid_refresh_token() -> Error {
    bad_request("invalid_grant", "invalid refresh token")
}

/// Issues tokens for a grant.
pub(crate) async fn token_endpoint(ctx: &SharedContext, provider: &Provider) -> Result<Value> {
    let body = body_fields(ctx);
    let grant_type = text(&body, "grant_type").unwrap_or_default();
    if !get_supported_grant_types(provider)
        .iter()
        .any(|known| known == grant_type)
    {
        return Err(unsupported_grant_type(grant_type));
    }
    let response = match grant_type {
        AUTHORIZATION_CODE => Box::pin(authorization_code_grant(ctx, provider)).await,
        CLIENT_CREDENTIALS => Box::pin(client_credentials_grant(ctx, provider)).await,
        REFRESH_TOKEN => Box::pin(refresh_token_grant(ctx, provider)).await,
        grant_type => {
            let handler = get_extension_grant_handler(provider, grant_type)
                .ok_or_else(|| unsupported_grant_type(grant_type))?;
            let input = OAuthExtensionGrantHandlerInput {
                ctx: ctx.clone(),
                opts: provider.clone(),
                grant_type: grant_type.to_owned(),
                provider: OAuthProviderApi::new(ctx, provider, Some(grant_type)),
            };
            handler(input).await
        }
    };
    response.map(Value::Object)
}

/// What extensions can do with the provider while they serve a request.
#[derive(Clone)]
pub struct OAuthProviderApi {
    ctx: SharedContext,
    provider: Provider,
    grant_type: Option<String>,
}

/// Creates the API for a request. `grant_type` is the grant tokens are issued
/// for.
pub fn get_oauth_provider_api(
    ctx: &SharedContext,
    provider: &Provider,
    grant_type: Option<&str>,
) -> OAuthProviderApi {
    OAuthProviderApi::new(ctx, provider, grant_type)
}

impl OAuthProviderApi {
    fn new(ctx: &SharedContext, provider: &Provider, grant_type: Option<&str>) -> Self {
        Self {
            ctx: ctx.clone(),
            provider: provider.clone(),
            grant_type: grant_type.map(str::to_owned),
        }
    }

    /// Finds a client, also through client discoveries.
    pub async fn get_client(&self, client_id: &str) -> Result<Option<Client>> {
        get_client(&self.ctx, &self.provider, client_id).await
    }

    /// Authenticates the client that sent the request.
    ///
    /// The audience of assertions is the endpoint that serves the request.
    pub async fn authenticate_client(
        &self,
        request: OAuthClientAuthenticationRequest,
    ) -> Result<OAuthAuthenticatedClient> {
        let path = match self.ctx.path.as_str() {
            "" => "/oauth2/token",
            path => path,
        };
        let audience = get_auth_endpoint_url(&self.ctx.context, path);
        let credentials =
            extract_client_credentials(&self.ctx, &self.provider, Some(&audience)).await?;
        let credentials = require_client_id(credentials)?;
        if request.require_credentials != Some(false)
            && credentials.client_secret.is_none()
            && !credentials.pre_verified
        {
            return Err(bad_request(
                "invalid_client",
                "Missing required client credentials",
            ));
        }
        let client = validate_client_credentials(
            &self.ctx,
            &self.provider,
            &credentials,
            ClientRequirements {
                scopes: request.scopes.as_deref(),
                grant_type: self.grant_type.as_deref(),
            },
        )
        .await?;
        Ok(OAuthAuthenticatedClient {
            client_id: credentials.client_id,
            client,
            method: credentials.method,
            confirmation: credentials.confirmation,
        })
    }

    /// Issues the tokens of this grant.
    ///
    /// The caller must have checked that the client may have the scopes,
    /// user, and resources in `params`.
    pub async fn issue_tokens(&self, params: OAuthTokenIssueParams) -> Result<OAuthTokenResponse> {
        let Some(grant_type) = &self.grant_type else {
            return Err(oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "issueTokens requires a grant type; pass it to getOAuthProviderApi(ctx, opts, grantType).",
            ));
        };
        create_user_tokens(&self.ctx, &self.provider, grant_type, params, None).await
    }

    /// What a token is stored as.
    pub async fn hash_token(&self, token: &str, kind: StoreTokenType) -> Result<String> {
        store_token(&self.provider, token, kind).await
    }

    /// Reads an access token. The result can be inactive.
    pub async fn validate_access_token(
        &self,
        token: &str,
        client_id: Option<&str>,
    ) -> Result<Claims> {
        validate_access_token(&self.ctx, &self.provider, token, client_id).await
    }

    /// Reads an access token and fails with a bearer challenge when it is not
    /// active.
    ///
    /// Does not check the proof of tokens bound to a DPoP key.
    pub async fn require_active_access_token(
        &self,
        token: &str,
        client_id: Option<&str>,
    ) -> Result<Claims> {
        require_active_access_token(&self.ctx, &self.provider, token, client_id).await
    }
}

fn require_client_id(credentials: Option<ClientCredentials>) -> Result<ClientCredentials> {
    credentials
        .filter(|credentials| !credentials.client_id.is_empty())
        .ok_or_else(|| bad_request("invalid_request", "Missing required client_id"))
}

struct AccessTokenLifetime {
    iat: i64,
    exp: i64,
}

async fn create_jwt_access_token(
    ctx: &SharedContext,
    issuance: &Issuance<'_>,
    claims: Claims,
    lifetime: &AccessTokenLifetime,
) -> Result<String> {
    let plugin = get_jwt_plugin(&ctx.context)?;
    let client_id = issuance.client.client_id.as_str();
    let mut payload = claims;
    let mut set = |name: &str, value: Value| payload.insert(name.to_owned(), value);
    let subject = issuance.user.map_or(client_id, |user| user.id.as_str());
    set("sub", subject.into());
    set("aud", issuance.policy.audience_claim().into());
    set("client_id", client_id.into());
    set("azp", client_id.into());
    set("scope", issuance.scopes().join(" ").into());
    set(
        "iss",
        get_token_issuer(&ctx.context, issuance.provider)?.into(),
    );
    set("iat", lifetime.iat.into());
    set("exp", lifetime.exp.into());
    let jti = generate_random_string(32, Alphabet::UrlSafe).map_err(Error::other)?;
    set("jti", jti.into());
    match issuance.session_id {
        Some(session_id) => set("sid", session_id.into()),
        None => payload.remove("sid"),
    };
    if let Some(confirmation) = &issuance.confirmation {
        payload.insert("cnf".into(), json!(confirmation));
    }
    let overrides = SigningOverrides {
        signing_key_id: issuance.policy.signing_key_id.clone(),
        signing_algorithm: issuance
            .policy
            .signing_algorithm
            .as_deref()
            .and_then(parse_algorithm),
        typ: Some("at+jwt".into()),
    };
    plugin.sign_jwt(ctx, payload.into(), overrides).await
}

/// The first half of the hash of a token, by the algorithm of the ID token.
fn compute_oidc_hash(token: &str, algorithm: &str) -> String {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use sha2::{Digest, Sha256, Sha384, Sha512};
    let digest = if algorithm == "EdDSA" || algorithm.ends_with("512") {
        Sha512::digest(token).to_vec()
    } else if algorithm.ends_with("384") {
        Sha384::digest(token).to_vec()
    } else {
        Sha256::digest(token).to_vec()
    };
    URL_SAFE_NO_PAD.encode(&digest[..digest.len() / 2])
}

/// A client secret as the key of ID tokens.
pub(crate) fn client_secret_key(secret: &str) -> Result<Jwk> {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    serde_json::from_value(json!({ "kty": "oct", "k": URL_SAFE_NO_PAD.encode(secret) }))
        .map_err(Error::other)
}

fn sign_with_client_secret(payload: &Claims, secret: &str) -> Result<String> {
    let header = JwtHeader {
        alg: Some("HS256".into()),
        ..JwtHeader::default()
    };
    let key = client_secret_key(secret)?;
    sign_jws(&header, payload, SigningKeyMaterial::Jwk(&key)).map_err(Error::other)
}

async fn create_id_token(
    ctx: &SharedContext,
    issuance: &Issuance<'_>,
    user: &User,
    access_token: &str,
    extra_claims: Claims,
) -> Result<Option<String>> {
    let (provider, client) = (issuance.provider, issuance.client);
    let iat = now_seconds();
    let exp = iat + provider.id_token_expires_in.unwrap_or(36_000);
    let mut payload = match &provider.custom_id_token_claims {
        Some(custom) => {
            let input = IdTokenClaimsInput {
                user: user.clone(),
                scopes: issuance.scopes().to_vec(),
                metadata: client.parsed_metadata(),
            };
            strip_reserved_id_token_claims(custom(input).await?)
        }
        None => Claims::new(),
    };
    let plugin = match provider.disable_jwt_plugin {
        true => None,
        false => Some(get_jwt_plugin(&ctx.context)?),
    };
    let mut overrides = SigningOverrides::default();
    let algorithm = match &plugin {
        None => "HS256".to_owned(),
        Some(plugin) if plugin.sign.is_some() => {
            format!("{:?}", plugin.algorithm.unwrap_or_default())
        }
        Some(plugin) => {
            // The hash below depends on the algorithm, so sign with this key.
            let key = plugin
                .resolve_signing_key(ctx, &SigningOverrides::default())
                .await?;
            overrides.signing_key_id = key.get("id").and_then(DbValue::as_str).map(str::to_owned);
            format!("{:?}", plugin.key_algorithm(&key)?)
        }
    };
    let owned: [(&str, Option<Value>); 11] = [
        (
            "auth_time",
            issuance.auth_time.map(|time| time.timestamp().into()),
        ),
        (
            "at_hash",
            Some(compute_oidc_hash(access_token, &algorithm).into()),
        ),
        ("acr", Some(LEVEL_0_ACR.into())),
        (
            "iss",
            Some(get_token_issuer(&ctx.context, provider)?.into()),
        ),
        (
            "sub",
            Some(resolve_subject_identifier(&user.id, client, provider)?.into()),
        ),
        ("aud", Some(client.client_id.as_str().into())),
        ("nonce", issuance.nonce.map(Value::from)),
        ("iat", Some(iat.into())),
        ("exp", Some(exp.into())),
        (
            "sid",
            issuance
                .session_id
                .filter(|_| {
                    client.enable_end_session == Some(true)
                        || client
                            .backchannel_logout_uri
                            .as_ref()
                            .is_some_and(|uri| !uri.is_empty())
                })
                .map(Value::from),
        ),
        ("azp", None),
    ];
    for (name, value) in owned {
        if let Some(value) = value {
            payload.insert(name.to_owned(), value);
        }
    }
    // Standard claims belong to the UserInfo response. An extension must not
    // add them on its own.
    for (name, value) in strip_reserved_id_token_claims(extra_claims) {
        if !payload.contains_key(&name) && !STANDARD_CLAIM_NAMES.contains(&name.as_str()) {
            payload.insert(name, value);
        }
    }
    let Some(plugin) = plugin else {
        let Some(secret) = client.client_secret.as_deref().filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        let secret = decrypt_stored_client_secret(ctx, provider, secret).await?;
        return sign_with_client_secret(&payload, &secret).map(Some);
    };
    let is_custom = plugin.sign.is_some();
    let token = plugin.sign_jwt(ctx, payload.into(), overrides).await?;
    if is_custom {
        let signed_with = decode_protected_header(&token)
            .map_err(Error::other)?
            .alg
            .unwrap_or_default();
        if signed_with != algorithm {
            return Err(oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                format!(
                    "ID token signed with \"{signed_with}\" but at_hash was computed for \"{algorithm}\". Ensure jwt.sign uses the algorithm declared in keyPairConfig.alg."
                ),
            ));
        }
    }
    Ok(Some(token))
}

async fn encode_refresh_token(
    opts: &OAuthOptions,
    token: String,
    session_id: Option<&str>,
) -> Result<String> {
    let token = match &opts.format_refresh_token {
        Some(format) => (format.encrypt)((token, session_id.map(str::to_owned))).await?,
        None => token,
    };
    Ok(match &opts.prefix.refresh_token {
        Some(prefix) => format!("{prefix}{token}"),
        None => token,
    })
}

async fn decode_refresh_token(opts: &OAuthOptions, token: &str) -> Result<DecodedRefreshToken> {
    let prefix = opts.prefix.refresh_token.as_deref().unwrap_or_default();
    let token = token
        .strip_prefix(prefix)
        .ok_or_else(|| bad_request("invalid_token", "refresh token not found"))?;
    match &opts.format_refresh_token {
        Some(format) => (format.decrypt)(token.to_owned()).await,
        None => Ok(DecodedRefreshToken {
            session_id: None,
            token: token.to_owned(),
        }),
    }
}

/// Decodes a token that may not be a refresh token.
pub(crate) async fn decode_refresh_token_for_lookup(
    opts: &OAuthOptions,
    token: &str,
) -> Result<DecodedRefreshToken> {
    decode_refresh_token(opts, token).await.map_err(|error| {
        if is_invalid_jwt_error(&error) {
            return bad_request("invalid_token", "refresh token not found");
        }
        error
    })
}

pub(crate) async fn find_refresh_token(
    ctx: &AuthEndpointContext,
    opts: &OAuthOptions,
    token: &str,
) -> Result<Option<OAuthRefreshToken>> {
    let stored = store_token(opts, token, StoreTokenType::RefreshToken).await?;
    ctx.context
        .adapter
        .find_one(FindOneArgs::new(
            REFRESH_TOKEN_MODEL,
            [Where::eq("token", stored)],
        ))
        .await?
        .map(from_record)
        .transpose()
}

fn row_id(row: &better_auth_core::db::DbRecord) -> Result<String> {
    match row.get("id") {
        Some(DbValue::String(id)) => Ok(id.clone()),
        Some(DbValue::Integer(id)) => Ok(id.to_string()),
        _ => Err(Error::msg("The created row has no id")),
    }
}

async fn create_opaque_access_token(
    ctx: &AuthEndpointContext,
    issuance: &Issuance<'_>,
    lifetime: &AccessTokenLifetime,
    refresh_id: Option<&str>,
) -> Result<String> {
    let provider = issuance.provider;
    let token = match &provider.generate_opaque_access_token {
        Some(generate) => generate(()).await?,
        None => random_letters(),
    };
    let stored = store_token(provider, &token, StoreTokenType::AccessToken).await?;
    let adapter = &ctx.context.adapter;
    let mut data = record! {
                "token" => stored,
                "clientId" => issuance.client.client_id.as_str(),
                "sessionId" => issuance.session_id,
                "userId" => issuance.user.map(|user| user.id.as_str()),
                "referenceId" => issuance.reference_id,
                "authorizationCodeId" => issuance.authorization_code_id,
                "refreshId" => refresh_id,
                "confirmation" => issuance.confirmation_value(),
                "scopes" => issuance.scopes().to_vec(),
                "createdAt" => from_seconds(lifetime.iat),
                "expiresAt" => from_seconds(lifetime.exp),
    };
    insert_list(&mut data, "resources", issuance.resources);
    insert_list(
        &mut data,
        "requestedUserInfoClaims",
        issuance.requested_claims(),
    );
    let created = adapter.create(CreateArgs::new(ACCESS_TOKEN, data)).await;
    let revoked = || bad_request("invalid_grant", "grant revoked during token issuance");
    // The refresh token can be revoked while its access token is stored.
    let is_grant_revoked = match refresh_id {
        Some(id) => !refresh_token_exists(ctx, id).await?,
        None => false,
    };
    match created {
        Ok(row) if is_grant_revoked => {
            adapter
                .delete(WhereArgs::new(
                    ACCESS_TOKEN,
                    [Where::eq("id", row_id(&row)?)],
                ))
                .await?;
            Err(revoked())
        }
        Ok(_) => {
            let prefix = provider.prefix.opaque_access_token.as_deref();
            Ok(format!("{}{token}", prefix.unwrap_or_default()))
        }
        Err(error) if is_grant_revoked => {
            ctx.context.logger.warn(
                "access token not stored: its refresh token was revoked during issuance",
                &[error.into()],
            );
            Err(revoked())
        }
        Err(error) => Err(error),
    }
}

async fn refresh_token_exists(ctx: &AuthEndpointContext, id: &str) -> Result<bool> {
    let row = ctx
        .context
        .adapter
        .find_one(FindOneArgs::new(REFRESH_TOKEN_MODEL, [Where::eq("id", id)]))
        .await?;
    Ok(row.is_some())
}

/// Deletes every refresh token a client has for a user, with the access tokens
/// issued from them.
pub(crate) async fn invalidate_refresh_family(
    ctx: &AuthEndpointContext,
    client_id: &str,
    user_id: &str,
) -> Result<()> {
    let adapter = &ctx.context.adapter;
    let of_grant = || {
        vec![
            Where::eq("clientId", client_id),
            Where::eq("userId", user_id),
        ]
    };
    let mut linked = of_grant();
    linked.push(Where::new("refreshId", Operator::Ne, DbValue::Null));
    let access_tokens = WhereArgs::new(ACCESS_TOKEN, linked);
    adapter.delete_many(access_tokens.clone()).await?;
    adapter
        .delete_many(WhereArgs::new(REFRESH_TOKEN_MODEL, of_grant()))
        .await?;
    // An access token can be stored between the two steps above.
    adapter.delete_many(access_tokens).await?;
    Ok(())
}

/// Refuses a code that is unknown or used, and revokes what was issued for it.
async fn reject_authorization_code<T>(
    ctx: &AuthEndpointContext,
    authorization_code_id: &str,
) -> Result<T> {
    for model in [ACCESS_TOKEN, REFRESH_TOKEN_MODEL, ACCESS_TOKEN] {
        let filter = [Where::eq("authorizationCodeId", authorization_code_id)];
        let deleted = ctx
            .context
            .adapter
            .delete_many(WhereArgs::new(model, filter))
            .await;
        if let Err(error) = deleted {
            ctx.context
                .logger
                .error("authorization code replay cleanup failed", &[error.into()]);
        }
    }
    Err(bad_request("invalid_grant", "invalid code"))
}

struct CreatedRefreshToken {
    id: String,
    token: String,
}

async fn create_refresh_token(
    ctx: &AuthEndpointContext,
    issuance: &Issuance<'_>,
    user: &User,
    iat: i64,
    exp: i64,
) -> Result<CreatedRefreshToken> {
    let provider = issuance.provider;
    let original = issuance.refresh_token;
    let token = match &provider.generate_refresh_token {
        Some(generate) => generate(()).await?,
        None => random_letters(),
    };
    let session_id = original
        .and_then(|original| original.session_id.as_deref())
        .or(issuance.session_id);
    let adapter = &ctx.context.adapter;
    if let Some(original) = original {
        let rotated_at = from_seconds(iat);
        let mut rotation = record! { "revoked" => rotated_at, "rotatedAt" => rotated_at };
        let reuse_interval = provider.refresh_token_reuse_interval.unwrap_or_default();
        if reuse_interval > 0 {
            rotation.insert(
                "rotationReplayExpiresAt".into(),
                from_seconds(iat + reuse_interval).into(),
            );
        }
        let rotated = adapter
            .increment_one(IncrementArgs {
                model: REFRESH_TOKEN_MODEL.into(),
                where_clause: vec![
                    Where::eq("id", original.id.as_str()),
                    Where::eq("revoked", DbValue::Null),
                ],
                increment: IndexMap::new(),
                set: Some(rotation),
            })
            .await?;
        if rotated.is_none() {
            return Err(invalid_refresh_token());
        }
    }
    let stored = store_token(provider, &token, StoreTokenType::RefreshToken).await?;
    let mut data = record! {
                "token" => stored,
                "clientId" => issuance.client.client_id.as_str(),
                "sessionId" => session_id,
                "userId" => user.id.as_str(),
                "referenceId" => issuance.reference_id,
                "authorizationCodeId" => issuance.authorization_code_id,
                "authTime" => issuance.auth_time,
                "confirmation" => issuance.confirmation_value(),
                "scopes" => issuance.scopes().to_vec(),
                "createdAt" => from_seconds(iat),
                "expiresAt" => from_seconds(exp),
    };
    insert_list(&mut data, "resources", issuance.refresh_resources);
    insert_list(
        &mut data,
        "requestedUserInfoClaims",
        issuance.requested_claims(),
    );
    let row = adapter
        .create(CreateArgs::new(REFRESH_TOKEN_MODEL, data))
        .await?;
    Ok(CreatedRefreshToken {
        id: row_id(&row)?,
        token: encode_refresh_token(provider, token, session_id).await?,
    })
}

fn invalid_dpop_proof(description: &str) -> Error {
    bad_request("invalid_dpop_proof", description)
}

/// Verifies the DPoP proof of a request and returns the key to bind tokens to.
async fn resolve_dpop_token_binding(
    ctx: &AuthEndpointContext,
    opts: &OAuthOptions,
    client: &Client,
    is_required: bool,
    code_jkt: Option<&str>,
    refresh_token: Option<&OAuthRefreshToken>,
    replay_store: Option<Arc<dyn DpopReplayStore>>,
) -> Result<Option<Confirmation>> {
    let refresh_jkt = refresh_token
        .and_then(|token| token.confirmation.as_ref()?.as_jkt())
        .filter(|jkt| !jkt.is_empty());
    let expected_jkt = refresh_jkt.or(code_jkt).filter(|jkt| !jkt.is_empty());
    let client_requires = client.dpop_bound_access_tokens == Some(true)
        || client.parsed_metadata().is_some_and(|metadata| {
            metadata.get("dpop_bound_access_tokens") == Some(&Value::Bool(true))
        });
    let Some(proof_jwt) = get_dpop_proof_jwt(ctx) else {
        if client_requires || is_required || expected_jkt.is_some() {
            return Err(invalid_dpop_proof("DPoP proof header is required"));
        }
        return Ok(None);
    };
    let path = match ctx.path.as_str() {
        "" => "/oauth2/token",
        path => path,
    };
    let replay_store = match replay_store {
        Some(store) => store,
        None => create_dpop_replay_store(&ctx.context)?,
    };
    let proof = verify_dpop_proof(VerifyDpopProofOptions {
        proof_jwt: proof_jwt.to_owned(),
        method: "POST".into(),
        url: get_endpoint_url(ctx, path),
        access_token: None,
        expected_jkt: expected_jkt.map(str::to_owned),
        require_ath: false,
        now_seconds: None,
        proof_max_age_seconds: opts.dpop.proof_max_age_seconds,
        signing_algorithms: opts.dpop.signing_algorithms.clone(),
        replay_store: Some(replay_store),
    });
    match proof.await {
        Ok(proof) => Ok(Some(Confirmation::jkt(proof.jkt))),
        Err(error) if error.is_dpop_proof_error() => Err(invalid_dpop_proof(&error.to_string())),
        Err(error) => Err(Error::other(error)),
    }
}

/// A DPoP proof that was verified before a single-use grant is redeemed.
pub(crate) struct CheckedDpopProof {
    pub confirmation: Option<Confirmation>,
    replay_store: Arc<DeferredReplayStore>,
}

impl CheckedDpopProof {
    /// Marks the proof as used. Call this once the grant is redeemed.
    pub async fn record_replay(&self, ctx: &AuthEndpointContext) -> Result<()> {
        if self.replay_store.commit(&ctx.context).await? {
            return Ok(());
        }
        Err(invalid_dpop_proof("DPoP proof jti has already been used"))
    }
}

/// Verifies the DPoP proof without marking it as used, so that a failure does
/// not cost the client its code.
pub(crate) async fn check_dpop_proof_before_consume(
    ctx: &AuthEndpointContext,
    opts: &OAuthOptions,
    client: &Client,
    policy: &ResolvedResourcePolicy,
    code_jkt: Option<&str>,
) -> Result<CheckedDpopProof> {
    let replay_store = Arc::new(DeferredReplayStore::default());
    let confirmation = resolve_dpop_token_binding(
        ctx,
        opts,
        client,
        policy.requires_dpop,
        code_jkt,
        None,
        Some(replay_store.clone()),
    )
    .await?;
    Ok(CheckedDpopProof {
        confirmation,
        replay_store,
    })
}

/// What a refresh asked for. A repeated refresh must ask for the same.
#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReplayRequest {
    effective_scopes: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    requested_resources: Option<BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    confirmation: Option<Confirmation>,
}

/// The answer to a refresh, kept to repeat it for a while.
#[derive(Serialize, Deserialize)]
struct RotationReplay {
    request: ReplayRequest,
    response: OAuthTokenResponse,
}

impl RotationReplay {
    fn is_valid(&self) -> bool {
        let get = |name: &str| self.response.get(name);
        let is_optional_text = |name| get(name).is_none_or(Value::is_string);
        get("access_token").is_some_and(Value::is_string)
            && get("expires_in").is_some_and(Value::is_number)
            && get("expires_at").is_some_and(Value::is_number)
            && get("token_type").is_some_and(|kind| kind == "Bearer" || kind == "DPoP")
            && get("scope").is_some_and(Value::is_string)
            && is_optional_text("refresh_token")
            && is_optional_text("id_token")
    }
}

fn to_replay_request(
    scopes: &[String],
    resources: Option<&[String]>,
    confirmation: Option<Confirmation>,
) -> ReplayRequest {
    ReplayRequest {
        effective_scopes: scopes.iter().cloned().collect(),
        requested_resources: resources.map(|resources| resources.iter().cloned().collect()),
        confirmation,
    }
}

fn is_within_reuse_interval(token: &OAuthRefreshToken) -> bool {
    token.rotated_at.is_some()
        && token
            .rotation_replay_expires_at
            .is_some_and(|expires_at| expires_at >= Utc::now())
}

async fn store_rotation_replay(
    ctx: &AuthEndpointContext,
    refresh_token_id: &str,
    replay: &RotationReplay,
) -> Result<()> {
    let replay = serde_json::to_string(replay).map_err(Error::other)?;
    let update = record! { "rotationReplayResponse" => encrypt(ctx, &replay)? };
    let filter = [Where::eq("id", refresh_token_id)];
    ctx.context
        .adapter
        .update(UpdateArgs::new(REFRESH_TOKEN_MODEL, filter, update))
        .await?;
    Ok(())
}

/// The earlier answer to the same refresh.
fn get_rotation_replay(
    ctx: &AuthEndpointContext,
    token: &OAuthRefreshToken,
    request: &ReplayRequest,
) -> Option<OAuthTokenResponse> {
    let stored = token.rotation_replay_response.as_deref()?;
    let replay = decrypt(ctx, stored)
        .and_then(|replay| serde_json::from_str::<RotationReplay>(&replay).map_err(Error::other));
    match replay {
        Ok(replay) => (replay.is_valid() && replay.request == *request).then_some(replay.response),
        Err(error) => {
            ctx.context
                .logger
                .error("refresh token rotation replay failed", &[error.into()]);
            None
        }
    }
}

/// Everything the tokens of one response share.
struct Issuance<'a> {
    provider: &'a Provider,
    client: &'a Client,
    user: Option<&'a User>,
    reference_id: Option<&'a str>,
    session_id: Option<&'a str>,
    nonce: Option<&'a str>,
    authorization_code_id: Option<&'a str>,
    /// The token that is rotated.
    refresh_token: Option<&'a OAuthRefreshToken>,
    auth_time: Option<DateTime<Utc>>,
    resources: Option<&'a [String]>,
    refresh_resources: Option<&'a [String]>,
    requested_user_info_claims: Vec<String>,
    confirmation: Option<Confirmation>,
    policy: ResolvedResourcePolicy,
}

impl Issuance<'_> {
    fn scopes(&self) -> &[String] {
        &self.policy.effective_scopes
    }

    fn requested_claims(&self) -> Option<&[String]> {
        let claims = self.requested_user_info_claims.as_slice();
        (!claims.is_empty()).then_some(claims)
    }

    fn confirmation_value(&self) -> DbValue {
        match &self.confirmation {
            Some(confirmation) => json!(confirmation).into(),
            None => DbValue::Null,
        }
    }
}

fn get_access_token_expiration(
    opts: &OAuthOptions,
    has_user: bool,
    scopes: &[String],
    iat: i64,
) -> Result<i64> {
    let lifetime = if has_user {
        opts.access_token_expires_in
    } else {
        opts.m2m_access_token_expires_in
    };
    let mut exp = iat + lifetime.unwrap_or(3600);
    if let Some(expirations) = &opts.scope_expirations {
        for expiration in scopes.iter().filter_map(|scope| expirations.get(scope)) {
            exp = exp.min(expiration.resolve(iat)?);
        }
    }
    Ok(exp)
}

async fn create_user_tokens(
    ctx: &SharedContext,
    provider: &Provider,
    grant_type: &str,
    params: OAuthTokenIssueParams,
    authorization_code_id: Option<&str>,
) -> Result<OAuthTokenResponse> {
    let iat = now_seconds();
    let client = &params.client;
    let user = params.user.as_ref();
    let existing = params.refresh_token.as_ref();
    let session_id = params.session_id.as_deref().filter(|id| !id.is_empty());
    let policy = resolve_resource_policy(
        &ctx.context,
        provider,
        params.resources.as_deref(),
        &client.client_id,
        &params.scopes,
    )
    .await?;
    let mut exp = get_access_token_expiration(provider, user.is_some(), &params.scopes, iat)?;
    if let Some(ttl) = policy.access_token_ttl {
        exp = exp.min(iat + ttl);
    }
    let refresh_lifetime = provider.refresh_token_expires_in.unwrap_or(2_592_000);
    let refresh_exp = iat + refresh_lifetime.min(policy.refresh_token_ttl.unwrap_or(i64::MAX));
    let effective_scopes = policy.effective_scopes.clone();

    let has_offline_access =
        |scopes: &[String]| scopes.iter().any(|scope| scope == "offline_access");
    let refresh_user = user.filter(|_| {
        client_allows_grant(client, REFRESH_TOKEN)
            && (existing.is_some_and(|token| has_offline_access(&token.scopes))
                || has_offline_access(&params.scopes))
    });
    if refresh_user.is_some()
        && session_id.is_none()
        && existing.is_some_and(|token| is_session_bound_refresh_token(token, &effective_scopes))
    {
        return Err(invalid_refresh_token());
    }
    let is_jwt = !policy.audience.is_empty() && !provider.disable_jwt_plugin;
    let id_token_user = user.filter(|_| effective_scopes.iter().any(|scope| scope == "openid"));
    let metadata = client.parsed_metadata();
    let id_token_claims = match id_token_user {
        Some(user) => {
            let input = OAuthClaimExtensionInput {
                ctx: ctx.clone(),
                opts: provider.clone(),
                user: Some(user.clone()),
                client: client.clone(),
                scopes: effective_scopes.clone(),
                grant_type: Some(grant_type.to_owned()),
                reference_id: params.reference_id.clone(),
                session_id: params.session_id.clone(),
                resources: params.resources.clone(),
                metadata: metadata.clone(),
            };
            let mut claims = collect_extension_id_token_claims(provider, &input).await?;
            claims.extend(params.id_token_claims.clone().unwrap_or_default());
            claims
        }
        None => Claims::new(),
    };
    let mut response = match &provider.custom_token_response_fields {
        Some(custom) => {
            let input = TokenResponseFieldsInput {
                grant_type: grant_type.to_owned(),
                user: user.cloned(),
                scopes: effective_scopes.clone(),
                metadata: metadata.clone(),
                verification_value: params.verification_value.clone(),
            };
            custom(input).await?
        }
        None => OAuthTokenResponse::new(),
    };
    let confirmation = match &params.confirmation {
        Some(confirmation) => Some(confirmation.clone()),
        None => {
            let code = params.verification_value.as_ref();
            resolve_dpop_token_binding(
                ctx,
                provider,
                client,
                policy.requires_dpop,
                code.and_then(|code| code.param("dpop_jkt")),
                existing,
                None,
            )
            .await?
        }
    };
    let requested_user_info_claims = params
        .requested_user_info_claims
        .as_ref()
        .or_else(|| existing?.requested_user_info_claims.as_ref());
    let issuance = Issuance {
        provider,
        client,
        user,
        reference_id: params.reference_id.as_deref(),
        session_id,
        nonce: params.nonce.as_deref(),
        authorization_code_id,
        refresh_token: existing,
        auth_time: params.auth_time,
        resources: params.resources.as_deref(),
        refresh_resources: existing
            .and_then(|token| token.resources.as_deref())
            .or(params.original_resources.as_deref())
            .or(params.resources.as_deref()),
        requested_user_info_claims: requested_user_info_claims.cloned().unwrap_or_default(),
        confirmation,
        policy,
    };
    let lifetime = AccessTokenLifetime { iat, exp };
    let mut refresh_token = None;
    let access_token = if is_jwt {
        let claims = resolve_access_token_claims(
            ctx,
            provider,
            AccessTokenClaimsInput {
                user,
                client,
                scopes: &effective_scopes,
                resources: issuance.resources,
                reference_id: issuance.reference_id,
                grant_type: Some(grant_type),
                session_id,
                per_request_claims: params.access_token_claims.clone(),
                resource_policy_claims: issuance.policy.custom_claims.clone(),
            },
        )
        .await?;
        let token = create_jwt_access_token(ctx, &issuance, claims, &lifetime).await?;
        if let Some(user) = refresh_user {
            refresh_token =
                Some(create_refresh_token(ctx, &issuance, user, iat, refresh_exp).await?);
        }
        token
    } else {
        // An opaque token refers to the refresh token it was issued with.
        if let Some(user) = refresh_user {
            refresh_token =
                Some(create_refresh_token(ctx, &issuance, user, iat, refresh_exp).await?);
        }
        let refresh_id = refresh_token.as_ref().map(|token| token.id.as_str());
        create_opaque_access_token(ctx, &issuance, &lifetime, refresh_id).await?
    };
    let id_token = match id_token_user {
        Some(user) => create_id_token(ctx, &issuance, user, &access_token, id_token_claims).await?,
        None => None,
    };

    response.extend(params.token_response.clone().unwrap_or_default());
    let mut set = |name: &str, value: Option<Value>| {
        match value {
            Some(value) => response.insert(name.to_owned(), value),
            None => response.remove(name),
        };
    };
    set("access_token", Some(access_token.into()));
    set("expires_in", Some((exp - iat).into()));
    set("expires_at", Some(exp.into()));
    let token_type = confirmation_token_type(issuance.confirmation.as_ref());
    set("token_type", Some(token_type.into()));
    set(
        "refresh_token",
        refresh_token
            .as_ref()
            .map(|token| token.token.as_str().into()),
    );
    set("scope", Some(effective_scopes.join(" ").into()));
    set("id_token", id_token.map(Value::from));

    if let Some(existing) = existing
        && refresh_token.is_some()
        && provider.refresh_token_reuse_interval.unwrap_or_default() > 0
    {
        let replay = RotationReplay {
            request: to_replay_request(
                &effective_scopes,
                issuance.resources,
                issuance.confirmation.clone(),
            ),
            response: response.clone(),
        };
        if let Err(error) = store_rotation_replay(ctx, &existing.id, &replay).await {
            ctx.context.logger.error(
                "failed to store refresh token rotation replay",
                &[error.into()],
            );
        }
    }
    Ok(response)
}

/// A code with what it was issued for.
struct AuthorizationCode {
    /// What the code is stored as.
    id: String,
    verification_id: String,
    value: VerificationValue,
    resources: Option<Vec<String>>,
    authorized_resources: Option<Vec<String>>,
}

async fn check_verification_value(
    ctx: &SharedContext,
    provider: &Provider,
    code: &str,
    client_id: &str,
    redirect_uri: Option<&str>,
    resources: Option<Vec<String>>,
) -> Result<AuthorizationCode> {
    let id = store_token(provider, code, StoreTokenType::AuthorizationCode).await?;
    let verification = ctx
        .context
        .require_internal_adapter()?
        .find_verification_value(&id)
        .await?
        .filter(|verification| verification.expires_at >= Utc::now());
    let Some(verification) = verification else {
        return reject_authorization_code(ctx, &id).await;
    };
    let malformed = || bad_request("invalid_grant", "malformed verification value");
    let raw: Value = serde_json::from_str(&verification.value).map_err(|_| malformed())?;
    verification_value_schema()
        .parse(Some(&raw))
        .map_err(|_| malformed())?;
    let value: VerificationValue =
        serde_json::from_str(&verification.value).map_err(|_| malformed())?;
    if value.param("client_id") != Some(client_id) {
        return Err(bad_request("invalid_grant", "invalid client_id"));
    }
    let bound_redirect_uri = value.param("redirect_uri").filter(|uri| !uri.is_empty());
    match (bound_redirect_uri, redirect_uri) {
        (Some(_), None) => {
            return Err(bad_request("invalid_request", "redirect_uri is required"));
        }
        (bound, sent) if bound != sent => {
            return Err(bad_request("invalid_grant", "redirect_uri mismatch"));
        }
        _ => {}
    }
    let authorized_resources = value
        .resource
        .clone()
        .and_then(non_empty)
        .or_else(|| to_resource_list(value.query.get("resource")));
    if let (Some(requested), Some(authorized)) = (&resources, &authorized_resources)
        && !requested
            .iter()
            .all(|resource| authorized.contains(resource))
    {
        return Err(bad_request(
            "invalid_target",
            "requested resource not authorized",
        ));
    }
    Ok(AuthorizationCode {
        id,
        verification_id: verification.id,
        resources: resources.or_else(|| authorized_resources.clone()),
        authorized_resources,
        value,
    })
}

/// Compares the code verifier with the challenge of the authorization request.
fn check_code_verifier(query: &VerificationValue, verifier: Option<&str>) -> Result<()> {
    let challenge = query.param("code_challenge").filter(|c| !c.is_empty());
    let (challenge, verifier) = match (challenge, verifier) {
        (None, None) => return Ok(()),
        (Some(_), None) => {
            return Err(bad_request(
                "invalid_request",
                "code_verifier required because PKCE was used in authorization",
            ));
        }
        (None, Some(_)) => {
            return Err(bad_request(
                "invalid_request",
                "code_verifier provided but PKCE was not used in authorization",
            ));
        }
        (Some(challenge), Some(verifier)) => (challenge, verifier),
    };
    let is_valid = query.param("code_challenge_method") == Some("S256")
        && crate::utils::constant_time_equal(&generate_code_challenge(verifier), challenge);
    if is_valid {
        Ok(())
    } else {
        Err(bad_request("invalid_grant", "code verification failed"))
    }
}

async fn authorization_code_grant(
    ctx: &SharedContext,
    provider: &Provider,
) -> Result<OAuthTokenResponse> {
    let invalid_request = |description: &str| bad_request("invalid_request", description);
    let audience = get_auth_endpoint_url(&ctx.context, "/oauth2/token");
    let credentials = extract_client_credentials(ctx, provider, Some(&audience))
        .await?
        .filter(|credentials| !credentials.client_id.is_empty())
        .ok_or_else(|| invalid_request("client_id is required"))?;
    let body = body_fields(ctx);
    let code = text(&body, "code").ok_or_else(|| invalid_request("code is required"))?;
    let code_verifier = text(&body, "code_verifier");
    let is_authenticated = credentials.client_secret.is_some() || credentials.pre_verified;
    if !is_authenticated && code_verifier.is_none() {
        return Err(invalid_request(
            "Either code_verifier or client_secret is required",
        ));
    }
    let requirements = ClientRequirements {
        grant_type: Some(AUTHORIZATION_CODE),
        ..ClientRequirements::default()
    };
    let client = validate_client_credentials(ctx, provider, &credentials, requirements).await?;
    let code = check_verification_value(
        ctx,
        provider,
        code,
        &credentials.client_id,
        text(&body, "redirect_uri"),
        to_resource_list(body.get("resource")),
    )
    .await?;
    let scopes = code.value.param("scope").map(split_scopes).ok_or_else(|| {
        oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid_scope",
            "verification scope unset",
        )
    })?;
    validate_client_scopes(&client, &scopes)?;
    if code_verifier.is_none()
        && is_pkce_required(&client, &scopes, code.value.param("nonce")).is_some()
    {
        return Err(invalid_request("PKCE is required for this client"));
    }
    check_code_verifier(&code.value, code_verifier)?;

    let adapter = ctx.context.require_internal_adapter()?;
    let user = match code.value.user_id.as_str() {
        "" => None,
        user_id => adapter.find_user_by_id(user_id).await?,
    };
    let user = user
        .ok_or_else(|| bad_request("invalid_user", "missing user, user may have been deleted"))?;
    let session = find_session_by_id(ctx, &code.value.session_id)
        .await?
        .filter(|session| session.expires_at >= Utc::now())
        .ok_or_else(|| invalid_request("session no longer exists"))?;
    let auth_time = match code.value.auth_time {
        Some(auth_time) => crate::utils::normalize_timestamp_value(&auth_time.into()),
        None => Some(session.created_at),
    };
    let requested_claims = get_requested_user_info_claims(
        code.value.query.get("claims"),
        Some(&get_supported_claims(provider)),
    );
    let policy = resolve_resource_policy(
        &ctx.context,
        provider,
        code.resources.as_deref(),
        &client.client_id,
        &scopes,
    )
    .await?;
    let dpop = check_dpop_proof_before_consume(
        ctx,
        provider,
        &client,
        &policy,
        code.value.param("dpop_jkt"),
    )
    .await?;
    let consumed = adapter.consume_verification_value(&code.id).await?;
    if consumed.is_none_or(|consumed| consumed.id != code.verification_id) {
        return reject_authorization_code(ctx, &code.id).await;
    }
    dpop.record_replay(ctx).await?;
    let params = OAuthTokenIssueParams {
        client,
        scopes,
        user: Some(user),
        reference_id: code.value.reference_id.clone(),
        session_id: Some(session.id),
        nonce: code.value.param("nonce").map(str::to_owned),
        auth_time,
        requested_user_info_claims: Some(requested_claims),
        resources: code.resources,
        original_resources: code.authorized_resources,
        confirmation: dpop.confirmation,
        verification_value: Some(code.value),
        ..OAuthTokenIssueParams::default()
    };
    create_user_tokens(ctx, provider, AUTHORIZATION_CODE, params, Some(&code.id)).await
}

async fn client_credentials_grant(
    ctx: &SharedContext,
    provider: &Provider,
) -> Result<OAuthTokenResponse> {
    let unauthorized = |description: &str| bad_request("unauthorized_client", description);
    let audience = get_auth_endpoint_url(&ctx.context, "/oauth2/token");
    let credentials = extract_client_credentials(ctx, provider, Some(&audience)).await?;
    let credentials = require_client_id(credentials)?;
    let requirements = ClientRequirements {
        grant_type: Some(CLIENT_CREDENTIALS),
        ..ClientRequirements::default()
    };
    let client = validate_client_credentials(ctx, provider, &credentials, requirements).await?;
    if client.is_public() {
        return Err(unauthorized(
            "public clients cannot use the client_credentials grant",
        ));
    }
    let allowed = client
        .client_credentials_scopes
        .clone()
        .and_then(non_empty)
        .ok_or_else(|| unauthorized("client has no authorized client_credentials scopes"))?;
    let body = body_fields(ctx);
    let scopes = match body.get("scope").and_then(Value::as_str) {
        Some(scope) => split_scopes(scope),
        None => allowed.clone(),
    };
    let invalid: Vec<_> = scopes
        .iter()
        .filter(|scope| !allowed.contains(scope) || is_user_delegated_scope(scope))
        .map(String::as_str)
        .collect();
    if body.contains_key("scope") && !invalid.is_empty() {
        return Err(bad_request(
            "invalid_scope",
            format!("The following scopes are invalid: {}", invalid.join(", ")),
        ));
    }
    let params = OAuthTokenIssueParams {
        client,
        scopes,
        resources: to_resource_list(body.get("resource")),
        ..OAuthTokenIssueParams::default()
    };
    create_user_tokens(ctx, provider, CLIENT_CREDENTIALS, params, None).await
}

async fn refresh_token_grant(
    ctx: &SharedContext,
    provider: &Provider,
) -> Result<OAuthTokenResponse> {
    let audience = get_auth_endpoint_url(&ctx.context, "/oauth2/token");
    let credentials = extract_client_credentials(ctx, provider, Some(&audience)).await?;
    let credentials = require_client_id(credentials)?;
    let body = body_fields(ctx);
    let token = text(&body, "refresh_token").ok_or_else(|| {
        bad_request(
            "invalid_request",
            "Missing a required refresh_token for refresh_token grant",
        )
    })?;
    let requirements = ClientRequirements {
        grant_type: Some(REFRESH_TOKEN),
        ..ClientRequirements::default()
    };
    let client = validate_client_credentials(ctx, provider, &credentials, requirements).await?;
    let decoded = decode_refresh_token(provider, token).await?;
    let token = find_refresh_token(ctx, provider, &decoded.token)
        .await?
        .ok_or_else(|| bad_request("invalid_grant", "session not found"))?;
    let is_expired = token
        .expires_at
        .is_none_or(|expires_at| expires_at < Utc::now());
    if token.client_id.as_deref() != Some(&credentials.client_id) || is_expired {
        return Err(invalid_refresh_token());
    }
    let resources = to_resource_list(body.get("resource"));
    if let (Some(requested), Some(granted)) = (&resources, &token.resources)
        && !requested.iter().all(|resource| granted.contains(resource))
    {
        return Err(bad_request("invalid_target", "requested resource invalid"));
    }
    let requested_scopes = text(&body, "scope").map(split_scopes);
    if let Some(unknown) = requested_scopes
        .iter()
        .flatten()
        .find(|scope| !token.scopes.contains(scope))
    {
        return Err(bad_request(
            "invalid_scope",
            format!("unable to issue scope {unknown}"),
        ));
    }
    let scopes = requested_scopes.unwrap_or_else(|| token.scopes.clone());
    validate_client_scopes(&client, &scopes)?;
    let session = resolve_refresh_token_session(ctx, &token).await?;
    if session.ended {
        return Err(invalid_refresh_token());
    }
    let resources = resources.or_else(|| token.resources.clone());
    if token.revoked.is_some() {
        return reuse_refresh_token(
            ctx,
            provider,
            &client,
            &token,
            &scopes,
            resources.as_deref(),
        )
        .await;
    }
    let user = ctx
        .context
        .require_internal_adapter()?
        .find_user_by_id(&token.user_id)
        .await?
        .ok_or_else(|| bad_request("invalid_request", "user not found"))?;
    let authorization_code_id = token.authorization_code_id.clone();
    let params = OAuthTokenIssueParams {
        client,
        scopes,
        user: Some(user),
        reference_id: token.reference_id.clone(),
        session_id: session.session_id,
        resources,
        auth_time: token.auth_time,
        requested_user_info_claims: token.requested_user_info_claims.clone(),
        refresh_token: Some(token),
        ..OAuthTokenIssueParams::default()
    };
    create_user_tokens(
        ctx,
        provider,
        REFRESH_TOKEN,
        params,
        authorization_code_id.as_deref(),
    )
    .await
}

/// Answers a refresh with a token that was already rotated.
///
/// Shortly after the rotation the same request gets the same answer. Anything
/// else means the token leaked, so the whole family is revoked.
async fn reuse_refresh_token(
    ctx: &SharedContext,
    provider: &Provider,
    client: &Client,
    token: &OAuthRefreshToken,
    scopes: &[String],
    resources: Option<&[String]>,
) -> Result<OAuthTokenResponse> {
    if !is_within_reuse_interval(token) {
        // Only the holder of the key may revoke tokens bound to it.
        resolve_dpop_token_binding(ctx, provider, client, false, None, Some(token), None).await?;
        invalidate_refresh_family(ctx, &client.client_id, &token.user_id).await?;
        return Err(invalid_refresh_token());
    }
    let policy =
        resolve_resource_policy(&ctx.context, provider, resources, &client.client_id, scopes)
            .await?;
    let confirmation = resolve_dpop_token_binding(
        ctx,
        provider,
        client,
        policy.requires_dpop,
        None,
        Some(token),
        None,
    )
    .await?;
    let request = to_replay_request(&policy.effective_scopes, resources, confirmation);
    let mut response =
        get_rotation_replay(ctx, token, &request).ok_or_else(invalid_refresh_token)?;
    let expires_at = response.get("expires_at").and_then(Value::as_i64);
    let expires_in = (expires_at.unwrap_or_default() - now_seconds()).max(0);
    response.insert("expires_in".into(), expires_in.into());
    Ok(response)
}
