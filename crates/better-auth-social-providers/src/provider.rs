//! What the built-in providers share: endpoints, mapped users, and the
//! standard authorization code flow.

use async_trait::async_trait;
use better_auth_core::env::logger;
use better_auth_core::error::Error;
use better_auth_oauth2::{
    CreateAuthorizationUrlParams, FetchOptions, GetUserInfoInput, Jwk, Jwks, OAuth2Error,
    OAuth2Tokens, OAuth2UserInfo, OAuthIdTokenConfig, OAuthProvider, ProviderAuthUrlInput,
    ProviderOptions, ProviderUserInfo, ProviderValidateCodeInput, RawJwks,
    RefreshAccessTokenParams, TokenEndpointSecretAuthentication, ValidateAuthorizationCodeParams,
    create_authorization_url, decode_jwt_payload, fetch_refusing_redirects, get_primary_client_id,
    parse_string_boolean, refresh_access_token, validate_authorization_code,
};
use better_auth_utils::email::{PlaceholderEmailOptions, create_placeholder_email};
use indexmap::IndexMap;
use serde_json::{Map, Value};
use url::Url;

pub(crate) type Result<T, E = OAuth2Error> = std::result::Result<T, E>;

/// The URLs a provider talks to.
///
/// In the options of a provider every URL set here replaces the default one,
/// for a gateway in front of the provider or for tests against a local server.
/// [`SocialOAuthProvider::endpoints`] returns the URLs in effect.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProviderEndpoints {
    /// Where the browser is sent to sign in.
    pub authorization: Option<String>,
    /// Exchanges codes and refreshes tokens.
    pub token: Option<String>,
    /// Refreshes tokens, for providers that use another URL than
    /// [`token`](Self::token) for it.
    pub refresh: Option<String>,
    /// Returns the profile.
    pub user_info: Option<String>,
    /// Returns the email addresses, for providers that keep them apart.
    pub user_emails: Option<String>,
    /// Returns the profile photo, with `{size}` standing for its size.
    pub user_photo: Option<String>,
    /// Returns the keys that sign ID tokens.
    pub jwks: Option<String>,
    /// Validates an ID token or access token on behalf of the application.
    pub verify_token: Option<String>,
}

impl ProviderEndpoints {
    /// Points every endpoint at a path of one server, such as
    /// `{base_url}/token`.
    pub fn with_base_url(base_url: &str) -> Self {
        let base_url = base_url.trim_end_matches('/');
        let at = |path: &str| Some(format!("{base_url}/{path}"));
        Self {
            authorization: at("authorize"),
            token: at("token"),
            refresh: at("refresh"),
            user_info: at("userinfo"),
            user_emails: at("emails"),
            user_photo: at("photo/{size}"),
            jwks: at("jwks"),
            verify_token: at("verify"),
        }
    }

    /// Fills the gaps of `self` with `defaults`. Endpoints the provider does
    /// not have stay empty.
    fn over(self, defaults: Self) -> Self {
        fn pick(custom: Option<String>, default: Option<String>) -> Option<String> {
            default.map(|default| custom.filter(|url| !url.is_empty()).unwrap_or(default))
        }
        Self {
            authorization: pick(self.authorization, defaults.authorization),
            token: pick(self.token, defaults.token),
            refresh: pick(self.refresh, defaults.refresh),
            user_info: pick(self.user_info, defaults.user_info),
            user_emails: pick(self.user_emails, defaults.user_emails),
            user_photo: pick(self.user_photo, defaults.user_photo),
            jwks: pick(self.jwks, defaults.jwks),
            verify_token: pick(self.verify_token, defaults.verify_token),
        }
    }

    /// The defaults of a provider with these three URLs.
    pub(crate) fn defaults(
        authorization: impl Into<String>,
        token: impl Into<String>,
        user_info: impl Into<String>,
    ) -> Self {
        Self {
            authorization: Some(authorization.into()),
            token: Some(token.into()),
            user_info: Some(user_info.into()),
            ..Default::default()
        }
    }
}

/// A user as a provider describes them, with the fields added by
/// `map_profile_to_user`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SocialUser {
    /// The standard fields.
    pub info: OAuth2UserInfo,
    /// Every other field. They may fill further columns of the user, but never
    /// take part in finding the account.
    pub additional: Map<String, Value>,
}

impl SocialUser {
    /// Applies the result of `map_profile_to_user`, which wins over the fields
    /// taken from the profile.
    pub fn apply(&mut self, mapped: Map<String, Value>) {
        let text = |value: Value| match value {
            Value::String(text) => Some(text),
            _ => None,
        };
        for (key, value) in mapped {
            match key.as_str() {
                "name" => self.info.name = text(value),
                "email" => self.info.email = text(value),
                "image" => self.info.image = text(value),
                "emailVerified" => {
                    self.info.email_verified = parse_string_boolean(Some(&value)) == Some(true);
                }
                _ => {
                    self.additional.insert(key, value);
                }
            }
        }
    }
}

impl From<OAuth2UserInfo> for SocialUser {
    fn from(info: OAuth2UserInfo) -> Self {
        Self {
            info,
            additional: Map::new(),
        }
    }
}

/// A mapped user next to the profile it was made from.
#[derive(Debug, Clone, PartialEq)]
pub struct SocialUserInfo {
    /// The mapped user.
    pub user: SocialUser,
    /// The raw profile. The account is derived from it.
    pub data: Value,
}

impl From<ProviderUserInfo> for SocialUserInfo {
    fn from(info: ProviderUserInfo) -> Self {
        Self {
            user: info.user.into(),
            data: info.data,
        }
    }
}

/// Drops the additional user fields.
impl From<SocialUserInfo> for ProviderUserInfo {
    fn from(info: SocialUserInfo) -> Self {
        Self {
            user: info.user.info,
            data: info.data,
        }
    }
}

/// A built-in social provider.
#[async_trait]
pub trait SocialOAuthProvider: OAuthProvider {
    /// The URLs in effect.
    fn endpoints(&self) -> &ProviderEndpoints;

    /// Whether access tokens can be refreshed.
    fn supports_token_refresh(&self) -> bool;

    /// Like [`OAuthProvider::get_user_info`], keeping the fields that
    /// `map_profile_to_user` added.
    async fn get_social_user_info(
        &self,
        input: &GetUserInfoInput,
    ) -> Result<Option<SocialUserInfo>>;

    /// The user behind a verified ID token a client submitted.
    async fn get_social_user_info_from_id_token(
        &self,
        id_token: &str,
    ) -> Result<Option<SocialUserInfo>>;
}

/// How a provider departs from the plain authorization code flow.
#[derive(Clone, Copy, Default)]
pub(crate) struct Flow {
    /// Requested unless `disable_default_scope` is set.
    pub scopes: &'static [&'static str],
    /// Puts the scopes of the request before those of the options.
    pub request_scopes_first: bool,
    /// Binds the code to a PKCE verifier.
    pub pkce: bool,
    /// Fails without a PKCE verifier.
    pub requires_code_verifier: bool,
    /// Fails without a client ID and secret.
    pub requires_credentials: bool,
    /// Forwards the login hint.
    pub login_hint: bool,
    /// Forwards the prompt of the options.
    pub prompt: bool,
    /// Client authentication when exchanging a code.
    pub code_auth: Option<TokenEndpointSecretAuthentication>,
    /// Client authentication when refreshing.
    pub refresh_auth: Option<TokenEndpointSecretAuthentication>,
}

/// The state every provider holds.
#[derive(Clone)]
pub(crate) struct ProviderCore {
    pub id: &'static str,
    pub name: &'static str,
    pub options: ProviderOptions,
    pub endpoints: ProviderEndpoints,
    pub flow: Flow,
}

impl ProviderCore {
    pub fn new(
        (id, name): (&'static str, &'static str),
        options: ProviderOptions,
        endpoints: ProviderEndpoints,
        defaults: ProviderEndpoints,
        flow: Flow,
    ) -> Self {
        Self {
            id,
            name,
            options,
            endpoints: endpoints.over(defaults),
            flow,
        }
    }

    pub fn client_id(&self) -> &str {
        get_primary_client_id(self.options.client_id.as_ref()).unwrap_or_default()
    }

    pub fn client_secret(&self) -> &str {
        self.options.client_secret.as_deref().unwrap_or_default()
    }

    /// Every client ID, as the accepted audience of ID tokens.
    pub fn audience(&self) -> Vec<String> {
        let client_id = self.options.client_id.as_ref();
        client_id.map(|id| id.all()).unwrap_or_default()
    }

    /// The redirect URI of the options, or else that of the request.
    pub fn redirect_uri(&self, requested: &str) -> String {
        non_empty(self.options.redirect_uri.as_deref())
            .unwrap_or(requested)
            .to_owned()
    }

    pub fn scopes(&self, requested: Option<&Vec<String>>) -> Vec<String> {
        let mut scopes = Vec::new();
        if !self.options.disable_default_scope {
            scopes.extend(self.flow.scopes.iter().map(|scope| (*scope).to_owned()));
        }
        let configured = self.options.scope.as_ref();
        let [first, second] = if self.flow.request_scopes_first {
            [requested, configured]
        } else {
            [configured, requested]
        };
        scopes.extend(first.into_iter().chain(second).flatten().cloned());
        scopes
    }

    /// Fails with `CLIENT_ID_AND_SECRET_REQUIRED` without credentials.
    pub fn require_credentials(&self) -> Result<()> {
        if self.client_id().is_empty() || self.client_secret().is_empty() {
            logger().error(
                &format!(
                    "Client ID and client secret are required for {}. Make sure to provide them in the options.",
                    self.name
                ),
                &[],
            );
            return Err(config_error("CLIENT_ID_AND_SECRET_REQUIRED"));
        }
        Ok(())
    }

    pub fn authorization_params(
        &self,
        data: &ProviderAuthUrlInput,
    ) -> CreateAuthorizationUrlParams {
        CreateAuthorizationUrlParams {
            id: self.id.into(),
            options: self.options.clone(),
            redirect_uri: data.redirect_uri.clone(),
            authorization_endpoint: endpoint(&self.endpoints.authorization).into(),
            state: data.state.clone(),
            code_verifier: (self.flow.pkce && !data.code_verifier.is_empty())
                .then(|| data.code_verifier.clone()),
            scopes: Some(self.scopes(data.scopes.as_ref())),
            prompt: self.options.prompt.clone().filter(|_| self.flow.prompt),
            login_hint: data.login_hint.clone().filter(|_| self.flow.login_hint),
            additional_params: Some(sorted_params(data)),
            ..Default::default()
        }
    }

    pub fn exchange_params(
        &self,
        data: &ProviderValidateCodeInput,
    ) -> ValidateAuthorizationCodeParams {
        ValidateAuthorizationCodeParams {
            code: data.code.clone(),
            redirect_uri: data.redirect_uri.clone(),
            options: self.options.clone(),
            token_endpoint: endpoint(&self.endpoints.token).into(),
            code_verifier: data.code_verifier.clone().filter(|_| self.flow.pkce),
            authentication: self.flow.code_auth,
            ..Default::default()
        }
    }

    pub fn refresh_params(&self, refresh_token: &str) -> RefreshAccessTokenParams {
        RefreshAccessTokenParams {
            refresh_token: refresh_token.to_owned(),
            options: self.credentials(),
            token_endpoint: endpoint(&self.endpoints.token).into(),
            authentication: self.flow.refresh_auth,
            ..Default::default()
        }
    }

    /// Options that hold the client credentials only.
    pub fn credentials(&self) -> ProviderOptions {
        ProviderOptions {
            client_id: self.options.client_id.clone(),
            client_secret: self.options.client_secret.clone(),
            ..Default::default()
        }
    }

    /// Runs `map_profile_to_user`.
    pub async fn map_profile(&self, profile: &Value) -> Result<Map<String, Value>> {
        match &self.options.map_profile_to_user {
            Some(map) => map(profile.clone()).await,
            None => Ok(Map::new()),
        }
    }

    /// Merges the result of `map_profile_to_user` into `user`.
    pub async fn mapped(&self, mut user: SocialUser, profile: Value) -> Result<SocialUserInfo> {
        user.apply(self.map_profile(&profile).await?);
        Ok(SocialUserInfo {
            user,
            data: profile,
        })
    }
}

/// The parts a provider defines. Defaults cover the standard flow, and
/// [`social_provider!`] turns an implementation into an [`OAuthProvider`].
#[async_trait]
pub(crate) trait ProviderSpec: Send + Sync {
    /// JSON pointer to the account ID in the profile.
    const SUBJECT: &'static str;
    /// Reads the profile from the ID token instead of the user info endpoint.
    const PROFILE_IN_ID_TOKEN: bool = false;
    /// Logs failures to load the user instead of returning them.
    const LOGS_USER_INFO_ERRORS: bool = false;
    /// Whether tokens can be refreshed.
    const REFRESHES_TOKENS: bool = true;

    fn core(&self) -> &ProviderCore;

    fn id_token(&self) -> Option<&OAuthIdTokenConfig> {
        None
    }

    fn subject<'a>(&self, profile: &'a Value) -> Option<&'a Value> {
        profile.pointer(Self::SUBJECT)
    }

    fn customize_authorization(
        &self,
        _data: &ProviderAuthUrlInput,
        _params: &mut CreateAuthorizationUrlParams,
    ) -> Result<()> {
        Ok(())
    }

    fn authorize(&self, data: &ProviderAuthUrlInput) -> Result<Url> {
        let core = self.core();
        if core.flow.requires_credentials {
            core.require_credentials()?;
        }
        if core.flow.requires_code_verifier && data.code_verifier.is_empty() {
            return Err(config_error(format!(
                "codeVerifier is required for {}",
                core.name
            )));
        }
        let mut params = core.authorization_params(data);
        self.customize_authorization(data, &mut params)?;
        create_authorization_url(&params)
    }

    fn customize_exchange(
        &self,
        _data: &ProviderValidateCodeInput,
        _params: &mut ValidateAuthorizationCodeParams,
    ) {
    }

    async fn exchange(&self, data: &ProviderValidateCodeInput) -> Result<Option<OAuth2Tokens>> {
        let mut params = self.core().exchange_params(data);
        self.customize_exchange(data, &mut params);
        validate_authorization_code(&params).await.map(Some)
    }

    fn customize_refresh(&self, _params: &mut RefreshAccessTokenParams) {}

    async fn refresh(&self, refresh_token: &str) -> Result<OAuth2Tokens> {
        let mut params = self.core().refresh_params(refresh_token);
        self.customize_refresh(&mut params);
        refresh_access_token(&params).await
    }

    /// Takes the profile out of the user info response.
    fn profile(&self, response: Value) -> Option<Value> {
        Some(response)
    }

    /// The user fields of a profile, or `None` to refuse it.
    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>>;

    async fn load_user_info(&self, input: &GetUserInfoInput) -> Result<Option<SocialUserInfo>> {
        let response = if Self::PROFILE_IN_ID_TOKEN {
            let id_token = input.tokens.id_token.as_deref();
            id_token.map(decode_id_token).transpose()?
        } else {
            self.fetch_user_info(&input.tokens).await?
        };
        match response.and_then(|response| self.profile(response)) {
            Some(profile) => self.mapped(profile).await,
            None => Ok(None),
        }
    }

    /// The request for the user info endpoint.
    fn user_info_request(&self, access_token: &str) -> Request {
        Request::get(endpoint(&self.core().endpoints.user_info)).bearer(access_token)
    }

    /// The response of the user info endpoint.
    async fn fetch_user_info(&self, tokens: &OAuth2Tokens) -> Result<Option<Value>> {
        match &tokens.access_token {
            Some(access_token) => self.user_info_request(access_token).json().await,
            None => Ok(None),
        }
    }

    /// The user fields of a profile, after `map_profile_to_user`.
    async fn mapped(&self, profile: Value) -> Result<Option<SocialUserInfo>> {
        match self.user(&profile)? {
            Some(user) => self.core().mapped(user.into(), profile).await.map(Some),
            None => Ok(None),
        }
    }

    /// Whether the tokens may be handed to a custom `get_user_info`.
    async fn trusts_tokens(&self, _tokens: &OAuth2Tokens) -> Result<bool> {
        Ok(true)
    }

    async fn user_info(&self, input: &GetUserInfoInput) -> Result<Option<SocialUserInfo>> {
        let core = self.core();
        if let Some(get_user_info) = &core.options.get_user_info {
            if !self.trusts_tokens(&input.tokens).await? {
                return Ok(None);
            }
            let info = get_user_info(input.tokens.clone()).await?;
            return Ok(info.map(Into::into));
        }
        match self.load_user_info(input).await {
            Err(error) if Self::LOGS_USER_INFO_ERRORS => {
                log_error(
                    &format!("Failed to fetch user info from {}:", core.name),
                    error,
                );
                Ok(None)
            }
            result => result,
        }
    }

    async fn user_info_from_id_token(&self, id_token: &str) -> Result<Option<SocialUserInfo>> {
        self.user_info(&id_token_input(id_token)).await
    }
}

/// Implements [`OAuthProvider`] and [`SocialOAuthProvider`] for a
/// [`ProviderSpec`].
macro_rules! social_provider {
    ($provider:ty) => {
        #[async_trait::async_trait]
        impl better_auth_oauth2::OAuthProvider for $provider {
            fn id(&self) -> &str {
                $crate::provider::ProviderSpec::core(self).id
            }

            fn name(&self) -> &str {
                $crate::provider::ProviderSpec::core(self).name
            }

            fn disable_implicit_sign_up(&self) -> bool {
                $crate::provider::ProviderSpec::core(self)
                    .options
                    .disable_implicit_sign_up
            }

            fn disable_sign_up(&self) -> bool {
                $crate::provider::ProviderSpec::core(self)
                    .options
                    .disable_sign_up
            }

            fn id_token_config(&self) -> Option<&better_auth_oauth2::OAuthIdTokenConfig> {
                $crate::provider::ProviderSpec::id_token(self)
            }

            fn options(&self) -> Option<&better_auth_oauth2::ProviderOptions> {
                Some(&$crate::provider::ProviderSpec::core(self).options)
            }

            async fn create_authorization_url(
                &self,
                data: better_auth_oauth2::ProviderAuthUrlInput,
            ) -> $crate::provider::Result<url::Url> {
                $crate::provider::ProviderSpec::authorize(self, &data)
            }

            async fn account_subject(
                &self,
                context: &better_auth_oauth2::OAuthAccountKeyContext<serde_json::Value>,
            ) -> $crate::provider::Result<String> {
                $crate::provider::subject_text($crate::provider::ProviderSpec::subject(
                    self,
                    &context.profile,
                ))
            }

            async fn validate_authorization_code(
                &self,
                data: better_auth_oauth2::ProviderValidateCodeInput,
            ) -> $crate::provider::Result<Option<better_auth_oauth2::OAuth2Tokens>> {
                $crate::provider::ProviderSpec::exchange(self, &data).await
            }

            async fn get_user_info(
                &self,
                input: &better_auth_oauth2::GetUserInfoInput,
            ) -> $crate::provider::Result<Option<better_auth_oauth2::ProviderUserInfo>> {
                let info = $crate::provider::ProviderSpec::user_info(self, input).await?;
                Ok(info.map(Into::into))
            }

            async fn get_user_info_from_id_token(
                &self,
                id_token: &str,
            ) -> $crate::provider::Result<Option<better_auth_oauth2::ProviderUserInfo>> {
                let info =
                    $crate::provider::ProviderSpec::user_info_from_id_token(self, id_token).await?;
                Ok(info.map(Into::into))
            }

            async fn refresh_access_token(
                &self,
                refresh_token: &str,
                _context: Option<&better_auth_oauth2::OAuthRefreshContext>,
            ) -> $crate::provider::Result<better_auth_oauth2::OAuth2Tokens> {
                use $crate::provider::ProviderSpec;
                let core = ProviderSpec::core(self);
                if !<Self as ProviderSpec>::REFRESHES_TOKENS {
                    return Err(better_auth_oauth2::OAuth2Error::Unsupported(format!(
                        "{} does not support refreshing tokens",
                        core.name
                    )));
                }
                match &core.options.refresh_access_token {
                    Some(refresh) => refresh(refresh_token.to_owned()).await,
                    None => ProviderSpec::refresh(self, refresh_token).await,
                }
            }
        }

        #[async_trait::async_trait]
        impl $crate::provider::SocialOAuthProvider for $provider {
            fn endpoints(&self) -> &$crate::provider::ProviderEndpoints {
                &$crate::provider::ProviderSpec::core(self).endpoints
            }

            fn supports_token_refresh(&self) -> bool {
                <Self as $crate::provider::ProviderSpec>::REFRESHES_TOKENS
            }

            async fn get_social_user_info(
                &self,
                input: &better_auth_oauth2::GetUserInfoInput,
            ) -> $crate::provider::Result<Option<$crate::provider::SocialUserInfo>> {
                $crate::provider::ProviderSpec::user_info(self, input).await
            }

            async fn get_social_user_info_from_id_token(
                &self,
                id_token: &str,
            ) -> $crate::provider::Result<Option<$crate::provider::SocialUserInfo>> {
                $crate::provider::ProviderSpec::user_info_from_id_token(self, id_token).await
            }
        }
    };
}
pub(crate) use social_provider;

/// Declares the options of a provider: those shared by all providers, its
/// endpoints, and its own.
macro_rules! provider_options {
    (
        $(#[$meta:meta])*
        pub struct $name:ident {
            $($(#[$field_meta:meta])* pub $field:ident: $type:ty,)*
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Default)]
        pub struct $name {
            /// The options every provider has.
            pub provider: better_auth_oauth2::ProviderOptions,
            /// Replacements for the URLs of the provider.
            pub endpoints: $crate::provider::ProviderEndpoints,
            $($(#[$field_meta])* pub $field: $type,)*
        }

        impl $name {
            /// Creates options from the client credentials.
            pub fn new(
                client_id: impl Into<better_auth_oauth2::ClientIdConfig>,
                client_secret: impl Into<String>,
            ) -> Self {
                better_auth_oauth2::ProviderOptions {
                    client_id: Some(client_id.into()),
                    client_secret: Some(client_secret.into()),
                    ..Default::default()
                }
                .into()
            }
        }

        impl From<better_auth_oauth2::ProviderOptions> for $name {
            fn from(provider: better_auth_oauth2::ProviderOptions) -> Self {
                Self {
                    provider,
                    ..Default::default()
                }
            }
        }
    };
}
pub(crate) use provider_options;

/// Converts the account ID of a profile to text.
pub(crate) fn subject_text(subject: Option<&Value>) -> Result<String> {
    match subject {
        Some(Value::String(subject)) => Ok(subject.clone()),
        Some(Value::Number(subject)) => Ok(match subject.as_f64() {
            // `123.0` is the number 123 in JavaScript.
            Some(float) if subject.is_f64() && float.fract() == 0.0 && float.abs() < 1e21 => {
                format!("{float:.0}")
            }
            _ => subject.to_string(),
        }),
        _ => Err(config_error("OAUTH_ACCOUNT_SUBJECT_INVALID")),
    }
}

pub(crate) fn id_token_input(id_token: &str) -> GetUserInfoInput {
    GetUserInfoInput {
        tokens: OAuth2Tokens {
            id_token: Some(id_token.to_owned()),
            ..Default::default()
        },
        ..Default::default()
    }
}

pub(crate) fn config_error(message: impl Into<String>) -> OAuth2Error {
    OAuth2Error::InvalidConfig(message.into())
}

pub(crate) fn log_error(message: &str, error: OAuth2Error) {
    logger().error(message, &[Error::other(error).into()]);
}

pub(crate) fn non_empty(text: Option<&str>) -> Option<&str> {
    text.filter(|text| !text.is_empty())
}

/// The URL of an endpoint every caller knows the provider to have.
pub(crate) fn endpoint(url: &Option<String>) -> &str {
    url.as_deref().unwrap_or_default()
}

/// The additional parameters of the request in a stable order.
pub(crate) fn sorted_params(data: &ProviderAuthUrlInput) -> IndexMap<String, String> {
    let mut params: IndexMap<_, _> = data
        .additional_params
        .iter()
        .flatten()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    params.sort_keys();
    params
}

/// Adds a parameter unless the request already sets it.
pub(crate) fn default_param(params: &mut CreateAuthorizationUrlParams, key: &str, value: &str) {
    params
        .additional_params
        .get_or_insert_default()
        .entry(key.to_owned())
        .or_insert_with(|| value.to_owned());
}

/// Sets a parameter, replacing that of the request.
pub(crate) fn force_param(params: &mut CreateAuthorizationUrlParams, key: &str, value: &str) {
    params
        .additional_params
        .get_or_insert_default()
        .insert(key.to_owned(), value.to_owned());
}

/// The claims of an ID token, without verifying it.
pub(crate) fn decode_id_token(id_token: &str) -> Result<Value> {
    Ok(Value::Object(decode_jwt_payload(id_token)?))
}

/// The text at a field.
pub(crate) fn text(value: &Value, key: &str) -> Option<String> {
    value.get(key)?.as_str().map(str::to_owned)
}

/// The first text among `keys` that is not empty, or an empty string.
pub(crate) fn first_text(value: &Value, keys: &[&str]) -> Option<String> {
    let found = keys
        .iter()
        .find_map(|key| text(value, key).filter(|text| !text.is_empty()));
    Some(found.unwrap_or_default())
}

/// A boolean some providers send as text. Anything else is `false`.
pub(crate) fn flag(value: &Value, key: &str) -> bool {
    parse_string_boolean(value.get(key)) == Some(true)
}

/// Whether JavaScript treats a value as true.
pub(crate) fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(value)) => *value,
        Some(Value::Number(value)) => value.as_f64() != Some(0.0),
        Some(Value::String(value)) => !value.is_empty(),
        Some(_) => true,
    }
}

pub(crate) fn placeholder_email(identifier: &str, namespace: &str) -> Result<String> {
    create_placeholder_email(&PlaceholderEmailOptions {
        identifier,
        namespace,
    })
    .map_err(|error| config_error(error.to_string()))
}

/// Fetches a key set and returns the keys with the ID `kid`, or all keys
/// without one.
pub(crate) async fn fetch_public_keys(url: &str, kid: Option<&str>) -> Result<Vec<Jwk>> {
    let response = fetch_refusing_redirects::<Value>(url, FetchOptions::default()).await?;
    let keys = response
        .data
        .and_then(|data| RawJwks(data).to_valid_jwks().ok())
        .ok_or_else(|| OAuth2Error::HttpStatus {
            status: 400,
            message: "Keys not found".into(),
            body: None,
        })?
        .keys;
    let keys: Vec<_> = keys
        .into_iter()
        .filter(|key| kid.is_none() || key.kid.as_deref() == kid)
        .collect();
    if keys.is_empty() {
        return Err(OAuth2Error::JwksFetchFailed(format!(
            "JWK with kid {} not found",
            kid.unwrap_or("undefined")
        )));
    }
    Ok(keys)
}

/// Fetches the key with the ID `kid`.
pub(crate) async fn fetch_public_key(url: &str, kid: Option<&str>) -> Result<Jwks> {
    let kid = kid.ok_or_else(|| {
        OAuth2Error::JwksFetchFailed("JWK with kid undefined not found".to_owned())
    })?;
    let mut keys = fetch_public_keys(url, Some(kid)).await?;
    keys.truncate(1);
    Ok(Jwks { keys })
}

/// A request to a resource of the provider. Refuses HTTP redirects and caps
/// response body reads at 10 MiB to prevent SSRF, credential leaks, and OOM.
pub(crate) struct Request {
    url: String,
    builder: reqwest::RequestBuilder,
}

const MAX_PROVIDER_RESPONSE_BYTES: usize = 10 * 1024 * 1024;

impl Request {
    pub fn get(url: &str) -> Self {
        let client = better_auth_oauth2::no_redirect_client();
        Self {
            url: url.to_owned(),
            builder: client.get(url),
        }
    }

    pub fn post(url: &str) -> Self {
        let client = better_auth_oauth2::no_redirect_client();
        Self {
            url: url.to_owned(),
            builder: client.post(url),
        }
    }

    pub fn bearer(self, access_token: &str) -> Self {
        Self {
            url: self.url,
            builder: self.builder.bearer_auth(access_token),
        }
    }

    pub fn header(self, name: &str, value: &str) -> Self {
        Self {
            url: self.url,
            builder: self.builder.header(name, value),
        }
    }

    pub fn body(self, content_type: &str, body: String) -> Self {
        Self {
            url: self.url,
            builder: self.builder.header("content-type", content_type).body(body),
        }
    }

    /// The body of a successful response, or `None` for a non-redirect error status.
    pub async fn bytes(self) -> Result<Option<Vec<u8>>> {
        let http_error = |error: reqwest::Error| OAuth2Error::Http(error.without_url().to_string());
        let mut response = self.builder.send().await.map_err(http_error)?;
        let status = response.status();
        if better_auth_oauth2::is_redirect_status(status.as_u16()) {
            return Err(better_auth_oauth2::redirect_refused_error(&self.url));
        }
        if !status.is_success() {
            return Ok(None);
        }
        if let Some(len) = response.content_length()
            && len as usize > MAX_PROVIDER_RESPONSE_BYTES
        {
            return Err(OAuth2Error::Http(format!(
                "provider response body exceeds maximum allowed size of {MAX_PROVIDER_RESPONSE_BYTES} bytes"
            )));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(http_error)? {
            if bytes.len().saturating_add(chunk.len()) > MAX_PROVIDER_RESPONSE_BYTES {
                return Err(OAuth2Error::Http(format!(
                    "provider response body exceeds maximum allowed size of {MAX_PROVIDER_RESPONSE_BYTES} bytes"
                )));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(Some(bytes))
    }

    /// The JSON object of a successful response, whatever its content type.
    pub async fn json(self) -> Result<Option<Value>> {
        let Some(bytes) = self.bytes().await? else {
            return Ok(None);
        };
        Ok(serde_json::from_slice(&bytes).ok().filter(Value::is_object))
    }

    /// Like [`json`](Self::json), for a list.
    pub async fn json_list(self) -> Result<Option<Vec<Value>>> {
        let Some(bytes) = self.bytes().await? else {
            return Ok(None);
        };
        Ok(serde_json::from_slice(&bytes).ok())
    }
}
