use serde_json::json;

use super::*;
use crate::error::Error;
use crate::utils::redact::testing::{SENTINEL, assert_redacted};

/// Implements only what every provider needs.
struct Minimal;

#[async_trait]
impl SocialProvider for Minimal {
    fn id(&self) -> &str {
        "minimal"
    }

    fn name(&self) -> &str {
        "Minimal"
    }

    async fn create_authorization_url(&self, input: ProviderAuthUrlInput) -> Result<Url> {
        let mut url = Url::parse("https://provider.test/authorize").map_err(Error::other)?;
        url.query_pairs_mut()
            .append_pair("state", &input.state)
            .append_pair("redirect_uri", &input.redirect_uri);
        Ok(url)
    }

    async fn validate_authorization_code(
        &self,
        input: ProviderValidateCodeInput,
    ) -> Result<Option<OAuth2Tokens>> {
        Ok((input.code == "valid").then(|| OAuth2Tokens {
            id_token: Some("id-token".into()),
            ..Default::default()
        }))
    }

    async fn get_user_info(&self, input: &GetUserInfoInput) -> Result<Option<ProviderUserInfo>> {
        Ok(input
            .tokens
            .id_token
            .as_ref()
            .map(|token| ProviderUserInfo {
                user: OAuth2UserInfo::default(),
                data: json!({ "sub": 42, "token": token }),
            }))
    }

    async fn account_subject(&self, context: &OAuthAccountKeyContext) -> Result<String> {
        Ok(context.profile["sub"].to_string())
    }
}

/// Mounts its own callback and supports every optional operation.
struct Full;

#[async_trait]
impl SocialProvider for Full {
    fn id(&self) -> &str {
        "full"
    }

    fn name(&self) -> &str {
        "Full"
    }

    fn callback_path(&self) -> Option<&str> {
        Some("/oauth2/callback/full")
    }

    async fn create_authorization_url(&self, input: ProviderAuthUrlInput) -> Result<Url> {
        Minimal.create_authorization_url(input).await
    }

    async fn validate_authorization_code(
        &self,
        input: ProviderValidateCodeInput,
    ) -> Result<Option<OAuth2Tokens>> {
        Minimal.validate_authorization_code(input).await
    }

    async fn get_user_info(&self, input: &GetUserInfoInput) -> Result<Option<ProviderUserInfo>> {
        Minimal.get_user_info(input).await
    }

    async fn account_subject(&self, context: &OAuthAccountKeyContext) -> Result<String> {
        Minimal.account_subject(context).await
    }

    fn supports_token_refresh(&self) -> bool {
        true
    }

    async fn refresh_access_token(
        &self,
        refresh_token: &str,
        _context: Option<&OAuthRefreshContext>,
    ) -> Result<OAuth2Tokens> {
        Ok(OAuth2Tokens {
            access_token: Some(format!("refreshed:{refresh_token}")),
            ..Default::default()
        })
    }

    fn supports_token_revocation(&self) -> bool {
        true
    }

    async fn revoke_token(&self, _token: &str) -> Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn completes_a_sign_in_through_the_trait_object() {
    let provider: Arc<dyn SocialProvider> = Arc::new(Minimal);
    let redirect_uri = provider.redirect_uri("https://app.test/api/auth");
    assert_eq!(redirect_uri, "https://app.test/api/auth/callback/minimal");

    let url = provider
        .create_authorization_url(ProviderAuthUrlInput {
            state: "state".into(),
            redirect_uri: redirect_uri.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(url.as_str().contains("state=state"));

    let exchange = |code: &str| {
        provider.validate_authorization_code(ProviderValidateCodeInput {
            code: code.into(),
            redirect_uri: redirect_uri.clone(),
            ..Default::default()
        })
    };
    assert_eq!(exchange("invalid").await.unwrap(), None);
    let tokens = exchange("valid").await.unwrap().unwrap();
    let input = GetUserInfoInput {
        tokens: tokens.clone(),
        ..Default::default()
    };
    let info = provider.get_user_info(&input).await.unwrap().unwrap();
    let key = OAuthAccountKeyContext {
        tokens,
        profile: info.data,
    };
    assert_eq!(provider.account_subject(&key).await.unwrap(), "42");
}

#[tokio::test]
async fn optional_operations_fail_closed_by_default() {
    let provider: Arc<dyn SocialProvider> = Arc::new(Minimal);
    assert!(!provider.verify_id_token("token", None, None).await.unwrap());
    assert!(!provider.supports_id_token_sign_in());
    assert!(!provider.supports_token_refresh());
    assert!(!provider.supports_token_revocation());
    let error = provider.refresh_access_token("t", None).await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "The provider `minimal` does not support refreshing tokens."
    );
    assert!(provider.revoke_token("t").await.is_err());
    let input = EndSessionUrlInput::default();
    assert_eq!(provider.create_end_session_url(input).await.unwrap(), None);
    let info = provider.get_user_info_from_id_token("id").await.unwrap();
    assert_eq!(info.unwrap().data["token"], "id");
}

#[tokio::test]
async fn providers_can_replace_the_defaults() {
    let provider: Arc<dyn SocialProvider> = Arc::new(Full);
    assert_eq!(
        provider.redirect_uri("https://app.test/api/auth"),
        "https://app.test/api/auth/oauth2/callback/full"
    );
    assert!(provider.supports_token_refresh());
    let tokens = provider.refresh_access_token("old", None).await.unwrap();
    assert_eq!(tokens.access_token.as_deref(), Some("refreshed:old"));
    assert!(provider.supports_token_revocation());
    provider.revoke_token("token").await.unwrap();
}

#[test]
fn hides_credentials_in_debug_output() {
    let secret = || Some(SENTINEL.to_owned());
    let tokens = OAuth2Tokens {
        access_token: secret(),
        refresh_token: secret(),
        id_token: secret(),
        raw: json!({ "access_token": SENTINEL }).as_object().cloned(),
        ..Default::default()
    };
    let debug = assert_redacted(&tokens);
    assert!(debug.contains("access_token: Some([redacted])"), "{debug}");
    assert_redacted(&GetUserInfoInput {
        tokens: tokens.clone(),
        expected_id_token_nonce: secret(),
        user: Some(ProviderUserPayload {
            email: secret(),
            ..Default::default()
        }),
    });
    assert_redacted(&OAuthAccountKeyContext {
        tokens,
        profile: json!({ "email": SENTINEL }),
    });
    assert_redacted(&ProviderUserInfo {
        user: OAuth2UserInfo::default(),
        data: json!({ "email": SENTINEL }),
    });
    assert_redacted(&ProviderAuthUrlInput {
        state: SENTINEL.into(),
        code_verifier: SENTINEL.into(),
        id_token_nonce: secret(),
        ..Default::default()
    });
    assert_redacted(&ProviderValidateCodeInput {
        code: SENTINEL.into(),
        code_verifier: secret(),
        ..Default::default()
    });
    assert_redacted(&EndSessionUrlInput {
        id_token: secret(),
        state: secret(),
        ..Default::default()
    });
    let mut headers = HeaderMap::new();
    headers.insert("authorization", SENTINEL.parse().unwrap());
    let mut request = AuthRequest::new(SENTINEL.into());
    *request.headers_mut() = headers.clone();
    *request.uri_mut() = format!("/reset/{SENTINEL}").parse().unwrap();
    assert_redacted(&OAuthRefreshContext {
        headers: Some(headers),
        request: Some(Arc::new(request)),
    });
}
