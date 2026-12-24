//! `account-key.test.ts`

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use better_auth_core::error::Result;
use better_auth_core::types::{
    AccountKey, GetUserInfoInput, OAuth2Tokens, OAuthAccountKeyContext, ProviderAuthUrlInput,
    ProviderUserInfo, ProviderValidateCodeInput, SocialProvider,
};
use better_auth_social_providers::oauth2::resolve_oauth_account_key;
use serde_json::{Value, json};
use url::Url;

type AccountSubject = Box<dyn Fn(&OAuthAccountKeyContext) -> String + Send + Sync>;

struct Provider {
    id: &'static str,
    account_subject: AccountSubject,
}

/// Returns the `subject` of the profile.
fn provider(id: &'static str) -> Provider {
    Provider {
        id,
        account_subject: Box::new(|context| context.profile["subject"].as_str().unwrap().into()),
    }
}

fn with_subject(subject: impl ToString) -> Provider {
    let subject = subject.to_string();
    Provider {
        id: "company-oauth",
        account_subject: Box::new(move |_| subject.clone()),
    }
}

#[async_trait]
impl SocialProvider for Provider {
    fn id(&self) -> &str {
        self.id
    }

    fn name(&self) -> &str {
        "Company OAuth"
    }

    async fn create_authorization_url(&self, _: ProviderAuthUrlInput) -> Result<Url> {
        unreachable!()
    }

    async fn validate_authorization_code(
        &self,
        _: ProviderValidateCodeInput,
    ) -> Result<Option<OAuth2Tokens>> {
        unreachable!()
    }

    async fn get_user_info(&self, _: &GetUserInfoInput) -> Result<Option<ProviderUserInfo>> {
        unreachable!()
    }

    async fn account_subject(&self, context: &OAuthAccountKeyContext) -> Result<String> {
        Ok((self.account_subject)(context))
    }
}

fn tokens() -> OAuth2Tokens {
    OAuth2Tokens {
        access_token: Some("access-token".into()),
        ..Default::default()
    }
}

fn profile() -> Value {
    json!({ "subject": "provider-subject", "tenant": "acme" })
}

async fn resolve(provider: &Provider) -> Result<AccountKey> {
    resolve_oauth_account_key(provider, &tokens(), &profile()).await
}

fn key(account_id: &str) -> AccountKey {
    AccountKey {
        provider_id: "company-oauth".into(),
        account_id: account_id.into(),
    }
}

#[tokio::test]
async fn keys_the_account_by_the_provider_id_and_the_provider_subject() {
    let resolved = resolve(&provider("company-oauth")).await.unwrap();
    assert_eq!(resolved, key("provider-subject"));
}

#[tokio::test]
async fn normalizes_a_text_account_subject_resolved_from_provider_data() {
    let resolved = resolve(&with_subject("provider-subject")).await.unwrap();
    assert_eq!(resolved, key("provider-subject"));
}

#[tokio::test]
async fn normalizes_a_numeric_account_subject_resolved_from_provider_data() {
    assert_eq!(resolve(&with_subject(42)).await.unwrap(), key("42"));
}

#[tokio::test]
async fn keeps_provider_aliases_as_separate_account_keys() {
    let web = resolve(&provider("company-web")).await.unwrap();
    let mobile = resolve(&provider("company-mobile")).await.unwrap();
    assert_ne!(web, mobile);
}

async fn rejects(subject: impl ToString) {
    let error = resolve(&with_subject(subject)).await.unwrap_err();
    assert_eq!(error.to_string(), "OAUTH_ACCOUNT_SUBJECT_INVALID");
}

#[tokio::test]
async fn rejects_the_invalid_account_subject_empty() {
    rejects("").await;
}

#[tokio::test]
async fn rejects_the_invalid_account_subject_spaces() {
    rejects("   ").await;
}

#[tokio::test]
async fn rejects_the_invalid_account_subject_undefined() {
    rejects("undefined").await;
}

#[tokio::test]
async fn rejects_the_invalid_account_subject_null() {
    rejects("null").await;
}

#[tokio::test]
async fn rejects_the_invalid_account_subject_nan() {
    rejects(f64::NAN).await;
}

#[tokio::test]
async fn rejects_the_invalid_account_subject_infinity() {
    rejects(f64::INFINITY).await;
    rejects("Infinity").await;
}

#[tokio::test]
async fn rejects_the_invalid_account_subject_negative_infinity() {
    rejects(f64::NEG_INFINITY).await;
    rejects("-Infinity").await;
}

#[tokio::test]
async fn does_not_expose_mapped_local_user_fields_to_account_key_resolvers() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let contexts = seen.clone();
    let provider = Provider {
        id: "company-oauth",
        account_subject: Box::new(move |context| {
            // The pattern is exhaustive: there is nothing else to read.
            let OAuthAccountKeyContext { tokens, profile } = context.clone();
            contexts.lock().unwrap().push((tokens, profile));
            "provider-subject".into()
        }),
    };

    resolve(&provider).await.unwrap();

    assert_eq!(*seen.lock().unwrap(), [(tokens(), profile())]);
}
