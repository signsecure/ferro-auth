//! Complete port of `packages/core/src/oauth2/utils.test.ts` plus helpers.

use better_auth_oauth2::oauth_provider::{ClientIdConfig, OAuth2Tokens};
use better_auth_oauth2::utils::{
    apply_default_access_token_expiry, generate_code_challenge, get_oauth2_tokens,
    get_primary_client_id, merge_scopes, parse_scope_field, parse_string_boolean,
};
use serde_json::{Map, json};

#[test]
fn parse_string_boolean_tests() {
    assert_eq!(parse_string_boolean(Some(&json!(true))), Some(true));
    assert_eq!(parse_string_boolean(Some(&json!("true"))), Some(true));
    assert_eq!(parse_string_boolean(Some(&json!(false))), Some(false));
    assert_eq!(parse_string_boolean(Some(&json!("false"))), Some(false));

    assert_eq!(parse_string_boolean(None), None);
    for val in [
        json!("False"),
        json!("TRUE"),
        json!("0"),
        json!("1"),
        json!(0),
        json!(1),
        json!(""),
        json!(" "),
        json!(null),
        json!({}),
        json!([]),
        json!(["true"]),
    ] {
        assert_eq!(parse_string_boolean(Some(&val)), None, "val={val}");
    }
}

#[test]
fn parse_scope_field_and_merge_scopes_and_pkce() {
    assert_eq!(
        parse_scope_field(Some(&json!("openid  email "))),
        vec!["openid", "email"]
    );
    assert_eq!(
        parse_scope_field(Some(&json!(["openid", "", " profile ", 1]))),
        vec!["openid", "profile"]
    );
    assert!(parse_scope_field(Some(&json!(""))).is_empty());
    assert!(parse_scope_field(None).is_empty());
    assert!(parse_scope_field(Some(&json!({"scope": "openid"}))).is_empty());

    assert_eq!(
        merge_scopes(
            Some("openid, email,,profile "),
            Some(&["email", " offline_access ", "", "openid"])
        ),
        "openid,email,profile,offline_access"
    );

    // RFC 7636 Appendix B test vector:
    // code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    // code_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    assert_eq!(
        generate_code_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );

    assert_eq!(
        get_primary_client_id(Some(&ClientIdConfig::Multiple(vec![
            "primary".into(),
            "secondary".into()
        ]))),
        Some("primary")
    );
    assert_eq!(get_primary_client_id(Some(&ClientIdConfig::from(""))), None);

    let mut raw = Map::new();
    raw.insert("access_token".into(), json!("tok"));
    let tokens = get_oauth2_tokens(&raw);
    assert_eq!(tokens.access_token.as_deref(), Some("tok"));
    assert!(tokens.access_token_expires_at.is_none());
    let updated = apply_default_access_token_expiry(OAuth2Tokens::default(), Some(3600));
    assert!(updated.access_token_expires_at.is_some());

    // M7: Numeric string expires_in coercion + safe handling of huge expires_in without panicking
    let mut str_exp = Map::new();
    str_exp.insert("access_token".into(), json!("tok"));
    str_exp.insert("expires_in".into(), json!("3600"));
    str_exp.insert("refresh_token_expires_in".into(), json!("7200"));
    let parsed = get_oauth2_tokens(&str_exp);
    assert!(parsed.access_token_expires_at.is_some());
    assert!(parsed.refresh_token_expires_at.is_some());

    let mut huge_exp = Map::new();
    huge_exp.insert("access_token".into(), json!("tok"));
    huge_exp.insert("expires_in".into(), json!(i64::MAX));
    huge_exp.insert(
        "refresh_token_expires_in".into(),
        json!("99999999999999999999999"),
    );
    let parsed_huge = get_oauth2_tokens(&huge_exp);
    assert!(parsed_huge.access_token_expires_at.is_none());
    assert!(parsed_huge.refresh_token_expires_at.is_none());
    let huge_default = apply_default_access_token_expiry(OAuth2Tokens::default(), Some(i64::MAX));
    assert!(huge_default.access_token_expires_at.is_none());

    // LOW: OAuth2Error::TokenResponse redacts secret fields in Debug
    let err = better_auth_oauth2::error::OAuth2Error::TokenResponse(json!({
        "access_token": "super-secret-token",
        "error": "bad_refresh_token"
    }));
    let dbg = format!("{err:?}");
    assert!(!dbg.contains("super-secret-token"));
    assert!(dbg.contains("[REDACTED]"));
}

#[tokio::test]
async fn m10_provider_options_callbacks_apple_user_payload_and_unsupported_revoke() {
    use std::sync::Arc;

    use async_trait::async_trait;
    use better_auth_oauth2::error::OAuth2Error;
    use better_auth_oauth2::oauth_provider::{
        GetUserInfoInput, OAuth2UserInfo, OAuthAccountKeyContext, OAuthProvider,
        ProviderAuthUrlInput, ProviderOptions, ProviderUserInfo, ProviderUserName,
        ProviderUserPayload, ProviderValidateCodeInput,
    };
    use serde_json::Value;
    use url::Url;

    struct MinimalProvider;
    #[async_trait]
    impl OAuthProvider for MinimalProvider {
        fn id(&self) -> &str {
            "minimal"
        }
        fn name(&self) -> &str {
            "Minimal"
        }
        async fn create_authorization_url(
            &self,
            _data: ProviderAuthUrlInput,
        ) -> Result<Url, OAuth2Error> {
            Ok(Url::parse("https://example.com/auth").unwrap())
        }
        async fn account_subject(
            &self,
            _ctx: &OAuthAccountKeyContext<Value>,
        ) -> Result<String, OAuth2Error> {
            Ok("sub-1".to_string())
        }
        async fn validate_authorization_code(
            &self,
            _data: ProviderValidateCodeInput,
        ) -> Result<Option<OAuth2Tokens>, OAuth2Error> {
            Ok(None)
        }
        async fn get_user_info(
            &self,
            input: &GetUserInfoInput,
        ) -> Result<Option<ProviderUserInfo>, OAuth2Error> {
            let name = input.user.as_ref().and_then(|u| u.name.as_ref()).map(|n| {
                format!(
                    "{} {}",
                    n.first_name.as_deref().unwrap_or(""),
                    n.last_name.as_deref().unwrap_or("")
                )
                .trim()
                .to_string()
            });
            let email = input.user.as_ref().and_then(|u| u.email.clone());
            Ok(Some(ProviderUserInfo {
                user: OAuth2UserInfo {
                    name,
                    email,
                    image: None,
                    email_verified: true,
                },
                data: json!({ "sub": "sub-1" }),
            }))
        }
    }

    let provider = MinimalProvider;
    // Unsupported revoke_token and refresh_access_token return explicit Err(Unsupported)
    assert!(matches!(
        provider.revoke_token("tok").await.unwrap_err(),
        OAuth2Error::Unsupported(_)
    ));
    assert!(matches!(
        provider.refresh_access_token("rt", None).await.unwrap_err(),
        OAuth2Error::Unsupported(_)
    ));

    // Apple user payload on GetUserInfoInput
    let apple_input = GetUserInfoInput {
        tokens: OAuth2Tokens::default(),
        expected_id_token_nonce: Some("nonce-1".to_string()),
        user: Some(ProviderUserPayload {
            name: Some(ProviderUserName {
                first_name: Some("Ada".to_string()),
                last_name: Some("Lovelace".to_string()),
            }),
            email: Some("ada@example.com".to_string()),
        }),
    };
    let info = provider.get_user_info(&apple_input).await.unwrap().unwrap();
    assert_eq!(info.user.name.as_deref(), Some("Ada Lovelace"));
    assert_eq!(info.user.email.as_deref(), Some("ada@example.com"));

    // ProviderOptions callbacks
    let opts = ProviderOptions {
        get_user_info: Some(Arc::new(|_tokens| Box::pin(async { Ok(None) }))),
        refresh_access_token: Some(Arc::new(|_rt| {
            Box::pin(async { Ok(OAuth2Tokens::default()) })
        })),
        map_profile_to_user: Some(Arc::new(|_profile| {
            Box::pin(async {
                let mut m = Map::new();
                m.insert("name".into(), json!("Mapped"));
                Ok(m)
            })
        })),
        get_account_fields: Some(Arc::new(|_tokens, _user| {
            Box::pin(async {
                let mut m = Map::new();
                m.insert("tenantId".into(), json!("t-1"));
                Ok(Some(m))
            })
        })),
        ..Default::default()
    };
    assert!(
        opts.get_user_info.as_ref().unwrap()(OAuth2Tokens::default())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        opts.refresh_access_token.as_ref().unwrap()("rt".into())
            .await
            .is_ok()
    );
    assert_eq!(
        opts.map_profile_to_user.as_ref().unwrap()(json!({}))
            .await
            .unwrap()["name"],
        "Mapped"
    );
    assert_eq!(
        opts.get_account_fields.as_ref().unwrap()(
            OAuth2Tokens::default(),
            OAuth2UserInfo::default()
        )
        .await
        .unwrap()
        .unwrap()["tenantId"],
        "t-1"
    );
}
