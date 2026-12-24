//! `social-providers.test.ts`

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use better_auth_oauth2::{
    CLIENT_ASSERTION_TYPE, ClientAssertionContext, ClientAssertionGrantType, GetUserInfoInput,
    OAuthProvider, generate_code_challenge,
};
use better_auth_social_providers::providers::*;
use better_auth_social_providers::{
    SOCIAL_PROVIDER_LIST, SocialOAuthProvider, create_social_provider,
};
use serde_json::{Value, json};

use super::common::{MockServer, SigningKey, credentials, verifies};
use super::{
    ProviderAuthUrlInput, ProviderUserInfo, ProviderValidateCodeInput, additional, auth_input,
    authorize, mapping, subject, user, user_info,
};

const CLIENT_ID: &str = "client-123";
const SECRET: &str = "secret-abc";
const CALLBACK: &str = "https://app.example/callback";

fn verifier() -> String {
    "v".repeat(64)
}

fn code_input() -> ProviderValidateCodeInput {
    super::code_input(CALLBACK, Some(&verifier()))
}

mod account_identity_contract {
    use super::*;

    fn provider(id: &str) -> Arc<dyn SocialOAuthProvider> {
        match id {
            "cognito" => Arc::new(cognito(None)),
            "tiktok" => Arc::new(TikTok::new(TikTokOptions::with_client_key(
                "client-key",
                SECRET,
            ))),
            id => {
                let provider = create_social_provider(id, credentials(CLIENT_ID, SECRET));
                provider.unwrap().unwrap()
            }
        }
    }

    /// Checks that the account is found in the raw profile, and that a profile
    /// without it is refused.
    async fn declares_a_stable_account_subject(id: &str, profile: Value, expected: &str) {
        let provider = provider(id);
        assert_eq!(subject(&*provider, &profile).await, expected);
        let context = better_auth_oauth2::OAuthAccountKeyContext {
            tokens: Default::default(),
            profile: json!({ "email": "user@example.com" }),
        };
        assert!(provider.account_subject(&context).await.is_err());
    }

    fn exposes_its_configured_options(id: &str) {
        let provider = provider(id);
        let options = provider.options().unwrap();
        if id == "tiktok" {
            assert_eq!(options.client_key.as_deref(), Some("client-key"));
        } else {
            assert_eq!(options.client_id, Some(CLIENT_ID.into()));
        }
    }

    macro_rules! contract {
        ($($id:ident: $profile:tt => $subject:literal,)*) => {
            const TESTED: &[&str] = &[$(stringify!($id)),*];

            $(
                mod $id {
                    use super::*;

                    #[tokio::test]
                    async fn declares_a_stable_account_subject() {
                        let id = stringify!($id);
                        super::declares_a_stable_account_subject(id, json!($profile), $subject)
                            .await;
                    }

                    #[test]
                    fn exposes_its_configured_options() {
                        super::exposes_its_configured_options(stringify!($id));
                    }
                }
            )*
        };
    }

    contract! {
        apple: { "sub": "apple-1" } => "apple-1",
        atlassian: { "account_id": "atlassian-1" } => "atlassian-1",
        cloudflare: { "id": "cloudflare-1" } => "cloudflare-1",
        cognito: { "sub": "cognito-1" } => "cognito-1",
        discord: { "id": "discord-1" } => "discord-1",
        dropbox: { "account_id": "dropbox-1" } => "dropbox-1",
        facebook: { "id": "facebook-1" } => "facebook-1",
        figma: { "id": "figma-1" } => "figma-1",
        github: { "id": 583231, "node_id": "n" } => "583231",
        gitlab: { "id": 42 } => "42",
        google: { "sub": "google-1" } => "google-1",
        huggingface: { "sub": "huggingface-1" } => "huggingface-1",
        kakao: { "id": 123456789 } => "123456789",
        kick: { "user_id": 7 } => "7",
        line: { "sub": "line-1" } => "line-1",
        linear: { "id": "linear-1" } => "linear-1",
        linkedin: { "sub": "linkedin-1" } => "linkedin-1",
        microsoft: { "sub": "pairwise", "oid": "microsoft-1" } => "microsoft-1",
        naver: { "response": { "id": "naver-1" } } => "naver-1",
        notion: { "id": "notion-1" } => "notion-1",
        paybin: { "sub": "paybin-1" } => "paybin-1",
        paypal: { "sub": "s", "user_id": "paypal-1" } => "paypal-1",
        polar: { "id": "polar-1" } => "polar-1",
        railway: { "sub": "railway-1" } => "railway-1",
        reddit: { "id": "reddit-1", "oauth_client_id": "app" } => "reddit-1",
        roblox: { "sub": "roblox-1" } => "roblox-1",
        salesforce: { "sub": "s", "user_id": "salesforce-1" } => "salesforce-1",
        slack: { "sub": "s", "https://slack.com/user_id": "slack-1" } => "slack-1",
        spotify: { "id": "spotify-1" } => "spotify-1",
        tiktok: { "data": { "user": { "open_id": "tiktok-1" } } } => "tiktok-1",
        twitch: { "sub": "twitch-1" } => "twitch-1",
        twitter: { "data": { "id": "twitter-1" } } => "twitter-1",
        vercel: { "sub": "vercel-1" } => "vercel-1",
        vk: { "user": { "user_id": "vk-1" } } => "vk-1",
        wechat: { "openid": "o", "unionid": "wechat-1" } => "wechat-1",
        zoom: { "id": "zoom-1" } => "zoom-1",
    }

    #[test]
    fn covers_every_built_in_provider() {
        let sorted = |ids: &[&'static str]| ids.iter().copied().collect::<BTreeSet<_>>();
        assert_eq!(sorted(TESTED), sorted(SOCIAL_PROVIDER_LIST));
        assert_eq!(TESTED.len(), 36);
        for id in TESTED {
            assert_eq!(provider(id).id(), *id);
        }
        assert!(
            create_social_provider("unknown", credentials("id", "secret"))
                .unwrap()
                .is_none()
        );
    }

    /// The type system enforces this upstream. Here a mapped `id` is kept apart
    /// from the account and dropped from the user info.
    #[tokio::test]
    async fn keeps_mapped_local_user_fields_separate_from_provider_identity() {
        let server = MockServer::start().await;
        let profile = json!({ "id": "provider-subject", "email": "user@example.com" });
        server.reply("/userinfo", profile);
        let mut options = DiscordOptions {
            endpoints: server.endpoints(),
            ..DiscordOptions::new(CLIENT_ID, SECRET)
        };
        options.provider.map_profile_to_user = mapping(json!({ "id": "mapped-subject" }));
        let provider = Discord::new(options);

        let input = super::super::tokens(Some("access-token"), None);
        let info = provider
            .get_social_user_info(&input)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(info.user.additional["id"], "mapped-subject");
        assert_eq!(subject(&provider, &info.data).await, "provider-subject");
    }

    /// A custom profile without the field the account is derived from.
    #[tokio::test]
    async fn keeps_custom_profile_loading_aligned_with_account_subject_resolution() {
        let mut options = DiscordOptions::new(CLIENT_ID, SECRET);
        let info = ProviderUserInfo {
            user: user(None, "user@example.com", None, true),
            data: json!({ "unstableId": "mapped-provider-subject" }),
        };
        options.provider.get_user_info = super::super::Calls::default().get_user_info(Some(info));
        let provider = Discord::new(options);

        let info = user_info(&provider, Some("access-token"), None)
            .await
            .unwrap();

        let context = better_auth_oauth2::OAuthAccountKeyContext {
            tokens: Default::default(),
            profile: info.data,
        };
        assert!(provider.account_subject(&context).await.is_err());
    }

    /// `OAuth2UserInfo` has no field for an id at all.
    #[test]
    fn keeps_provider_identity_out_of_mutable_user_info() {
        let info = user(Some("User"), "user@example.com", Some("https://x"), true);
        let info = serde_json::to_value(info).unwrap();
        let fields: BTreeSet<_> = info.as_object().unwrap().keys().cloned().collect();
        assert_eq!(
            fields,
            ["email", "email_verified", "image", "name"]
                .map(str::to_owned)
                .into()
        );
    }
}

mod microsoft_provider {
    use super::*;

    type Seen = Arc<Mutex<Vec<ClientAssertionContext>>>;

    /// A provider that authenticates with an assertion.
    fn provider(server: &MockServer, assertion: &'static str) -> (Microsoft, Seen) {
        let seen = Seen::default();
        let contexts = seen.clone();
        let mut options = MicrosoftOptions {
            client_assertion: Some(Arc::new(move |context| {
                contexts.lock().unwrap().push(context);
                Box::pin(async move { Ok(assertion.to_owned()) })
            })),
            ..MicrosoftOptions::new(CLIENT_ID, "")
        };
        options.provider.client_secret = None;
        let production = Microsoft::new(options.clone()).unwrap();
        assert_eq!(
            production.endpoints().token.as_deref(),
            Some("https://login.microsoftonline.com/common/oauth2/v2.0/token")
        );
        options.endpoints = server.endpoints();
        (Microsoft::new(options).unwrap(), seen)
    }

    fn assert_context(seen: &Seen, server: &MockServer, grant_type: ClientAssertionGrantType) {
        let expected = ClientAssertionContext {
            client_id: CLIENT_ID.into(),
            token_endpoint: server.endpoints().token.unwrap(),
            grant_type,
        };
        assert_eq!(*seen.lock().unwrap(), [expected]);
    }

    #[tokio::test]
    async fn sends_client_assertions_instead_of_client_secrets_for_authorization_code_exchange() {
        let server = MockServer::issuing("access-token").await;
        let assertion = "test-microsoft-client-assertion";
        let (provider, seen) = provider(&server, assertion);

        let tokens = provider.validate_authorization_code(code_input()).await;

        let tokens = tokens.unwrap().unwrap();
        assert_eq!(tokens.access_token.as_deref(), Some("access-token"));
        assert_context(&seen, &server, ClientAssertionGrantType::AuthorizationCode);
        let request = server.request();
        assert_eq!(request.path, "/token");
        let body = request.form();
        assert_eq!(body["grant_type"], "authorization_code");
        assert_eq!(body["code"], "authorization-code");
        assert_eq!(body["code_verifier"], verifier());
        assert_eq!(body["redirect_uri"], CALLBACK);
        assert_eq!(body["client_id"], CLIENT_ID);
        assert!(!body.contains_key("client_secret"));
        assert_eq!(body["client_assertion_type"], CLIENT_ASSERTION_TYPE);
        assert_eq!(body["client_assertion"], assertion);
    }

    #[tokio::test]
    async fn sends_client_assertions_instead_of_client_secrets_for_refresh_token_exchange() {
        let server = MockServer::issuing("refreshed-access-token").await;
        let assertion = "test-microsoft-refresh-client-assertion";
        let (provider, seen) = provider(&server, assertion);

        let tokens = provider
            .refresh_access_token("old-refresh-token", None)
            .await;

        let access_token = tokens.unwrap().access_token;
        assert_eq!(access_token.as_deref(), Some("refreshed-access-token"));
        assert_context(&seen, &server, ClientAssertionGrantType::RefreshToken);
        let request = server.request();
        assert_eq!(request.path, "/token");
        let body = request.form();
        assert_eq!(body["grant_type"], "refresh_token");
        assert_eq!(body["refresh_token"], "old-refresh-token");
        assert_eq!(
            body["scope"],
            "openid profile email User.Read offline_access"
        );
        assert_eq!(body["client_id"], CLIENT_ID);
        assert!(!body.contains_key("client_secret"));
        assert_eq!(body["client_assertion_type"], CLIENT_ASSERTION_TYPE);
        assert_eq!(body["client_assertion"], assertion);
    }

    #[test]
    fn rejects_client_assertions_combined_with_client_secrets() {
        let options = MicrosoftOptions {
            client_assertion: Some(Arc::new(|_| Box::pin(async { Ok("assertion".into()) }))),
            ..MicrosoftOptions::new(CLIENT_ID, SECRET)
        };
        let error = Microsoft::new(options).err().unwrap();
        assert_eq!(
            error.to_string(),
            "Microsoft Entra ID clientAssertion cannot be combined with clientSecret"
        );
    }
}

mod discord_provider {
    use super::*;

    #[tokio::test]
    async fn preserves_the_authorize_url_shape_after_the_shared_helper_refactor() {
        let provider = Discord::new(DiscordOptions::new(CLIENT_ID, SECRET));
        let (url, query) = authorize(&provider, auth_input()).await;
        assert_eq!(url, "https://discord.com/api/oauth2/authorize");
        assert_eq!(query["client_id"], CLIENT_ID);
        assert_eq!(query["state"], "state-xyz");
        assert_eq!(query["redirect_uri"], CALLBACK);
        assert_eq!(query["response_type"], "code");
        assert_eq!(query["scope"], "identify email");
        assert_eq!(query["prompt"], "none");
        assert!(!query.contains_key("permissions"));
    }

    #[tokio::test]
    async fn appends_permissions_when_bot_scope_is_requested_with_options_permissions() {
        let provider = Discord::new(DiscordOptions {
            permissions: Some(8),
            ..DiscordOptions::new(CLIENT_ID, SECRET)
        });
        let input = ProviderAuthUrlInput {
            scopes: Some(vec!["bot".into()]),
            ..auth_input()
        };
        let (_, query) = authorize(&provider, input).await;
        assert_eq!(query["permissions"], "8");
    }

    #[tokio::test]
    async fn forwards_additional_params_while_dropping_reserved_keys() {
        let provider = Discord::new(DiscordOptions::new(CLIENT_ID, SECRET));
        let params = [("custom", "value"), ("state", "attacker")];
        let (_, query) = authorize(&provider, additional(&params)).await;
        assert_eq!(query["custom"], "value");
        assert_eq!(query["state"], "state-xyz");
    }
}

mod kakao_provider {
    use super::*;

    const REST_API_KEY: &str = "rest-api-key";
    const NATIVE_APP_KEY: &str = "native-app-key";

    fn kakao() -> Kakao {
        Kakao::new(KakaoOptions::new(CLIENT_ID, SECRET))
    }

    /// See <https://developers.kakao.com/docs/en/kakaologin/rest-api#request-code-login-hint>.
    #[tokio::test]
    async fn forwards_login_hint_as_login_hint() {
        let input = ProviderAuthUrlInput {
            login_hint: Some("user@example.com".into()),
            ..auth_input()
        };
        let (_, query) = authorize(&kakao(), input).await;
        assert_eq!(query["login_hint"], "user@example.com");
    }

    /// See <https://github.com/better-auth/better-auth/issues/12294>.
    #[tokio::test]
    async fn adds_the_s256_code_challenge_to_the_authorization_url() {
        let (_, query) = authorize(&kakao(), auth_input()).await;
        assert_eq!(query["code_challenge_method"], "S256");
        assert_eq!(
            query["code_challenge"],
            generate_code_challenge(&verifier())
        );
    }

    #[tokio::test]
    async fn sends_the_code_verifier_in_the_token_request() {
        let server = MockServer::issuing("access-token").await;
        let provider = Kakao::new(KakaoOptions {
            endpoints: server.endpoints(),
            ..KakaoOptions::new(CLIENT_ID, SECRET)
        });
        provider
            .validate_authorization_code(code_input())
            .await
            .unwrap();
        assert_eq!(server.request().form()["code_verifier"], verifier());
    }

    fn id_token(audience: &str, issuer: &str) -> String {
        SigningKey::shared().sign(json!({
            "nickname": "Kakao User",
            "picture": "https://example.com/thumbnail.jpg",
            "email": "user@example.com",
            "iss": issuer,
            "aud": audience,
            "sub": "123456789",
        }))
    }

    /// See <https://github.com/better-auth/better-auth/issues/12293>.
    async fn provider(client_ids: &[&str]) -> (Kakao, MockServer) {
        let server = MockServer::start().await;
        server.publish(std::slice::from_ref(&SigningKey::shared().public));
        let mut options = KakaoOptions {
            endpoints: server.endpoints(),
            ..KakaoOptions::new(CLIENT_ID, SECRET)
        };
        let client_ids: Vec<_> = client_ids.iter().map(|id| (*id).to_owned()).collect();
        options.provider.client_id = Some(client_ids.into());
        (Kakao::new(options), server)
    }

    #[tokio::test]
    async fn accepts_an_id_token_issued_for_any_configured_app_key() {
        let (provider, _server) = provider(&[REST_API_KEY, NATIVE_APP_KEY]).await;
        let token = id_token(NATIVE_APP_KEY, "https://kauth.kakao.com");
        assert!(verifies(&provider, &token, None).await);
    }

    #[tokio::test]
    async fn rejects_an_id_token_issued_for_another_app() {
        let (provider, _server) = provider(&[REST_API_KEY, NATIVE_APP_KEY]).await;
        let token = id_token("other-app-key", "https://kauth.kakao.com");
        assert!(!verifies(&provider, &token, None).await);
    }

    #[tokio::test]
    async fn rejects_an_id_token_from_another_issuer() {
        let (provider, _server) = provider(&[REST_API_KEY]).await;
        let token = id_token(REST_API_KEY, "https://attacker.example");
        assert!(!verifies(&provider, &token, None).await);
    }

    #[tokio::test]
    async fn reuses_the_fetched_jwks_across_verifications() {
        let (provider, server) = provider(&[REST_API_KEY]).await;
        let token = id_token(REST_API_KEY, "https://kauth.kakao.com");
        assert!(verifies(&provider, &token, None).await);
        assert!(verifies(&provider, &token, None).await);
        assert_eq!(server.paths(), ["/jwks"]);
    }

    #[tokio::test]
    async fn builds_the_user_from_the_id_token_claims_without_calling_the_user_info_api() {
        let (provider, server) = provider(&[REST_API_KEY]).await;
        let token = id_token(REST_API_KEY, "https://kauth.kakao.com");

        let info = provider.get_user_info_from_id_token(&token).await;

        let info = info.unwrap().unwrap();
        assert!(server.requests().is_empty());
        let image = Some("https://example.com/thumbnail.jpg");
        assert_eq!(
            info.user,
            user(Some("Kakao User"), "user@example.com", image, false)
        );
        assert_eq!(subject(&provider, &info.data).await, "123456789");
    }

    #[tokio::test]
    async fn passes_only_the_id_token_to_a_custom_get_user_info() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut options = KakaoOptions::new(REST_API_KEY, SECRET);
        let inputs = seen.clone();
        options.provider.get_user_info = Some(Arc::new(move |tokens| {
            inputs.lock().unwrap().push(tokens);
            Box::pin(async { Ok(None) })
        }));
        let provider = Kakao::new(options);
        let token = id_token(REST_API_KEY, "https://kauth.kakao.com");

        let info = provider.get_user_info_from_id_token(&token).await;

        assert!(info.unwrap().is_none());
        let expected: GetUserInfoInput = super::super::tokens(None, Some(&token));
        assert_eq!(*seen.lock().unwrap(), [expected.tokens]);
    }
}

mod roblox_provider {
    use super::*;

    #[tokio::test]
    async fn preserves_the_authorize_url_shape_after_the_shared_helper_refactor() {
        let provider = Roblox::new(RobloxOptions::new(CLIENT_ID, SECRET));
        let (url, query) = authorize(&provider, auth_input()).await;
        assert_eq!(url, "https://apis.roblox.com/oauth/v1/authorize");
        assert_eq!(query["client_id"], CLIENT_ID);
        assert_eq!(query["response_type"], "code");
        assert_eq!(query["scope"], "openid profile");
        assert_eq!(query["prompt"], "select_account consent");
    }

    #[tokio::test]
    async fn forwards_additional_params_while_dropping_reserved_keys() {
        let provider = Roblox::new(RobloxOptions::new(CLIENT_ID, SECRET));
        let params = [("custom", "value"), ("scope", "admin")];
        let (_, query) = authorize(&provider, additional(&params)).await;
        assert_eq!(query["custom"], "value");
        assert_eq!(query["scope"], "openid profile");
    }
}

mod slack_provider {
    use super::*;

    #[tokio::test]
    async fn preserves_the_authorize_url_shape_after_the_shared_helper_refactor() {
        let provider = Slack::new(SlackOptions::new(CLIENT_ID, SECRET));
        let (url, query) = authorize(&provider, auth_input()).await;
        assert_eq!(url, "https://slack.com/openid/connect/authorize");
        assert_eq!(query["client_id"], CLIENT_ID);
        assert_eq!(query["response_type"], "code");
        assert_eq!(query["scope"], "openid profile email");
        assert_eq!(query["state"], "state-xyz");
    }

    #[tokio::test]
    async fn forwards_additional_params_while_dropping_reserved_keys() {
        let provider = Slack::new(SlackOptions::new(CLIENT_ID, SECRET));
        let params = [("team", "T01ABC"), ("client_id", "attacker")];
        let (_, query) = authorize(&provider, additional(&params)).await;
        assert_eq!(query["team"], "T01ABC");
        assert_eq!(query["client_id"], CLIENT_ID);
    }
}

mod zoom_provider {
    use super::*;

    fn without_pkce() -> Zoom {
        Zoom::new(ZoomOptions {
            pkce: Some(false),
            ..ZoomOptions::new(CLIENT_ID, SECRET)
        })
    }

    #[tokio::test]
    async fn preserves_the_authorize_url_shape_after_the_shared_helper_refactor() {
        let (url, query) = authorize(&without_pkce(), auth_input()).await;
        assert_eq!(url, "https://zoom.us/oauth/authorize");
        assert_eq!(query["client_id"], CLIENT_ID);
        assert_eq!(query["response_type"], "code");
        assert_eq!(query["redirect_uri"], CALLBACK);
        assert!(!query.contains_key("scope"));
        assert!(!query.contains_key("code_challenge"));
    }

    #[tokio::test]
    async fn adds_pkce_challenge_by_default() {
        let provider = Zoom::new(ZoomOptions::new(CLIENT_ID, SECRET));
        let (_, query) = authorize(&provider, auth_input()).await;
        assert_eq!(query["code_challenge_method"], "S256");
        assert!(query.contains_key("code_challenge"));
    }

    #[tokio::test]
    async fn forwards_additional_params_while_dropping_reserved_keys() {
        let params = [("custom", "value"), ("redirect_uri", "https://attacker")];
        let (_, query) = authorize(&without_pkce(), additional(&params)).await;
        assert_eq!(query["custom"], "value");
        assert_eq!(query["redirect_uri"], CALLBACK);
    }
}

mod tiktok_provider {
    use super::*;

    fn provider() -> TikTok {
        TikTok::new(TikTokOptions::with_client_key("tk-key-1", "secret"))
    }

    #[tokio::test]
    async fn preserves_the_manual_authorize_url_shape_with_non_standard_client_key() {
        let (url, query) = authorize(&provider(), auth_input()).await;
        assert_eq!(url, "https://www.tiktok.com/v2/auth/authorize");
        assert_eq!(query["client_key"], "tk-key-1");
        assert_eq!(query["response_type"], "code");
        assert_eq!(query["redirect_uri"], CALLBACK);
        assert_eq!(query["state"], "state-xyz");
        assert_eq!(query["scope"], "user.info.profile");
    }

    #[tokio::test]
    async fn forwards_additional_params_but_drops_reserved_keys_and_client_key() {
        let params = [
            ("custom", "value"),
            ("state", "attacker"),
            ("client_key", "attacker-key"),
        ];
        let (_, query) = authorize(&provider(), additional(&params)).await;
        assert_eq!(query["custom"], "value");
        assert_eq!(query["state"], "state-xyz");
        assert_eq!(query["client_key"], "tk-key-1");
    }
}

mod wechat_provider {
    use super::*;

    fn provider() -> WeChat {
        WeChat::new(WeChatOptions::new("wx-app-1", "secret"))
    }

    #[tokio::test]
    async fn preserves_the_manual_authorize_url_shape_with_appid_and_wechat_redirect_fragment() {
        let (url, query) = authorize(&provider(), auth_input()).await;
        assert_eq!(
            url,
            "https://open.weixin.qq.com/connect/qrconnect#wechat_redirect"
        );
        assert_eq!(query["appid"], "wx-app-1");
        assert_eq!(query["response_type"], "code");
        assert_eq!(query["scope"], "snsapi_login");
        assert_eq!(query["lang"], "cn");
    }

    #[tokio::test]
    async fn forwards_additional_params_but_drops_reserved_keys_and_appid() {
        let params = [
            ("custom", "value"),
            ("state", "attacker"),
            ("appid", "attacker-app"),
        ];
        let (_, query) = authorize(&provider(), additional(&params)).await;
        assert_eq!(query["custom"], "value");
        assert_eq!(query["state"], "state-xyz");
        assert_eq!(query["appid"], "wx-app-1");
    }
}

fn cognito_options() -> CognitoOptions {
    CognitoOptions {
        domain: "test.auth.us-east-1.amazoncognito.com".into(),
        region: "us-east-1".into(),
        user_pool_id: "us-east-1_pool".into(),
        ..CognitoOptions::new(CLIENT_ID, SECRET)
    }
}

fn cognito(identity_provider: Option<&str>) -> Cognito {
    let options = CognitoOptions {
        identity_provider: identity_provider.map(Into::into),
        ..cognito_options()
    };
    Cognito::new(options).unwrap()
}

mod cognito_provider {
    use super::*;

    #[tokio::test]
    async fn applies_the_configured_identity_provider_as_identity_provider() {
        let (_, query) = authorize(&cognito(Some("Google")), auth_input()).await;
        assert_eq!(query["identity_provider"], "Google");
    }

    #[tokio::test]
    async fn lets_call_time_additional_params_override_the_configured_identity_provider() {
        let input = additional(&[("identity_provider", "Okta")]);
        let (_, query) = authorize(&cognito(Some("Google")), input).await;
        assert_eq!(query["identity_provider"], "Okta");
    }

    #[tokio::test]
    async fn omits_identity_provider_when_neither_config_nor_additional_params_set_it() {
        let (_, query) = authorize(&cognito(None), auth_input()).await;
        assert!(!query.contains_key("identity_provider"));
    }

    async fn reads_email_verified(claim: Value, verified: bool) {
        let server = MockServer::start().await;
        let email = "user@example.com";
        let profile = json!({ "sub": "cognito-user", "email": email, "email_verified": claim });
        server.reply("/userinfo", profile);
        let options = CognitoOptions {
            endpoints: server.endpoints(),
            ..cognito_options()
        };
        let provider = Cognito::new(options).unwrap();

        let info = user_info(&provider, Some("cognito-access-token"), None).await;

        assert_eq!(info.unwrap().user.email_verified, verified);
    }

    #[tokio::test]
    async fn reads_a_user_info_email_verified_true_as_verified() {
        reads_email_verified(json!(true), true).await;
    }

    #[tokio::test]
    async fn reads_a_user_info_email_verified_true_text_as_verified() {
        reads_email_verified(json!("true"), true).await;
    }

    #[tokio::test]
    async fn reads_a_user_info_email_verified_false_text_as_unverified() {
        reads_email_verified(json!("false"), false).await;
    }

    #[tokio::test]
    async fn reads_a_user_info_email_verified_uppercase_text_as_unverified() {
        reads_email_verified(json!("TRUE"), false).await;
    }

    #[tokio::test]
    async fn reads_a_user_info_email_verified_list_as_unverified() {
        reads_email_verified(json!(["true"]), false).await;
    }
}
