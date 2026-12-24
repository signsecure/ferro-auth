//! Comprehensive tests for `better-auth-i18n`.
//!
//! Ports EVERY SINGLE test case from `packages/i18n/src/i18n.test.ts` plus
//! additional coverage for RFC 9110 `Accept-Language` parsing, session locale
//! detection, strict mode, `fallback_locale`, and custom `locale_header`.

use std::sync::Arc;

use async_trait::async_trait;
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::DbRecord;
use better_auth_core::db::adapter::{
    CreateArgs, DbAdapter, FindManyArgs, FindOneArgs, IncrementArgs, TransactionCallback,
    UpdateArgs, WhereArgs,
};
use better_auth_core::error::{ApiError, BASE_ERROR_CODES, Error};
use better_auth_core::types::{
    AuthContext, BetterAuthOptions, EndpointResponse, HookEndpointContext, MiddlewareOutcome,
    Plugin, SessionWithUser,
};
use better_auth_i18n::locales;
use better_auth_i18n::{
    I18nError, I18nOptions, I18nPlugin, LocaleCallback, LocaleDetectionStrategy,
    MAX_LOCALE_SUBTAGS, MAX_LOCALE_TAG_LEN, TranslationDictionary, dictionary_from_pairs,
    extract_cookie, i18n, i18n_client, locale_candidates, locale_prefixes, parse_accept_language,
    parse_accept_language_entries, try_normalize_locale,
};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use indexmap::IndexMap;
use serde_json::{Value, json};

struct NullAdapter;

#[async_trait]
impl DbAdapter for NullAdapter {
    fn id(&self) -> &str {
        "null"
    }

    async fn create(&self, args: CreateArgs) -> better_auth_core::Result<DbRecord> {
        Ok(args.data)
    }

    async fn find_one(&self, _args: FindOneArgs) -> better_auth_core::Result<Option<DbRecord>> {
        Ok(None)
    }

    async fn find_many(&self, _args: FindManyArgs) -> better_auth_core::Result<Vec<DbRecord>> {
        Ok(Vec::new())
    }

    async fn count(&self, _args: WhereArgs) -> better_auth_core::Result<u64> {
        Ok(0)
    }

    async fn update(&self, _args: UpdateArgs) -> better_auth_core::Result<Option<DbRecord>> {
        Ok(None)
    }

    async fn update_many(&self, _args: UpdateArgs) -> better_auth_core::Result<u64> {
        Ok(0)
    }

    async fn delete(&self, _args: WhereArgs) -> better_auth_core::Result<()> {
        Ok(())
    }

    async fn delete_many(&self, _args: WhereArgs) -> better_auth_core::Result<u64> {
        Ok(0)
    }

    async fn consume_one(&self, _args: WhereArgs) -> better_auth_core::Result<Option<DbRecord>> {
        Ok(None)
    }

    async fn increment_one(
        &self,
        _args: IncrementArgs,
    ) -> better_auth_core::Result<Option<DbRecord>> {
        Ok(None)
    }

    async fn transaction<'a>(
        &'a self,
        mut callback: TransactionCallback<'a>,
    ) -> better_auth_core::Result<()> {
        callback(Arc::new(Self)).await
    }
}

fn sample_translations() -> IndexMap<String, TranslationDictionary> {
    IndexMap::from([
        (
            "en".to_owned(),
            dictionary_from_pairs(&[
                ("USER_NOT_FOUND", "User not found"),
                ("INVALID_EMAIL_OR_PASSWORD", "Invalid email or password"),
                ("INVALID_PASSWORD", "Invalid password"),
            ]),
        ),
        (
            "fr".to_owned(),
            dictionary_from_pairs(&[
                ("USER_NOT_FOUND", "Utilisateur non trouvé"),
                (
                    "INVALID_EMAIL_OR_PASSWORD",
                    "Email ou mot de passe invalide",
                ),
                ("INVALID_PASSWORD", "Mot de passe invalide"),
            ]),
        ),
        (
            "de".to_owned(),
            dictionary_from_pairs(&[
                ("USER_NOT_FOUND", "Benutzer nicht gefunden"),
                (
                    "INVALID_EMAIL_OR_PASSWORD",
                    "Ungültige E-Mail oder Passwort",
                ),
            ]),
        ),
    ])
}

fn make_endpoint_context(
    headers: HeaderMap,
    session: Option<SessionWithUser>,
) -> Arc<AuthEndpointContext> {
    let auth_ctx = AuthContext::new(
        Arc::new(BetterAuthOptions::default()),
        Arc::new(NullAdapter),
    )
    .unwrap();
    let mut endpoint = AuthEndpointContext::new(Arc::new(auth_ctx));
    endpoint.headers = headers;
    endpoint.set_session(session);
    Arc::new(endpoint)
}

fn headers_from(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (k, v) in pairs {
        map.append(
            HeaderName::from_bytes(k.as_bytes()).unwrap(),
            HeaderValue::from_str(v).unwrap(),
        );
    }
    map
}

/// Runs the plugin's `after` hook against a simulated endpoint return value,
/// returning the final error JSON body (or `Ok(outcome)` if not an error).
async fn run_after_hook_on_error(
    plugin: &I18nPlugin,
    headers: HeaderMap,
    session: Option<SessionWithUser>,
    api_error: ApiError,
) -> Value {
    let hooks = plugin.hooks();
    assert_eq!(hooks.after.len(), 1);
    let hook = &hooks.after[0];

    let endpoint = make_endpoint_context(headers, session);
    let hook_ctx = HookEndpointContext {
        endpoint,
        returned: Some(Err(api_error.clone())),
        response_headers: None,
    };

    assert!((hook.matcher)(&hook_ctx));

    match (hook.handler)(hook_ctx).await {
        Err(Error::Api(translated)) => translated.public_body().unwrap().into_owned(),
        Ok(MiddlewareOutcome::Continue) => api_error.public_body().unwrap().into_owned(),
        other => panic!("unexpected hook outcome: {other:?}"),
    }
}

fn invalid_email_or_password_error() -> ApiError {
    ApiError::from(
        StatusCode::UNAUTHORIZED,
        BASE_ERROR_CODES.INVALID_EMAIL_OR_PASSWORD,
    )
}

fn default_plugin() -> I18nPlugin {
    i18n(
        I18nOptions::new(sample_translations())
            .with_default_locale("en")
            .with_detection(vec![
                LocaleDetectionStrategy::Header,
                LocaleDetectionStrategy::Cookie,
            ]),
    )
    .unwrap()
}

// =========================================================================
// Ported from `packages/i18n/src/i18n.test.ts`
// =========================================================================

// --- locale detection from Accept-Language header ---

#[tokio::test]
async fn translates_error_to_french_when_accept_language_is_fr() {
    let plugin = default_plugin();
    let body = run_after_hook_on_error(
        &plugin,
        headers_from(&[("Accept-Language", "fr")]),
        None,
        invalid_email_or_password_error(),
    )
    .await;

    assert_eq!(body["code"], "INVALID_EMAIL_OR_PASSWORD");
    assert_eq!(body["message"], "Email ou mot de passe invalide");
    assert_eq!(body["originalMessage"], "Invalid email or password");
}

#[tokio::test]
async fn translates_error_to_german_when_accept_language_is_de() {
    let plugin = default_plugin();
    let body = run_after_hook_on_error(
        &plugin,
        headers_from(&[("Accept-Language", "de")]),
        None,
        invalid_email_or_password_error(),
    )
    .await;

    assert_eq!(body["code"], "INVALID_EMAIL_OR_PASSWORD");
    assert_eq!(body["message"], "Ungültige E-Mail oder Passwort");
}

#[tokio::test]
async fn uses_default_locale_when_accept_language_is_not_available() {
    let plugin = default_plugin();
    let body = run_after_hook_on_error(
        &plugin,
        headers_from(&[("Accept-Language", "es")]),
        None,
        invalid_email_or_password_error(),
    )
    .await;

    assert_eq!(body["code"], "INVALID_EMAIL_OR_PASSWORD");
    assert_eq!(body["message"], "Invalid email or password");
}

#[tokio::test]
async fn handles_quality_values_in_accept_language() {
    let plugin = default_plugin();
    let body = run_after_hook_on_error(
        &plugin,
        headers_from(&[("Accept-Language", "es;q=0.9, fr;q=0.8, en;q=0.7")]),
        None,
        invalid_email_or_password_error(),
    )
    .await;

    // Should fall through to French since Spanish is not available
    assert_eq!(body["message"], "Email ou mot de passe invalide");
}

#[tokio::test]
async fn extracts_base_locale_from_full_locale_code() {
    let plugin = default_plugin();
    let body = run_after_hook_on_error(
        &plugin,
        headers_from(&[("Accept-Language", "fr-CA")]),
        None,
        invalid_email_or_password_error(),
    )
    .await;

    assert_eq!(body["message"], "Email ou mot de passe invalide");
}

// --- locale detection from cookie ---

#[tokio::test]
async fn uses_locale_from_cookie() {
    let plugin = i18n(
        I18nOptions::new(sample_translations())
            .with_default_locale("en")
            .with_detection(vec![
                LocaleDetectionStrategy::Cookie,
                LocaleDetectionStrategy::Header,
            ])
            .with_cookie_name("lang"),
    )
    .unwrap();

    let body = run_after_hook_on_error(
        &plugin,
        headers_from(&[
            ("Cookie", "lang=fr"),
            ("Accept-Language", "de"), // Should be ignored since cookie comes first
        ]),
        None,
        invalid_email_or_password_error(),
    )
    .await;

    assert_eq!(body["message"], "Email ou mot de passe invalide");
}

// --- fallback behavior ---

#[tokio::test]
async fn keeps_original_message_when_translation_is_missing() {
    let plugin = default_plugin();

    // German has INVALID_EMAIL_OR_PASSWORD
    let body = run_after_hook_on_error(
        &plugin,
        headers_from(&[("Accept-Language", "de")]),
        None,
        invalid_email_or_password_error(),
    )
    .await;
    assert_eq!(body["message"], "Ungültige E-Mail oder Passwort");

    // German does NOT have INVALID_PASSWORD -> original message preserved
    let missing_body = run_after_hook_on_error(
        &plugin,
        headers_from(&[("Accept-Language", "de")]),
        None,
        ApiError::from(StatusCode::BAD_REQUEST, BASE_ERROR_CODES.INVALID_PASSWORD),
    )
    .await;
    assert_eq!(missing_body["code"], "INVALID_PASSWORD");
    assert_eq!(missing_body["message"], "Invalid password");
    assert!(missing_body.get("originalMessage").is_none());
}

#[tokio::test]
async fn uses_default_locale_when_no_header_or_cookie() {
    let plugin = default_plugin();
    let body = run_after_hook_on_error(
        &plugin,
        HeaderMap::new(),
        None,
        invalid_email_or_password_error(),
    )
    .await;

    assert_eq!(body["message"], "Invalid email or password");
}

// --- custom locale detection callback ---

#[tokio::test]
async fn uses_get_locale_callback_when_callback_strategy_is_enabled() {
    let plugin = i18n(
        I18nOptions::new(sample_translations())
            .with_default_locale("en")
            .with_detection(vec![LocaleDetectionStrategy::Callback])
            .with_get_locale(LocaleCallback::from_sync(|ctx| {
                ctx.headers
                    .get("x-custom-locale")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
            })),
    )
    .unwrap();

    let body = run_after_hook_on_error(
        &plugin,
        headers_from(&[("X-Custom-Locale", "fr")]),
        None,
        invalid_email_or_password_error(),
    )
    .await;

    assert_eq!(body["message"], "Email ou mot de passe invalide");
}

/// Ported from issue #7805 test: callback runs even when `request` is `None`.
#[tokio::test]
async fn calls_get_locale_callback_even_when_request_is_undefined() {
    let plugin = i18n(
        I18nOptions::new(sample_translations())
            .with_default_locale("en")
            .with_detection(vec![LocaleDetectionStrategy::Callback])
            .with_get_locale(LocaleCallback::from_sync(|ctx| {
                assert!(ctx.request.is_none());
                Some("fr".to_owned())
            })),
    )
    .unwrap();

    let body = run_after_hook_on_error(
        &plugin,
        HeaderMap::new(),
        None,
        invalid_email_or_password_error(),
    )
    .await;

    assert_eq!(body["code"], "INVALID_EMAIL_OR_PASSWORD");
    assert_eq!(body["message"], "Email ou mot de passe invalide");
}

// --- non-error responses ---

#[tokio::test]
async fn does_not_modify_successful_responses() {
    let plugin = i18n(
        I18nOptions::new(sample_translations())
            .with_default_locale("en")
            .with_detection(vec![LocaleDetectionStrategy::Header]),
    )
    .unwrap();

    let hooks = plugin.hooks();
    let hook = &hooks.after[0];
    let endpoint = make_endpoint_context(headers_from(&[("Accept-Language", "fr")]), None);
    let ok_payload = json!({
        "session": { "id": "sess-1" },
        "user": { "id": "user-1", "email": "test@example.com" }
    });
    let hook_ctx = HookEndpointContext {
        endpoint,
        returned: Some(Ok(EndpointResponse::Json(ok_payload))),
        response_headers: None,
    };

    let outcome = (hook.handler)(hook_ctx).await.unwrap();
    assert!(matches!(outcome, MiddlewareOutcome::Continue));
}

// --- defaultLocale validation ---

#[tokio::test]
async fn uses_default_en_when_default_locale_not_provided_and_en_not_in_translations() {
    let translations_without_en = IndexMap::from([
        (
            "fr".to_owned(),
            dictionary_from_pairs(&[
                ("USER_NOT_FOUND", "Utilisateur non trouvé"),
                (
                    "INVALID_EMAIL_OR_PASSWORD",
                    "Email ou mot de passe invalide",
                ),
            ]),
        ),
        (
            "de".to_owned(),
            dictionary_from_pairs(&[
                ("USER_NOT_FOUND", "Benutzer nicht gefunden"),
                (
                    "INVALID_EMAIL_OR_PASSWORD",
                    "Ungültige E-Mail oder Passwort",
                ),
            ]),
        ),
    ]);

    let plugin = i18n(
        I18nOptions::new(translations_without_en)
            .with_detection(vec![LocaleDetectionStrategy::Header]),
    )
    .unwrap();

    assert_eq!(plugin.config().default_locale, "en");

    // Should keep the original built-in English message because the
    // default locale resolves to "en" and no translations.en is provided.
    let body = run_after_hook_on_error(
        &plugin,
        HeaderMap::new(),
        None,
        invalid_email_or_password_error(),
    )
    .await;

    assert_eq!(body["message"], "Invalid email or password");
    assert!(body.get("originalMessage").is_none());
}

#[tokio::test]
async fn uses_specified_default_locale_when_it_exists_in_translations() {
    let plugin = i18n(
        I18nOptions::new(IndexMap::from([
            (
                "fr".to_owned(),
                dictionary_from_pairs(&[(
                    "INVALID_EMAIL_OR_PASSWORD",
                    "Email ou mot de passe invalide",
                )]),
            ),
            (
                "de".to_owned(),
                dictionary_from_pairs(&[(
                    "INVALID_EMAIL_OR_PASSWORD",
                    "Ungültige E-Mail oder Passwort",
                )]),
            ),
        ]))
        .with_default_locale("de")
        .with_detection(vec![LocaleDetectionStrategy::Header]),
    )
    .unwrap();

    let body = run_after_hook_on_error(
        &plugin,
        HeaderMap::new(),
        None,
        invalid_email_or_password_error(),
    )
    .await;

    assert_eq!(body["message"], "Ungültige E-Mail oder Passwort");
}

#[tokio::test]
async fn uses_en_as_default_when_available_but_not_specified() {
    let plugin = i18n(
        I18nOptions::new(IndexMap::from([
            (
                "de".to_owned(),
                dictionary_from_pairs(&[(
                    "INVALID_EMAIL_OR_PASSWORD",
                    "Ungültige E-Mail oder Passwort",
                )]),
            ),
            (
                "en".to_owned(),
                dictionary_from_pairs(&[(
                    "INVALID_EMAIL_OR_PASSWORD",
                    "Invalid email or password",
                )]),
            ),
            (
                "fr".to_owned(),
                dictionary_from_pairs(&[(
                    "INVALID_EMAIL_OR_PASSWORD",
                    "Email ou mot de passe invalide",
                )]),
            ),
        ]))
        .with_detection(vec![LocaleDetectionStrategy::Header]),
    )
    .unwrap();

    let body = run_after_hook_on_error(
        &plugin,
        HeaderMap::new(),
        None,
        invalid_email_or_password_error(),
    )
    .await;

    assert_eq!(body["message"], "Invalid email or password");
}

#[test]
fn returns_error_when_translations_object_is_empty() {
    let err = i18n(I18nOptions::default()).unwrap_err();
    assert_eq!(err, I18nError::EmptyTranslations);
    assert!(
        err.to_string()
            .contains("i18n plugin: translations object is empty")
    );
}

// --- built-in locales ---

#[test]
fn exports_all_expected_built_in_locales() {
    let expected_locales = [
        "ar", "bn", "ca", "de", "en", "es", "fa", "fr", "hi", "id", "it", "ja", "ko", "nl", "pl",
        "pt", "ru", "sv", "th", "tr", "uk", "vi", "zh",
    ];

    assert_eq!(locales::LOCALE_CODES, expected_locales);

    let all = locales::all_locales();
    assert_eq!(all.len(), expected_locales.len());
    for code in expected_locales {
        assert!(all.contains_key(code), "missing locale {code}");
        assert!(
            locales::get_locale(code).is_some(),
            "get_locale failed for {code}"
        );
    }
}

#[tokio::test]
async fn translates_errors_using_built_in_locales() {
    let plugin = i18n(
        I18nOptions::new(locales::all_locales())
            .with_default_locale("en")
            .with_detection(vec![LocaleDetectionStrategy::Header]),
    )
    .unwrap();

    let body = run_after_hook_on_error(
        &plugin,
        headers_from(&[("Accept-Language", "fr")]),
        None,
        invalid_email_or_password_error(),
    )
    .await;

    assert_eq!(body["code"], "INVALID_EMAIL_OR_PASSWORD");
    assert_eq!(body["message"], locales::fr()["INVALID_EMAIL_OR_PASSWORD"]);
}

#[test]
fn contains_common_error_codes_in_every_built_in_locale() {
    let required_keys = [
        "USER_NOT_FOUND",
        "INVALID_PASSWORD",
        "INVALID_EMAIL",
        "INVALID_EMAIL_OR_PASSWORD",
        "EMAIL_NOT_VERIFIED",
        "PASSWORD_TOO_SHORT",
        "PASSWORD_TOO_LONG",
        "USER_ALREADY_EXISTS",
        "SESSION_EXPIRED",
        "ACCOUNT_NOT_FOUND",
    ];

    let all = locales::all_locales();
    let en = locales::en();

    for (locale, dict) in &all {
        assert_eq!(
            dict.len(),
            en.len(),
            "Locale \"{locale}\" has different key count than en"
        );
        for key in required_keys {
            let value = dict
                .get(key)
                .unwrap_or_else(|| panic!("Locale \"{locale}\" is missing key \"{key}\""));
            assert!(
                !value.is_empty(),
                "Locale \"{locale}\" key \"{key}\" must not be empty"
            );
        }
    }
}

// =========================================================================
// Additional RFC 9110, Session, Strict Mode, Fallback & Plugin Metadata Tests
// =========================================================================

#[test]
fn accept_language_rfc9110_quality_sorting_and_normalization() {
    let entries = parse_accept_language_entries(
        "en-US;q=0.7, fr-CA;Q=0.9, de;q=0, zh_Hans_CN;q=0.9, *;q=0.1, invalid;q=2.0, es",
    );

    assert_eq!(entries.len(), 4);
    assert_eq!(entries[0].locale, "es");
    assert_eq!(entries[0].quality, 1.0);
    // Tie at 0.9 preserves client order
    assert_eq!(entries[1].locale, "fr-ca");
    assert_eq!(entries[2].locale, "zh-hans-cn");
    assert_eq!(entries[3].locale, "en-us");

    let candidates = parse_accept_language("zh-Hans-CN;q=0.9, EN-us;q=0.8");
    assert_eq!(
        candidates,
        vec!["zh-hans-cn", "zh-hans", "zh", "en-us", "en"]
    );
}

#[tokio::test]
async fn detects_locale_from_session_user_field() {
    let plugin = i18n(
        I18nOptions::new(sample_translations())
            .with_default_locale("en")
            .with_detection(vec![
                LocaleDetectionStrategy::Session,
                LocaleDetectionStrategy::Header,
            ])
            .with_user_locale_field("preferredLocale"),
    )
    .unwrap();

    let session = SessionWithUser {
        session: serde_json::from_value(json!({
            "id": "s1",
            "userId": "u1",
            "token": "tok",
            "expiresAt": "2030-01-01T00:00:00.000Z"
        }))
        .unwrap(),
        user: serde_json::from_value(json!({
            "id": "u1",
            "name": "Marie",
            "email": "marie@example.com",
            "preferredLocale": "FR-ca"
        }))
        .unwrap(),
    };

    let body = run_after_hook_on_error(
        &plugin,
        headers_from(&[("Accept-Language", "de")]),
        Some(session),
        invalid_email_or_password_error(),
    )
    .await;

    assert_eq!(body["message"], "Email ou mot de passe invalide");
}

#[tokio::test]
async fn supports_custom_locale_header_and_fallback_locale() {
    let plugin = i18n(
        I18nOptions::new(sample_translations())
            .with_default_locale("en")
            .with_fallback_locale("fr")
            .with_locale_header("x-app-language")
            .with_detection(vec![LocaleDetectionStrategy::Header]),
    )
    .unwrap();

    // German is missing INVALID_PASSWORD, so fallback_locale ("fr") supplies it
    let body = run_after_hook_on_error(
        &plugin,
        headers_from(&[("X-App-Language", "de")]),
        None,
        ApiError::from(StatusCode::BAD_REQUEST, BASE_ERROR_CODES.INVALID_PASSWORD),
    )
    .await;

    assert_eq!(body["code"], "INVALID_PASSWORD");
    assert_eq!(body["message"], "Mot de passe invalide");
    assert_eq!(body["originalMessage"], "Invalid password");
}

#[tokio::test]
async fn strict_mode_validates_locales_and_disables_subtag_fallback() {
    let err = i18n(
        I18nOptions::new(sample_translations())
            .with_default_locale("es")
            .with_strict(true),
    )
    .unwrap_err();
    assert_eq!(err, I18nError::UnknownLocale("es".to_owned()));

    let err = i18n(
        I18nOptions::new(sample_translations())
            .with_default_locale("en")
            .with_fallback_locale("ja")
            .with_strict(true),
    )
    .unwrap_err();
    assert_eq!(err, I18nError::UnknownLocale("ja".to_owned()));

    let strict_plugin = i18n(
        I18nOptions::new(sample_translations())
            .with_default_locale("en")
            .with_strict(true),
    )
    .unwrap();

    // In strict mode, "fr-CA" does not fall back to "fr" -> uses default "en"
    let ctx = make_endpoint_context(headers_from(&[("Accept-Language", "fr-CA")]), None);
    assert_eq!(strict_plugin.detect_locale(&ctx).await, "en");

    // Exact case-insensitive match "FR" still matches "fr"
    let ctx_exact = make_endpoint_context(headers_from(&[("Accept-Language", "FR")]), None);
    assert_eq!(strict_plugin.detect_locale(&ctx_exact).await, "fr");
}

#[tokio::test]
async fn async_callback_and_plugin_metadata() {
    let plugin = i18n(
        I18nOptions::new(sample_translations())
            .with_default_locale("en")
            .with_detection(vec![LocaleDetectionStrategy::Callback])
            .with_get_locale(LocaleCallback::from_async(|_ctx| async {
                Some("de".to_owned())
            })),
    )
    .unwrap();

    assert_eq!(plugin.id(), "i18n");
    assert_eq!(plugin.version(), Some(better_auth_i18n::PACKAGE_VERSION));
    assert!(plugin.options().is_some());

    let client = i18n_client();
    assert_eq!(client.id, "i18n");
    assert_eq!(client.version, better_auth_i18n::PACKAGE_VERSION);

    let ctx = make_endpoint_context(HeaderMap::new(), None);
    assert_eq!(plugin.detect_locale(&ctx).await, "de");
}

// =========================================================================
// Regression Tests for Review Findings (M6, M7, M8, L1, L2)
// =========================================================================

#[tokio::test]
async fn m6_extract_cookie_handles_quotes_duplicates_and_malformed_percent_encoding() {
    // 1. Double-quoted value is unquoted (`lang="fr"` -> `"fr"`)
    assert_eq!(
        extract_cookie(&headers_from(&[("Cookie", r#"lang="fr""#)]), "lang").as_deref(),
        Some("fr")
    );

    // 2. Duplicate cookie names within the same header: last-value-wins
    assert_eq!(
        extract_cookie(&headers_from(&[("Cookie", "lang=de; lang=fr")]), "lang").as_deref(),
        Some("fr")
    );

    // 3. Duplicate cookie names across multiple Cookie headers: last-value-wins
    assert_eq!(
        extract_cookie(
            &headers_from(&[("Cookie", "lang=de"), ("Cookie", "other=1; lang=fr")]),
            "lang"
        )
        .as_deref(),
        Some("fr")
    );

    // 4. Malformed UTF-8 percent-encoding preserves raw value (`lang=%FF` -> `"%FF"`, not U+FFFD)
    assert_eq!(
        extract_cookie(&headers_from(&[("Cookie", "lang=%FF")]), "lang").as_deref(),
        Some("%FF")
    );

    // 5. Malformed incomplete/non-hex percent-encoding preserves raw value, while valid decodes
    assert_eq!(
        extract_cookie(&headers_from(&[("Cookie", "lang=%ZZ")]), "lang").as_deref(),
        Some("%ZZ")
    );
    assert_eq!(
        extract_cookie(&headers_from(&[("Cookie", "lang=%2")]), "lang").as_deref(),
        Some("%2")
    );
    assert_eq!(
        extract_cookie(&headers_from(&[("Cookie", r#"lang="fr%2DCA""#)]), "lang").as_deref(),
        Some("fr-CA")
    );

    // End-to-end cookie locale detection with quoted + duplicate cookies
    let plugin = i18n(
        I18nOptions::new(sample_translations())
            .with_default_locale("en")
            .with_detection(vec![LocaleDetectionStrategy::Cookie])
            .with_cookie_name("lang"),
    )
    .unwrap();
    let ctx = make_endpoint_context(headers_from(&[("Cookie", r#"lang=de; lang="fr""#)]), None);
    assert_eq!(plugin.detect_locale(&ctx).await, "fr");
}

#[test]
fn m7_bounds_locale_tag_length_subtags_and_uses_lazy_prefixes_and_precomputed_map() {
    // Reject tags longer than MAX_LOCALE_TAG_LEN (64 bytes)
    let too_long = format!("fr-{}", "a".repeat(MAX_LOCALE_TAG_LEN));
    assert!(try_normalize_locale(&too_long).is_none());
    assert!(locale_candidates(&too_long, false).is_empty());

    // Accept tag at exact boundary (<= 64 bytes, <= 8 subtags)
    let at_len_limit = format!("fr-{}", "a".repeat(MAX_LOCALE_TAG_LEN - 3));
    assert_eq!(at_len_limit.len(), MAX_LOCALE_TAG_LEN);
    assert!(try_normalize_locale(&at_len_limit).is_some());

    // Reject tags with more than MAX_LOCALE_SUBTAGS (8) subtags
    let too_many_subtags = (0..=MAX_LOCALE_SUBTAGS)
        .map(|i| format!("s{i}"))
        .collect::<Vec<_>>()
        .join("-");
    assert!(try_normalize_locale(&too_many_subtags).is_none());
    assert!(locale_candidates(&too_many_subtags, false).is_empty());

    // Accept tag with exactly MAX_LOCALE_SUBTAGS subtags
    let exact_subtags = (0..MAX_LOCALE_SUBTAGS)
        .map(|i| format!("s{i}"))
        .collect::<Vec<_>>()
        .join("-");
    let normalized = try_normalize_locale(&exact_subtags).unwrap();
    let prefixes: Vec<&str> = locale_prefixes(&normalized, false).collect();
    assert_eq!(prefixes.len(), MAX_LOCALE_SUBTAGS);
    assert_eq!(prefixes[0], exact_subtags);
    assert_eq!(prefixes[MAX_LOCALE_SUBTAGS - 1], "s0");

    // Precomputed normalized lookup preserves original casing from translations
    let plugin = i18n(I18nOptions::new(IndexMap::from([
        (
            "en_US".to_owned(),
            dictionary_from_pairs(&[("USER_NOT_FOUND", "User not found")]),
        ),
        (
            "zh_Hans".to_owned(),
            dictionary_from_pairs(&[("USER_NOT_FOUND", "找不到用户")]),
        ),
    ])))
    .unwrap();
    assert_eq!(plugin.config().match_locale("zh-hans-CN"), Some("zh_Hans"));
    assert_eq!(plugin.config().match_locale(&too_long), None);
    assert_eq!(plugin.config().match_locale(&too_many_subtags), None);
}

#[tokio::test]
async fn m8_joins_multiple_accept_language_headers_and_enforces_strict_rfc9110_qvalues() {
    // Strict RFC 9110 §12.4.2 quality value grammar:
    // accept 0, 1, 0.xxx (1-3 digits), 1.0..1.000; reject scientific notation,
    // >3 decimals, bare `;q`, empty `q=`, trailing dot, negative, >1, duplicate q.
    let entries = parse_accept_language_entries(
        "fr;q=1e-1, de;q=0.1234, es;q, it;q=, pt;q=-0.5, nl;q=1.5, ru;q=1.0000, \
         pl;q=0., sv;q=1., tr;q=0.5;q=0.9, ja;q=0.125, ko;q=1.000, en;q=0.000",
    );
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].locale, "ko");
    assert_eq!(entries[0].quality, 1.0);
    assert_eq!(entries[1].locale, "ja");
    assert!((entries[1].quality - 0.125).abs() < f32::EPSILON);

    // Join ALL Accept-Language header fields via get_all before parsing/sorting
    let plugin = default_plugin();
    let multi_header = headers_from(&[
        ("Accept-Language", "de;q=0.5"),
        ("Accept-Language", "fr;q=0.9"),
    ]);
    let body = run_after_hook_on_error(
        &plugin,
        multi_header,
        None,
        invalid_email_or_password_error(),
    )
    .await;
    assert_eq!(body["message"], "Email ou mot de passe invalide");

    // Second header supplies the only supported locale when first has only unsupported
    let fallback_second = headers_from(&[
        ("Accept-Language", "es;q=1.0"),
        ("Accept-Language", "de;q=0.8"),
    ]);
    let ctx = make_endpoint_context(fallback_second, None);
    assert_eq!(plugin.detect_locale(&ctx).await, "de");
}

#[tokio::test]
async fn l1_ignores_empty_translation_strings_for_fallback_lookup() {
    let translations = IndexMap::from([
        (
            "fr".to_owned(),
            dictionary_from_pairs(&[
                ("USER_NOT_FOUND", ""),
                ("INVALID_PASSWORD", "Mot de passe invalide"),
            ]),
        ),
        (
            "en".to_owned(),
            dictionary_from_pairs(&[
                ("USER_NOT_FOUND", "User not found"),
                ("INVALID_PASSWORD", ""),
            ]),
        ),
    ]);

    let plugin = i18n(
        I18nOptions::new(translations)
            .with_default_locale("en")
            .with_fallback_locale("en")
            .with_detection(vec![LocaleDetectionStrategy::Header]),
    )
    .unwrap();

    // Empty string in "fr" falls back to non-empty translation in fallback_locale ("en")
    assert_eq!(
        plugin.translate_error("fr", "USER_NOT_FOUND"),
        Some("User not found")
    );
    // Empty string in "en" with no non-empty fallback returns None (preserves original)
    assert_eq!(plugin.translate_error("en", "INVALID_PASSWORD"), None);

    let body = run_after_hook_on_error(
        &plugin,
        headers_from(&[("Accept-Language", "fr")]),
        None,
        ApiError::from(StatusCode::NOT_FOUND, BASE_ERROR_CODES.USER_NOT_FOUND),
    )
    .await;
    assert_eq!(body["message"], "User not found");
}

#[tokio::test]
async fn l2_preserves_explicitly_empty_detection_strategy_list() {
    // Default (`detection: None`) uses [Header]
    let default_opts = I18nOptions::new(sample_translations()).with_default_locale("en");
    assert_eq!(default_opts.detection, None);
    let default_plg = i18n(default_opts).unwrap();
    assert_eq!(
        default_plg.config().detection,
        vec![LocaleDetectionStrategy::Header]
    );
    let ctx_fr = make_endpoint_context(
        headers_from(&[("Accept-Language", "fr"), ("Cookie", "locale=de")]),
        None,
    );
    assert_eq!(default_plg.detect_locale(&ctx_fr).await, "fr");

    // Explicitly empty `detection: Some(vec![])` skips detection and uses default_locale
    let disabled_detection = i18n(
        I18nOptions::new(sample_translations())
            .with_default_locale("de")
            .with_detection(vec![]),
    )
    .unwrap();
    assert!(disabled_detection.config().detection.is_empty());
    assert_eq!(disabled_detection.detect_locale(&ctx_fr).await, "de");
}
