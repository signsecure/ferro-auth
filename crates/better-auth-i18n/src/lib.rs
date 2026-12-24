//! Internationalization (i18n) plugin and 23 built-in locale translation packs
//! for Better Auth.
//!
//! Ported from `packages/i18n/src/index.ts`.

pub mod accept_language;
pub mod client;
pub mod locales;
pub mod types;
pub mod version;

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::{ApiError, Error};
use better_auth_core::types::{
    AuthMiddleware, Callback, HookEndpointContext, MiddlewareOutcome, Plugin, PluginHook,
    PluginHooks,
};
use http::HeaderMap;
use indexmap::IndexMap;
use percent_encoding::percent_decode_str;
use serde_json::{Value, json};

pub use accept_language::{
    AcceptLanguageEntry, MAX_LOCALE_SUBTAGS, MAX_LOCALE_TAG_LEN, locale_candidates,
    locale_prefixes, match_available_locale, normalize_locale, parse_accept_language,
    parse_accept_language_entries, try_normalize_locale,
};
pub use client::{I18nClientPlugin, i18n_client};
pub use types::{
    I18nError, I18nOptions, LocaleCallback, LocaleDetectionStrategy, TranslationDictionary,
    dictionary_from_pairs,
};
pub use version::PACKAGE_VERSION;

/// Resolved, validated configuration backing [`I18nPlugin`].
#[derive(Debug, Clone)]
pub struct ResolvedI18nConfig {
    /// Translation dictionaries keyed by locale code.
    pub translations: IndexMap<String, TranslationDictionary>,
    /// Resolved default locale.
    pub default_locale: String,
    /// Optional fallback locale for missing translations in the detected locale.
    pub fallback_locale: Option<String>,
    /// Locale detection strategies in priority order.
    pub detection: Vec<LocaleDetectionStrategy>,
    /// Cookie name for [`LocaleDetectionStrategy::Cookie`].
    pub cookie_name: String,
    /// Header name for [`LocaleDetectionStrategy::Header`].
    pub locale_header: String,
    /// User field name for [`LocaleDetectionStrategy::Session`].
    pub user_locale_field: String,
    /// Custom callback for [`LocaleDetectionStrategy::Callback`].
    pub get_locale: Option<LocaleCallback>,
    /// Whether strict locale validation and exact matching are enabled.
    pub strict: bool,
    /// Precomputed lookup table mapping normalized locale keys to original
    /// keys in `translations`.
    normalized_locales: HashMap<String, String>,
}

impl ResolvedI18nConfig {
    /// Validates and resolves [`I18nOptions`].
    ///
    /// # Errors
    ///
    /// Returns [`I18nError::EmptyTranslations`] if `translations` is empty, or
    /// [`I18nError::UnknownLocale`] in strict mode when `default_locale` or
    /// `fallback_locale` does not exist in `translations`.
    pub fn from_options(options: I18nOptions) -> Result<Self, I18nError> {
        if options.translations.is_empty() {
            return Err(I18nError::EmptyTranslations);
        }

        let mut normalized_locales = HashMap::with_capacity(options.translations.len());
        for key in options.translations.keys() {
            normalized_locales
                .entry(normalize_locale(key))
                .or_insert_with(|| key.clone());
        }

        let match_in_map = |requested: &str| -> Option<&str> {
            let normalized = try_normalize_locale(requested)?;
            for candidate in locale_prefixes(&normalized, options.strict) {
                if let Some(original) = normalized_locales.get(candidate) {
                    return Some(original.as_str());
                }
            }
            None
        };

        let default_locale = match &options.default_locale {
            Some(requested) => {
                if let Some(matched) = match_in_map(requested) {
                    matched.to_owned()
                } else if options.strict {
                    return Err(I18nError::UnknownLocale(requested.clone()));
                } else {
                    "en".to_owned()
                }
            }
            None => "en".to_owned(),
        };

        let fallback_locale = match &options.fallback_locale {
            Some(requested) => {
                if let Some(matched) = match_in_map(requested) {
                    Some(matched.to_owned())
                } else if options.strict {
                    return Err(I18nError::UnknownLocale(requested.clone()));
                } else {
                    Some(requested.clone())
                }
            }
            None => None,
        };

        let detection = options
            .detection
            .unwrap_or_else(|| vec![LocaleDetectionStrategy::Header]);

        let cookie_name = if options.cookie_name.is_empty() {
            "locale".to_owned()
        } else {
            options.cookie_name
        };

        let locale_header = if options.locale_header.is_empty() {
            "accept-language".to_owned()
        } else {
            options.locale_header
        };

        let user_locale_field = if options.user_locale_field.is_empty() {
            "locale".to_owned()
        } else {
            options.user_locale_field
        };

        Ok(Self {
            translations: options.translations,
            default_locale,
            fallback_locale,
            detection,
            cookie_name,
            locale_header,
            user_locale_field,
            get_locale: options.get_locale,
            strict: options.strict,
            normalized_locales,
        })
    }

    /// Matches a candidate locale tag against available translation keys using
    /// the precomputed normalized-key lookup map.
    pub fn match_locale(&self, requested: &str) -> Option<&str> {
        let normalized = try_normalize_locale(requested)?;
        for candidate in locale_prefixes(&normalized, self.strict) {
            if let Some(original) = self.normalized_locales.get(candidate) {
                return Some(original.as_str());
            }
        }
        None
    }

    /// Detects the active locale for `ctx` using the configured detection
    /// strategies in priority order, falling back to `default_locale`.
    pub async fn detect_locale(&self, ctx: &Arc<AuthEndpointContext>) -> String {
        for strategy in &self.detection {
            let detected = match strategy {
                LocaleDetectionStrategy::Header => self.detect_from_header(&ctx.headers),
                LocaleDetectionStrategy::Cookie => self.detect_from_cookie(&ctx.headers),
                LocaleDetectionStrategy::Session => self.detect_from_session(ctx),
                LocaleDetectionStrategy::Callback => self.detect_from_callback(ctx).await,
            };

            if let Some(locale) = detected {
                return locale;
            }
        }

        self.default_locale.clone()
    }

    fn detect_from_header(&self, headers: &HeaderMap) -> Option<String> {
        let mut combined = String::new();
        for value in headers.get_all(self.locale_header.as_str()) {
            let Ok(s) = value.to_str() else {
                continue;
            };
            let trimmed = s.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !combined.is_empty() {
                combined.push(',');
            }
            combined.push_str(trimmed);
        }
        if combined.is_empty() {
            return None;
        }

        for entry in parse_accept_language_entries(&combined) {
            if let Some(matched) = self.match_locale(&entry.locale) {
                return Some(matched.to_owned());
            }
        }
        None
    }

    fn detect_from_cookie(&self, headers: &HeaderMap) -> Option<String> {
        let cookie_value = extract_cookie(headers, &self.cookie_name)?;
        self.match_locale(&cookie_value).map(str::to_owned)
    }

    fn detect_from_session(&self, ctx: &AuthEndpointContext) -> Option<String> {
        let session = ctx.session()?;
        let user_locale = session
            .user
            .additional_fields
            .get(&self.user_locale_field)
            .and_then(Value::as_str)?;
        self.match_locale(user_locale).map(str::to_owned)
    }

    async fn detect_from_callback(&self, ctx: &Arc<AuthEndpointContext>) -> Option<String> {
        let callback = self.get_locale.as_ref()?;
        let callback_locale = callback.call(Arc::clone(ctx)).await?;
        self.match_locale(&callback_locale).map(str::to_owned)
    }

    /// Looks up the translated message for `error_code` in `locale`.
    ///
    /// Empty translation strings (`""`) are ignored so fallback lookup works
    /// properly. If `locale` does not contain a non-empty translation for
    /// `error_code` and `fallback_locale` is configured, `fallback_locale` is
    /// consulted next.
    pub fn translate_error(&self, locale: &str, error_code: &str) -> Option<&str> {
        if let Some(dict) = self.dictionary_for(locale)
            && let Some(message) = dict.get(error_code).filter(|m| !m.is_empty())
        {
            return Some(message.as_str());
        }

        if let Some(fallback) = &self.fallback_locale
            && let Some(dict) = self.dictionary_for(fallback)
            && let Some(message) = dict.get(error_code).filter(|m| !m.is_empty())
        {
            return Some(message.as_str());
        }

        None
    }

    fn dictionary_for(&self, locale: &str) -> Option<&TranslationDictionary> {
        if let Some(dict) = self.translations.get(locale) {
            return Some(dict);
        }
        let matched = self.match_locale(locale)?;
        self.translations.get(matched)
    }

    /// Translates an [`ApiError`] for `locale` if its body contains a string
    /// `code` that has a translation.
    ///
    /// Returns `Some(translated_error)` with `{ code, message, originalMessage }`
    /// preserving the original HTTP status and headers, or `None` if no
    /// translation applies.
    pub fn translate_api_error(&self, locale: &str, api_error: &ApiError) -> Option<ApiError> {
        let error_code = api_error.code()?;
        let translation = self.translate_error(locale, error_code)?;

        let mut translated = ApiError::from_status(
            api_error.status,
            Some(json!({
                "code": error_code,
                "message": translation,
                "originalMessage": api_error.message(),
            })),
        );
        translated.headers = api_error.headers.clone();
        translated.response_headers = api_error.response_headers.clone();
        Some(translated)
    }
}

fn try_percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return raw.to_owned();
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    match percent_decode_str(raw).decode_utf8() {
        Ok(decoded) => decoded.into_owned(),
        Err(_) => raw.to_owned(),
    }
}

/// Extracts a named cookie value from all `Cookie` request headers.
///
/// Matches upstream `parseCookies` behavior:
/// - Unquotes surrounding double quotes (`lang="fr"` -> `"fr"`).
/// - Last-value-wins on duplicate cookie names (`lang=de; lang=fr` -> `"fr"`).
/// - Preserves raw value on malformed percent-encoding (`lang=%FF` -> `"%FF"`).
pub fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for value in headers.get_all(http::header::COOKIE) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let trimmed = pair.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim() == name
            {
                let mut v = v.trim();
                if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
                    v = &v[1..v.len() - 1];
                }
                found = Some(try_percent_decode(v));
            }
        }
    }
    found
}

/// Better Auth i18n plugin.
///
/// Registers an `after` hook that intercepts [`ApiError`] responses and
/// translates their messages based on the detected locale.
#[derive(Debug, Clone)]
pub struct I18nPlugin {
    config: Arc<ResolvedI18nConfig>,
}

impl I18nPlugin {
    /// Creates a new [`I18nPlugin`] from the provided [`I18nOptions`].
    ///
    /// # Errors
    ///
    /// Returns [`I18nError`] if `translations` is empty or invalid under strict
    /// mode.
    pub fn new(options: I18nOptions) -> Result<Self, I18nError> {
        let config = ResolvedI18nConfig::from_options(options)?;
        Ok(Self {
            config: Arc::new(config),
        })
    }

    /// Returns the resolved configuration.
    pub fn config(&self) -> &ResolvedI18nConfig {
        &self.config
    }

    /// Detects the active locale for an endpoint call.
    pub async fn detect_locale(&self, ctx: &Arc<AuthEndpointContext>) -> String {
        self.config.detect_locale(ctx).await
    }

    /// Looks up a translated error message for `locale` and `error_code`.
    pub fn translate_error(&self, locale: &str, error_code: &str) -> Option<&str> {
        self.config.translate_error(locale, error_code)
    }

    /// Translates an [`ApiError`] using `locale`.
    pub fn translate_api_error(&self, locale: &str, api_error: &ApiError) -> Option<ApiError> {
        self.config.translate_api_error(locale, api_error)
    }
}

/// Creates an [`I18nPlugin`] from [`I18nOptions`].
///
/// Counterpart of `i18n(options)` in `@better-auth/i18n`.
///
/// # Errors
///
/// Returns [`I18nError::EmptyTranslations`] if `translations` is empty, or
/// [`I18nError::UnknownLocale`] in strict mode when configured locales are
/// missing.
pub fn i18n(options: I18nOptions) -> Result<I18nPlugin, I18nError> {
    I18nPlugin::new(options)
}

/// Standalone locale detection helper using [`I18nOptions`].
///
/// # Errors
///
/// Fails if `options` is invalid.
pub async fn detect_locale(
    options: &I18nOptions,
    ctx: &Arc<AuthEndpointContext>,
) -> Result<String, I18nError> {
    let config = ResolvedI18nConfig::from_options(options.clone())?;
    Ok(config.detect_locale(ctx).await)
}

/// Standalone error translation helper using [`I18nOptions`].
///
/// # Errors
///
/// Fails if `options` is invalid.
pub fn translate_error(
    options: &I18nOptions,
    locale: &str,
    error_code: &str,
) -> Result<Option<String>, I18nError> {
    let config = ResolvedI18nConfig::from_options(options.clone())?;
    Ok(config
        .translate_error(locale, error_code)
        .map(str::to_owned))
}

#[async_trait]
impl Plugin for I18nPlugin {
    fn id(&self) -> &str {
        "i18n"
    }

    fn version(&self) -> Option<&str> {
        Some(PACKAGE_VERSION)
    }

    fn hooks(&self) -> PluginHooks {
        let config = Arc::clone(&self.config);
        let matcher: Callback<dyn Fn(&HookEndpointContext) -> bool + Send + Sync> =
            Callback(Arc::new(|_| true));

        let handler: AuthMiddleware =
            AuthMiddleware::from_async(move |ctx: HookEndpointContext| {
                let config = Arc::clone(&config);
                async move {
                    let Some(Err(api_error)) = &ctx.returned else {
                        return Ok(MiddlewareOutcome::Continue);
                    };

                    if api_error.code().is_none() {
                        return Ok(MiddlewareOutcome::Continue);
                    }

                    let locale = config.detect_locale(&ctx.endpoint).await;

                    if let Some(translated) = config.translate_api_error(&locale, api_error) {
                        return Err(Error::Api(translated));
                    }

                    Ok(MiddlewareOutcome::Continue)
                }
            });

        PluginHooks {
            before: Vec::new(),
            after: vec![PluginHook { matcher, handler }],
        }
    }

    fn options(&self) -> Option<Value> {
        Some(json!({
            "defaultLocale": self.config.default_locale,
            "fallbackLocale": self.config.fallback_locale,
            "detection": self.config.detection,
            "localeCookie": self.config.cookie_name,
            "localeHeader": self.config.locale_header,
            "userLocaleField": self.config.user_locale_field,
            "strict": self.config.strict,
            "availableLocales": self.config.translations.keys().collect::<Vec<_>>(),
        }))
    }
}
