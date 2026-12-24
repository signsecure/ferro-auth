//! Types and options for the Better Auth i18n plugin.
//!
//! Ported from `packages/i18n/src/types.ts`.

use std::fmt;
use std::future::Future;
use std::sync::Arc;

use better_auth_core::context::AuthEndpointContext;
use futures::future::BoxFuture;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Translation dictionary mapping error codes to translated messages.
pub type TranslationDictionary = IndexMap<String, String>;

/// Builds a [`TranslationDictionary`] from static key-value pairs.
pub fn dictionary_from_pairs(pairs: &[(&str, &str)]) -> TranslationDictionary {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

/// Locale detection strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LocaleDetectionStrategy {
    /// Detect locale from the HTTP language header (default `Accept-Language`).
    Header,
    /// Detect locale from a request cookie (default `locale`).
    Cookie,
    /// Detect locale from the authenticated session user's locale field.
    Session,
    /// Detect locale using a custom callback function.
    Callback,
}

/// Custom locale detection callback.
///
/// Supports both synchronous and asynchronous closures receiving the current
/// [`AuthEndpointContext`].
#[derive(Clone)]
pub struct LocaleCallback(
    Arc<dyn Fn(Arc<AuthEndpointContext>) -> BoxFuture<'static, Option<String>> + Send + Sync>,
);

impl LocaleCallback {
    /// Wraps a synchronous locale resolver.
    pub fn from_sync<F>(f: F) -> Self
    where
        F: Fn(&AuthEndpointContext) -> Option<String> + Send + Sync + 'static,
    {
        Self(Arc::new(move |ctx| {
            let result = f(&ctx);
            Box::pin(async move { result })
        }))
    }

    /// Wraps an asynchronous locale resolver.
    pub fn from_async<F, Fut>(f: F) -> Self
    where
        F: Fn(Arc<AuthEndpointContext>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Option<String>> + Send + 'static,
    {
        Self(Arc::new(move |ctx| Box::pin(f(ctx))))
    }

    /// Invokes the callback.
    pub async fn call(&self, ctx: Arc<AuthEndpointContext>) -> Option<String> {
        (self.0)(ctx).await
    }
}

impl fmt::Debug for LocaleCallback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<function>")
    }
}

/// Errors raised when configuring or using the i18n plugin.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum I18nError {
    /// No locale translation dictionaries were provided.
    #[error("i18n plugin: translations object is empty. At least one locale must be provided.")]
    EmptyTranslations,
    /// Strict mode rejected a locale that is not present in `translations`.
    #[error("i18n plugin: locale \"{0}\" is not present in translations.")]
    UnknownLocale(String),
}

/// Options for the i18n plugin.
#[derive(Debug, Clone)]
pub struct I18nOptions {
    /// Translation dictionaries keyed by locale code (e.g. `"en"`, `"fr"`).
    pub translations: IndexMap<String, TranslationDictionary>,
    /// Default locale when detection fails.
    ///
    /// Matches upstream behavior: when unset or not present in `translations`
    /// (in non-strict mode), defaults to `"en"`.
    pub default_locale: Option<String>,
    /// Optional fallback locale consulted when the detected locale does not
    /// have a translation for a specific error code.
    pub fallback_locale: Option<String>,
    /// Locale detection strategies in priority order.
    ///
    /// When `None`, defaults to `[LocaleDetectionStrategy::Header]`.
    /// When `Some(vec![])`, skips detection and always uses `default_locale`.
    pub detection: Option<Vec<LocaleDetectionStrategy>>,
    /// Cookie name for locale detection when [`LocaleDetectionStrategy::Cookie`]
    /// is enabled.
    ///
    /// Defaults to `"locale"`.
    pub cookie_name: String,
    /// Request header name used when [`LocaleDetectionStrategy::Header`] is
    /// enabled.
    ///
    /// Defaults to `"accept-language"`.
    pub locale_header: String,
    /// User field name for stored locale preference when
    /// [`LocaleDetectionStrategy::Session`] is enabled.
    ///
    /// Defaults to `"locale"`.
    pub user_locale_field: String,
    /// Custom locale detection callback used when
    /// [`LocaleDetectionStrategy::Callback`] is enabled.
    pub get_locale: Option<LocaleCallback>,
    /// Strict mode:
    /// - Validates that `default_locale` and `fallback_locale` (when provided)
    ///   exist in `translations`.
    /// - Disables subtag fallback (e.g. `fr-CA` will not match `fr`), requiring
    ///   exact case-insensitive locale matches.
    pub strict: bool,
}

impl Default for I18nOptions {
    fn default() -> Self {
        Self {
            translations: IndexMap::new(),
            default_locale: None,
            fallback_locale: None,
            detection: None,
            cookie_name: "locale".to_owned(),
            locale_header: "accept-language".to_owned(),
            user_locale_field: "locale".to_owned(),
            get_locale: None,
            strict: false,
        }
    }
}

impl I18nOptions {
    /// Creates options with the given translation dictionaries and sensible defaults.
    pub fn new(translations: IndexMap<String, TranslationDictionary>) -> Self {
        Self {
            translations,
            ..Default::default()
        }
    }

    /// Sets the default locale.
    #[must_use]
    pub fn with_default_locale(mut self, locale: impl Into<String>) -> Self {
        self.default_locale = Some(locale.into());
        self
    }

    /// Sets the fallback locale for missing error-code translations.
    #[must_use]
    pub fn with_fallback_locale(mut self, locale: impl Into<String>) -> Self {
        self.fallback_locale = Some(locale.into());
        self
    }

    /// Sets the locale detection strategy order.
    #[must_use]
    pub fn with_detection(mut self, detection: Vec<LocaleDetectionStrategy>) -> Self {
        self.detection = Some(detection);
        self
    }

    /// Sets the cookie name used by [`LocaleDetectionStrategy::Cookie`].
    #[must_use]
    pub fn with_cookie_name(mut self, name: impl Into<String>) -> Self {
        self.cookie_name = name.into();
        self
    }

    /// Sets the HTTP header name used by [`LocaleDetectionStrategy::Header`].
    #[must_use]
    pub fn with_locale_header(mut self, header: impl Into<String>) -> Self {
        self.locale_header = header.into();
        self
    }

    /// Sets the user field name used by [`LocaleDetectionStrategy::Session`].
    #[must_use]
    pub fn with_user_locale_field(mut self, field: impl Into<String>) -> Self {
        self.user_locale_field = field.into();
        self
    }

    /// Sets the custom callback used by [`LocaleDetectionStrategy::Callback`].
    #[must_use]
    pub fn with_get_locale(mut self, callback: LocaleCallback) -> Self {
        self.get_locale = Some(callback);
        self
    }

    /// Enables or disables strict mode.
    #[must_use]
    pub fn with_strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }
}
