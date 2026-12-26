//! Built-in default translations for the i18n plugin.
//!
//! Ported from `packages/i18n/src/locales/index.ts`.
//!
//! Each locale exports a [`TranslationDictionary`] covering the core Better
//! Auth error codes.

pub mod ar;
pub mod bn;
pub mod ca;
pub mod de;
pub mod en;
pub mod es;
pub mod fa;
pub mod fr;
pub mod hi;
pub mod id;
pub mod it;
pub mod ja;
pub mod ko;
pub mod nl;
pub mod pl;
pub mod pt;
pub mod ru;
pub mod sv;
pub mod th;
pub mod tr;
pub mod uk;
pub mod vi;
pub mod zh;

use indexmap::IndexMap;

use crate::accept_language::normalize_locale;
use crate::types::TranslationDictionary;

pub use ar::ar;
pub use bn::bn;
pub use ca::ca;
pub use de::de;
pub use en::en;
pub use es::es;
pub use fa::fa;
pub use fr::fr;
pub use hi::hi;
pub use id::id;
pub use it::it;
pub use ja::ja;
pub use ko::ko;
pub use nl::nl;
pub use pl::pl;
pub use pt::pt;
pub use ru::ru;
pub use sv::sv;
pub use th::th;
pub use tr::tr;
pub use uk::uk;
pub use vi::vi;
pub use zh::zh;

/// All built-in locale codes in alphabetical order.
pub const LOCALE_CODES: &[&str] = &[
    "ar", "bn", "ca", "de", "en", "es", "fa", "fr", "hi", "id", "it", "ja", "ko", "nl", "pl", "pt",
    "ru", "sv", "th", "tr", "uk", "vi", "zh",
];

/// Returns all 23 built-in locale translation dictionaries keyed by locale code.
pub fn all_locales() -> IndexMap<String, TranslationDictionary> {
    IndexMap::from([
        ("ar".to_owned(), ar()),
        ("bn".to_owned(), bn()),
        ("ca".to_owned(), ca()),
        ("de".to_owned(), de()),
        ("en".to_owned(), en()),
        ("es".to_owned(), es()),
        ("fa".to_owned(), fa()),
        ("fr".to_owned(), fr()),
        ("hi".to_owned(), hi()),
        ("id".to_owned(), id()),
        ("it".to_owned(), it()),
        ("ja".to_owned(), ja()),
        ("ko".to_owned(), ko()),
        ("nl".to_owned(), nl()),
        ("pl".to_owned(), pl()),
        ("pt".to_owned(), pt()),
        ("ru".to_owned(), ru()),
        ("sv".to_owned(), sv()),
        ("th".to_owned(), th()),
        ("tr".to_owned(), tr()),
        ("uk".to_owned(), uk()),
        ("vi".to_owned(), vi()),
        ("zh".to_owned(), zh()),
    ])
}

/// Returns the built-in translation dictionary for `code`, if available.
///
/// Lookup is case-insensitive.
pub fn get_locale(code: &str) -> Option<TranslationDictionary> {
    match normalize_locale(code).as_str() {
        "ar" => Some(ar()),
        "bn" => Some(bn()),
        "ca" => Some(ca()),
        "de" => Some(de()),
        "en" => Some(en()),
        "es" => Some(es()),
        "fa" => Some(fa()),
        "fr" => Some(fr()),
        "hi" => Some(hi()),
        "id" => Some(id()),
        "it" => Some(it()),
        "ja" => Some(ja()),
        "ko" => Some(ko()),
        "nl" => Some(nl()),
        "pl" => Some(pl()),
        "pt" => Some(pt()),
        "ru" => Some(ru()),
        "sv" => Some(sv()),
        "th" => Some(th()),
        "tr" => Some(tr()),
        "uk" => Some(uk()),
        "vi" => Some(vi()),
        "zh" => Some(zh()),
        _ => None,
    }
}
