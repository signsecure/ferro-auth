//! Shared utilities for Better Auth (URL, host, IP, email, string, fetch-metadata,
//! redirect URIs, IDs, JSON, state, dates, time parsing, deprecation, request helpers,
//! async concurrency, and wildcards).

pub mod async_util;
pub mod date;
pub mod deprecate;
pub mod email;
pub mod error;
pub mod fetch_metadata;
pub mod host;
pub mod id;
pub mod ip;
pub mod json;
pub mod redirect_uri;
pub mod request;
pub mod state;
pub mod string;
pub mod time;
pub mod url;
pub mod wildcard;

pub use async_util::{
    AbortController, AbortSignal, MapConcurrentError, MapConcurrentOptions, map_concurrent,
};
pub use date::{DateUnit, get_date};
pub use deprecate::{deprecate, deprecate_with_logger};
pub use email::{
    PLACEHOLDER_EMAIL_DOMAIN, PlaceholderEmailOptions, create_placeholder_email, is_valid_email,
    normalize_email,
};
pub use error::UtilsError;
pub use fetch_metadata::{
    is_browser_fetch_request, is_cross_site_navigation, is_cross_site_request, sec_fetch_dest,
    sec_fetch_mode, sec_fetch_site,
};
pub use host::{
    HostClassification, HostKind, HostLiteral, classify_host, is_loopback_host, is_loopback_ip,
    is_public_routable_host,
};
pub use id::{generate_id, generate_random_string};
pub use ip::{
    GetIpHeaderOptions, IpAddressOptions, NormalizeIpOptions, PeerAddr, create_rate_limit_key,
    find_invalid_trusted_proxies, get_ip, get_ip_from_header, is_ipv4, is_ipv6, is_valid_ip,
    normalize_ip, resolve_request_ip,
};
pub use json::{
    is_iso8601_utc_date, parse_iso8601_utc_date, safe_json_parse, safe_json_parse_value,
};
pub use redirect_uri::{
    INSECURE_REDIRECT_URI_MESSAGE, is_native_private_use_redirect_uri,
    is_reverse_domain_private_use_redirect_uri, validate_redirect_uri_syntax, validate_safe_url,
};
pub use request::{
    CloneableRequest, ParsedRequestHeaders, get_joined_header, parse_request_headers, parse_uri,
    safe_clone_http_request, safe_clone_request,
};
pub use state::get_auth_state_verification_identifier;
pub use string::{
    capitalize_first_letter, constant_time_eq, to_camel_case, to_kebab_case, to_pascal_case,
    to_snake_case,
};
pub use time::{ms, sec};
pub use url::{
    BaseUrlConfig, BaseUrlProtocol, DANGEROUS_URL_SCHEMES, DynamicBaseUrlConfig,
    DynamicTrustedOriginsFn, OriginMatchSettings, ProxyHeaderType, TrustedOriginsConfig,
    UrlRequestSource, append_query_params, get_base_url, get_host, get_host_from_source,
    get_origin, get_protocol, get_protocol_from_source, get_trusted_origins,
    get_trusted_origins_with_config, is_dynamic_base_url_config, is_safe_relative_url,
    is_safe_url_scheme, is_trusted_origin, matches_host_pattern, matches_origin_pattern,
    merge_trusted_origins, normalize_pathname, resolve_base_url, resolve_dynamic_base_url,
    trim_trailing_slashes, validate_proxy_header,
};
pub use wildcard::{
    WildcardMatcher, WildcardOptions, WildcardSeparator, wildcard_match, wildcard_match_any,
    wildcard_match_with_options,
};
