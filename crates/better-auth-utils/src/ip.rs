//! IP address validation, normalization, CIDR matching, and forwarded header extraction.
//!
//! Ported from `packages/core/src/utils/ip.ts`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use http::HeaderMap;

/// The peer socket IP address attached to an [`http::Request`]'s extensions
/// (for example from Axum's `ConnectInfo<SocketAddr>`).
///
/// When present, forwarded IP headers such as `X-Forwarded-For` are only trusted
/// if this peer address matches `trusted_proxies`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerAddr(pub IpAddr);

const LOCALHOST_IP: &str = "127.0.0.1";
const DEFAULT_IP_HEADERS: &[&str] = &["x-forwarded-for"];

/// Options for [`normalize_ip`].
#[derive(Debug, Clone, Copy, Default)]
pub struct NormalizeIpOptions {
    /// Prefix length used to collapse IPv6 addresses before keying.
    /// Any integer from 0 to 128 is accepted. Common values: 32, 48, 56, 64, 128.
    /// Values outside 0..=128 are clamped. Defaults to `64`.
    pub ipv6_subnet: Option<i32>,
}

/// Options for [`get_ip_from_header`].
#[derive(Debug, Clone, Default)]
pub struct GetIpHeaderOptions {
    /// IPv6 subnet prefix length (defaults to 64).
    pub ipv6_subnet: Option<i32>,
    /// List of trusted proxy IPs or CIDR ranges.
    pub trusted_proxies: Vec<String>,
}

/// Options for [`get_ip`].
#[derive(Debug, Clone, Default)]
pub struct IpAddressOptions {
    /// Disable IP tracking completely (always returns `None`).
    pub disable_ip_tracking: bool,
    /// Ordered list of header names to inspect. Defaults to `["x-forwarded-for"]`.
    pub ip_address_headers: Option<Vec<String>>,
    /// IPv6 subnet prefix length (defaults to 64).
    pub ipv6_subnet: Option<i32>,
    /// List of trusted proxy IPs or CIDR ranges.
    pub trusted_proxies: Vec<String>,
    /// When `true`, falls back to `"127.0.0.1"` if no IP header is found
    /// (mirrors development/test environment fallback in Better Auth).
    pub dev_or_test_fallback: bool,
}

/// Checks if a string is a valid IPv4 address (no leading zeros, strict dotted-quad).
pub fn is_ipv4(ip: &str) -> bool {
    Ipv4Addr::from_str(ip).is_ok()
}

/// Checks if a string is a valid IPv6 address (RFC 4291, no trailing whitespace/newlines).
pub fn is_ipv6(ip: &str) -> bool {
    Ipv6Addr::from_str(ip).is_ok()
}

/// Checks if an IP string is a valid IPv4 or IPv6 address.
pub fn is_valid_ip(ip: &str) -> bool {
    is_ipv4(ip) || is_ipv6(ip)
}

/// Extracts an IPv4 address from an IPv4-mapped IPv6 address (`::ffff:0:0/96`),
/// covering `::ffff:192.0.2.1`, `0:0:0:0:0:ffff:192.0.2.1`, and hex forms like `::ffff:c000:0201`.
fn extract_ipv4_from_mapped(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    v6.to_ipv4_mapped()
}

/// Normalizes an IPv6 address to expanded lowercase 8-group form, applying an optional
/// subnet prefix mask.
fn normalize_ipv6(v6: Ipv6Addr, subnet_prefix: i32) -> String {
    let segments = v6.segments();
    let prefix = subnet_prefix.clamp(0, 128) as u32;

    if prefix < 128 {
        let mut bits_remaining = prefix;
        let masked: [u16; 8] = std::array::from_fn(|i| {
            let group = segments[i];
            if bits_remaining == 0 {
                0
            } else if bits_remaining >= 16 {
                bits_remaining -= 16;
                group
            } else {
                let mask = (0xffffu32 << (16 - bits_remaining)) as u16;
                bits_remaining = 0;
                group & mask
            }
        });
        format!(
            "{:04x}:{:04x}:{:04x}:{:04x}:{:04x}:{:04x}:{:04x}:{:04x}",
            masked[0], masked[1], masked[2], masked[3], masked[4], masked[5], masked[6], masked[7]
        )
    } else {
        format!(
            "{:04x}:{:04x}:{:04x}:{:04x}:{:04x}:{:04x}:{:04x}:{:04x}",
            segments[0],
            segments[1],
            segments[2],
            segments[3],
            segments[4],
            segments[5],
            segments[6],
            segments[7]
        )
    }
}

/// Normalizes an IP address (IPv4 or IPv6) for consistent rate limiting and classification.
///
/// - IPv4 addresses are returned as canonical dotted-decimal.
/// - IPv4-mapped IPv6 addresses (`::ffff:192.0.2.1`, `::ffff:c000:0201`, etc.) are unmapped to IPv4.
/// - IPv6 addresses are expanded to full lowercase 8-group form and masked to `ipv6_subnet` (default `/64`).
pub fn normalize_ip(ip: &str, options: NormalizeIpOptions) -> String {
    if is_ipv4(ip) {
        return ip.to_ascii_lowercase();
    }

    let Ok(v6) = Ipv6Addr::from_str(ip) else {
        return ip.to_ascii_lowercase();
    };

    if let Some(v4) = extract_ipv4_from_mapped(v6) {
        return v4.to_string();
    }

    let subnet_prefix = options.ipv6_subnet.unwrap_or(64);
    normalize_ipv6(v6, subnet_prefix)
}

#[derive(Debug, Clone)]
enum IpBytes {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl IpBytes {
    fn as_slice(&self) -> &[u8] {
        match self {
            IpBytes::V4(b) => b,
            IpBytes::V6(b) => b,
        }
    }

    fn max_bits(&self) -> usize {
        self.as_slice().len() * 8
    }
}

fn ip_to_bytes(ip: &str) -> Option<IpBytes> {
    if let Ok(v4) = Ipv4Addr::from_str(ip) {
        return Some(IpBytes::V4(v4.octets()));
    }
    if let Ok(v6) = Ipv6Addr::from_str(ip) {
        if let Some(v4) = extract_ipv4_from_mapped(v6) {
            return Some(IpBytes::V4(v4.octets()));
        }
        return Some(IpBytes::V6(v6.octets()));
    }
    None
}

#[derive(Debug, Clone)]
struct ParsedCidr {
    bytes: IpBytes,
    prefix: usize,
}

fn parse_cidr(value: &str) -> Option<ParsedCidr> {
    match value.rfind('/') {
        None => {
            let bytes = ip_to_bytes(value)?;
            let prefix = bytes.max_bits();
            Some(ParsedCidr { bytes, prefix })
        }
        Some(slash) => {
            let addr_part = &value[..slash];
            let prefix_part = &value[slash + 1..];
            let bytes = ip_to_bytes(addr_part)?;
            if prefix_part.is_empty() || !prefix_part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let prefix: usize = prefix_part.parse().ok()?;
            if prefix <= bytes.max_bits() {
                Some(ParsedCidr { bytes, prefix })
            } else {
                None
            }
        }
    }
}

fn matches_cidr(ip_bytes: &IpBytes, net: &ParsedCidr) -> bool {
    let ip_slice = ip_bytes.as_slice();
    let net_slice = net.bytes.as_slice();
    if ip_slice.len() != net_slice.len() {
        return false;
    }
    let mut bits_remaining = net.prefix;
    for i in 0..ip_slice.len() {
        if bits_remaining == 0 {
            break;
        }
        let take = bits_remaining.min(8);
        let mask: u8 = if take == 8 {
            0xff
        } else {
            (0xffu16 << (8 - take)) as u8
        };
        if (ip_slice[i] & mask) != (net_slice[i] & mask) {
            return false;
        }
        bits_remaining -= 8.min(bits_remaining);
    }
    true
}

/// Returns trusted-proxy entries that are not a valid IP address or CIDR range.
pub fn find_invalid_trusted_proxies<S: AsRef<str>>(entries: &[S]) -> Vec<String> {
    entries
        .iter()
        .filter(|entry| parse_cidr(entry.as_ref()).is_none())
        .map(|entry| entry.as_ref().to_string())
        .collect()
}

/// Resolves the client IP from a forwarded header.
///
/// The leftmost token is spoofable, so with `trusted_proxies` the chain is stripped
/// from the right to the first untrusted hop. Otherwise only a single-value header
/// is trusted. Returns `None` when no trustworthy client IP can be resolved.
pub fn get_ip_from_header(value: &str, options: &GetIpHeaderOptions) -> Option<String> {
    let forwarded_ips: Vec<&str> = value
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if forwarded_ips.is_empty() {
        return None;
    }

    let trusted_proxies: Vec<ParsedCidr> = options
        .trusted_proxies
        .iter()
        .filter_map(|p| parse_cidr(p))
        .collect();

    if !trusted_proxies.is_empty() {
        for &ip in forwarded_ips.iter().rev() {
            let ip_bytes = ip_to_bytes(ip)?;
            if trusted_proxies
                .iter()
                .any(|proxy| matches_cidr(&ip_bytes, proxy))
            {
                continue;
            }
            return Some(normalize_ip(
                ip,
                NormalizeIpOptions {
                    ipv6_subnet: options.ipv6_subnet,
                },
            ));
        }
        return None;
    }

    if forwarded_ips.len() != 1 {
        return None;
    }
    let selected_ip = forwarded_ips[0];
    if !is_valid_ip(selected_ip) {
        return None;
    }

    Some(normalize_ip(
        selected_ip,
        NormalizeIpOptions {
            ipv6_subnet: options.ipv6_subnet,
        },
    ))
}

/// Resolves the client IP for a request from the configured IP headers.
pub fn get_ip(headers: &HeaderMap, options: &IpAddressOptions) -> Option<String> {
    if options.disable_ip_tracking {
        return None;
    }

    let header_opts = GetIpHeaderOptions {
        ipv6_subnet: options.ipv6_subnet,
        trusted_proxies: options.trusted_proxies.clone(),
    };

    let default_owned;
    let ip_headers: &[String] = match &options.ip_address_headers {
        Some(list) => list,
        None => {
            default_owned = DEFAULT_IP_HEADERS
                .iter()
                .map(|s| (*s).to_string())
                .collect::<Vec<_>>();
            &default_owned
        }
    };

    for key in ip_headers {
        if let Some(val) = crate::request::get_joined_header(headers, key.as_str())
            && let Some(ip) = get_ip_from_header(&val, &header_opts)
        {
            return Some(ip);
        }
    }

    if options.dev_or_test_fallback {
        return Some(LOCALHOST_IP.to_string());
    }

    None
}

/// Resolves the client IP using the peer address when available so untrusted
/// callers cannot spoof `X-Forwarded-For`.
///
/// When `peer` is `Some`, forwarded headers are inspected only if `peer` belongs
/// to `options.trusted_proxies`; otherwise the normalized peer IP is returned.
/// When `peer` is `None`, falls back to [`get_ip`].
pub fn resolve_request_ip(
    peer: Option<IpAddr>,
    headers: &HeaderMap,
    options: &IpAddressOptions,
) -> Option<String> {
    if options.disable_ip_tracking {
        return None;
    }
    let Some(peer) = peer else {
        return get_ip(headers, options);
    };
    let peer_str = peer.to_string();
    let proxies = GetIpHeaderOptions {
        ipv6_subnet: options.ipv6_subnet,
        trusted_proxies: options.trusted_proxies.clone(),
    };
    // Trusted proxies are stripped out of a forwarded chain; a single-element
    // chain returns `None` iff the peer itself is trusted.
    let is_trusted = get_ip_from_header(&peer_str, &proxies).is_none();
    let forwarded = is_trusted.then(|| {
        let forwarded_opts = IpAddressOptions {
            disable_ip_tracking: false,
            ip_address_headers: options.ip_address_headers.clone(),
            ipv6_subnet: options.ipv6_subnet,
            trusted_proxies: proxies.trusted_proxies,
            dev_or_test_fallback: false,
        };
        get_ip(headers, &forwarded_opts)
    });
    forwarded.flatten().or_else(|| {
        Some(normalize_ip(
            &peer_str,
            NormalizeIpOptions {
                ipv6_subnet: options.ipv6_subnet,
            },
        ))
    })
}

/// Creates a rate limit key from an IP and request path using `|` as a separator
/// to prevent collision attacks.
pub fn create_rate_limit_key(ip: &str, path: &str) -> String {
    format!("{ip}|{path}")
}

#[cfg(test)]
mod peer_tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn resolve_request_ip_ignores_spoofed_header_from_untrusted_peer() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.9"));
        let peer: IpAddr = "203.0.113.7".parse().unwrap();
        let resolved = resolve_request_ip(Some(peer), &headers, &IpAddressOptions::default());
        assert_eq!(resolved.as_deref(), Some("203.0.113.7"));
    }

    #[test]
    fn resolve_request_ip_trusts_forwarded_header_from_trusted_proxy() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.9"));
        let peer: IpAddr = "10.0.0.1".parse().unwrap();
        let opts = IpAddressOptions {
            trusted_proxies: vec!["10.0.0.0/8".to_owned()],
            ..Default::default()
        };
        let resolved = resolve_request_ip(Some(peer), &headers, &opts);
        assert_eq!(resolved.as_deref(), Some("198.51.100.9"));
    }

    #[test]
    fn resolve_request_ip_returns_peer_when_no_headers_present() {
        let headers = HeaderMap::new();
        let peer: IpAddr = "203.0.113.42".parse().unwrap();
        let resolved = resolve_request_ip(Some(peer), &headers, &IpAddressOptions::default());
        assert_eq!(resolved.as_deref(), Some("203.0.113.42"));
    }
}
