//! Host classification per RFC 6890, RFC 6761, and RFC 8252 §7.3.
//!
//! Ported from `packages/core/src/utils/host.ts`.

use std::net::Ipv4Addr;
use std::str::FromStr;

use crate::ip::{NormalizeIpOptions, is_valid_ip, normalize_ip};

/// Semantic kind of a host derived from RFC 6890 + RFC 6761 + cloud metadata FQDNs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostKind {
    /// IPv4 `127.0.0.0/8` or IPv6 `::1`.
    Loopback,
    /// DNS name `localhost` or RFC 6761 `.localhost` TLD.
    Localhost,
    /// IPv4 `0.0.0.0` or IPv6 `::`.
    Unspecified,
    /// RFC 1918 `10/8`, `172.16/12`, `192.168/16`, or IPv6 ULA `fc00::/7`.
    Private,
    /// IPv4 `169.254/16` or IPv6 `fe80::/10` (includes AWS IMDS `169.254.169.254`).
    LinkLocal,
    /// RFC 6598 carrier-grade NAT `100.64.0.0/10`.
    SharedAddressSpace,
    /// RFC 5737 `192.0.2/24`, `198.51.100/24`, `203.0.113/24`, RFC 3849 `2001:db8::/32`, or RFC 9637 `3fff::/20`.
    Documentation,
    /// RFC 2544 `198.18.0.0/15` or RFC 5180 `2001:2::/48`.
    Benchmarking,
    /// IPv4 `224.0.0.0/4` or IPv6 `ff00::/8`.
    Multicast,
    /// IPv4 limited broadcast `255.255.255.255`.
    Broadcast,
    /// Other RFC 6890 special-purpose ranges and IPv6 addresses outside `2000::/3`.
    Reserved,
    /// Cloud provider instance metadata service FQDN.
    CloudMetadata,
    /// Any host not matching a special-purpose range above.
    Public,
}

/// Syntactic form of a classified host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostLiteral {
    Ipv4,
    Ipv6,
    Fqdn,
}

/// Result of [`classify_host`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostClassification {
    pub kind: HostKind,
    pub literal: HostLiteral,
    pub canonical: String,
}

const CLOUD_METADATA_HOSTS: &[&str] = &[
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
    "instance-data.ec2.internal",
];

fn strip_brackets(host: &str) -> &str {
    if host.len() >= 2 && host.starts_with('[') && host.ends_with(']') {
        &host[1..host.len() - 1]
    } else {
        host
    }
}

fn strip_port(host: &str) -> &str {
    if host.starts_with('[') {
        return match host.find(']') {
            Some(end) => &host[..=end],
            None => host,
        };
    }
    match host.find(':') {
        None => host,
        Some(first_colon) => {
            if host[first_colon + 1..].contains(':') {
                host
            } else {
                &host[..first_colon]
            }
        }
    }
}

fn strip_zone_id(host: &str) -> &str {
    match host.find('%') {
        Some(idx) => &host[..idx],
        None => host,
    }
}

fn strip_trailing_dot(host: &str) -> &str {
    host.trim_end_matches('.')
}

fn looks_like_ipv4(host: &str) -> bool {
    let mut count = 0;
    for part in host.split('.') {
        count += 1;
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    count == 4
}

fn ipv4_to_u32(ip: &str) -> u32 {
    Ipv4Addr::from_str(ip).map(u32::from).unwrap_or(0)
}

fn in_ipv4_range(value: u32, prefix: u32, length: u32) -> bool {
    if length == 0 {
        return true;
    }
    let mask = if length == 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - length)
    };
    (value & mask) == (prefix & mask)
}

fn classify_ipv4(ip: &str) -> HostKind {
    if ip == "0.0.0.0" {
        return HostKind::Unspecified;
    }
    if ip == "255.255.255.255" {
        return HostKind::Broadcast;
    }

    let n = ipv4_to_u32(ip);

    if in_ipv4_range(n, ipv4_to_u32("127.0.0.0"), 8) {
        return HostKind::Loopback;
    }
    if in_ipv4_range(n, ipv4_to_u32("10.0.0.0"), 8) {
        return HostKind::Private;
    }
    if in_ipv4_range(n, ipv4_to_u32("172.16.0.0"), 12) {
        return HostKind::Private;
    }
    if in_ipv4_range(n, ipv4_to_u32("192.168.0.0"), 16) {
        return HostKind::Private;
    }
    if in_ipv4_range(n, ipv4_to_u32("169.254.0.0"), 16) {
        return HostKind::LinkLocal;
    }
    if in_ipv4_range(n, ipv4_to_u32("100.64.0.0"), 10) {
        return HostKind::SharedAddressSpace;
    }
    if in_ipv4_range(n, ipv4_to_u32("192.0.2.0"), 24)
        || in_ipv4_range(n, ipv4_to_u32("198.51.100.0"), 24)
        || in_ipv4_range(n, ipv4_to_u32("203.0.113.0"), 24)
    {
        return HostKind::Documentation;
    }
    if in_ipv4_range(n, ipv4_to_u32("198.18.0.0"), 15) {
        return HostKind::Benchmarking;
    }
    if in_ipv4_range(n, ipv4_to_u32("224.0.0.0"), 4) {
        return HostKind::Multicast;
    }
    if in_ipv4_range(n, ipv4_to_u32("0.0.0.0"), 8)
        || in_ipv4_range(n, ipv4_to_u32("192.0.0.0"), 24)
        || in_ipv4_range(n, ipv4_to_u32("192.88.99.0"), 24)
        || in_ipv4_range(n, ipv4_to_u32("240.0.0.0"), 4)
    {
        return HostKind::Reserved;
    }

    HostKind::Public
}

fn extract_embedded_6to4_ipv4(expanded: &str) -> Option<String> {
    let g1 = u32::from_str_radix(expanded.get(5..9)?, 16).ok()?;
    let g2 = u32::from_str_radix(expanded.get(10..14)?, 16).ok()?;
    let combined = (g1 << 16) | g2;
    Some(Ipv4Addr::from(combined).to_string())
}

fn extract_embedded_trailing_ipv4(expanded: &str) -> Option<String> {
    let g1 = u32::from_str_radix(expanded.get(30..34)?, 16).ok()?;
    let g2 = u32::from_str_radix(expanded.get(35..39)?, 16).ok()?;
    let combined = (g1 << 16) | g2;
    Some(Ipv4Addr::from(combined).to_string())
}

fn classify_ipv6(expanded: &str) -> HostKind {
    if expanded == "0000:0000:0000:0000:0000:0000:0000:0000" {
        return HostKind::Unspecified;
    }
    if expanded == "0000:0000:0000:0000:0000:0000:0000:0001" {
        return HostKind::Loopback;
    }

    let first_byte = u8::from_str_radix(&expanded[0..2], 16).unwrap_or(0);
    let second_byte = u8::from_str_radix(&expanded[2..4], 16).unwrap_or(0);

    if first_byte == 0xff {
        return HostKind::Multicast;
    }
    if first_byte == 0xfe && (second_byte & 0xc0) == 0x80 {
        return HostKind::LinkLocal;
    }
    if (first_byte & 0xfe) == 0xfc {
        return HostKind::Private;
    }

    // 64:ff9b::/96 (RFC 6052 §2.1)
    if expanded.starts_with("0064:ff9b:0000:0000:0000:0000:") {
        return match extract_embedded_trailing_ipv4(expanded) {
            Some(ref embedded) if classify_ipv4(embedded) == HostKind::Public => HostKind::Public,
            _ => HostKind::Reserved,
        };
    }

    if (first_byte & 0xe0) != 0x20 {
        return HostKind::Reserved;
    }

    if expanded.starts_with("2001:0db8:") {
        return HostKind::Documentation;
    }

    if expanded.starts_with("3fff:0") {
        return HostKind::Documentation;
    }

    if expanded.starts_with("2001:0002:0000:") {
        return HostKind::Benchmarking;
    }

    if expanded.starts_with("2001:0000:") {
        return HostKind::Reserved;
    }

    if expanded.starts_with("2002:")
        && let Some(ref embedded) = extract_embedded_6to4_ipv4(expanded)
        && classify_ipv4(embedded) != HostKind::Public
    {
        return HostKind::Reserved;
    }

    HostKind::Public
}

/// Classifies a host string according to RFC 6890 / RFC 6761.
pub fn classify_host(host: &str) -> HostClassification {
    let stripped = strip_trailing_dot(strip_zone_id(strip_brackets(strip_port(host.trim()))));
    let lowered = stripped.to_ascii_lowercase();

    if lowered.is_empty() {
        return HostClassification {
            kind: HostKind::Reserved,
            literal: HostLiteral::Fqdn,
            canonical: String::new(),
        };
    }

    if !is_valid_ip(&lowered) {
        if lowered == "localhost" || lowered.ends_with(".localhost") {
            return HostClassification {
                kind: HostKind::Localhost,
                literal: HostLiteral::Fqdn,
                canonical: lowered,
            };
        }
        if CLOUD_METADATA_HOSTS.contains(&lowered.as_str()) {
            return HostClassification {
                kind: HostKind::CloudMetadata,
                literal: HostLiteral::Fqdn,
                canonical: lowered,
            };
        }
        return HostClassification {
            kind: HostKind::Public,
            literal: HostLiteral::Fqdn,
            canonical: lowered,
        };
    }

    if looks_like_ipv4(&lowered) {
        let kind = classify_ipv4(&lowered);
        return HostClassification {
            kind,
            literal: HostLiteral::Ipv4,
            canonical: lowered,
        };
    }

    let canonical = normalize_ip(
        &lowered,
        NormalizeIpOptions {
            ipv6_subnet: Some(128),
        },
    );

    if looks_like_ipv4(&canonical) {
        let kind = classify_ipv4(&canonical);
        return HostClassification {
            kind,
            literal: HostLiteral::Ipv4,
            canonical,
        };
    }

    let kind = classify_ipv6(&canonical);
    HostClassification {
        kind,
        literal: HostLiteral::Ipv6,
        canonical,
    }
}

/// Strict loopback IP literal check per RFC 8252 §7.3 (`127.0.0.0/8` or `::1` only).
pub fn is_loopback_ip(host: &str) -> bool {
    classify_host(host).kind == HostKind::Loopback
}

/// Permissive loopback check (`127.0.0.0/8`, `::1`, `localhost`, and `*.localhost`).
pub fn is_loopback_host(host: &str) -> bool {
    matches!(
        classify_host(host).kind,
        HostKind::Loopback | HostKind::Localhost
    )
}

/// First-line SSRF gate: returns `true` only for hosts classified as [`HostKind::Public`].
pub fn is_public_routable_host(host: &str) -> bool {
    classify_host(host).kind == HostKind::Public
}
