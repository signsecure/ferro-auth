//! Complete port of `packages/core/src/utils/ip.test.ts`.

use std::collections::HashSet;

use better_auth_utils::ip::{
    GetIpHeaderOptions, IpAddressOptions, NormalizeIpOptions, create_rate_limit_key,
    find_invalid_trusted_proxies, get_ip, get_ip_from_header, is_valid_ip, normalize_ip,
};
use http::{HeaderMap, HeaderValue};

fn opts(subnet: i32) -> NormalizeIpOptions {
    NormalizeIpOptions {
        ipv6_subnet: Some(subnet),
    }
}

#[test]
fn is_valid_ip_tests() {
    assert!(is_valid_ip("192.168.1.1"));
    assert!(is_valid_ip("127.0.0.1"));
    assert!(is_valid_ip("0.0.0.0"));
    assert!(is_valid_ip("255.255.255.255"));

    assert!(is_valid_ip("2001:db8::1"));
    assert!(is_valid_ip("::1"));
    assert!(is_valid_ip("::"));
    assert!(is_valid_ip("2001:0db8:0000:0000:0000:0000:0000:0001"));

    assert!(!is_valid_ip("not-an-ip"));
    assert!(!is_valid_ip("999.999.999.999"));
    assert!(!is_valid_ip("gggg::1"));
    assert!(!is_valid_ip("::@1\\"));
    assert!(!is_valid_ip("::1\n"));
}

#[test]
fn ipv4_and_ipv6_normalization() {
    assert_eq!(
        normalize_ip("192.168.1.1", Default::default()),
        "192.168.1.1"
    );
    assert_eq!(normalize_ip("127.0.0.1", Default::default()), "127.0.0.1");
    assert_eq!(normalize_ip("10.0.0.1", Default::default()), "10.0.0.1");

    assert_eq!(
        normalize_ip("2001:db8::1", opts(128)),
        "2001:0db8:0000:0000:0000:0000:0000:0001"
    );
    assert_eq!(
        normalize_ip("::1", opts(128)),
        "0000:0000:0000:0000:0000:0000:0000:0001"
    );
    assert_eq!(
        normalize_ip("::", opts(128)),
        "0000:0000:0000:0000:0000:0000:0000:0000"
    );

    assert_eq!(
        normalize_ip("2001:DB8::1", opts(128)),
        "2001:0db8:0000:0000:0000:0000:0000:0001"
    );
    assert_eq!(
        normalize_ip("2001:0DB8:ABCD:EF00::1", opts(128)),
        "2001:0db8:abcd:ef00:0000:0000:0000:0001"
    );

    let normalized = "2001:0db8:0000:0000:0000:0000:0000:0001";
    assert_eq!(normalize_ip("2001:db8::1", opts(128)), normalized);
    assert_eq!(normalize_ip("2001:0db8:0:0:0:0:0:1", opts(128)), normalized);
    assert_eq!(normalize_ip("2001:db8:0::1", opts(128)), normalized);
    assert_eq!(normalize_ip("2001:0db8::0:0:0:1", opts(128)), normalized);

    assert_eq!(
        normalize_ip("2001:db8:85a3::8a2e:370:7334", opts(128)),
        "2001:0db8:85a3:0000:0000:8a2e:0370:7334"
    );
    assert!(!normalize_ip("::ffff:192.0.2.1", Default::default()).contains("::"));
}

#[test]
fn ipv4_mapped_and_dotted_tail() {
    assert_eq!(
        normalize_ip("::ffff:192.0.2.1", Default::default()),
        "192.0.2.1"
    );
    assert_eq!(
        normalize_ip("::ffff:127.0.0.1", Default::default()),
        "127.0.0.1"
    );
    assert_eq!(
        normalize_ip("::FFFF:10.0.0.1", Default::default()),
        "10.0.0.1"
    );

    assert_eq!(
        normalize_ip("::ffff:c000:0201", Default::default()),
        "192.0.2.1"
    );
    assert_eq!(
        normalize_ip("::ffff:7f00:0001", Default::default()),
        "127.0.0.1"
    );
    assert_eq!(
        normalize_ip("0:0:0:0:0:ffff:192.0.2.1", Default::default()),
        "192.0.2.1"
    );

    assert_eq!(
        normalize_ip("::ffff:808:127.0.0.1", opts(128)),
        "0000:0000:0000:0000:ffff:0808:7f00:0001"
    );
    assert_eq!(
        normalize_ip("::ffff:808:127.0.0.1", opts(128)),
        normalize_ip("::ffff:808:7f00:1", opts(128))
    );
    assert_eq!(
        normalize_ip("64:ff9b::192.0.2.33", opts(128)),
        "0064:ff9b:0000:0000:0000:0000:c000:0221"
    );
}

#[test]
fn ipv6_subnet_support() {
    let ip1 = normalize_ip("2001:db8:0:0:1234:5678:90ab:cdef", opts(64));
    let ip2 = normalize_ip("2001:db8:0:0:ffff:ffff:ffff:ffff", opts(64));
    assert_eq!(ip1, "2001:0db8:0000:0000:0000:0000:0000:0000");
    assert_eq!(ip1, ip2);

    let ip1 = normalize_ip("2001:db8:1234:5678:90ab:cdef:1234:5678", opts(48));
    let ip2 = normalize_ip("2001:db8:1234:ffff:ffff:ffff:ffff:ffff", opts(48));
    assert_eq!(ip1, "2001:0db8:1234:0000:0000:0000:0000:0000");
    assert_eq!(ip1, ip2);

    let ip1 = normalize_ip("2001:db8:1234:5678:90ab:cdef:1234:5678", opts(32));
    let ip2 = normalize_ip("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", opts(32));
    assert_eq!(ip1, "2001:0db8:0000:0000:0000:0000:0000:0000");
    assert_eq!(ip1, ip2);

    let def = normalize_ip("2001:db8::1", Default::default());
    assert_eq!(def, normalize_ip("2001:db8::1", opts(64)));
    assert_eq!(def, "2001:0db8:0000:0000:0000:0000:0000:0000");

    assert_eq!(normalize_ip("192.168.1.1", opts(64)), "192.168.1.1");

    assert_eq!(
        normalize_ip("2001:db8:abcd:ef00:1111:2222:3333:4444", opts(56)),
        "2001:0db8:abcd:ef00:0000:0000:0000:0000"
    );
    assert_eq!(
        normalize_ip("2001:db8:ab00:1234:5678:9abc:def0:1234", opts(40)),
        "2001:0db8:ab00:0000:0000:0000:0000:0000"
    );
    assert_eq!(
        normalize_ip("2001:db8::1", opts(0)),
        "0000:0000:0000:0000:0000:0000:0000:0000"
    );
}

#[test]
fn rate_limit_key_creation() {
    assert_eq!(
        create_rate_limit_key("192.168.1.1", "/sign-in"),
        "192.168.1.1|/sign-in"
    );
    assert_eq!(
        create_rate_limit_key("2001:db8::1", "/api/auth"),
        "2001:db8::1|/api/auth"
    );

    let key1 = create_rate_limit_key("192.0.2.1", "/sign-in");
    let key2 = create_rate_limit_key("192.0.2", ".1/sign-in");
    assert_ne!(key1, key2);
    assert_eq!(key1, "192.0.2.1|/sign-in");
    assert_eq!(key2, "192.0.2|.1/sign-in");
}

#[test]
fn header_ip_selection_and_trusted_proxies() {
    assert_eq!(
        get_ip_from_header(" 198.51.100.10 ", &Default::default()),
        Some("198.51.100.10".to_string())
    );
    assert_eq!(
        get_ip_from_header("198.51.100.10, 10.0.0.5", &Default::default()),
        None
    );
    assert_eq!(get_ip_from_header("", &Default::default()), None);
    assert_eq!(get_ip_from_header("not-an-ip", &Default::default()), None);
    assert_eq!(
        get_ip_from_header(
            "2001:db8::1",
            &GetIpHeaderOptions {
                ipv6_subnet: Some(128),
                trusted_proxies: vec![],
            }
        ),
        Some("2001:0db8:0000:0000:0000:0000:0000:0001".to_string())
    );

    let with_proxy = GetIpHeaderOptions {
        ipv6_subnet: None,
        trusted_proxies: vec!["10.0.0.0/8".to_string()],
    };
    assert_eq!(
        get_ip_from_header("1.2.3.4, 198.51.100.10, 10.0.0.5", &with_proxy),
        Some("198.51.100.10".to_string())
    );
    assert_eq!(
        get_ip_from_header("203.0.113.7, 198.51.100.10, 10.0.0.5", &with_proxy),
        Some("198.51.100.10".to_string())
    );
    assert_eq!(
        get_ip_from_header("203.0.113.8, 198.51.100.10, 10.0.0.5", &with_proxy),
        Some("198.51.100.10".to_string())
    );
    assert_eq!(get_ip_from_header("10.0.0.9, 10.0.0.5", &with_proxy), None);
    assert_eq!(
        get_ip_from_header("198.51.100.10, not-an-ip", &with_proxy),
        None
    );
    assert_eq!(
        get_ip_from_header(
            "198.51.100.10, 192.0.2.1",
            &GetIpHeaderOptions {
                ipv6_subnet: None,
                trusted_proxies: vec!["192.0.2.1".to_string()],
            }
        ),
        Some("198.51.100.10".to_string())
    );
    assert_eq!(
        get_ip_from_header(
            "2001:db8::1, fc00::1",
            &GetIpHeaderOptions {
                ipv6_subnet: Some(128),
                trusted_proxies: vec!["fc00::/7".to_string()],
            }
        ),
        Some("2001:0db8:0000:0000:0000:0000:0000:0001".to_string())
    );
    assert_eq!(
        get_ip_from_header(
            "198.51.100.10, 10.0.0.5",
            &GetIpHeaderOptions {
                ipv6_subnet: None,
                trusted_proxies: vec!["10.0.0.0/8x".to_string()],
            }
        ),
        None
    );
    assert_eq!(
        get_ip_from_header(
            "198.51.100.10, 10.0.0.5",
            &GetIpHeaderOptions {
                ipv6_subnet: None,
                trusted_proxies: vec!["10.0.0.0/8x".to_string(), "10.0.0.0/8".to_string()],
            }
        ),
        Some("198.51.100.10".to_string())
    );
}

#[test]
fn find_invalid_trusted_proxies_tests() {
    assert!(
        find_invalid_trusted_proxies(&["10.0.0.5", "10.0.0.0/8", "::1", "fc00::/7", "0.0.0.0/0",])
            .is_empty()
    );

    let invalid = [
        "10.0.0./8",
        "10.0.0.0/8x",
        "10.0.0.0/33",
        "10.0.0.0/3.5",
        "10.0.0.0/",
        "not-an-ip",
        "",
    ];
    let mut input = vec!["10.0.0.0/8"];
    input.extend_from_slice(&invalid);
    assert_eq!(
        find_invalid_trusted_proxies(&input),
        invalid.iter().map(|s| s.to_string()).collect::<Vec<_>>()
    );
}

#[test]
fn security_bypass_and_edge_cases() {
    let reps = [
        "2001:db8::1",
        "2001:DB8::1",
        "2001:0db8::1",
        "2001:db8:0::1",
        "2001:0db8:0:0:0:0:0:1",
        "2001:db8::0:1",
    ];
    let normalized: Vec<String> = reps.iter().map(|ip| normalize_ip(ip, opts(128))).collect();
    let unique: HashSet<&String> = normalized.iter().collect();
    assert_eq!(unique.len(), 1);
    assert_eq!(normalized[0], "2001:0db8:0000:0000:0000:0000:0000:0001");

    assert_eq!(normalize_ip("192.0.2.1", Default::default()), "192.0.2.1");
    assert_eq!(
        normalize_ip("::ffff:192.0.2.1", Default::default()),
        "192.0.2.1"
    );
    assert_eq!(
        normalize_ip("::FFFF:192.0.2.1", Default::default()),
        "192.0.2.1"
    );
    assert_eq!(
        normalize_ip("::ffff:c000:0201", Default::default()),
        "192.0.2.1"
    );

    let attack_ips = [
        "2001:db8:abcd:1234:0000:0000:0000:0001",
        "2001:db8:abcd:1234:1111:2222:3333:4444",
        "2001:db8:abcd:1234:ffff:ffff:ffff:ffff",
        "2001:db8:abcd:1234:aaaa:bbbb:cccc:dddd",
    ];
    let grouped: HashSet<String> = attack_ips
        .iter()
        .map(|ip| normalize_ip(ip, opts(64)))
        .collect();
    assert_eq!(grouped.len(), 1);
    assert!(grouped.contains("2001:0db8:abcd:1234:0000:0000:0000:0000"));

    assert_eq!(normalize_ip("127.0.0.1", Default::default()), "127.0.0.1");
    assert_eq!(
        normalize_ip("::1", opts(128)),
        "0000:0000:0000:0000:0000:0000:0000:0001"
    );
    assert_eq!(normalize_ip("0.0.0.0", Default::default()), "0.0.0.0");
    assert_eq!(
        normalize_ip("::", opts(128)),
        "0000:0000:0000:0000:0000:0000:0000:0000"
    );
    assert_eq!(
        normalize_ip("169.254.0.1", Default::default()),
        "169.254.0.1"
    );
    assert_eq!(
        normalize_ip("fe80::1", opts(128)),
        "fe80:0000:0000:0000:0000:0000:0000:0001"
    );

    let mut headers = HeaderMap::new();
    headers.insert(
        "cf-connecting-ip",
        HeaderValue::from_static("198.51.100.42"),
    );
    assert_eq!(
        get_ip(
            &headers,
            &IpAddressOptions {
                ip_address_headers: Some(vec!["cf-connecting-ip".to_string()]),
                ..Default::default()
            }
        ),
        Some("198.51.100.42".to_string())
    );
    assert_eq!(
        get_ip(
            &headers,
            &IpAddressOptions {
                disable_ip_tracking: true,
                ip_address_headers: Some(vec!["cf-connecting-ip".to_string()]),
                ..Default::default()
            }
        ),
        None
    );
    assert_eq!(
        get_ip(
            &HeaderMap::new(),
            &IpAddressOptions {
                dev_or_test_fallback: true,
                ..Default::default()
            }
        ),
        Some("127.0.0.1".to_string())
    );

    // H2: Duplicate X-Forwarded-For headers must be joined with ", " (Web Fetch Headers.get)
    let mut dup_xff = HeaderMap::new();
    dup_xff.append("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
    dup_xff.append(
        "x-forwarded-for",
        HeaderValue::from_static("198.51.100.10, 10.0.0.5"),
    );
    // Without trusted proxies, multi-hop joined header is rejected (not spoofed to "1.2.3.4")
    assert_eq!(get_ip(&dup_xff, &IpAddressOptions::default()), None);
    // With trusted proxy 10.0.0.0/8, right-to-left stripping picks 198.51.100.10 (NOT 1.2.3.4)
    assert_eq!(
        get_ip(
            &dup_xff,
            &IpAddressOptions {
                trusted_proxies: vec!["10.0.0.0/8".to_string()],
                ..Default::default()
            }
        ),
        Some("198.51.100.10".to_string())
    );
}
