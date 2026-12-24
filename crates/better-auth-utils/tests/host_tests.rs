//! Complete port of `packages/core/src/utils/host.test.ts`.

use std::collections::HashSet;

use better_auth_utils::host::{
    HostKind, HostLiteral, classify_host, is_loopback_host, is_loopback_ip, is_public_routable_host,
};

#[test]
fn input_normalization() {
    assert_eq!(classify_host("[::1]").literal, HostLiteral::Ipv6);
    assert_eq!(classify_host("[::1]").kind, HostKind::Loopback);

    assert_eq!(classify_host("127.0.0.1:3000").canonical, "127.0.0.1");
    assert_eq!(classify_host("127.0.0.1:3000").kind, HostKind::Loopback);

    assert_eq!(classify_host("[::1]:8080").kind, HostKind::Loopback);
    assert_eq!(classify_host("[fe80::1]:443").kind, HostKind::LinkLocal);

    assert_eq!(classify_host("localhost:3000").canonical, "localhost");
    assert_eq!(classify_host("example.com:443").canonical, "example.com");

    assert_eq!(classify_host("::1").kind, HostKind::Loopback);
    assert_eq!(classify_host("fe80::1").kind, HostKind::LinkLocal);

    assert_eq!(classify_host("fe80::1%eth0").kind, HostKind::LinkLocal);
    assert_eq!(classify_host("[fe80::1%en0]:443").kind, HostKind::LinkLocal);

    assert_eq!(classify_host("localhost.").kind, HostKind::Localhost);
    assert_eq!(classify_host("tenant.localhost.").kind, HostKind::Localhost);
    assert_eq!(
        classify_host("metadata.google.internal.").kind,
        HostKind::CloudMetadata
    );
    assert_eq!(
        classify_host("instance-data.ec2.internal.").kind,
        HostKind::CloudMetadata
    );
    assert_eq!(classify_host("127.0.0.1.").kind, HostKind::Loopback);
    assert_eq!(classify_host("example.com.").canonical, "example.com");

    assert_eq!(classify_host("LOCALHOST").kind, HostKind::Localhost);
    assert_eq!(classify_host("Example.COM").canonical, "example.com");
    assert_eq!(classify_host("2001:DB8::1").kind, HostKind::Documentation);

    assert_eq!(classify_host("  127.0.0.1  ").kind, HostKind::Loopback);

    assert_eq!(classify_host("").kind, HostKind::Reserved);
    assert_eq!(classify_host("   ").kind, HostKind::Reserved);
    assert!(!is_public_routable_host(""));
    assert!(!is_loopback_host(""));
    assert!(!is_loopback_ip(""));
}

#[test]
fn ipv4_classification() {
    assert_eq!(classify_host("127.0.0.1").kind, HostKind::Loopback);
    assert_eq!(classify_host("127.0.0.0").kind, HostKind::Loopback);
    assert_eq!(classify_host("127.255.255.255").kind, HostKind::Loopback);
    assert_eq!(classify_host("127.42.42.42").kind, HostKind::Loopback);

    assert_eq!(classify_host("0.0.0.0").kind, HostKind::Unspecified);
    assert_eq!(classify_host("255.255.255.255").kind, HostKind::Broadcast);

    assert_eq!(classify_host("10.0.0.1").kind, HostKind::Private);
    assert_eq!(classify_host("10.255.255.255").kind, HostKind::Private);
    assert_eq!(classify_host("172.16.0.1").kind, HostKind::Private);
    assert_eq!(classify_host("172.31.255.255").kind, HostKind::Private);
    assert_eq!(classify_host("192.168.0.1").kind, HostKind::Private);
    assert_eq!(classify_host("192.168.255.255").kind, HostKind::Private);

    assert_eq!(classify_host("9.255.255.255").kind, HostKind::Public);
    assert_eq!(classify_host("11.0.0.0").kind, HostKind::Public);
    assert_eq!(classify_host("172.15.255.255").kind, HostKind::Public);
    assert_eq!(classify_host("172.32.0.0").kind, HostKind::Public);
    assert_eq!(classify_host("192.167.255.255").kind, HostKind::Public);
    assert_eq!(classify_host("192.169.0.0").kind, HostKind::Public);

    assert_eq!(classify_host("169.254.0.1").kind, HostKind::LinkLocal);
    assert_eq!(classify_host("169.254.169.254").kind, HostKind::LinkLocal);
    assert_eq!(classify_host("169.254.255.255").kind, HostKind::LinkLocal);

    assert_eq!(
        classify_host("100.64.0.1").kind,
        HostKind::SharedAddressSpace
    );
    assert_eq!(
        classify_host("100.127.255.255").kind,
        HostKind::SharedAddressSpace
    );
    assert_eq!(classify_host("100.63.255.255").kind, HostKind::Public);
    assert_eq!(classify_host("100.128.0.0").kind, HostKind::Public);

    assert_eq!(classify_host("192.0.2.1").kind, HostKind::Documentation);
    assert_eq!(classify_host("198.51.100.42").kind, HostKind::Documentation);
    assert_eq!(classify_host("203.0.113.99").kind, HostKind::Documentation);

    assert_eq!(classify_host("198.18.0.1").kind, HostKind::Benchmarking);
    assert_eq!(classify_host("198.19.255.255").kind, HostKind::Benchmarking);

    assert_eq!(classify_host("224.0.0.1").kind, HostKind::Multicast);
    assert_eq!(classify_host("239.255.255.255").kind, HostKind::Multicast);

    assert_eq!(classify_host("0.0.0.1").kind, HostKind::Reserved);
    assert_eq!(classify_host("240.0.0.1").kind, HostKind::Reserved);
    assert_eq!(classify_host("254.255.255.254").kind, HostKind::Reserved);

    assert_eq!(classify_host("192.88.99.1").kind, HostKind::Reserved);
    assert_eq!(classify_host("192.88.99.255").kind, HostKind::Reserved);
    assert!(!is_public_routable_host("192.88.99.1"));

    assert_eq!(classify_host("8.8.8.8").kind, HostKind::Public);
    assert_eq!(classify_host("1.1.1.1").kind, HostKind::Public);
    assert_eq!(classify_host("142.250.80.46").kind, HostKind::Public);
}

#[test]
fn ipv6_classification() {
    assert_eq!(classify_host("::1").kind, HostKind::Loopback);
    assert_eq!(classify_host("0:0:0:0:0:0:0:1").kind, HostKind::Loopback);
    assert_eq!(
        classify_host("0000:0000:0000:0000:0000:0000:0000:0001").kind,
        HostKind::Loopback
    );

    assert_eq!(classify_host("::").kind, HostKind::Unspecified);
    assert_eq!(classify_host("0:0:0:0:0:0:0:0").kind, HostKind::Unspecified);

    assert_eq!(classify_host("fe80::1").kind, HostKind::LinkLocal);
    assert_eq!(classify_host("febf::1").kind, HostKind::LinkLocal);
    assert_ne!(classify_host("fec0::1").kind, HostKind::LinkLocal);

    assert_eq!(classify_host("fc00::1").kind, HostKind::Private);
    assert_eq!(classify_host("fd00::1").kind, HostKind::Private);
    assert_eq!(classify_host("fdff::1").kind, HostKind::Private);

    assert_eq!(classify_host("ff00::1").kind, HostKind::Multicast);
    assert_eq!(classify_host("ff02::1").kind, HostKind::Multicast);

    assert_eq!(classify_host("2001:db8::1").kind, HostKind::Documentation);
    assert_eq!(
        classify_host("2001:0db8:abcd::1").kind,
        HostKind::Documentation
    );

    assert_eq!(classify_host("fec0::1").kind, HostKind::Reserved);
    assert_eq!(classify_host("fef0::1").kind, HostKind::Reserved);
    assert!(!is_public_routable_host("fec0::1"));

    assert_eq!(classify_host("2606:4700:4700::1111").kind, HostKind::Public);
    assert_eq!(
        classify_host("2a00:1450:4001:828::200e").kind,
        HostKind::Public
    );

    assert_eq!(
        classify_host("::1").canonical,
        "0000:0000:0000:0000:0000:0000:0000:0001"
    );
    assert_eq!(
        classify_host("2001:db8::1").canonical,
        "2001:0db8:0000:0000:0000:0000:0000:0001"
    );
}

#[test]
fn ipv6_tunnel_and_iana_special_purpose() {
    assert_eq!(classify_host("2002:7f00:0001::").kind, HostKind::Reserved);
    assert_eq!(classify_host("2002:a9fe:a9fe::").kind, HostKind::Reserved);
    assert_eq!(classify_host("2002:0a00:0001::").kind, HostKind::Reserved);
    assert_eq!(classify_host("2002:2606:4700::").kind, HostKind::Public);

    assert_eq!(classify_host("64:ff9b::7f00:1").kind, HostKind::Reserved);
    assert_eq!(classify_host("64:ff9b::a9fe:a9fe").kind, HostKind::Reserved);
    assert_eq!(classify_host("64:ff9b::0a00:1").kind, HostKind::Reserved);
    assert_eq!(classify_host("64:ff9b::").kind, HostKind::Reserved);

    assert_eq!(
        classify_host("2001:0:0:0:0:0:80ff:fffe").kind,
        HostKind::Reserved
    );
    assert_eq!(
        classify_host("2001:0:0:0:0:0:5601:5601").kind,
        HostKind::Reserved
    );

    assert_eq!(classify_host("::7f00:1").kind, HostKind::Reserved);
    assert_eq!(classify_host("::a9fe:a9fe").kind, HostKind::Reserved);
    assert_eq!(classify_host("::a00:1").kind, HostKind::Reserved);
    assert_eq!(classify_host("::808:808").kind, HostKind::Reserved);
    assert!(!is_public_routable_host("::7f00:1"));

    assert_eq!(classify_host("64:ff9b:1::").kind, HostKind::Reserved);
    assert_eq!(
        classify_host("64:ff9b:1::a9fe:a9fe").kind,
        HostKind::Reserved
    );
    assert!(!is_public_routable_host("64:ff9b:1::"));

    assert_eq!(classify_host("2001:2::").kind, HostKind::Benchmarking);
    assert_eq!(classify_host("2001:2::1").kind, HostKind::Benchmarking);
    assert!(!is_public_routable_host("2001:2::1"));

    assert_eq!(classify_host("3fff::").kind, HostKind::Documentation);
    assert_eq!(classify_host("3fff:0fff::1").kind, HostKind::Documentation);
    assert!(!is_public_routable_host("3fff::"));

    assert_eq!(classify_host("5f00::").kind, HostKind::Reserved);
    assert_eq!(classify_host("5f00:abcd::1").kind, HostKind::Reserved);
    assert!(!is_public_routable_host("5f00::"));

    assert!(is_public_routable_host("2001:20::1"));
    assert_eq!(classify_host("2001:2:1::").kind, HostKind::Public);
}

#[test]
fn ipv4_mapped_ipv6_handling() {
    let mapped = classify_host("::ffff:127.0.0.1");
    assert_eq!(mapped.literal, HostLiteral::Ipv4);
    assert_eq!(mapped.kind, HostKind::Loopback);
    assert_eq!(mapped.canonical, "127.0.0.1");

    let mapped = classify_host("::ffff:c000:0201");
    assert_eq!(mapped.literal, HostLiteral::Ipv4);
    assert_eq!(mapped.canonical, "192.0.2.1");
    assert_eq!(mapped.kind, HostKind::Documentation);

    let mapped = classify_host("0:0:0:0:0:ffff:192.0.2.1");
    assert_eq!(mapped.literal, HostLiteral::Ipv4);
    assert_eq!(mapped.canonical, "192.0.2.1");

    assert_eq!(
        classify_host("::ffff:169.254.169.254").kind,
        HostKind::LinkLocal
    );
}

#[test]
fn fqdn_classification() {
    assert_eq!(classify_host("localhost").kind, HostKind::Localhost);
    assert_eq!(classify_host("localhost").literal, HostLiteral::Fqdn);

    assert_eq!(classify_host("tenant.localhost").kind, HostKind::Localhost);
    assert_eq!(classify_host("app.foo.localhost").kind, HostKind::Localhost);
    assert_eq!(classify_host("my-app.localhost").kind, HostKind::Localhost);

    assert_eq!(
        classify_host("localhostattacker.com").kind,
        HostKind::Public
    );
    assert_eq!(classify_host("notlocalhost").kind, HostKind::Public);
    assert_eq!(classify_host("localhost.evil.com").kind, HostKind::Public);

    assert_eq!(
        classify_host("metadata.google.internal").kind,
        HostKind::CloudMetadata
    );
    assert_eq!(classify_host("metadata.goog").kind, HostKind::CloudMetadata);
    assert_eq!(classify_host("metadata").kind, HostKind::CloudMetadata);
    assert_eq!(classify_host("instance-data").kind, HostKind::CloudMetadata);
    assert_eq!(
        classify_host("instance-data.ec2.internal").kind,
        HostKind::CloudMetadata
    );

    assert_eq!(classify_host("example.com").kind, HostKind::Public);
    assert_eq!(classify_host("api.example.com").kind, HostKind::Public);
}

#[test]
fn loopback_and_ssrf_gates() {
    assert!(is_loopback_ip("127.0.0.1"));
    assert!(is_loopback_ip("127.5.42.1"));
    assert!(is_loopback_ip("127.0.0.1:3000"));
    assert!(is_loopback_ip("::1"));
    assert!(is_loopback_ip("[::1]"));
    assert!(is_loopback_ip("[::1]:8080"));
    assert!(!is_loopback_ip("localhost"));
    assert!(!is_loopback_ip("tenant.localhost"));
    assert!(!is_loopback_ip("0.0.0.0"));
    assert!(!is_loopback_ip("10.0.0.1"));
    assert!(!is_loopback_ip("192.168.1.1"));
    assert!(!is_loopback_ip("169.254.169.254"));
    assert!(!is_loopback_ip("fe80::1"));

    assert!(is_loopback_host("127.0.0.1"));
    assert!(is_loopback_host("::1"));
    assert!(is_loopback_host("localhost"));
    assert!(is_loopback_host("tenant.localhost"));
    assert!(is_loopback_host("tenant-a.localhost:3000"));
    assert!(!is_loopback_host("0.0.0.0"));
    assert!(!is_loopback_host("10.0.0.1"));
    assert!(!is_loopback_host("example.com"));
    assert!(!is_loopback_host("localhostattacker.com"));

    assert!(is_public_routable_host("example.com"));
    assert!(is_public_routable_host("api.example.com"));
    assert!(is_public_routable_host("8.8.8.8"));
    assert!(is_public_routable_host("2606:4700:4700::1111"));

    for blocked in [
        "127.0.0.1",
        "::1",
        "localhost",
        "tenant.localhost",
        "::ffff:127.0.0.1",
        "0.0.0.0",
        "::",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "fc00::1",
        "fd00::1",
        "169.254.169.254",
        "::ffff:169.254.169.254",
        "fe80::1",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data.ec2.internal",
        "192.0.2.1",
        "198.51.100.1",
        "2001:db8::1",
        "198.18.0.1",
        "255.255.255.255",
        "224.0.0.1",
        "ff00::1",
    ] {
        assert!(!is_public_routable_host(blocked), "should block {blocked}");
    }
}

#[test]
fn security_bypass_prevention() {
    for host in [
        "169.254.169.254",
        "::ffff:169.254.169.254",
        "::FFFF:169.254.169.254",
        "0:0:0:0:0:ffff:169.254.169.254",
    ] {
        assert!(!is_public_routable_host(host));
    }

    assert!(!is_loopback_host("0.0.0.0"));
    assert!(!is_loopback_ip("0.0.0.0"));
    assert_eq!(classify_host("0.0.0.0").kind, HostKind::Unspecified);

    assert_eq!(classify_host("evil-localhost.com").kind, HostKind::Public);
    assert_eq!(
        classify_host("localhost.attacker.com").kind,
        HostKind::Public
    );
    assert!(is_public_routable_host("localhost.attacker.com"));

    assert!(!is_public_routable_host("::ffff:a9fe:a9fe"));
    assert!(!is_public_routable_host("::ffff:0:7f00:1"));
    assert!(!is_public_routable_host("::ffff:0:a9fe:a9fe"));
    assert!(!is_public_routable_host("::ffff:0:a00:5"));

    assert_eq!(classify_host("64:ff9b::808:808").kind, HostKind::Public);
    assert!(is_public_routable_host("64:ff9b::5db8:d822"));
    assert_eq!(classify_host("64:ff9b::7f00:1").kind, HostKind::Reserved);
    assert_eq!(classify_host("64:ff9b::a9fe:a9fe").kind, HostKind::Reserved);
    assert_eq!(classify_host("64:ff9b::").kind, HostKind::Reserved);
    assert!(!is_loopback_ip("64:ff9b::808:808"));

    for host in [
        "::200:5efe:7f00:1",
        "::5efe:7f00:1",
        "0:1::1",
        "0:0:0:1::7f00:1",
        "1::1",
        "::ffff:0:7f00:1",
        "::ffff:808:127.0.0.1",
        "::ffff:0:127.0.0.1",
        "64:ff9b:1::1",
        "ff::1",
    ] {
        assert_eq!(classify_host(host).kind, HostKind::Reserved, "host={host}");
        assert!(!is_public_routable_host(host), "host={host}");
    }

    for host in [
        "100:0:0:1::1",
        "200::1",
        "400::1",
        "800::1",
        "1000::1",
        "4000::1",
        "6000::1",
        "8000::1",
        "a000::1",
        "c000::1",
        "e000::1",
        "f000::1",
        "f800::1",
        "fe00::1",
        "0:1::1",
    ] {
        assert_eq!(classify_host(host).kind, HostKind::Reserved, "host={host}");
        assert!(!is_public_routable_host(host), "host={host}");
    }

    assert_eq!(classify_host("2000::1").kind, HostKind::Public);
    assert_eq!(classify_host("3ffe::1").kind, HostKind::Public);
    assert_eq!(classify_host("3fff:1000::1").kind, HostKind::Public);
    assert!(is_public_routable_host("2a00:1450:4001:828::200e"));

    assert_eq!(classify_host("fe80::1%evil.com").kind, HostKind::LinkLocal);

    assert!(!is_public_routable_host("metadata.google.internal."));
    assert!(!is_public_routable_host("instance-data.ec2.internal."));
    assert!(is_loopback_host("localhost."));
    assert!(is_loopback_host("tenant.localhost."));
    assert!(is_loopback_ip("127.0.0.1."));

    assert!(!is_public_routable_host("2002:7f00:0001::"));
    assert!(!is_public_routable_host("2002:a9fe:a9fe::"));
    assert!(!is_public_routable_host("64:ff9b::7f00:1"));
    assert!(!is_public_routable_host("64:ff9b::a9fe:a9fe"));
    assert!(!is_public_routable_host("2001:0:0:0:0:0:80ff:fffe"));
    assert!(!is_loopback_ip("2002:7f00:0001::"));
    assert!(!is_loopback_ip("64:ff9b::7f00:1"));

    let representations = [
        "2001:db8::1",
        "2001:DB8::1",
        "2001:0db8::1",
        "2001:db8:0::1",
        "[2001:db8::1]",
        "[2001:db8::1]:443",
    ];
    let canonicals: HashSet<String> = representations
        .iter()
        .map(|r| classify_host(r).canonical)
        .collect();
    assert_eq!(canonicals.len(), 1);
}
