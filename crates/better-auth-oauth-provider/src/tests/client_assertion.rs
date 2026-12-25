//! The unit tests of `private-key-jwt.test.ts`.

use crate::utils::client_assertion::is_private_hostname;

#[test]
fn tells_private_hosts_from_public_ones() {
    for host in [
        "127.0.0.1",
        "10.0.0.1",
        "192.168.1.1",
        "172.16.0.1",
        "169.254.169.254",
        "localhost",
        "::1",
        "[::1]",
        "[fe80::1]",
        "fe80::1",
        "[fd00::1]",
        "[fc00::1]",
        // IPv4 addresses within IPv6 ones.
        "[::ffff:127.0.0.1]",
        "::ffff:127.0.0.1",
        "[::ffff:169.254.169.254]",
        "[::ffff:10.0.0.1]",
        "[::ffff:192.168.1.1]",
        "[::ffff:7f00:1]",
        "[::ffff:a9fe:a9fe]",
        // Tunnels: NAT64 and 6to4.
        "[64:ff9b::7f00:1]",
        "[2002:a9fe:a9fe::]",
        // Carrier-grade NAT.
        "100.64.0.1",
        // Metadata of cloud servers.
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
    ] {
        assert!(is_private_hostname(host), "{host}");
    }
    for host in [
        "fd-services.com",
        "fc-platform.example.com",
        "february.example.com",
        "fe80.example.com",
        "8.8.8.8",
        "1.1.1.1",
        "[::ffff:8.8.8.8]",
    ] {
        assert!(!is_private_hostname(host), "{host}");
    }
}
