//! 名前解決の結果の検査の試験（`HOST-8`。TASK-723）。公開 API だけを使う。
//! 固定の IP の合格は、実物の名前解決・通信の証拠ではない（`ACPT-7`）。

use std::net::IpAddr;

use fandhe_auth_core::outbound_http::{OutboundError, check_plugin_resolution};

/// 公開の範囲の任意の値。外向きの代表に使う（特定の宛先を指す意図は無い。接続はしない）。
const OUTSIDE_V4: &str = "11.0.0.1";
const OUTSIDE_V6: &str = "2000::1";

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[test]
fn host_8_denies_internal_addresses() {
    let denied = [
        // ループバック・リンクローカル・私設
        "127.0.0.0",
        "127.0.0.1",
        "127.255.255.255",
        "169.254.0.0",
        "169.254.255.255",
        "10.0.0.0",
        "10.255.255.255",
        "172.16.0.0",
        "172.31.255.255",
        "192.168.0.0",
        "192.168.255.255",
        // メタデータ
        "169.254.169.254",
        "100.100.100.200",
        "192.0.0.192",
        "168.63.129.16",
        "fd00:ec2::254",
        // 4 種のほかの範囲（`D-2026-12-24-5`）
        "0.0.0.0",
        "0.255.255.255",
        "100.64.0.0",
        "100.127.255.255",
        "192.0.0.0",
        "192.0.0.255",
        "198.18.0.0",
        "198.19.255.255",
        "224.0.0.0",
        "240.0.0.1",
        "255.255.255.255",
        // 文書用の範囲・192.88.99.0/24（`D-2026-12-24-5`）
        "192.0.2.0",
        "192.0.2.255",
        "198.51.100.0",
        "198.51.100.255",
        "203.0.113.0",
        "203.0.113.255",
        "192.88.99.0",
        "192.88.99.255",
        "2001:db8::",
        "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
        "3fff::",
        "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff",
        // IPv6
        "::",
        "::1",
        "fc00::",
        "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "fe80::",
        "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "fec0::",
        "ff02::1",
        // IPv4 射影・互換・NAT64（埋め込まれた IPv4 が外向きでも拒否）
        "::ffff:127.0.0.1",
        "::ffff:11.0.0.1",
        "::11.0.0.1",
        "64:ff9b::11.0.0.1",
        "64:ff9b:1::11.0.0.1",
        "::ffff:0:11.0.0.1",
        // 2000::/3 の外と、その中で除く Teredo を含む 2001::/23・6to4
        "100::1",
        "1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "4000::",
        "2001::",
        "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff",
        "2002::",
        "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    ];
    for text in denied {
        assert_eq!(
            check_plugin_resolution(&[ip(text)]),
            Err(OutboundError::Denied),
            "{text}"
        );
    }
}

#[test]
fn host_8_allows_addresses_just_outside_the_ranges() {
    let allowed = [
        "1.0.0.0",
        "9.255.255.255",
        "11.0.0.0",
        "100.63.255.255",
        "100.128.0.0",
        "126.255.255.255",
        "128.0.0.0",
        "168.63.129.15",
        "168.63.129.17",
        "169.253.255.255",
        "169.255.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "191.255.255.255",
        "192.0.1.0",
        "192.0.1.255",
        "192.0.3.0",
        "192.88.98.255",
        "192.88.100.0",
        "198.51.99.255",
        "198.51.101.0",
        "203.0.112.255",
        "203.0.114.0",
        "192.167.255.255",
        "192.169.0.0",
        "198.17.255.255",
        "198.20.0.0",
        "223.255.255.255",
        OUTSIDE_V4,
        "2000::",
        "2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "2001:200::",
        "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff",
        "2001:db9::",
        "2003::",
        "3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "3fff:1000::",
        "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    ];
    for text in allowed {
        assert_eq!(check_plugin_resolution(&[ip(text)]), Ok(()), "{text}");
    }
    assert_eq!(
        check_plugin_resolution(&[ip(OUTSIDE_V4), ip(OUTSIDE_V6)]),
        Ok(())
    );
}

#[test]
fn host_8_denies_empty_and_mixed_results() {
    assert_eq!(check_plugin_resolution(&[]), Err(OutboundError::Denied));
    let outside = ip(OUTSIDE_V4);
    for inside in [ip("10.0.0.1"), ip("::1")] {
        for addrs in [[inside, outside], [outside, inside]] {
            assert_eq!(
                check_plugin_resolution(&addrs),
                Err(OutboundError::Denied),
                "{addrs:?}"
            );
        }
    }
}
