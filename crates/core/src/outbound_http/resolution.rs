//! 名前解決の結果が内部向けでないことの判定（`HOST-8`・`TASK-723`。名前・置き場は〔提案〕で人の確認待ち。`ACPT-7`）。
//!
//! 解決済みの IP を受けて可否を返すだけで、名前解決も接続もしない（`DPOL-1`）。
//! アダプターが呼ぶこと・検査した IP にだけ接続することは、本体からは強制できない。
//! 拒否を外す引数・設定・feature は置かない（`DPOL-32`）。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::OutboundError;

/// 公開の範囲にあるが、仮想マシンの内側の基盤へ届くアドレス。
const PLATFORM_ENDPOINT: Ipv4Addr = Ipv4Addr::new(168, 63, 129, 16);

/// Plugin に渡す口の宛先の名前を解決した結果の全件を受け、送ってよいかを返す。
///
/// 失効の通知の送出には使わない（絞りを掛けない口）。
///
/// - 拒否: ループバック・リンクローカル・私設・クラウドのメタデータ（`HOST-8` の 4 種）。
/// - 〔提案〕の拒否: 名前解決の結果への適用、0.0.0.0/8・100.64.0.0/10・192.0.0.0/24・198.18.0.0/15・224.0.0.0 以上、
///   192.88.99.0/24、文書用の範囲（192.0.2.0/24・198.51.100.0/24・203.0.113.0/24・`2001:db8::/32`・`3fff::/20`）。
/// - 〔提案〕の IPv6: `2000::/3` の外、`2001::/23`・`2002::/16` は通さない。IPv4 射影・互換・既知の接頭辞の NAT64・
///   6to4・Teredo は、埋め込まれた IPv4 の値を見ずに接頭辞で拒否する（外向きの IPv4 でも通さない）。網固有の NAT64 の接頭辞は見分けない（アダプターが拒否する）。
///
/// ```
/// use fandhe_auth_core::outbound_http::{OutboundError, check_plugin_resolution};
/// let inside = [std::net::IpAddr::from([127, 0, 0, 1])];
/// assert_eq!(check_plugin_resolution(&inside), Err(OutboundError::Denied));
/// ```
///
/// # Errors
/// 空か、1 件でも拒否する範囲を含むなら [`OutboundError::Denied`]。IP は誤りに載せない（`SECR-23`）。
pub fn check_plugin_resolution(addrs: &[IpAddr]) -> Result<(), OutboundError> {
    let all_outside = addrs.iter().all(|addr| match addr {
        IpAddr::V4(a) => !is_denied_v4(*a),
        IpAddr::V6(a) => !is_denied_v6(*a),
    });
    if addrs.is_empty() || !all_outside {
        return Err(OutboundError::Denied);
    }
    Ok(())
}

fn is_denied_v4(a: Ipv4Addr) -> bool {
    let [o0, o1, o2, _] = a.octets();
    a.is_private()
        || a.is_loopback()
        || a.is_link_local()
        || o0 == 0
        || (o0 == 100 && o1 & 0xc0 == 64)
        || matches!(
            (o0, o1, o2),
            (192, 0, 0 | 2) | (192, 88, 99) | (198, 51, 100) | (203, 0, 113)
        )
        || (o0 == 198 && o1 & 0xfe == 18)
        || o0 >= 224
        || a == PLATFORM_ENDPOINT
}

/// 通す側で書き、知らない範囲は拒否に倒す。
fn is_denied_v6(a: Ipv6Addr) -> bool {
    let s = a.segments();
    s[0] & 0xe000 != 0x2000
        || (s[0] == 0x2001 && (s[1] < 0x200 || s[1] == 0x0db8))
        || s[0] == 0x2002
        || (s[0] == 0x3fff && s[1] & 0xf000 == 0)
}
