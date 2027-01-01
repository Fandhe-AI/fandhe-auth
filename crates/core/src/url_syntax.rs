//! URL の最小限の構文検査の共有部品（`dpop::htu`・`client_registry` の `backchannel_logout` と `redirect_uri`・
//! `provider_profile`・`external_login` が使う）。
//! 名前解決も接続もしない（`HOST-7`）。
//!
//! `char_ok`・`host_ok`・`percent_encoding_ok`・`port_ok` の写しが client の `url_syntax` にある（`LIB-16`）。
//! 変えるときは、両方の実装と対照表（`shared_cases.txt`）を同じ変更でそろえる。

#[cfg(test)]
mod shared_cases_tests;

/// URL に現れてよい文字（ASCII の可視文字から URL で使えない記号を除く）。
pub(crate) fn char_ok(b: u8) -> bool {
    b.is_ascii_graphic()
        && !matches!(
            b,
            b'\\' | b'"' | b'<' | b'>' | b'^' | b'`' | b'{' | b'|' | b'}'
        )
}

/// ドット区切りの各ラベルが英数字とハイフンだけの空でない host（末尾のドットは認めない）。
pub(crate) fn host_ok(host: &str) -> bool {
    !host.is_empty()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// 全ての `%` の後に 2 桁の 16 進数が続く（パーセントエンコーディングの構文。RFC 3986 の 2.1）。
pub(crate) fn percent_encoding_ok(s: &str) -> bool {
    let b = s.as_bytes();
    b.iter().enumerate().all(|(i, &c)| {
        c != b'%'
            || b.get(i + 1..i + 3)
                .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit))
    })
}

/// URL の実装が `.`・`..` と読んで畳む path の区切りか（`%2e` の形を含む。WHATWG URL）。
/// 外向き通信の宛先の許可リストと発行者の形の検査が使う。client に写しは無い。
pub(crate) fn is_dot_segment(segment: &str) -> bool {
    [".", "..", "%2e", ".%2e", "%2e.", "%2e%2e"]
        .iter()
        .any(|dot| segment.eq_ignore_ascii_case(dot))
}

/// authority（`//` の後から最初の `/`・`?`・`#` の手前まで）と、そこから後ろを分ける。
pub(crate) fn split_authority(rest: &str) -> (&str, &str) {
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    rest.split_at(end)
}

/// authority に `@` があればユーザー情報つき。host・port の解析より前に判定する。
pub(crate) fn has_userinfo(authority: &str) -> bool {
    authority.contains('@')
}

/// authority を最初の `:` で host と port に分ける。角括弧の形（IPv6 リテラル）は `None`。
pub(crate) fn split_host_port(authority: &str) -> Option<(&str, Option<&str>)> {
    if authority.starts_with('[') {
        return None;
    }
    Some(match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    })
}

/// port。数字だけで 1〜65535。先頭ゼロは有効な表記として認める（`0443` は 443）。
pub(crate) fn port_ok(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_digit())
        && s.trim_start_matches('0').len() <= 5
        && s.parse::<u16>().is_ok_and(|p| p != 0)
}

/// URL を scheme と `:` の後ろに分ける。
///
/// 空・使えない文字（[`char_ok`]）を含む値・`:` の無い値・scheme の形でない値は `None`。client に写しは無い。
pub(crate) fn split_scheme(raw: &str) -> Option<(&str, &str)> {
    if raw.is_empty() || !raw.bytes().all(char_ok) {
        return None;
    }
    let (scheme, rest) = raw.split_once(':')?;
    let mut sb = scheme.bytes();
    let first_ok = sb.next().is_some_and(|b| b.is_ascii_alphabetic());
    if !first_ok || !sb.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) {
        return None;
    }
    Some((scheme, rest))
}

/// 登録の URL の authority の形。ユーザー情報は認めず、IPv6 リテラルと host の末尾のドット 1 つ（絶対形の FQDN）は認める。
/// client に写しは無い。
pub(crate) fn authority_ok(authority: &str) -> bool {
    if authority.is_empty() || has_userinfo(authority) {
        return false;
    }
    if let Some(inner) = authority.strip_prefix('[') {
        let Some(close) = inner.find(']') else {
            return false;
        };
        if inner[..close].parse::<core::net::Ipv6Addr>().is_err() {
            return false;
        }
        return match inner[close + 1..].strip_prefix(':') {
            Some(p) => port_ok(p),
            None => close + 1 == inner.len(),
        };
    }
    let Some((host, port)) = split_host_port(authority) else {
        return false;
    };
    host_ok(host.strip_suffix('.').unwrap_or(host)) && port.is_none_or(port_ok)
}

/// クエリ・フラグメント・userinfo の無い `https` の URL の形（外部ログインの接続の認可の宛先と戻り先）。
/// userinfo と空のホストは `host_ok`・`port_ok` で落ちる。IPv6 リテラルと末尾のドットのホストは受けない。
/// 接続の登録の検査（`connection_check`）と認可要求の URL の照合（`authorization_url`）が使う。client に写しは無い。
pub(crate) fn https_endpoint_ok(endpoint: &str) -> bool {
    let Some(rest) = endpoint.strip_prefix("https://") else {
        return false;
    };
    let (authority, _) = split_authority(rest);
    endpoint.bytes().all(char_ok)
        && !endpoint.contains(['?', '#'])
        && percent_encoding_ok(endpoint)
        && split_host_port(authority)
            .is_some_and(|(host, port)| host_ok(host) && port.is_none_or(port_ok))
}

#[cfg(test)]
mod authority_tests {
    use super::*;

    #[test]
    fn dpol32_split_authority_cuts_at_first_delimiter() {
        assert_eq!(split_authority("a.b/x?y"), ("a.b", "/x?y"));
        assert_eq!(split_authority("a.b?y/x"), ("a.b", "?y/x"));
        assert_eq!(split_authority("a.b#f"), ("a.b", "#f"));
        assert_eq!(split_authority("a.b"), ("a.b", ""));
    }

    #[test]
    fn dpol32_has_userinfo_detects_at() {
        assert!(has_userinfo("u@h"));
        assert!(!has_userinfo("h:80"));
    }

    #[test]
    fn dpol32_split_host_port_cases() {
        assert_eq!(split_host_port("[::1]:80"), None);
        assert_eq!(split_host_port("h"), Some(("h", None)));
        assert_eq!(split_host_port("h:80"), Some(("h", Some("80"))));
        assert_eq!(split_host_port("h:80:90"), Some(("h", Some("80:90"))));
        assert_eq!(split_host_port("h:"), Some(("h", Some(""))));
    }

    #[test]
    fn dpol32_https_endpoint_shape() {
        for ok in [
            "https://idp.example",
            "https://idp.example/authorize",
            "https://idp.example:8443/a%20b/",
        ] {
            assert!(https_endpoint_ok(ok), "{ok}");
        }
        for ng in [
            "",
            "https://",
            "http://idp.example/a",
            "HTTPS://idp.example/a",
            "com.example.app:/callback",
            "https://idp.example/a?x=1",
            "https://idp.example/a?",
            "https://idp.example/a#f",
            "https://idp.example/a#",
            "https://user@idp.example/a",
            "https://@idp.example/a",
            "https:///a",
            "https://idp.example./a",
            "https://[::1]/a",
            "https://idp.example:0/a",
            "https://idp.example:/a",
            "https://idp.example/a%2",
            "https://idp.example/a b",
            "https://idp.example\\@evil.example/a",
            " https://idp.example/a",
            "https://idp.example/a\n",
        ] {
            assert!(!https_endpoint_ok(ng), "{ng:?}");
        }
    }

    #[test]
    fn dpol32_port_ok_boundaries() {
        for ok in ["1", "0443", "65535", "0065535"] {
            assert!(port_ok(ok), "{ok}");
        }
        for ng in [
            "", "0", "000", "65536", "065536", "+80", "8a", " 80", "123456",
        ] {
            assert!(!port_ok(ng), "{ng}");
        }
    }
}
