//! D9: `htu` を正規化してから信頼する公開 URL と比べる（AGCR-19）。
//!
//! 入力は [`SignedProof`] だけで、署名の検証（D7）より前には呼べない（AGCR-17）。
//! 正規化は scheme と host の小文字化、既定ポートの省略、query と fragment の無視の 4 つに限る。
//! userinfo つきは拒否する。path は畳まない（末尾のスラッシュ・`.`/`..`・percent・大文字小文字はそのまま）。
//! 公開 URL の値と取得は組込み先が持つ（CSRF-40・CSRF-48。移管済み。実行は組込み先）。ここは渡された値と比べるだけである。
//! 外す引数・設定・feature は作らない（DPOL-30〜DPOL-32・CSRF-7）。通ったことは proof の受理ではない（ACPT-7）。
//!
//! 安全側の追加（scheme の限定・port と host と文字集合の拒否・空 path と `/` の区別）は人の確認待ち
//! （TASK-431・AGCR-29）。自前の解析で、確認済みではない。

use core::fmt;

use super::DpopError;
use super::signature::SignedProof;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Http,
    Https,
}

/// 正規化した URL。`Debug` は値を出さない（AGCR-27）。
#[derive(Clone, PartialEq, Eq)]
pub(super) struct NormalizedHtu {
    scheme: Scheme,
    host: String,
    port: Option<u16>,
    path: String,
}

impl fmt::Debug for NormalizedHtu {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NormalizedHtu")
    }
}

pub(super) fn char_ok(b: u8) -> bool {
    b.is_ascii_graphic()
        && !matches!(
            b,
            b'\\' | b'"' | b'<' | b'>' | b'^' | b'`' | b'{' | b'|' | b'}'
        )
}

fn host_ok(host: &str) -> bool {
    !host.is_empty()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn parse_port(s: &str) -> Option<u16> {
    if s.is_empty() || s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) || s.len() > 5 {
        return None;
    }
    s.parse::<u16>().ok().filter(|p| *p != 0)
}

/// `raw` を正規化する。解釈できない値・userinfo つきは `None`（fail closed）。
pub(super) fn normalize(raw: &str) -> Option<NormalizedHtu> {
    if raw.is_empty() || !raw.bytes().all(char_ok) {
        return None;
    }
    let (scheme_str, rest) = raw.split_once(':')?;
    let mut sb = scheme_str.bytes();
    if !sb.next()?.is_ascii_alphabetic()
        || !sb.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let scheme = match scheme_str.to_ascii_lowercase().as_str() {
        "http" => Scheme::Http,
        "https" => Scheme::Https,
        _ => return None,
    };
    let rest = rest.strip_prefix("//")?;
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(auth_end);
    if authority.contains('@') {
        return None;
    }
    let (host, port_str) = if let Some(inner) = authority.strip_prefix('[') {
        let close = inner.find(']')?;
        let lit = &inner[..close];
        if lit.parse::<core::net::Ipv6Addr>().is_err() {
            return None;
        }
        let after = &inner[close + 1..];
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p),
            None if after.is_empty() => None,
            None => return None,
        };
        (format!("[{}]", lit.to_ascii_lowercase()), port)
    } else {
        let (h, p) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if !host_ok(h) {
            return None;
        }
        (h.to_ascii_lowercase(), p)
    };
    let port = match port_str {
        Some(p) => Some(parse_port(p)?),
        None => None,
    };
    let default = match scheme {
        Scheme::Http => 80,
        Scheme::Https => 443,
    };
    let port = port.filter(|p| *p != default);
    let path_end = tail.find(['?', '#']).unwrap_or(tail.len());
    Some(NormalizedHtu {
        scheme,
        host,
        port,
        path: tail[..path_end].to_string(),
    })
}

/// D9: `htu` を正規化し、同じく正規化した `trusted_public_url`（組込み先が渡す信頼する公開 URL）と比べる。
///
/// どちらかが正規化できない場合と不一致は [`DpopError::Htu`]。
pub(crate) fn check_htu(signed: &SignedProof, trusted_public_url: &str) -> Result<(), DpopError> {
    match (
        normalize(signed.claims().htu()),
        normalize(trusted_public_url),
    ) {
        (Some(a), Some(b)) if a == b => Ok(()),
        _ => Err(DpopError::Htu),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> NormalizedHtu {
        normalize(s).expect(s)
    }

    #[test]
    fn agcr_19_four_normalizations() {
        assert_eq!(n("HTTPS://Example.TEST/t"), n("https://example.test/t"));
        assert_eq!(n("https://example.test:443/t"), n("https://example.test/t"));
        assert_eq!(n("http://example.test:80/t"), n("http://example.test/t"));
        assert_eq!(
            n("https://example.test/t?a=1#f"),
            n("https://example.test/t")
        );
        assert_eq!(n("https://example.test/t#f"), n("https://example.test/t"));
        assert_ne!(
            n("https://example.test:8443/t"),
            n("https://example.test/t")
        );
        assert_ne!(n("http://example.test:443/t"), n("http://example.test/t"));
        assert_ne!(n("http://example.test/t"), n("https://example.test/t"));
    }

    #[test]
    fn agcr_19_path_is_not_folded() {
        assert_ne!(n("https://h.test/t/"), n("https://h.test/t"));
        assert_ne!(n("https://h.test"), n("https://h.test/"));
        assert_ne!(n("https://h.test/a/../t"), n("https://h.test/t"));
        assert_ne!(n("https://h.test/./t"), n("https://h.test/t"));
        assert_ne!(n("https://h.test/%74"), n("https://h.test/t"));
        assert_ne!(n("https://h.test/T"), n("https://h.test/t"));
    }

    #[test]
    fn agcr_19_rejects_unparsable() {
        for bad in [
            "",
            "https://u@h.test/t",
            concat!("https://u", ":", "p@h.test/t"),
            "ftp://h.test/t",
            "h.test/t",
            "https:/h.test/t",
            "https:h.test",
            "https://",
            "https:///t",
            "https://h.test:/t",
            "https://h.test:0/t",
            "https://h.test:080/t",
            "https://h.test:65536/t",
            "https://h.test:99999999999/t",
            "https://h.test:+1/t",
            "https://h.test./t",
            "https://.h.test/t",
            "https://h..test/t",
            "https://[:::]/t",
            "https://[1:2:3]/t",
            "https://[[::1]]/t",
            "https://[::1%25eth0]/t",
            "https://h%2etest/t",
            "https://h.test/t u",
            "https://h.test/\tt",
            "https://h.test\\@evil/t",
            "https://h.test/t\\x",
            "https://h\u{e9}.test/t",
            "https://[::1/t",
            "https://[]/t",
            "https://[::1]x/t",
            "https://[::1]:/t",
            "https://[zz]/t",
            "1https://h.test",
            "ht tp://h.test",
        ] {
            assert!(normalize(bad).is_none(), "{bad:?}");
        }
    }

    // `@` が query・fragment にあっても userinfo と読まず、host は good のまま。
    #[test]
    fn agcr_19_at_sign_after_authority_is_not_userinfo() {
        assert_eq!(n("https://good?@evil/t"), n("https://good"));
        assert_eq!(n("https://good#@evil"), n("https://good"));
        assert_ne!(n("https://good?@evil"), n("https://evil"));
    }

    #[test]
    fn agcr_19_ipv6_literal() {
        assert_eq!(n("https://[::1]:443/t"), n("https://[::1]/t"));
        assert_eq!(n("https://[ABCD::1]/t"), n("https://[abcd::1]/t"));
        assert_ne!(n("https://[::1]:8443/t"), n("https://[::1]/t"));
    }

    #[test]
    fn agcr_27_debug_hides_value() {
        assert_eq!(format!("{:?}", n("https://secret.test/x")), "NormalizedHtu");
    }
}
