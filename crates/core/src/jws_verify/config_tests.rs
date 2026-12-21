//! 検証部の設定の型の試験（SIGN-5・SIGN-6。〔モック〕）。件数の負の試験は 3/8 以降。

use super::*;

const ISS: &str = "https://issuer.example";

fn cfg(kind: TokenKind, alg: SigningAlg) -> VerifierConfig {
    VerifierConfig::new(
        VerifyIssuer::new(ISS).unwrap(),
        VerifyAudience::new("svc-a").unwrap(),
        kind,
        alg,
    )
}

#[test]
fn accepts_all_kinds_and_algs() {
    // 前提: 種別 3 × 方式 2。期待: 渡した方式と typ がそのまま読める（SIGN-5・SIGN-9）。
    for kind in TokenKind::ALL {
        for alg in SigningAlg::ALL {
            let c = cfg(kind, alg);
            assert_eq!(c.alg(), alg);
            assert_eq!(c.kind(), kind);
            assert_eq!(c.expected_typ(), kind.typ());
            assert_eq!(c.issuer().as_str(), ISS);
            assert_eq!(c.audience().as_str(), "svc-a");
        }
    }
    assert_eq!(cfg(TokenKind::Id, SigningAlg::Es256).expected_typ(), "JWT");
    assert_eq!(
        cfg(TokenKind::Access, SigningAlg::Es256).expected_typ(),
        "at+jwt"
    );
    assert_eq!(
        cfg(TokenKind::Logout, SigningAlg::Es256).expected_typ(),
        "logout+jwt"
    );
}

#[test]
fn issuer_rejections_and_positive_control() {
    // 陽性対照: 正しい https の値は受理される。
    assert!(VerifyIssuer::new("https://a.example/path").is_ok());
    for bad in [
        "",
        "https://",
        "http://issuer.example",
        "https://issuer.example/",
        " https://issuer.example",
        "https://issuer.example ",
        "https://iss uer.example",
        "issuer.example",
        "https:///path",
        "https:///",
        "https://issuer.example?x=1",
        "https://issuer.example/p#frag",
        "https://user@issuer.example",
        "https://issuer.example/p@q",
        "https://issuer.\u{7}example",
        "https://issuer.example\n",
    ] {
        assert_eq!(
            VerifyIssuer::new(bad),
            Err(VerifierConfigRejected::IssuerInvalid),
            "{bad:?}"
        );
    }
}

#[test]
fn audience_rejects_empty() {
    assert!(VerifyAudience::new("x").is_ok());
    assert_eq!(
        VerifyAudience::new(""),
        Err(VerifierConfigRejected::AudienceEmpty)
    );
}

#[test]
fn rejection_debug_does_not_echo_input() {
    // SECR-23 の向き: 誤りは入力の値を運ばない。
    let secret_like = "http://leak-marker.example";
    let e = VerifyIssuer::new(secret_like).unwrap_err();
    let dbg = format!("{e:?}");
    assert_eq!(dbg, "IssuerInvalid");
    assert!(!dbg.contains("leak-marker"));
}

// SIGN-6: 方式・設定を文字列や既定値から作る道が無い。
assert_not_impl!(VerifierConfig: Default);
assert_not_impl!(VerifierConfig: core::str::FromStr);
assert_not_impl!(SigningAlg: core::str::FromStr);
assert_not_impl!(SigningAlg: Default);
assert_not_impl!(SigningAlg: for<'a> TryFrom<&'a str>);
assert_not_impl!(VerifyIssuer: Default);
assert_not_impl!(VerifyAudience: Default);

/// 本体の走査: 導く経路・検証を外す語の件数。
fn forbidden_hits(src: &str) -> usize {
    const WORDS: [&str; 20] = [
        "impl FromStr",
        "impl Default",
        "impl TryFrom<&str>",
        "Deserialize",
        "SigningAlg::from",
        "skip_",
        "bypass",
        "allow_all",
        "set_alg",
        "from_header",
        "discovery",
        "jwks",
        "values_supported",
        "from_exact_name",
        "from_name",
        "parse_alg",
        "impl From<",
        "FromIterator",
        "Vec<SigningAlg>",
        "[SigningAlg]",
    ];
    // 腕の形（空白の揺れを畳んだ写しで数える）。
    const ARMS: [&str; 2] = ["\"ES256\" =>", "\"RS256\" =>"];
    let lower = src.to_lowercase();
    let flat = src.split_whitespace().collect::<Vec<_>>().join(" ");
    let words: usize = WORDS
        .iter()
        .map(|w| {
            if w.chars().all(|c| c.is_ascii_lowercase()) {
                lower.matches(w).count()
            } else {
                src.matches(w).count()
            }
        })
        .sum();
    words + ARMS.iter().map(|w| flat.matches(w).count()).sum::<usize>()
}

#[test]
fn source_has_no_derivation_path() {
    // 本体の説明文の語は走査対象から外すため、先頭の `//!` 行を除く。
    let src: String = include_str!("../jws_verify.rs")
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let body = src.split("#[cfg(test)]").next().unwrap();
    assert_eq!(forbidden_hits(body), 0);
}

#[test]
fn scan_detects_violations() {
    // 陽性対照: 走査が違反を検出できる。
    assert_eq!(forbidden_hits("impl FromStr for X {}"), 1);
    assert_eq!(
        forbidden_hits("fn skip_verify() {} #[derive(Deserialize)]"),
        2
    );
    assert_eq!(forbidden_hits("fn ok() {}"), 0);
    for bad in [
        "fn Discovery() {}",
        "let u = JWKS_URI;",
        "id_token_signing_alg_values_supported",
        "AllowedAlg::from_exact_name(x)",
        "fn from_name() {}",
        "fn parse_alg() {}",
        "impl From<&str> for X {}",
        "impl FromIterator<A> for X {}",
        "let v: Vec<SigningAlg>;",
        "let v: &[SigningAlg];",
        "match s { \"ES256\" => 1, _ => 2 }",
        "match s { \"RS256\"  =>  1, _ => 2 }",
    ] {
        assert_eq!(forbidden_hits(bad), 1, "{bad}");
    }
    assert_eq!(forbidden_hits("fn header_name(header_alg: &str) {}"), 0);
}
