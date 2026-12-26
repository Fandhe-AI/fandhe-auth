//! 開発の構成で localhost の http の発行者だけを受ける試験（`TASK-322` 6/6。`OCL-53` の開発側）。
//! 〔モック〕の水準で、通っても `OCL-53` を満たしたことにならない（`ACPT-7`・`CG-2`）。
//! 値は core の `provider_profile` の `oprv73_*`・`dpol32_development_*` と `url_syntax` の
//! `dpol32_port_ok_boundaries` にそろえる。文字・`%XX`・host・port の規則は `url_syntax` の対照表で
//! 突き合わせるが、localhost の判定自体は手でそろえる。

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Out {
    Ok,
    NotHttps,
    NotLocalhost,
}

fn prod(v: &str) -> Out {
    match ExpectedIssuer::new(v) {
        Ok(_) => Out::Ok,
        Err(PolicyRejected::IssuerNotHttps) => Out::NotHttps,
        Err(e) => panic!("unexpected {e:?} value={v}"),
    }
}

fn dev(v: &str) -> Out {
    match ExpectedIssuer::new_development(v) {
        Ok(_) => Out::Ok,
        Err(PolicyRejected::IssuerNotLocalhost) => Out::NotLocalhost,
        Err(e) => panic!("unexpected {e:?} value={v}"),
    }
}

/// 開発の入口だけが受ける（本番の入口は http を拒む）。
const DEV_ONLY: [&str; 13] = [
    "http://localhost",
    "http://a.localhost:3000",
    "HTTP://LOCALHOST",
    "http://LocalHost:18201/realm?x=1",
    "http://localhost:65535",
    "http://localhost:0443",
    "http://localhost?x",
    "http://localhost#f",
    "http://localhost/a@b",
    "http://a.localhost:3000/path",
    "http://A.B.LOCALHOST",
    "http://localhost:1",
    "http://localhost:0065535",
];

/// 両方の入口が拒む（開発の入口でも localhost と判定しない）。
const BOTH_REJECT: [&str; 35] = [
    "http://127.0.0.1",
    "http://[::1]",
    "http://[::1]:80",
    "http://localhost.",
    "http://a.localhost.",
    "http://.localhost",
    "http://a..localhost",
    "http://localhost.example.com",
    "http://examplelocalhost",
    "http://xlocalhost",
    "http://localhost.localdomain",
    "http://u@localhost",
    "http://localhost@evil.example",
    "http://localhost:0",
    "http://localhost:",
    "http://localhost:99999",
    "http://localhost:80:90",
    "http://localhost/a b",
    "http://localhost/a%zz",
    "http://0.0.0.0",
    "ftp://localhost",
    "localhost",
    "http://",
    "http://localhost:000",
    "http://localhost:065536",
    "",
    "http://::1",
    "http://local%68ost",
    "http://\u{ff4c}ocalhost",
    "http://\u{212a}localhost",
    "http://localhost:65536",
    "http://localhost:+80",
    "http://localhost:8a",
    "http://localhost: 80",
    "http://localhost:123456",
];

fn non_loopback_http() -> Vec<&'static str> {
    vec![
        "http://auth.example.com",
        "http://auth.example.com:8080",
        "http://auth.example.com/realm?x=1#f",
        "HTTP://auth.example.com",
        "Http://auth.example.com",
        "http://localhost.example.com",
        "http://examplelocalhost",
        "http://localhost@evil.example",
        "http://user@auth.example.com",
        "http://https://auth.example.com",
        "http://auth.example.com.",
        "http://issuer.example",
        "http://",
        "http:/auth.example.com",
        "http:auth.example.com",
    ]
}

fn build_policy(i: ExpectedIssuer) -> VerifierPolicy {
    VerifierPolicy::new(
        i,
        ExpectedAudience::new(AUD).unwrap(),
        policy_kind(TokenKind::Id),
        vec![AllowedAlg::Es256],
        64,
    )
    .unwrap()
}

#[test]
fn ocl53_switch_table_differs_only_in_http_for_localhost() {
    for v in DEV_ONLY {
        assert_eq!((prod(v), dev(v)), (Out::NotHttps, Out::Ok), "value={v:?}");
    }
    assert_eq!(
        (
            prod("https://localhost:8443"),
            dev("https://localhost:8443")
        ),
        (Out::Ok, Out::Ok)
    );
    assert_eq!(
        (
            prod("https://auth.example.com"),
            dev("https://auth.example.com")
        ),
        (Out::Ok, Out::NotLocalhost)
    );
    for v in BOTH_REJECT {
        assert_eq!(dev(v), Out::NotLocalhost, "value={v:?}");
        assert_eq!(prod(v), Out::NotHttps, "value={v:?}");
    }
}

#[test]
fn ocl53_dev_rejects_non_loopback_http_from_production_table() {
    for v in non_loopback_http() {
        assert_eq!(dev(v), Out::NotLocalhost, "value={v}");
    }
}

#[test]
fn ocl53_dev_rejects_ip_loopback_literals() {
    for v in [
        "http://127.0.0.1",
        "http://127.0.0.1:8080",
        "http://[::1]",
        "http://[::1]:8080",
        "https://127.0.0.1",
        "https://[::1]",
    ] {
        assert_eq!(dev(v), Out::NotLocalhost, "value={v}");
    }
}

#[test]
fn ocl53_dev_counts_accepted_and_rejected() {
    let accepted: Vec<_> = DEV_ONLY
        .iter()
        .copied()
        .chain(["https://localhost:8443"])
        .filter(|v| ExpectedIssuer::new_development(*v).is_ok())
        .collect();
    assert_eq!(accepted.len(), DEV_ONLY.len() + 1);
    for v in &accepted {
        build_policy(ExpectedIssuer::new_development(*v).unwrap());
    }
    let mut built = 0;
    for v in BOTH_REJECT.iter().chain(non_loopback_http().iter()) {
        if let Ok(i) = ExpectedIssuer::new_development(*v) {
            build_policy(i);
            built += 1;
        }
    }
    assert_eq!(built, 0);
}

fn dev_policy(kind: TokenKind) -> VerifierPolicy {
    VerifierPolicy::new(
        ExpectedIssuer::new_development("http://localhost:18201").unwrap(),
        ExpectedAudience::new(AUD).unwrap(),
        policy_kind(kind),
        vec![AllowedAlg::Es256],
        64,
    )
    .unwrap()
}

fn run_dev(alg: &str, entries: Vec<(String, ClaimValue)>) -> Result<AcceptedClaims, Rejection> {
    run_dev_sig(alg, entries, "sig-for-k1")
}

fn run_dev_sig(
    alg: &str,
    entries: Vec<(String, ClaimValue)>,
    signature: &str,
) -> Result<AcceptedClaims, Rejection> {
    let kind = TokenKind::Id;
    let port = KeyBoundPort::new(AllowedAlg::Es256);
    let j = jws_with(alg, Some(kind.typ()), Some("k1"), entries, signature);
    run_with(
        &dev_policy(kind),
        j,
        &[key_for("k1", AllowedAlg::Es256)],
        &port,
        NOW,
    )
}

#[test]
fn ocl53_dev_policy_still_checks_iss_alg_and_signature() {
    let kind = TokenKind::Id;
    let good = || with_claim(kind, "iss", Some(s("http://localhost:18201")));
    assert!(run_dev("ES256", good()).is_ok());
    // iss は文字列の完全一致で、既定の ISS（https）のトークンは拒む。
    assert_eq!(
        run_dev("ES256", claims(kind)).unwrap_err(),
        Rejection::IssMismatch
    );
    assert_eq!(
        run_dev("RS256", good()).unwrap_err(),
        Rejection::AlgNotAllowed
    );
    assert_eq!(
        run_dev("HS256", good()).unwrap_err(),
        Rejection::AlgNotAllowed
    );
    // 偽の口は `sig-for-k1` 以外を拒む。開発の入口でも署名の検証は外れない。
    assert_eq!(
        run_dev_sig("ES256", good(), "sig-for-other").unwrap_err(),
        Rejection::BadSignature
    );
}
