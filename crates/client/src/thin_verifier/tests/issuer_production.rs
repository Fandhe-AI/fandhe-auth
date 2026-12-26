//! 本番の構成で http の発行者を拒む試験（`TASK-322` 5/6。`OCL-53` の本番側）。
//! 〔モック〕の水準で、通っても `OCL-53` を満たしたことにならない（`ACPT-7`・`CG-2`）。
//! 開発の構成（localhost の http）は 6/6 が持つ。本番の入口 `ExpectedIssuer::new` は http を全て拒む。

use super::*;

/// loopback 以外の http の発行者（架空の値）。
const NON_LOOPBACK_HTTP: [&str; 15] = [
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
];

/// 本番の入口は loopback の http も拒む。6/6 は `new` を緩めず別の入口で localhost だけを足す想定
/// （127.0.0.1・[::1] は 6/6 でも拒む。`OCL-53` の `D-2026-12-12-16` の追記）。
const LOOPBACK_HTTP: [&str; 4] = [
    "http://localhost",
    "http://a.localhost:3000",
    "http://127.0.0.1",
    "http://[::1]",
];

fn all_rejected() -> Vec<&'static str> {
    NON_LOOPBACK_HTTP
        .iter()
        .chain(LOOPBACK_HTTP.iter())
        .copied()
        .collect()
}

#[test]
fn ocl53_non_loopback_http_issuer_is_rejected_in_production() {
    let mut rejected = 0;
    for v in NON_LOOPBACK_HTTP {
        assert_eq!(
            ExpectedIssuer::new(v).unwrap_err(),
            PolicyRejected::IssuerNotHttps,
            "value={v}"
        );
        rejected += 1;
    }
    assert_eq!(rejected, NON_LOOPBACK_HTTP.len());
}

#[test]
fn ocl53_loopback_http_is_also_rejected_by_production_constructor() {
    for v in LOOPBACK_HTTP {
        assert_eq!(
            ExpectedIssuer::new(v).unwrap_err(),
            PolicyRejected::IssuerNotHttps,
            "value={v}"
        );
    }
}

#[test]
fn ocl53_rejected_issuer_creates_no_policy() {
    let values = all_rejected();
    let mut policies = 0;
    for v in &values {
        if let Ok(i) = ExpectedIssuer::new(*v) {
            VerifierPolicy::new(
                i,
                ExpectedAudience::new(AUD).unwrap(),
                policy_kind(TokenKind::Id),
                vec![AllowedAlg::Es256],
                64,
            )
            .unwrap();
            policies += 1;
        }
    }
    assert_eq!(policies, 0, "of={}", values.len());
}

#[test]
fn ocl53_https_issuer_builds_policy() {
    let mut built = 0;
    for v in std::iter::once(ISS.to_string()).chain(
        NON_LOOPBACK_HTTP
            .iter()
            .take(2)
            .map(|v| v.replacen("http://", "https://", 1)),
    ) {
        let i = ExpectedIssuer::new(v.clone()).unwrap_or_else(|_| panic!("value={v}"));
        VerifierPolicy::new(
            i,
            ExpectedAudience::new(AUD).unwrap(),
            policy_kind(TokenKind::Id),
            vec![AllowedAlg::Es256],
            64,
        )
        .unwrap();
        built += 1;
    }
    assert_eq!(built, 3);
}
