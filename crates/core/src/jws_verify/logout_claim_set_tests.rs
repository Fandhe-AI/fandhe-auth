//! Logout Token の必須・禁止クレームの集合の試験（TASK-352 の 3/8。集合の持ち主は `RVPG-7`・`RVPG-14`。〔モック〕）。
//! ES256 は試験専用 `ring` の実署名で、署名の段を通したトークンだけを入力にする。件数の行列は `claim_presence_matrix_tests`。
//! 通っても SIGN-12（検討中）を満たしたことにはならない（ACPT-7）。失敗の表示に値を出さない（SECR-23）。

use super::claim_sets::ClaimNameSets;
use super::signature_stage::*;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify, key_set_from};
use super::*;
use crate::jws_issue::test_support::{RingEs256, kid, test_jwks};
use crate::jws_issue::{IssueKey, issue_compact};

const NOW_MS: i64 = 1_700_000_000_000;
const BCL: &str = "\"http://schemas.openid.net/event/backchannel-logout\":{}";

fn config() -> VerifierConfig {
    VerifierConfig::new(
        VerifyIssuer::new("https://issuer.example").unwrap(),
        VerifyAudience::new("svc-a").unwrap(),
        TokenKind::Logout,
        SigningAlg::Es256,
    )
}

fn base() -> Vec<(&'static str, String)> {
    vec![
        ("iss", "\"https://issuer.example\"".into()),
        ("aud", "\"svc-a\"".into()),
        ("exp", (NOW_MS / 1000 + 600).to_string()),
        ("iat", "1700000000".into()),
        ("jti", "\"x\"".into()),
        ("sid", "\"x\"".into()),
        ("events", format!("{{{BCL}}}")),
    ]
}

fn without(name: &str) -> Vec<(&'static str, String)> {
    base().into_iter().filter(|(k, _)| *k != name).collect()
}

fn with(name: &'static str, value: &str) -> Vec<(&'static str, String)> {
    let mut m = without(name);
    m.push((name, value.to_owned()));
    m
}

fn run(members: &[(&str, String)]) -> Result<(), VerifyRejection> {
    let body: Vec<_> = members
        .iter()
        .map(|(k, v)| format!("\"{k}\":{v}"))
        .collect();
    let payload = format!("{{{}}}", body.join(","));
    let es = RingEs256::new();
    let es_kid = kid("es-test-key.1");
    let keys = key_set_from(&test_jwks(&es, &es_kid, &kid("rs-test-key.1")));
    let key = IssueKey::Es256 {
        kid: &es_kid,
        port: &es,
    };
    let token = issue_compact(TokenKind::Logout, &key, payload.as_bytes())
        .expect("issue")
        .expose()
        .to_owned();
    let (ev, rv) = (RingEs256Verify::new(), ExactRs256Verify::new(vec![]));
    let ports = VerifyPorts {
        es256: &ev,
        rs256: &rv,
    };
    let cfg = config();
    let checked = cfg
        .allowlist()
        .verify_compact(&token, &keys, &ports)
        .expect("signature stage passes");
    cfg.check_claims(checked, NOW_MS).map(|_| ())
}

#[test]
fn accepted_shapes() {
    assert_eq!(run(&base()), Ok(()));
    assert_eq!(run(&with("sub", "\"x\"")), Ok(())); // sid も sub も
    let mut sub_only = without("sid");
    sub_only.push(("sub", "\"x\"".into()));
    assert_eq!(run(&sub_only), Ok(()));
    // 他のメンバーを持つ events・入れ子の client_id は当たらない。
    let events = format!("{{{BCL},\"https://example.test/other\":{{\"client_id\":\"x\"}}}}");
    assert_eq!(run(&with("events", &events)), Ok(()));
    assert_eq!(run(&with("ext", "{\"client_id\":\"x\"}")), Ok(()));
}

#[test]
fn each_missing_required_is_missing_claim() {
    for name in ["iss", "aud", "exp", "iat", "jti", "events"] {
        assert_eq!(
            run(&without(name)),
            Err(VerifyRejection::MissingClaim),
            "{name}"
        );
    }
}

#[test]
fn neither_sub_nor_sid_is_missing_claim() {
    assert_eq!(run(&without("sid")), Err(VerifyRejection::MissingClaim));
}

#[test]
fn events_without_the_backchannel_event_is_missing_claim() {
    for events in [
        "{}",
        "{\"https://example.test/other\":{}}",
        "{\"HTTP://schemas.openid.net/event/backchannel-logout\":{}}",
        "{\"http://schemas.openid.net/event/backchannel-logout/\":{}}",
    ] {
        assert_eq!(
            run(&with("events", events)),
            Err(VerifyRejection::MissingClaim),
            "{events}"
        );
    }
}

#[test]
fn each_forbidden_claim_is_forbidden_claim() {
    for name in ["nonce", "scope", "at_hash", "client_id"] {
        let mut m = base();
        m.push((name, "\"x\"".into()));
        assert_eq!(run(&m), Err(VerifyRejection::ForbiddenClaim), "{name}");
    }
}

#[test]
fn forbidden_is_checked_before_missing() {
    let mut m = without("jti");
    m.push(("nonce", "\"x\"".into()));
    assert_eq!(run(&m), Err(VerifyRejection::ForbiddenClaim));
}

#[test]
fn bad_types_are_malformed() {
    let bad = [
        ("events", "\"x\""),
        ("events", "[]"),
        ("events", "null"),
        ("events", "1"),
        ("jti", "\"\""),
        ("jti", "null"),
        ("jti", "1"),
        ("sid", "\"\""),
        ("sid", "null"),
        ("sid", "1"),
        ("iat", "\"1\""),
        ("iat", "null"),
    ];
    for (name, value) in bad {
        assert_eq!(
            run(&with(name, value)),
            Err(VerifyRejection::Malformed),
            "{name}={value}"
        );
    }
    for name in ["sub", "sid"] {
        for value in ["\"\"", "null", "1"] {
            let mut m = base();
            m.retain(|(k, _)| *k != name);
            m.push((name, value.to_owned()));
            m.push(("sub", "\"x\"".into()));
            m.dedup_by_key(|(k, _)| *k);
            let r = run(&m);
            assert_eq!(r, Err(VerifyRejection::Malformed), "{name}={value}");
        }
    }
}

assert_not_impl!(ClaimNameSets: Default);
assert_not_impl!(ClaimNameSets: core::str::FromStr);
