//! アクセストークン・ID トークンの必須・禁止クレームの集合の試験（SIGN-11・SIGN-12。TASK-352 の 1/8・2/8。〔モック〕）。
//! ES256 は試験専用 `ring` の実署名で、署名の段を通したトークンだけを入力にする。件数の行列は `claim_presence_matrix_tests`。
//! 通っても SIGN-11・SIGN-12（検討中）を満たしたことにはならない（ACPT-7）。失敗の表示に値を出さない（SECR-23）。

use super::claim_sets::{ClaimNameSets, ID_FILL, LOGOUT_FILL, kind_fill};
use super::signature_stage::*;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify, key_set_from};
use super::*;
use crate::access_claims::ACCESS_TOKEN_CLAIM_NAMES;
use crate::jws_issue::test_support::{RingEs256, kid, test_jwks};
use crate::jws_issue::{IssueKey, issue_compact};

const NOW_MS: i64 = 1_700_000_000_000;
const REQUIRED: [&str; 9] = [
    "iss",
    "sub",
    "aud",
    "exp",
    "iat",
    "jti",
    "client_id",
    "scope",
    "sid",
];
const FORBIDDEN: [&str; 3] = ["events", "nonce", "at_hash"];

fn config(kind: TokenKind) -> VerifierConfig {
    VerifierConfig::new(
        VerifyIssuer::new("https://issuer.example").unwrap(),
        VerifyAudience::new("svc-a").unwrap(),
        kind,
        SigningAlg::Es256,
    )
}

/// 9 クレームを (名前, JSON の値) で持つ正常なペイロードの素。
fn full_members() -> Vec<(&'static str, String)> {
    let exp = (NOW_MS / 1000 + 600).to_string();
    vec![
        ("iss", "\"https://issuer.example\"".into()),
        ("sub", "\"x\"".into()),
        ("aud", "\"svc-a\"".into()),
        ("exp", exp),
        ("iat", "1700000000".into()),
        ("jti", "\"x\"".into()),
        ("client_id", "\"x\"".into()),
        ("scope", "\"x\"".into()),
        ("sid", "\"x\"".into()),
    ]
}

fn json(members: &[(&str, String)]) -> String {
    let body: Vec<_> = members
        .iter()
        .map(|(k, v)| format!("\"{k}\":{v}"))
        .collect();
    format!("{{{}}}", body.join(","))
}

/// 設定の種別で発行・署名の段まで通し、クレームの段の結果を返す。
fn run(kind: TokenKind, payload: &str) -> Result<(), VerifyRejection> {
    let es = RingEs256::new();
    let es_kid = kid("es-test-key.1");
    let keys = key_set_from(&test_jwks(&es, &es_kid, &kid("rs-test-key.1")));
    let key = IssueKey::Es256 {
        kid: &es_kid,
        port: &es,
    };
    let token = issue_compact(kind, &key, payload.as_bytes())
        .expect("issue")
        .expose()
        .to_owned();
    let (ev, rv) = (RingEs256Verify::new(), ExactRs256Verify::new(vec![]));
    let ports = VerifyPorts {
        es256: &ev,
        rs256: &rv,
    };
    let cfg = config(kind);
    let checked = cfg
        .allowlist()
        .verify_compact(&token, &keys, &ports)
        .expect("signature stage passes");
    cfg.check_claims(checked, NOW_MS).map(|_| ())
}

fn run_access(members: &[(&str, String)]) -> Result<(), VerifyRejection> {
    run(TokenKind::Access, &json(members))
}

#[test]
fn sets_are_the_literal_sign11_values() {
    let sets = config(TokenKind::Access).claim_sets();
    assert_eq!(sets.names(), (&REQUIRED[..], &FORBIDDEN[..]));
}

#[test]
fn required_set_equals_issued_claim_names() {
    let mut issued = ACCESS_TOKEN_CLAIM_NAMES.to_vec();
    let mut required = REQUIRED.to_vec();
    issued.sort_unstable();
    required.sort_unstable();
    assert_eq!(issued, required);
}

#[test]
fn required_and_forbidden_do_not_overlap() {
    assert!(REQUIRED.iter().all(|n| !FORBIDDEN.contains(n)));
}

#[test]
fn every_kind_has_sets_and_logout_uses_the_logout_definition() {
    // RVPG-7・RVPG-14: Logout の集合は `logout` の定義と同じ。
    for kind in TokenKind::ALL {
        let (required, forbidden) = config(kind).claim_sets().names();
        assert!(required.iter().all(|n| !forbidden.contains(n)));
    }
    let sets = config(TokenKind::Logout).claim_sets();
    assert_eq!(
        sets.names(),
        (
            &["iss", "aud", "exp", "iat", "jti", "events"][..],
            &["nonce", "scope", "at_hash", "client_id"][..]
        )
    );
    assert_eq!(
        sets.extra_names(),
        (
            &["sub", "sid"][..],
            Some("http://schemas.openid.net/event/backchannel-logout")
        )
    );
}

#[test]
fn full_access_token_passes() {
    assert_eq!(run_access(&full_members()), Ok(()));
}

#[test]
fn each_missing_required_claim_is_missing_claim() {
    for name in REQUIRED {
        let m: Vec<_> = full_members()
            .into_iter()
            .filter(|(k, _)| *k != name)
            .collect();
        assert_eq!(run_access(&m), Err(VerifyRejection::MissingClaim), "{name}");
    }
}

#[test]
fn sign11_required_claim_types_null_and_empty_are_malformed() {
    // SIGN-11: iat は整数、sub・jti・client_id・scope・sid は空でない文字列。
    let bad = [
        ("iat", "null"),
        ("iat", "\"1\""),
        ("sub", "null"),
        ("sub", "\"\""),
        ("jti", "\"\""),
        ("client_id", "null"),
        ("scope", "\"\""),
        ("sid", "7"),
    ];
    for (name, value) in bad {
        let m: Vec<_> = full_members()
            .into_iter()
            .map(|(k, v)| {
                if k == name {
                    (k, value.to_owned())
                } else {
                    (k, v)
                }
            })
            .collect();
        assert_eq!(
            run_access(&m),
            Err(VerifyRejection::Malformed),
            "{name}={value}"
        );
    }
}

#[test]
fn each_forbidden_claim_is_forbidden_claim_even_when_null() {
    for name in FORBIDDEN {
        for value in ["\"x\"", "null", "{}", "1"] {
            let mut m = full_members();
            m.push((name, value.to_owned()));
            assert_eq!(
                run_access(&m),
                Err(VerifyRejection::ForbiddenClaim),
                "{name}"
            );
        }
    }
}

#[test]
fn forbidden_is_checked_before_missing() {
    let mut m: Vec<_> = full_members()
        .into_iter()
        .filter(|(k, _)| *k != "sub")
        .collect();
    m.push(("nonce", "\"x\"".into()));
    assert_eq!(run_access(&m), Err(VerifyRejection::ForbiddenClaim));
}

#[test]
fn missing_is_checked_before_iss_mismatch() {
    let mut m: Vec<_> = full_members()
        .into_iter()
        .filter(|(k, _)| *k != "sid")
        .collect();
    m[0].1 = "\"https://other.example\"".into();
    assert_eq!(run_access(&m), Err(VerifyRejection::MissingClaim));
}

#[test]
fn names_are_matched_exactly_case_sensitive() {
    // 大文字の綴りは禁止に当たらない。必須の綴り違いは欠けになる。
    let mut m = full_members();
    m.push(("Nonce", "\"x\"".into()));
    assert_eq!(run_access(&m), Ok(()));
    let mut m = full_members();
    m[1].0 = "Sub";
    assert_eq!(run_access(&m), Err(VerifyRejection::MissingClaim));
}

#[test]
fn logout_with_forbidden_claim_is_forbidden_and_fill_is_logout_fill() {
    let base = format!(
        "{{\"iss\":\"https://issuer.example\",\"aud\":\"svc-a\",\"exp\":{}{LOGOUT_FILL},\"nonce\":\"x\"}}",
        NOW_MS / 1000 + 600
    );
    assert_eq!(
        run(TokenKind::Logout, &base),
        Err(VerifyRejection::ForbiddenClaim)
    );
    assert_eq!(kind_fill(TokenKind::Logout), LOGOUT_FILL);
    assert_eq!(kind_fill(TokenKind::Id), ID_FILL);
}

const ID_REQUIRED: [&str; 6] = ["iss", "sub", "aud", "exp", "iat", "sid"];
const ID_FORBIDDEN: [&str; 4] = ["events", "scope", "client_id", "jti"];

fn id_members() -> Vec<(&'static str, String)> {
    full_members()
        .into_iter()
        .filter(|(k, _)| ID_REQUIRED.contains(k))
        .collect()
}

fn run_id(members: &[(&str, String)]) -> Result<(), VerifyRejection> {
    run(TokenKind::Id, &json(members))
}

#[test]
fn id_sets_are_the_literal_sign12_proposal() {
    // SIGN-12 の PoC の集合を出発点にした〔案〕。人の確認待ち（ACPT-7）。
    let sets = config(TokenKind::Id).claim_sets();
    assert_eq!(sets.names(), (&ID_REQUIRED[..], &ID_FORBIDDEN[..]));
    assert!(ID_REQUIRED.iter().all(|n| !ID_FORBIDDEN.contains(n)));
}

#[test]
fn full_id_token_passes() {
    assert_eq!(run_id(&id_members()), Ok(()));
}

#[test]
fn id_each_missing_required_claim_is_missing_claim() {
    for name in ID_REQUIRED {
        let m: Vec<_> = id_members()
            .into_iter()
            .filter(|(k, _)| *k != name)
            .collect();
        assert_eq!(run_id(&m), Err(VerifyRejection::MissingClaim), "{name}");
    }
}

#[test]
fn id_each_forbidden_claim_is_forbidden_claim() {
    for name in ID_FORBIDDEN {
        let mut m = id_members();
        m.push((name, "\"x\"".into()));
        assert_eq!(run_id(&m), Err(VerifyRejection::ForbiddenClaim), "{name}");
    }
}

#[test]
fn id_nonce_and_at_hash_are_allowed() {
    // OPRV-38: ID トークンの `nonce`・`at_hash` は禁止にしない。件数の確かめは `id_nonce_at_hash_tests`、値の照合は TASK-284・TASK-320。
    let mut m = id_members();
    m.push(("nonce", "\"x\"".into()));
    m.push(("at_hash", "\"x\"".into()));
    assert_eq!(run_id(&m), Ok(()));
}

#[test]
fn id_required_claim_types_are_malformed() {
    let bad = [
        ("sub", "null"),
        ("sub", "\"\""),
        ("sub", "1"),
        ("sid", "null"),
        ("sid", "\"\""),
        ("sid", "7"),
        ("iat", "\"1\""),
        ("iat", "null"),
    ];
    for (name, value) in bad {
        let m: Vec<_> = id_members()
            .into_iter()
            .map(|(k, v)| {
                if k == name {
                    (k, value.to_owned())
                } else {
                    (k, v)
                }
            })
            .collect();
        assert_eq!(
            run_id(&m),
            Err(VerifyRejection::Malformed),
            "{name}={value}"
        );
    }
}

#[test]
fn reasons_and_debug_are_fixed_spellings() {
    assert_eq!(VerifyRejection::MissingClaim.reason(), "missing_claim");
    assert_eq!(VerifyRejection::ForbiddenClaim.reason(), "forbidden_claim");
    assert_eq!(
        format!("{:?}", VerifyRejection::MissingClaim),
        "MissingClaim"
    );
    assert_eq!(
        format!("{:?}", VerifyRejection::ForbiddenClaim),
        "ForbiddenClaim"
    );
    let shown = format!("{:?}", config(TokenKind::Access).claim_sets());
    assert!(!shown.contains("marker"));
}

assert_not_impl!(ClaimNameSets: Default);
assert_not_impl!(ClaimNameSets: core::str::FromStr);
