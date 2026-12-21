//! `iss`・`aud`・期限切れの拒否の件数の行列（SIGN-5・SIGN-17。TASK-353 の 5/8）。
//! 区分 3 × 種別 3 × 方式 2 × 各 100 件。ES256 は試験専用 `ring` の実署名・実検証、RS256 は合成の署名と既知の組の口〔モック〕。
//! 全て正規に署名したトークンで、署名の段は通り、クレームの段だけが拒む。通っても SIGN-5・SIGN-17 を満たしたことにはならない（ACPT-7）。
//! 失敗の表示は区分名と件数だけで、トークンを出さない（SECR-23）。`exp == now` の境界は `exp_boundary_tests`。

use super::signature_stage::*;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify, key_set_from};
use super::*;
use crate::dpop::base64url;
use crate::jws_issue::test_support::{IssuedRecord, SyntheticRs256, issue_matrix_payloads};

const PER_CELL: usize = 100;
const NOW_MS: i64 = 1_700_000_000_000;
const NOW_S: i64 = NOW_MS / 1000;
const CLASSES: [(&str, VerifyRejection); 3] = [
    ("iss", VerifyRejection::IssMismatch),
    ("aud", VerifyRejection::AudMismatch),
    ("exp", VerifyRejection::Expired),
];

fn config(kind: TokenKind, alg: SigningAlg) -> VerifierConfig {
    VerifierConfig::new(
        VerifyIssuer::new("https://issuer.example").unwrap(),
        VerifyAudience::new("svc-a").unwrap(),
        kind,
        alg,
    )
}

fn cell(r: &IssuedRecord) -> usize {
    TokenKind::ALL.iter().position(|k| *k == r.kind).unwrap() * 2
        + SigningAlg::ALL.iter().position(|a| *a == r.alg).unwrap()
}

fn sig_stage<'t>(
    r: &'t IssuedRecord,
    keys: &VerifyKeySet,
    ports: &VerifyPorts<'_>,
) -> Result<SignatureChecked<'t>, VerifyRejection> {
    config(r.kind, r.alg)
        .allowlist()
        .verify_compact(r.token.expose(), keys, ports)
}

fn aud_ok(n: usize) -> String {
    if n.is_multiple_of(2) {
        "\"svc-a\"".to_owned()
    } else {
        "[\"other\",\"svc-a\"]".to_owned()
    }
}

fn payload(kind: TokenKind, iss: &str, aud: &str, exp: i64) -> String {
    let fill = super::claim_sets::access_fill(kind);
    format!("{{\"iss\":\"{iss}\",\"aud\":{aud},\"exp\":{exp}{fill}}}")
}

fn parts(token: &str) -> (String, String, String) {
    let mut it = token.split('.');
    let mut next = || it.next().unwrap().to_owned();
    (next(), next(), next())
}

#[test]
fn f3_iss_aud_expired_matrix_is_all_rejected_with_distinct_reasons() {
    const GOOD_ISS: &str = "https://issuer.example";
    let good =
        |kind: TokenKind, n: usize| payload(kind, GOOD_ISS, &aud_ok(n), NOW_S + 600 + n as i64);
    let bad_iss = |kind: TokenKind, n: usize| {
        let iss = [
            "https://issuer.example/",
            "https://ISSUER.example",
            "http://issuer.example",
            "https://issuer.example.evil",
            "https://other.example",
        ][n % 5];
        payload(kind, iss, &aud_ok(n), NOW_S + 600 + n as i64)
    };
    let bad_aud = |kind: TokenKind, n: usize| {
        let aud = ["\"svc-b\"", "[\"svc-b\"]", "[]", "\"svc-a2\"", "\"xsvc-a\""][n % 5];
        payload(kind, GOOD_ISS, aud, NOW_S + 600 + n as i64)
    };
    let expired =
        |kind: TokenKind, n: usize| payload(kind, GOOD_ISS, &aud_ok(n), NOW_S - 1 - n as i64);
    let (jwks, _, _, sets) =
        issue_matrix_payloads(PER_CELL, &[&good, &bad_iss, &bad_aud, &expired]);
    let keys = key_set_from(&jwks);

    let known: Vec<_> = sets
        .iter()
        .flatten()
        .filter(|r| r.alg == SigningAlg::Rs256)
        .map(|r| {
            let (h, p, s) = parts(r.token.expose());
            (
                SyntheticRs256::modulus(),
                format!("{h}.{p}").into_bytes(),
                base64url::decode(s.as_bytes()).unwrap(),
            )
        })
        .collect();
    let (es_v, rs_v) = (RingEs256Verify::new(), ExactRs256Verify::new(known));
    let ports = VerifyPorts {
        es256: &es_v,
        rs256: &rs_v,
    };

    // 陽性対照: 正規の 600 件は同じ鍵・口・設定・時刻で両方の段を通る。
    assert_eq!(sets[0].len(), 6 * PER_CELL);
    for r in &sets[0] {
        let checked = sig_stage(r, &keys, &ports).expect("signature stage passes");
        let res = config(r.kind, r.alg).check_claims(checked, NOW_MS);
        assert_eq!(res.map(|c| c.alg()).ok(), Some(r.alg));
    }

    let mut counts = [[0usize; 6]; 3];
    let mut accepted = 0usize;
    for (class, (name, want)) in CLASSES.iter().enumerate() {
        let calls_before = es_v.calls.get() + rs_v.calls.get();
        for r in &sets[class + 1] {
            let checked = sig_stage(r, &keys, &ports)
                .unwrap_or_else(|_| panic!("class {name}: signature stage"));
            let res = config(r.kind, r.alg).check_claims(checked, NOW_MS);
            if res.is_ok() {
                accepted += 1;
            }
            assert_eq!(res.err(), Some(*want), "class {name}");
            counts[class][cell(r)] += 1;
        }
        // 署名の口の呼び出しは署名の段の分だけ（拒否はクレームの段から来た）。
        assert_eq!(
            es_v.calls.get() + rs_v.calls.get() - calls_before,
            6 * PER_CELL,
            "class {name}: port calls"
        );
    }

    assert_eq!(accepted, 0, "accepted count");
    for (class, per_class) in counts.iter().enumerate() {
        assert_eq!(*per_class, [PER_CELL; 6], "class {}", CLASSES[class].0);
        assert_eq!(per_class.iter().sum::<usize>(), 6 * PER_CELL);
    }
    assert_eq!(counts.iter().flatten().sum::<usize>(), 3 * 6 * PER_CELL);
    let reasons: Vec<_> = CLASSES.iter().map(|(_, r)| r.reason()).collect();
    assert_eq!(reasons, ["iss_mismatch", "aud_mismatch", "expired"]);
}
