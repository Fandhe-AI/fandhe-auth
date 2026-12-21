//! 検証部の間の一致（TASK-353 の 8/8・SIGN-5・SIGN-17）の client 側。種別 3 × 方式 2 × 13 件の判定を、
//! core と同一の対照表（`cross_verifier_cases.txt`）と突き合わせる。表の同一性は core の結合試験が確かめる。
//! 相手は `for_test` と偽の口で、合格しても SIGN-17 を確定にしない（ACPT-7）。

use super::*;

const TABLE: &str = include_str!("cross_verifier_cases.txt");

fn table() -> Vec<(&'static str, &'static str)> {
    TABLE
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.split_once(' ').expect("case line"))
        .collect()
}

/// 表の case_id を判定に写す。受理は `accept`、拒否は理由の綴り。
fn judge(kind: TokenKind, alg: AllowedAlg, case: &str) -> String {
    let other = other_alg(alg);
    let mut header_alg = alg_name(alg).to_owned();
    let mut key = key_for("k1", alg);
    let mut sig = "sig-for-k1".to_owned();
    let mut entries = claims(kind);
    let mut port_alg = alg;
    let mut now = NOW;
    match case {
        "valid" => {}
        "alg_none" => "none".clone_into(&mut header_alg),
        "alg_hs256" => "HS256".clone_into(&mut header_alg),
        "alg_rewritten" => alg_name(other).clone_into(&mut header_alg),
        "alg_outside_allowlist" => {
            alg_name(other).clone_into(&mut header_alg);
            key = key_for("k1", other);
            port_alg = other;
        }
        "key_alg_mismatch" => key = key_for("k1", other),
        "unknown_kid" => key = key_for("other", alg),
        "foreign_signature" => "sig-for-other".clone_into(&mut sig),
        "iss_mismatch" => entries = with_claim(kind, "iss", Some(s("https://other.example"))),
        "aud_mismatch" => entries = with_claim(kind, "aud", Some(s("other"))),
        "expired_past" => entries = with_claim(kind, "exp", Some(ClaimValue::Int(NOW - 1))),
        "exp_equal_now" => entries = with_claim(kind, "exp", Some(ClaimValue::Int(NOW))),
        "exp_one_second_ahead" => {
            entries = with_claim(kind, "exp", Some(ClaimValue::Int(NOW)));
            now = NOW - 1;
        }
        other => panic!("unknown case id {other}"),
    }
    let jws = jws_with(&header_alg, Some(kind.typ()), Some("k1"), entries, &sig);
    let port = KeyBoundPort::new(port_alg);
    // 許可する方式は登録の 1 つだけ（core の許可リストと同じ形）。
    match run_with(&policy_with(kind, vec![alg]), jws, &[key], &port, now) {
        Ok(_) => "accept".to_owned(),
        Err(r) => r.as_str().to_owned(),
    }
}

#[test]
fn client_matches_cross_verifier_table_for_every_pair() {
    let rows = table();
    assert_eq!(rows.len(), 13);
    let mut checked = 0;
    let mut differing = Vec::new();
    for kind in KINDS {
        for alg in ALGS {
            for (case, want) in &rows {
                checked += 1;
                if judge(kind, alg, case) != *want {
                    differing.push(format!("{kind:?} {alg:?} {case}"));
                }
            }
        }
    }
    assert_eq!(checked, 78);
    assert!(differing.is_empty(), "differing pairs: {differing:?}");
}
