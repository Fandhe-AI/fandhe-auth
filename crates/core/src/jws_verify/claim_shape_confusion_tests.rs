//! クレームの形の取り違えの拒否の件数（SIGN-11。補助で SIGN-12。TASK-352 の 4/8）。〔モック〕
//! `typ`・署名・`iss`・`aud` が正しく、クレームの形だけが別の種別のトークンを、各区画 100 件で検証する。
//! 受け入れの区画は「アクセストークンの検証部 × {ID の形, Logout の形} × 方式」。ID・Logout の検証部は補助の区画（SIGN-12 は検討中）。
//! ES256 は試験専用 `ring` の実署名・実検証、RS256 は合成の署名と既知の組の口。本番の口は ES256 が TODO(#7172)、RS256 が TODO(#8434)。
//! 通っても SIGN-11・SIGN-12 を確定にしない（ACPT-7）。失敗の表示は区画・方式・件数だけで、トークンを出さない（SECR-23）。
//! 必須を 1 つ欠く・禁止を 1 つ足す行列は `claim_presence_matrix_tests`。

use std::collections::BTreeMap;

use super::claim_sets::{ACCESS_FILL, ID_FILL};
use super::signature_stage::*;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify, key_set_from};
use super::*;
use crate::dpop::base64url;
use crate::jws_issue::test_support::{IssuedRecord, SyntheticRs256, issue_matrix_payloads};

const PER_CELL: usize = 100;
/// アクセストークンの検証部で ID の形（区画 100 件 × 方式 2）のうち nonce 無しの半数。
const ID_SHAPE_MISSING: usize = 2 * PER_CELL / 2;
/// 同 nonce 有りの半数。
const ID_SHAPE_FORBIDDEN: usize = 2 * PER_CELL / 2;
/// Logout の形（区画 100 件 × 方式 2）は全て forbidden_claim。
const LOGOUT_SHAPE_FORBIDDEN: usize = 2 * PER_CELL;
const NOW_MS: i64 = 1_700_000_000_000;
const NOW_S: i64 = NOW_MS / 1000;
const LOGOUT_EVENT: &str = "{\"http://schemas.openid.net/event/backchannel-logout\":{}}";

fn config(kind: TokenKind, alg: SigningAlg) -> VerifierConfig {
    VerifierConfig::new(
        VerifyIssuer::new("https://issuer.example").unwrap(),
        VerifyAudience::new("svc-a").unwrap(),
        kind,
        alg,
    )
}

/// `shape` の種別のクレームの形のペイロード。`n` で決定的に変化させる。
fn payload(shape: TokenKind, n: usize) -> String {
    let aud = if n.is_multiple_of(2) {
        "\"svc-a\"".to_owned()
    } else {
        "[\"other\",\"svc-a\"]".to_owned()
    };
    let fill = match shape {
        TokenKind::Access => ACCESS_FILL.to_owned(),
        TokenKind::Id => {
            let mut s = ID_FILL.to_owned();
            if n % 2 == 1 {
                s.push_str(",\"nonce\":\"x\"");
            }
            if n % 4 == 3 {
                s.push_str(",\"at_hash\":\"x\"");
            }
            s
        }
        TokenKind::Logout => {
            let who = if n % 2 == 1 { "sub" } else { "sid" };
            format!(",\"iat\":1700000000,\"jti\":\"x\",\"{who}\":\"x\",\"events\":{LOGOUT_EVENT}")
        }
    };
    format!(
        "{{\"iss\":\"https://issuer.example\",\"aud\":{aud},\"exp\":{}{fill}}}",
        NOW_S + 600 + n as i64
    )
}

/// 発行の種別とは別の 2 つの種別のうち `which` 番目。
fn other_shape(kind: TokenKind, which: usize) -> TokenKind {
    let others: Vec<_> = TokenKind::ALL.into_iter().filter(|k| *k != kind).collect();
    others[which]
}

fn first(kind: TokenKind, n: usize) -> String {
    payload(other_shape(kind, 0), n)
}

fn second(kind: TokenKind, n: usize) -> String {
    payload(other_shape(kind, 1), n)
}

fn own(kind: TokenKind, n: usize) -> String {
    payload(kind, n)
}

fn parts(token: &str) -> (String, String) {
    let mut it = token.split('.');
    (it.next().unwrap().to_owned(), it.next().unwrap().to_owned())
}

/// 理由の期待値（検証部の種別, 形の種別, n）。禁止を先に照合する。
fn expected(verifier: TokenKind, shape: TokenKind, n: usize) -> &'static str {
    let nonce = n % 2 == 1;
    match (verifier, shape) {
        (TokenKind::Access, TokenKind::Id) | (TokenKind::Logout, TokenKind::Id) => {
            if nonce {
                "forbidden_claim"
            } else {
                "missing_claim"
            }
        }
        _ => "forbidden_claim",
    }
}

struct Fixture {
    keys: VerifyKeySet,
    sets: Vec<Vec<IssuedRecord>>,
    es_v: RingEs256Verify,
    rs_v: ExactRs256Verify,
}

fn fixture() -> Fixture {
    let (jwks, _, _, sets) = issue_matrix_payloads(PER_CELL, &[&first, &second, &own]);
    let known = sets
        .iter()
        .flatten()
        .filter(|r| r.alg == SigningAlg::Rs256)
        .map(|r| {
            let (h, p) = parts(r.token.expose());
            let s = r.token.expose().rsplit('.').next().unwrap();
            (
                SyntheticRs256::modulus(),
                format!("{h}.{p}").into_bytes(),
                base64url::decode(s.as_bytes()).unwrap(),
            )
        })
        .collect();
    Fixture {
        keys: key_set_from(&jwks),
        sets,
        es_v: RingEs256Verify::new(),
        rs_v: ExactRs256Verify::new(known),
    }
}

fn verify(f: &Fixture, to: TokenKind, r: &IssuedRecord) -> Result<(), VerifyRejection> {
    let ports = VerifyPorts {
        es256: &f.es_v,
        rs256: &f.rs_v,
    };
    config(to, r.alg)
        .allowlist()
        .verify_compact(r.token.expose(), &f.keys, &ports)
        .and_then(|c| config(to, r.alg).check_claims(c, NOW_MS))
        .map(|_| ())
}

/// 陽性対照: 自分の種別の形は、自分の種別の検証部で全段を通る。
fn assert_own_shapes_accepted(f: &Fixture) {
    for r in &f.sets[2] {
        assert!(
            verify(f, r.kind, r).is_ok(),
            "own shape {:?} {:?}",
            r.kind,
            r.alg
        );
    }
}

type Counts = (
    BTreeMap<(usize, usize, usize), usize>,
    BTreeMap<&'static str, usize>,
    usize,
);

/// 検証部の種別が `verifiers` の取り違えを全て検証し、区画ごとの件数と理由を返す。
fn run_confusion(f: &Fixture, verifiers: &[TokenKind]) -> Counts {
    let mut cells = BTreeMap::new();
    let mut reasons: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut want: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut accepted = 0usize;
    let (es0, rs0) = (f.es_v.calls.get(), f.rs_v.calls.get());
    let mut tried = (0usize, 0usize);
    for (which, set) in f.sets[..2].iter().enumerate() {
        for v in verifiers {
            let from: Vec<_> = set.iter().filter(|r| r.kind == *v).collect();
            for (i, r) in from.iter().enumerate() {
                let n = i / 2;
                let shape = other_shape(*v, which);
                // typ は発行の種別（検証部と同じ）で一致している。署名の段まで届く。
                match verify(f, *v, r) {
                    Ok(()) => accepted += 1,
                    Err(e) => {
                        let want_reason = expected(*v, shape, n);
                        assert_eq!(
                            e.reason(),
                            want_reason,
                            "verifier {v:?} which {which} alg {:?}",
                            r.alg
                        );
                        *reasons.entry(e.reason()).or_default() += 1;
                        *want.entry(want_reason).or_default() += 1;
                    }
                }
                if r.alg == SigningAlg::Es256 {
                    tried.0 += 1;
                } else {
                    tried.1 += 1;
                }
                let vi = TokenKind::ALL.iter().position(|k| k == v).unwrap();
                let ai = SigningAlg::ALL.iter().position(|a| *a == r.alg).unwrap();
                *cells.entry((vi, which, ai)).or_default() += 1;
            }
        }
    }
    assert_eq!(reasons, want, "reason totals");
    // 拒否は署名の段の後（クレームの段）で起きた。
    assert_eq!(f.es_v.calls.get() - es0, tried.0, "es256 port calls");
    assert_eq!(f.rs_v.calls.get() - rs0, tried.1, "rs256 port calls");
    (cells, reasons, accepted)
}

#[test]
fn sign11_access_verifier_rejects_id_and_logout_shapes_100_per_alg() {
    let f = fixture();
    assert_own_shapes_accepted(&f);
    let (cells, reasons, accepted) = run_confusion(&f, &[TokenKind::Access]);
    assert_eq!(accepted, 0, "accepted count");
    assert_eq!(cells.len(), 4, "cells");
    for (c, n) in &cells {
        assert_eq!(*n, PER_CELL, "cell {c:?}");
    }
    let total: usize = reasons.values().sum();
    assert_eq!(total, 4 * PER_CELL);
    // ID の形（which 0）は missing と forbidden の両方、Logout の形（which 1）は forbidden だけ。
    assert_eq!(reasons.get("missing_claim"), Some(&ID_SHAPE_MISSING));
    assert_eq!(
        reasons.get("forbidden_claim"),
        Some(&(ID_SHAPE_FORBIDDEN + LOGOUT_SHAPE_FORBIDDEN))
    );
    assert!(
        reasons
            .keys()
            .all(|k| *k == "forbidden_claim" || *k == "missing_claim")
    );
}

#[test]
fn sign12_id_and_logout_verifiers_reject_other_shapes_100_each() {
    let f = fixture();
    let (cells, reasons, accepted) = run_confusion(&f, &[TokenKind::Id, TokenKind::Logout]);
    assert_eq!(accepted, 0, "accepted count");
    assert_eq!(cells.len(), 8, "cells");
    for (c, n) in &cells {
        assert_eq!(*n, PER_CELL, "cell {c:?}");
    }
    assert_eq!(reasons.values().sum::<usize>(), 8 * PER_CELL);
    assert!(
        reasons
            .keys()
            .all(|k| *k == "forbidden_claim" || *k == "missing_claim")
    );
}

#[test]
fn own_shape_positive_control_and_set_sizes() {
    let f = fixture();
    assert_own_shapes_accepted(&f);
    assert_eq!(f.sets[2].len(), 6 * PER_CELL);
    // 取り違えの形の集合の大きさ（各 6 区画 × 100 件）。形そのものの正しさは陽性対照（own の集合）でだけ確かめる。
    for (which, set) in f.sets[..2].iter().enumerate() {
        assert_eq!(set.len(), 6 * PER_CELL, "set {which}");
    }
}
