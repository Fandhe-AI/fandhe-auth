//! `fandhe-auth` 発行の 3 種類 × 2 方式の全件受理（SIGN-14。TASK-351 の 6/6）。〔モック〕
//! 発行は本番の選択の経路（`issue_for_client`）で、検証は `typ` の完全一致を含む全段を通す。
//! ES256 は試験専用 `ring` の実署名・実検証、RS256 は合成の署名と既知の組の口（実鍵は `generated_key_tests`）。
//! 件数（1 区画 1,000 件）はこの計画の選択で、spec の指定ではない。通っても SIGN-14 を確定にしない（ACPT-7）。
//! 失敗の表示は種別・方式のラベルと件数だけで、トークンを出さない（SECR-23）。
//! 拒否は `typ_confusion_tests`（SIGN-10）・`external_typ_tests`（SIGN-15）が数える。

use std::collections::{BTreeMap, BTreeSet};

use super::signature_stage::*;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify, key_set_from};
use super::*;
use crate::dpop::base64url;
use crate::jws_issue::test_support::{
    RingEs256, SyntheticRs256, header_fields, registered, test_jwks,
};
use crate::jws_issue::{IssueKey, IssueKeys, issue_for_client};
use crate::rs256_sign::accept_rs256_key;

const NOW_MS: i64 = 1_700_000_000_000;
const PER_CELL: usize = 1000;

fn config(kind: TokenKind, alg: SigningAlg) -> VerifierConfig {
    VerifierConfig::new(
        VerifyIssuer::new("https://issuer.example").unwrap(),
        VerifyAudience::new("svc-a").unwrap(),
        kind,
        alg,
    )
}

/// `iss`・`aud`・`exp` を設定と一致させたペイロード（`aud` は文字列と配列の両方の形）。
fn payload(kind: TokenKind, n: usize) -> String {
    let aud = if n.is_multiple_of(2) {
        "\"svc-a\""
    } else {
        "[\"other\",\"svc-a\"]"
    };
    format!(
        "{{\"iss\":\"https://issuer.example\",\"aud\":{aud},\"exp\":{}{}}}",
        NOW_MS / 1000 + 600 + n as i64,
        super::claim_sets::kind_fill(kind)
    )
}

/// 期待の綴りは表を引かず、リテラルで持つ（発行側と検証側が同じ表を共有するため）。
fn want_typ(kind: TokenKind) -> &'static str {
    match kind {
        TokenKind::Id => "JWT",
        TokenKind::Access => "at+jwt",
        TokenKind::Logout => "logout+jwt",
    }
}

fn kind_label(kind: TokenKind) -> &'static str {
    match kind {
        TokenKind::Id => "id",
        TokenKind::Access => "access",
        TokenKind::Logout => "logout",
    }
}

fn alg_label(alg: SigningAlg) -> &'static str {
    match alg {
        SigningAlg::Es256 => "es256",
        SigningAlg::Rs256 => "rs256",
    }
}

#[test]
fn sign14_issued_three_kinds_by_two_algs_are_all_accepted() {
    let (es, rs) = (RingEs256::new(), SyntheticRs256::new());
    let rs_key = accept_rs256_key(&rs).expect("3072 bit");
    let (es_reg, rs_reg) = (
        registered("es-test-key.1", SigningAlg::Es256),
        registered("rs-test-key.1", SigningAlg::Rs256),
    );
    let keys = IssueKeys::new(
        IssueKey::es256(&es_reg, &es).expect("es"),
        IssueKey::rs256(&rs_reg, &rs_key).expect("rs"),
    )
    .expect("keys");
    let jwks = test_jwks(&es, es_reg.kid(), rs_reg.kid());
    let set = key_set_from(&jwks);
    let es_verify = RingEs256Verify::new();

    let mut cells: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    let mut rejected: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut issued_outside = 0usize;
    let mut typs: BTreeSet<String> = BTreeSet::new();
    let (mut es_calls, mut rs_calls) = (0usize, 0usize);

    for alg in SigningAlg::ALL {
        for kind in TokenKind::ALL {
            let cfg = config(kind, alg);
            for n in 0..PER_CELL {
                let token = issue_for_client(kind, Some(alg), &keys, payload(kind, n).as_bytes())
                    .expect("issue");
                let compact = token.expose();
                match header_fields(compact) {
                    Some(h) if h.typ == want_typ(kind) && h.alg == alg.header_name() => {
                        typs.insert(h.typ);
                    }
                    _ => issued_outside += 1,
                }
                let rs_verify = match alg {
                    SigningAlg::Es256 => ExactRs256Verify::new(vec![]),
                    SigningAlg::Rs256 => {
                        let (input, sig) = compact.rsplit_once('.').expect("3 parts");
                        let sig = base64url::decode(sig.as_bytes()).expect("sig b64");
                        ExactRs256Verify::new(vec![(
                            SyntheticRs256::modulus(),
                            input.as_bytes().to_vec(),
                            sig,
                        )])
                    }
                };
                let ports = VerifyPorts {
                    es256: &es_verify,
                    rs256: &rs_verify,
                };
                let res = cfg
                    .allowlist()
                    .verify_compact(compact, &set, &ports)
                    .and_then(|c| cfg.check_claims(c, NOW_MS));
                rs_calls += rs_verify.calls.get();
                match res {
                    Ok(c) => {
                        assert_eq!(
                            c.alg(),
                            alg,
                            "kind {} alg {}",
                            kind_label(kind),
                            alg_label(alg)
                        );
                        *cells.entry((kind_label(kind), alg_label(alg))).or_default() += 1;
                    }
                    Err(e) => *rejected.entry(e.reason()).or_default() += 1,
                }
            }
        }
    }
    es_calls += es_verify.calls.get();

    assert_eq!(rejected, BTreeMap::new(), "rejected by reason");
    assert_eq!(issued_outside, 0, "issued outside the expected header");
    assert_eq!(cells.len(), 6);
    for ((k, a), n) in &cells {
        assert_eq!(*n, PER_CELL, "kind {k} alg {a}");
    }
    assert_eq!(cells.values().sum::<usize>(), 6 * PER_CELL);
    // 署名の段まで実際に届いた（空振りで 0 件にならない）。
    assert_eq!(es_calls, 3 * PER_CELL, "es256 verify calls");
    assert_eq!(rs_calls, 3 * PER_CELL, "rs256 verify calls");
    assert_eq!(
        typs,
        BTreeSet::from(["JWT", "at+jwt", "logout+jwt"].map(str::to_owned))
    );
}
