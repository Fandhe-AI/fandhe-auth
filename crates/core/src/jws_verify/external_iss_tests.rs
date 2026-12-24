//! 外部 IdP の `iss` を持つ JWT の負の試験の入力と、その自己検査（SIGN-63 の (a)。TASK-792 の 3/6）。
//! 入力は `iss` だけが自社の値と違う。検証部に掛けて拒否を確かめる試験は `external_iss_rejection_tests`（4/6）。
//! ES256 は試験専用 `ring` の実署名、RS256 は合成の署名と既知の組の口〔モック〕。合格しても SIGN-63 を確定にしない（ACPT-7）。
//! トークンと鍵は実行時に作る。失敗の表示は case id・種別・方式・件数だけで、トークンを出さない（SECR-23）。

use std::collections::BTreeSet;

use super::signature_stage::VerifyPorts;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify, Triple, key_set_from};
use super::*;
use crate::dpop::base64url;
use crate::jws_issue::test_support::{
    IssuedRecord, SyntheticRs256, TestJwks, issue_matrix_payloads,
};

pub(super) const OWN_ISS: &str = "https://issuer.example";
pub(super) const OWN_AUD: &str = "svc-a";
/// 外部 IdP の役の例示用ドメイン（予約済み）。
const EXTERNAL_HOST: &str = "idp.example.com";
/// （case id, 外部の `iss`）。
pub(super) const CASES: [(&str, &str); 7] = [
    ("host_only", "https://idp.example.com"),
    ("tenant_path", "https://idp.example.com/tenant-a/v2.0"),
    ("realm_path", "https://idp.example.com/realms/main"),
    ("trailing_slash", "https://idp.example.com/"),
    ("no_scheme", "idp.example.com"),
    // 前方一致・部分一致で照合する誤りを見つける値。
    ("own_as_prefix", "https://issuer.example.idp.example.com"),
    ("own_host_in_path", "https://idp.example.com/issuer.example"),
];
/// 種別 × 方式の 1 区画の件数。SIGN-63 に指定は無く、要件の値ではない。
pub(super) const PER_CELL: usize = 2;
pub(super) const NOW_MS: i64 = 1_700_000_000_000;

/// 戻りは (JWKS, 自社の `iss` の対照, `CASES` の順の外部の入力)。同じ添字は `iss` 以外が同じ。
pub(super) type Inputs = (TestJwks, Vec<IssuedRecord>, Vec<Vec<IssuedRecord>>);

fn payload(kind: TokenKind, iss: &str, n: usize) -> String {
    let exp = NOW_MS / 1000 + 600 + n as i64;
    let fill = super::claim_sets::kind_fill(kind);
    format!("{{\"iss\":\"{iss}\",\"aud\":\"{OWN_AUD}\",\"exp\":{exp}{fill}}}")
}

pub(super) fn inputs(per_cell: usize) -> Inputs {
    let builders: Vec<Box<dyn Fn(TokenKind, usize) -> String>> = std::iter::once(OWN_ISS)
        .chain(CASES.iter().map(|(_, iss)| *iss))
        .map(|iss| {
            Box::new(move |kind, n| payload(kind, iss, n))
                as Box<dyn Fn(TokenKind, usize) -> String>
        })
        .collect();
    let refs: Vec<_> = builders.iter().map(Box::as_ref).collect();
    let (jwks, _, _, mut sets) = issue_matrix_payloads(per_cell, &refs);
    let control = sets.remove(0);
    (jwks, control, sets)
}

pub(super) fn config(kind: TokenKind, alg: SigningAlg) -> VerifierConfig {
    VerifierConfig::new(
        VerifyIssuer::new(OWN_ISS).unwrap(),
        VerifyAudience::new(OWN_AUD).unwrap(),
        kind,
        alg,
    )
}

fn part(r: &IssuedRecord, i: usize) -> &str {
    r.token.expose().split('.').nth(i).expect("token part")
}

fn payload_of(r: &IssuedRecord) -> String {
    let bytes = base64url::decode(part(r, 1).as_bytes()).expect("b64");
    String::from_utf8(bytes).expect("utf8")
}

/// RS256 の口〔モック〕に渡す既知の組。
pub(super) fn known_rs256<'a>(records: impl Iterator<Item = &'a IssuedRecord>) -> Vec<Triple> {
    records
        .filter(|r| r.alg == SigningAlg::Rs256)
        .map(|r| {
            (
                SyntheticRs256::modulus(),
                format!("{}.{}", part(r, 0), part(r, 1)).into_bytes(),
                base64url::decode(part(r, 2).as_bytes()).expect("b64"),
            )
        })
        .collect()
}

#[test]
fn sign63_external_iss_cases_are_well_formed() {
    assert!(CASES.len() >= 3, "case count {}", CASES.len());
    let ids: BTreeSet<_> = CASES.iter().map(|(id, _)| *id).collect();
    let issuers: BTreeSet<_> = CASES.iter().map(|(_, iss)| *iss).collect();
    assert_eq!((ids.len(), issuers.len()), (CASES.len(), CASES.len()));
    for (id, iss) in CASES {
        assert!(iss != OWN_ISS, "case {id}");
        let rest = iss.strip_prefix("https://").unwrap_or(iss);
        let host = rest.split('/').next().unwrap_or(rest);
        assert!(
            host == EXTERNAL_HOST || host.ends_with(&format!(".{EXTERNAL_HOST}")),
            "case {id}"
        );
        // JSON の文字列にそのまま埋め込める。
        assert!(
            !iss.chars()
                .any(|c| c == '"' || c == '\\' || c.is_whitespace() || c.is_control()),
            "case {id}"
        );
    }
}

#[test]
fn sign63_inputs_differ_from_own_only_in_iss() {
    let (_, control, sets) = inputs(PER_CELL);
    let count = TokenKind::ALL.len() * SigningAlg::ALL.len() * PER_CELL;
    assert_eq!((control.len(), sets.len()), (count, CASES.len()));
    let own_member = format!("\"iss\":\"{OWN_ISS}\"");
    for ((id, iss), set) in CASES.iter().zip(&sets) {
        assert_eq!(set.len(), count, "case {id}");
        let member = format!("\"iss\":\"{iss}\"");
        let mut cells = BTreeSet::new();
        for (r, c) in set.iter().zip(&control) {
            let (kind, alg) = (r.kind, r.alg);
            assert!(kind == c.kind && alg == c.alg, "case {id} {kind:?} {alg:?}");
            assert!(part(r, 0) == part(c, 0), "case {id} {kind:?} {alg:?}");
            let body = payload_of(r);
            assert!(
                body.matches(&member).count() == 1,
                "case {id} {kind:?} {alg:?}"
            );
            assert!(
                body.replace(&member, &own_member) == payload_of(c),
                "case {id} {kind:?} {alg:?}"
            );
            cells.insert((kind.typ(), alg.header_name()));
        }
        assert_eq!(
            cells.len(),
            TokenKind::ALL.len() * SigningAlg::ALL.len(),
            "case {id}"
        );
    }
}

#[test]
fn sign63_control_passes_and_inputs_reach_claims_stage() {
    let (jwks, control, sets) = inputs(PER_CELL);
    let keys = key_set_from(&jwks);
    let known = known_rs256(control.iter().chain(sets.iter().flatten()));
    let (es_v, rs_v) = (RingEs256Verify::new(), ExactRs256Verify::new(known));
    let ports = VerifyPorts {
        es256: &es_v,
        rs256: &rs_v,
    };
    for r in &control {
        let cfg = config(r.kind, r.alg);
        let res = cfg
            .allowlist()
            .verify_compact(r.token.expose(), &keys, &ports)
            .and_then(|c| cfg.check_claims(c, NOW_MS))
            .map(|c| c.alg());
        assert!(res == Ok(r.alg), "control {:?} {:?}", r.kind, r.alg);
    }
    for ((id, _), set) in CASES.iter().zip(&sets) {
        for r in set {
            let res =
                config(r.kind, r.alg)
                    .allowlist()
                    .verify_compact(r.token.expose(), &keys, &ports);
            assert!(res.is_ok(), "case {id} {:?} {:?}", r.kind, r.alg);
        }
    }
}
