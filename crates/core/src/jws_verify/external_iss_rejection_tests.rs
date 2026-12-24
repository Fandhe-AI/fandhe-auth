//! 自社の検証部が外部 IdP の `iss` を持つ JWT を受理しないことの負の試験（SIGN-63 の (a)。TASK-792 の 4/6）。
//! 入力は `external_iss_tests` のもので、署名の段とクレームの段に最後まで通す。
//! ES256 は実署名、RS256 は合成の署名と既知の組の口〔モック〕。合格しても SIGN-63 を確定にしない（ACPT-7）。
//! 失敗の表示は case id・種別・方式・件数・理由だけで、トークンを出さない（SECR-23）。

use std::collections::BTreeMap;

use super::external_iss_tests::{CASES, NOW_MS, PER_CELL, config, inputs, known_rs256};
use super::signature_stage::VerifyPorts;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify, key_set_from};
use super::*;

#[test]
fn sign63_external_iss_is_rejected_with_one_reason() {
    let (jwks, control, sets) = inputs(PER_CELL);
    let keys = key_set_from(&jwks);
    let known = known_rs256(control.iter().chain(sets.iter().flatten()));
    let (es_v, rs_v) = (RingEs256Verify::new(), ExactRs256Verify::new(known));
    let ports = VerifyPorts {
        es256: &es_v,
        rs256: &rs_v,
    };

    // 陽性対照: 同じ鍵・口・設定・時刻で、自社の `iss` は全件が 2 段とも通る。
    for r in &control {
        let cfg = config(r.kind, r.alg);
        let res = cfg
            .allowlist()
            .verify_compact(r.token.expose(), &keys, &ports)
            .and_then(|c| cfg.check_claims(c, NOW_MS))
            .map(|c| c.alg());
        assert!(res == Ok(r.alg), "control {:?} {:?}", r.kind, r.alg);
    }
    let control_calls = es_v.calls.get() + rs_v.calls.get();

    // 件数は区画の数 × `PER_CELL` で、要件の値ではない。
    let mut accepted = 0usize;
    let mut reasons: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut cells: BTreeMap<(&str, &str, &str), usize> = BTreeMap::new();
    for ((id, _), set) in CASES.iter().zip(&sets) {
        for r in set {
            let cfg = config(r.kind, r.alg);
            let res = cfg
                .allowlist()
                .verify_compact(r.token.expose(), &keys, &ports)
                .and_then(|c| cfg.check_claims(c, NOW_MS));
            match res {
                Ok(_) => accepted += 1,
                Err(e) => *reasons.entry(e.reason()).or_default() += 1,
            }
            *cells
                .entry((id, r.kind.typ(), r.alg.header_name()))
                .or_default() += 1;
        }
    }

    let cell_count = CASES.len() * TokenKind::ALL.len() * SigningAlg::ALL.len();
    let total = cell_count * PER_CELL;
    assert_eq!(accepted, 0, "accepted out of {total}; reasons {reasons:?}");
    assert_eq!(reasons, BTreeMap::from([("iss_mismatch", total)]));
    assert_eq!(cells.len(), cell_count);
    assert!(cells.values().all(|n| *n == PER_CELL), "{cells:?}");
    // 全件で署名の口を呼んでいる（拒否は署名の段を通った後）。
    assert_eq!(es_v.calls.get() + rs_v.calls.get() - control_calls, total);
}
