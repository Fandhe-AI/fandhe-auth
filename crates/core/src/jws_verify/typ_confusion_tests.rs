//! `typ` の取り違えの拒否の件数の行列（SIGN-10。TASK-351 の 4/6）。向き 6 × 方式 2 × 各 100 件。〔モック〕
//! ES256 は試験専用 `ring` の実署名・実検証、RS256 は合成の署名と既知の組の口。本番の口は ES256 が TODO(#7172)、RS256 が TODO(#8434)。
//! `iss`・`aud`・`exp` は設定と一致させ、拒否の理由が `typ` だけであることを陽性対照で示す。
//! 通っても SIGN-10 を確定にしない（ACPT-7）。失敗の表示は向き・方式・件数だけで、トークンを出さない（SECR-23）。
//! 外部の綴りの件数は `external_typ_tests`（5/6）、全件受理は `issued_typ_acceptance_tests`（6/6）。

use std::collections::BTreeMap;

use super::signature_stage::*;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify, key_set_from};
use super::*;
use crate::dpop::base64url;
use crate::jws_issue::test_support::{SyntheticRs256, issue_matrix_payloads};

const PER_CELL: usize = 100;
const NOW_MS: i64 = 1_700_000_000_000;
const NOW_S: i64 = NOW_MS / 1000;

/// SIGN-10 に書かれた順の (発行した種別, 検証部の種別)。
const DIRECTIONS: [(TokenKind, TokenKind); 6] = [
    (TokenKind::Id, TokenKind::Access),
    (TokenKind::Access, TokenKind::Logout),
    (TokenKind::Logout, TokenKind::Access),
    (TokenKind::Id, TokenKind::Logout),
    (TokenKind::Logout, TokenKind::Id),
    (TokenKind::Access, TokenKind::Id),
];

fn config(kind: TokenKind, alg: SigningAlg) -> VerifierConfig {
    VerifierConfig::new(
        VerifyIssuer::new("https://issuer.example").unwrap(),
        VerifyAudience::new("svc-a").unwrap(),
        kind,
        alg,
    )
}

fn parts(token: &str) -> (String, String, String) {
    let mut it = token.split('.');
    let mut next = || it.next().unwrap().to_owned();
    (next(), next(), next())
}

fn good(kind: TokenKind, n: usize) -> String {
    let aud = if n.is_multiple_of(2) {
        "\"svc-a\"".to_owned()
    } else {
        "[\"other\",\"svc-a\"]".to_owned()
    };
    format!(
        "{{\"iss\":\"https://issuer.example\",\"aud\":{aud},\"exp\":{}{}}}",
        NOW_S + 600 + n as i64,
        super::claim_sets::kind_fill(kind)
    )
}

#[test]
fn sign10_directions_cover_every_ordered_pair_of_distinct_kinds() {
    let mut want = Vec::new();
    for a in TokenKind::ALL {
        for b in TokenKind::ALL {
            if a != b {
                want.push((a, b));
            }
        }
    }
    assert_eq!(DIRECTIONS.len(), 6);
    for d in &DIRECTIONS {
        assert_eq!(want.iter().filter(|w| *w == d).count(), 1);
        assert_eq!(DIRECTIONS.iter().filter(|x| *x == d).count(), 1);
    }
    assert_eq!(want.len(), DIRECTIONS.len());
}

#[test]
fn sign10_typ_confusion_six_directions_per_alg_100_each_are_all_rejected() {
    let (jwks, _, _, sets) = issue_matrix_payloads(PER_CELL, &[&good]);
    let records = &sets[0];
    assert_eq!(records.len(), 6 * PER_CELL);
    let keys = key_set_from(&jwks);
    let known: Vec<_> = records
        .iter()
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
    let run = |to: TokenKind, r: &crate::jws_issue::test_support::IssuedRecord| {
        config(to, r.alg)
            .allowlist()
            .verify_compact(r.token.expose(), &keys, &ports)
            .and_then(|c| config(to, r.alg).check_claims(c, NOW_MS))
            .map(|_| ())
    };

    // 陽性対照: 同じ種別の検証部では、署名・iss・aud・exp の全段を通る。
    for r in records {
        let res = config(r.kind, r.alg)
            .allowlist()
            .verify_compact(r.token.expose(), &keys, &ports)
            .and_then(|c| config(r.kind, r.alg).check_claims(c, NOW_MS));
        assert_eq!(res.map(|c| c.alg()).ok(), Some(r.alg));
    }
    let calls_before = (es_v.calls.get(), rs_v.calls.get());
    assert!(calls_before.0 > 0 && calls_before.1 > 0);

    let mut cells: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    let mut reasons: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut accepted = 0usize;
    for (d, (from, to)) in DIRECTIONS.iter().enumerate() {
        for r in records.iter().filter(|r| r.kind == *from) {
            let res = run(*to, r);
            match res {
                Ok(()) => accepted += 1,
                Err(e) => {
                    *reasons.entry(e.reason()).or_default() += 1;
                    assert_eq!(e, VerifyRejection::TypMismatch, "direction {d}");
                }
            }
            *cells
                .entry((d, SigningAlg::ALL.iter().position(|a| *a == r.alg).unwrap()))
                .or_default() += 1;
        }
    }
    assert_eq!(accepted, 0, "accepted count");
    assert_eq!(
        reasons,
        BTreeMap::from([("typ_mismatch", 6 * 2 * PER_CELL)])
    );
    assert_eq!(cells.len(), 12);
    for ((d, alg), n) in &cells {
        assert_eq!(*n, PER_CELL, "direction {d} alg {alg}");
    }
    assert_eq!(cells.values().sum::<usize>(), 12 * PER_CELL);
    // 拒否は typ の段から来た（署名の口に届いていない）。
    assert_eq!((es_v.calls.get(), rs_v.calls.get()), calls_before);
}
