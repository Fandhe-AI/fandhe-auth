//! `exp == now` の拒否の境界の試験（SIGN-17。TASK-353 の 6/8）。`exp` は秒、`now` はミリ秒で、拒否の範囲は `now_ms >= exp * 1000`。
//! 同じ秒の全ミリ秒（`exp*1000`〜`exp*1000+999`）を拒み、1 ms 前は受理する（陽性対照）。
//! ES256 は試験専用 `ring` の実署名、RS256 は合成の署名と既知の組の口〔モック〕。
//! 通っても SIGN-17 を満たしたことにはならない（検証部の間の一致は TASK-371・ACPT-45。ACPT-7）。失敗の表示にトークン・クレームの値を出さない（SECR-23）。

use super::signature_stage::*;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify, key_set_from};
use super::*;
use crate::dpop::base64url;
use crate::jws_issue::test_support::{
    IssuedRecord, RingEs256, SyntheticRs256, issue_matrix_payloads, kid, test_jwks,
};
use crate::jws_issue::{IssueKey, issue_compact};

const PER_CELL: usize = 100;
const NOW_MS: i64 = 1_700_000_000_000;
const NOW_S: i64 = NOW_MS / 1000;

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
) -> SignatureChecked<'t> {
    config(r.kind, r.alg)
        .allowlist()
        .verify_compact(r.token.expose(), keys, ports)
        .expect("signature stage passes")
}

fn parts(token: &str) -> (String, String, String) {
    let mut it = token.split('.');
    let mut next = || it.next().unwrap().to_owned();
    (next(), next(), next())
}

#[test]
fn exp_equal_to_now_is_rejected_at_every_millisecond_of_that_second() {
    let es = RingEs256::new();
    let es_kid = kid("es-test-key.1");
    let keys = key_set_from(&test_jwks(&es, &es_kid, &kid("rs-test-key.1")));
    let cfg = config(TokenKind::ALL[0], SigningAlg::Es256);
    let (es_v, rs_v) = (RingEs256Verify::new(), ExactRs256Verify::new(vec![]));
    let ports = VerifyPorts {
        es256: &es_v,
        rs256: &rs_v,
    };
    let key = IssueKey::Es256 {
        kid: &es_kid,
        port: &es,
    };
    for exp in [
        0i64,
        1,
        NOW_S,
        2_147_483_647,
        2_147_483_648,
        i64::MAX / 1000 - 1,
    ] {
        let fill = super::claim_sets::kind_fill(TokenKind::ALL[0]);
        let payload =
            format!("{{\"iss\":\"https://issuer.example\",\"aud\":\"svc-a\",\"exp\":{exp}{fill}}}");
        let token = issue_compact(TokenKind::ALL[0], &key, payload.as_bytes())
            .expect("issue")
            .expose()
            .to_owned();
        let run = |now: i64| {
            let checked = cfg
                .allowlist()
                .verify_compact(&token, &keys, &ports)
                .expect("signature stage passes");
            cfg.check_claims(checked, now).map(|c| c.alg())
        };
        let edge = exp * 1000;
        // 陽性対照: 1 ms 前は受理（拒否が境界だけから来たことを示す）。exp = 0 は負の時刻になるので対象外。
        if exp > 0 {
            assert_eq!(
                run(edge - 1).ok(),
                Some(SigningAlg::Es256),
                "exp case {exp}"
            );
        }
        for off in [0i64, 1, 500, 999] {
            assert_eq!(
                run(edge + off).err(),
                Some(VerifyRejection::Expired),
                "exp case {exp} offset {off}"
            );
        }
    }
}

#[test]
fn exp_equal_to_now_matrix_is_all_rejected() {
    const ISS: &str = "https://issuer.example";
    let eq_now = |kind: TokenKind, n: usize| {
        let aud = if n.is_multiple_of(2) {
            "\"svc-a\""
        } else {
            "[\"other\",\"svc-a\"]"
        };
        let fill = super::claim_sets::kind_fill(kind);
        format!("{{\"iss\":\"{ISS}\",\"aud\":{aud},\"exp\":{NOW_S}{fill}}}")
    };
    let (jwks, _, _, sets) = issue_matrix_payloads(PER_CELL, &[&eq_now]);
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

    assert_eq!(sets[0].len(), 6 * PER_CELL);
    let mut counts = [0usize; 6];
    let mut accepted = 0usize;
    let mut reasons = std::collections::BTreeSet::new();
    for r in &sets[0] {
        let cfg = config(r.kind, r.alg);
        // 陽性対照: 同じトークンは 1 ms 前なら受理される。
        let before = cfg.check_claims(sig_stage(r, &keys, &ports), NOW_S * 1000 - 1);
        assert_eq!(
            before.map(|c| c.alg()).ok(),
            Some(r.alg),
            "cell {}",
            cell(r)
        );
        let res = cfg.check_claims(sig_stage(r, &keys, &ports), NOW_S * 1000);
        if res.is_ok() {
            accepted += 1;
        }
        let err = res.err();
        assert_eq!(err, Some(VerifyRejection::Expired), "cell {}", cell(r));
        reasons.insert(err.unwrap().reason());
        counts[cell(r)] += 1;
    }
    assert_eq!(accepted, 0, "accepted count");
    assert_eq!(counts, [PER_CELL; 6]);
    assert_eq!(reasons.into_iter().collect::<Vec<_>>(), ["expired"]);
    // 署名の口の呼び出しは署名の段の分だけ（1 件あたり 2 回）。
    assert_eq!(es_v.calls.get() + rs_v.calls.get(), 2 * 6 * PER_CELL);
}
