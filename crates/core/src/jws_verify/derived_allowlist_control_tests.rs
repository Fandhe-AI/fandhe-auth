//! 導く構成との対照（SIGN-6。TASK-353 の 7/8）。同じ 600 件の `alg-not-allowed` を固定の許可リスト（P）と
//! 導く構成（D）に流し、P は受理 0 件、D は 600/600 受理になることを件数で示す。
//! D は試験の中だけのモデル〔モック〕で、本体の経路に導く口は置かない（`#[cfg(test)]`。RFC 8725 3.1）。
//! D の出どころは discovery の方式の一覧・JWKS の鍵の `alg`・トークンのヘッダの 3 つ。実物の (D) のライブラリは再現していない。
//! ES256 は試験専用 `ring` の実署名・実検証、RS256 は合成の署名と既知の組の口〔モック〕。`typ`・種別ごとのクレームの段は未実装。
//! 通っても SIGN-6 を満たしたことにはならない（ACPT-7）。失敗の表示は区分名と件数だけで、トークンを出さない（SECR-23）。

use super::signature_stage::*;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify, key_set_from};
use super::*;
use crate::dpop::base64url;
use crate::jws_issue::test_support::{
    IssuedRecord, SyntheticRs256, TestJwks, header_fields, issue_matrix_payloads,
};

const PER_CELL: usize = 100;
const NOW_MS: i64 = 1_700_000_000_000;
const NOW_S: i64 = NOW_MS / 1000;
const SOURCES: [&str; 3] = ["D-discovery", "D-jwks", "D-header"];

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

fn other_alg(alg: SigningAlg) -> SigningAlg {
    *SigningAlg::ALL.iter().find(|a| **a != alg).unwrap()
}

fn alg_from_name(name: &str) -> Option<SigningAlg> {
    SigningAlg::ALL
        .iter()
        .copied()
        .find(|a| a.header_name() == name)
}

/// 導く構成のモデル: 許可する方式を設定ではなく、出どころの文字列から作る（本番に置かない形）。
fn derive(source: &str, r: &IssuedRecord, jwks: &TestJwks) -> Option<SigningAlg> {
    let f = header_fields(r.token.expose())?;
    match source {
        "D-discovery" => {
            let advertised = ["ES256", "RS256"];
            advertised
                .iter()
                .find(|a| **a == f.alg)
                .and_then(|a| alg_from_name(a))
        }
        "D-jwks" => jwks
            .keys
            .iter()
            .find(|k| k.kid == f.kid)
            .and_then(|k| alg_from_name(k.alg)),
        _ => alg_from_name(&f.alg),
    }
}

fn run(
    cfg: &VerifierConfig,
    r: &IssuedRecord,
    keys: &VerifyKeySet,
    ports: &VerifyPorts<'_>,
) -> Result<SigningAlg, VerifyRejection> {
    let checked = cfg
        .allowlist()
        .verify_compact(r.token.expose(), keys, ports)?;
    cfg.check_claims(checked, NOW_MS).map(|c| c.alg())
}

#[test]
fn g1_fixed_allowlist_accepts_none_derived_accepts_all() {
    let good = |kind: TokenKind, n: usize| {
        let aud = if n.is_multiple_of(2) {
            "\"svc-a\"".to_owned()
        } else {
            "[\"other\",\"svc-a\"]".to_owned()
        };
        format!(
            "{{\"iss\":\"https://issuer.example\",\"aud\":{aud},\"exp\":{}{}}}",
            NOW_S + 600 + n as i64,
            super::claim_sets::access_fill(kind)
        )
    };
    let (jwks, _, _, sets) = issue_matrix_payloads(PER_CELL, &[&good]);
    let keys = key_set_from(&jwks);
    let records = &sets[0];
    assert_eq!(records.len(), 6 * PER_CELL);

    let known: Vec<_> = records
        .iter()
        .filter(|r| r.alg == SigningAlg::Rs256)
        .map(|r| {
            let mut it = r.token.expose().split('.');
            let (h, p, s) = (it.next().unwrap(), it.next().unwrap(), it.next().unwrap());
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
    let calls = || es_v.calls.get() + rs_v.calls.get();

    // 陽性対照: 登録の方式 = トークンの方式なら、全ての段を通る。
    for r in records {
        assert_eq!(run(&config(r.kind, r.alg), r, &keys, &ports), Ok(r.alg));
    }

    // P: 登録の方式がもう一方の方式の設定。ヘッダの段で止まり、署名の口に届かない。
    let before = calls();
    let (mut p_accepted, mut p_cells) = (0usize, [0usize; 6]);
    for r in records {
        let res = run(&config(r.kind, other_alg(r.alg)), r, &keys, &ports);
        if res.is_ok() {
            p_accepted += 1;
        }
        assert_eq!(res, Err(VerifyRejection::AlgNotAllowed), "P");
        p_cells[cell(r)] += 1;
    }
    assert_eq!(p_accepted, 0, "P accepted count");
    assert_eq!(p_cells, [PER_CELL; 6], "P cells");
    assert_eq!(calls() - before, 0, "P port calls");

    // D: 許可する方式を出どころから導くと、同じ 600 件が全て受理される。
    for source in SOURCES {
        let before = calls();
        let (mut accepted, mut cells) = (0usize, [0usize; 6]);
        for r in records {
            let derived = derive(source, r, &jwks).expect("derivable");
            assert_eq!(derived, r.alg, "{source}: derived alg");
            let res = run(&config(r.kind, derived), r, &keys, &ports);
            if res == Ok(r.alg) {
                accepted += 1;
                cells[cell(r)] += 1;
            }
        }
        assert_eq!(accepted, 6 * PER_CELL, "{source} accepted count");
        assert_eq!(cells, [PER_CELL; 6], "{source} cells");
        assert_eq!(calls() - before, 6 * PER_CELL, "{source} port calls");
    }

    // D は許可リストを広げるだけで、署名の検証は外さない。
    let r = &records[0];
    let mut it = r.token.expose().split('.');
    let (h, p, _) = (it.next().unwrap(), it.next().unwrap(), it.next().unwrap());
    let forged = format!("{h}.{p}.{}", base64url::encode(&[0u8; 64]));
    let checked = config(r.kind, r.alg)
        .allowlist()
        .verify_compact(&forged, &keys, &ports);
    assert_eq!(
        checked.err(),
        Some(VerifyRejection::BadSignature),
        "D forged"
    );
    assert_eq!(VerifyRejection::AlgNotAllowed.reason(), "alg_not_allowed");
}
