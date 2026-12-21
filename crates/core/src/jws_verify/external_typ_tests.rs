//! 外部の発行者の `typ` の綴りの拒否の件数（SIGN-15。TASK-351 の 5/6）。〔モック〕
//! ES256 は試験専用 `ring` の実署名、RS256 は合成の署名と既知の組の口。件数（1 区画 100 件）はこの計画の選択で、spec の指定ではない。
//! 通っても SIGN-15 を確定にしない（ACPT-7）。失敗の表示は綴りのラベル・方式・件数だけで、トークンを出さない（SECR-23）。

use std::collections::BTreeMap;

use super::signature_stage::*;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify, Triple, key_set_from};
use super::*;
use crate::dpop::base64url;
use crate::es256_sign::Es256SignPort;
use crate::jws_issue::test_support::{RingEs256, SyntheticRs256, kid, test_jwks};

const NOW_MS: i64 = 1_700_000_000_000;
const ES_KID: &str = "es-test-key.1";
const RS_KID: &str = "rs-test-key.1";
const PER_CELL: usize = 100;
/// 外部の発行者の綴り（SIGN-15）。
const EXTERNAL: [&str; 2] = ["at+JWT", "application/at+jwt"];

fn config(kind: TokenKind, alg: SigningAlg) -> VerifierConfig {
    VerifierConfig::new(
        VerifyIssuer::new("https://issuer.example").unwrap(),
        VerifyAudience::new("svc-a").unwrap(),
        kind,
        alg,
    )
}

/// `typ` のメンバー（JSON の断片）を差し替えられるヘッダ。
fn header(alg: SigningAlg, typ_member: &str) -> String {
    let kid = match alg {
        SigningAlg::Es256 => ES_KID,
        SigningAlg::Rs256 => RS_KID,
    };
    format!(
        "{{\"alg\":\"{}\",\"typ\":{typ_member},\"kid\":\"{kid}\"}}",
        alg.header_name()
    )
}

struct Rig {
    es: RingEs256,
    keys: VerifyKeySet,
}

impl Rig {
    fn new() -> Self {
        let es = RingEs256::new();
        let jwks = test_jwks(&es, &kid(ES_KID), &kid(RS_KID));
        let keys = key_set_from(&jwks);
        Self { es, keys }
    }

    /// 件 `n` のトークンと署名の口の既知の組。`iss`・`aud`・`exp` は設定と一致させる。
    fn sign(&self, alg: SigningAlg, header_json: &str, n: usize) -> (String, Vec<Triple>) {
        let aud = if n.is_multiple_of(2) {
            "\"svc-a\"".to_owned()
        } else {
            "[\"svc-a\"]".to_owned()
        };
        let payload = format!(
            "{{\"iss\":\"https://issuer.example\",\"aud\":{aud},\"exp\":{}{}}}",
            NOW_MS / 1000 + 600 + n as i64,
            super::claim_sets::ACCESS_FILL
        );
        let input = format!(
            "{}.{}",
            base64url::encode(header_json.as_bytes()),
            base64url::encode(payload.as_bytes())
        );
        let (sig, known) = match alg {
            SigningAlg::Es256 => (
                self.es.sign_es256(input.as_bytes()).unwrap().to_vec(),
                vec![],
            ),
            SigningAlg::Rs256 => {
                let sig = vec![0x5a; 384];
                let t = (
                    SyntheticRs256::modulus(),
                    input.clone().into_bytes(),
                    sig.clone(),
                );
                (sig, vec![t])
            }
        };
        (format!("{input}.{}", base64url::encode(&sig)), known)
    }

    /// 戻りは (結果, 署名の口の呼び出し回数)。
    fn run(
        &self,
        kind: TokenKind,
        alg: SigningAlg,
        header_json: &str,
        n: usize,
    ) -> (Result<SigningAlg, VerifyRejection>, usize) {
        let (token, known) = self.sign(alg, header_json, n);
        let (es, rs) = (RingEs256Verify::new(), ExactRs256Verify::new(known));
        let ports = VerifyPorts {
            es256: &es,
            rs256: &rs,
        };
        let cfg = config(kind, alg);
        let res = cfg
            .allowlist()
            .verify_compact(&token, &self.keys, &ports)
            .and_then(|c| cfg.check_claims(c, NOW_MS))
            .map(|c| c.alg());
        (res, es.calls.get() + rs.calls.get())
    }
}

/// RFC 7515 4.1.9 の読み方を模した正規化（大文字小文字の畳み込みと `application/` の除去）。試験の中だけのモデルで、本番に置かない。
fn normalizing_model(header_typ: &str, expected: &str) -> bool {
    let lower = header_typ.to_ascii_lowercase();
    lower.strip_prefix("application/").unwrap_or(&lower) == expected
}

#[test]
fn sign15_external_access_typ_spellings_are_rejected_100_each_per_alg() {
    let rig = Rig::new();
    // 陽性対照: 同じ経路で `typ` だけを完全一致にすると全件受理される。
    let mut ok_calls = 0;
    for alg in SigningAlg::ALL {
        for n in 0..2 * PER_CELL {
            let (res, calls) = rig.run(TokenKind::Access, alg, &header(alg, "\"at+jwt\""), n);
            assert_eq!(res, Ok(alg), "control alg {alg:?} n {n}");
            assert_eq!(calls, 1, "control alg {alg:?} n {n}");
            ok_calls += calls;
        }
    }
    assert_eq!(ok_calls, 4 * PER_CELL);

    let mut cells: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    let mut reasons: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut accepted = 0usize;
    let mut sign_calls = 0usize;
    for (si, spelling) in EXTERNAL.iter().enumerate() {
        for (ai, alg) in SigningAlg::ALL.iter().enumerate() {
            for n in 0..PER_CELL {
                let (res, calls) = rig.run(
                    TokenKind::Access,
                    *alg,
                    &header(*alg, &format!("\"{spelling}\"")),
                    n,
                );
                sign_calls += calls;
                match res {
                    Ok(_) => accepted += 1,
                    Err(e) => {
                        *reasons.entry(e.reason()).or_default() += 1;
                        assert_eq!(e, VerifyRejection::TypMismatch, "spelling {spelling}");
                    }
                }
                *cells.entry((si, ai)).or_default() += 1;
            }
        }
    }
    assert_eq!(accepted, 0, "accepted count");
    assert_eq!(
        reasons,
        BTreeMap::from([("typ_mismatch", EXTERNAL.len() * 2 * PER_CELL)])
    );
    assert_eq!(cells.len(), 4);
    for ((s, a), n) in &cells {
        assert_eq!(*n, PER_CELL, "spelling {s} alg {a}");
    }
    // 拒否は typ の段から来た（署名の口に届いていない）。
    assert_eq!(sign_calls, 0);
}

#[test]
fn sign15_external_typ_spellings_are_rejected_for_every_kind() {
    let rig = Rig::new();
    let mut by_kind: BTreeMap<&'static str, usize> = BTreeMap::new();
    for kind in TokenKind::ALL {
        for spelling in EXTERNAL {
            for alg in SigningAlg::ALL {
                for n in 0..PER_CELL {
                    let (res, calls) =
                        rig.run(kind, alg, &header(alg, &format!("\"{spelling}\"")), n);
                    assert_eq!(res, Err(VerifyRejection::TypMismatch), "{spelling}");
                    assert_eq!(calls, 0);
                    *by_kind.entry(kind.typ()).or_default() += 1;
                }
            }
        }
    }
    assert_eq!(by_kind.len(), 3);
    assert!(
        by_kind
            .values()
            .all(|n| *n == EXTERNAL.len() * 2 * PER_CELL)
    );
}

#[test]
fn sign15_comparison_stays_exact_without_normalization() {
    let rig = Rig::new();
    let expected = config(TokenKind::Access, SigningAlg::Es256).expected_typ();
    assert_eq!(expected, "at+jwt");
    let (mut model_match, mut accepted) = (0usize, 0usize);
    for spelling in EXTERNAL {
        for alg in SigningAlg::ALL {
            for n in 0..PER_CELL {
                if normalizing_model(spelling, expected) {
                    model_match += 1;
                }
                let (res, _) = rig.run(
                    TokenKind::Access,
                    alg,
                    &header(alg, &format!("\"{spelling}\"")),
                    n,
                );
                if res.is_ok() {
                    accepted += 1;
                }
            }
        }
    }
    // 正規化するモデルなら全件通る入力を、実際の検証部は 1 件も通さない。
    assert_eq!(model_match, EXTERNAL.len() * 2 * PER_CELL);
    assert_eq!(accepted, 0);

    // JSON のエスケープを解いた結果が外部の綴りになる形も拒否する。
    let escaped = ["\"at+\\u004aWT\"", "\"application\\/at+jwt\""];
    for raw in escaped {
        for alg in SigningAlg::ALL {
            let (res, calls) = rig.run(TokenKind::Access, alg, &header(alg, raw), 0);
            assert_eq!(res, Err(VerifyRejection::TypMismatch), "escaped form");
            assert_eq!(calls, 0);
        }
    }
}
