//! 検証側の `typ` の完全一致の試験（SIGN-10・SIGN-14・SIGN-15。TASK-351 の 3/6）。〔モック〕
//! ES256 は試験専用 `ring` の実署名、RS256 は合成の署名と既知の組の口。`iss`・`aud`・`exp` は設定と一致させ、`typ` だけを変える。
//! 取り違え 6 通りの 100 件の行列は `typ_confusion_tests`（4/6）、外部の綴りの件数は `external_typ_tests`（5/6）、全件受理は `issued_typ_acceptance_tests`（6/6）。
//! 通っても SIGN-10・SIGN-14 を確定にしない（ACPT-7）。失敗の表示は区分名と件数だけで、トークンを出さない（SECR-23）。

use super::signature_stage::*;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify, key_set_from};
use super::*;
use crate::dpop::base64url;
use crate::es256_sign::Es256SignPort;
use crate::jws_issue::test_support::{RingEs256, SyntheticRs256, kid, test_jwks};

const NOW_MS: i64 = 1_700_000_000_000;
const ES_KID: &str = "es-test-key.1";
const RS_KID: &str = "rs-test-key.1";

fn config(kind: TokenKind, alg: SigningAlg) -> VerifierConfig {
    VerifierConfig::new(
        VerifyIssuer::new("https://issuer.example").unwrap(),
        VerifyAudience::new("svc-a").unwrap(),
        kind,
        alg,
    )
}

fn kid_of(alg: SigningAlg) -> &'static str {
    match alg {
        SigningAlg::Es256 => ES_KID,
        SigningAlg::Rs256 => RS_KID,
    }
}

/// `typ` のメンバー（JSON の断片）を含むヘッダ。`typ` が `None` なら欠落。
fn header(alg: SigningAlg, kid_member: Option<&str>, typ_member: Option<&str>) -> String {
    let mut m = vec![format!("\"alg\":\"{}\"", alg.header_name())];
    if let Some(k) = kid_member {
        m.push(format!("\"kid\":\"{k}\""));
    }
    if let Some(t) = typ_member {
        m.push(t.to_owned());
    }
    format!("{{{}}}", m.join(","))
}

fn typ_member(raw_value: &str) -> String {
    format!("\"typ\":{raw_value}")
}

fn quoted(s: &str) -> String {
    format!("\"{s}\"")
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

    /// 署名の口に渡す既知の組と、署名済みのトークン。
    fn sign(
        &self,
        kind: TokenKind,
        alg: SigningAlg,
        header_json: &str,
    ) -> (String, Vec<super::signature_stage_tests::Triple>) {
        let payload = format!(
            "{{\"iss\":\"https://issuer.example\",\"aud\":\"svc-a\",\"exp\":{}{}}}",
            NOW_MS / 1000 + 600,
            super::claim_sets::kind_fill(kind)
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

    /// 設定 `cfg` で署名の段・クレームの段を通す。戻りは (結果, 署名の口の呼び出し回数)。
    fn run(
        &self,
        cfg: &VerifierConfig,
        token: &str,
        known: Vec<super::signature_stage_tests::Triple>,
    ) -> (Result<(), VerifyRejection>, usize) {
        let (es, rs) = (RingEs256Verify::new(), ExactRs256Verify::new(known));
        let ports = VerifyPorts {
            es256: &es,
            rs256: &rs,
        };
        let res = cfg
            .allowlist()
            .verify_compact(token, &self.keys, &ports)
            .and_then(|c| cfg.check_claims(c, NOW_MS))
            .map(|_| ());
        (res, es.calls.get() + rs.calls.get())
    }

    fn check(
        &self,
        kind: TokenKind,
        alg: SigningAlg,
        header_json: &str,
    ) -> (Result<(), VerifyRejection>, usize) {
        let (token, known) = self.sign(kind, alg, header_json);
        self.run(&config(kind, alg), &token, known)
    }
}

fn cells() -> Vec<(TokenKind, SigningAlg)> {
    TokenKind::ALL
        .iter()
        .flat_map(|k| SigningAlg::ALL.iter().map(move |a| (*k, *a)))
        .collect()
}

#[test]
fn exact_typ_is_accepted_for_every_kind_and_alg() {
    let rig = Rig::new();
    let mut accepted = 0;
    for (kind, alg) in cells() {
        let h = header(
            alg,
            Some(kid_of(alg)),
            Some(&typ_member(&quoted(kind.typ()))),
        );
        let (res, calls) = rig.check(kind, alg, &h);
        assert_eq!(res, Ok(()), "positive control kind={kind:?} alg={alg:?}");
        assert_eq!(calls, 1);
        accepted += 1;
    }
    assert_eq!(accepted, 6);
}

/// 値の JSON の断片（`typ` に入れるもの）。完全一致でない全ての形。
fn bad_typ_values(kind: TokenKind) -> Vec<String> {
    let t = kind.typ();
    let mut v: Vec<String> = ["jwt", "Jwt", "AT+JWT", "at+JWT", "Logout+JWT", "LOGOUT+JWT"]
        .iter()
        .filter(|s| **s != t)
        .map(|s| quoted(s))
        .collect();
    v.push(quoted(&t.to_lowercase()));
    v.push(quoted(&t.to_uppercase()));
    v.push(quoted(&format!(" {t}")));
    v.push(quoted(&format!("{t} ")));
    v.push(quoted(&format!("{t}\\u0000")));
    v.push(quoted(&format!("application/{t}")));
    v.push(quoted(""));
    for other in TokenKind::ALL.iter().filter(|o| **o != kind) {
        v.push(quoted(other.typ()));
        v.push(quoted(&format!("application/{}", other.typ())));
    }
    for raw in ["null", "1", "true", "[]", "{}"] {
        v.push(raw.to_owned());
    }
    v.push(format!("[{}]", quoted(t)));
    v.push(format!("{{\"typ\":{}}}", quoted(t)));
    // 大文字小文字の違いだけの値は、元の綴りと一致するもの（`t` 自身）を含めない。
    v.retain(|s| *s != quoted(t));
    v
}

#[test]
fn non_exact_typ_is_rejected_before_kid_and_signature() {
    let rig = Rig::new();
    let mut rejected = 0;
    for (kind, alg) in cells() {
        for raw in bad_typ_values(kind) {
            let h = header(alg, Some(kid_of(alg)), Some(&typ_member(&raw)));
            let (res, calls) = rig.check(kind, alg, &h);
            assert_eq!(
                res,
                Err(VerifyRejection::TypMismatch),
                "kind={kind:?} alg={alg:?} case={rejected}"
            );
            assert_eq!(calls, 0, "port reached: kind={kind:?} alg={alg:?}");
            rejected += 1;
        }
        // 欠落。
        let (res, calls) = rig.check(kind, alg, &header(alg, Some(kid_of(alg)), None));
        assert_eq!(res, Err(VerifyRejection::TypMismatch));
        assert_eq!(calls, 0);
        // 入れ子だけに `typ` がある形。
        let nested = format!("\"x\":{{\"typ\":{}}}", quoted(kind.typ()));
        let (res, calls) = rig.check(kind, alg, &header(alg, Some(kid_of(alg)), Some(&nested)));
        assert_eq!(res, Err(VerifyRejection::TypMismatch));
        assert_eq!(calls, 0);
    }
    assert!(rejected >= 6 * 15, "rejected={rejected}");
}

#[test]
fn escaped_exact_typ_is_accepted() {
    let rig = Rig::new();
    for (kind, alg) in cells() {
        let t = kind.typ();
        let escaped = format!("\\u{:04x}{}", t.as_bytes()[0], &t[1..]);
        let h = header(alg, Some(kid_of(alg)), Some(&typ_member(&quoted(&escaped))));
        assert_eq!(
            rig.check(kind, alg, &h).0,
            Ok(()),
            "kind={kind:?} alg={alg:?}"
        );
    }
}

#[test]
fn typ_is_checked_after_alg_and_before_kid() {
    let rig = Rig::new();
    for (kind, alg) in cells() {
        let other = *SigningAlg::ALL.iter().find(|a| **a != alg).unwrap();
        let bad = typ_member(&quoted("nope"));
        let good = typ_member(&quoted(kind.typ()));
        // alg と typ が共に誤り → AlgNotAllowed。
        let h = header(other, Some(kid_of(other)), Some(&bad));
        assert_eq!(
            rig.check(kind, alg, &h).0,
            Err(VerifyRejection::AlgNotAllowed)
        );
        // typ の誤りと kid の欠落・不明 → TypMismatch。
        for k in [None, Some("no-such-kid")] {
            let h = header(alg, k, Some(&bad));
            assert_eq!(
                rig.check(kind, alg, &h).0,
                Err(VerifyRejection::TypMismatch)
            );
        }
        // typ が正しく kid が不明・欠落 → UnknownKid。
        for k in [None, Some("no-such-kid")] {
            let h = header(alg, k, Some(&good));
            assert_eq!(rig.check(kind, alg, &h).0, Err(VerifyRejection::UnknownKid));
        }
    }
}

#[test]
fn signature_mark_cannot_cross_kinds() {
    let rig = Rig::new();
    let mut crossed = 0;
    for alg in SigningAlg::ALL {
        for from in TokenKind::ALL {
            for to in TokenKind::ALL.iter().filter(|t| **t != from) {
                let h = header(
                    alg,
                    Some(kid_of(alg)),
                    Some(&typ_member(&quoted(from.typ()))),
                );
                let (token, known) = rig.sign(from, alg, &h);
                // 種別 `from` の設定で署名の段を通した印を、種別 `to` の設定のクレームの段へ渡す。
                let (es, rs) = (RingEs256Verify::new(), ExactRs256Verify::new(known));
                let ports = VerifyPorts {
                    es256: &es,
                    rs256: &rs,
                };
                let checked = config(from, alg)
                    .allowlist()
                    .verify_compact(&token, &rig.keys, &ports)
                    .expect("same kind passes the signature stage");
                assert_eq!(
                    config(*to, alg).check_claims(checked, NOW_MS).map(|_| ()),
                    Err(VerifyRejection::TypMismatch),
                    "from={from:?} to={to:?} alg={alg:?}"
                );
                // 向きの逆（`to` の設定の署名の段）は、`typ` で拒否される。
                assert_eq!(
                    config(*to, alg)
                        .allowlist()
                        .verify_compact(&token, &rig.keys, &ports)
                        .map(|_| ()),
                    Err(VerifyRejection::TypMismatch)
                );
                crossed += 1;
            }
        }
    }
    assert_eq!(crossed, 12);
}

#[test]
fn typ_mismatch_reason_and_debug_carry_no_input() {
    assert_eq!(VerifyRejection::TypMismatch.reason(), "typ_mismatch");
    assert_eq!(format!("{:?}", VerifyRejection::TypMismatch), "TypMismatch");
}
