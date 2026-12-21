//! ヘッダの禁止項目の負の入力の試験（SIGN-16。TASK-355 の 1/6）。〔モック〕
//! `crit`・`jku`・`x5u`・`jwk` を 4 項目 × 種別 3 × 方式 2 × 100 件で、`x5c`（安全側の追加〔提案〕）を別に数える。
//! 負の入力は、改ざんした後のヘッダに正しく署名する（署名の不一致で拒否される形にしない）。
//! 陽性対照は、同じ rig で禁止の項目だけを除いたヘッダ。通っても SIGN-16 を確定にしない（ACPT-7）。
//! 走査は発見的で、人のレビュー（`TASK-83`）の代わりにならない。失敗の表示は項目名・種別・方式・件数だけで、トークン・鍵を出さない（SECR-23）。

use super::signature_stage::*;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify, Triple, key_set_from};
use super::*;
use crate::dpop::base64url;
use crate::es256_sign::Es256SignPort;
use crate::jws_issue::test_support::{
    AltSyntheticRs256, RingEs256, SyntheticRs256, kid, test_jwks,
};

const NOW_MS: i64 = 1_700_000_000_000;
const ES_KID: &str = "es-test-key.1";
const RS_KID: &str = "rs-test-key.1";
const PER_CELL: usize = 100;
const FOUR: [&str; 4] = ["crit", "jku", "x5u", "jwk"];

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

fn cells() -> Vec<(TokenKind, SigningAlg)> {
    TokenKind::ALL
        .iter()
        .flat_map(|k| SigningAlg::ALL.iter().map(move |a| (*k, *a)))
        .collect()
}

/// 先頭の 1 文字を `\u` で綴る（エスケープを解いた名前で照合されることの確認用）。
fn escaped(name: &str) -> String {
    format!("\\u{:04x}{}", name.as_bytes()[0], &name[1..])
}

/// 禁止のメンバー 1 つの JSON の断片。位置・綴り・値は `n` で巡回する。
fn forbidden_member(name: &str, n: usize) -> String {
    let spelled = if n.is_multiple_of(2) {
        name.to_owned()
    } else {
        escaped(name)
    };
    let values: &[&str] = match name {
        "crit" => &[
            "[\"exp\"]",
            "[\"b64\"]",
            "[\"alg\"]",
            "[]",
            "\"exp\"",
            "null",
            "{}",
            "[\"x-unknown-ext\"]",
        ],
        "jwk" => &[
            "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"AAAA\",\"y\":\"AAAA\"}",
            "{\"kty\":\"RSA\",\"n\":\"AAAA\",\"e\":\"AQAB\"}",
            "{}",
            "null",
            "\"x\"",
        ],
        _ => &[
            "\"https://attacker.example/keys\"",
            "\"http://127.0.0.1/keys\"",
            "\"https://issuer.example/keys\"",
            "\"\"",
            "null",
            "1",
            "[\"https://attacker.example/keys\"]",
        ],
    };
    format!("\"{spelled}\":{}", values[(n / 2) % values.len()])
}

/// `alg`・`kid`・`typ` に禁止のメンバーを 1 つ差し込んだヘッダ（`extra` が `None` なら差し込まない）。
fn header(
    kind: TokenKind,
    alg: SigningAlg,
    kid_member: Option<&str>,
    extra: Option<&str>,
    n: usize,
) -> String {
    let mut m = vec![format!("\"alg\":\"{}\"", alg.header_name())];
    if let Some(k) = kid_member {
        m.push(format!("\"kid\":\"{k}\""));
    }
    m.push(format!("\"typ\":\"{}\"", kind.typ()));
    if let Some(e) = extra {
        let at = [0, 1, m.len()][n % 3].min(m.len());
        m.insert(at, e.to_owned());
    }
    format!("{{{}}}", m.join(","))
}

/// 署名者。`Own` は鍵の集合の鍵、`Attacker` は集合に無い別の鍵。
#[derive(Clone, Copy)]
enum Signer {
    Own,
    Attacker,
}

struct Rig {
    es: RingEs256,
    attacker: RingEs256,
    keys: VerifyKeySet,
}

impl Rig {
    fn new() -> Self {
        let es = RingEs256::new();
        let jwks = test_jwks(&es, &kid(ES_KID), &kid(RS_KID));
        let keys = key_set_from(&jwks);
        Self {
            es,
            attacker: RingEs256::new(),
            keys,
        }
    }

    fn sign(
        &self,
        kind: TokenKind,
        alg: SigningAlg,
        header_json: &str,
        who: Signer,
    ) -> (String, Vec<Triple>) {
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
        let (sig, known) = match (alg, who) {
            (SigningAlg::Es256, Signer::Own) => (
                self.es.sign_es256(input.as_bytes()).unwrap().to_vec(),
                vec![],
            ),
            (SigningAlg::Es256, Signer::Attacker) => (
                self.attacker.sign_es256(input.as_bytes()).unwrap().to_vec(),
                vec![],
            ),
            (SigningAlg::Rs256, Signer::Own) => {
                let sig = vec![0x5a; 384];
                (
                    sig.clone(),
                    vec![(SyntheticRs256::modulus(), input.clone().into_bytes(), sig)],
                )
            }
            (SigningAlg::Rs256, Signer::Attacker) => {
                let sig = AltSyntheticRs256::signature();
                (
                    sig.clone(),
                    vec![(
                        AltSyntheticRs256::modulus(),
                        input.clone().into_bytes(),
                        sig,
                    )],
                )
            }
        };
        (format!("{input}.{}", base64url::encode(&sig)), known)
    }

    /// 署名の段からクレームの段まで通す。戻りは (結果, 署名の口の呼び出し回数)。
    fn check(
        &self,
        kind: TokenKind,
        alg: SigningAlg,
        header_json: &str,
        who: Signer,
    ) -> (Result<(), VerifyRejection>, usize) {
        let (token, known) = self.sign(kind, alg, header_json, who);
        let cfg = config(kind, alg);
        let (es, rs) = (RingEs256Verify::new(), ExactRs256Verify::new(known));
        let ports = VerifyPorts {
            es256: &es,
            rs256: &rs,
        };
        let res = cfg
            .allowlist()
            .verify_compact(&token, &self.keys, &ports)
            .and_then(|c| cfg.check_claims(c, NOW_MS))
            .map(|_| ());
        (res, es.calls.get() + rs.calls.get())
    }
}

#[test]
fn forbidden_header_matrix_is_all_rejected() {
    let rig = Rig::new();
    let mut count = [[0usize; 6]; 4];
    let (mut accepted, mut port_calls) = (0usize, 0usize);
    for (i, name) in FOUR.iter().enumerate() {
        for (c, (kind, alg)) in cells().into_iter().enumerate() {
            for n in 0..PER_CELL {
                let member = forbidden_member(name, n);
                let h = header(kind, alg, Some(kid_of(alg)), Some(&member), n);
                let (res, calls) = rig.check(kind, alg, &h, Signer::Own);
                assert_eq!(
                    res,
                    Err(VerifyRejection::ForbiddenHeader),
                    "item={name} kind={kind:?} alg={alg:?} n={n}"
                );
                accepted += usize::from(res.is_ok());
                port_calls += calls;
                count[i][c] += 1;
            }
        }
    }
    assert_eq!(accepted, 0);
    assert_eq!(port_calls, 0);
    assert_eq!(count, [[PER_CELL; 6]; 4]);
    assert_eq!(count.iter().flatten().sum::<usize>(), 2_400);
}

#[test]
fn same_header_without_member_is_accepted() {
    let rig = Rig::new();
    let mut accepted = 0;
    for (kind, alg) in cells() {
        for n in 0..PER_CELL {
            let h = header(kind, alg, Some(kid_of(alg)), None, n);
            let (res, calls) = rig.check(kind, alg, &h, Signer::Own);
            assert_eq!(res, Ok(()), "control kind={kind:?} alg={alg:?} n={n}");
            assert_eq!(calls, 1);
            accepted += 1;
        }
    }
    assert_eq!(accepted, 600);
}

fn attacker_jwk(rig: &Rig, alg: SigningAlg) -> String {
    match alg {
        SigningAlg::Es256 => {
            let p = rig.attacker.public();
            format!(
                "\"jwk\":{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{}\",\"y\":\"{}\"}}",
                base64url::encode(&p[1..33]),
                base64url::encode(&p[33..65])
            )
        }
        SigningAlg::Rs256 => format!(
            "\"jwk\":{{\"kty\":\"RSA\",\"n\":\"{}\",\"e\":\"AQAB\"}}",
            base64url::encode(&AltSyntheticRs256::modulus())
        ),
    }
}

#[test]
fn embedded_attacker_jwk_is_never_used() {
    let rig = Rig::new();
    let mut rejected = 0;
    for (kind, alg) in cells() {
        let jwk = attacker_jwk(&rig, alg);
        for n in 0..PER_CELL {
            let kid_member = [None, Some("attacker-kid"), Some(kid_of(alg))][n % 3];
            let h = header(kind, alg, kid_member, Some(&jwk), n);
            let (res, calls) = rig.check(kind, alg, &h, Signer::Attacker);
            assert_eq!(
                res,
                Err(VerifyRejection::ForbiddenHeader),
                "kind={kind:?} alg={alg:?} n={n}"
            );
            assert_eq!(calls, 0, "port reached: kind={kind:?} alg={alg:?} n={n}");
            rejected += 1;
        }
    }
    assert_eq!(rejected, 600);
}

#[test]
fn x5c_is_rejected_as_safe_side_addition() {
    let rig = Rig::new();
    let mut rejected = 0;
    for (kind, alg) in cells() {
        for n in 0..PER_CELL {
            let spelled = if n.is_multiple_of(2) {
                "x5c".to_owned()
            } else {
                escaped("x5c")
            };
            let value = ["[]", "[\"AAAA\"]", "null", "\"x\""][n % 4];
            let member = format!("\"{spelled}\":{value}");
            let h = header(kind, alg, Some(kid_of(alg)), Some(&member), n);
            let (res, calls) = rig.check(kind, alg, &h, Signer::Own);
            assert_eq!(
                res,
                Err(VerifyRejection::ForbiddenHeader),
                "kind={kind:?} alg={alg:?}"
            );
            assert_eq!(calls, 0);
            rejected += 1;
        }
    }
    assert_eq!(rejected, 600);
}

#[test]
fn nested_member_with_forbidden_name_is_not_a_header_parameter() {
    let rig = Rig::new();
    for (kind, alg) in cells() {
        let nested = "\"x\":{\"jwk\":{},\"crit\":[\"exp\"],\"jku\":\"u\"}";
        let h = header(kind, alg, Some(kid_of(alg)), Some(nested), 0);
        assert_eq!(
            rig.check(kind, alg, &h, Signer::Own).0,
            Ok(()),
            "kind={kind:?} alg={alg:?}"
        );
    }
}

#[test]
fn forbidden_header_is_checked_after_typ_and_before_kid() {
    let rig = Rig::new();
    for (kind, alg) in cells() {
        let member = forbidden_member("jku", 0);
        // typ が誤りなら TypMismatch が先。
        let mut h = header(kind, alg, Some(kid_of(alg)), Some(&member), 0);
        h = h.replace(kind.typ(), "nope");
        assert_eq!(
            rig.check(kind, alg, &h, Signer::Own).0,
            Err(VerifyRejection::TypMismatch)
        );
        // kid が欠落・不明でも ForbiddenHeader が先。
        for k in [None, Some("no-such-kid")] {
            let h = header(kind, alg, k, Some(&member), 1);
            assert_eq!(
                rig.check(kind, alg, &h, Signer::Own).0,
                Err(VerifyRejection::ForbiddenHeader)
            );
        }
    }
}

#[test]
fn no_network_path_in_verifier_sources() {
    let sources = [
        include_str!("../jws_verify.rs"),
        include_str!("signature_stage.rs"),
        include_str!("claims_stage.rs"),
        include_str!("claim_sets.rs"),
    ];
    // 走査の語が自分自身に当たらないよう、連結で綴る。
    let words = [
        concat!("std::", "net"),
        concat!("Tcp", "Stream"),
        concat!("Udp", "Socket"),
        concat!("ToSocket", "Addrs"),
        concat!("std::", "process"),
        concat!("std::", "fs"),
    ];
    let mut hits = 0;
    for src in sources {
        let production = src.split("#[cfg(test)]").next().unwrap_or(src);
        hits += words.iter().filter(|w| production.contains(**w)).count();
    }
    assert_eq!(hits, 0);
}

#[test]
fn forbidden_header_reason_is_distinct_and_carries_no_input() {
    assert_eq!(
        VerifyRejection::ForbiddenHeader.reason(),
        "forbidden_header"
    );
    assert_eq!(
        format!("{:?}", VerifyRejection::ForbiddenHeader),
        "ForbiddenHeader"
    );
    let others = [
        VerifyRejection::AlgNotAllowed,
        VerifyRejection::Malformed,
        VerifyRejection::UnknownKid,
        VerifyRejection::KeyAlgMismatch,
        VerifyRejection::BadSignature,
        VerifyRejection::IssMismatch,
        VerifyRejection::AudMismatch,
        VerifyRejection::Expired,
        VerifyRejection::TypMismatch,
        VerifyRejection::MissingClaim,
        VerifyRejection::ForbiddenClaim,
    ];
    assert!(others.iter().all(|r| r.reason() != "forbidden_header"));
}
