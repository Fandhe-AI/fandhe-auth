//! 符号化・`nbf`・署名長の負の入力の試験（SIGN-16。TASK-355 の 2/6）。〔モック〕
//! (a) パディング付きの base64url、(b) `nbf` が未来のトークン、(c) 署名の長さが異常なトークンを、各 100 件 × 種別 3 × 方式 2 で検証して受理 0 件を数える。
//! 負の入力は、欠陥の部以外が正しいトークンに作る（(a) は padding 込みの文字列に署名する）。陽性対照は同じ rig の正しいトークン。
//! 通っても SIGN-16 を確定にしない（ACPT-7）。走査は発見的で、人のレビュー（`TASK-83`）の代わりにならない。失敗の表示にトークン・鍵を出さない（SECR-23）。

use super::signature_stage::*;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify, Triple, key_set_from};
use super::*;
use crate::dpop::base64url;
use crate::es256_sign::Es256SignPort;
use crate::jws_issue::test_support::{RingEs256, SyntheticRs256, kid, test_jwks};

const NOW_MS: i64 = 1_700_000_000_000;
const NOW_S: i64 = NOW_MS / 1000;
const ES_KID: &str = "es-test-key.1";
const RS_KID: &str = "rs-test-key.1";
const PER_CELL: usize = 100;

fn config(kind: TokenKind, alg: SigningAlg) -> VerifierConfig {
    VerifierConfig::new(
        VerifyIssuer::new("https://issuer.example").unwrap(),
        VerifyAudience::new("svc-a").unwrap(),
        kind,
        alg,
    )
}

fn cells() -> Vec<(TokenKind, SigningAlg)> {
    TokenKind::ALL
        .iter()
        .flat_map(|k| SigningAlg::ALL.iter().map(move |a| (*k, *a)))
        .collect()
}

/// どの部に `=` を付けるか。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Part {
    Header,
    Payload,
    Signature,
}

/// `=` の付け方。`shape` は 0 = 自然な数（無ければ 1 個）、1 = 自然な数 + 1 個、2 = 1 個だけ。
fn padded(s: &str, shape: usize) -> String {
    let natural = (4 - s.len() % 4) % 4;
    let count = match shape % 3 {
        0 => natural.max(1),
        1 => natural + 1,
        _ => 1,
    };
    format!("{s}{}", "=".repeat(count))
}

struct Rig {
    es: RingEs256,
    keys: VerifyKeySet,
}

/// 組み立てたトークンと、RS256 の口に教える既知の組。
struct Built {
    token: String,
    known: Vec<Triple>,
}

struct Spec<'a> {
    kind: TokenKind,
    alg: SigningAlg,
    /// ヘッダ・ペイロードの長さを変えるダミーのメンバーの長さ。
    dummy: usize,
    /// ペイロードの末尾に足すメンバー（例 `,"nbf":1`）。
    extra_claim: &'a str,
    pad: Option<(Part, usize)>,
    /// 署名のバイト列の差し替え。`None` は正しい署名。
    sig: Option<Vec<u8>>,
}

impl Rig {
    fn new() -> Self {
        let es = RingEs256::new();
        let jwks = test_jwks(&es, &kid(ES_KID), &kid(RS_KID));
        let keys = key_set_from(&jwks);
        Self { es, keys }
    }

    fn build(&self, s: &Spec<'_>) -> Built {
        let kid_value = match s.alg {
            SigningAlg::Es256 => ES_KID,
            SigningAlg::Rs256 => RS_KID,
        };
        let filler = "a".repeat(s.dummy);
        let header = format!(
            "{{\"alg\":\"{}\",\"kid\":\"{kid_value}\",\"typ\":\"{}\",\"xh\":\"{filler}\"}}",
            s.alg.header_name(),
            s.kind.typ()
        );
        let payload = format!(
            "{{\"iss\":\"https://issuer.example\",\"aud\":\"svc-a\",\"exp\":{}{},\"xp\":\"{filler}\"{}}}",
            NOW_S + 600,
            super::claim_sets::kind_fill(s.kind),
            s.extra_claim
        );
        let (mut h, mut p) = (
            base64url::encode(header.as_bytes()),
            base64url::encode(payload.as_bytes()),
        );
        if let Some((Part::Header, shape)) = s.pad {
            h = padded(&h, shape);
        }
        if let Some((Part::Payload, shape)) = s.pad {
            p = padded(&p, shape);
        }
        let input = format!("{h}.{p}");
        let (good_sig, known) = match s.alg {
            SigningAlg::Es256 => (
                self.es.sign_es256(input.as_bytes()).unwrap().to_vec(),
                vec![],
            ),
            SigningAlg::Rs256 => {
                let sig = vec![0x5a; SyntheticRs256::modulus().len()];
                (
                    sig.clone(),
                    vec![(SyntheticRs256::modulus(), input.clone().into_bytes(), sig)],
                )
            }
        };
        let sig = s.sig.clone().unwrap_or(good_sig);
        let mut sig_part = base64url::encode(&sig);
        if let Some((Part::Signature, shape)) = s.pad {
            sig_part = padded(&sig_part, shape);
        }
        Built {
            token: format!("{input}.{sig_part}"),
            known,
        }
    }

    /// 署名の段からクレームの段まで通す。戻りは (結果, 署名の口の呼び出し回数)。
    fn check(&self, s: &Spec<'_>, now_ms: i64) -> (Result<(), VerifyRejection>, usize) {
        let built = self.build(s);
        let cfg = config(s.kind, s.alg);
        let (es, rs) = (RingEs256Verify::new(), ExactRs256Verify::new(built.known));
        let ports = VerifyPorts {
            es256: &es,
            rs256: &rs,
        };
        let res = cfg
            .allowlist()
            .verify_compact(&built.token, &self.keys, &ports)
            .and_then(|c| cfg.check_claims(c, now_ms))
            .map(|_| ());
        (res, es.calls.get() + rs.calls.get())
    }
}

fn spec(kind: TokenKind, alg: SigningAlg, n: usize) -> Spec<'static> {
    Spec {
        kind,
        alg,
        dummy: n % 7,
        extra_claim: "",
        pad: None,
        sig: None,
    }
}

#[test]
fn padded_base64url_is_rejected_in_every_part() {
    let rig = Rig::new();
    let mut count = [0usize; 6];
    let (mut accepted, mut header_sig_calls, mut payload_calls) = (0usize, 0usize, 0usize);
    for (c, (kind, alg)) in cells().into_iter().enumerate() {
        for n in 0..PER_CELL {
            let part = [Part::Header, Part::Payload, Part::Signature][n % 3];
            let mut s = spec(kind, alg, n);
            s.pad = Some((part, n / 3));
            let built = rig.build(&s);
            assert!(
                built.token.contains('='),
                "no padding: kind={kind:?} alg={alg:?} n={n}"
            );
            let (res, calls) = rig.check(&s, NOW_MS);
            assert_eq!(
                res,
                Err(VerifyRejection::Malformed),
                "part={part:?} kind={kind:?} alg={alg:?} n={n}"
            );
            accepted += usize::from(res.is_ok());
            // ヘッダ・署名のパディングは口の前で拒む。ペイロードは署名の段を通り、クレームの段で拒む。
            match part {
                Part::Payload => {
                    assert_eq!(calls, 1, "part={part:?} kind={kind:?} alg={alg:?} n={n}");
                    payload_calls += calls;
                }
                _ => {
                    assert_eq!(calls, 0, "part={part:?} kind={kind:?} alg={alg:?} n={n}");
                    header_sig_calls += calls;
                }
            }
            count[c] += 1;
        }
    }
    assert_eq!(accepted, 0);
    assert_eq!(header_sig_calls, 0);
    assert!(payload_calls > 0);
    assert_eq!(count, [PER_CELL; 6]);
}

#[test]
fn future_nbf_is_rejected() {
    let rig = Rig::new();
    let deltas: [i64; 6] = [1, 2, 60, 3600, 86_400 * 365, i64::MAX - NOW_S];
    let mut count = [0usize; 6];
    let mut accepted = 0usize;
    for (c, (kind, alg)) in cells().into_iter().enumerate() {
        for n in 0..PER_CELL {
            // 秒の途中のミリ秒でも、次の秒の `nbf` は拒む。
            let now_ms = if n % 4 == 0 { NOW_MS + 999 } else { NOW_MS };
            let nbf = if n % 4 == 0 {
                now_ms / 1000 + 1
            } else {
                NOW_S + deltas[n % deltas.len()]
            };
            let claim = format!(",\"nbf\":{nbf}");
            let mut s = spec(kind, alg, n);
            s.extra_claim = &claim;
            let (res, calls) = rig.check(&s, now_ms);
            assert_eq!(
                res,
                Err(VerifyRejection::NotYetValid),
                "kind={kind:?} alg={alg:?} n={n}"
            );
            assert_eq!(calls, 1, "kind={kind:?} alg={alg:?} n={n}");
            accepted += usize::from(res.is_ok());
            count[c] += 1;
        }
    }
    assert_eq!(accepted, 0);
    assert_eq!(count, [PER_CELL; 6]);
}

fn abnormal_sig(alg: SigningAlg, n: usize) -> Vec<u8> {
    let valid_len = match alg {
        SigningAlg::Es256 => 64,
        SigningAlg::Rs256 => SyntheticRs256::modulus().len(),
    };
    let lens: Vec<usize> = match alg {
        SigningAlg::Es256 => vec![0, 1, 32, 63, 65, 70, 71, 72, 128],
        SigningAlg::Rs256 => vec![0, 1, 256, valid_len - 1, valid_len + 1, 512],
    };
    let len = lens[n % lens.len()];
    // 長さだけを変える（切り詰め・延長）。中身は固定の埋め草。
    let mut bytes = vec![0x5a; valid_len];
    bytes.resize(len, 0x5a);
    bytes
}

#[test]
fn abnormal_signature_length_is_rejected_before_the_port() {
    let rig = Rig::new();
    let mut count = [0usize; 6];
    let (mut accepted, mut port_calls) = (0usize, 0usize);
    for (c, (kind, alg)) in cells().into_iter().enumerate() {
        for n in 0..PER_CELL {
            let mut s = spec(kind, alg, n);
            s.sig = Some(abnormal_sig(alg, n));
            let (res, calls) = rig.check(&s, NOW_MS);
            assert_eq!(
                res,
                Err(VerifyRejection::BadSignature),
                "kind={kind:?} alg={alg:?} n={n}"
            );
            accepted += usize::from(res.is_ok());
            port_calls += calls;
            count[c] += 1;
        }
    }
    assert_eq!(accepted, 0);
    assert_eq!(port_calls, 0);
    assert_eq!(count, [PER_CELL; 6]);
}

#[test]
fn same_rig_accepts_unpadded_valid_tokens_and_non_future_nbf() {
    let rig = Rig::new();
    let mut accepted = 0usize;
    for (kind, alg) in cells() {
        for n in 0..PER_CELL {
            let claim = match n % 3 {
                0 => String::new(),
                1 => format!(",\"nbf\":{NOW_S}"),
                _ => format!(",\"nbf\":{}", NOW_S - 1 - (n as i64)),
            };
            let mut s = spec(kind, alg, n);
            s.extra_claim = &claim;
            let (res, calls) = rig.check(&s, NOW_MS);
            assert_eq!(res, Ok(()), "control kind={kind:?} alg={alg:?} n={n}");
            assert_eq!(calls, 1);
            accepted += 1;
        }
    }
    assert_eq!(accepted, 600);
}

#[test]
fn nbf_with_non_integer_value_is_malformed() {
    let rig = Rig::new();
    for (kind, alg) in cells() {
        for v in ["null", "\"1\"", "1.5", "1e3", "+1", "01", "true", "[]"] {
            let claim = format!(",\"nbf\":{v}");
            let mut s = spec(kind, alg, 0);
            s.extra_claim = &claim;
            assert_eq!(
                rig.check(&s, NOW_MS).0,
                Err(VerifyRejection::Malformed),
                "value={v} kind={kind:?} alg={alg:?}"
            );
        }
    }
}

#[test]
fn expired_is_reported_before_future_nbf() {
    let rig = Rig::new();
    for (kind, alg) in cells() {
        // 判定時刻（NOW_S + 700）より `nbf` が未来で、`exp`（NOW_S + 600）も過ぎた状態。
        let claim = format!(",\"nbf\":{}", NOW_S + 1000);
        let mut s = spec(kind, alg, 0);
        s.extra_claim = &claim;
        // 対照: `exp` 内の時刻では `nbf` の拒否になる（nbf が未来であることの確認）。
        assert_eq!(rig.check(&s, NOW_MS).0, Err(VerifyRejection::NotYetValid));
        // 両方の拒否条件が成立する時刻では `exp` の拒否が先。
        assert_eq!(
            rig.check(&s, NOW_MS + 700_000).0,
            Err(VerifyRejection::Expired)
        );
    }
}

#[test]
fn not_yet_valid_reason_is_distinct_and_carries_no_input() {
    assert_eq!(VerifyRejection::NotYetValid.reason(), "not_yet_valid");
    assert_eq!(format!("{:?}", VerifyRejection::NotYetValid), "NotYetValid");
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
        VerifyRejection::ForbiddenHeader,
        VerifyRejection::InvalidEncoding,
    ];
    assert!(others.iter().all(|r| r.reason() != "not_yet_valid"));
}
