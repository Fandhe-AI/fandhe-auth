//! 解析の panic 0 件と UTF-8 の対照の試験（SIGN-60・SIGN-16。TASK-355 の 4/6）。〔モック〕
//! 壊れた入力を種別 3 × 方式 2 の各組に流し、panic した件数を数えて 0 件であることを確かめる。
//! 対照として、正しい UTF-8 のトークン 600 件の全件受理と、同じ中身の UTF-16 の拒否を確かめる。
//! 乱数は決定的な擬似乱数。通っても SIGN-60 を確定にしない（ACPT-7）。人のレビュー（`TASK-83`）の代わりにならず、継続の fuzz は `TASK-117`。
//! 失敗の表示に群の名前・番号だけを出し、トークン・鍵・JSON の本文を出さない（SECR-23）。

use std::panic::{AssertUnwindSafe, catch_unwind};

use super::non_utf8_encoding_tests::{
    BAD_SEQUENCES, ES_KID, Enc, NOW_MS, NOW_S, RS_KID, Rig, Spec, cells, config, filler,
};
use super::signature_stage::*;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify, Triple};
use super::*;
use crate::dpop::{base64url, json_shape, parse_integer};
use crate::es256_sign::Es256SignPort;
use crate::jws_issue::test_support::SyntheticRs256;

const MUTATIONS_PER_CELL: usize = 200;
const VALID_PER_CELL: usize = 100;

/// 群ごとの集計。panic は `catch_unwind` の `Err` の件数。
#[derive(Default, Debug, PartialEq, Eq)]
struct Tally {
    run: usize,
    panics: usize,
    accepted: usize,
    sig_calls: usize,
}

/// 1 件を実行して panic を数える。`f` は (受理したか, 署名の口の呼び出し回数) を返す。
fn count(t: &mut Tally, f: impl FnOnce() -> (bool, usize)) {
    t.run += 1;
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok((ok, calls)) => {
            t.accepted += usize::from(ok);
            t.sig_calls += calls;
        }
        Err(_) => t.panics += 1,
    }
}

#[test]
fn sign_60_counter_sees_a_panic() {
    let mut t = Tally::default();
    count(&mut t, || (false, 0));
    count(&mut t, || panic!("self-test"));
    assert_eq!((t.run, t.panics), (2, 1));
}

fn valid_header(kind: TokenKind, alg: SigningAlg) -> String {
    let kid = match alg {
        SigningAlg::Es256 => ES_KID,
        SigningAlg::Rs256 => RS_KID,
    };
    format!(
        "{{\"alg\":\"{}\",\"kid\":\"{kid}\",\"typ\":\"{}\",\"xh\":\"x\"}}",
        alg.header_name(),
        kind.typ()
    )
}

fn payload_with(kind: TokenKind, exp: &str, aud: &str, extra: &str) -> String {
    format!(
        "{{\"iss\":\"https://issuer.example\",\"aud\":{aud},\"exp\":{exp}{}{extra}}}",
        super::claim_sets::kind_fill(kind)
    )
}

fn valid_payload(kind: TokenKind) -> String {
    payload_with(kind, &(NOW_S + 600).to_string(), "\"svc-a\"", "")
}

/// 署名を正しく付けたトークンと、RS256 の既知の組。
fn signed(rig: &Rig, alg: SigningAlg, h: &[u8], p: &[u8]) -> (String, Vec<Triple>) {
    let input = format!("{}.{}", base64url::encode(h), base64url::encode(p));
    let (sig, known) = match alg {
        SigningAlg::Es256 => (
            rig.es.sign_es256(input.as_bytes()).unwrap().to_vec(),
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
    (format!("{input}.{}", base64url::encode(&sig)), known)
}

/// 検証部の全段を通す。戻りは (受理したか, 署名の口の呼び出し回数)。
fn run_full(
    rig: &Rig,
    kind: TokenKind,
    alg: SigningAlg,
    token: &str,
    known: Vec<Triple>,
) -> (bool, usize) {
    let cfg = config(kind, alg);
    let (es, rs) = (RingEs256Verify::new(), ExactRs256Verify::new(known));
    let ports = VerifyPorts {
        es256: &es,
        rs256: &rs,
    };
    let ok = cfg
        .allowlist()
        .verify_compact(token, &rig.keys, &ports)
        .and_then(|c| cfg.check_claims(c, NOW_MS))
        .is_ok();
    (ok, es.calls.get() + rs.calls.get())
}

/// 正しい JSON を壊した UTF-8 のテキスト。(厳密な接頭辞, そのほか)。
fn broken_texts(valid: &str) -> (Vec<String>, Vec<String>) {
    let bounds: Vec<usize> = valid.char_indices().map(|(i, _)| i).collect();
    let prefixes: Vec<String> = bounds.iter().map(|&i| valid[..i].to_string()).collect();
    let mut others: Vec<String> = Vec::new();
    for &i in &bounds {
        for ins in ["é", "あ", "𝄞", "\\", "\\u", "\\ud800", "\"", "\u{0}"] {
            others.push(format!("{}{ins}{}", &valid[..i], &valid[i..]));
        }
    }
    for s in [
        "",
        "{",
        "}",
        "[",
        "null",
        "\"é",
        "{\"é",
        "{\"a\":\"\\",
        "{\"a\":\"\\é\"}",
        "{\"a\":\"\\u12\"}",
        "{\"a\":\"\\u12é4\"}",
        "{\"a\":\"\\ud800\"}",
        "{\"a\":\"\\udc00\"}",
        "{\"a\":\"\\ud800\\u0041\"}",
        "{\"a\":\"\\x\"}",
        "{\"a\":-}",
        "{\"a\":1e}",
        "{\"a\":1.}",
        "{\"a\":01}",
        "{\"a\":1é}",
        "{\"a\":é}",
        "{é:1}",
        "{\"a\"é1}",
        "{\"a\":1,}",
        "{\"a\":1}é",
        "{\"alg\":1,\"kid\":2,\"typ\":3}",
        "{\"alg\":\"ES256\",\"alg\":\"RS256\"}",
        "{\"alg\":[\"ES256\"]}",
        "{\"alg\":{\"a\":1}}",
        "{\"alg\":null,\"kid\":true,\"typ\":false}",
    ] {
        others.push(s.to_string());
    }
    others.push(format!(
        "{{\"a\":{}1{}}}",
        "[".repeat(10_000),
        "]".repeat(10_000)
    ));
    others.push(format!("{{\"a\":{}", "[".repeat(10_000)));
    others.push(format!("{{\"a\":{}", "{\"b\":".repeat(10_000)));
    others.push(format!("{{\"a\":{}", "9".repeat(5_000)));
    (prefixes, others)
}

#[test]
fn sign_60_token_shape_has_no_panic() {
    let rig = Rig::new();
    let mut inputs: Vec<String> = vec![String::new(), "é".into(), "あ.あ.あ".into(), "𝄞.𝄞".into()];
    for dots in 0..6 {
        inputs.push(".".repeat(dots));
        inputs.push(vec!["a"; dots + 1].join("."));
        inputs.push(vec!["é"; dots + 1].join("."));
    }
    for part in [
        "a", "ab", "abc", "abcde", "a=", "ab==", "a b", "a+b", "a/b", "é", "𝄞𝄞", "eyJ",
    ] {
        inputs.push(format!("{part}.{part}.{part}"));
        inputs.push(format!("{part}.e30.{part}"));
    }
    let mut t = Tally::default();
    for (kind, alg) in cells() {
        for tok in &inputs {
            count(&mut t, || {
                let r = config(kind, alg).allowlist().check_compact(tok);
                (r.is_ok(), 0)
            });
            count(&mut t, || run_full(&rig, kind, alg, tok, vec![]));
        }
    }
    assert_eq!((t.run, t.panics, t.accepted), (inputs.len() * 12, 0, 0));
}

#[test]
fn sign_60_broken_header_json_has_no_panic() {
    let rig = Rig::new();
    let (mut pre, mut oth) = (Tally::default(), Tally::default());
    let mut expected = 0;
    for (kind, alg) in cells() {
        let (prefixes, others) = broken_texts(&valid_header(kind, alg));
        expected += prefixes.len();
        let p = valid_payload(kind);
        for (texts, t) in [(&prefixes, &mut pre), (&others, &mut oth)] {
            for h in texts {
                let (tok, known) = signed(&rig, alg, h.as_bytes(), p.as_bytes());
                count(t, || {
                    let r = config(kind, alg).allowlist().check_compact(&tok);
                    (r.is_ok(), 0)
                });
                count(t, || run_full(&rig, kind, alg, &tok, known));
            }
        }
    }
    assert!(expected > 200);
    assert_eq!((pre.run, pre.panics, pre.accepted), (expected * 2, 0, 0));
    assert!(oth.run > 4_000);
    assert_eq!(oth.panics, 0);
}

#[test]
fn sign_60_broken_payload_json_has_no_panic() {
    let rig = Rig::new();
    let (mut pre, mut oth) = (Tally::default(), Tally::default());
    let mut expected = 0;
    for (kind, alg) in cells() {
        let (prefixes, others) = broken_texts(&valid_payload(kind));
        expected += prefixes.len();
        let h = valid_header(kind, alg);
        for (texts, t) in [(&prefixes, &mut pre), (&others, &mut oth)] {
            for p in texts {
                let (tok, known) = signed(&rig, alg, h.as_bytes(), p.as_bytes());
                count(t, || run_full(&rig, kind, alg, &tok, known));
            }
        }
    }
    // 署名の段を通ってペイロードの解析まで届いている（各件で署名の口が 1 回）。
    assert_eq!(
        (pre.run, pre.panics, pre.accepted, pre.sig_calls),
        (expected, 0, 0, expected)
    );
    assert_eq!((oth.panics, oth.sig_calls), (0, oth.run));
}

#[test]
fn sign_60_claim_edges_have_no_panic() {
    let rig = Rig::new();
    let exps = [
        "9223372036854775807",
        "9223372036854775808",
        "-9223372036854775808",
        "-9223372036854775809",
        "1e400",
        "1e5",
        "1.5",
        "-0",
        "0",
        "\"1700000600\"",
        "null",
        "[]",
        "{}",
        "true",
        "",
    ];
    let huge = "9".repeat(400);
    let auds = [
        "\"svc-a\"",
        "[]",
        "[\"svc-a\"]",
        "[[\"svc-a\"]]",
        "{}",
        "[{}]",
        "[\"\"]",
        "[\"é\",\"svc-a\"]",
        "null",
        "1",
        "\"\"",
    ];
    let extras = [
        ",\"events\":1",
        ",\"events\":{\"é\":{}}",
        ",\"events\":{\"a\":{\"b\":[[[[]]]]}}",
        ",\"events\":[]",
        ",\"iat\":9223372036854775807",
        ",\"nbf\":-9223372036854775808",
        ",\"nbf\":1e400",
        ",\"iat\":1.0",
        ",\"nonce\":\"é\"",
    ];
    let mut t = Tally::default();
    let mut n = 0;
    for (kind, alg) in cells() {
        let h = valid_header(kind, alg);
        let mut texts: Vec<String> = Vec::new();
        for e in exps.iter().copied().chain([huge.as_str()]) {
            texts.push(payload_with(kind, e, "\"svc-a\"", ""));
        }
        for a in auds {
            texts.push(payload_with(kind, &(NOW_S + 600).to_string(), a, ""));
        }
        for x in extras {
            texts.push(payload_with(
                kind,
                &(NOW_S + 600).to_string(),
                "\"svc-a\"",
                x,
            ));
        }
        n += texts.len();
        for p in &texts {
            let (tok, known) = signed(&rig, alg, h.as_bytes(), p.as_bytes());
            count(&mut t, || run_full(&rig, kind, alg, &tok, known));
        }
    }
    assert_eq!((t.run, t.panics, t.sig_calls), (n, 0, n));
    assert!(n > 200);
}

#[test]
fn sign_60_non_utf8_matrix_has_no_panic() {
    let rig = Rig::new();
    let mut encs: Vec<Enc> = Vec::new();
    for be in [false, true] {
        for bom in [false, true] {
            encs.push(Enc::Utf16 { be, bom });
            encs.push(Enc::Utf32 { be, bom });
        }
    }
    encs.extend(BAD_SEQUENCES.iter().map(|b| Enc::Bad(b)));
    let mut t = Tally::default();
    let mut n = 0;
    for (kind, alg) in cells() {
        for (i, enc) in encs.iter().enumerate() {
            for (h_enc, p_enc) in [(*enc, Enc::Utf8), (Enc::Utf8, *enc), (*enc, *enc)] {
                let s = Spec {
                    kind,
                    alg,
                    filler: filler(i),
                    extra: "",
                    h_enc,
                    p_enc,
                };
                n += 1;
                count(&mut t, || {
                    let r = rig.check(&s);
                    (r.0.is_ok(), r.1)
                });
            }
        }
    }
    assert_eq!((t.run, t.panics, t.accepted), (n, 0, 0));
}

struct Xorshift(u64);

impl Xorshift {
    /// xorshift64。試験の入力を決定的に散らすだけで、暗号用ではない。
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn mutate(rng: &mut Xorshift, src: &[u8]) -> Vec<u8> {
    let mut v = src.to_vec();
    for _ in 0..=rng.below(3) {
        let i = rng.below(v.len().max(1));
        match rng.below(5) {
            0 if !v.is_empty() => v[i] ^= 1 << rng.below(8),
            1 => {
                let ins: &[u8] = [
                    &b"\xc3\xa9"[..],
                    b"\xe3\x81\x82",
                    b"\xf0\x9d\x84\x9e",
                    b"\\",
                    b"\"",
                    b"\xff",
                ][rng.below(6)];
                let at = i.min(v.len());
                v.splice(at..at, ins.iter().copied());
            }
            2 if !v.is_empty() => {
                v.remove(i);
            }
            3 if !v.is_empty() => v[i] = rng.next() as u8,
            _ if !v.is_empty() => v.truncate(i),
            _ => {}
        }
    }
    v
}

#[test]
fn sign_60_seeded_mutations_have_no_panic() {
    let rig = Rig::new();
    let mut rng = Xorshift(0x5160_0004_0355);
    let mut t = Tally::default();
    for (kind, alg) in cells() {
        let (h, p) = (valid_header(kind, alg), valid_payload(kind));
        for n in 0..MUTATIONS_PER_CELL {
            let (hb, pb) = if n % 2 == 0 {
                (mutate(&mut rng, h.as_bytes()), p.clone().into_bytes())
            } else {
                (h.clone().into_bytes(), mutate(&mut rng, p.as_bytes()))
            };
            let (tok, known) = signed(&rig, alg, &hb, &pb);
            count(&mut t, || run_full(&rig, kind, alg, &tok, known));
        }
    }
    assert_eq!((t.run, t.panics), (6 * MUTATIONS_PER_CELL, 0));
}

#[test]
fn sign_60_parser_parts_have_no_panic() {
    let mut texts: Vec<String> = Vec::new();
    for (kind, alg) in cells() {
        for v in [valid_header(kind, alg), valid_payload(kind)] {
            let (a, b) = broken_texts(&v);
            texts.extend(a);
            texts.extend(b);
        }
    }
    let mut t = Tally::default();
    for s in &texts {
        count(&mut t, || {
            let _ = base64url::decode(s.as_bytes());
            let _ = super::json_text(s.as_bytes());
            let _ = parse_integer(s);
            let _ = json_shape::decode_string(s);
            let _ = json_shape::decode_string_array(s);
            if let Some(ms) = json_shape::top_level_members(s) {
                for m in ms {
                    let _ = m;
                }
            }
            (false, 0)
        });
    }
    assert_eq!((t.run, t.panics), (texts.len(), 0));
    assert!(t.run > 10_000);
}

const EXTRAS: [&str; 4] = ["", "\\u00e9", "\\ud834\\udd1e", "\\u0000"];

#[test]
fn sign_60_valid_utf8_is_accepted_and_utf16_of_same_content_is_not() {
    let rig = Rig::new();
    let (mut ok, mut total, mut utf16_rejected) = (0, 0, 0);
    for (kind, alg) in cells() {
        for n in 0..VALID_PER_CELL {
            let mk = |h_enc, p_enc| Spec {
                kind,
                alg,
                filler: filler(n),
                extra: EXTRAS[n % 4],
                h_enc,
                p_enc,
            };
            total += 1;
            if rig.check(&mk(Enc::Utf8, Enc::Utf8)) == (Ok(()), 1) {
                ok += 1;
            }
            let enc = Enc::Utf16 {
                be: n % 2 == 0,
                bom: n % 3 == 0,
            };
            if rig.check(&mk(enc, enc)).0 == Err(VerifyRejection::InvalidEncoding) {
                utf16_rejected += 1;
            }
        }
    }
    assert_eq!((total, ok, utf16_rejected), (600, 600, 600));
}
