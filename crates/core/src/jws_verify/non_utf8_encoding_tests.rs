//! UTF-8 以外の符号化の拒否の試験（SIGN-60・RFC 8725 3.7。TASK-355 の 3/6）。〔モック〕
//! ヘッダとペイロードの JSON を UTF-16・UTF-32・不正な UTF-8 で符号化し、署名は正しく付けて、種別 3 × 方式 2 の各組 100 件を検証する。
//! 通っても SIGN-60 を確定にしない（ACPT-7）。人のレビュー（`TASK-83`）の代わりにならない。失敗の表示にトークン・鍵を出さない（SECR-23）。

use super::signature_stage::*;
use super::signature_stage_tests::{ExactRs256Verify, RingEs256Verify, Triple, key_set_from};
use super::*;
use crate::dpop::base64url;
use crate::es256_sign::Es256SignPort;
use crate::jws_issue::test_support::{RingEs256, SyntheticRs256, kid, test_jwks};

pub(super) const NOW_MS: i64 = 1_700_000_000_000;
pub(super) const NOW_S: i64 = NOW_MS / 1000;
pub(super) const ES_KID: &str = "es-test-key.1";
pub(super) const RS_KID: &str = "rs-test-key.1";
const PER_CELL: usize = 100;

pub(super) fn config(kind: TokenKind, alg: SigningAlg) -> VerifierConfig {
    VerifierConfig::new(
        VerifyIssuer::new("https://issuer.example").unwrap(),
        VerifyAudience::new("svc-a").unwrap(),
        kind,
        alg,
    )
}

pub(super) fn cells() -> Vec<(TokenKind, SigningAlg)> {
    TokenKind::ALL
        .iter()
        .flat_map(|k| SigningAlg::ALL.iter().map(move |a| (*k, *a)))
        .collect()
}

/// JSON テキストの符号化。`Bad` は正しい JSON の文字列の値の中に不正なバイト列を差し込む。
#[derive(Clone, Copy, Debug)]
pub(super) enum Enc {
    Utf8,
    Utf16 { be: bool, bom: bool },
    Utf32 { be: bool, bom: bool },
    Bad(&'static [u8]),
}

pub(super) const BAD_SEQUENCES: [&[u8]; 8] = [
    &[0x80],
    &[0xC0, 0xAF],
    &[0xED, 0xA0, 0x80],
    &[0xE3, 0x81],
    &[0xFF],
    &[0xFE],
    &[0xF4, 0x90, 0x80, 0x80],
    &[0xF8, 0x88, 0x80, 0x80, 0x80],
];

fn encode(text: &str, enc: Enc) -> Vec<u8> {
    match enc {
        Enc::Utf8 | Enc::Bad(_) => text.as_bytes().to_vec(),
        Enc::Utf16 { be, bom } => {
            let mut units: Vec<u16> = Vec::new();
            if bom {
                units.push(0xFEFF);
            }
            units.extend(text.encode_utf16());
            units
                .into_iter()
                .flat_map(|u| if be { u.to_be_bytes() } else { u.to_le_bytes() })
                .collect()
        }
        Enc::Utf32 { be, bom } => {
            let mut units: Vec<u32> = Vec::new();
            if bom {
                units.push(0xFEFF);
            }
            units.extend(text.chars().map(u32::from));
            units
                .into_iter()
                .flat_map(|u| if be { u.to_be_bytes() } else { u.to_le_bytes() })
                .collect()
        }
    }
}

/// 埋め草の値の中に（`Bad` なら）不正なバイト列を差し込んで JSON 全体のバイト列にする。
fn render(prefix: &str, filler: &str, suffix: &str, enc: Enc) -> Vec<u8> {
    match enc {
        Enc::Bad(bad) => {
            let mut v = prefix.as_bytes().to_vec();
            v.extend_from_slice(filler.as_bytes());
            v.extend_from_slice(bad);
            v.extend_from_slice(suffix.as_bytes());
            v
        }
        _ => encode(&format!("{prefix}{filler}{suffix}"), enc),
    }
}

pub(super) struct Spec {
    pub(super) kind: TokenKind,
    pub(super) alg: SigningAlg,
    pub(super) filler: String,
    /// ヘッダ・ペイロードの JSON の末尾に足す埋め草のメンバーの値。
    pub(super) extra: &'static str,
    pub(super) h_enc: Enc,
    pub(super) p_enc: Enc,
}

struct Built {
    token: String,
    known: Vec<Triple>,
}

pub(super) struct Rig {
    pub(super) es: RingEs256,
    pub(super) keys: VerifyKeySet,
}

impl Rig {
    pub(super) fn new() -> Self {
        let es = RingEs256::new();
        let jwks = test_jwks(&es, &kid(ES_KID), &kid(RS_KID));
        let keys = key_set_from(&jwks);
        Self { es, keys }
    }

    fn build(&self, s: &Spec) -> Built {
        let kid_value = match s.alg {
            SigningAlg::Es256 => ES_KID,
            SigningAlg::Rs256 => RS_KID,
        };
        let h_prefix = format!(
            "{{\"alg\":\"{}\",\"kid\":\"{kid_value}\",\"typ\":\"{}\",\"xh\":\"",
            s.alg.header_name(),
            s.kind.typ()
        );
        let p_prefix = format!(
            "{{\"iss\":\"https://issuer.example\",\"aud\":\"svc-a\",\"exp\":{}{},\"xp\":\"",
            NOW_S + 600,
            super::claim_sets::kind_fill(s.kind)
        );
        let suffix = format!("{}\"}}", s.extra);
        let h = base64url::encode(&render(&h_prefix, &s.filler, &suffix, s.h_enc));
        let p = base64url::encode(&render(&p_prefix, &s.filler, &suffix, s.p_enc));
        let input = format!("{h}.{p}");
        let (sig, known) = match s.alg {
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
        Built {
            token: format!("{input}.{}", base64url::encode(&sig)),
            known,
        }
    }

    /// 署名の段からクレームの段まで通す。戻りは (結果, 署名の口の呼び出し回数)。
    pub(super) fn check(&self, s: &Spec) -> (Result<(), VerifyRejection>, usize) {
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
            .and_then(|c| cfg.check_claims(c, NOW_MS))
            .map(|_| ());
        (res, es.calls.get() + rs.calls.get())
    }
}

/// 件番号ごとに長さと文字を変える埋め草。ASCII・`é`・`あ`・サロゲートの対になる `𝄞` を混ぜる。
pub(super) fn filler(n: usize) -> String {
    let unit = ["a", "é", "あ", "𝄞"][n % 4];
    unit.repeat(n % 7)
}

/// 壊す部。0 = ヘッダだけ、1 = ペイロードだけ、2 = 両方。
fn spec_with(
    kind: TokenKind,
    alg: SigningAlg,
    n: usize,
    bad: impl Fn(usize) -> Enc,
) -> (Spec, usize) {
    let part = n % 3;
    let enc = bad(n);
    let (h_enc, p_enc) = match part {
        0 => (enc, Enc::Utf8),
        1 => (Enc::Utf8, enc),
        _ => (enc, enc),
    };
    (
        Spec {
            kind,
            alg,
            filler: filler(n),
            extra: "",
            h_enc,
            p_enc,
        },
        part,
    )
}

fn run_matrix(label: &str, bad: impl Fn(usize) -> Enc) {
    let rig = Rig::new();
    let mut count = [0usize; 6];
    let (mut accepted, mut header_calls, mut payload_calls) = (0usize, 0usize, 0usize);
    for (c, (kind, alg)) in cells().into_iter().enumerate() {
        for n in 0..PER_CELL {
            let (s, part) = spec_with(kind, alg, n, &bad);
            let (res, calls) = rig.check(&s);
            assert_eq!(
                res,
                Err(VerifyRejection::InvalidEncoding),
                "{label} part={part} kind={kind:?} alg={alg:?} n={n} h_enc={:?} p_enc={:?}",
                s.h_enc,
                s.p_enc
            );
            accepted += usize::from(res.is_ok());
            // ヘッダの誤りは署名の口の前で拒む。ペイロードだけの誤りは署名の段を通り、クレームの段で拒む。
            if part == 1 {
                assert_eq!(calls, 1, "{label} kind={kind:?} alg={alg:?} n={n}");
                payload_calls += calls;
            } else {
                assert_eq!(calls, 0, "{label} kind={kind:?} alg={alg:?} n={n}");
                header_calls += calls;
            }
            count[c] += 1;
        }
    }
    assert_eq!(accepted, 0);
    assert_eq!(header_calls, 0);
    assert!(payload_calls > 0);
    assert_eq!(count, [PER_CELL; 6]);
}

#[test]
fn utf16_is_rejected_as_invalid_encoding() {
    run_matrix("utf16", |n| Enc::Utf16 {
        be: n % 2 == 0,
        bom: n % 5 < 2,
    });
}

#[test]
fn utf32_is_rejected_as_invalid_encoding() {
    run_matrix("utf32", |n| Enc::Utf32 {
        be: n % 2 == 0,
        bom: n % 5 < 2,
    });
}

#[test]
fn invalid_utf8_bytes_are_rejected_as_invalid_encoding() {
    run_matrix("bad_utf8", |n| {
        Enc::Bad(BAD_SEQUENCES[n % BAD_SEQUENCES.len()])
    });
}

#[test]
fn check_compact_rejects_non_utf8_header_as_invalid_encoding() {
    let rig = Rig::new();
    for (kind, alg) in cells() {
        for n in 0..20 {
            let enc = if n % 2 == 0 {
                Enc::Utf16 {
                    be: n % 4 == 0,
                    bom: n % 3 == 0,
                }
            } else {
                Enc::Bad(BAD_SEQUENCES[n % BAD_SEQUENCES.len()])
            };
            let s = Spec {
                kind,
                alg,
                filler: filler(n),
                extra: "",
                h_enc: enc,
                p_enc: Enc::Utf8,
            };
            let built = rig.build(&s);
            assert_eq!(
                config(kind, alg).allowlist().check_compact(&built.token),
                Err(VerifyRejection::InvalidEncoding),
                "kind={kind:?} alg={alg:?} n={n}"
            );
        }
    }
}

/// 生の NUL と UTF-8 の BOM は UTF-8 として正しいが、JSON のテキストではないため同じ区分で拒む〔提案〕。
#[test]
fn raw_nul_and_utf8_bom_are_invalid_encoding() {
    let rig = Rig::new();
    for (kind, alg) in cells() {
        for bom in [false, true] {
            for part in 0..2 {
                // NUL は文字列の値の中に、BOM は先頭に置く。
                let mk = |prefix: &str, suffix: &str| -> Vec<u8> {
                    if bom {
                        [
                            &[0xEF, 0xBB, 0xBF][..],
                            prefix.as_bytes(),
                            suffix.as_bytes(),
                        ]
                        .concat()
                    } else {
                        [prefix.as_bytes(), &[0x00][..], suffix.as_bytes()].concat()
                    }
                };
                let (token, known) = custom_token(&rig, kind, alg, part, &mk);
                let cfg = config(kind, alg);
                let (es, rs) = (RingEs256Verify::new(), ExactRs256Verify::new(known));
                let ports = VerifyPorts {
                    es256: &es,
                    rs256: &rs,
                };
                let res = cfg
                    .allowlist()
                    .verify_compact(&token, &rig.keys, &ports)
                    .and_then(|c| cfg.check_claims(c, NOW_MS))
                    .map(|_| ());
                assert_eq!(
                    res,
                    Err(VerifyRejection::InvalidEncoding),
                    "bom={bom} part={part} kind={kind:?} alg={alg:?}"
                );
            }
        }
    }
}

/// `part` 0 = ヘッダ、1 = ペイロードのバイト列を `mk(prefix, suffix)` で作ったものに差し替えたトークンと既知の組。
fn custom_token(
    rig: &Rig,
    kind: TokenKind,
    alg: SigningAlg,
    part: usize,
    mk: &dyn Fn(&str, &str) -> Vec<u8>,
) -> (String, Vec<Triple>) {
    let kid_value = match alg {
        SigningAlg::Es256 => ES_KID,
        SigningAlg::Rs256 => RS_KID,
    };
    let h_prefix = format!(
        "{{\"alg\":\"{}\",\"kid\":\"{kid_value}\",\"typ\":\"{}\",\"xh\":\"",
        alg.header_name(),
        kind.typ()
    );
    let p_prefix = format!(
        "{{\"iss\":\"https://issuer.example\",\"aud\":\"svc-a\",\"exp\":{}{},\"xp\":\"",
        NOW_S + 600,
        super::claim_sets::kind_fill(kind)
    );
    let h_bytes = if part == 0 {
        mk(&h_prefix, "x\"}")
    } else {
        format!("{h_prefix}x\"}}").into_bytes()
    };
    let p_bytes = if part == 1 {
        mk(&p_prefix, "x\"}")
    } else {
        format!("{p_prefix}x\"}}").into_bytes()
    };
    let input = format!(
        "{}.{}",
        base64url::encode(&h_bytes),
        base64url::encode(&p_bytes)
    );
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

/// エスケープした `\u0000`（字句）は生の NUL ではなく、符号化の誤りにならない。
#[test]
fn escaped_nul_is_not_an_encoding_error() {
    let rig = Rig::new();
    for (kind, alg) in cells() {
        let mut s = spec_with(kind, alg, 0, |_| Enc::Utf8).0;
        s.extra = "\\u0000";
        assert_eq!(rig.check(&s), (Ok(()), 1), "kind={kind:?} alg={alg:?}");
    }
}

/// 拒否しすぎていないことの対照（正式な確認は `parse_panic_tests`〔4/6〕）。多バイトの UTF-8 を含む正しいトークンは受理される。
#[test]
fn same_rig_accepts_valid_utf8_with_multibyte() {
    let rig = Rig::new();
    for (kind, alg) in cells() {
        for n in 0..8 {
            let s = Spec {
                kind,
                alg,
                filler: filler(n + 4),
                extra: "",
                h_enc: Enc::Utf8,
                p_enc: Enc::Utf8,
            };
            assert_eq!(
                rig.check(&s),
                (Ok(()), 1),
                "kind={kind:?} alg={alg:?} n={n}"
            );
        }
    }
}

#[test]
fn invalid_encoding_reason_is_distinct_and_carries_no_input() {
    assert_eq!(
        VerifyRejection::InvalidEncoding.reason(),
        "invalid_encoding"
    );
    assert_eq!(
        format!("{:?}", VerifyRejection::InvalidEncoding),
        "InvalidEncoding"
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
        VerifyRejection::ForbiddenHeader,
        VerifyRejection::NotYetValid,
    ];
    assert!(others.iter().all(|r| r.reason() != "invalid_encoding"));
}
