//! D12 の試験（AGCR-21）。生成は決定的で、依存を足さない。
//!
//! 口は stub で、暗号の計算をしない。合格は proof の受理でも〔実機〕の証拠でもない（ACPT-7）。
//! 本物の SHA-256 での proof 全体の受理（RFC 9449 の例）は、本番の実装の結線（TASK-427）と AGCR-24 の範囲で、ここでは見ない。
//! stub は RFC 9449 の例のトークンにだけ既知の digest を返し、ほかは入力から作った偽の値を返す。

use core::cell::Cell;
use std::collections::HashSet;

use fandhe_auth_secret::SecretString;

use super::DpopCheck;
use super::DpopError;
use super::ath::check_ath;
use super::rejection::{DpopRejection, ProofPlace};
use super::test_support::{Proof, base, enc, signed};
use super::thumbprint::Sha256Port;

const RFC_TOKEN: &str = "Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU";
const RFC_ATH: &str = "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo";
const RFC_DIGEST: [u8; 32] = [
    0x7d, 0x41, 0xf2, 0x3b, 0x6a, 0xf6, 0x67, 0x70, 0xd9, 0xe7, 0x71, 0x2c, 0x36, 0xb5, 0x81, 0x6f,
    0x4c, 0x56, 0x5e, 0x86, 0x8d, 0xcb, 0x9f, 0x48, 0x88, 0xa0, 0x80, 0xaa, 0x4b, 0x26, 0x40, 0x4a,
];

/// 暗号ではない決定的な偽の digest。トークンの値は保持せず、呼び出し回数と既知の入力の一致の回数だけ数える。
struct StubSha {
    calls: Cell<usize>,
    rfc_hits: Cell<usize>,
}

impl StubSha {
    fn new() -> Self {
        Self {
            calls: Cell::new(0),
            rfc_hits: Cell::new(0),
        }
    }
}

fn fake(input: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (k, o) in out.iter_mut().enumerate() {
        let mut h: u64 = 0x0123_4567_89ab_cdef ^ (k as u64);
        for b in input {
            h = (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_0f01 + 2 * (k as u64));
        }
        h ^= h >> 32;
        h = h.wrapping_mul(0xd6e8_feb8_6659_fd93);
        h ^= h >> 29;
        *o = h as u8;
    }
    out
}

impl Sha256Port for StubSha {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        self.calls.set(self.calls.get() + 1);
        if input == RFC_TOKEN.as_bytes() {
            self.rfc_hits.set(self.rfc_hits.get() + 1);
            RFC_DIGEST
        } else {
            fake(input)
        }
    }
}

fn token(i: usize) -> SecretString {
    SecretString::new(format!("tok-{i}"))
}

/// stub での、トークン `t` の正しい `ath`。
fn ath_of(t: &str) -> String {
    enc(&fake(t.as_bytes()))
}

fn q(s: &str) -> String {
    format!("\"{s}\"")
}

fn with_ath(i: usize, ath_json: &str) -> Proof {
    base(i).p("ath", ath_json)
}

fn run(p: &Proof, t: &SecretString) -> Result<(), DpopError> {
    check_ath(&signed(p), t, &StubSha::new())
}

fn assert_rejected(r: Result<(), DpopError>) {
    let e = r.expect_err("must reject");
    assert_eq!(e, DpopError::Ath);
    assert_eq!(e.check(), DpopCheck::Ath);
    assert_eq!(
        e.rejection_at(ProofPlace::Resource),
        DpopRejection::Unauthorized
    );
}

#[test]
fn agcr_21_missing_ath_rejected_100() {
    let mut seen = HashSet::new();
    for i in 0..100 {
        assert!(seen.insert(i));
        assert_rejected(run(&base(i), &token(i)));
    }
    assert_eq!(seen.len(), 100);
}

#[test]
fn agcr_21_other_token_ath_rejected_100() {
    let mut seen = HashSet::new();
    for i in 0..100 {
        let other = ath_of(&format!("tok-{}", i + 1000));
        assert_ne!(other, ath_of(&format!("tok-{i}")));
        assert!(seen.insert(other.clone()));
        assert_rejected(run(&with_ath(i, &q(&other)), &token(i)));
    }
    assert_eq!(seen.len(), 100);
}

#[test]
fn agcr_21_empty_ath_rejected_100() {
    for i in 0..100 {
        assert_rejected(run(&with_ath(i, "\"\""), &token(i)));
    }
}

#[test]
fn agcr_21_padded_ath_rejected_100() {
    for i in 0..100 {
        let good = ath_of(&format!("tok-{i}"));
        assert_eq!(good.len(), 43);
        assert_rejected(run(&with_ath(i, &q(&format!("{good}="))), &token(i)));
    }
}

#[test]
fn agcr_21_matching_ath_accepted_100() {
    for i in 0..100 {
        let good = ath_of(&format!("tok-{i}"));
        assert_eq!(run(&with_ath(i, &q(&good)), &token(i)), Ok(()));
    }
}

#[test]
fn agcr_21_malformed_variants_rejected() {
    for i in 0..20 {
        let t = token(i);
        let good = ath_of(&format!("tok-{i}"));
        let swapped: String = good
            .chars()
            .map(|c| {
                if c.is_ascii_lowercase() {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                }
            })
            .collect();
        let standard = good.replace('-', "+").replace('_', "/");
        let cases = [
            q(&swapped),
            q(&good[..good.len() - 1]),
            q(&format!(" {good}")),
            q(&format!("{good} ")),
            q(&format!("{good}{good}")),
            "1".to_string(),
            "null".to_string(),
            "true".to_string(),
            "{}".to_string(),
            "[]".to_string(),
            format!("[{}]", q(&good)),
        ];
        for c in &cases {
            // 入れ替えで同じになる値は不一致の対象にならない。
            if *c == q(&good) {
                continue;
            }
            assert_rejected(run(&with_ath(i, c), &t));
        }
        if standard != good {
            assert_rejected(run(&with_ath(i, &q(&standard)), &t));
        }
    }
}

#[test]
fn agcr_21_empty_access_token_rejected() {
    let empty = SecretString::new("");
    let stub = StubSha::new();
    assert_eq!(
        check_ath(&signed(&with_ath(0, &q(&enc(&fake(b""))))), &empty, &stub),
        Err(DpopError::Ath)
    );
    assert_eq!(stub.calls.get(), 0);
}

#[test]
fn agcr_21_rfc9449_known_answer() {
    let t = SecretString::new(RFC_TOKEN);
    let stub = StubSha::new();
    let p = with_ath(0, &q(RFC_ATH));
    assert_eq!(check_ath(&signed(&p), &t, &stub), Ok(()));
    // トークンのバイト列そのものを 1 回だけ渡す（`DPoP ` 等の接頭辞を付けない）。
    assert_eq!((stub.calls.get(), stub.rfc_hits.get()), (1, 1));
    assert_rejected(run(&p, &token(0)));
}

// D3 の受理範囲は変えない。`ath` の有無・型は D3〜D7 を通り、D12 が見る。
#[test]
fn agcr_21_d3_does_not_reject_ath_shapes() {
    for (i, v) in ["1", "null", "{}", "[]", "true", "\"x\"", "\"\""]
        .iter()
        .enumerate()
    {
        let _ = signed(&with_ath(i, v));
    }
    let _ = signed(&base(0));
}

#[test]
fn agcr_21_debug_hides_ath_and_token() {
    let good = ath_of("tok-0");
    let s = signed(&with_ath(0, &q(&good)));
    let text = format!("{s:?} {:?}", token(0));
    assert!(!text.contains(&good));
    assert!(!text.contains("tok-0"));
}
