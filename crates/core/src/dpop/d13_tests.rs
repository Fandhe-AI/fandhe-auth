//! D13 の試験（AGCR-22）。生成は決定的で、依存を足さない。
//!
//! 口は stub で、暗号の計算をしない。合格は proof の受理でも〔実機〕の証拠でもない（ACPT-7）。
//! RFC 7638 の既知解は `thumbprint_tests` にある。本番の SHA-256 での受理は TASK-428（AGCR-24）の範囲。

use std::collections::HashSet;

use super::DpopCheck;
use super::DpopError;
use super::cnf::check_cnf_jkt;
use super::rejection::{DpopRejection, ProofPlace};
use super::test_support::{base, enc, signed};
use super::thumbprint::{Sha256Port, key_thumbprint};

/// 暗号ではない決定的な偽の digest。
struct StubSha;

impl Sha256Port for StubSha {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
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
}

/// proof `i` の鍵の、stub での正しい `cnf.jkt`。
fn jkt_of(i: usize) -> String {
    key_thumbprint(signed(&base(i)).key(), &StubSha).to_base64url()
}

fn assert_rejected(r: Result<(), DpopError>) {
    let e = r.expect_err("must reject");
    assert_eq!(e, DpopError::CnfJkt);
    assert_eq!(e.check(), DpopCheck::CnfJkt);
    assert_eq!(
        e.rejection_at(ProofPlace::Resource),
        DpopRejection::Unauthorized
    );
}

fn run(i: usize, jkt: Option<&str>) -> Result<(), DpopError> {
    check_cnf_jkt(&signed(&base(i)), jkt, &StubSha)
}

#[test]
fn agcr_22_missing_cnf_rejected_100() {
    for i in 0..100 {
        assert_rejected(run(i, None));
    }
}

#[test]
fn agcr_22_other_key_jkt_rejected_100() {
    let mut seen = HashSet::new();
    for i in 0..100 {
        let other = jkt_of(i + 1000);
        assert_ne!(other, jkt_of(i));
        assert!(seen.insert(other.clone()));
        assert_rejected(run(i, Some(&other)));
    }
    assert_eq!(seen.len(), 100);
}

#[test]
fn agcr_22_proof_by_other_key_rejected_100() {
    let mut seen = HashSet::new();
    for i in 0..100 {
        let bound = jkt_of(i);
        assert_ne!(bound, jkt_of(i + 1000));
        assert!(seen.insert(bound.clone()));
        assert_rejected(run(i + 1000, Some(&bound)));
    }
    assert_eq!(seen.len(), 100);
}

#[test]
fn agcr_22_matching_jkt_accepted_100() {
    for i in 0..100 {
        assert_eq!(run(i, Some(&jkt_of(i))), Ok(()));
    }
}

#[test]
fn agcr_22_malformed_variants_rejected() {
    for i in 0..20 {
        let good = jkt_of(i);
        assert_eq!(good.len(), 43);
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
        let mut one_off = good.clone().into_bytes();
        one_off[0] = if one_off[0] == b'A' { b'B' } else { b'A' };
        let cases = [
            String::new(),
            format!("{good}="),
            good[..good.len() - 1].to_string(),
            format!(" {good}"),
            format!("{good} "),
            format!("{good}{good}"),
            swapped,
            standard,
            String::from_utf8(one_off).expect("ascii"),
        ];
        for c in &cases {
            // 入れ替えで同じになる値は不一致の対象にならない。
            if *c == good {
                continue;
            }
            assert_rejected(run(i, Some(c)));
        }
    }
}

#[test]
fn agcr_22_matches_jkt_unit() {
    let t = key_thumbprint(signed(&base(0)).key(), &StubSha);
    let good = t.to_base64url();
    assert!(t.matches_jkt(&good));
    let mut first = good.clone().into_bytes();
    first[0] = if first[0] == b'A' { b'B' } else { b'A' };
    let mut last = good.clone().into_bytes();
    let n = last.len() - 1;
    last[n] = if last[n] == b'A' { b'B' } else { b'A' };
    assert!(!t.matches_jkt(&String::from_utf8(first).expect("ascii")));
    assert!(!t.matches_jkt(&String::from_utf8(last).expect("ascii")));
    assert!(!t.matches_jkt(&good[1..]));
    assert!(!t.matches_jkt(&enc(&[0u8; 32])));
}

#[test]
fn agcr_27_debug_hides_thumbprint() {
    let s = signed(&base(0));
    let good = jkt_of(0);
    let t = key_thumbprint(s.key(), &StubSha);
    let text = format!("{s:?} {t:?}");
    assert!(!text.contains(&good));
}
