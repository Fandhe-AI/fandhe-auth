//! D11 の試験（AGCR-20）。生成は決定的で、依存を足さない。
//!
//! 口は stub で暗号の計算をしない。合格は proof の受理でも〔実機〕の証拠でもない（ACPT-7）。
//! 窓の値は `limits` に宣言した初期値から取る（AGCR-26。要件の値ではない）。ちょうどの境界を受理する選択は人の確認待ち（TASK-431）。

use std::collections::HashSet;

use super::DpopCheck;
use super::DpopError;
use super::compact::check_compact_jwt;
use super::iat::{IatWindow, check_iat};
use super::rejection::{DpopRejection, ProofPlace};
use super::signature::{UNCOMPRESSED_POINT_LEN, verify_proof_signature};
use super::test_support::{Exact, MAX, MAX_JTI, WF, WP, base, bytes, signed, window};

const NOW_S: i64 = 1_700_000_000;
const NOW_MS: i64 = NOW_S * 1000;

fn with_iat(i: usize, iat: i64) -> super::test_support::Proof {
    base(i).p("iat", &iat.to_string())
}

fn check(i: usize, iat: i64, now_ms: i64, w: IatWindow) -> Result<(), DpopError> {
    check_iat(&signed(&with_iat(i, iat)), now_ms, w)
}

fn assert_all_rejected(values: &[i64]) {
    let mut seen = HashSet::new();
    for (i, v) in values.iter().enumerate() {
        assert!(seen.insert(*v), "duplicate {v}");
        let e = check(i, *v, NOW_MS, window()).expect_err("must reject");
        assert_eq!(e, DpopError::Iat);
        assert_eq!(e.check(), DpopCheck::Iat);
        assert_eq!(
            e.rejection_at(ProofPlace::TokenEndpoint),
            DpopRejection::InvalidDpopProof
        );
        assert_eq!(
            e.rejection_at(ProofPlace::Resource),
            DpopRejection::Unauthorized
        );
    }
    assert_eq!(seen.len(), 100);
}

#[test]
fn agcr_20_past_outside_rejected_100() {
    let mut v: Vec<i64> = vec![NOW_S - 3600, NOW_S - 86_400, 0, -1, i64::MIN, i64::MIN + 1];
    let mut k = 0;
    while v.len() < 100 {
        let c = NOW_S - i64::from(WP) - 1 - k;
        if !v.contains(&c) {
            v.push(c);
        }
        k += 1;
    }
    assert_all_rejected(&v);
}

#[test]
fn agcr_20_future_outside_rejected_100() {
    let mut v: Vec<i64> = vec![
        NOW_S + 31,
        NOW_S + 3600,
        i64::MAX / 4,
        i64::MAX,
        i64::MAX - 1,
    ];
    let mut k = 0;
    while v.len() < 100 {
        let c = NOW_S + i64::from(WF) + 1 + k;
        if !v.contains(&c) {
            v.push(c);
        }
        k += 1;
    }
    assert_all_rejected(&v);
}

#[test]
fn agcr_20_inner_boundary_accepted() {
    for i in 0..100 {
        assert_eq!(
            check(i, NOW_S - (i64::from(WP) - 1), NOW_MS, window()),
            Ok(())
        );
        assert_eq!(
            check(i, NOW_S + (i64::from(WF) - 1), NOW_MS, window()),
            Ok(())
        );
    }
    assert_eq!(check(0, NOW_S, NOW_MS, window()), Ok(()));
}

// ちょうどの境界を含める選択（PoC-9 に合わせた。人の確認待ち）を固定する。
#[test]
fn agcr_20_exact_edges_follow_poc() {
    assert_eq!(check(0, NOW_S - i64::from(WP), NOW_MS, window()), Ok(()));
    assert_eq!(check(1, NOW_S + i64::from(WF), NOW_MS, window()), Ok(()));
    assert_eq!(
        check(2, NOW_S - i64::from(WP) - 1, NOW_MS, window()),
        Err(DpopError::Iat)
    );
    assert_eq!(
        check(3, NOW_S + i64::from(WF) + 1, NOW_MS, window()),
        Err(DpopError::Iat)
    );
}

#[test]
fn agcr_20_subsecond_now() {
    let now = NOW_MS + 999;
    assert_eq!(
        check(0, NOW_S - i64::from(WP), now, window()),
        Err(DpopError::Iat)
    );
    assert_eq!(check(1, NOW_S - i64::from(WP) + 1, now, window()), Ok(()));
    assert_eq!(check(2, NOW_S + i64::from(WF), now, window()), Ok(()));
    assert_eq!(
        check(3, NOW_S + i64::from(WF) + 1, now, window()),
        Err(DpopError::Iat)
    );
    let now = NOW_MS + 1;
    assert_eq!(
        check(4, NOW_S - i64::from(WP), now, window()),
        Err(DpopError::Iat)
    );
    assert_eq!(check(5, NOW_S + i64::from(WF), now, window()), Ok(()));
    assert_eq!(
        check(6, NOW_S + i64::from(WF) + 1, now, window()),
        Err(DpopError::Iat)
    );
    let now = NOW_MS - 1;
    assert_eq!(check(7, NOW_S - i64::from(WP), now, window()), Ok(()));
    assert_eq!(
        check(8, NOW_S + i64::from(WF), now, window()),
        Err(DpopError::Iat)
    );
}

#[test]
fn agcr_20_window_is_configurable() {
    let past = NOW_S - 100;
    assert_eq!(check(0, past, NOW_MS, window()), Err(DpopError::Iat));
    assert_eq!(check(0, past, NOW_MS, IatWindow::new(120, 5)), Ok(()));
    let fut = NOW_S + 10;
    assert_eq!(check(1, fut, NOW_MS, window()), Err(DpopError::Iat));
    assert_eq!(check(1, fut, NOW_MS, IatWindow::new(60, 15)), Ok(()));
    let zero = IatWindow::new(0, 0);
    assert_eq!(check(2, NOW_S, NOW_MS, zero), Ok(()));
    assert_eq!(check(3, NOW_S - 1, NOW_MS, zero), Err(DpopError::Iat));
    assert_eq!(check(4, NOW_S + 1, NOW_MS, zero), Err(DpopError::Iat));
}

#[test]
fn agcr_20_extreme_values_do_not_panic() {
    let vals = [i64::MIN, i64::MAX, 0, -1, 1];
    let wins = [
        IatWindow::new(u32::MAX, u32::MAX),
        window(),
        IatWindow::new(0, 0),
    ];
    for (i, iat) in vals.iter().enumerate() {
        let s = signed(&with_iat(i, *iat));
        for now in vals {
            for w in wins {
                let got = check_iat(&s, now, w);
                let iat_ms = i128::from(*iat) * 1000;
                let lo = i128::from(now) - i128::from(w.past_secs()) * 1000;
                let hi = i128::from(now) + i128::from(w.future_secs()) * 1000;
                let want = if lo <= iat_ms && iat_ms <= hi {
                    Ok(())
                } else {
                    Err(DpopError::Iat)
                };
                assert_eq!(got, want);
            }
        }
    }
}

// AGCR-17: check_iat は &SignedProof しか受けず、D7 より前には呼べない。D7 で落ちる proof は SignedProof にならない。
#[test]
fn agcr_17_d11_requires_signed_proof() {
    let good = with_iat(0, NOW_S);
    let mut sig = good.sig.clone();
    sig[0] ^= 1;
    let v = good.render();
    let dot = v.rfind('.').expect("dot");
    let mut key = [0u8; UNCOMPRESSED_POINT_LEN];
    key[0] = 0x04;
    key[1..33].copy_from_slice(&bytes(0, 0, 32));
    key[33..].copy_from_slice(&bytes(0, 1, 32));
    let port = Exact {
        key,
        input: v.as_bytes()[..dot].to_vec(),
        sig: good.sig.clone(),
    };
    let vp = good.sig(sig).render();
    let proof = check_compact_jwt(vp.as_bytes(), MAX).expect("D2");
    let r = verify_proof_signature(&proof, MAX_JTI, &port);
    assert_eq!(r.err(), Some(DpopError::Signature));
}
