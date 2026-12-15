//! 渡す時刻で期限を判定する枠の自己試験（AUDB-16・ADB-8。TASK-593 4/8）。偽の判定だけで流し、DB は使わない。

use fandhe_auth_core::db_contract::{RefreshRotationOutcome, Rejection, StoreError};
use fandhe_auth_db_tests::contract::expiry_boundary::{
    BoundaryPoint, ExpiryProbe, ExpiryTarget, ExpiryVerdict, ProbeFuture, REPEATS, Side, TimeInput,
    TimePlacement, Validity, classify_expiry_ok, classify_refresh_expiry, classify_state_expiry,
    judge_boundary, probes, run_expiry_probes, run_expiry_probes_by_value,
};
use std::future::Future;
use std::task::{Context, Poll, Waker};

/// 2026 年相当の基準時刻（試験の値）。
const REF_NOW: i64 = 1_800_000_000_000;

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn judge(p: &ExpiryProbe, inclusive: bool) -> ExpiryVerdict {
    let valid = if inclusive {
        p.now_ms <= p.expires_at_ms
    } else {
        p.now_ms < p.expires_at_ms
    };
    if valid {
        ExpiryVerdict::Valid
    } else {
        ExpiryVerdict::Expired
    }
}

fn exclusive(p: &ExpiryProbe) -> ProbeFuture<'_> {
    Box::pin(async move { judge(p, false) })
}

fn inclusive(p: &ExpiryProbe) -> ProbeFuture<'_> {
    Box::pin(async move { judge(p, true) })
}

fn never(_: &ExpiryProbe) -> ProbeFuture<'_> {
    Box::pin(async { panic!("must not be called") })
}

#[test]
fn targets_round_trip_and_recovery_has_no_time_input() {
    assert_eq!(ExpiryTarget::ALL.len(), 6);
    for (i, t) in ExpiryTarget::ALL.iter().enumerate() {
        assert_eq!(ExpiryTarget::from_label(t.label()), Some(*t));
        assert!(t.case_id().starts_with("ADB-8/"));
        for u in &ExpiryTarget::ALL[i + 1..] {
            assert_ne!(t.label(), u.label());
        }
        let want = if *t == ExpiryTarget::RecoveryCode {
            TimeInput::NotInContract
        } else {
            TimeInput::PassedNow
        };
        assert_eq!(t.time_input(), want);
    }
    assert_eq!(ExpiryTarget::from_label("nope"), None);
}

#[test]
fn placements_hold_for_reference_and_break_when_shifted() {
    for p in TimePlacement::ALL {
        assert_eq!(p.check_against(REF_NOW), Ok(()));
    }
    assert_eq!(TimePlacement::Past1970.reference_side(), Side::Before);
    assert_eq!(TimePlacement::NearPast.reference_side(), Side::Before);
    assert_eq!(TimePlacement::Future2100.reference_side(), Side::After);
    // 1970 年の期限が 1970 年より前の基準では過去側にならない。
    assert!(TimePlacement::Past1970.check_against(0).is_err());
    // 2100 年を過ぎた基準では未来側にならない。
    assert!(
        TimePlacement::Future2100
            .check_against(5_000_000_000_000)
            .is_err()
    );
    // 近傍は 1 年以上 5 年以内の過去。
    assert!(
        TimePlacement::NearPast
            .check_against(1_700_000_000_000)
            .is_err()
    );
    assert!(
        TimePlacement::NearPast
            .check_against(2_100_000_000_000)
            .is_err()
    );
    // 日付から計算した値と比べる（1970 年の中・2100-01-01）。
    assert!(TimePlacement::Past1970.expires_at_ms() < 365 * 24 * 3600 * 1000);
    assert_eq!(TimePlacement::Future2100.expires_at_ms(), 4_102_444_800_000);
}

#[test]
fn boundary_points_and_expectation() {
    let exp = 1000;
    assert_eq!(BoundaryPoint::BeforeOneMs.now_ms(exp), Some(999));
    assert_eq!(BoundaryPoint::Exactly.now_ms(exp), Some(1000));
    assert_eq!(BoundaryPoint::AfterOneMs.now_ms(exp), Some(1001));
    assert_eq!(BoundaryPoint::AfterOneMs.now_ms(i64::MAX), None);
    assert_eq!(BoundaryPoint::BeforeOneMs.now_ms(i64::MIN), None);
    assert_eq!(BoundaryPoint::BeforeOneMs.expected(), Validity::Valid);
    assert_eq!(BoundaryPoint::Exactly.expected(), Validity::Expired);
    assert_eq!(BoundaryPoint::AfterOneMs.expected(), Validity::Expired);
}

#[test]
fn probes_cover_nine_cells_with_usable_times() {
    let v = probes(ExpiryTarget::Refresh);
    assert_eq!(v.len(), 9);
    for p in TimePlacement::ALL {
        for b in BoundaryPoint::ALL {
            assert_eq!(
                v.iter()
                    .filter(|x| x.placement == p && x.point == b)
                    .count(),
                1
            );
        }
    }
    for x in &v {
        assert!(x.later_ms > x.now_ms);
        assert!(0 <= x.earlier_ms && x.earlier_ms < x.expires_at_ms);
    }
}

#[test]
fn correct_judge_aligns_every_set() {
    let t = block_on(run_expiry_probes(
        ExpiryTarget::State,
        REPEATS,
        REF_NOW,
        exclusive,
    ));
    assert_eq!(t.sets(), 3 * REPEATS);
    assert_eq!(t.aligned_sets(), t.sets());
    assert_eq!((t.failed(), t.not_expressible()), (0, 0));
    let c = t.cell(TimePlacement::Future2100, BoundaryPoint::Exactly);
    assert_eq!((c.valid, c.expired, c.other), (0, REPEATS, 0));
}

#[test]
fn inclusive_judge_is_told_apart() {
    let t = block_on(run_expiry_probes(
        ExpiryTarget::AuthCode,
        REPEATS,
        REF_NOW,
        inclusive,
    ));
    assert_eq!(t.sets(), 3 * REPEATS);
    assert_eq!(t.aligned_sets(), 0);
    let c = t.cell(TimePlacement::NearPast, BoundaryPoint::Exactly);
    assert_eq!(c.valid, REPEATS);
}

#[test]
fn recovery_code_is_not_expressible_and_not_called() {
    let t = block_on(run_expiry_probes(
        ExpiryTarget::RecoveryCode,
        REPEATS,
        REF_NOW,
        never,
    ));
    assert_eq!(t.not_expressible(), 1);
    assert_eq!((t.sets(), t.aligned_sets()), (0, 0));
}

#[test]
fn empty_or_broken_runs_are_failures() {
    let zero = block_on(run_expiry_probes(
        ExpiryTarget::State,
        0,
        REF_NOW,
        exclusive,
    ));
    assert_eq!((zero.failed(), zero.sets(), zero.aligned_sets()), (1, 0, 0));
    // 基準が 1960 年だと 1970 年の置き方が崩れ、その置き方は流さず失敗に数える。
    let shifted = block_on(run_expiry_probes(
        ExpiryTarget::State,
        2,
        -300_000_000_000,
        exclusive,
    ));
    assert!(shifted.failed() >= 1);
    assert!(shifted.sets() < 3 * 2);
}

#[test]
fn unclassified_results_are_never_valid_or_expired() {
    assert_eq!(classify_state_expiry::<()>(&Ok(None)), ExpiryVerdict::Other);
    assert_eq!(classify_state_expiry(&Ok(Some(()))), ExpiryVerdict::Valid);
    for e in [
        StoreError::Unknown,
        StoreError::Retryable,
        StoreError::Rejected(Rejection::AlreadyConsumed),
        StoreError::Rejected(Rejection::Reused),
    ] {
        assert_eq!(classify_expiry_ok::<()>(&Err(e)), ExpiryVerdict::Other);
        assert_eq!(classify_state_expiry::<()>(&Err(e)), ExpiryVerdict::Other);
    }
    assert_eq!(
        classify_expiry_ok::<()>(&Err(StoreError::Rejected(Rejection::Expired))),
        ExpiryVerdict::Expired
    );
    assert_eq!(classify_expiry_ok(&Ok(())), ExpiryVerdict::Valid);
}

#[test]
fn refresh_classification_reads_only_rotated_and_expired() {
    use RefreshRotationOutcome::{ReuseDetected, Rotated};
    assert_eq!(classify_refresh_expiry(&Ok(Rotated)), ExpiryVerdict::Valid);
    assert_eq!(
        classify_refresh_expiry(&Ok(ReuseDetected)),
        ExpiryVerdict::Other
    );
    assert_eq!(
        classify_refresh_expiry(&Err(StoreError::Rejected(Rejection::Expired))),
        ExpiryVerdict::Expired
    );
    for e in [
        StoreError::Rejected(Rejection::AlreadyConsumed),
        StoreError::Unknown,
        StoreError::Retryable,
    ] {
        assert_eq!(classify_refresh_expiry(&Err(e)), ExpiryVerdict::Other);
    }
}

fn run_exclusive(
    target: ExpiryTarget,
    repeats: usize,
    now: i64,
) -> fandhe_auth_db_tests::contract::expiry_boundary::ExpiryTally {
    block_on(run_expiry_probes(target, repeats, now, exclusive))
}

#[test]
fn judge_accepts_only_a_fully_aligned_run() {
    for t in ExpiryTarget::ALL {
        if t == ExpiryTarget::RecoveryCode {
            continue;
        }
        let tally = run_exclusive(t, REPEATS, REF_NOW);
        assert_eq!(judge_boundary(t, &tally, REPEATS), Ok(()));
        // 繰り返しの数が合わない集計は合格にしない。
        assert!(judge_boundary(t, &tally, REPEATS + 1).is_err());
        assert!(judge_boundary(t, &tally, 0).is_err());
    }
}

#[test]
fn judge_rejects_inclusive_other_and_broken_placement() {
    let t = ExpiryTarget::State;
    let inc = block_on(run_expiry_probes(t, REPEATS, REF_NOW, inclusive));
    assert!(judge_boundary(t, &inc, REPEATS).is_err());
    // 分類外が 1 件でも混じれば不合格。
    let other = block_on(run_expiry_probes(t, REPEATS, REF_NOW, |p| {
        Box::pin(async move {
            if p.point == BoundaryPoint::Exactly {
                ExpiryVerdict::Other
            } else {
                judge(p, false)
            }
        })
    }));
    assert!(judge_boundary(t, &other, REPEATS).is_err());
    // 置き方が崩れた基準時刻の集計は不合格（流していない置き方がある）。
    let shifted = run_exclusive(t, REPEATS, -300_000_000_000);
    assert!(judge_boundary(t, &shifted, REPEATS).is_err());
}

#[test]
fn judge_never_passes_a_target_without_time_input() {
    let t = ExpiryTarget::RecoveryCode;
    let tally = block_on(run_expiry_probes(t, REPEATS, REF_NOW, never));
    let msg = judge_boundary(t, &tally, REPEATS).expect_err("must not pass");
    assert!(msg.contains("not expressible"), "{msg}");
}

#[test]
fn by_value_runner_matches_the_borrowed_one() {
    let by_ref = run_exclusive(ExpiryTarget::Refresh, REPEATS, REF_NOW);
    let by_val = block_on(run_expiry_probes_by_value(
        ExpiryTarget::Refresh,
        REPEATS,
        REF_NOW,
        |p| Box::pin(async move { judge(&p, false) }),
    ));
    assert_eq!(by_ref, by_val);
}
