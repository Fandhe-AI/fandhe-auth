//! 閾値の判定の単体試験（`AVLB-31`・`CLM-20`・TASK-554 2/6）。境界の値は直値で書く。

use super::*;

const WITHIN: ThresholdJudgment = ThresholdJudgment::Within;
const EXCEEDED: ThresholdJudgment = ThresholdJudgment::Alert(AlertReason::Exceeded);
const MAY_EXCEED: ThresholdJudgment = ThresholdJudgment::Alert(AlertReason::MayExceed);

fn check(cases: &[(i64, i64, ThresholdJudgment)]) {
    for &(min_ms, max_ms, expected) in cases {
        let actual = judge(ClockOffset::Known { min_ms, max_ms });
        assert_eq!(actual, expected, "幅 ({min_ms}, {max_ms})");
    }
}

#[test]
fn avlb31_threshold_is_half_of_t_skew() {
    assert_eq!(T_SKEW_MS, 5_000);
    assert_eq!(ALERT_THRESHOLD_MS, 2_500);
}

#[test]
fn avlb31_exactly_half_is_within() {
    check(&[
        (0, 0, WITHIN),
        (2_500, 2_500, WITHIN),
        (-2_500, -2_500, WITHIN),
        (-2_500, 2_500, WITHIN),
    ]);
}

#[test]
fn avlb31_over_half_alerts_for_both_signs() {
    check(&[(2_501, 2_501, EXCEEDED), (-2_501, -2_501, EXCEEDED)]);
}

#[test]
fn avlb31_range_across_the_threshold_may_exceed() {
    check(&[
        (2_500, 2_501, MAY_EXCEED),
        (-2_501, -2_500, MAY_EXCEED),
        (-2_501, 2_501, MAY_EXCEED),
    ]);
}

#[test]
fn avlb31_extreme_values_do_not_overflow() {
    check(&[
        (i64::MIN, i64::MIN, EXCEEDED),
        (i64::MAX, i64::MAX, EXCEEDED),
        (i64::MIN, i64::MAX, MAY_EXCEED),
        (i64::MIN, 0, MAY_EXCEED),
        (0, i64::MAX, MAY_EXCEED),
    ]);
}

#[test]
fn avlb31_unknown_is_neither_within_nor_alert() {
    for reason in [
        UnknownReason::DbError,
        UnknownReason::DbTimeout,
        UnknownReason::ClockWentBack,
    ] {
        assert_eq!(
            judge(ClockOffset::Unknown(reason)),
            ThresholdJudgment::Unknown(reason)
        );
    }
}

#[test]
fn avlb31_out_of_range_alerts() {
    assert_eq!(
        judge(ClockOffset::Unknown(UnknownReason::OutOfRange)),
        MAY_EXCEED
    );
}

#[test]
fn avlb31_judgment_debug_has_no_value() {
    for (min_ms, max_ms) in [(0, 0), (7_654, 7_654), (-7_654, 7_654)] {
        let text = format!("{:?}", judge(ClockOffset::Known { min_ms, max_ms }));
        assert!(
            !text.chars().any(|c| c.is_ascii_digit()),
            "数字が出た: {text}"
        );
    }
}
