//! 閾値の判定の単体試験（`AVLB-31`・`CLM-20`・TASK-554 2/6）。境界の値は直値で書く。

use super::*;
use crate::auth_config::AuthConfig;

const WITHIN: ThresholdJudgment = ThresholdJudgment::Within;
const EXCEEDED: ThresholdJudgment = ThresholdJudgment::Alert(AlertReason::Exceeded);
const MAY_EXCEED: ThresholdJudgment = ThresholdJudgment::Alert(AlertReason::MayExceed);

fn check(cases: &[(i64, i64, ThresholdJudgment)]) {
    for &(min_ms, max_ms, expected) in cases {
        let actual = judge(TSkew::INITIAL, ClockOffset::Known { min_ms, max_ms });
        assert_eq!(actual, expected, "幅 ({min_ms}, {max_ms})");
    }
}

#[test]
fn avlb31_threshold_is_half_of_t_skew() {
    assert_eq!(TSkew::INITIAL.0, 5_000);
    assert_eq!(TSkew::INITIAL.alert_threshold_ms(), 2_500);
    assert_eq!(TSkew::new(5_000), Some(TSkew::INITIAL));
}

#[test]
fn clm20_t_skew_rejects_looser_and_non_positive_values() {
    for ms in [5_001, 10_000, i64::MAX, 0, -1, i64::MIN] {
        assert_eq!(TSkew::new(ms), None, "{ms}");
    }
    for ms in [1, 4_999, 5_000] {
        assert!(TSkew::new(ms).is_some(), "{ms}");
    }
}

#[test]
fn avlb31_tightened_t_skew_moves_the_threshold() {
    // (T_skew, 超えない最大の差)。奇数は半分を超える最小の整数の手前。
    for (t_skew_ms, within_ms) in [(2_000, 1_000), (2_001, 1_000), (4_999, 2_499), (1, 0)] {
        let t_skew = TSkew::new(t_skew_ms).expect("範囲内の値");
        for sign in [1, -1] {
            let inside = sign * within_ms;
            let outside = sign * (within_ms + 1);
            for (offset_ms, expected) in [(inside, WITHIN), (outside, EXCEEDED)] {
                let offset = ClockOffset::Known {
                    min_ms: offset_ms,
                    max_ms: offset_ms,
                };
                assert_eq!(
                    judge(t_skew, offset),
                    expected,
                    "T_skew {t_skew_ms}, 差 {offset_ms}"
                );
            }
        }
    }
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
            judge(TSkew::INITIAL, ClockOffset::Unknown(reason)),
            ThresholdJudgment::Unknown(reason)
        );
    }
}

#[test]
fn avlb31_out_of_range_alerts() {
    assert_eq!(
        judge(
            TSkew::INITIAL,
            ClockOffset::Unknown(UnknownReason::OutOfRange)
        ),
        MAY_EXCEED
    );
}

#[test]
fn avlb31_judgment_debug_has_no_value() {
    assert_eq!(format!("{:?}", TSkew::INITIAL), "TSkew");
    for (min_ms, max_ms) in [(0, 0), (7_654, 7_654), (-7_654, 7_654)] {
        let text = format!(
            "{:?}",
            judge(TSkew::INITIAL, ClockOffset::Known { min_ms, max_ms })
        );
        assert!(
            !text.chars().any(|c| c.is_ascii_digit()),
            "数字が出た: {text}"
        );
    }
}

fn skew_config(skew: Duration) -> AuthConfig {
    AuthConfig::new().with_clock_skew(skew)
}

#[test]
fn clm20_configured_t_skew_bounds() {
    let max = Duration::from_secs(5);
    let one_ns = Duration::from_nanos(1);
    for ok in [Duration::from_millis(1), max - one_ns, max] {
        assert!(TSkew::from_config(&skew_config(ok)).is_ok(), "{ok:?}");
    }
    for long in [max + one_ns, Duration::MAX] {
        let result = TSkew::from_config(&skew_config(long));
        assert_eq!(result, Err(TSkewError::TooLong), "{long:?}");
    }
    for short in [Duration::ZERO, Duration::from_micros(999)] {
        let result = TSkew::from_config(&skew_config(short));
        assert_eq!(result, Err(TSkewError::TooShort), "{short:?}");
    }
}

/// `AVLB-31`: 締めた `clock_skew` に警報の閾値が追従する。
#[test]
fn avlb31_configured_t_skew_moves_the_threshold() {
    let t_skew = TSkew::from_config(&skew_config(Duration::from_secs(2))).expect("範囲内の値");
    assert_eq!(t_skew.alert_threshold_ms(), 1_000);
}
