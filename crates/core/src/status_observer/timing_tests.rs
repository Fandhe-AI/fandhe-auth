//! 周期と有効期間の検査の試験（`RVPG-62` (5)(j)・`HOST-17`）。数値は要件の値ではない。

use std::time::Duration;

use super::timing::{StatusTiming, StatusTimingError};
use crate::auth_config::AuthConfig;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn cfg(interval: Option<Duration>, max_age: Option<Duration>) -> AuthConfig {
    let mut c = AuthConfig::new();
    if let Some(i) = interval {
        c = c.with_status_probe_interval(i);
    }
    if let Some(m) = max_age {
        c = c.with_status_snapshot_max_age(m);
    }
    c
}

#[test]
fn rvpg62_j_unset_probe_interval_is_rejected() {
    let r = StatusTiming::from_config(&cfg(None, Some(ms(3_000))));
    assert_eq!(r, Err(StatusTimingError::ProbeIntervalUnset));
}

#[test]
fn rvpg62_j_unset_max_age_is_rejected() {
    let r = StatusTiming::from_config(&cfg(Some(ms(1_000)), None));
    assert_eq!(r, Err(StatusTimingError::MaxAgeUnset));
}

#[test]
fn rvpg62_j_default_config_has_no_defaults_and_is_rejected() {
    assert!(StatusTiming::from_config(&AuthConfig::new()).is_err());
}

#[test]
fn host17_zero_millisecond_probe_interval_is_rejected() {
    for interval in [Duration::ZERO, Duration::from_micros(999)] {
        let r = StatusTiming::from_config(&cfg(Some(interval), Some(ms(3_000))));
        assert_eq!(r, Err(StatusTimingError::ProbeIntervalTooShort));
    }
    assert!(StatusTiming::from_config(&cfg(Some(ms(1)), Some(ms(1)))).is_ok());
}

#[test]
fn rvpg62_5_max_age_below_interval_is_rejected() {
    let r = StatusTiming::from_config(&cfg(Some(ms(1_000)), Some(ms(999))));
    assert_eq!(r, Err(StatusTimingError::MaxAgeShorterThanProbeInterval));
}

#[test]
fn rvpg62_5_max_age_equal_or_above_interval_is_accepted() {
    assert!(StatusTiming::from_config(&cfg(Some(ms(1_000)), Some(ms(1_000)))).is_ok());
    assert!(StatusTiming::from_config(&cfg(Some(ms(1_000)), Some(ms(1_001)))).is_ok());
}

#[test]
fn rvpg62_5_sub_millisecond_part_is_truncated_before_comparing() {
    let accepted = StatusTiming::from_config(&cfg(Some(ms(1)), Some(Duration::from_micros(1_999))));
    assert!(accepted.is_ok());
    let rejected = StatusTiming::from_config(&cfg(
        Some(Duration::from_micros(1_500)),
        Some(Duration::from_micros(1_900)),
    ));
    assert_eq!(
        rejected,
        Err(StatusTimingError::MaxAgeShorterThanProbeInterval)
    );
}

#[test]
fn rvpg62_5_accepted_values_are_read_back_unchanged() {
    let t = StatusTiming::from_config(&cfg(Some(ms(1_000)), Some(ms(3_000)))).expect("valid");
    assert_eq!(t.probe_interval(), ms(1_000));
    assert_eq!(t.max_age(), ms(3_000));
}

#[test]
fn host17_errors_name_the_item_and_hide_values() {
    let errors = [
        StatusTimingError::ProbeIntervalUnset,
        StatusTimingError::MaxAgeUnset,
        StatusTimingError::ProbeIntervalTooShort,
        StatusTimingError::MaxAgeShorterThanProbeInterval,
    ];
    for e in errors {
        let s = e.to_string();
        assert!(s.starts_with("invalid status_"));
        assert!(!s.chars().any(|c| c.is_ascii_digit()));
    }
    let shorter = StatusTiming::from_config(&cfg(Some(ms(7_777)), Some(ms(1_234))))
        .expect_err("shorter")
        .to_string();
    assert!(!shorter.contains("7777") && !shorter.contains("1234"));
}
