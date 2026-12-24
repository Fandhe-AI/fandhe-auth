//! 絶対期限の長さの検査の試験（TASK-223 1/8。`SESS-18`）。

use std::time::Duration;

use super::lifetime::{SessionAbsoluteLifetime, SessionAbsoluteLifetimeError};
use crate::auth_config::AuthConfig;

const DAY: Duration = Duration::from_secs(24 * 60 * 60);

fn check(value: Duration) -> Result<i64, SessionAbsoluteLifetimeError> {
    let config = AuthConfig::new().with_session_absolute_lifetime(value);
    SessionAbsoluteLifetime::from_config(&config).map(SessionAbsoluteLifetime::as_millis)
}

/// SESS-18: 既定の設定は 24 時間として受理する。
#[test]
fn default_is_accepted_as_one_day() {
    let lifetime = SessionAbsoluteLifetime::from_config(&AuthConfig::new()).expect("default");
    assert_eq!(lifetime.as_millis(), 86_400_000);
}

/// SESS-18・D-2026-12-08-3: 締める側の値は受理し、ミリ秒未満は切り捨てる。
#[test]
fn values_up_to_one_day_are_accepted() {
    assert_eq!(check(DAY), Ok(86_400_000));
    assert_eq!(check(DAY - Duration::from_secs(1)), Ok(86_399_000));
    assert_eq!(check(Duration::from_secs(3_600)), Ok(3_600_000));
    assert_eq!(check(Duration::from_millis(1)), Ok(1));
    assert_eq!(check(Duration::from_nanos(1_999_999)), Ok(1));
}

/// SESS-18・D-2026-12-08-3: 24 時間を超える値は拒否する。
#[test]
fn values_over_one_day_are_rejected() {
    for value in [
        DAY + Duration::from_nanos(1),
        DAY + Duration::from_millis(1),
        DAY + Duration::from_secs(1),
        DAY * 2,
        Duration::MAX,
    ] {
        assert_eq!(check(value), Err(SessionAbsoluteLifetimeError::TooLong));
    }
}

/// HOST-17: ミリ秒で 0 になる値は拒否する。
#[test]
fn values_under_one_millisecond_are_rejected() {
    for value in [Duration::ZERO, Duration::from_nanos(999_999)] {
        assert_eq!(check(value), Err(SessionAbsoluteLifetimeError::TooShort));
    }
}

/// SECR-23: 誤りの表示に設定値を載せない。
#[test]
fn lifetime_error_does_not_show_values() {
    for value in [DAY * 3, Duration::from_nanos(987_654)] {
        let error = check(value).expect_err("rejected");
        let shown = format!("{error:?} {error}");
        assert!(!shown.chars().any(|c| c.is_ascii_digit()), "value shown");
    }
}
