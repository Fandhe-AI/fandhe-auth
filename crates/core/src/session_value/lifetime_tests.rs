//! 絶対期限の長さの検査と期限の計算の試験（TASK-223。`SESS-18`）。

use std::time::Duration;

use super::lifetime::{SessionAbsoluteLifetime, SessionAbsoluteLifetimeError};
use crate::auth_config::AuthConfig;
use crate::db_contract::{
    PrincipalId, SessionLineageId, SessionRecord, SessionRecordError, SessionValueHash,
};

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

fn expires_at(value: Duration, created_at_ms: i64) -> Option<i64> {
    let config = AuthConfig::new().with_session_absolute_lifetime(value);
    let lifetime = SessionAbsoluteLifetime::from_config(&config).expect("within the limit");
    lifetime.expires_at_ms(created_at_ms)
}

/// SESS-18: 期限は作成時刻に長さを足した値。締めた長さもそのまま足す。
#[test]
fn expiry_is_creation_time_plus_lifetime() {
    assert_eq!(expires_at(DAY, 0), Some(86_400_000));
    assert_eq!(expires_at(DAY, 1_000), Some(86_401_000));
    assert_eq!(
        expires_at(Duration::from_secs(3_600), 1_000),
        Some(3_601_000)
    );
    assert_eq!(expires_at(Duration::from_millis(1), 1_000), Some(1_001));
}

/// SESS-18: 表せない期限は飽和も折り返しもしない。
#[test]
fn expiry_overflow_is_none() {
    let last = i64::MAX - 86_400_000;
    assert_eq!(expires_at(DAY, last), Some(i64::MAX));
    assert_eq!(expires_at(DAY, last + 1), None);
    assert_eq!(expires_at(Duration::from_millis(1), i64::MAX), None);
}

/// SESS-18・D-2026-12-25-5: 行を作る関数の上限は、設定の検査の上限と一致する。
#[test]
fn record_limit_matches_config_limit() {
    let ms = Duration::from_millis(1);
    for value in [DAY - ms, DAY, DAY + ms] {
        let row = SessionRecord::at_login(
            SessionLineageId::new(vec![1]).expect("lineage"),
            PrincipalId::new(vec![2]).expect("principal"),
            SessionValueHash::new([0; 32]),
            0,
            i64::try_from(value.as_millis()).expect("fits"),
            AuthConfig::new().session_idle_timeout(),
            0,
        );
        assert_eq!(check(value).is_ok(), row.is_ok());
        if let Err(error) = row {
            assert_eq!(error, SessionRecordError::LifetimeTooLong);
        }
    }
}
