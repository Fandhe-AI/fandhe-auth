//! 発行時の期限の設定と検査の境界の試験（`AMTH-19`）。

use std::time::Duration;

use super::expiry::{
    ApiKeyExpiry, ApiKeyExpiryError, ApiKeyLifetimePolicy, LifetimePolicyError, RequestedExpiry,
};
use crate::auth_config::AuthConfig;

const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const DAY_MS: i64 = 24 * 60 * 60 * 1_000;
const AT: i64 = 1_700_000_000_000;

/// 試験用: 既定の設定で検査を通した期限。検査を飛ばす口は作らない。
pub(super) fn expiry(issued_at_ms: i64, expires_at_ms: i64) -> ApiKeyExpiry {
    ApiKeyLifetimePolicy::default()
        .resolve(issued_at_ms, RequestedExpiry::AtMs(expires_at_ms))
        .unwrap()
}

fn policy(default: Duration, max: Duration) -> Result<ApiKeyLifetimePolicy, LifetimePolicyError> {
    ApiKeyLifetimePolicy::new(Some(default), Some(max))
}

#[test]
fn amth19_unset_policy_is_30_days_within_366_days() {
    let p = ApiKeyLifetimePolicy::new(None, None).unwrap();
    assert_eq!(p, ApiKeyLifetimePolicy::default());
    assert_eq!(p, policy(30 * DAY, 366 * DAY).unwrap());
    let used = p.resolve(AT, RequestedExpiry::UseDefault).unwrap();
    assert_eq!(used.issued_at_ms(), AT);
    assert_eq!(used.expires_at_ms(), AT + 30 * DAY_MS);
}

#[test]
fn amth19_maximum_over_366_days_is_refused() {
    assert!(ApiKeyLifetimePolicy::new(None, Some(366 * DAY)).is_ok());
    for max in [
        366 * DAY + Duration::from_nanos(1),
        366 * DAY + Duration::from_millis(1),
        Duration::MAX,
    ] {
        assert_eq!(
            ApiKeyLifetimePolicy::new(None, Some(max)),
            Err(LifetimePolicyError::ExceedsLimit)
        );
    }
    // 上限の超過は、ほかの不備より先に返す。
    assert_eq!(
        policy(Duration::ZERO, Duration::MAX),
        Err(LifetimePolicyError::ExceedsLimit)
    );
}

#[test]
fn amth19_zero_lifetime_is_refused() {
    for d in [Duration::ZERO, Duration::from_nanos(999_999)] {
        assert_eq!(policy(d, DAY), Err(LifetimePolicyError::Zero));
        assert_eq!(policy(DAY, d), Err(LifetimePolicyError::Zero));
    }
}

#[test]
fn amth19_default_over_maximum_is_refused_without_truncation() {
    assert!(policy(DAY, DAY).is_ok());
    for (default, max) in [
        (DAY + Duration::from_nanos(1), DAY),
        (367 * DAY, 366 * DAY),
        (Duration::MAX, 366 * DAY),
    ] {
        assert_eq!(
            policy(default, max),
            Err(LifetimePolicyError::DefaultExceedsMax)
        );
    }
    assert_eq!(
        ApiKeyLifetimePolicy::new(None, Some(10 * DAY)),
        Err(LifetimePolicyError::DefaultExceedsMax)
    );
}

#[test]
fn amth19_default_follows_the_policy() {
    let p = policy(7 * DAY, 10 * DAY).unwrap();
    let used = p.resolve(AT, RequestedExpiry::UseDefault).unwrap();
    assert_eq!(used.expires_at_ms(), AT + 7 * DAY_MS);
}

#[test]
fn amth19_expiry_must_be_after_issue() {
    let p = ApiKeyLifetimePolicy::default();
    let at = |t| p.resolve(AT, RequestedExpiry::AtMs(t));
    assert!(at(AT + 1).is_ok());
    for t in [AT, AT - 1, 0, i64::MIN] {
        assert_eq!(at(t), Err(ApiKeyExpiryError::NotAfterIssue));
    }
}

#[test]
fn amth19_maximum_is_inclusive_to_the_millisecond() {
    for (p, max_ms) in [
        (ApiKeyLifetimePolicy::default(), 366 * DAY_MS),
        (policy(DAY, 10 * DAY).unwrap(), 10 * DAY_MS),
    ] {
        let at = |t| p.resolve(AT, RequestedExpiry::AtMs(t));
        assert_eq!(at(AT + max_ms).unwrap().expires_at_ms(), AT + max_ms);
        assert_eq!(at(AT + max_ms + 1), Err(ApiKeyExpiryError::ExceedsMax));
    }
}

#[test]
fn amth19_extreme_times_are_refused_without_wrapping() {
    let p = ApiKeyLifetimePolicy::default();
    let at = |issued, t| p.resolve(issued, RequestedExpiry::AtMs(t));
    assert_eq!(at(AT, i64::MAX), Err(ApiKeyExpiryError::ExceedsMax));
    assert_eq!(at(i64::MIN, 0), Err(ApiKeyExpiryError::ExceedsMax));
    assert_eq!(at(-1, i64::MAX), Err(ApiKeyExpiryError::ExceedsMax));
    assert_eq!(
        at(i64::MAX, i64::MAX),
        Err(ApiKeyExpiryError::NotAfterIssue)
    );
    assert_eq!(
        p.resolve(i64::MAX - 1, RequestedExpiry::UseDefault),
        Err(ApiKeyExpiryError::NotRepresentable)
    );
}

// 「期限なし」の列挙子を足すと、ここがコンパイルで落ちる。
#[test]
fn amth19_requested_expiry_has_no_unbounded_form() {
    for r in [RequestedExpiry::UseDefault, RequestedExpiry::AtMs(1)] {
        match r {
            RequestedExpiry::UseDefault | RequestedExpiry::AtMs(_) => {}
        }
    }
}

/// AMTH-19: 設定の 2 欄を使う。
#[test]
fn from_config_uses_the_two_items() {
    let c = AuthConfig::new();
    assert_eq!(
        ApiKeyLifetimePolicy::from_config(&c),
        Ok(ApiKeyLifetimePolicy::default())
    );
    let short = c
        .with_api_key_default_lifetime(DAY)
        .with_api_key_max_lifetime(2 * DAY);
    assert_eq!(
        ApiKeyLifetimePolicy::from_config(&short),
        policy(DAY, 2 * DAY)
    );
    assert_eq!(
        ApiKeyLifetimePolicy::from_config(&short.with_api_key_max_lifetime(DAY / 2)),
        Err(LifetimePolicyError::DefaultExceedsMax)
    );
}
