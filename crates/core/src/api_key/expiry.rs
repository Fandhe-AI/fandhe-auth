//! API Key／PAT の発行時の期限の設定と検査（`AMTH-19`。`D-2026-12-22-7` の (3)(h)）。名前は仮称で人の確認待ち（`ACPT-7`）。
//!
//! 保存へ渡せる期限は [`ApiKeyLifetimePolicy::resolve`] を通した [`ApiKeyExpiry`] だけで、期限なしは表せない。
//! 時刻は引数で受け、時計を読まない（`DPOL-1`・`DPOL-3`）。誤りは入力の値を持たない（`HOST-17`）。

use core::fmt;
use std::time::Duration;

use crate::auth_config::AuthConfig;

/// 本体の既定（30 日）。
pub(crate) const DEFAULT_LIFETIME: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// 設定でも超えられない上限（366 日）。
pub(crate) const LIFETIME_LIMIT: Duration = Duration::from_secs(366 * 24 * 60 * 60);

/// 検査を通した期限の設定。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ApiKeyLifetimePolicy {
    default_ms: i64,
    max_ms: i64,
}

impl ApiKeyLifetimePolicy {
    /// 設定の 2 欄から作る。拒否の条件は [`Self::new`] と同じ。
    ///
    /// # Errors
    ///
    /// [`Self::new`] を参照。
    pub(crate) fn from_config(config: &AuthConfig) -> Result<Self, LifetimePolicyError> {
        Self::new(
            Some(config.api_key_default_lifetime()),
            Some(config.api_key_max_lifetime()),
        )
    }

    /// `None` は本体の値（既定 30 日・上限 366 日）を使う指定で、無制限ではない。
    ///
    /// # Errors
    ///
    /// 次の順に確かめ、切り詰めずに拒否する。
    /// 上限が 366 日超、どちらかがミリ秒で 0、既定が上限超。
    pub(crate) fn new(
        default: Option<Duration>,
        max: Option<Duration>,
    ) -> Result<Self, LifetimePolicyError> {
        let default = default.unwrap_or(DEFAULT_LIFETIME);
        let max = max.unwrap_or(LIFETIME_LIMIT);
        // 切り捨てで上限超を通さないように、ミリ秒にする前に比べる。
        if max > LIFETIME_LIMIT {
            return Err(LifetimePolicyError::ExceedsLimit);
        }
        if default.as_millis() == 0 || max.as_millis() == 0 {
            return Err(LifetimePolicyError::Zero);
        }
        if default > max {
            return Err(LifetimePolicyError::DefaultExceedsMax);
        }
        let ms = |d: Duration| {
            i64::try_from(d.as_millis()).map_err(|_| LifetimePolicyError::ExceedsLimit)
        };
        Ok(Self {
            default_ms: ms(default)?,
            max_ms: ms(max)?,
        })
    }

    /// 発行の時刻に対する要求を検査して期限にする。上限ちょうどは受理する。
    ///
    /// # Errors
    ///
    /// 発行の時刻以前、上限超、時刻が `i64` に収まらないとき。
    pub(crate) fn resolve(
        self,
        issued_at_ms: i64,
        requested: RequestedExpiry,
    ) -> Result<ApiKeyExpiry, ApiKeyExpiryError> {
        let expires_at_ms = match requested {
            RequestedExpiry::UseDefault => issued_at_ms
                .checked_add(self.default_ms)
                .ok_or(ApiKeyExpiryError::NotRepresentable)?,
            RequestedExpiry::AtMs(at) => {
                if at <= issued_at_ms {
                    return Err(ApiKeyExpiryError::NotAfterIssue);
                }
                // 差が `i64` に収まらない要求も上限超として扱う。
                if at
                    .checked_sub(issued_at_ms)
                    .is_none_or(|life| life > self.max_ms)
                {
                    return Err(ApiKeyExpiryError::ExceedsMax);
                }
                at
            }
        };
        Ok(ApiKeyExpiry {
            issued_at_ms,
            expires_at_ms,
        })
    }
}

impl Default for ApiKeyLifetimePolicy {
    fn default() -> Self {
        // 定数は検査を通る値（試験で `new(None, None)` と一致を確かめる）。
        const MS_PER_SEC: i64 = 1_000;
        Self {
            default_ms: DEFAULT_LIFETIME.as_secs().cast_signed() * MS_PER_SEC,
            max_ms: LIFETIME_LIMIT.as_secs().cast_signed() * MS_PER_SEC,
        }
    }
}

/// 期限の要求。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RequestedExpiry {
    /// 設定の既定の期間を使う。
    UseDefault,
    /// この時刻（ミリ秒）に切れる。
    AtMs(i64),
}

/// 検査を通した期限。発行の時刻と組で持ち、[`ApiKeyLifetimePolicy::resolve`] でだけ作る。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ApiKeyExpiry {
    issued_at_ms: i64,
    expires_at_ms: i64,
}

impl ApiKeyExpiry {
    pub(crate) fn issued_at_ms(self) -> i64 {
        self.issued_at_ms
    }
    pub(crate) fn expires_at_ms(self) -> i64 {
        self.expires_at_ms
    }
}

/// 期限の設定の拒否。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LifetimePolicyError {
    ExceedsLimit,
    Zero,
    DefaultExceedsMax,
}

impl fmt::Display for LifetimePolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ExceedsLimit => "api key maximum lifetime exceeds the limit",
            Self::Zero => "api key lifetime must not be zero",
            Self::DefaultExceedsMax => "api key default lifetime exceeds the maximum",
        })
    }
}

impl std::error::Error for LifetimePolicyError {}

/// 期限の要求の拒否。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ApiKeyExpiryError {
    NotAfterIssue,
    ExceedsMax,
    NotRepresentable,
}

impl fmt::Display for ApiKeyExpiryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotAfterIssue => "api key expiry is not after issuance",
            Self::ExceedsMax => "api key expiry exceeds the maximum lifetime",
            Self::NotRepresentable => "api key expiry is not representable",
        })
    }
}

impl std::error::Error for ApiKeyExpiryError {}
