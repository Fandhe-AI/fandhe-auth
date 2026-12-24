//! 回数と件数の上限の検査（`HOST-17`・`HOST-18`。TASK-726 5/10）。
//!
//! 下げる側だけを受ける。上限は各行の初期値で、丸めず、既定値で埋めず、検査を外す口は作らない（`DPOL-32`）。
//! 欄どうしの関係式は置かない（spec に無い境界を本体で作らない。`HOST-17`）。

use super::AuthConfig;
use super::validate::{ConfigError, ConfigErrorKind, rejected};

pub(super) fn check(config: &AuthConfig) -> Result<(), ConfigError> {
    within(
        "pending_authz_capacity",
        config.pending_authz_capacity(),
        super::DEFAULT_PENDING_AUTHZ_CAPACITY,
    )?;
    within(
        "authz_requests_per_source",
        config.authz_requests_per_source(),
        super::DEFAULT_AUTHZ_REQUESTS_PER_SOURCE,
    )?;
    within(
        "delivered_code_max_failures",
        config.delivered_code_max_failures(),
        super::DEFAULT_DELIVERED_CODE_MAX_FAILURES,
    )
}

/// 0 と、上限を超える値を拒否する。
fn within(item: &'static str, value: u32, max: u32) -> Result<(), ConfigError> {
    if value == 0 {
        return Err(rejected(item, ConfigErrorKind::TooSmall));
    }
    if value > max {
        return Err(rejected(item, ConfigErrorKind::TooLarge));
    }
    Ok(())
}
