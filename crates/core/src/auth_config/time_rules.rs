//! 時間の欄の範囲と、項目をまたぐ関係式の検査（`HOST-17`・`HOST-18`。TASK-726 4/10）。
//!
//! 範囲を先、関係式を後に見る。丸めず、既定値で埋めず、検査を外す口は作らない（`DPOL-32`）。
//! 上限は `Duration` のまま比べる。関係式は左辺だけを 1 ms 未満で切り捨てて比べる（厳しい側）。
//! 写しの有効期間と周期は `StatusTiming`、T_skew の範囲は `TSkew`、`logout_token` は `LogoutTokenLifetime`、
//! 再認証の窓は `ReauthWindow` が見る。
//! 承認の窓（`SESS-47`）と `options.timeout`（`PKEY-12`）は別の欄を持たず、1 つの値を使う。

use std::time::Duration;

use super::AuthConfig;
use super::validate::{ConfigError, ConfigErrorKind, rejected, require};
use crate::outbound_http::NOTICE_AND_JWKS_TIMEOUT;
use crate::reauth_gate::window::{ReauthWindow, ReauthWindowError};

/// 最初の passkey の登録の許可の期限の範囲（`IDLK-22`・`D-2026-12-18-5` の (3)(c)）。
const MIN_FIRST_PASSKEY_GRANT_TTL: Duration = Duration::from_secs(5 * 60);
const MAX_FIRST_PASSKEY_GRANT_TTL: Duration = Duration::from_secs(60 * 60);
/// client assertion の寿命の上限の設定値は、これ未満だけを受ける（1 時間ちょうども拒否。`OCL-25`。`D-2026-12-25-4` の (3)(b)。#7894）。
const CLIENT_ASSERTION_LIFETIME_BOUND: Duration = Duration::from_secs(60 * 60);
/// RP の受理側の `iat` の未来側の許容の上限（ちょうどは受ける。`CLM-20`・`PLG-10`。`D-2026-12-25-4` の (3)(h)。#7878 の追加の決定と #5297 の 3 回目の決定）。
const MAX_RP_IAT_FUTURE_TOLERANCE: Duration = Duration::from_secs(300);

// T_skew の上限（`TSkew::INITIAL`）が許容の上限を超えると、許容は「T_skew 以上」を満たす値が無くなる。
const _: () =
    assert!(super::DEFAULT_CLOCK_SKEW.as_nanos() <= MAX_RP_IAT_FUTURE_TOLERANCE.as_nanos());

pub(super) fn check(config: &AuthConfig) -> Result<(), ConfigError> {
    let retry = config.notice_retry_cutoff();
    let feed = config.change_feed_retention();
    let partition = require("max_partition", config.max_partition())?;
    let grant = require("first_passkey_grant_ttl", config.first_passkey_grant_ttl())?;
    let tolerance = require("rp_iat_future_tolerance", config.rp_iat_future_tolerance())?;
    let idle = config.session_idle_timeout();
    let touch = config.session_touch_interval();
    let state = config.passkey_state_ttl();
    let pending = config.pending_authz_ttl();
    let lease = require("outbox_lease", config.outbox_lease())?;
    let outbound = config.outbound_timeout();
    let assertion = require(
        "client_assertion_max_lifetime",
        config.client_assertion_max_lifetime(),
    )?;

    finite("notice_retry_cutoff", retry)?;
    finite("change_feed_retention", feed)?;
    finite("max_partition", partition)?;
    finite("rp_iat_future_tolerance", tolerance)?;
    within(
        "rp_iat_future_tolerance",
        tolerance,
        MAX_RP_IAT_FUTURE_TOLERANCE,
    )?;
    // 招待の有効期間だけは既定値（24 時間）より長い上限を持つ（7 日。`LIFE-17`）。
    within(
        "invitation_ttl",
        config.invitation_ttl(),
        super::MAX_INVITATION_TTL,
    )?;
    // 外向き通信の打ち切りも既定値（10 秒）より長い上限を持つ（30 秒。`D-2026-12-28-2`）。
    within("outbound_timeout", outbound, super::MAX_OUTBOUND_TIMEOUT)?;
    // 転送を待つ上限は両側を持つ（`AAUD-11`）。短すぎると発行が失敗し、長すぎると応答が返らない。
    let transfer_wait = config.issuance_transfer_wait();
    within(
        "issuance_transfer_wait",
        transfer_wait,
        super::MAX_ISSUANCE_TRANSFER_WAIT,
    )?;
    at_least(
        "issuance_transfer_wait",
        transfer_wait,
        super::MIN_ISSUANCE_TRANSFER_WAIT,
    )?;
    // 上限は各行の初期値で、緩める側は受けない（`SESS-19`・`SESS-20`・`SESS-39`・`PKEY-12`・`OPRV-24`）。
    within(
        "session_idle_timeout",
        idle,
        super::DEFAULT_SESSION_IDLE_TIMEOUT,
    )?;
    within(
        "session_touch_interval",
        touch,
        super::DEFAULT_SESSION_TOUCH_INTERVAL,
    )?;
    // 周期を延ばすと復元を検知できない窓が広がるので、締める側だけを受ける（`ORST-21`）。
    within(
        "ledger_mark_interval",
        config.ledger_mark_interval(),
        super::DEFAULT_LEDGER_MARK_INTERVAL,
    )?;
    ReauthWindow::from_config(config).map_err(|error| {
        let kind = match error {
            ReauthWindowError::TooLong => ConfigErrorKind::TooLong,
            ReauthWindowError::TooShort => ConfigErrorKind::TooShort,
        };
        rejected("reauth_window", kind)
    })?;
    within("passkey_state_ttl", state, super::DEFAULT_PASSKEY_STATE_TTL)?;
    within(
        "pending_authz_ttl",
        pending,
        super::DEFAULT_PENDING_AUTHZ_TTL,
    )?;
    within(
        "first_passkey_grant_ttl",
        grant,
        MAX_FIRST_PASSKEY_GRANT_TTL,
    )?;
    at_least(
        "first_passkey_grant_ttl",
        grant,
        MIN_FIRST_PASSKEY_GRANT_TTL,
    )?;

    later_items(config, assertion)?;

    // R ≥ F ≥ B（`RVPG-30`・`RVPG-43`）。
    at_least("notice_retry_cutoff", retry, feed)?;
    at_least("change_feed_retention", feed, partition)?;
    at_least("pending_authz_ttl", pending, state)?;
    longer_than("session_idle_timeout", idle, touch)?;
    // 貸出の期限は、外向き通信の打ち切りより長い（`D-2026-12-28-2`）。通知の送出の固定の 2 秒とも比べる
    // （短いと送出の途中で貸出が切れて二重に送りうる。2 秒の側は利用者の答え。2026-12-28。仕様への記録は次の回）。
    let longest = outbound.max(NOTICE_AND_JWKS_TIMEOUT);
    longer_than("outbox_lease", lease, longest)?;
    at_least("rp_iat_future_tolerance", tolerance, config.clock_skew())?;
    // 今の範囲では破れないが、行が求める式なので残す（`IDLK-22`）。
    at_least("first_passkey_grant_ttl", grant, state)
}

/// 保持期間・コード・assertion・JWKS・device flow の欄の単独の範囲（`HOST-18`）。未決の側には境界を置かない。
fn later_items(config: &AuthConfig, assertion: Duration) -> Result<(), ConfigError> {
    finite("client_assertion_max_lifetime", assertion)?;
    shorter_than(
        "client_assertion_max_lifetime",
        assertion,
        CLIENT_ASSERTION_LIFETIME_BOUND,
    )?;
    within(
        "session_country_retention",
        config.session_country_retention(),
        super::DEFAULT_SESSION_COUNTRY_RETENTION,
    )?;
    within(
        "auth_code_ttl",
        config.auth_code_ttl(),
        super::DEFAULT_AUTH_CODE_TTL,
    )?;
    within(
        "rp_jwks_max_stale",
        config.rp_jwks_max_stale(),
        super::DEFAULT_RP_JWKS_MAX_STALE,
    )?;
    within(
        "delivered_code_ttl",
        config.delivered_code_ttl(),
        super::DEFAULT_DELIVERED_CODE_TTL,
    )?;
    let expires_in = config.device_code_expires_in();
    within(
        "device_code_expires_in",
        expires_in,
        super::DEFAULT_DEVICE_CODE_EXPIRES_IN,
    )?;
    whole_seconds("device_code_expires_in", expires_in)?;
    let interval = config.device_poll_interval();
    finite("device_poll_interval", interval)?;
    at_least(
        "device_poll_interval",
        interval,
        super::DEFAULT_DEVICE_POLL_INTERVAL,
    )?;
    whole_seconds("device_poll_interval", interval)
}

/// `bound` 以上の値を拒否する（ちょうども拒否）。
fn shorter_than(item: &'static str, value: Duration, bound: Duration) -> Result<(), ConfigError> {
    if value >= bound {
        return Err(rejected(item, ConfigErrorKind::TooLong));
    }
    Ok(())
}

/// 秒の値として外に出る欄は、秒未満の端数を拒否する。
fn whole_seconds(item: &'static str, value: Duration) -> Result<(), ConfigError> {
    if value.subsec_nanos() != 0 {
        return Err(rejected(item, ConfigErrorKind::NotWholeSeconds));
    }
    Ok(())
}

fn truncated(value: Duration) -> Duration {
    value - Duration::from_nanos(u64::from(value.subsec_nanos() % 1_000_000))
}

/// 上限を超える値と、ミリ秒で 0 になる値を拒否する。
fn within(item: &'static str, value: Duration, max: Duration) -> Result<(), ConfigError> {
    if value > max {
        return Err(rejected(item, ConfigErrorKind::TooLong));
    }
    finite(item, value)
}

/// `i64` のミリ秒で表せない値と、ミリ秒で 0 になる値を拒否する。
fn finite(item: &'static str, value: Duration) -> Result<(), ConfigError> {
    match i64::try_from(value.as_millis()) {
        Err(_) => Err(rejected(item, ConfigErrorKind::NotRepresentable)),
        Ok(0) => Err(rejected(item, ConfigErrorKind::TooShort)),
        Ok(_) => Ok(()),
    }
}

fn at_least(item: &'static str, left: Duration, right: Duration) -> Result<(), ConfigError> {
    if truncated(left) < right {
        return Err(rejected(item, ConfigErrorKind::TooShort));
    }
    Ok(())
}

fn longer_than(item: &'static str, left: Duration, right: Duration) -> Result<(), ConfigError> {
    if truncated(left) <= right {
        return Err(rejected(item, ConfigErrorKind::TooShort));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 公開 API からは範囲で先に拒否される式（`IDLK-22`・`PKEY-12`）を、比較の単体で確かめる。
    #[test]
    fn relation_helpers_at_the_boundary() {
        let second = Duration::from_secs(1);
        let ns = Duration::from_nanos(1);
        assert!(at_least("x", second, second).is_ok());
        assert!(at_least("x", second - ns, second).is_err());
        assert!(at_least("x", second + ns, second + ns).is_err());
        assert!(longer_than("x", second, second).is_err());
        assert!(longer_than("x", second + Duration::from_millis(1), second).is_ok());
    }
}
