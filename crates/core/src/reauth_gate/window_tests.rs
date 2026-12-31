//! 窓 W の範囲と、設定の値が関門の判定に効くことの試験（`SESS-39`・`TASK-237`）。〔モック〕の合格で行を満たしたことにしない（`ACPT-7`）。

use std::time::Duration;

use super::fake_tests::{FakeSessions, presented};
use super::window::{ReauthWindow, ReauthWindowError};
use super::{ReauthGateRefusal, require_fresh};
use crate::auth_config::{AuthConfig, ConfigErrorKind, DEFAULT_REAUTH_WINDOW};
use crate::session_value::completion_tests::{
    EXPIRY, Model, Request, block_on, grant_standard, lifetime_until_expiry,
    presented as presented_value, renew_by_reauthentication, run,
};

const NS: Duration = Duration::from_nanos(1);

/// 範囲の表。`Ok` は受けるミリ秒。
fn table() -> [(Duration, Result<i64, ReauthWindowError>); 8] {
    use ReauthWindowError::{TooLong, TooShort};
    let max_ms = i64::try_from(DEFAULT_REAUTH_WINDOW.as_millis()).expect("fits");
    let ms = Duration::from_millis(1);
    [
        (ms, Ok(1)),
        (ms * 2 - NS, Ok(1)),
        (DEFAULT_REAUTH_WINDOW, Ok(max_ms)),
        (DEFAULT_REAUTH_WINDOW + NS, Err(TooLong)),
        (Duration::MAX, Err(TooLong)),
        (Duration::ZERO, Err(TooShort)),
        (ms - NS, Err(TooShort)),
        (DEFAULT_REAUTH_WINDOW - NS, Ok(max_ms - 1)),
    ]
}

/// 既定値の無い欄を埋め、起動の検査を通る設定。値は試験の値で、要件の値ではない。
pub(super) fn complete() -> AuthConfig {
    let minute = Duration::from_secs(60);
    AuthConfig::new()
        .with_max_partition(minute)
        .with_first_passkey_grant_ttl(minute * 10)
        .with_status_probe_interval(minute)
        .with_status_snapshot_max_age(minute * 2)
        .with_external_login_flow_ttl(minute * 5)
        .with_outbox_lease(minute)
        .with_rp_iat_future_tolerance(minute)
        .with_client_assertion_max_lifetime(minute)
        .with_provider_issuer("https://issuer.example.test")
}

#[test]
fn sess39_the_default_window_is_five_minutes() {
    let window = ReauthWindow::from_config(&AuthConfig::new()).expect("default");
    assert_eq!(window.as_millis(), 300_000);
}

#[test]
fn sess39_only_windows_inside_the_range_are_accepted() {
    for (value, want) in table() {
        let got = ReauthWindow::new(value).map(ReauthWindow::as_millis);
        assert_eq!(got, want, "{value:?}");
    }
}

#[test]
fn sess39_the_config_check_uses_the_same_rule() {
    for (value, want) in table() {
        let got = complete()
            .with_reauth_window(value)
            .validate()
            .map(|_| ())
            .map_err(|e| (e.item(), e.kind()));
        let want = want.map(|_| ()).map_err(|e| {
            let kind = match e {
                ReauthWindowError::TooLong => ConfigErrorKind::TooLong,
                ReauthWindowError::TooShort => ConfigErrorKind::TooShort,
            };
            ("reauth_window", kind)
        });
        assert_eq!(got, want, "{value:?}");
    }
}

/// 経過 `elapsed` のセッションを、窓 `window` の関門へ通す。
fn judge(elapsed: Duration, window: Duration) -> Result<(), ReauthGateRefusal> {
    const AUTH_AT: i64 = 100;
    let now = AUTH_AT + i64::try_from(elapsed.as_millis()).expect("fits");
    let sessions = FakeSessions::ok(1, AUTH_AT);
    block_on(require_fresh(&sessions, &presented(), now, Some(window))).map(|_| ())
}

#[test]
fn sess39_the_configured_window_decides_the_judgement() {
    let elapsed = Duration::from_secs(60);
    let default = complete().validate().expect("valid");
    let tightened = complete()
        .with_reauth_window(elapsed)
        .validate()
        .expect("valid");
    assert_eq!(judge(elapsed, default.config().reauth_window()), Ok(()));
    assert_eq!(
        judge(elapsed, tightened.config().reauth_window()),
        Err(ReauthGateRefusal::ReauthRequired)
    );
}

#[test]
fn sess39_a_window_over_the_limit_is_refused_even_right_after_authentication() {
    assert_eq!(
        judge(Duration::ZERO, DEFAULT_REAUTH_WINDOW + NS),
        Err(ReauthGateRefusal::WindowInvalid)
    );
}

// SESS-39: 経過は作成時刻ではなく `auth_time` から測る。
#[test]
fn sess39_the_window_is_measured_from_auth_time() {
    const LOGIN_AT: i64 = 100;
    const REAUTH_AT: i64 = 500;
    const JUDGED_AT: i64 = 1_300;
    let window = Some(Duration::from_millis(1_000));

    for reauthenticated in [false, true] {
        let model = Model::default();
        let request = Request {
            rng: &crate::ports::fixed::FixedRng::new(7),
            lineage: 1,
            principal: 1,
            at_ms: LOGIN_AT,
            lifetime: lifetime_until_expiry(LOGIN_AT),
        };
        let mut value = run(&model, None, request).expect("completed");
        grant_standard(&model, &value, LOGIN_AT);
        if reauthenticated {
            value = renew_by_reauthentication(&model, &value, 8, REAUTH_AT);
        }
        const { assert!(JUDGED_AT < EXPIRY) };
        let got = block_on(require_fresh(
            &model,
            &presented_value(&value),
            JUDGED_AT,
            window,
        ))
        .map(|_| ());
        let want = if reauthenticated {
            Ok(())
        } else {
            Err(ReauthGateRefusal::ReauthRequired)
        };
        assert_eq!(got, want, "reauthenticated: {reauthenticated}");
    }
}
