//! 設定から取った窓（既定の 5 分）で、6 つの入口の境界を見る試験（`SESS-39`・`SESS-38`・`SESS-45`・`SESS-13`）。
//!
//! 起点はログインの 30 分後の再認証の時刻で、作成時刻ではない。模擬は親の〔モック〕で、合格を充足や
//! 確定の根拠にしない（`ACPT-7`）。5 分は初期値で、要件の値として確かめたものではない。
//! 失敗の表示には操作の名前・時刻・件数だけを出す（`SECR-23`）。

use std::time::Duration;

use fandhe_auth_secret::SecretString;

use super::super::window_tests::complete;
use super::*;
use crate::session_value::completion_tests::{Request, lifetime_of_ms, run};

pub(super) const LOGIN_AT: i64 = 1_700_000_000_000;
/// 起点にする再認証の時刻。
pub(super) const ORIGIN: i64 = LOGIN_AT + 30 * 60 * 1_000;
/// どの判定の時刻でもセッションが期限内になる長さ。
pub(super) const LIFETIME_MS: u64 = 24 * 60 * 60 * 1_000;

/// 起動の検査を通した設定の窓と、そのミリ秒。
pub(super) fn configured_window() -> (Duration, i64) {
    let window = complete()
        .validate()
        .expect("valid")
        .config()
        .reauth_window();
    let millis = i64::try_from(window.as_millis()).expect("fits");
    (window, millis)
}

/// 設定の既定の窓で準備した、`origin` を起点に持つセッションと追加の state。
///
/// - 前提: `origin` は [`LOGIN_AT`]（再認証をしない）か、再認証の時刻。`state_at` は `origin` から窓の内
pub(super) fn with_session(origin: i64, state_at: i64) -> (World, SecretString, StateId) {
    let world = World {
        window: Some(configured_window().0),
        ..World::empty()
    };
    let request = Request {
        rng: &FixedRng::new(1),
        lineage: 1,
        principal: WHO,
        at_ms: LOGIN_AT,
        lifetime: lifetime_of_ms(LIFETIME_MS),
    };
    let value = run(&world.model, None, request).expect("completed");
    grant_standard(&world.model, &value, LOGIN_AT);
    if origin != LOGIN_AT {
        attempt_reauthentication(&world.model, &value, origin).expect("reauthenticated");
    }
    let state_id = world
        .start_add(&value, state_at, SETUP_SEED)
        .expect("state issued inside the window");
    (world, value, state_id)
}

impl World {
    /// 再認証の時刻を起点にした [`with_session`]。
    ///
    /// state は端から `TTL` の半分だけ前に発行する。準備が端の判定に依存せず、端の 1 ms 後も期限内。
    fn with_configured_window() -> (Self, SecretString, StateId) {
        with_session(ORIGIN, ORIGIN + configured_window().1 - TTL / 2)
    }
}

/// 操作の前の状態。期限切れの拒否で空振りしないよう、セッションの生存と起点を確かめる。
pub(super) fn live_before(
    world: &World,
    value: &SecretString,
    origin: i64,
    now_ms: i64,
    label: &str,
) -> Snapshot {
    let before = world.snapshot(value, now_ms);
    assert!(
        before.session.is_some_and(|(at, _)| at == Some(origin)),
        "{label}: the session is live"
    );
    before
}

// SESS-39: 窓の 1 ms 前は毎回成功する。状態を消費する操作があるので、試行ごとに模擬を作り直す。
#[test]
fn sess_39_one_ms_before_the_configured_window_succeeds() {
    let now_ms = ORIGIN + configured_window().1 - 1;
    for operation in ALL {
        let label = format!("{operation:?} now={now_ms}");
        let (mut succeeded, mut expected) = (0, 0);
        for trial in 0..TRIALS {
            let (world, value, state_id) = World::with_configured_window();
            let want = expected_after(
                operation,
                live_before(&world, &value, ORIGIN, now_ms, &label),
            );
            let got = attempt(&world, operation, &value, &state_id, now_ms, trial);
            succeeded += u64::from(got.is_ok());
            expected += u64::from(world.snapshot(&value, now_ms) == want);
        }
        assert!(succeeded == TRIALS, "{label}: succeeded {succeeded}");
        assert!(expected == TRIALS, "{label}: expected change {expected}");
    }
}

// SESS-39・SESS-45: 窓の 1 ms 後は専用のエラーで拒否され、状態は変わらない。
// 端（経過 = 窓）の拒否は `SESS-39` に記述が無く、厳しい側の読み。
#[test]
fn sess_39_one_ms_after_the_configured_window_is_refused() {
    let window_ms = configured_window().1;
    let cases = [
        ("W + 1 ms", ORIGIN + window_ms + 1),
        ("exactly W (strict reading)", ORIGIN + window_ms),
    ];
    for (case, now_ms) in cases {
        for operation in ALL {
            let (world, value, state_id) = World::with_configured_window();
            let label = format!("{operation:?} {case} now={now_ms}");
            let before = live_before(&world, &value, ORIGIN, now_ms, &label);
            let (mut succeeded, mut reauth_required, mut changed) = (0, 0, 0);
            for trial in 0..TRIALS {
                let got = attempt(&world, operation, &value, &state_id, now_ms, trial);
                succeeded += u64::from(got.is_ok());
                reauth_required += u64::from(needs_reauthentication(got));
                changed += u64::from(world.snapshot(&value, now_ms) != before);
            }
            assert!(succeeded == 0, "{label}: succeeded {succeeded}");
            assert!(
                reauth_required == TRIALS,
                "{label}: reauth required {reauth_required}"
            );
            assert!(changed == 0, "{label}: changed {changed}");
        }
    }
}
