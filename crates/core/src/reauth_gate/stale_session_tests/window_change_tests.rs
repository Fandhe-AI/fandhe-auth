//! 窓 W を変えても、その時の W を過ぎたセッションでは 1 件も成功しないことの試験（`SESS-39`・`SESS-38`・`SESS-45`）。
//!
//! 盗んだセッションは、有効なセッションの値を持つが再認証をしない提示として表す。模擬は親の〔モック〕で、
//! 合格を充足や確定の根拠にしない（`ACPT-7`）。起点と W は試験の値で、要件の値ではない。
//! ログインだけを起点にする側は `SESS-40`（検討中）の動きで、その充足には数えない。
//! 失敗の表示には操作の名前・W・時刻・件数だけを出す（`SECR-23`）。

use std::time::Duration;

use fandhe_auth_secret::SecretString;

use super::super::window_tests::complete;
use super::window_boundary_tests::{
    LOGIN_AT, ORIGIN, configured_window, live_before, with_session,
};
use super::*;
use crate::auth_config::DEFAULT_REAUTH_WINDOW;

/// 起点（最後の能動的な認証）: ログインだけと、その後の再認証。
const LAST_ACTIVE: [i64; 2] = [LOGIN_AT, ORIGIN];

/// 起動の検査を通した設定から取った W と、そのミリ秒。
fn windows() -> [(Duration, i64); 4] {
    [
        Duration::from_millis(1),
        Duration::from_secs(1),
        Duration::from_secs(60),
        DEFAULT_REAUTH_WINDOW,
    ]
    .map(|value| {
        let window = complete()
            .with_reauth_window(value)
            .validate()
            .expect("valid")
            .config()
            .reauth_window();
        (window, i64::try_from(window.as_millis()).expect("fits"))
    })
}

/// `now_ms` の判定に使える準備。state は判定の時刻に期限内で、起点より前には発行しない。
fn prepared(origin: i64, now_ms: i64) -> (World, SecretString, StateId) {
    with_session(origin, origin.max(now_ms - TTL / 2))
}

/// 同じ要求を `TRIALS` 回送り、（成功・専用のエラー・状態の変化）の件数を返す。
pub(super) fn tally(
    world: &World,
    operation: Operation,
    value: &SecretString,
    state_id: &StateId,
    now_ms: i64,
    before: &Snapshot,
) -> (u64, u64, u64) {
    let (mut succeeded, mut reauth_required, mut changed) = (0, 0, 0);
    for trial in 0..TRIALS {
        let got = attempt(world, operation, value, state_id, now_ms, trial);
        succeeded += u64::from(got.is_ok());
        reauth_required += u64::from(needs_reauthentication(got));
        changed += u64::from(world.snapshot(value, now_ms) != *before);
    }
    (succeeded, reauth_required, changed)
}

/// 全件が専用のエラーで、状態が変わらないときの件数。
pub(super) const ALL_REFUSED: (u64, u64, u64) = (0, TRIALS, 0);

// SESS-39・SESS-38: どの W でも、その W を 1 ms 過ぎたセッションの件数は同じ（成功 0 件）。
#[test]
fn sess_39_a_stolen_session_past_each_window_never_succeeds() {
    for origin in LAST_ACTIVE {
        for operation in ALL {
            let counts = windows().map(|(window, window_ms)| {
                let now_ms = origin + window_ms + 1;
                let label = format!("{operation:?} window={window:?} now={now_ms}");
                let (mut world, value, state_id) = prepared(origin, now_ms);
                world.window = Some(window);
                let before = live_before(&world, &value, origin, now_ms, &label);
                assert!(now_ms - origin > window_ms, "{label}: past the window");
                tally(&world, operation, &value, &state_id, now_ms, &before)
            });
            assert!(
                counts == [ALL_REFUSED; 4],
                "{operation:?} origin={origin}: {counts:?}"
            );
        }
    }
}

// SESS-39・SESS-45: 同じセッションのまま設定の W だけを変えても、過ぎた側の拒否は変わらない。
#[test]
fn sess_39_changing_the_window_does_not_revive_a_stolen_session() {
    let default_window = configured_window();
    let [one_ms, one_second, one_minute, five_minutes] = windows();
    let sequence = [default_window, one_ms, one_minute, one_second, five_minutes];
    for origin in LAST_ACTIVE {
        // どの W も過ぎた時刻。
        let now_ms = origin + default_window.1 + 1;
        for operation in ALL {
            let (mut world, value, state_id) = prepared(origin, now_ms);
            let label = format!("{operation:?} origin={origin} now={now_ms}");
            let before = live_before(&world, &value, origin, now_ms, &label);
            for (window, _) in sequence {
                world.window = Some(window);
                let counts = tally(&world, operation, &value, &state_id, now_ms, &before);
                assert!(
                    counts == ALL_REFUSED,
                    "{label} window={window:?}: {counts:?}"
                );
            }
        }
    }
}

// 上の 2 件の空振りの防止: 各 W の 1 ms 前は成功する。状態を消費する操作があるので、試行ごとに作り直す。
#[test]
fn sess_39_each_window_takes_effect() {
    for origin in LAST_ACTIVE {
        for (window, window_ms) in windows() {
            let now_ms = origin + window_ms - 1;
            for operation in ALL {
                let label = format!("{operation:?} window={window:?} now={now_ms}");
                let (mut succeeded, mut expected) = (0, 0);
                for trial in 0..TRIALS {
                    let (mut world, value, state_id) = prepared(origin, now_ms);
                    world.window = Some(window);
                    let before = live_before(&world, &value, origin, now_ms, &label);
                    let want = expected_after(operation, before);
                    let got = attempt(&world, operation, &value, &state_id, now_ms, trial);
                    succeeded += u64::from(got.is_ok());
                    expected += u64::from(world.snapshot(&value, now_ms) == want);
                }
                assert!(succeeded == TRIALS, "{label}: succeeded {succeeded}");
                assert!(expected == TRIALS, "{label}: expected change {expected}");
            }
        }
    }
}

// 同じセッション・同じ経過（30 秒）でも、判定は設定の W に従う。
#[test]
fn sess_39_the_same_elapsed_time_is_judged_by_the_window() {
    let [_, (short, _), _, (long, _)] = windows();
    let now_ms = ORIGIN + 30_000;
    for operation in ALL {
        let (mut world, value, state_id) = prepared(ORIGIN, now_ms);
        world.window = Some(short);
        let refused = attempt(&world, operation, &value, &state_id, now_ms, 0);
        assert!(
            needs_reauthentication(refused),
            "{operation:?}: short window"
        );
        world.window = Some(long);
        let got = attempt(&world, operation, &value, &state_id, now_ms, 1);
        assert!(got.is_ok(), "{operation:?}: long window");
    }
}

// SESS-39: 上限を超える W を設定の検査を通さず渡しても、関門は開かない（「長くしても」の上限の外）。
#[test]
fn sess_39_a_window_over_the_limit_does_not_open_the_gate() {
    let over = [
        DEFAULT_REAUTH_WINDOW + Duration::from_millis(1),
        DEFAULT_REAUTH_WINDOW * 2,
        Duration::MAX,
    ];
    let limit_ms = configured_window().1;
    for origin in LAST_ACTIVE {
        // 10 分では「窓の内」で、上限の検査が無ければ通りうる時刻。
        let now_ms = origin + limit_ms + 1;
        for window in over {
            for operation in ALL {
                let label = format!("{operation:?} window={window:?} now={now_ms}");
                let (mut world, value, state_id) = prepared(origin, now_ms);
                world.window = Some(window);
                let before = live_before(&world, &value, origin, now_ms, &label);
                let (mut refused, mut changed) = (0, 0);
                for trial in 0..TRIALS {
                    let got = attempt(&world, operation, &value, &state_id, now_ms, trial);
                    refused += u64::from(got == Err(ReauthGateRefusal::WindowInvalid));
                    changed += u64::from(world.snapshot(&value, now_ms) != before);
                }
                assert!(refused == TRIALS, "{label}: window invalid {refused}");
                assert!(changed == 0, "{label}: changed {changed}");
            }
        }
    }
    assert_eq!(
        ReauthGateRefusal::WindowInvalid.fold(),
        ReauthGateRejection::Unavailable
    );
}
