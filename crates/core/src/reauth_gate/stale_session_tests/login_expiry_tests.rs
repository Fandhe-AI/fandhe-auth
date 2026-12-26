//! 再認証をしないログインだけのセッションが、窓 W を過ぎたら 6 つの入口で拒否されることの試験（`SESS-40`・`SESS-45`）。
//!
//! 保存先などは親の〔モック〕で、合格を充足や確定の根拠にしない（`ACPT-7`）。5 分は初期値で、
//! 要件の値として確かめたものではない。失敗の表示には操作の名前・時刻・件数だけを出す（`SECR-23`）。

use super::login_freshness_tests::second_login;
use super::window_boundary_tests::{
    LIFETIME_MS, LOGIN_AT, configured_window, live_before, with_session,
};
use super::window_change_tests::{ALL_REFUSED, tally};
use super::*;
use crate::session_value::completion_tests::run;

// SESS-40・SESS-45: ログインから W の時点と W + 1 ms は拒否され、状態は変わらない。
// ちょうど W の拒否は `SESS-39`・`SESS-40` に記述が無く、厳しい側の読み。
#[test]
fn sess_40_a_login_past_the_window_never_succeeds() {
    let window_ms = configured_window().1;
    for now_ms in [LOGIN_AT + window_ms, LOGIN_AT + window_ms + 1] {
        for operation in ALL {
            let label = format!("{operation:?} now={now_ms}");
            let (world, value, state_id) = with_session(LOGIN_AT, now_ms - TTL / 2);
            let before = live_before(&world, &value, LOGIN_AT, now_ms, &label);
            let counts = tally(&world, operation, &value, &state_id, now_ms, &before);
            assert!(counts == ALL_REFUSED, "{label}: {counts:?}");
        }
    }
}

// SESS-40: 同じ本人の別の新しいログインがあっても、古いセッションはその鮮度を借りられない。
#[test]
fn sess_40_a_newer_login_does_not_refresh_an_older_one() {
    let now_ms = LOGIN_AT + i64::try_from(LIFETIME_MS).expect("fits") - 1;
    let newer_at = now_ms - TTL / 2;
    for operation in ALL {
        let label = format!("{operation:?} now={now_ms}");
        let (world, old, _) = with_session(LOGIN_AT, LOGIN_AT);
        let rng = FixedRng::new(2);
        // 旧い値を提示しないので、旧いセッションは失効しない。
        let newer = run(&world.model, None, second_login(&rng, newer_at)).expect("completed");
        grant_standard(&world.model, &newer, newer_at);
        let state_id = world
            .start_add(&newer, newer_at, SETUP_SEED + 1)
            .expect("state issued inside the window");

        let before = live_before(&world, &old, LOGIN_AT, now_ms, &label);
        let newer_before = live_before(&world, &newer, newer_at, now_ms, &label);
        let counts = tally(&world, operation, &old, &state_id, now_ms, &before);
        assert!(counts == ALL_REFUSED, "{label}: {counts:?}");
        assert!(
            world.snapshot(&newer, now_ms) == newer_before,
            "{label}: the newer session is unchanged"
        );

        // 同じ時刻と state で新しい側は通る。上の拒否の空振りの防止。
        let want = expected_after(operation, newer_before);
        let got = attempt(&world, operation, &newer, &state_id, now_ms, TRIALS);
        assert!(got.is_ok(), "{label}: the newer session succeeds");
        assert!(
            world.snapshot(&newer, now_ms) == want,
            "{label}: only the expected change"
        );
    }
}

// SESS-40: 窓の内で操作が成功しても、起点はログインの時刻のままで窓は延びない。
#[test]
fn sess_40_a_successful_operation_does_not_extend_the_login() {
    let window_ms = configured_window().1;
    let inside = LOGIN_AT + window_ms - 1;
    let past = LOGIN_AT + window_ms + 1;
    for operation in ALL {
        let label = format!("{operation:?} now={inside}");
        let (world, value, state_id) = with_session(LOGIN_AT, inside - TTL / 2);
        let before = live_before(&world, &value, LOGIN_AT, inside, &label);
        let want = expected_after(operation, before);
        // 後の拒否の試行と乱数の seed を重ねない。
        let got = attempt(&world, operation, &value, &state_id, inside, TRIALS);
        assert!(got.is_ok(), "{label}: succeeds inside the window");
        assert!(
            world.snapshot(&value, inside) == want,
            "{label}: only the expected change"
        );

        // 追加の完了は state を消費するので、発行し直す。
        let state_id = world
            .start_add(&value, inside, SETUP_SEED + 1)
            .expect("state issued inside the window");
        let label = format!("{operation:?} now={past}");
        let before = live_before(&world, &value, LOGIN_AT, past, &label);
        let counts = tally(&world, operation, &value, &state_id, past, &before);
        assert!(counts == ALL_REFUSED, "{label}: {counts:?}");
    }
}

// SESS-40・SESS-45: 拒否の理由は鮮度だけで、本人の再認証の後は同じ要求が成功する。
#[test]
fn sess_40_reauthentication_reopens_an_expired_login() {
    let now_ms = LOGIN_AT + configured_window().1 + 1;
    for operation in ALL {
        let label = format!("{operation:?} now={now_ms}");
        let (world, value, state_id) = with_session(LOGIN_AT, now_ms - TTL / 2);
        let before = live_before(&world, &value, LOGIN_AT, now_ms, &label);
        let refused = attempt(&world, operation, &value, &state_id, now_ms, 0);
        assert!(needs_reauthentication(refused), "{label}: refused first");
        assert!(
            world.snapshot(&value, now_ms) == before,
            "{label}: unchanged by the refusal"
        );

        attempt_reauthentication(&world.model, &value, now_ms).expect("reauthenticated");
        let want = expected_after(operation, world.snapshot(&value, now_ms));
        let got = attempt(&world, operation, &value, &state_id, now_ms, 1);
        assert!(got.is_ok(), "{label}: succeeds after reauthentication");
        assert!(
            world.snapshot(&value, now_ms) == want,
            "{label}: only the expected change"
        );
    }
}
