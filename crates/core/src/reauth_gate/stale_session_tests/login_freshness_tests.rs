//! ログインの完了の時刻が鮮度の起点に数えられ、窓の内は再認証なしで通ることの試験（`SESS-40`・`IDLK-24`）。
//!
//! 保存先などは親の〔モック〕で、合格を充足や確定の根拠にしない（`ACPT-7`）。5 分は初期値で、
//! 要件の値として確かめたものではない。W を過ぎた側は `login_expiry_tests`、エージェントの承認の流れは `TASK-238`。
//! 失敗の表示には操作の名前・時刻・件数だけを出す（`SECR-23`）。

use super::window_boundary_tests::{
    LIFETIME_MS, LOGIN_AT, configured_window, live_before, with_session,
};
use super::*;
use crate::session_value::ActiveAuthentication;
use crate::session_value::completion_tests::{Request, lifetime_of_ms, run, run_with};

/// 前のログインの 30 分後に行う、新しいログインの完了の時刻。
const NEXT_LOGIN_AT: i64 = LOGIN_AT + 30 * 60 * 1_000;

/// ログインからの経過が窓の内の 3 点（直後・半分・端の 1 ms 前）。
fn elapsed_inside_the_window() -> [i64; 3] {
    let window_ms = configured_window().1;
    [0, window_ms / 2, window_ms - 1]
}

/// `now_ms` に state が期限内となる、`login_at` 以後の時刻。
/// state の発行の時刻と、2 回目のログインの完了の時刻に使う。
fn time_within_state_ttl(login_at: i64, now_ms: i64) -> i64 {
    login_at.max(now_ms - TTL / 2)
}

/// 2 回目の完了の要求。系譜と乱数は [`with_session`] の 1 回目と重ねない。
pub(super) fn second_login(rng: &FixedRng, at_ms: i64) -> Request<'_> {
    Request {
        rng,
        lineage: 2,
        principal: WHO,
        at_ms,
        lifetime: lifetime_of_ms(LIFETIME_MS),
    }
}

// SESS-40: ログインの完了から窓の内は、再認証なしで毎回成功する。
// 状態を消費する操作があるので、試行ごとに模擬を作り直す。
#[test]
fn sess_40_a_login_inside_the_window_needs_no_reauthentication() {
    for elapsed in elapsed_inside_the_window() {
        let now_ms = LOGIN_AT + elapsed;
        for operation in ALL {
            let label = format!("{operation:?} now={now_ms}");
            let (mut succeeded, mut expected) = (0, 0);
            for trial in 0..TRIALS {
                let (world, value, state_id) =
                    with_session(LOGIN_AT, time_within_state_ttl(LOGIN_AT, now_ms));
                let before = live_before(&world, &value, LOGIN_AT, now_ms, &label);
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

// SESS-40: ログイン 1 回で、操作を重ねても再認証を求めない。起点はログインの時刻のまま。
#[test]
fn sess_40_one_login_covers_every_operation() {
    // 削除の期待は passkey の一覧を置き換えるので、追加の完了より前に置く。
    let sequence = [
        Operation::AddStart,
        Operation::Delete,
        Operation::AddFinish,
        Operation::Reissue,
        Operation::ChangeContact,
        Operation::Invite,
    ];
    let (world, value, state_id) = with_session(LOGIN_AT, LOGIN_AT);
    for (operation, step) in sequence.into_iter().zip(1..) {
        let now_ms = LOGIN_AT + step * 1_000;
        let label = format!("{operation:?} now={now_ms}");
        let before = live_before(&world, &value, LOGIN_AT, now_ms, &label);
        let want = expected_after(operation, before);
        let got = attempt(&world, operation, &value, &state_id, now_ms, 0);
        assert!(got.is_ok(), "{label}: succeeds without reauthentication");
        assert!(
            world.snapshot(&value, now_ms) == want,
            "{label}: only the expected change"
        );
    }
}

// SESS-40: 窓を過ぎた後の新しいログインは自分の起点を持ち、旧い値は無効になる。
#[test]
fn sess_40_a_new_login_starts_its_own_freshness() {
    let now_ms = NEXT_LOGIN_AT + configured_window().1 - 1;
    for operation in ALL {
        let label = format!("{operation:?} now={now_ms}");
        let (world, old, _) = with_session(LOGIN_AT, LOGIN_AT);
        let rng = FixedRng::new(2);
        let value =
            run(&world.model, Some(&old), second_login(&rng, NEXT_LOGIN_AT)).expect("completed");
        grant_standard(&world.model, &value, NEXT_LOGIN_AT);
        let state_id = world
            .start_add(
                &value,
                time_within_state_ttl(NEXT_LOGIN_AT, now_ms),
                SETUP_SEED + 1,
            )
            .expect("state issued inside the window");

        let before = live_before(&world, &value, NEXT_LOGIN_AT, now_ms, &label);
        let (mut refused, mut changed) = (0, 0);
        for trial in 0..TRIALS {
            let got = attempt(&world, operation, &old, &state_id, now_ms, trial);
            refused += u64::from(got == Err(ReauthGateRefusal::SessionInvalid));
            changed += u64::from(world.snapshot(&value, now_ms) != before);
        }
        assert!(refused == TRIALS, "{label}: old value refused {refused}");
        assert!(changed == 0, "{label}: changed {changed}");

        let want = expected_after(operation, before);
        let got = attempt(&world, operation, &value, &state_id, now_ms, TRIALS);
        assert!(got.is_ok(), "{label}: the new value succeeds");
        assert!(
            world.snapshot(&value, now_ms) == want,
            "{label}: only the expected change"
        );
    }
}

// IDLK-24: 能動的な認証の無いログインは数えない。窓の内の旧いセッションの鮮度も引き継がない。
#[test]
fn sess_40_a_login_without_active_authentication_is_not_counted() {
    for elapsed in elapsed_inside_the_window() {
        let now_ms = LOGIN_AT + elapsed;
        let login_at = time_within_state_ttl(LOGIN_AT, now_ms);
        for operation in ALL {
            let label = format!("{operation:?} now={now_ms}");
            let (world, old, state_id) = with_session(LOGIN_AT, login_at);
            let rng = FixedRng::new(2);
            let value = run_with(
                &world.model,
                Some(&old),
                ActiveAuthentication::Absent,
                second_login(&rng, login_at),
            )
            .expect("completed");
            // 通常のスコープが無いと、起点を見ないまま拒否される。
            grant_standard(&world.model, &value, login_at);

            let before = world.snapshot(&value, now_ms);
            assert!(
                before.session == Some((None, Some(SessionScope::Standard))),
                "{label}: the session is live and has no origin"
            );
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
