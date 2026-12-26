//! 鮮度の起点が無いセッションでは 5 操作が 1 件も成功しないことと、窓の 1 ms 前は成功することの試験
//! （`SESS-38`・`SESS-45`。`IDLK-24` は登録済みの本人の拒否だけ）。
//!
//! 起点の無いセッションは本番の完了の入口に `Absent` を渡して作る。模擬は親の〔モック〕で、
//! 合格を充足や確定の根拠にしない（`ACPT-7`）。時刻と窓は試験の値で、要件の値ではない。
//! 失敗の表示には操作の名前・時刻・件数だけを出す（`SECR-23`）。

use fandhe_auth_secret::SecretString;

use super::*;
use crate::session_value::ActiveAuthentication;
use crate::session_value::completion_tests::{Request, lifetime_until_expiry, run_with};

/// 比較用のセッションの乱数の seed と系譜 ID。起点の無い側（1）と重ねない。
const OTHER: u8 = 2;

impl World {
    /// 起点の無い有効なセッションの値、同じ本人の起点を持つ別のセッションの値、追加の state を作る。
    /// state は後者で発行し、本人に結び付く。
    fn without_origin() -> (Self, SecretString, SecretString, StateId) {
        let world = Self::empty();
        let value = run_with(
            &world.model,
            None,
            ActiveAuthentication::Absent,
            Request {
                rng: &FixedRng::new(1),
                lineage: 1,
                principal: WHO,
                at_ms: DONE,
                lifetime: lifetime_until_expiry(DONE),
            },
        )
        .expect("completed");
        // 通常のスコープが無いと拒否が「セッションが無効」になり、起点を見ないまま通ってしまう。
        grant_standard(&world.model, &value, DONE);
        let other = finish(&world.model, None, u64::from(OTHER), OTHER, WHO);
        grant_standard(&world.model, &other, DONE);
        let state_id = world
            .start_add(&other, DONE, SETUP_SEED)
            .expect("state issued inside the window");
        (world, value, other, state_id)
    }
}

// SESS-38・SESS-45・IDLK-24: 起点の無いセッションの成功は 0 件で、拒否のたびに状態は変わらない。
// 作成の直後と窓の 1 ms 前を含め、作成時刻を起点の代わりにする誤りを検出する。
#[test]
fn sess_38_a_session_without_origin_never_succeeds() {
    let times = [
        DONE,
        DONE + WINDOW_MS - 1,
        DONE + WINDOW_MS,
        DONE + WINDOW_MS + 1,
        EXPIRY - 1,
    ];
    for now_ms in times {
        for operation in ALL {
            let (world, value, other, state_id) = World::without_origin();
            let before = world.snapshot(&value, now_ms);
            // 同じ本人の別のセッションも、拒否のたびに変わらない。
            let other_before = world.snapshot(&other, now_ms);
            let label = format!("{operation:?} now={now_ms}");
            assert!(
                before.session == Some((None, Some(SessionScope::Standard))),
                "{label}: the session is live and has no origin"
            );
            let (mut succeeded, mut reauth_required, mut changed) = (0, 0, 0);
            for trial in 0..TRIALS {
                let got = attempt(&world, operation, &value, &state_id, now_ms, trial);
                succeeded += u64::from(got.is_ok());
                reauth_required += u64::from(needs_reauthentication(got));
                changed += u64::from(
                    world.snapshot(&value, now_ms) != before
                        || world.snapshot(&other, now_ms) != other_before,
                );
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

// SESS-38: 同じ本人の別のセッションの鮮度は借りられない。同じ要求は起点を持つ側では成功する。
#[test]
fn sess_38_another_session_of_the_same_person_does_not_lend_its_freshness() {
    let now_ms = DONE + WINDOW_MS - 1;
    for operation in ALL {
        let (world, value, other, state_id) = World::without_origin();
        let before = world.snapshot(&value, now_ms);
        let refused = attempt(&world, operation, &value, &state_id, now_ms, 0);
        assert!(needs_reauthentication(refused), "{operation:?}: refused");
        assert!(
            world.snapshot(&value, now_ms) == before,
            "{operation:?}: unchanged by the refusal"
        );

        let want = expected_after(operation, world.snapshot(&other, now_ms));
        let got = attempt(&world, operation, &other, &state_id, now_ms, 1);
        assert!(got.is_ok(), "{operation:?}: succeeds with the origin");
        assert!(
            world.snapshot(&other, now_ms) == want,
            "{operation:?}: only the expected change"
        );
    }
}

// SESS-38・SESS-45: 拒否の理由は起点が無いことだけで、本人の再認証で起点が付けば窓の内は成功する。
// 盗んだ値を持つ者の再認証の拒否（`SESS-14`）はここでは見ない。
#[test]
fn sess_45_the_session_works_once_reauthentication_gives_it_an_origin() {
    let origin = REAUTHENTICATED_AT;
    for operation in ALL {
        for (now_ms, inside) in [(origin + WINDOW_MS - 1, true), (origin + WINDOW_MS, false)] {
            let (world, value, _, state_id) = World::without_origin();
            let refused = attempt(&world, operation, &value, &state_id, origin, 0);
            assert!(
                needs_reauthentication(refused),
                "{operation:?}: refused first"
            );

            attempt_reauthentication(&world.model, &value, origin).expect("reauthenticated");
            let before = world.snapshot(&value, now_ms);
            let got = attempt(&world, operation, &value, &state_id, now_ms, 1);
            let label = format!("{operation:?} now={now_ms}");
            if inside {
                assert!(got.is_ok(), "{label}: succeeds inside the window");
                assert!(
                    world.snapshot(&value, now_ms) == expected_after(operation, before),
                    "{label}: only the expected change"
                );
            } else {
                assert!(needs_reauthentication(got), "{label}: refused at the edge");
                assert!(
                    world.snapshot(&value, now_ms) == before,
                    "{label}: unchanged"
                );
            }
        }
    }
}

// SESS-38: 陽性対照。窓の 1 ms 前の要求は毎回成功する（常に拒否する実装を通さない）。
// ログインの完了だけを起点にする側は `SESS-40`（検討中）の動きで、`SESS-38` の確定の範囲に数えない。
// 削除は対象の passkey を消し、追加の完了は state を消費するので、試行ごとに模擬を作り直す。
#[test]
fn sess_38_one_ms_before_the_window_always_succeeds() {
    for origin in ORIGINS {
        let now_ms = origin + WINDOW_MS - 1;
        for operation in ALL {
            let (mut succeeded, mut expected) = (0, 0);
            for trial in 0..TRIALS {
                let (world, value, state_id) = World::new(origin);
                let want = expected_after(operation, world.snapshot(&value, now_ms));
                let got = attempt(&world, operation, &value, &state_id, now_ms, trial);
                succeeded += u64::from(got.is_ok());
                expected += u64::from(world.snapshot(&value, now_ms) == want);
            }
            let label = format!("{operation:?} origin={origin} now={now_ms}");
            assert!(succeeded == TRIALS, "{label}: succeeded {succeeded}");
            assert!(expected == TRIALS, "{label}: expected change {expected}");
        }
    }
}
