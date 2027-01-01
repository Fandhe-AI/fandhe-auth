//! 復旧セッションの用途の制限（`LIFE-29`・`LIFE-28`）。
//!
//! 成立するのは復旧の完了だけで、関門を通る操作は 403 を持つ種類で拒否し、状態を変えない。
//! 保存先は親の〔モック〕で、合格を充足や確定の根拠にしない（`ACPT-7`）。

use super::*;

/// 復旧の制限による拒否で、外向きが 403 の種類になるか。
fn restricted(got: Result<(), ReauthGateRefusal>) -> bool {
    got.is_err_and(|refusal| {
        refusal == ReauthGateRefusal::RecoverySession
            && matches!(
                refusal.fold(),
                ReauthGateRejection::RecoverySession(e) if e.status() == 403
            )
    })
}

/// `trials` 回試し、（成功, 復旧の制限の拒否, 状態の変化）の件数を返す。
fn tally(
    world: &World,
    operation: Operation,
    value: &SecretString,
    state_id: &StateId,
    now_ms: i64,
    trials: u64,
) -> (u64, u64, u64) {
    let before = world.snapshot(value, now_ms);
    let (mut succeeded, mut refused, mut changed) = (0, 0, 0);
    for trial in 0..trials {
        let got = attempt(world, operation, value, state_id, now_ms, trial);
        succeeded += u64::from(got.is_ok());
        refused += u64::from(restricted(got));
        changed += u64::from(world.snapshot(value, now_ms) != before);
    }
    (succeeded, refused, changed)
}

// LIFE-28・LIFE-29: 通常の追加・再発行・削除など関門の操作は、窓の内外によらず 1 件も成功しない。
// 追加の state は同じ本人の通常のセッションで発行済みで、拒否の原因は復旧のスコープだけになる。
#[test]
fn life_29_a_recovery_session_never_succeeds() {
    for now_ms in [DONE + 1, DONE + WINDOW_MS - 1, DONE + WINDOW_MS, EXPIRY - 1] {
        for operation in ALL {
            let (world, _, state_id) = World::new(DONE);
            let value = recovery_session(&world);
            let label = format!("{operation:?} now={now_ms}");
            assert!(
                world.snapshot(&value, now_ms).session.is_some_and(
                    |(_, scope)| scope == Some(SessionScope::RecoveryPasskeyRegistration)
                ),
                "{label}: setup"
            );

            let got = tally(&world, operation, &value, &state_id, now_ms, TRIALS);
            assert!(got == (0, TRIALS, 0), "{label}: {got:?}");
        }
    }
}

// LIFE-29・SESS-45: 拒否の後も同じ復旧セッションは有効で、新しい passkey の登録（完了）が成立する。
// 通常のセッションは同じ完了を拒否される。
#[test]
fn life_29_the_same_recovery_session_completes_the_recovery() {
    let now_ms = DONE + 1;
    let (world, standard, state_id) = World::new(DONE);
    let value = recovery_session(&world);
    let holder = |value: &SecretString| {
        block_on(world.model.authenticate_session(&presented(value), now_ms))
            .expect("store")
            .expect("live")
    };
    for operation in ALL {
        let got = attempt(&world, operation, &value, &state_id, now_ms, 0);
        assert!(restricted(got), "{operation:?}");
    }

    assert!(
        matches!(
            recover(&world, &holder(&standard), now_ms),
            Err(LedgerWriteError::Refused(EntranceRefusal::Denied))
        ),
        "standard session"
    );
    assert!(world.ledger.calls() == 0, "appended");
    assert!(recover(&world, &holder(&value), now_ms).is_ok(), "recovery");
}

// AUDB-6: 復旧のスコープを通常と読む保存先では、同じ集計が成功を報告する。上の試験の空振りの防止。
#[test]
fn the_tally_reports_a_store_that_widens_the_recovery_scope() {
    let now_ms = DONE + 1;
    for operation in ALL {
        let widened = World {
            model: Model::reading_recovery_as_standard(),
            ..World::empty()
        };
        let (world, _, state_id) = widened.prepared(DONE);
        let value = recovery_session(&world);
        let got = tally(&world, operation, &value, &state_id, now_ms, 1);
        assert!((got.0, got.1) == (1, 0), "{operation:?}: {got:?}");
    }
}
