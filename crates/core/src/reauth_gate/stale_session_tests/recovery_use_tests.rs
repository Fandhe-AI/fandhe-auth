//! 復旧セッションの用途の制限（`LIFE-29`・`LIFE-28`）。
//!
//! 成立するのは復旧の完了だけで、関門を通る操作は 403 を持つ種類で拒否し、状態を変えない。
//! 保存先は親の〔モック〕で、合格を充足や確定の根拠にしない（`ACPT-7`）。

use super::*;
use crate::invitation_issue::{InvitationIssueError, InvitationStoreIssueError};
use crate::session_cookie::{SameSite, SessionCookieAttributes};
use crate::session_logout::revoke_current_session;

const COOKIE: &str = "__Host-test_session";

/// 連絡先の変更の入口へ値を渡す経路。本体の入口が受けるのは提示された値だけで、違いは Cookie の読み取り。
#[derive(Debug, Clone, Copy)]
enum ContactPath {
    /// Cookie の行から値を読み取る。
    Cookie,
    /// 読み取りを通さず、値から作る。PoC-8 の「直接」（認証済みのセッションを渡す形）ではない（#1734）。
    Direct,
}

const PATHS: [ContactPath; 2] = [ContactPath::Cookie, ContactPath::Direct];

/// `path` で値を提示して連絡先の変更を 1 回呼ぶ。読み取りの失敗は拒否に数えず、`panic` にする。
fn change_contact_via(
    world: &World,
    path: ContactPath,
    value: &SecretString,
    now_ms: i64,
) -> Result<(), ReauthGateRefusal> {
    let presented = match path {
        ContactPath::Cookie => {
            let line = SecretString::new(format!("{COOKIE}={}", value.expose()));
            SessionCookieAttributes::new(COOKIE, SameSite::Lax)
                .expect("cookie attributes")
                .read_session_value([line.expose().as_bytes()])
                .expect("the cookie line yields a value")
        }
        ContactPath::Direct => presented(value),
    };
    change_contact(world, &presented, now_ms)
}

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
    tally_with(world, value, now_ms, trials, |trial| {
        attempt(world, operation, value, state_id, now_ms, trial)
    })
}

/// [`tally`] の数え方。1 回の試行は `once` が行う。
fn tally_with(
    world: &World,
    value: &SecretString,
    now_ms: i64,
    trials: u64,
    once: impl Fn(u64) -> Result<(), ReauthGateRefusal>,
) -> (u64, u64, u64) {
    let before = world.snapshot(value, now_ms);
    let (mut succeeded, mut refused, mut changed) = (0, 0, 0);
    for trial in 0..trials {
        let got = once(trial);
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

// LIFE-29・SESS-45: 入口ごとの外向きの写しも、関門の理由を `fold` と同じ種類にする（復旧は 403 の種類のまま）。
#[test]
fn life_29_each_entrance_keeps_the_outward_kind() {
    for refusal in [
        ReauthGateRefusal::RecoverySession,
        ReauthGateRefusal::SessionInvalid,
        ReauthGateRefusal::ReauthRequired,
        ReauthGateRefusal::WindowInvalid,
    ] {
        let want = Some(refusal.fold());
        assert!(PasskeyAddFinishError::Gate(refusal).session_rejection() == want);
        assert!(PasskeyDeleteError::Gate(refusal).session_rejection() == want);
        assert!(RecoveryCodeReissueError::Gate(refusal).session_rejection() == want);
        assert!(ContactChangeError::Gate(refusal).session_rejection() == want);
        let invite = InvitationStoreIssueError::Refused(InvitationIssueError::Gate(refusal));
        assert!(invite.session_rejection() == want);
    }
}

// LIFE-29・THRT-25: 期限切れ・使用済み・失効済みの復旧セッションは、未知と同じ「セッションが無効」にする。
#[test]
fn life_29_a_dead_recovery_session_is_not_told_apart() {
    let now_ms = DONE + 1;
    let holder = |world: &World, value: &SecretString| {
        block_on(world.model.authenticate_session(&presented(value), now_ms))
            .expect("store")
            .expect("live")
    };
    let dead = Err(ReauthGateRefusal::SessionInvalid);
    for operation in ALL {
        let (world, _, state_id) = World::new(DONE);
        let value = recovery_session(&world);
        let got = attempt(&world, operation, &value, &state_id, EXPIRY, 0);
        assert!(got == dead, "{operation:?}: expired");
        let current = holder(&world, &value);
        assert!(
            recover(&world, &current, now_ms).is_ok(),
            "{operation:?}: recovery"
        );
        let got = attempt(&world, operation, &value, &state_id, now_ms, 1);
        assert!(got == dead, "{operation:?}: used");

        let (world, _, state_id) = World::new(DONE);
        let value = recovery_session(&world);
        let current = holder(&world, &value);
        let _cleared =
            block_on(revoke_current_session(&world.model, &current, now_ms)).expect("revoked");
        let got = attempt(&world, operation, &value, &state_id, now_ms, 2);
        assert!(got == dead, "{operation:?}: revoked");
    }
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

// LIFE-29・SESS-45: Cookie 経由・直接のどちらでも、復旧セッションの連絡先の変更は 1 件も成功せず、
// 理由は復旧の制限（403 の種類）。拒否の後もセッションは有効。
#[test]
fn life_29_a_contact_change_is_refused_on_each_path() {
    let now_ms = DONE + 1;
    for path in PATHS {
        let (world, _, _) = World::new(DONE);
        let value = recovery_session(&world);
        let recovery_live = || {
            world
                .snapshot(&value, now_ms)
                .session
                .is_some_and(|(_, scope)| scope == Some(SessionScope::RecoveryPasskeyRegistration))
        };
        assert!(recovery_live(), "{path:?}: setup");

        let got = tally_with(&world, &value, now_ms, TRIALS, |_| {
            change_contact_via(&world, path, &value, now_ms)
        });
        assert!(got == (0, TRIALS, 0), "{path:?}: {got:?}");
        assert!(
            world.account.lock().unwrap().contact.is_none(),
            "{path:?}: contact"
        );
        assert!(recovery_live(), "{path:?}: session");
    }
}

// LIFE-29: 通常のセッションなら、同じ本人・時刻・連絡先でどちらの経路も成立する（違いはスコープだけ）。
#[test]
fn a_standard_session_changes_the_contact_on_each_path() {
    let now_ms = DONE + 1;
    for path in PATHS {
        let (world, value, _) = World::new(DONE);
        let want = expected_after(Operation::ChangeContact, world.snapshot(&value, now_ms));
        let got = change_contact_via(&world, path, &value, now_ms);
        assert!(got.is_ok(), "{path:?}");
        assert!(world.snapshot(&value, now_ms) == want, "{path:?}: change");
    }
}

// AUDB-6: 復旧のスコープを通常と読む保存先では、両方の経路の集計が成功を報告する。
#[test]
fn the_contact_tally_reports_a_store_that_widens_the_recovery_scope() {
    let now_ms = DONE + 1;
    for path in PATHS {
        let widened = World {
            model: Model::reading_recovery_as_standard(),
            ..World::empty()
        };
        let (world, _, _) = widened.prepared(DONE);
        let value = recovery_session(&world);
        let got = tally_with(&world, &value, now_ms, 1, |_| {
            change_contact_via(&world, path, &value, now_ms)
        });
        assert!(got == (1, 0, 1), "{path:?}: {got:?}");
    }
}
