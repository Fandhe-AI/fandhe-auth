//! 削除と他セッションの失効が、両方起きるか両方起きないかの試験（`SESS-33`・`AUDB-47`）。
//! 見るのは入口が DB の側で契約の 1 操作だけを呼び、結果をそのまま返すこと。台帳の再適用の経路は見ない。1 操作の原子性は契約テストと参照実装の試験が見る。
//! 保存先は〔モック〕で、合格を充足や確定の根拠にしない（`ACPT-7`）。
//! 値は実行時に作り、失敗の表示には分類名と件数だけを出す（`SECR-23`）。

use std::sync::atomic::Ordering;

use fandhe_auth_secret::SecretString;

use super::{
    AUTH_AT, Credentials, FRESH, SPARE, STRANGER, Split, TARGET, UNKNOWN_ID, WINDOW, credential_id,
    delete, logged_in, writer,
};
use crate::db_contract::StoreError;
use crate::passkey_delete::{
    PasskeyDeleteError, PasskeyDeleteRequest, delete_passkey_with_session,
};
use crate::reauth_gate::fake_tests::{FakeSessions, presented as fake_presented};
use crate::session_value::SessionAuthError;
use crate::session_value::completion_tests::{
    EXPIRY, Model, authenticated_at, begin_recovery, block_on, foreign_value, grant_standard,
    person,
};
use crate::session_value::rejection_tests::{TRIALS, finish};

/// 削除の時刻と、期限の前の後の時刻。
const TIMES: [i64; 2] = [FRESH, EXPIRY - 1];
/// 復旧セッションの値の seed の始まり。
const RECOVERY_SEED: u64 = 60_000;

/// 本人 1 の 4 件と本人 2 の 1 件。
struct Sessions {
    current: SecretString,
    standard: SecretString,
    unassigned: SecretString,
    recovery: SecretString,
    stranger: SecretString,
}

impl Sessions {
    /// 削除で終わる本人 1 のセッション。操作中を残す形（`SESS-34`・#1511）はここを変える。
    fn ending(&self) -> [&SecretString; 4] {
        [
            &self.current,
            &self.standard,
            &self.unassigned,
            &self.recovery,
        ]
    }
}

fn log_in(model: &Model, trial: u64) -> Sessions {
    let n = trial * 5;
    let current = finish(model, None, n + 1, 1, TARGET.0);
    let standard = finish(model, None, n + 2, 2, TARGET.0);
    let unassigned = finish(model, None, n + 3, 3, TARGET.0);
    let recovery = foreign_value(RECOVERY_SEED + trial);
    begin_recovery(model, &recovery, TARGET.0, AUTH_AT);
    let stranger = finish(model, None, n + 4, 4, STRANGER.0);
    grant_standard(model, &current, AUTH_AT);
    grant_standard(model, &standard, AUTH_AT);
    let sessions = Sessions {
        current,
        standard,
        unassigned,
        recovery,
        stranger,
    };
    assert!(all_live(model, &sessions), "all sessions live before");
    sessions
}

fn live(model: &Model, value: &SecretString, principal: u8) -> bool {
    TIMES
        .iter()
        .all(|at| authenticated_at(model, value, *at) == Ok(person(principal)))
}

/// 拒否は 1 種類（`THRT-25`）。
fn ended(model: &Model, value: &SecretString) -> bool {
    TIMES
        .iter()
        .all(|at| authenticated_at(model, value, *at) == Err(SessionAuthError::Invalid))
}

fn all_live(model: &Model, s: &Sessions) -> bool {
    s.ending().iter().all(|v| live(model, v, TARGET.0)) && live(model, &s.stranger, STRANGER.0)
}

fn target_revoked(store: &Credentials<'_>) -> bool {
    !store.active_ids().contains(&TARGET.1)
}

/// 削除と失効が、両方起きたか両方起きていないか。
fn both_or_neither(model: &Model, store: &Credentials<'_>, s: &Sessions) -> bool {
    if target_revoked(store) {
        s.ending().iter().all(|v| ended(model, v))
    } else {
        s.ending().iter().all(|v| live(model, v, TARGET.0))
    }
}

/// 件数は試行の単位。
#[derive(Default, PartialEq, Eq, Debug)]
struct Tally {
    ok: u64,
    target_only_revoked: u64,
    own_session_succeeded: u64,
    own_sessions_ended: u64,
    stranger_kept: u64,
    one_call: u64,
    consistent: u64,
}

fn tally(make: impl Fn() -> Model) -> Tally {
    let mut t = Tally::default();
    for trial in 0..TRIALS {
        let model = make();
        let s = log_in(&model, trial);
        let store = Credentials::new(&model);
        let got = delete(&model, &store, &s.current, TARGET.1, FRESH, WINDOW);
        t.ok += u64::from(got == Ok(()));
        t.target_only_revoked += u64::from(store.active_ids() == [SPARE.1, STRANGER.1]);
        t.own_session_succeeded += u64::from(s.ending().iter().any(|v| {
            TIMES
                .iter()
                .any(|at| authenticated_at(&model, v, *at).is_ok())
        }));
        t.own_sessions_ended += u64::from(s.ending().iter().all(|v| ended(&model, v)));
        t.stranger_kept += u64::from(live(&model, &s.stranger, STRANGER.0));
        t.one_call += u64::from(store.call_count() == 1 && store.other_count() == 0);
        t.consistent += u64::from(both_or_neither(&model, &store, &s));
    }
    t
}

// SESS-33: 成功の後、本人の全セッションの成功は 0 件で、対象の passkey だけが失効する。
#[test]
fn a_deletion_ends_every_session_of_the_principal() {
    let want = Tally {
        ok: TRIALS,
        target_only_revoked: TRIALS,
        own_session_succeeded: 0,
        own_sessions_ended: TRIALS,
        stranger_kept: TRIALS,
        one_call: TRIALS,
        consistent: TRIALS,
    };
    let got = tally(Model::default);
    assert!(got == want, "{got:?}");
}

// AUDB-47・AUDB-28・AUDB-30: セッションの段の失敗では両方が残り、再試行も埋め合わせもしない。
#[test]
fn a_failed_session_step_leaves_both_in_place() {
    for error in [StoreError::Retryable, StoreError::Unknown] {
        let model = Model::failing_revocation(error);
        let s = log_in(&model, 0);
        let store = Credentials::new(&model);
        let got = delete(&model, &store, &s.current, TARGET.1, FRESH, WINDOW);
        assert!(got == Err(PasskeyDeleteError::Delete(error)), "{got:?}");
        assert!(!target_revoked(&store), "credential stays");
        assert!(all_live(&model, &s), "sessions stay");
        assert!(both_or_neither(&model, &store, &s), "consistent");
        assert!(store.call_count() == 1, "no retry");
        assert!(store.other_count() == 0, "no other operation");
    }
}

// THRT-25・AUDB-47: 他の本人と未知の credential の拒否では、本人のどのセッションも失効しない。
#[test]
fn a_rejected_deletion_ends_no_session() {
    for id in [STRANGER.1, UNKNOWN_ID] {
        let model = Model::default();
        let s = log_in(&model, 0);
        let store = Credentials::new(&model);
        let before = store.rows();
        let got = delete(&model, &store, &s.current, id, FRESH, WINDOW);
        assert!(got == Err(PasskeyDeleteError::Denied), "{got:?}");
        assert!(
            store.call_count() == 0 && store.ledger.calls() == 0,
            "nothing written"
        );
        assert!(store.rows() == before, "rows unchanged");
        assert!(all_live(&model, &s), "sessions stay");
    }
}

// AUDB-47: 入口はセッションの側へ別に書かない。
#[test]
fn the_entry_writes_nothing_to_the_session_store() {
    let model = Model::default();
    let _row = logged_in(&model);
    let store = Credentials::new(&model);
    let sessions = FakeSessions::ok(TARGET.0, AUTH_AT);
    let value = fake_presented();
    let request = PasskeyDeleteRequest {
        presented: &value,
        credential_id: credential_id(TARGET.1),
        now_ms: FRESH,
        window: WINDOW,
        writer: writer(),
    };
    let got = block_on(delete_passkey_with_session(
        &store.ledger,
        &sessions,
        &store,
        &store,
        request,
    ));
    assert!(got == Ok(()), "{got:?}");
    assert!(sessions.unused.load(Ordering::SeqCst) == 0, "no write");
}

// AUDB-28・AUDB-30: 反映後に応答を失っても成功にしない。状態は両方とも反映済み。
#[test]
fn a_lost_reply_is_not_reported_as_success() {
    let model = Model::default();
    let s = log_in(&model, 0);
    let store = Credentials {
        split: Some(Split::LostReply),
        ..Credentials::new(&model)
    };
    let got = delete(&model, &store, &s.current, TARGET.1, FRESH, WINDOW);
    let want = PasskeyDeleteError::Delete(StoreError::Unknown);
    assert!(got == Err(want), "{got:?}");
    assert!(target_revoked(&store), "applied");
    assert!(both_or_neither(&model, &store, &s), "consistent");
    assert!(store.call_count() == 1, "no retry");
}

// 陰性対照: 失効を無視する保存先を集計が検知する。
#[test]
fn a_store_that_ignores_the_revocation_is_detected() {
    let got = tally(Model::ignoring_revocation);
    assert!(got.own_session_succeeded == TRIALS, "{got:?}");
    assert!(
        got.own_sessions_ended == 0 && got.consistent == 0,
        "{got:?}"
    );
}

// 陰性対照: 認証手段だけが先に確定する保存先を検知する。
#[test]
fn a_store_that_commits_the_credential_first_is_detected() {
    let model = Model::failing_revocation(StoreError::Unknown);
    let s = log_in(&model, 0);
    let store = Credentials {
        split: Some(Split::CredentialFirst),
        ..Credentials::new(&model)
    };
    let got = delete(&model, &store, &s.current, TARGET.1, FRESH, WINDOW);
    assert!(got.is_err(), "{got:?}");
    assert!(
        target_revoked(&store) && all_live(&model, &s),
        "split state"
    );
    assert!(!both_or_neither(&model, &store, &s), "detected");
}

// 陰性対照: セッションだけが先に確定する保存先を検知する。
#[test]
fn a_store_that_commits_the_sessions_first_is_detected() {
    let model = Model::default();
    let s = log_in(&model, 0);
    let store = Credentials {
        split: Some(Split::SessionsFirst),
        ..Credentials::new(&model)
    };
    let got = delete(&model, &store, &s.current, TARGET.1, FRESH, WINDOW);
    assert!(got.is_err(), "{got:?}");
    assert!(!target_revoked(&store), "split state");
    assert!(s.ending().iter().all(|v| ended(&model, v)), "split state");
    assert!(!both_or_neither(&model, &store, &s), "detected");
}
