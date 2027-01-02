//! 削除と他セッションの失効が、両方起きるか両方起きないか（`SESS-33`・`AUDB-47`）と、操作中が残ること（`SESS-34`・検討中）の試験。
//! 見るのは入口が DB の側で契約の 1 操作だけを呼び、結果をそのまま返すこと。台帳の再適用の経路は見ない。1 操作の原子性は契約テストと参照実装の試験が見る。
//! 保存先は〔モック〕で、合格を充足や確定の根拠にしない（`ACPT-7`）。
//! 値は実行時に作り、失敗の表示には分類名と件数だけを出す（`SECR-23`）。

use std::sync::atomic::Ordering;

use fandhe_auth_secret::SecretString;

use super::{
    AUTH_AT, Credentials, FRESH, SPARE, STRANGER, Split, TARGET, UNKNOWN_ID, WINDOW, authenticated,
    credential_id, delete, logged_in, writer,
};
use crate::authenticated_principal::{AuthenticatedPrincipal, CallerCredential};
use crate::db_contract::{
    ActingSessionAfter, ActingSessionCondition, CredentialRevocation, LedgerActor, LedgerChange,
    LedgerRecord, NewLedgerEntry, Rejection, StoreError, TombstoneLedger,
};
use crate::ledger_append::{
    EntranceRefusal, LedgerWrite, LedgerWriteError, remove_credential_ledger_first,
};
use crate::ledger_append_tests::REGISTERED;
use crate::passkey_delete::{
    PasskeyDeleteError, PasskeyDeleteRequest, delete_passkey_with_session,
};
use crate::reauth_gate::fake_tests::{FakeSessions, presented as fake_presented};
use crate::session_value::SessionAuthError;
use crate::session_value::completion_tests::{
    EXPIRY, Model, authenticated_at, begin_recovery, block_on, foreign_value, grant_standard,
    person, renew_by_reauthentication,
};
use crate::session_value::rejection_tests::{TRIALS, finish};

/// 削除の時刻と、期限の前の後の時刻。
const TIMES: [i64; 2] = [FRESH, EXPIRY - 1];
/// 復旧セッションの値の seed の始まり。
const RECOVERY_SEED: u64 = 60_000;
/// 回転後の値の乱数の seed。
const ROTATION_SEED: u64 = 61_000;

/// 本人 1 の 4 件と本人 2 の 1 件。
struct Sessions {
    current: SecretString,
    standard: SecretString,
    unassigned: SecretString,
    recovery: SecretString,
    stranger: SecretString,
}

impl Sessions {
    /// 削除で終わる本人 1 のセッション。操作中は含めない（`SESS-34`）。
    fn ending(&self) -> [&SecretString; 3] {
        [&self.standard, &self.unassigned, &self.recovery]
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
    live(model, &s.current, TARGET.0)
        && s.ending().iter().all(|v| live(model, v, TARGET.0))
        && live(model, &s.stranger, STRANGER.0)
}

fn target_revoked(store: &Credentials<'_>) -> bool {
    !store.active_ids().contains(&TARGET.1)
}

/// 削除と失効が、両方起きたか両方起きていないか。どちらでも操作中は有効なまま。
fn both_or_neither(model: &Model, store: &Credentials<'_>, s: &Sessions) -> bool {
    if !live(model, &s.current, TARGET.0) {
        false
    } else if target_revoked(store) {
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
    current_kept: u64,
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
        t.current_kept += u64::from(live(&model, &s.current, TARGET.0));
        t.stranger_kept += u64::from(live(&model, &s.stranger, STRANGER.0));
        t.one_call += u64::from(store.call_count() == 1 && store.other_count() == 0);
        t.consistent += u64::from(both_or_neither(&model, &store, &s));
    }
    t
}

// SESS-33・SESS-34: 成功の後、操作中を除く本人のセッションの成功は 0 件で、対象の passkey だけが失効する。
#[test]
fn a_deletion_ends_every_other_session_of_the_principal() {
    let want = Tally {
        ok: TRIALS,
        target_only_revoked: TRIALS,
        own_session_succeeded: 0,
        own_sessions_ended: TRIALS,
        current_kept: TRIALS,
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
        assert!(
            got == Err(PasskeyDeleteError::Unconfirmed(error)),
            "{got:?}"
        );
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
    let store = Credentials {
        sessions_elsewhere: true,
        ..Credentials::new(&model)
    };
    let sessions = FakeSessions::ok(TARGET.0, AUTH_AT);
    let value = fake_presented();
    let request = PasskeyDeleteRequest {
        principal: AuthenticatedPrincipal::from_credential(CallerCredential::Session(&value))
            .expect("session principal"),
        credential_id: credential_id(TARGET.1),
        now_ms: FRESH,
        window: WINDOW,
        writer: writer(),
    };
    let got = block_on(delete_passkey_with_session(
        &store.ledger,
        &crate::ledger_append_tests::REGISTERED,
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
    let want = PasskeyDeleteError::Unconfirmed(StoreError::Unknown);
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

// SESS-34: 削除は操作中のセッションの期限を延ばさず、縮めない。
#[test]
fn the_kept_session_expires_at_the_same_time() {
    let model = Model::default();
    let s = log_in(&model, 0);
    let store = Credentials::new(&model);
    let got = delete(&model, &store, &s.current, TARGET.1, FRESH, WINDOW);
    assert!(got == Ok(()), "{got:?}");
    let before = authenticated_at(&model, &s.current, EXPIRY - 1);
    assert!(before == Ok(person(TARGET.0)), "valid before the expiry");
    let at = authenticated_at(&model, &s.current, EXPIRY);
    assert!(
        at == Err(SessionAuthError::Invalid),
        "invalid at the expiry"
    );
}

// SESS-12・SESS-34: 値を替えた後の削除で残るのは新しい値だけで、旧い値は使えないまま。
#[test]
fn a_rotated_session_keeps_only_the_new_value() {
    let model = Model::default();
    let old = logged_in(&model);
    let new = renew_by_reauthentication(&model, &old, ROTATION_SEED, FRESH);
    let store = Credentials::new(&model);
    let got = delete(&model, &store, &new, TARGET.1, FRESH, WINDOW);
    assert!(got == Ok(()), "{got:?}");
    assert!(live(&model, &new, TARGET.0), "new value stays");
    assert!(ended(&model, &old), "old value stays unusable");
}

// 陰性対照: 操作中も失効させる保存先を集計が検知する。
#[test]
fn a_store_that_ends_the_current_session_is_detected() {
    let got = tally(Model::revoking_whole_principal);
    assert!(got.current_kept == 0 && got.consistent == 0, "{got:?}");
}

// 陰性対照: 他の本人に及ぶ保存先を集計が検知する。
#[test]
fn a_store_that_reaches_other_principals_is_detected() {
    let got = tally(Model::reaching_other_principals);
    assert!(got.stranger_kept == 0, "{got:?}");
}

// 今の動きの記録（望ましい動きとはしない）: 同じ本人の 2 つのセッションの削除が、どちらも追記の前の確認を
// 通ると、後の削除は DB で拒否され、適用済みの番号がその記録の手前に残る。TODO(#1573)
#[test]
fn a_losing_concurrent_removal_leaves_the_ledger_ahead_of_the_applied_number() {
    let model = Model::default();
    let value = logged_in(&model);
    let other = finish(&model, None, 2, 2, TARGET.0);
    grant_standard(&model, &other, AUTH_AT);
    let acting = ActingSessionCondition::new(authenticated(&model, &other, FRESH), FRESH);
    let store = Credentials::new(&model);

    // 先の削除は確認を通って追記まで済み、DB の更新は後の削除の追記の後に走る。
    let change = LedgerChange::credential_removal(credential_id(SPARE.1));
    let actor = LedgerActor::Principal(person(TARGET.0));
    let entry = NewLedgerEntry::new(change, actor, FRESH, writer()).expect("entry");
    let receipt = block_on(store.ledger.append_ledger_entry(&entry)).expect("append");
    let first = LedgerRecord::from_entry(receipt, &entry);
    let rival = CredentialRevocation::new(acting, credential_id(SPARE.1), ActingSessionAfter::Keep)
        .with_ledger_entry(first.clone())
        .expect("record");
    *store.rival.lock().unwrap() = Some(rival);

    let got = delete(&model, &store, &value, TARGET.1, FRESH, WINDOW);
    let refused = StoreError::Rejected(Rejection::AlreadyConsumed);
    assert!(
        got == Err(PasskeyDeleteError::Unconfirmed(refused)),
        "{got:?}"
    );
    assert!(store.ledger.entries().len() == 2, "both were appended");
    assert!(
        *store.applied.lock().unwrap() == Some(first.seq()),
        "applied stays before the refused record"
    );
    assert!(store.active_ids() == [TARGET.1, STRANGER.1], "target stays");
}

// AUDB-16: 追記の前の確認・台帳の記録・DB の確認の時刻は、条件の時刻の 1 つにする。書き手の時刻は読まない。
#[test]
fn the_removal_entrance_uses_the_time_of_the_condition() {
    for (acting_at, writer_at, accepted) in [(EXPIRY, FRESH, false), (FRESH, EXPIRY, true)] {
        let model = Model::default();
        let value = logged_in(&model);
        let session = authenticated(&model, &value, FRESH);
        let store = Credentials::new(&model);
        let write = LedgerWrite {
            ledger: &store.ledger,
            application: &REGISTERED,
            at_ms: writer_at,
            writer: writer(),
        };
        let got = block_on(remove_credential_ledger_first(
            write,
            &model,
            &store,
            &store,
            ActingSessionCondition::new(session, acting_at),
            credential_id(TARGET.1),
        ));
        let entries = store.ledger.entries();
        if accepted {
            assert!(got.is_ok(), "{got:?}");
            assert!(entries.len() == 1 && entries[0].at_ms() == acting_at);
        } else {
            let want = LedgerWriteError::Refused(EntranceRefusal::SessionInvalid);
            assert!(got == Err(want), "{got:?}");
            assert!(entries.is_empty() && store.call_count() == 0);
        }
    }
}
