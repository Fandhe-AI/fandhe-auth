//! 復旧セッションの値を、復旧の完了やログインの完了の後に再び使えないことの試験
//! （`SESS-10`・`LIFE-29`・`THRT-25`）。値は実行時に作る。
//! 保存先は〔モック〕で、合格を充足や確定の根拠にしない（`ACPT-7`）。

use fandhe_auth_secret::SecretString;

use super::completion_tests::{
    Model, authenticated_at, begin_recovery, block_on, finish_recovery, foreign_value, person,
    presented,
};
use super::rejection_tests::finish;
use super::{SessionAuthError, authenticate_presented_session};
use crate::db_contract::{
    ChangeKind, PrincipalId, Recorded, Rejection, SessionScope, SessionScopeAssignment,
    SessionStore, StoreError,
};

/// 復旧の開始と完了の時刻と、その後の時刻。
const DONE: i64 = 100;
const LATER: i64 = 9_000;
/// 復旧セッションの値の seed の始まり。ログインの seed と重ねない。
const RECOVERY_SEED: u64 = 20_000;
/// 1 経路あたりの試行回数。
const TRIALS: u64 = 4;

/// 復旧の値を終わらせる経路。失敗の表示にはこの名前だけを出し、値は出さない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EndingPath {
    /// 復旧の完了。
    Completed,
    /// 復旧の完了の後、復旧の値を送ったままログインを完了する。
    CompletedThenLogin,
    /// 復旧を完了せず、復旧の値を送ったままログインを完了する。
    LoginWithoutCompletion,
}

pub(crate) const ALL_PATHS: [EndingPath; 3] = [
    EndingPath::Completed,
    EndingPath::CompletedThenLogin,
    EndingPath::LoginWithoutCompletion,
];

/// 本人 1 の復旧セッションを開始し、その値を返す。
pub(crate) fn prepare_recovery(model: &Model, trial: u64) -> SecretString {
    let value = foreign_value(RECOVERY_SEED + trial);
    begin_recovery(model, &value, 1, DONE);
    value
}

/// 経路が復旧の完了を含むなら行う。行ったら `true`。
pub(crate) fn complete_if_on_path(model: &Model, path: EndingPath, sent: &SecretString) -> bool {
    match path {
        EndingPath::Completed | EndingPath::CompletedThenLogin => {
            finish_recovery(model, sent, 1, DONE).expect("recovery completed");
            true
        }
        EndingPath::LoginWithoutCompletion => false,
    }
}

/// 経路のログインを完了し、現在の値を返す。`Completed` は値を提示せずにログインする。
pub(crate) fn login_on_path(
    model: &Model,
    path: EndingPath,
    sent: &SecretString,
    trial: u64,
) -> SecretString {
    let old = match path {
        EndingPath::Completed => None,
        EndingPath::CompletedThenLogin | EndingPath::LoginWithoutCompletion => Some(sent),
    };
    finish(model, old, trial * 4 + 1, 1, 1)
}

/// 経路ごとの集計。件数は試行の単位。
#[derive(Default, PartialEq, Eq, Debug)]
pub(crate) struct Tally {
    pub(crate) sent_succeeded: u64,
    pub(crate) current_succeeded: u64,
    pub(crate) issued_differs: u64,
    pub(crate) other_refusals: u64,
}

/// `path` を `trials` 回行い、復旧の値と現在の値の認証を数える。
pub(crate) fn tally(path: EndingPath, trials: u64, make: impl Fn() -> Model) -> Tally {
    let mut t = Tally::default();
    for trial in 0..trials {
        let model = make();
        let sent = prepare_recovery(&model, trial);
        let check = || [DONE, LATER].map(|at| authenticated_at(&model, &sent, at));
        let mut results = Vec::new();
        // ログインの回転が完了の印の欠けを隠さないよう、ログインの前にも確かめる。
        if complete_if_on_path(&model, path, &sent) {
            results.extend(check());
        }
        let current = login_on_path(&model, path, &sent, trial);
        results.extend(check());
        t.sent_succeeded += u64::from(results.iter().any(Result::is_ok));
        t.other_refusals += u64::from(
            results
                .iter()
                .any(|r| matches!(r, Err(e) if *e != SessionAuthError::Invalid)),
        );
        t.current_succeeded += u64::from(
            [DONE, LATER]
                .iter()
                .all(|at| authenticated_at(&model, &current, *at) == Ok(person(1))),
        );
        t.issued_differs += u64::from(current.expose() != sent.expose());
    }
    t
}

// 陽性対照: 終わらせる操作の前は、復旧の値で認証できる（`LIFE-29` の登録に要る）。
#[test]
fn a_recovery_value_authenticates_before_it_is_ended() {
    let model = Model::default();
    let sent = prepare_recovery(&model, 0);
    for at in [DONE, LATER] {
        assert!(authenticated_at(&model, &sent, at) == Ok(person(1)), "live");
    }
}

// SESS-10: 終わった復旧の値の成功は 0 件で、現在の値は成功する。拒否は 1 種類（THRT-25）。
#[test]
fn an_ended_recovery_value_never_authenticates() {
    let want = Tally {
        sent_succeeded: 0,
        current_succeeded: TRIALS,
        issued_differs: TRIALS,
        other_refusals: 0,
    };
    for path in ALL_PATHS {
        assert!(tally(path, TRIALS, Model::default) == want, "{path:?}");
    }
}

#[test]
fn a_rejected_recovery_value_presented_again_revives_nothing() {
    for path in ALL_PATHS {
        let model = Model::default();
        let sent = prepare_recovery(&model, 0);
        complete_if_on_path(&model, path, &sent);
        let current = login_on_path(&model, path, &sent, 0);
        let next = finish(&model, Some(&sent), 100, 4, 1);
        assert!(
            authenticated_at(&model, &sent, LATER) == Err(SessionAuthError::Invalid),
            "{path:?}: not revived"
        );
        for v in [&current, &next] {
            assert!(
                authenticated_at(&model, v, LATER) == Ok(person(1)),
                "{path:?}: still valid"
            );
        }
    }
}

// LIFE-29・AUDB-49: 復旧セッションは通常のスコープに広げられない。
#[test]
fn a_recovery_session_cannot_be_widened() {
    let model = Model::default();
    let sent = prepare_recovery(&model, 0);
    let sent = presented(&sent);
    let session =
        block_on(authenticate_presented_session(&model, Some(&sent), DONE)).expect("live");
    let assignment =
        SessionScopeAssignment::new(session.session().clone(), SessionScope::Standard, DONE);
    let assigned =
        block_on(model.assign_session_scope(Recorded::new(assignment, ChangeKind::Issuance)));
    assert!(
        assigned == Err(StoreError::Rejected(Rejection::AlreadyRegistered)),
        "rejected"
    );
    let auth = block_on(model.session_authentication(session.session(), DONE))
        .expect("read")
        .expect("live");
    assert!(
        auth.scope() == Some(SessionScope::RecoveryPasskeyRegistration),
        "unchanged"
    );
}

// 使用済みの印は、本人が一致する完了だけが付ける。
#[test]
fn another_principals_completion_leaves_the_recovery_value_live() {
    let model = Model::default();
    let sent = prepare_recovery(&model, 0);
    assert!(
        finish_recovery(&model, &sent, 2, DONE)
            == Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
        "rejected"
    );
    let owner: Result<PrincipalId, SessionAuthError> = authenticated_at(&model, &sent, DONE);
    assert!(owner == Ok(person(1)), "still live");
}

// 陰性対照: 失効を無視する保存先では、復旧の値が成功したまま残ることを集計が検知する。
// `CompletedThenLogin` もログインの前の確認で検知する。
#[test]
fn a_store_ignoring_revocation_is_detected() {
    for path in ALL_PATHS {
        assert!(
            tally(path, TRIALS, Model::ignoring_revocation).sent_succeeded > 0,
            "{path:?}"
        );
    }
}
