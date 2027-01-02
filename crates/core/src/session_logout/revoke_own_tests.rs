//! 本人のセッション 1 件の失効の入口の試験（`SESS-29`）。本番の入口だけを通す。
//! 保存先は〔モック〕で、合格を充足や確定の根拠にしない（`ACPT-7`）。
//! 値は実行時に作り、失敗の表示には件数と分類名だけを出す（`SECR-23`）。

use std::future::{Future, ready};
use std::num::NonZeroU32;
use std::sync::Mutex;

use fandhe_auth_secret::SecretString;

use super::{ClearSessionCookie, RevokeOwnSessionError, revoke_own_session};
use crate::db_contract::{
    AgentRegistrationRevocation, AuthenticatedSession, ChangeKind, CredentialRevocation,
    LeasedOutboxNotice, OutboxEntryId, OutboxSenderId, OwnSessionRevocation, OwnSessionRevoked,
    PrincipalRevocation, PrincipalSessionsRevocation, Recorded, RevocationStore, SessionHandle,
    SessionId, SessionRevocation, StoreError,
};
use crate::reauth_gate::rejection::ReauthGateRejection;
use crate::session_list_display::{SessionListDisplay, session_list_display};
use crate::session_value::completion_tests::{
    Disturbance, EXPIRY, Model, authenticated_at, begin_recovery, block_on, finish_recovery,
    foreign_value, grant_standard, person, presented,
};
use crate::session_value::rejection_tests::{TRIALS, finish};
use crate::session_value::{SessionAuthError, authenticate_presented_session};

#[cfg(test)]
mod submission_tests;

const LOGGED_IN_AT: i64 = 100;
const REVOKE_AT: i64 = 200;
const RECOVERY_SEED: u64 = 60_000;

/// 本人 1 の操作中と対象の 2 件と、本人 2 の 1 件。
struct Sessions {
    current: SecretString,
    target: SecretString,
    stranger: SecretString,
}

fn log_in(model: &Model, trial: u64) -> Sessions {
    let n = trial * 4;
    let s = Sessions {
        current: finish(model, None, n + 1, 1, 1),
        target: finish(model, None, n + 2, 2, 1),
        stranger: finish(model, None, n + 3, 3, 2),
    };
    grant_standard(model, &s.current, LOGGED_IN_AT);
    s
}

fn valid_for(model: &Model, value: &SecretString, principal: u8) -> bool {
    authenticated_at(model, value, REVOKE_AT) == Ok(person(principal))
}

fn session_of(model: &Model, value: &SecretString) -> AuthenticatedSession {
    let value = presented(value);
    block_on(authenticate_presented_session(
        model,
        Some(&value),
        LOGGED_IN_AT,
    ))
    .expect("live before the revocation")
}

fn handle_of(model: &Model, value: &SecretString) -> SessionHandle {
    model.handle_of(value).expect("a login row has a handle")
}

/// 模擬が受けた呼び出しの分類。値そのものは出さない。
struct Call {
    principal_matches: bool,
    at_ms: i64,
    kinds: Vec<ChangeKind>,
}

/// 個別失効を記録して模擬の保存先へ渡す。
struct Recorder<'a> {
    model: &'a Model,
    current: AuthenticatedSession,
    /// 入口の確認の後・保存先の操作の前に起こす変化。
    between: Option<Disturbance>,
    calls: Mutex<Vec<Call>>,
    other_operations: Mutex<usize>,
}

impl<'a> Recorder<'a> {
    fn new(model: &'a Model, current: AuthenticatedSession) -> Self {
        Self {
            model,
            current,
            between: None,
            calls: Mutex::default(),
            other_operations: Mutex::default(),
        }
    }

    fn revoke(
        &self,
        handle: SessionHandle,
        at_ms: i64,
    ) -> Result<Option<ClearSessionCookie>, RevokeOwnSessionError> {
        block_on(revoke_own_session(
            self.model,
            self,
            &self.current,
            handle,
            at_ms,
        ))
    }

    fn call_count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }

    fn other_count(&self) -> usize {
        *self.other_operations.lock().unwrap()
    }

    fn other<T>(&self) -> impl Future<Output = Result<T, StoreError>> + Send + use<T>
    where
        T: Send,
    {
        *self.other_operations.lock().unwrap() += 1;
        ready(Err(StoreError::Unknown))
    }
}

#[cfg(test)]
impl RevocationStore for Recorder<'_> {
    fn revoke_own_session_with_notice(
        &self,
        revocation: Recorded<OwnSessionRevocation>,
    ) -> impl Future<Output = Result<OwnSessionRevoked, StoreError>> + Send {
        let (r, records) = revocation.into_parts();
        self.calls.lock().unwrap().push(Call {
            principal_matches: r.principal() == self.current.principal(),
            at_ms: r.at_ms(),
            kinds: records.iter().map(|r| r.kind()).collect(),
        });
        if let Some(change) = self.between {
            self.model.disturb(r.current(), change);
        }
        ready(
            self.model
                .end_own_session(r.principal(), r.handle(), r.current(), r.at_ms()),
        )
    }

    fn lease_outbox_notice(
        &self,
        _: &OutboxSenderId,
        _: i64,
        _: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        self.other()
    }

    fn complete_outbox_notice(
        &self,
        _: &OutboxEntryId,
        _: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        self.other()
    }

    fn revoke_session_with_notice(
        &self,
        _: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.other()
    }

    fn revoke_principal_with_notice(
        &self,
        _: Recorded<PrincipalRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.other()
    }

    fn revoke_principal_sessions_with_notice(
        &self,
        _: Recorded<PrincipalSessionsRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.other()
    }

    fn revoke_credential_with_notice(
        &self,
        _: Recorded<CredentialRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.other()
    }

    fn revoke_agent_registration_with_notice(
        &self,
        _: Recorded<AgentRegistrationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.other()
    }
}

/// 件数は試行の単位。
#[derive(Default, PartialEq, Eq, Debug)]
struct Tally {
    target_refused: u64,
    current_kept: u64,
    other_principal_kept: u64,
}

fn tally(make: impl Fn() -> Model) -> Tally {
    let mut t = Tally::default();
    for trial in 0..TRIALS {
        let model = make();
        let s = log_in(&model, trial);
        assert!(
            valid_for(&model, &s.current, 1)
                && valid_for(&model, &s.target, 1)
                && valid_for(&model, &s.stranger, 2),
            "all sessions live before the revocation"
        );
        let recorder = Recorder::new(&model, session_of(&model, &s.current));
        let got = recorder.revoke(handle_of(&model, &s.target), REVOKE_AT);
        assert!(matches!(got, Ok(None)), "revoked without clearing");
        t.target_refused += u64::from(
            authenticated_at(&model, &s.target, REVOKE_AT) == Err(SessionAuthError::Invalid),
        );
        t.current_kept += u64::from(valid_for(&model, &s.current, 1));
        t.other_principal_kept += u64::from(valid_for(&model, &s.stranger, 2));
    }
    t
}

// SESS-29: 指した 1 件だけが拒否され、操作中と他の本人は残る。
#[test]
fn only_the_pointed_session_stops_authenticating() {
    let want = Tally {
        target_refused: TRIALS,
        current_kept: TRIALS,
        other_principal_kept: TRIALS,
    };
    assert!(tally(Model::default) == want);
}

// 陰性対照: 失効を無視する保存先を集計が検知する。
#[test]
fn a_store_that_ignores_the_revocation_is_detected() {
    assert!(tally(Model::ignoring_revocation).target_refused == 0);
}

// 陰性対照: 本人の全行を失効させる保存先を集計が検知する。
#[test]
fn a_store_that_revokes_the_whole_principal_is_detected() {
    let got = tally(Model::revoking_whole_principal);
    assert!(got.current_kept == 0 && got.other_principal_kept == TRIALS);
}

/// 他の本人の識別子を指したときの結果と、相手が残ったか。
fn point_at_stranger(
    model: &Model,
) -> (
    Result<Option<ClearSessionCookie>, RevokeOwnSessionError>,
    bool,
) {
    let s = log_in(model, 0);
    let recorder = Recorder::new(model, session_of(model, &s.current));
    let got = recorder.revoke(handle_of(model, &s.stranger), REVOKE_AT);
    (got, valid_for(model, &s.stranger, 2))
}

// SESS-29・THRT-25: 他の本人の識別子は拒否する。陰性対照: 本人を見ない保存先を検知する。
#[test]
fn another_principals_handle_is_refused() {
    let (got, kept) = point_at_stranger(&Model::default());
    assert!(got == Err(RevokeOwnSessionError::Refused) && kept);
    let (got, kept) = point_at_stranger(&Model::ignoring_owner());
    assert!(matches!(got, Ok(None)) && !kept);
}

// SESS-29・AUDB-16: 認証結果の本人と渡した時刻と失効の記録で 1 回だけ呼び、再失効と未知は同じ拒否。
#[test]
fn calls_the_contract_once_and_refusals_are_uniform() {
    let model = Model::default();
    let s = log_in(&model, 0);
    let recorder = Recorder::new(&model, session_of(&model, &s.current));
    assert!(
        matches!(
            recorder.revoke(handle_of(&model, &s.target), REVOKE_AT),
            Ok(None)
        ),
        "revoked without clearing"
    );
    {
        let calls = recorder.calls.lock().unwrap();
        assert!(calls.len() == 1, "exactly once");
        assert!(calls[0].principal_matches, "principal of the current one");
        assert!(calls[0].at_ms == REVOKE_AT, "time as given");
        assert!(calls[0].kinds == [ChangeKind::Revocation], "record kind");
    }
    let unknown = SessionHandle::new("A".repeat(22)).expect("canonical");
    for handle in [handle_of(&model, &s.target), unknown] {
        assert!(recorder.revoke(handle, REVOKE_AT) == Err(RevokeOwnSessionError::Refused));
    }
    assert!(recorder.other_count() == 0, "no other operation");
}

// LGUI-22: 操作中のセッションを指したら消去の指示を返し、次の照会から拒否する。
#[test]
fn the_current_session_can_be_pointed_at() {
    let model = Model::default();
    let s = log_in(&model, 0);
    let recorder = Recorder::new(&model, session_of(&model, &s.current));
    let got = recorder.revoke(handle_of(&model, &s.current), REVOKE_AT);
    assert!(got == Ok(Some(ClearSessionCookie(()))));
    assert!(!valid_for(&model, &s.current, 1));
}

/// 断る操作中のセッションの分類。
#[derive(Debug, Clone, Copy)]
enum Refused {
    Recovery,
    Unassigned,
    Revoked,
    Expired,
    RecoveryRevoked,
    RecoveryExpired,
    RecoveryUsed,
}

const REFUSED: [Refused; 7] = [
    Refused::Recovery,
    Refused::Unassigned,
    Refused::Revoked,
    Refused::Expired,
    Refused::RecoveryRevoked,
    Refused::RecoveryExpired,
    Refused::RecoveryUsed,
];

// LIFE-29: 通常のスコープでない操作中のセッションでは、失効の操作を呼ばず、一覧も出さない。
// 有効な復旧セッションだけが 403 の種類で、死んだ復旧セッションは「無効」のまま（THRT-25）。
#[test]
fn a_current_session_without_the_standard_scope_revokes_nothing() {
    for kind in REFUSED {
        let model = Model::default();
        let s = log_in(&model, 0);
        let handle = handle_of(&model, &s.target);
        let current = match kind {
            Refused::Unassigned => finish(&model, None, 90, 90, 1),
            Refused::Revoked | Refused::Expired => s.current,
            Refused::Recovery
            | Refused::RecoveryRevoked
            | Refused::RecoveryExpired
            | Refused::RecoveryUsed => {
                let value = foreign_value(RECOVERY_SEED);
                begin_recovery(&model, &value, 1, LOGGED_IN_AT);
                value
            }
        };
        let recorder = Recorder::new(&model, session_of(&model, &current));
        let mut at_ms = REVOKE_AT;
        match kind {
            Refused::Expired | Refused::RecoveryExpired => at_ms = EXPIRY,
            Refused::Revoked | Refused::RecoveryRevoked => {
                let id = recorder.current.session();
                model.end_session(id).expect("live");
            }
            Refused::RecoveryUsed => {
                let value = foreign_value(RECOVERY_SEED);
                finish_recovery(&model, &value, 1, LOGGED_IN_AT).expect("used");
            }
            Refused::Recovery | Refused::Unassigned => {}
        }
        let (want, listed) = match kind {
            Refused::Recovery => (
                RevokeOwnSessionError::RecoverySession,
                SessionListDisplay::RecoverySession,
            ),
            _ => (RevokeOwnSessionError::Invalid, SessionListDisplay::Invalid),
        };
        let got = recorder.revoke(handle, at_ms);
        assert!(got == Err(want), "{kind:?}");
        let shown = block_on(session_list_display(&model, &recorder.current, at_ms));
        assert!(shown == listed, "{kind:?}: list");
        assert!(recorder.call_count() == 0, "{kind:?}: no revocation");
        assert!(valid_for(&model, &s.target, 1), "{kind:?}: target stays");
    }
}

// AUDB-28・AUDB-30: 保存先の失敗は成功と読まず、再試行しない。
#[test]
fn a_store_failure_is_reported_without_retry() {
    for error in [StoreError::Unknown, StoreError::Retryable] {
        let model = Model::failing_revocation(error);
        let s = log_in(&model, 0);
        let recorder = Recorder::new(&model, session_of(&model, &s.current));
        let got = recorder.revoke(handle_of(&model, &s.target), REVOKE_AT);
        assert!(got == Err(RevokeOwnSessionError::Store(error)));
        assert!(recorder.call_count() == 1, "no retry");
        assert!(valid_for(&model, &s.target, 1), "nothing changed");
    }
    let model = Model::failing_authentication(StoreError::Unknown);
    let s = log_in(&model, 0);
    let recorder = Recorder::new(&model, session_of(&model, &s.current));
    let got = recorder.revoke(handle_of(&model, &s.target), REVOKE_AT);
    assert!(got == Err(RevokeOwnSessionError::Store(StoreError::Unknown)));
    assert!(recorder.call_count() == 0, "no revocation");
}

/// 確認の後に起こす変化の全分類。
const DISTURBANCES: [Disturbance; 6] = [
    Disturbance::Revoked,
    Disturbance::Replaced,
    Disturbance::Expired(REVOKE_AT),
    Disturbance::OtherPrincipal,
    Disturbance::Recovery,
    Disturbance::Unassigned,
];

/// 確認の後に `change` を起こして別の 1 件を指した結果と、呼び出し回数と、対象が残ったか。
fn disturbed(
    model: &Model,
    change: Disturbance,
) -> (
    Result<Option<ClearSessionCookie>, RevokeOwnSessionError>,
    usize,
    bool,
) {
    let s = log_in(model, 0);
    let mut recorder = Recorder::new(model, session_of(model, &s.current));
    recorder.between = Some(change);
    let got = recorder.revoke(handle_of(model, &s.target), REVOKE_AT);
    (got, recorder.call_count(), valid_for(model, &s.target, 1))
}

// SESS-29・LIFE-29: 確認の後に操作中のセッションが有効でなくなったら、同じ操作の中の条件が拒否し、対象は残る。
#[test]
fn a_current_session_lost_after_the_check_revokes_nothing() {
    for change in DISTURBANCES {
        let (got, calls, kept) = disturbed(&Model::default(), change);
        assert!(got == Err(RevokeOwnSessionError::Refused), "{change:?}");
        assert!(calls == 1 && kept, "{change:?}");
    }
}

// 陰性対照: 操作中のセッションの条件を外した保存先を検知する。
#[test]
fn a_store_that_ignores_the_current_session_is_detected() {
    for change in DISTURBANCES {
        let (got, _, kept) = disturbed(&Model::ignoring_current(), change);
        assert!(matches!(got, Ok(None)) && !kept, "{change:?}");
    }
}

// LGUI-22: 指した行が操作中で、確認の後に値が入れ替わったら、「操作中でない」の成功にせず拒否する。
#[test]
fn a_replaced_current_value_is_not_reported_as_another_session() {
    let model = Model::default();
    let s = log_in(&model, 0);
    let mut recorder = Recorder::new(&model, session_of(&model, &s.current));
    recorder.between = Some(Disturbance::Replaced);
    let got = recorder.revoke(handle_of(&model, &s.current), REVOKE_AT);
    assert!(got == Err(RevokeOwnSessionError::Refused));
    // 入れ替わった後の行（模擬の新しい ID）は失効していない。
    let replaced = SessionId::new("ab".repeat(32)).expect("non-empty");
    assert!(model.end_session(&replaced).is_ok(), "still live");
}

/// `value` の一覧の行を（操作中の行か, 識別子）で返す。
fn listed(model: &Model, value: &SecretString) -> Vec<(bool, Option<SessionHandle>)> {
    let viewer = session_of(model, value);
    let display = block_on(session_list_display(model, &viewer, LOGGED_IN_AT));
    let SessionListDisplay::Shown(view) = display else {
        panic!("shown");
    };
    view.rows()
        .iter()
        .map(|r| (r.is_current(), r.handle().cloned()))
        .collect()
}

/// `value` の一覧の、操作中か否かが `current` である唯一の行の識別子。
fn listed_handle(model: &Model, value: &SecretString, current: bool) -> SessionHandle {
    let mut hits = listed(model, value)
        .into_iter()
        .filter(|(is_current, _)| *is_current == current);
    let (_, handle) = hits.next().expect("a row");
    assert!(hits.next().is_none(), "exactly one row");
    handle.expect("a login row has a handle")
}

// SESS-29・SESS-37: ログインの完了 → 一覧 → 行の識別子で、指した 1 件だけが失効する。
#[test]
fn a_handle_from_the_list_revokes_only_that_row() {
    let model = Model::default();
    let s = log_in(&model, 0);
    let handle = listed_handle(&model, &s.current, false);
    let recorder = Recorder::new(&model, session_of(&model, &s.current));
    assert!(
        recorder.revoke(handle, REVOKE_AT) == Ok(None),
        "not current"
    );
    assert!(!valid_for(&model, &s.target, 1));
    assert!(valid_for(&model, &s.current, 1) && valid_for(&model, &s.stranger, 2));
    assert!(listed(&model, &s.current).len() == 1, "gone from the list");
}

// SESS-29・LGUI-22: 一覧の操作中の行を指したときだけ、Cookie の消去の指示が返る。
#[test]
fn the_current_row_of_the_list_clears_the_cookie() {
    let model = Model::default();
    let s = log_in(&model, 0);
    let handle = listed_handle(&model, &s.current, true);
    let recorder = Recorder::new(&model, session_of(&model, &s.current));
    let got = recorder.revoke(handle, REVOKE_AT);
    assert!(got == Ok(Some(ClearSessionCookie(()))));
    assert!(!valid_for(&model, &s.current, 1) && valid_for(&model, &s.target, 1));
}

/// 本人 2 の一覧から取った識別子を本人 1 が指した結果と、本人 2 の行が残ったか。
fn point_at_listed_stranger(
    model: &Model,
) -> (
    Result<Option<ClearSessionCookie>, RevokeOwnSessionError>,
    bool,
) {
    let s = log_in(model, 0);
    grant_standard(model, &s.stranger, LOGGED_IN_AT);
    let handle = listed_handle(model, &s.stranger, true);
    let text = handle.as_str().to_owned();
    let recorder = Recorder::new(model, session_of(model, &s.current));
    let got = recorder.revoke(handle, REVOKE_AT);
    assert!(!format!("{got:?}{got:#?}").contains(&text), "handle leaked");
    let kept = valid_for(model, &s.current, 1)
        && valid_for(model, &s.target, 1)
        && valid_for(model, &s.stranger, 2);
    (got, kept)
}

// SESS-29・THRT-25: 他の本人の一覧の識別子は拒否し、どの行も変わらない。陰性対照: 本人を見ない保存先を検知する。
#[test]
fn a_handle_from_another_principals_list_is_refused() {
    let (got, kept) = point_at_listed_stranger(&Model::default());
    assert!(got == Err(RevokeOwnSessionError::Refused) && kept);
    let (got, kept) = point_at_listed_stranger(&Model::ignoring_owner());
    assert!(matches!(got, Ok(None)) && !kept);
}

// SESS-37: 識別子を持たない行（復旧のセッション）は `None` のまま一覧に出て、値を作らない。
#[test]
fn a_recovery_row_is_listed_without_a_handle() {
    let model = Model::default();
    let s = log_in(&model, 0);
    let recovery = foreign_value(RECOVERY_SEED);
    begin_recovery(&model, &recovery, 1, LOGGED_IN_AT);
    let rows = listed(&model, &s.current);
    assert!(rows.len() == 3, "current, target, recovery");
    let without = rows.iter().filter(|(_, h)| h.is_none()).count();
    assert!(without == 1, "only the recovery row");
}

// SECR-23・SESS-29: 一覧の結果と失効の入力の `Debug` に識別子が出ない。
#[test]
fn listed_and_submitted_handles_are_hidden_in_debug() {
    let model = Model::default();
    let s = log_in(&model, 0);
    let viewer = session_of(&model, &s.current);
    let display = block_on(session_list_display(&model, &viewer, LOGGED_IN_AT));
    let handle = listed_handle(&model, &s.current, false);
    let text = handle.as_str().to_owned();
    let input = OwnSessionRevocation::new(
        viewer.principal().clone(),
        handle,
        viewer.session().clone(),
        REVOKE_AT,
    );
    let shown = format!("{display:?}{display:#?}{input:?}{input:#?}");
    assert!(shown.contains("SessionHandle(..)"), "placeholder");
    assert!(!shown.contains(&text), "handle leaked");
}

// LIFE-29・IRUI-15: 有効な復旧セッションは 403 の種類で、無効と分ける。`None` は成功の意味ではない。
#[test]
fn only_session_refusals_carry_an_outward_kind() {
    let invalid = RevokeOwnSessionError::Invalid.session_rejection();
    assert!(invalid == Some(ReauthGateRejection::SessionInvalid));
    let Some(ReauthGateRejection::RecoverySession(kind)) =
        RevokeOwnSessionError::RecoverySession.session_rejection()
    else {
        panic!("recovery kind");
    };
    assert!(kind.status() == 403);
    let refused = RevokeOwnSessionError::Refused;
    let failed = RevokeOwnSessionError::Store(StoreError::Unknown);
    assert!(refused.session_rejection().is_none() && failed.session_rejection().is_none());
}
