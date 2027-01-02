//! 他の全セッションの失効の入口の試験（`SESS-28`）。本番の入口だけを通す。
//! 保存先は〔モック〕で、合格を充足や確定の根拠にしない（`ACPT-7`）。
//! 値は実行時に作り、失敗の表示には件数と分類名だけを出す（`SECR-23`）。

use std::future::{Future, ready};
use std::num::NonZeroU32;
use std::sync::Mutex;

use fandhe_auth_secret::SecretString;

use super::{RevokeOthersError, revoke_other_sessions};
use crate::db_contract::{
    AgentRegistrationRevocation, AuthenticatedSession, ChangeKind, CredentialRevocation,
    LeasedOutboxNotice, OutboxEntryId, OutboxSenderId, PrincipalRevocation,
    PrincipalSessionsRevocation, Recorded, Rejection, RevocationStore, SessionRevocation,
    StoreError,
};
use crate::reauth_gate::rejection::ReauthGateRejection;
use crate::session_value::completion_tests::{
    EXPIRY, Model, authenticated_at, begin_recovery, block_on, finish_recovery, foreign_value,
    grant_standard, person, presented,
};
use crate::session_value::rejection_tests::{TRIALS, finish};
use crate::session_value::{SessionAuthError, SessionRouteKind, authenticate_presented_session};

/// 失効の時刻と、期限前の後の時刻。
const REVOKE_AT: i64 = 200;
const AFTER: i64 = 9_999;
const TIMES: [i64; 2] = [REVOKE_AT, AFTER];
/// ログインの完了の時刻（`finish` が使う時刻と同じ）。
const LOGGED_IN_AT: i64 = 100;
/// 復旧セッションの値の seed の始まり。
const RECOVERY_SEED: u64 = 50_000;

/// 本人 1 の 4 件と本人 2 の 1 件。
struct Sessions {
    current: SecretString,
    standard: SecretString,
    unassigned: SecretString,
    recovery: SecretString,
    stranger: SecretString,
}

impl Sessions {
    /// 本人 1 の操作中でない 3 件。
    fn others(&self) -> [&SecretString; 3] {
        [&self.standard, &self.unassigned, &self.recovery]
    }
}

fn log_in(model: &Model, trial: u64) -> Sessions {
    let n = trial * 5;
    let current = finish(model, None, n + 1, 1, 1);
    let standard = finish(model, None, n + 2, 2, 1);
    let unassigned = finish(model, None, n + 3, 3, 1);
    let recovery = foreign_value(RECOVERY_SEED + trial);
    begin_recovery(model, &recovery, 1, LOGGED_IN_AT);
    let stranger = finish(model, None, n + 4, 4, 2);
    grant_standard(model, &current, LOGGED_IN_AT);
    grant_standard(model, &standard, LOGGED_IN_AT);
    Sessions {
        current,
        standard,
        unassigned,
        recovery,
        stranger,
    }
}

fn valid_for(model: &Model, value: &SecretString, principal: u8) -> bool {
    TIMES
        .iter()
        .all(|at| authenticated_at(model, value, *at) == Ok(person(principal)))
}

fn others_valid(model: &Model, s: &Sessions) -> bool {
    s.others().iter().all(|v| valid_for(model, v, 1)) && valid_for(model, &s.stranger, 2)
}

fn session_of(model: &Model, value: &SecretString) -> AuthenticatedSession {
    let value = presented(value);
    block_on(authenticate_presented_session(
        model,
        Some(&value),
        REVOKE_AT,
    ))
    .expect("live before the revocation")
}

/// 模擬が受けた呼び出しの分類。識別子そのものは出さない。
struct Call {
    principal_matches: bool,
    keeps_current: bool,
    at_ms: i64,
    kinds: Vec<ChangeKind>,
}

/// 本人単位の失効を記録して模擬の保存先へ渡す。
struct Recorder<'a> {
    model: &'a Model,
    current: AuthenticatedSession,
    calls: Mutex<Vec<Call>>,
    other_operations: Mutex<usize>,
}

impl<'a> Recorder<'a> {
    fn new(model: &'a Model, current: AuthenticatedSession) -> Self {
        Self {
            model,
            current,
            calls: Mutex::default(),
            other_operations: Mutex::default(),
        }
    }

    /// `current` を使い、失効の時刻 `at_ms` で入口を呼ぶ。
    fn revoke(&self, at_ms: i64) -> Result<(), RevokeOthersError> {
        block_on(revoke_other_sessions(
            self.model,
            self,
            &self.current,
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
    fn revoke_principal_sessions_with_notice(
        &self,
        revocation: Recorded<PrincipalSessionsRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, records) = revocation.into_parts();
        self.calls.lock().unwrap().push(Call {
            principal_matches: r.principal() == self.current.principal(),
            keeps_current: r
                .keep_session()
                .is_some_and(|k| k.expose() == self.current.session().expose()),
            at_ms: r.at_ms(),
            kinds: records.iter().map(|r| r.kind()).collect(),
        });
        ready(
            self.model
                .end_other_sessions(r.principal(), r.keep_session(), r.at_ms()),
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
    others_succeeded: u64,
    others_other_refusals: u64,
    others_expected_status: u64,
    current_kept: u64,
    other_principal_kept: u64,
}

fn tally(make: impl Fn() -> Model) -> Tally {
    let mut t = Tally::default();
    for trial in 0..TRIALS {
        let model = make();
        let s = log_in(&model, trial);
        assert!(
            valid_for(&model, &s.current, 1) && others_valid(&model, &s),
            "all sessions live before the revocation"
        );
        let current = session_of(&model, &s.current);
        let got = block_on(revoke_other_sessions(&model, &model, &current, REVOKE_AT));
        assert!(got == Ok(()), "revoked");
        let old: Vec<_> = s
            .others()
            .iter()
            .flat_map(|v| TIMES.map(|at| authenticated_at(&model, v, at)))
            .collect();
        t.others_succeeded += u64::from(old.iter().any(Result::is_ok));
        t.others_other_refusals += u64::from(
            old.iter()
                .any(|r| matches!(r, Err(e) if *e != SessionAuthError::Invalid)),
        );
        t.others_expected_status += u64::from(old.iter().all(|r| {
            r.as_ref().is_err_and(|e| {
                // ページの経路は `SESS-28` の期待、API の経路は `D-2026-12-09-2` の (3)(O-07) の追記による。
                e.unauthenticated_status(SessionRouteKind::Page) == Some(303)
                    && e.unauthenticated_status(SessionRouteKind::Api) == Some(401)
            })
        }));
        t.current_kept += u64::from(valid_for(&model, &s.current, 1));
        t.other_principal_kept += u64::from(valid_for(&model, &s.stranger, 2));
    }
    t
}

// SESS-28: 他のセッションの成功は 0 件で、操作中と他の本人は残る。拒否は 1 種類（THRT-25）。
#[test]
fn other_sessions_never_authenticate_and_the_current_one_stays() {
    let want = Tally {
        others_succeeded: 0,
        others_other_refusals: 0,
        others_expected_status: TRIALS,
        current_kept: TRIALS,
        other_principal_kept: TRIALS,
    };
    assert!(tally(Model::default) == want);
}

// 陰性対照: 失効を無視する保存先を集計が検知する。
#[test]
fn a_store_that_ignores_the_revocation_is_detected() {
    let got = tally(Model::ignoring_revocation);
    assert!(got.others_succeeded == TRIALS && got.others_expected_status == 0);
}

// 陰性対照: 操作中を残さない保存先を集計が検知する。
#[test]
fn a_store_that_ignores_the_kept_session_is_detected() {
    let got = tally(Model::revoking_whole_principal);
    assert!(got.others_succeeded == 0 && got.current_kept == 0);
    assert!(got.other_principal_kept == TRIALS);
}

// 陰性対照: 他の本人に及ぶ保存先を集計が検知する。
#[test]
fn a_store_that_reaches_other_principals_is_detected() {
    let got = tally(Model::reaching_other_principals);
    assert!(got.current_kept == TRIALS && got.other_principal_kept == 0);
}

// SESS-28・AUDB-16: 本人と操作中を指定し、渡した時刻で失効の記録を 1 回だけ呼ぶ。
#[test]
fn calls_the_contract_once_for_the_current_principal_and_session() {
    let model = Model::default();
    let s = log_in(&model, 0);
    let recorder = Recorder::new(&model, session_of(&model, &s.current));
    assert!(recorder.revoke(REVOKE_AT) == Ok(()), "revoked");
    let calls = recorder.calls.lock().unwrap();
    assert!(calls.len() == 1, "exactly once");
    assert!(calls[0].principal_matches, "principal of the current one");
    assert!(calls[0].keeps_current, "keeps the current one");
    assert!(calls[0].at_ms == REVOKE_AT, "time as given");
    assert!(
        calls[0].kinds == [ChangeKind::Revocation],
        "revocation record only"
    );
    assert!(recorder.other_count() == 0, "no other operation");
}

// SESS-28: 失効させる他のセッションが無くても成功し、操作中は残る。
#[test]
fn nothing_left_to_revoke_is_still_ok() {
    let model = Model::default();
    let current = finish(&model, None, 1, 1, 1);
    grant_standard(&model, &current, LOGGED_IN_AT);
    let recorder = Recorder::new(&model, session_of(&model, &current));
    for _ in 0..2 {
        assert!(recorder.revoke(REVOKE_AT) == Ok(()), "no target is ok");
        assert!(valid_for(&model, &current, 1), "current stays");
    }
    assert!(recorder.call_count() == 2, "one call per request");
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

/// 本人の全行と他の本人の行が、いま認証できるか。
fn validity(model: &Model, s: &Sessions) -> Vec<bool> {
    let owned = s.others().into_iter().chain([&s.current]);
    let mut all: Vec<bool> = owned.map(|v| valid_for(model, v, 1)).collect();
    all.push(valid_for(model, &s.stranger, 2));
    all
}

// LIFE-29: 通常のスコープの有効なセッションでなければ、失効の口を呼ばず何も変えない。
// 有効な復旧セッションだけが 403 の種類で、死んだ復旧セッションは「無効」のまま（THRT-25）。
#[test]
fn an_unusable_current_session_revokes_nothing() {
    for kind in REFUSED {
        let model = Model::default();
        let s = log_in(&model, 0);
        let value = match kind {
            Refused::Unassigned => &s.unassigned,
            Refused::Revoked | Refused::Expired => &s.current,
            Refused::Recovery
            | Refused::RecoveryRevoked
            | Refused::RecoveryExpired
            | Refused::RecoveryUsed => &s.recovery,
        };
        let recorder = Recorder::new(&model, session_of(&model, value));
        let mut at_ms = REVOKE_AT;
        match kind {
            Refused::Expired | Refused::RecoveryExpired => at_ms = EXPIRY,
            Refused::Revoked | Refused::RecoveryRevoked => {
                let id = recorder.current.session();
                model.end_session(id).expect("revoked first");
            }
            Refused::RecoveryUsed => {
                finish_recovery(&model, &s.recovery, 1, LOGGED_IN_AT).expect("used");
            }
            Refused::Recovery | Refused::Unassigned => {}
        }
        let want = match kind {
            Refused::Recovery => RevokeOthersError::RecoverySession,
            _ => RevokeOthersError::Invalid,
        };
        let before = validity(&model, &s);
        assert!(recorder.revoke(at_ms) == Err(want), "{kind:?}: refused");
        assert!(recorder.call_count() == 0, "{kind:?}: no revocation");
        assert!(recorder.other_count() == 0, "{kind:?}: no other operation");
        assert!(validity(&model, &s) == before, "{kind:?}: rows unchanged");
    }
}

const STORE_ERRORS: [StoreError; 3] = [
    StoreError::Retryable,
    StoreError::Unknown,
    StoreError::Rejected(Rejection::AlreadyConsumed),
];

// AUDB-28・AUDB-30: 照会の失敗は失敗のまま返し、何も失効させない。
#[test]
fn a_failed_scope_lookup_revokes_nothing() {
    for error in STORE_ERRORS {
        let model = Model::failing_authentication(error);
        let s = log_in(&model, 0);
        let recorder = Recorder::new(&model, session_of(&model, &s.current));
        assert!(
            recorder.revoke(REVOKE_AT) == Err(RevokeOthersError::Store(error)),
            "{error:?}"
        );
        assert!(recorder.call_count() == 0, "{error:?}: no revocation");
        assert!(others_valid(&model, &s), "{error:?}: rows unchanged");
    }
}

// AUDB-28・AUDB-30: 失効の失敗は成功にせず、再試行しない。
#[test]
fn a_failed_revocation_stays_a_failure_without_retry() {
    for error in STORE_ERRORS {
        let model = Model::failing_revocation(error);
        let s = log_in(&model, 0);
        let recorder = Recorder::new(&model, session_of(&model, &s.current));
        assert!(
            recorder.revoke(REVOKE_AT) == Err(RevokeOthersError::Store(error)),
            "{error:?}"
        );
        assert!(recorder.call_count() == 1, "{error:?}: no retry");
        assert!(recorder.other_count() == 0, "{error:?}: no other operation");
        assert!(others_valid(&model, &s), "{error:?}: still valid");
    }
}

// LIFE-29・IRUI-15: 有効な復旧セッションは 403 の種類で、無効と分ける。`None` は成功の意味ではない。
#[test]
fn only_session_refusals_carry_an_outward_kind() {
    let invalid = RevokeOthersError::Invalid.session_rejection();
    assert!(invalid == Some(ReauthGateRejection::SessionInvalid));
    let Some(ReauthGateRejection::RecoverySession(kind)) =
        RevokeOthersError::RecoverySession.session_rejection()
    else {
        panic!("recovery kind");
    };
    assert!(kind.status() == 403);
    for error in STORE_ERRORS {
        assert!(
            RevokeOthersError::Store(error)
                .session_rejection()
                .is_none()
        );
    }
}
