//! ログアウトの後に旧い値で認証できず、他のセッションは残ることの試験（`SESS-5`・`SESS-27`）。
//! 本番の入口だけを通す。保存先は〔モック〕で、合格を充足や確定の根拠にしない（`ACPT-7`）。
//! 値は実行時に作り、失敗の表示には件数と分類名だけを出す（`SECR-23`）。

use std::future::{Future, ready};
use std::num::NonZeroU32;

use fandhe_auth_secret::SecretString;

use super::{ClearSessionCookie, revoke_current_session};
use crate::db_contract::{
    AgentRegistrationRevocation, CredentialRevocation, LeasedOutboxNotice, OutboxEntryId,
    OutboxSenderId, PrincipalRevocation, PrincipalSessionsRevocation, Recorded, Rejection,
    RevocationStore, SessionRevocation, StoreError,
};
use crate::session_value::completion_tests::{
    Model, authenticated_at, begin_recovery, block_on, foreign_value, person, presented,
};
use crate::session_value::rejection_tests::{TRIALS, finish};
use crate::session_value::{SessionAuthError, SessionRouteKind, authenticate_presented_session};

/// ログアウトの時刻と、期限前の後の時刻。
const LOGOUT_AT: i64 = 200;
const AFTER: i64 = 9_999;
const TIMES: [i64; 2] = [LOGOUT_AT, AFTER];
const RECOVERY_SEED: u64 = 70_000;

#[cfg(test)]
impl RevocationStore for Model {
    fn revoke_session_with_notice(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (revocation, _) = revocation.into_parts();
        ready(self.end_session(revocation.id()))
    }

    fn lease_outbox_notice(
        &self,
        _: &OutboxSenderId,
        _: i64,
        _: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn complete_outbox_notice(
        &self,
        _: &OutboxEntryId,
        _: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_principal_with_notice(
        &self,
        _: Recorded<PrincipalRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_principal_sessions_with_notice(
        &self,
        revocation: Recorded<PrincipalSessionsRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, _) = revocation.into_parts();
        ready(self.end_other_sessions(r.principal(), r.keep_session(), r.at_ms()))
    }

    fn revoke_credential_with_notice(
        &self,
        _: Recorded<CredentialRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_agent_registration_with_notice(
        &self,
        _: Recorded<AgentRegistrationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}

/// 本人 1 の 2 件（`current`・`other`）と本人 2 の 1 件。
struct Sessions {
    current: SecretString,
    other: SecretString,
    stranger: SecretString,
}

fn log_in(model: &Model, trial: u64) -> Sessions {
    let n = trial * 3;
    Sessions {
        current: finish(model, None, n + 1, 1, 1),
        other: finish(model, None, n + 2, 2, 1),
        stranger: finish(model, None, n + 3, 3, 2),
    }
}

fn valid_for(model: &Model, value: &SecretString, principal: u8) -> bool {
    TIMES
        .iter()
        .all(|at| authenticated_at(model, value, *at) == Ok(person(principal)))
}

/// 要求の値を照会し、得たセッションを本番の入口でログアウトする。
fn log_out(model: &Model, value: &SecretString) -> Result<ClearSessionCookie, StoreError> {
    let value = presented(value);
    let session = block_on(authenticate_presented_session(
        model,
        Some(&value),
        LOGOUT_AT,
    ))
    .expect("live before the logout");
    block_on(revoke_current_session(model, &session, LOGOUT_AT))
}

/// 件数は試行の単位。
#[derive(Default, PartialEq, Eq, Debug)]
struct Tally {
    old_succeeded: u64,
    old_other_refusals: u64,
    old_expected_status: u64,
    same_principal_kept: u64,
    other_principal_kept: u64,
}

fn tally(make: impl Fn() -> Model) -> Tally {
    let mut t = Tally::default();
    for trial in 0..TRIALS {
        let model = make();
        let s = log_in(&model, trial);
        assert!(
            valid_for(&model, &s.current, 1)
                && valid_for(&model, &s.other, 1)
                && valid_for(&model, &s.stranger, 2),
            "all sessions live before the logout"
        );
        assert!(
            log_out(&model, &s.current) == Ok(ClearSessionCookie(())),
            "logged out"
        );
        let old = TIMES.map(|at| authenticated_at(&model, &s.current, at));
        t.old_succeeded += u64::from(old.iter().any(Result::is_ok));
        t.old_other_refusals += u64::from(
            old.iter()
                .any(|r| matches!(r, Err(e) if *e != SessionAuthError::Invalid)),
        );
        t.old_expected_status += u64::from(old.iter().all(|r| {
            r.as_ref().is_err_and(|e| {
                e.unauthenticated_status(SessionRouteKind::Api) == Some(401)
                    && e.unauthenticated_status(SessionRouteKind::Page) == Some(303)
            })
        }));
        t.same_principal_kept += u64::from(valid_for(&model, &s.other, 1));
        t.other_principal_kept += u64::from(valid_for(&model, &s.stranger, 2));
    }
    t
}

// SESS-5・SESS-27: 旧い値の成功は 0 件で、他のセッションは有効のまま。拒否は 1 種類（THRT-25）。
#[test]
fn the_old_value_never_authenticates_and_other_sessions_stay() {
    let want = Tally {
        old_succeeded: 0,
        old_other_refusals: 0,
        old_expected_status: TRIALS,
        same_principal_kept: TRIALS,
        other_principal_kept: TRIALS,
    };
    assert!(tally(Model::default) == want);
}

#[test]
fn repeating_the_old_value_revives_nothing() {
    let model = Model::default();
    let s = log_in(&model, 0);
    assert!(log_out(&model, &s.current).is_ok(), "logged out");
    for _ in 0..TRIALS {
        assert!(
            authenticated_at(&model, &s.current, AFTER) == Err(SessionAuthError::Invalid),
            "not revived"
        );
    }
    assert!(valid_for(&model, &s.other, 1), "same principal");
    assert!(valid_for(&model, &s.stranger, 2), "other principal");
}

// 陰性対照: 失効を無視する保存先を集計が検知する。
#[test]
fn a_store_that_ignores_the_revocation_is_detected() {
    let got = tally(Model::ignoring_revocation);
    assert!(got.old_succeeded == TRIALS && got.old_expected_status == 0);
}

// 陰性対照: 同じ本人の全セッションを失効させる保存先を集計が検知する。
#[test]
fn a_store_that_ends_every_session_of_the_principal_is_detected() {
    let got = tally(Model::revoking_whole_principal);
    assert!(got.old_succeeded == 0 && got.same_principal_kept == 0);
    assert!(got.other_principal_kept == TRIALS);
}

// LIFE-29・SESS-27: 有効な復旧セッションはログアウトでき、その値は認証できず、同じ本人の別のセッションは残る。
#[test]
fn a_recovery_session_can_still_log_out() {
    let model = Model::default();
    let s = log_in(&model, 0);
    let recovery = foreign_value(RECOVERY_SEED);
    begin_recovery(&model, &recovery, 1, LOGOUT_AT);
    assert!(valid_for(&model, &recovery, 1), "live before the logout");
    assert!(
        log_out(&model, &recovery) == Ok(ClearSessionCookie(())),
        "logged out"
    );
    assert!(authenticated_at(&model, &recovery, AFTER) == Err(SessionAuthError::Invalid));
    assert!(valid_for(&model, &s.current, 1), "same principal");
    assert!(valid_for(&model, &s.other, 1), "same principal");
}

// 失効の失敗はログアウト済みと扱わない（消去の指示が出ず、値は有効のまま）。
#[test]
fn a_failed_revocation_is_not_a_logout() {
    for error in [
        StoreError::Retryable,
        StoreError::Unknown,
        StoreError::Rejected(Rejection::AlreadyConsumed),
    ] {
        let model = Model::failing_revocation(error);
        let s = log_in(&model, 0);
        assert!(log_out(&model, &s.current) == Err(error), "{error:?}");
        assert!(valid_for(&model, &s.current, 1), "{error:?}: still valid");
    }
}
