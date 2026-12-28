//! 操作の定義の試験（`SESS-19`）。表の全行と、本番の照会の入口の結果、操作でないものが時刻を進めないことを見る。
//! 保存先は模擬〔モック〕で、充足や確定の根拠にしない（`ACPT-7`）。値は実行時に作る。

use fandhe_auth_secret::SecretString;

use super::completion_tests::{
    Call, Model, Request, RingSha, block_on, foreign_value, lifetime_of_ms, person, presented, run,
};
use super::operation::{SessionOperation, SessionUse};
use super::{
    ReauthTrigger, SessionAuthError, authenticate_presented_session, reauthenticate_session,
    record_passkey_reauthentication,
};
use crate::auth_config::AuthConfig;
use crate::db_contract::{
    AuthenticatedSession, ChangeKind, Recorded, RefreshRotationOutcome, Rejection, SessionId,
    SessionScopeAssignment, SessionStore, SidLineageKind, StoreError,
};
use crate::ports::fixed::FixedRng;

const AT: i64 = 1_700_000_000_000;
const LATER: i64 = AT + 1_000;
const DAY_MS: u64 = 24 * 60 * 60 * 1_000;

fn idle_ms() -> i64 {
    i64::try_from(AuthConfig::new().session_idle_timeout().as_millis()).expect("fits")
}

/// 本番の完了の入口で、時刻 `AT` の行を 1 つ作る。
fn login(model: &Model, lifetime_ms: u64) -> SecretString {
    let request = Request {
        rng: &FixedRng::new(1),
        lineage: 1,
        principal: 1,
        at_ms: AT,
        lifetime: lifetime_of_ms(lifetime_ms),
    };
    run(model, None, request).expect("completed")
}

fn authenticate(
    model: &Model,
    value: Option<&SecretString>,
    now_ms: i64,
) -> Result<AuthenticatedSession, SessionAuthError> {
    let value = value.map(presented);
    block_on(authenticate_presented_session(
        model,
        value.as_ref(),
        now_ms,
    ))
}

#[test]
fn sess_19_the_definition_table() {
    use SidLineageKind::{AgentRegistration, Session};
    let session_id = SessionId::new(format!("session-{AT}")).expect("non-empty");
    let cookie: [(Result<AuthenticatedSession, SessionAuthError>, _); 4] = [
        (
            Ok(AuthenticatedSession::new(session_id, person(1))),
            Some(SessionOperation::CookieRequest),
        ),
        (Err(SessionAuthError::Missing), None),
        (Err(SessionAuthError::Invalid), None),
        (Err(SessionAuthError::Store(StoreError::Unknown)), None),
    ];
    for (row, (result, expected)) in cookie.iter().enumerate() {
        let got = SessionUse::CookieRequest(result).operation();
        assert_eq!(got, *expected, "cookie row {row}");
    }

    let refresh = [
        (
            Session,
            Ok(RefreshRotationOutcome::Rotated),
            Some(SessionOperation::RefreshUse),
        ),
        (Session, Ok(RefreshRotationOutcome::ReuseDetected), None),
        (Session, Err(StoreError::Rejected(Rejection::Expired)), None),
        (Session, Err(StoreError::Unknown), None),
        (Session, Err(StoreError::Retryable), None),
        (AgentRegistration, Ok(RefreshRotationOutcome::Rotated), None),
        (
            AgentRegistration,
            Ok(RefreshRotationOutcome::ReuseDetected),
            None,
        ),
        (
            AgentRegistration,
            Err(StoreError::Rejected(Rejection::Expired)),
            None,
        ),
        (AgentRegistration, Err(StoreError::Unknown), None),
    ];
    for (row, (owner, result, expected)) in refresh.iter().enumerate() {
        let got = SessionUse::Refresh {
            owner: *owner,
            result,
        }
        .operation();
        assert_eq!(got, *expected, "refresh row {row}");
    }

    assert_eq!(SessionUse::Other.operation(), None);
}

#[test]
fn sess_19_only_an_accepted_cookie_request_counts() {
    let count = |result| SessionUse::CookieRequest(&result).operation();
    let model = Model::default();
    let value = login(&model, DAY_MS);
    assert_eq!(
        count(authenticate(&model, Some(&value), LATER)),
        Some(SessionOperation::CookieRequest)
    );
    assert_eq!(count(authenticate(&model, None, LATER)), None);
    assert_eq!(
        count(authenticate(&model, Some(&foreign_value(9)), LATER)),
        None
    );

    let revoked = foreign_value(10);
    model.add(&revoked, 1, AT + 60_000, true);
    assert_eq!(count(authenticate(&model, Some(&revoked), LATER)), None);

    let short = Model::default();
    let value = login(&short, 60_000);
    assert!(authenticate(&short, Some(&value), AT + 59_999).is_ok());
    assert_eq!(count(authenticate(&short, Some(&value), AT + 60_000)), None);

    let idle = Model::default();
    let value = login(&idle, DAY_MS);
    assert!(authenticate(&idle, Some(&value), AT + idle_ms() - 1).is_ok());
    assert_eq!(
        count(authenticate(&idle, Some(&value), AT + idle_ms())),
        None
    );
}

// SESS-19: 拒否された要求は、繰り返しても操作にならず時刻を動かさない。模擬の更新は行を変えないので、呼び出し列も見る。
#[test]
fn sess_19_a_rejected_request_does_not_revive_the_session() {
    let model = Model::default();
    let value = login(&model, DAY_MS);
    let before = model.last_active_of(&value);
    model.take_calls();
    for now_ms in [AT + idle_ms(), AT + idle_ms() + 1_000] {
        let result = authenticate(&model, Some(&value), now_ms);
        assert!(result.as_ref().err() == Some(&SessionAuthError::Invalid));
        assert_eq!(SessionUse::CookieRequest(&result).operation(), None);
        assert_eq!(model.last_active_of(&value), before);
        assert!(model.take_calls() == [Call::Authenticate], "no touch");
    }
}

/// 値を持つ行の最後の操作の時刻が、`call` の前後で同じなら `true`。`call` は成功を確かめ、後の値を返す。
fn keeps_last_active(
    model: &Model,
    value: &SecretString,
    call: impl FnOnce() -> Option<SecretString>,
) -> bool {
    let before = model.last_active_of(value);
    assert!(before < LATER);
    let renewed = call();
    model.last_active_of(renewed.as_ref().unwrap_or(value)) == before
}

fn record_reauthentication(model: &Model, session: &AuthenticatedSession) {
    block_on(record_passkey_reauthentication(model, session, LATER)).expect("recorded");
}

fn renew(model: &Model, value: &SecretString) -> SecretString {
    let renewed = block_on(reauthenticate_session(
        model,
        &FixedRng::new(2),
        &RingSha,
        ReauthTrigger::MaxAgeZero,
        &presented(value),
        LATER,
    ));
    renewed.expect("renewed")
}

/// 再認証の 2 つの入口の前提（通常のスコープの保存）を済ませ、呼び出し列を空にする。
fn prepare_reauthentication(model: &Model) -> (SecretString, AuthenticatedSession) {
    let value = login(model, DAY_MS);
    let session = authenticate(model, Some(&value), AT).expect("live");
    let assignment = SessionScopeAssignment::standard(session.session().clone(), AT);
    block_on(model.assign_session_scope(Recorded::new(assignment, ChangeKind::Issuance)))
        .expect("assigned");
    model.take_calls();
    (value, session)
}

// SESS-19: 再認証の 2 つの入口は、時刻を進めず、更新の呼び出しもしない。
#[test]
fn sess_19_reauthentication_entries_do_not_move_the_time() {
    let model = Model::default();
    let (value, session) = prepare_reauthentication(&model);

    assert!(keeps_last_active(&model, &value, || {
        record_reauthentication(&model, &session);
        None
    }));
    assert!(model.take_calls().is_empty(), "no touch");
    assert!(keeps_last_active(&model, &value, || Some(renew(
        &model, &value
    ))));
    assert!(
        model.take_calls() == [Call::Renew([ChangeKind::Reauthentication])],
        "no touch"
    );
}

// 陰性対照: 時刻を進める保存先と、更新の呼び出しは検出できる〔モック〕。
#[test]
fn a_store_that_moves_the_time_on_reauthentication_is_detected() {
    let model = Model::touching_on_reauthentication();
    let (value, session) = prepare_reauthentication(&model);
    assert!(!keeps_last_active(&model, &value, || {
        record_reauthentication(&model, &session);
        None
    }));

    let model = Model::touching_on_reauthentication();
    let (value, session) = prepare_reauthentication(&model);
    assert!(!keeps_last_active(&model, &value, || Some(renew(
        &model, &value
    ))));
    model.take_calls();
    assert!(block_on(model.touch_session(session.session(), LATER, touch_interval())).is_err());
    assert!(model.take_calls() == [Call::Touch], "touch is recorded");
}

fn touch_interval() -> crate::db_contract::SessionTouchInterval {
    let config = crate::auth_config::AuthConfig::new();
    crate::db_contract::SessionTouchInterval::from_config(&config).expect("default interval")
}
