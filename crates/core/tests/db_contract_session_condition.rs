//! 操作中のセッションの条件の型の読み取りと `Debug`（`SESS-38`・`SECR-23`・`AAUD-42`）。

use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, OwnSessionRevocation, PrincipalId, SecretString,
    SessionHandle, SessionId,
};

const PRINCIPAL: [u8; 4] = [201, 202, 203, 204];

fn principal() -> PrincipalId {
    PrincipalId::new(PRINCIPAL.to_vec()).expect("non-empty")
}

fn session(value: &str) -> SessionId {
    SessionId::new(value.to_owned()).expect("non-empty")
}

#[test]
fn the_condition_returns_the_pair_and_the_time() {
    let current = AuthenticatedSession::new(session("tst-current"), principal());
    let condition = ActingSessionCondition::new(current, 42);
    assert!(condition.principal() == &principal());
    assert!(condition.session().expose() == "tst-current");
    assert!(condition.at_ms() == 42);
}

#[test]
fn the_debug_form_is_fixed() {
    let current = AuthenticatedSession::new(session("tst-current"), principal());
    let condition = ActingSessionCondition::new(current, 42);
    assert_eq!(format!("{condition:?}"), "ActingSessionCondition(..)");
    assert_eq!(format!("{condition:#?}"), "ActingSessionCondition(..)");
}

#[test]
fn own_session_revocation_reads_are_unchanged() {
    let handle = SessionHandle::new(SecretString::new("tst-handle".to_owned())).expect("handle");
    let target = OwnSessionRevocation::new(principal(), handle, session("tst-current"), 42);
    assert!(target.principal() == &principal());
    assert!(target.handle().secret().expose() == "tst-handle");
    assert!(target.current().expose() == "tst-current");
    assert!(target.at_ms() == 42);
}
