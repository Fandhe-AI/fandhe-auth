//! TASK-621 2/6: 復旧の開始と完了の型・trait の形が crate の外から使える（AUDB-54）。
//!
//! 〔モック〕。契約の形の確認だけで、AUDB-54 の充足の根拠にならない。参照実装は adapter-pg、PG 試験は `recovery_flow_pg`。

use fandhe_auth_core::db_contract::{
    ChangeKind, CredentialId, NewCredential, NewRecoveryCode, PresentedRecoveryCode, PrincipalId,
    Recorded, RecoveryCodeId, RecoveryCompletion, RecoveryFlowStore, RecoveryStart, SessionId,
    StoreError,
};
use fandhe_auth_secret::SecretString;

fn principal() -> PrincipalId {
    PrincipalId::new(vec![1; 16]).expect("principal")
}

fn code(tag: u8) -> NewRecoveryCode {
    NewRecoveryCode::new(
        RecoveryCodeId::new(vec![tag]).expect("id"),
        SecretString::new(format!("s{tag}")),
    )
    .expect("code")
}

fn presented() -> PresentedRecoveryCode {
    PresentedRecoveryCode::new(
        principal(),
        RecoveryCodeId::new(vec![9]).expect("id"),
        SecretString::new("x"),
    )
    .expect("presented")
}

fn credential() -> NewCredential {
    NewCredential::new(principal(), CredentialId::new(vec![7; 8]).expect("cid"))
}

fn session() -> SessionId {
    SessionId::new("sess").expect("session")
}

#[test]
fn start_requires_expiry_after_now() {
    assert!(RecoveryStart::new(presented(), session(), 100, 100).is_none());
    assert!(RecoveryStart::new(presented(), session(), 99, 100).is_none());
    let s = RecoveryStart::new(presented(), session(), 101, 100).expect("valid");
    assert_eq!((s.expires_at_ms(), s.at_ms()), (101, 100));
}

#[test]
fn completion_requires_distinct_nonempty_codes() {
    assert!(RecoveryCompletion::new(session(), credential(), vec![], 1).is_none());
    assert!(RecoveryCompletion::new(session(), credential(), vec![code(1), code(1)], 1).is_none());
    let c =
        RecoveryCompletion::new(session(), credential(), vec![code(1), code(2)], 5).expect("valid");
    assert_eq!(c.codes().len(), 2);
    assert_eq!(c.at_ms(), 5);
    assert_eq!(c.credential().principal().as_bytes(), &[1; 16]);
}

#[test]
fn debug_prints_fixed_strings_only() {
    let s = RecoveryStart::new(presented(), session(), 101, 100).expect("valid");
    assert_eq!(format!("{s:?}"), "RecoveryStart(<redacted>)");
    let c = RecoveryCompletion::new(session(), credential(), vec![code(1)], 1).expect("valid");
    assert_eq!(format!("{c:?}"), "RecoveryCompletion(<redacted>)");
}

struct Unit;
impl RecoveryFlowStore for Unit {
    fn start_recovery(
        &self,
        start: Recorded<RecoveryStart>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let (s, recs) = start.into_parts();
        let ok = s.at_ms() == 100 && recs.len() == 2;
        std::future::ready(if ok { Ok(()) } else { Err(StoreError::Unknown) })
    }
    fn complete_recovery(
        &self,
        _completion: Recorded<RecoveryCompletion>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

#[test]
fn trait_is_implementable_and_callable_from_outside() {
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};
    let start = RecoveryStart::new(presented(), session(), 101, 100).expect("valid");
    let rec = Recorded::new(start, ChangeKind::Revocation).with_kind(ChangeKind::Issuance);
    let mut f = pin!(Unit.start_recovery(rec));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(f.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
}
