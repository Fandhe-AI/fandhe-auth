//! TASK-758 1/6: 登録状態の契約の形が crate の外から使える（`IDLK-21`・`IDLK-25`・`AUDB-79`。〔モック〕）。
//!
//! 試験の中だけの逐次の参照モデルで、読み取りの分岐を確かめる。`IDLK-21` を満たした根拠にならない（`ACPT-7`）。

use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    CredentialEnrollment, EnrollmentStore, PrincipalId, StoreError,
};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("参照モデルは常に即時に完了する"),
    }
}

#[derive(Default)]
struct Model {
    rows: Mutex<Vec<(PrincipalId, CredentialEnrollment)>>,
}

impl EnrollmentStore for Model {
    fn credential_enrollment(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Option<CredentialEnrollment>, StoreError>> + Send {
        let found = self
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|(p, _)| p == principal)
            .map(|(_, e)| *e);
        std::future::ready(Ok(found))
    }
}

struct Failing;
impl EnrollmentStore for Failing {
    fn credential_enrollment(
        &self,
        _: &PrincipalId,
    ) -> impl Future<Output = Result<Option<CredentialEnrollment>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

fn pid(b: u8) -> PrincipalId {
    PrincipalId::new(vec![b]).unwrap()
}

/// 呼び出し側の補助: 未登録と確かに読めるときだけ true（`None`・`Err` は false。fail-closed）。
fn is_known_not_enrolled<S: EnrollmentStore>(s: &S, p: &PrincipalId) -> bool {
    matches!(
        block_on(s.credential_enrollment(p)),
        Ok(Some(CredentialEnrollment::NotEnrolled))
    )
}

#[test]
fn model_is_send_sync() {
    fn assert_ss<T: Send + Sync>() {}
    assert_ss::<Model>();
}

#[test]
fn read_follows_the_stored_state() {
    let m = Model::default();
    assert_eq!(block_on(m.credential_enrollment(&pid(1))), Ok(None));
    m.rows
        .lock()
        .unwrap()
        .push((pid(1), CredentialEnrollment::NotEnrolled));
    m.rows
        .lock()
        .unwrap()
        .push((pid(2), CredentialEnrollment::Enrolled));
    for _ in 0..2 {
        assert_eq!(
            block_on(m.credential_enrollment(&pid(1))),
            Ok(Some(CredentialEnrollment::NotEnrolled))
        );
        assert_eq!(
            block_on(m.credential_enrollment(&pid(2))),
            Ok(Some(CredentialEnrollment::Enrolled))
        );
    }
    assert_eq!(block_on(m.credential_enrollment(&pid(3))), Ok(None));
}

#[test]
fn unknown_and_error_are_not_read_as_not_enrolled() {
    let m = Model::default();
    assert!(!is_known_not_enrolled(&m, &pid(1)));
    assert_eq!(
        block_on(Failing.credential_enrollment(&pid(1))),
        Err(StoreError::Unknown)
    );
    assert!(!is_known_not_enrolled(&Failing, &pid(1)));
    m.rows
        .lock()
        .unwrap()
        .push((pid(1), CredentialEnrollment::NotEnrolled));
    assert!(is_known_not_enrolled(&m, &pid(1)));
}

#[test]
fn state_set_is_closed_and_matchable() {
    for e in [
        CredentialEnrollment::NotEnrolled,
        CredentialEnrollment::Enrolled,
    ] {
        let v = match e {
            CredentialEnrollment::NotEnrolled => false,
            CredentialEnrollment::Enrolled => true,
        };
        assert_eq!(v, e.is_enrolled());
    }
}
