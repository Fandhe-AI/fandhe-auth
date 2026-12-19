//! `require_not_enrolled` の試験（`IDLK-21`・`IDLK-25`・`THRT-25`・`AUDB-28`）。
//! store は〔モック〕で、`IDLK-21`・`IDLK-25` を満たした根拠にしない（`ACPT-7`）。

use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use super::{
    FirstEnrollmentError, FirstEnrollmentRejectReason, NotEnrolledPrincipal, require_not_enrolled,
};
use crate::db_contract::{
    CredentialEnrollment, EnrollmentStore, PrincipalId, Rejection, StoreError,
};
use crate::uniform_failure::UniformFailure;

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// 登録状態と passkey の件数を別々に持つ store。件数は判定に使われないことの確認用。
struct Mock {
    state: Result<Option<CredentialEnrollment>, StoreError>,
    passkey_count: usize,
    reads: AtomicUsize,
}

impl Mock {
    fn new(state: Result<Option<CredentialEnrollment>, StoreError>, passkey_count: usize) -> Self {
        Self {
            state,
            passkey_count,
            reads: AtomicUsize::new(0),
        }
    }
}

impl EnrollmentStore for Mock {
    fn credential_enrollment(
        &self,
        _: &PrincipalId,
    ) -> impl Future<Output = Result<Option<CredentialEnrollment>, StoreError>> + Send {
        self.reads.fetch_add(1, Ordering::SeqCst);
        std::future::ready(self.state)
    }
}

fn pid(b: u8) -> PrincipalId {
    PrincipalId::new(vec![b]).expect("non-empty")
}

const ALL_REASONS: [FirstEnrollmentRejectReason; 2] = [
    FirstEnrollmentRejectReason::AlreadyEnrolled,
    FirstEnrollmentRejectReason::PrincipalUnknown,
];

// IDLK-21・IDLK-25: 登録済みは passkey 0 件でも拒否。繰り返しても変わらない。
#[test]
fn enrolled_is_rejected_even_with_zero_passkeys() {
    for count in [0, 1, 5] {
        let s = Mock::new(Ok(Some(CredentialEnrollment::Enrolled)), count);
        for _ in 0..3 {
            let r = block_on(require_not_enrolled(&s, &pid(1)));
            assert_eq!(
                r.err(),
                Some(FirstEnrollmentError::Rejected(
                    FirstEnrollmentRejectReason::AlreadyEnrolled
                ))
            );
        }
    }
}

// IDLK-25: 未登録は件数が何件でも通る（件数から導かない）。
#[test]
fn not_enrolled_passes_regardless_of_passkey_count() {
    for count in [0, 1, 5] {
        let s = Mock::new(Ok(Some(CredentialEnrollment::NotEnrolled)), count);
        assert_eq!(s.passkey_count, count);
        assert!(block_on(require_not_enrolled(&s, &pid(1))).is_ok());
    }
}

// IDLK-21: 本人が未知（None）は通さない。
#[test]
fn unknown_principal_is_rejected() {
    let s = Mock::new(Ok(None), 0);
    let r = block_on(require_not_enrolled(&s, &pid(1)));
    assert_eq!(
        r.err(),
        Some(FirstEnrollmentError::Rejected(
            FirstEnrollmentRejectReason::PrincipalUnknown
        ))
    );
}

// AUDB-28: 読めなかった場合は拒否に畳まず、未登録とも読まない。
#[test]
fn store_errors_pass_through_and_never_admit() {
    for e in [
        StoreError::Retryable,
        StoreError::Unknown,
        StoreError::Rejected(Rejection::AlreadyRegistered),
    ] {
        let s = Mock::new(Err(e), 0);
        let r = block_on(require_not_enrolled(&s, &pid(1)));
        assert_eq!(r.err(), Some(FirstEnrollmentError::Store(e)));
    }
}

// 印が渡した本人と一致し、読み取りは 1 回だけ。
#[test]
fn token_carries_the_principal_and_reads_once() {
    let s = Mock::new(Ok(Some(CredentialEnrollment::NotEnrolled)), 0);
    let p = pid(7);
    let t: NotEnrolledPrincipal = block_on(require_not_enrolled(&s, &p)).expect("admitted");
    assert_eq!(t.principal(), &p);
    assert_eq!(s.reads.load(Ordering::SeqCst), 1);
}

// THRT-25・PLG-32: どの理由も一様な失敗の 1 種類に畳まれる。
#[test]
fn every_reason_folds_to_the_uniform_failure() {
    for r in ALL_REASONS {
        // 網羅の match で、列挙子の足し忘れを検出する。
        match r {
            FirstEnrollmentRejectReason::AlreadyEnrolled
            | FirstEnrollmentRejectReason::PrincipalUnknown => {}
        }
        assert_eq!(r.fold(), UniformFailure::new());
        assert_eq!(r.fold().message_key(), UniformFailure::new().message_key());
    }
}

// SECR-23・THRT-25: Debug は固定で、理由も本人の値も出さない。
#[test]
fn debug_output_is_fixed_and_hides_values() {
    let a = format!("{:?}", FirstEnrollmentRejectReason::AlreadyEnrolled);
    let b = format!("{:?}", FirstEnrollmentRejectReason::PrincipalUnknown);
    assert_eq!(a, b);
    assert_eq!(
        format!("{:#?}", FirstEnrollmentRejectReason::AlreadyEnrolled),
        a
    );
    let s = Mock::new(Ok(Some(CredentialEnrollment::NotEnrolled)), 0);
    let t = block_on(require_not_enrolled(&s, &pid(0x41))).expect("admitted");
    let d = format!("{t:?}");
    assert_eq!(d, "NotEnrolledPrincipal(..)");
}
