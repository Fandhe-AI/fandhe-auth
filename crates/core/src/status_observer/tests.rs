//! `RVPG-62`・`AVLB-39` の型の確認。契約テストは 9/10。

use std::sync::Arc;
use std::thread;

use super::*;
use crate::ports::fixed::FixedRng;

struct MemoryObserver {
    status: AuthStatus,
}

impl AuthStatusObserver for MemoryObserver {
    fn observe(&self) -> AuthStatus {
        self.status.clone()
    }
}

struct FailingRng(RngError);

impl Rng for FailingRng {
    fn fill(&self, _buf: &mut [u8]) -> Result<(), RngError> {
        Err(self.0)
    }
}

fn id(seed: u64) -> InstanceId {
    InstanceId::generate(&FixedRng::new(seed)).unwrap()
}

fn fresh() -> AuthStatus {
    AuthStatus::before_first_probe(id(1), IssuanceHalt::Running)
}

#[test]
fn rvpg62_observe_takes_no_port() {
    // 引数は `&self` だけ（保存のポート・`Clock`・`Rng` を取らない）。
    fn signature<T: AuthStatusObserver>(_: fn(&T) -> AuthStatus) {}
    signature::<MemoryObserver>(MemoryObserver::observe);
    let o = MemoryObserver { status: fresh() };
    assert_eq!(o.observe(), fresh());
}

#[test]
fn rvpg62_observer_is_dyn_send_sync() {
    fn assert_send_sync<T: Send + Sync + ?Sized>() {}
    assert_send_sync::<dyn AuthStatusObserver>();
    let o: Arc<dyn AuthStatusObserver> = Arc::new(MemoryObserver { status: fresh() });
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let o = Arc::clone(&o);
            thread::spawn(move || o.observe())
        })
        .collect();
    let returned = handles.into_iter().filter_map(|h| h.join().ok()).count();
    assert_eq!(returned, 8);
}

#[test]
fn rvpg62_db_state_has_four_values() {
    let all = [
        DbState::Ok,
        DbState::Error,
        DbState::Timeout,
        DbState::Unknown,
    ];
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            assert_eq!(a == b, i == j);
        }
    }
}

#[test]
fn rvpg62_pending_unknown_differs_from_zero() {
    assert_ne!(PendingNotices::Unknown, PendingNotices::Count(0));
}

#[test]
fn rvpg62_before_first_probe_is_unknown() {
    let s = fresh();
    assert_eq!(s.db_state(), DbState::Unknown);
    assert_eq!(s.pending(), PendingNotices::Unknown);
    assert_eq!(s.revocation(), RevocationState::Unknown);
    assert_eq!(s.age(), SnapshotAge::NoSnapshot);
    assert_eq!(s.halt(), &IssuanceHalt::Running);
}

#[test]
fn rvpg62_snapshot_keeps_every_field() {
    let rev = RevocationState::Known {
        generation: RevocationGeneration::new(3),
        last_applied_version: AppliedVersion::new(9),
    };
    let s = StatusSnapshot::new(DbState::Ok, PendingNotices::Count(2), rev, 1_000);
    assert_eq!(s.db_state(), DbState::Ok);
    assert_eq!(s.pending(), PendingNotices::Count(2));
    assert_eq!(s.revocation(), rev);
    assert_eq!(s.created_at_ms(), 1_000);
}

#[test]
fn avlb39_instance_id_is_32_lower_hex() {
    let text = id(5).to_string();
    assert_eq!(text.len(), 32);
    assert!(text.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));
}

#[test]
fn avlb39_instance_ids_differ_per_draw() {
    let rng = FixedRng::new(5);
    let a = InstanceId::generate(&rng).unwrap();
    let b = InstanceId::generate(&rng).unwrap();
    assert_ne!(a, b);
}

#[test]
fn avlb39_instance_id_propagates_rng_error() {
    for e in [RngError::Unavailable, RngError::Timeout] {
        assert_eq!(InstanceId::generate(&FailingRng(e)), Err(e));
    }
}

#[test]
fn avlb39_halted_operations_sorted_unique() {
    use HaltedOperation::{Introspection, Login, Refresh};
    let ops = HaltedOperations::new(vec![Refresh, Login, Refresh, Introspection]).unwrap();
    assert_eq!(ops.as_slice(), &[Login, Refresh, Introspection]);
    assert_eq!(HaltedOperations::new(vec![]), None);
}

#[test]
fn avlb39_halted_status_carries_reason_and_operations() {
    let ops = HaltedOperations::new(vec![HaltedOperation::Login]).unwrap();
    let halt = IssuanceHalt::Halted {
        started_at_ms: 10,
        reason: HaltReason::LedgerAhead,
        operations: ops,
    };
    let s = AuthStatus::before_first_probe(id(2), halt.clone());
    assert_eq!(s.halt(), &halt);
    assert_eq!(s.instance_id(), id(2));
}

#[test]
fn avlb39_vocabularies_cover_the_listed_values() {
    use HaltedOperation::{
        AuthorizationCodeExchange, DeviceApproval, Introspection, Login, Refresh,
        SessionAuthentication, TokenVerification,
    };
    let ops = HaltedOperations::new(vec![
        TokenVerification,
        SessionAuthentication,
        DeviceApproval,
        AuthorizationCodeExchange,
        Introspection,
        Refresh,
        Login,
    ])
    .unwrap();
    assert_eq!(ops.as_slice().len(), 7);
    let reasons = [
        HaltReason::GenerationMismatch,
        HaltReason::GenerationUnreadable,
        HaltReason::ExternalStoreUnreachable,
        HaltReason::LedgerAhead,
        HaltReason::LedgerIdMismatch,
        HaltReason::LedgerIdUnregistered,
    ];
    assert_eq!(reasons.len(), 6);
    assert_ne!(SnapshotAge::Millis(0), SnapshotAge::NoSnapshot);
}
