//! TASK-599 1/8: outbox の貸出と完了の操作が crate の外から実装・呼び出せる（AUDB-22）。
//!
//! 〔モック〕。契約の形が使えることの確認だけで、AUDB-22・AUDB-23 の充足の根拠にならない。
//! 同時・SIGKILL・変異は #787〜#789（SIGKILL は adapter-pg の `outbox_lease_sigkill_pg.rs`）。

use std::future::Future;
use std::num::NonZeroU32;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    LeasedOutboxNotice, OutboxEntryId, OutboxJti, OutboxSenderId, RevocationStore, StoreError,
    outbox_lease_expires_at_ms,
};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future must complete immediately"),
    }
}

struct Slot {
    id: OutboxEntryId,
    jti: OutboxJti,
    lease_expires_at_ms: Option<i64>,
    done: bool,
}

struct Mock(Mutex<Vec<Slot>>);

impl RevocationStore for Mock {
    fn revoke_principal_sessions_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::PrincipalSessionsRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn lease_outbox_notice(
        &self,
        _sender: &OutboxSenderId,
        now_ms: i64,
        lease_ms: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        let mut slots = self.0.lock().unwrap();
        let r = (|| {
            let exp = outbox_lease_expires_at_ms(now_ms, lease_ms)?;
            let s = slots
                .iter_mut()
                .find(|s| !s.done && s.lease_expires_at_ms.is_none_or(|e| e <= now_ms))?;
            s.lease_expires_at_ms = Some(exp);
            Some(LeasedOutboxNotice::new(s.id.clone(), s.jti.clone(), exp))
        })();
        std::future::ready(Ok(r))
    }

    fn complete_outbox_notice(
        &self,
        entry_id: &OutboxEntryId,
        _now_ms: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        let mut slots = self.0.lock().unwrap();
        let r = slots
            .iter_mut()
            .find(|s| &s.id == entry_id && !s.done)
            .map(|s| s.done = true)
            .is_some();
        std::future::ready(Ok(r))
    }
    fn revoke_session_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::SessionRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn revoke_principal_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::PrincipalRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn revoke_credential_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::CredentialRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn revoke_agent_registration_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::AgentRegistrationRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
}

fn eid(b: u8) -> OutboxEntryId {
    OutboxEntryId::new(vec![b]).unwrap()
}
fn sender(b: u8) -> OutboxSenderId {
    OutboxSenderId::new(vec![b]).unwrap()
}
fn mock() -> Mock {
    Mock(Mutex::new(vec![Slot {
        id: eid(1),
        jti: OutboxJti::new(vec![9, 9]).unwrap(),
        lease_expires_at_ms: None,
        done: false,
    }]))
}
fn ms(n: u32) -> NonZeroU32 {
    NonZeroU32::new(n).unwrap()
}

#[test]
fn audb_22_lease_returns_entry_jti_and_expiry() {
    let m = mock();
    let got = block_on(m.lease_outbox_notice(&sender(1), 1_000, ms(500)))
        .unwrap()
        .unwrap();
    assert_eq!(got.entry_id(), &eid(1));
    assert_eq!(got.jti().as_bytes(), &[9, 9]);
    assert_eq!(got.lease_expires_at_ms(), 1_500);
}

#[test]
fn audb_22_live_lease_is_not_given_to_another_sender() {
    let m = mock();
    block_on(m.lease_outbox_notice(&sender(1), 1_000, ms(500)))
        .unwrap()
        .unwrap();
    assert!(
        block_on(m.lease_outbox_notice(&sender(2), 1_100, ms(500)))
            .unwrap()
            .is_none()
    );
}

#[test]
fn audb_22_expired_lease_is_retaken_at_the_boundary() {
    let m = mock();
    block_on(m.lease_outbox_notice(&sender(1), 1_000, ms(500)))
        .unwrap()
        .unwrap();
    assert!(
        block_on(m.lease_outbox_notice(&sender(2), 1_499, ms(500)))
            .unwrap()
            .is_none()
    );
    let again = block_on(m.lease_outbox_notice(&sender(2), 1_500, ms(500)))
        .unwrap()
        .unwrap();
    assert_eq!(again.entry_id(), &eid(1));
    assert_eq!(again.lease_expires_at_ms(), 2_000);
}

#[test]
fn audb_22_complete_is_idempotent_and_unknown_id_is_false() {
    let m = mock();
    block_on(m.lease_outbox_notice(&sender(1), 1_000, ms(500)))
        .unwrap()
        .unwrap();
    assert!(block_on(m.complete_outbox_notice(&eid(1), 1_100)).unwrap());
    assert!(!block_on(m.complete_outbox_notice(&eid(1), 1_200)).unwrap());
    assert!(!block_on(m.complete_outbox_notice(&eid(7), 1_200)).unwrap());
}

#[test]
fn audb_22_completed_entry_is_never_leased_again() {
    let m = mock();
    block_on(m.lease_outbox_notice(&sender(1), 1_000, ms(500)))
        .unwrap()
        .unwrap();
    block_on(m.complete_outbox_notice(&eid(1), 1_100)).unwrap();
    for now in [1_100, 1_500, 1_000_000] {
        assert!(
            block_on(m.lease_outbox_notice(&sender(2), now, ms(500)))
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn empty_ids_are_rejected_and_debug_hides_bytes() {
    assert!(OutboxEntryId::new(vec![]).is_none());
    assert!(OutboxJti::new(vec![]).is_none());
    assert!(OutboxSenderId::new(vec![]).is_none());
    let j = OutboxJti::new(vec![0xAB, 0xCD]).unwrap();
    assert_eq!(format!("{j:?}"), "OutboxJti(..)");
}

#[test]
fn audb_16_lease_expiry_overflow_is_none() {
    assert_eq!(outbox_lease_expires_at_ms(1, ms(2)), Some(3));
    assert_eq!(outbox_lease_expires_at_ms(i64::MAX - 1, ms(2)), None);
}
