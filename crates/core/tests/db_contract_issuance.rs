//! TASK-604 1/6: 冪等な発行の契約の形が crate の外から実装・呼び出せる（AUDB-28）。
//!
//! 〔モック〕。形の確認だけで、AUDB-28 の充足の根拠にならない。切断の試験は #825、変異は #826。

use std::collections::HashSet;
use std::future::Future;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    IssuanceOutcome, IssuanceRequestId, IssuanceStore, IssuedClientId, NewIssuance,
    PrincipalClientIssuance, PrincipalId, StoreError,
};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// 切断の模擬: 書いてから、または書く前に `Unknown` を返す。
#[derive(Clone, Copy, PartialEq)]
enum Drop {
    None,
    AfterWrite,
    BeforeWrite,
}

struct Mock {
    rows: Mutex<HashSet<Vec<u8>>>,
    pairs: Mutex<HashSet<(Vec<u8>, Vec<u8>)>>,
    drop_next: Mutex<Drop>,
}

impl Mock {
    fn new(d: Drop) -> Self {
        Self {
            rows: Mutex::new(HashSet::new()),
            pairs: Mutex::new(HashSet::new()),
            drop_next: Mutex::new(d),
        }
    }
    fn count(&self) -> usize {
        self.rows.lock().unwrap().len()
    }
}

impl IssuanceStore for Mock {
    fn issue_with_request_id(
        &self,
        issuance: &NewIssuance,
    ) -> impl Future<Output = Result<IssuanceOutcome, StoreError>> + Send {
        let d = std::mem::replace(&mut *self.drop_next.lock().unwrap(), Drop::None);
        let r = if d == Drop::BeforeWrite {
            Err(StoreError::Unknown)
        } else {
            let fresh = self
                .rows
                .lock()
                .unwrap()
                .insert(issuance.request_id().as_bytes().to_vec());
            if fresh {
                self.pairs.lock().unwrap().insert((
                    issuance.record().principal().as_bytes().to_vec(),
                    issuance.record().client().as_bytes().to_vec(),
                ));
            }
            if d == Drop::AfterWrite {
                Err(StoreError::Unknown)
            } else if fresh {
                Ok(IssuanceOutcome::Issued)
            } else {
                Ok(IssuanceOutcome::AlreadyIssued)
            }
        };
        std::future::ready(r)
    }

    fn issuance_exists(
        &self,
        request_id: &IssuanceRequestId,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        std::future::ready(Ok(self
            .rows
            .lock()
            .unwrap()
            .contains(request_id.as_bytes())))
    }

    fn issued_clients_of_principal(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<IssuedClientId>, StoreError>> + Send {
        let v = self
            .pairs
            .lock()
            .unwrap()
            .iter()
            .filter(|(p, _)| p.as_slice() == principal.as_bytes())
            .filter_map(|(_, c)| IssuedClientId::new(c.clone()))
            .collect();
        std::future::ready(Ok(v))
    }
}

fn rid(b: &[u8]) -> IssuanceRequestId {
    IssuanceRequestId::new(b.to_vec()).unwrap()
}

fn record() -> PrincipalClientIssuance {
    PrincipalClientIssuance::new(
        PrincipalId::new(vec![0x11; 8]).unwrap(),
        IssuedClientId::new(vec![0x22; 8]).unwrap(),
        1_000,
    )
}

fn issuance(b: &[u8]) -> NewIssuance {
    NewIssuance::new(IssuanceRequestId::new(b.to_vec()).unwrap(), record())
}

#[test]
fn request_id_rejects_empty_and_keeps_bytes() {
    assert!(IssuanceRequestId::new(vec![]).is_none());
    let id = IssuanceRequestId::new(vec![1, 2, 3]).unwrap();
    assert_eq!(id.as_bytes(), &[1, 2, 3]);
}

#[test]
fn debug_does_not_show_request_id() {
    let bytes = vec![0xAB, 0xCD, 0x7E, 0x91];
    let n = NewIssuance::new(IssuanceRequestId::new(bytes.clone()).unwrap(), record());
    let out = format!("{:?} {:?}", n, n.request_id());
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    assert!(!out.to_lowercase().contains(&hex));
    assert!(!out.contains("171, 205") && !out.contains("[171"));
}

#[test]
fn same_request_id_is_issued_once() {
    let m = Mock::new(Drop::None);
    let i = issuance(b"req-1");
    assert_eq!(
        block_on(m.issue_with_request_id(&i)),
        Ok(IssuanceOutcome::Issued)
    );
    assert_eq!(
        block_on(m.issue_with_request_id(&i)),
        Ok(IssuanceOutcome::AlreadyIssued)
    );
    assert_eq!(m.count(), 1);
}

#[test]
fn unknown_after_write_is_not_success_and_retry_is_not_double() {
    let m = Mock::new(Drop::AfterWrite);
    let i = issuance(b"req-2");
    assert_eq!(
        block_on(m.issue_with_request_id(&i)),
        Err(StoreError::Unknown)
    );
    assert_eq!(
        block_on(m.issue_with_request_id(&i)),
        Ok(IssuanceOutcome::AlreadyIssued)
    );
    assert_eq!(m.count(), 1);
}

#[test]
fn unknown_before_write_then_retry_issues_once() {
    let m = Mock::new(Drop::BeforeWrite);
    let i = issuance(b"req-3");
    assert_eq!(
        block_on(m.issue_with_request_id(&i)),
        Err(StoreError::Unknown)
    );
    assert_eq!(
        block_on(m.issue_with_request_id(&i)),
        Ok(IssuanceOutcome::Issued)
    );
    assert_eq!(m.count(), 1);
}

#[test]
fn future_and_store_are_send_sync() {
    fn assert_send<T: Send>(_: &T) {}
    fn assert_ss<T: Send + Sync>() {}
    assert_ss::<Mock>();
    let m = Mock::new(Drop::None);
    let i = issuance(b"x");
    assert_send(&m.issue_with_request_id(&i));
}

#[test]
fn lookup_after_unknown_write_is_true_and_retry_is_not_double() {
    let m = Mock::new(Drop::AfterWrite);
    let i = issuance(b"req-4");
    assert_eq!(
        block_on(m.issue_with_request_id(&i)),
        Err(StoreError::Unknown)
    );
    assert_eq!(block_on(m.issuance_exists(&rid(b"req-4"))), Ok(true));
    assert_eq!(
        block_on(m.issue_with_request_id(&i)),
        Ok(IssuanceOutcome::AlreadyIssued)
    );
    assert_eq!(m.count(), 1);
}

#[test]
fn lookup_after_unknown_before_write_is_false_and_retry_issues_once() {
    let m = Mock::new(Drop::BeforeWrite);
    let i = issuance(b"req-5");
    assert_eq!(
        block_on(m.issue_with_request_id(&i)),
        Err(StoreError::Unknown)
    );
    assert_eq!(block_on(m.issuance_exists(&rid(b"req-5"))), Ok(false));
    assert_eq!(
        block_on(m.issue_with_request_id(&i)),
        Ok(IssuanceOutcome::Issued)
    );
    assert_eq!(m.count(), 1);
}

#[test]
fn lookup_does_not_change_row_count() {
    let m = Mock::new(Drop::None);
    for _ in 0..3 {
        assert_eq!(block_on(m.issuance_exists(&rid(b"req-6"))), Ok(false));
    }
    assert_eq!(m.count(), 0);
    block_on(m.issue_with_request_id(&issuance(b"req-6"))).unwrap();
    for _ in 0..3 {
        assert_eq!(block_on(m.issuance_exists(&rid(b"req-6"))), Ok(true));
    }
    assert_eq!(m.count(), 1);
}

#[test]
fn lookup_future_is_send() {
    fn assert_send<T: Send>(_: &T) {}
    let m = Mock::new(Drop::None);
    let r = rid(b"x");
    assert_send(&m.issuance_exists(&r));
}

#[test]
fn client_id_rejects_empty_and_debug_hides_value() {
    assert!(IssuedClientId::new(vec![]).is_none());
    let c = IssuedClientId::new(vec![0x7E, 0x91]).unwrap();
    assert_eq!(c.as_bytes(), &[0x7E, 0x91]);
    assert_eq!(format!("{c:?}"), "IssuedClientId(..)");
    let n = issuance(b"req-1");
    assert!(!format!("{n:?}").contains("34, 34"));
    assert_eq!(n.record().at_ms(), 1_000);
}

fn issuance_for(rid_b: &[u8], principal: u8, client: u8) -> NewIssuance {
    NewIssuance::new(
        IssuanceRequestId::new(rid_b.to_vec()).unwrap(),
        PrincipalClientIssuance::new(
            PrincipalId::new(vec![principal; 8]).unwrap(),
            IssuedClientId::new(vec![client; 8]).unwrap(),
            1_000,
        ),
    )
}

#[test]
fn issued_clients_exclude_other_principals_and_unknown_is_empty() {
    let m = Mock::new(Drop::None);
    block_on(m.issue_with_request_id(&issuance_for(b"r1", 0x11, 0x21))).unwrap();
    block_on(m.issue_with_request_id(&issuance_for(b"r2", 0x12, 0x22))).unwrap();
    let p = PrincipalId::new(vec![0x11; 8]).unwrap();
    let got = block_on(m.issued_clients_of_principal(&p)).unwrap();
    assert_eq!(got, vec![IssuedClientId::new(vec![0x21; 8]).unwrap()]);
    let unknown = PrincipalId::new(vec![0x99; 8]).unwrap();
    assert!(
        block_on(m.issued_clients_of_principal(&unknown))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn issued_clients_future_is_send() {
    fn assert_send<T: Send>(_: &T) {}
    let m = Mock::new(Drop::None);
    let p = PrincipalId::new(vec![0x11; 8]).unwrap();
    assert_send(&m.issued_clients_of_principal(&p));
}
