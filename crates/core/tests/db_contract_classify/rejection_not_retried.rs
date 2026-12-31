//! 契約の結果が再試行されないことの試験（TASK-586 6/6。AUDB-5・AUDB-30。〔モック〕）。
//!
//! 再試行の方針を持つ呼び出し元を通しても、登録済み・消費済みは 1 回で返る。
//! この試験の合格を AUDB-5・AUDB-30 の充足の根拠にしない（ACPT-7・CG-2）。

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use fandhe_auth_core::db_contract::{CredentialStore, Rejection, StoreError};

use crate::contract_side::count_c1;
use crate::credential_sim::{SimCredentialDb, block_on, cred};
use crate::sim::{SimFault, classify};
use crate::unknown_outcome::call_with_retry;

/// state の模擬（`WebauthnStateStore` の実装ではない。操作は TASK-588）。
#[derive(Default)]
struct SimStateDb {
    consumed: Mutex<HashMap<Vec<u8>, bool>>,
    attempts: AtomicUsize,
}

impl SimStateDb {
    fn issue(&self, id: &[u8]) {
        self.consumed.lock().unwrap().insert(id.to_vec(), false);
    }

    /// 1 回のロックの中で判定と更新を行う（AUDB-9 の向き）。
    fn consume_raw(&self, id: &[u8]) -> Result<(), SimFault> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        match self.consumed.lock().unwrap().get_mut(id) {
            Some(used) if !*used => {
                *used = true;
                Ok(())
            }
            _ => Err(SimFault::ConsumeMatchedNoRow),
        }
    }

    fn consume(&self, id: &[u8]) -> Result<(), StoreError> {
        self.consume_raw(id).map_err(|f| classify(&f))
    }
}

/// 外部 crate からは `non_exhaustive` の網羅ができないため、種類を明示で並べる。
fn every_rejection() -> [Rejection; 12] {
    [
        Rejection::AlreadyRegistered,
        Rejection::AlreadyConsumed,
        Rejection::Expired,
        Rejection::Reused,
        Rejection::CapacityReached,
        Rejection::AlreadyLinked,
        Rejection::LastLoginMethod,
        Rejection::Collision,
        Rejection::ActorNotAccepted,
        Rejection::DifferentLedger,
        Rejection::UnregisteredLedger,
        Rejection::LedgerRecordRequired,
    ]
}

#[test]
fn reconsume_of_consumed_state_is_rejected_as_already_consumed() {
    let db = SimStateDb::default();
    db.issue(b"s1");
    assert_eq!(db.consume(b"s1"), Ok(()));
    let e = db.consume(b"s1").unwrap_err();
    assert_eq!(e, StoreError::Rejected(Rejection::AlreadyConsumed));
    assert_ne!(e, StoreError::Retryable);
    assert_ne!(e, StoreError::Unknown);
}

#[test]
fn reconsume_is_not_retried_by_retrying_caller() {
    // AUDB-30
    let db = SimStateDb::default();
    db.issue(b"s1");
    db.consume(b"s1").unwrap();
    let before = db.attempts.load(Ordering::SeqCst);
    let (r, n) = call_with_retry(|| db.consume(b"s1"), 3);
    assert_eq!(r, Err(StoreError::Rejected(Rejection::AlreadyConsumed)));
    assert_eq!(n, 1);
    assert_eq!(db.attempts.load(Ordering::SeqCst), before + 1);
    assert_eq!(db.consumed.lock().unwrap().get(&b"s1"[..]), Some(&true));
}

#[test]
fn duplicate_registration_is_not_retried_by_retrying_caller() {
    // AUDB-30・AUDB-8 の向き
    for (p, c) in [(&b"p1"[..], &b"c1"[..]), (b"p2", b"c1")] {
        let db = SimCredentialDb::default();
        block_on(db.register_credential(&cred(b"p1", b"c1"))).unwrap();
        let before = db.attempts.load(Ordering::SeqCst);
        let (r, n) = call_with_retry(|| block_on(db.register_credential(&cred(p, c))), 3);
        assert_eq!(r, Err(StoreError::Rejected(Rejection::AlreadyRegistered)));
        assert_eq!(n, 1);
        assert_eq!(db.attempts.load(Ordering::SeqCst), before + 1);
        let rows = db.rows.lock().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows.get(&b"c1"[..]).unwrap(), b"p1");
    }
}

#[test]
fn retrying_caller_does_retry_retryable() {
    // 陽性対照: 上の試験が自明に通る形でないことの担保。
    let mut left = 2;
    let (r, n) = call_with_retry(
        || match left {
            0 => Ok(()),
            _ => {
                left -= 1;
                Err(classify(&SimFault::SerializationConflict))
            }
        },
        3,
    );
    assert_eq!((r, n), (Ok(()), 3));
    let (r, n) = call_with_retry(|| Err(StoreError::Retryable), 3);
    assert_eq!((r, n), (Err(StoreError::Retryable), 3));
}

#[test]
fn no_rejection_kind_is_retried() {
    for k in every_rejection() {
        let (r, n) = call_with_retry(|| Err(StoreError::Rejected(k)), 3);
        assert_eq!(n, 1, "{k:?}");
        assert_eq!(r, Err(StoreError::Rejected(k)), "{k:?}");
    }
}

#[test]
fn rejection_text_has_no_db_words() {
    let db = SimStateDb::default();
    db.issue(b"s1");
    db.consume(b"s1").unwrap();
    let creds = SimCredentialDb::default();
    block_on(creds.register_credential(&cred(b"p1", b"c1"))).unwrap();
    let errs = [
        db.consume(b"s1").unwrap_err(),
        block_on(creds.register_credential(&cred(b"p2", b"c1"))).unwrap_err(),
    ];
    for e in errs {
        for s in [e.to_string(), format!("{e:?}")] {
            assert!(count_c1(&s).is_empty());
        }
    }
}
