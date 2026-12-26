//! 認可要求の保留の契約ケース（`contract::pending_authz`）を、試験専用の偽の実装で確かめる（TASK-609 3/8。AUDB-6）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。合格は確定の根拠にしない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    HeldPendingAuthz, NewPendingAuthz, PendingAuthzCapacity, PendingAuthzKey, PendingAuthzNonce,
    PendingAuthzRequest, PendingAuthzStore, Rejection, StoreError,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::collections::HashMap;
use std::future::{Future, ready};
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn run<S: PendingAuthzStore>(make: impl Fn() -> S) -> TableRun {
    block_on(run_cases("fake", make, &contract::pending_authz::cases()))
}

/// 壊し方。`Good` が正しい実装。
#[derive(Clone, Copy, PartialEq)]
enum Flaw {
    Good,
    NoCapacity,
    ResumeKeeps,
    ExpiryOffByOne,
    DropsNonce,
}

struct Fake {
    flaw: Flaw,
    rows: Mutex<HashMap<String, HeldPendingAuthz>>,
}

impl Fake {
    fn new(flaw: Flaw) -> Self {
        Self {
            flaw,
            rows: Mutex::default(),
        }
    }

    fn expired(&self, h: &HeldPendingAuthz, now: i64) -> bool {
        match self.flaw {
            Flaw::ExpiryOffByOne => now > h.expires_at_ms(),
            _ => now >= h.expires_at_ms(),
        }
    }

    fn out(&self, h: &HeldPendingAuthz) -> HeldPendingAuthz {
        if self.flaw != Flaw::DropsNonce {
            return h.clone();
        }
        let r = h.request();
        let none: Option<PendingAuthzNonce> = None;
        HeldPendingAuthz::new(
            PendingAuthzRequest::new(
                r.client().clone(),
                r.redirect_uri().clone(),
                r.pkce().clone(),
                r.scope().clone(),
                none,
                r.state().cloned(),
                r.max_age_s(),
                r.prompt().cloned(),
            ),
            h.created_at_ms(),
            h.expires_at_ms(),
        )
        .expect("held")
    }
}

impl PendingAuthzStore for Fake {
    fn hold_pending_authz(
        &self,
        p: &NewPendingAuthz,
        cap: PendingAuthzCapacity,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut m = self.rows.lock().expect("lock");
        let k = p.key().secret().expose().to_owned();
        let r = if m.contains_key(&k) {
            Err(StoreError::Rejected(Rejection::AlreadyRegistered))
        } else if self.flaw != Flaw::NoCapacity && m.len() as u64 >= u64::from(cap.get()) {
            Err(StoreError::Rejected(Rejection::CapacityReached))
        } else {
            m.insert(
                k,
                HeldPendingAuthz::new(p.request().clone(), p.created_at_ms(), p.expires_at_ms())
                    .expect("held"),
            );
            Ok(())
        };
        ready(r)
    }

    fn find_pending_authz(
        &self,
        k: &PendingAuthzKey,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<HeldPendingAuthz>, StoreError>> + Send {
        let m = self.rows.lock().expect("lock");
        ready(match m.get(k.secret().expose()) {
            None => Ok(None),
            Some(h) if self.expired(h, now_ms) => Err(StoreError::Rejected(Rejection::Expired)),
            Some(h) => Ok(Some(self.out(h))),
        })
    }

    fn resume_pending_authz(
        &self,
        k: &PendingAuthzKey,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<HeldPendingAuthz>, StoreError>> + Send {
        let mut m = self.rows.lock().expect("lock");
        let name = k.secret().expose();
        let r = match m.get(name) {
            None => Ok(None),
            Some(h) if self.expired(h, now_ms) => Err(StoreError::Rejected(Rejection::Expired)),
            Some(h) if self.flaw == Flaw::ResumeKeeps => Ok(Some(self.out(h))),
            Some(_) => Ok(m.remove(name).map(|h| self.out(&h))),
        };
        ready(r)
    }

    fn purge_expired_pending_authz(
        &self,
        now_ms: i64,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send {
        let mut m = self.rows.lock().expect("lock");
        let before = m.len();
        m.retain(|_, h| h.expires_at_ms() > now_ms);
        ready(Ok((before - m.len()) as u64))
    }
}

#[test]
fn correct_store_passes_all_five() {
    let r = run(|| Fake::new(Flaw::Good));
    assert_eq!((r.executed(), r.failed()), (5, 0));
}

#[test]
fn store_without_capacity_check_is_detected() {
    let r = run(|| Fake::new(Flaw::NoCapacity));
    assert!(r.failed() >= 1);
}

#[test]
fn resume_that_does_not_consume_is_detected() {
    let r = run(|| Fake::new(Flaw::ResumeKeeps));
    assert!(r.failed() >= 1);
}

#[test]
fn expiry_boundary_off_by_one_is_detected() {
    let r = run(|| Fake::new(Flaw::ExpiryOffByOne));
    assert!(r.failed() >= 1);
}

#[test]
fn dropped_nonce_is_detected() {
    let r = run(|| Fake::new(Flaw::DropsNonce));
    assert!(r.failed() >= 1);
}

#[test]
fn suite_ids_match_the_grant_suite_table() {
    // TASK-609 8/8: 流したケースの ID が一式の対応表と過不足なく一致する（AUDB-48）。
    let r = run(|| Fake::new(Flaw::Good));
    assert_eq!(r.failed(), 0);
    contract::grant_suite::assert_table_matches(
        "pending_authz::cases",
        r.outcomes().iter().map(|o| o.id()).collect(),
    );
}
