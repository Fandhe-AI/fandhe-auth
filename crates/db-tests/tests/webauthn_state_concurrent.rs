//! ADB-2（AUDB-9）の同時消費と再提示のケースを、試験専用の偽の実装で確かめる（TASK-588 3/4）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。期限の境界は契約の 2 件目、変異は `tests/mutation/webauthn_state_m2.rs`。

use fandhe_auth_core::db_contract::{
    Rejection, StoreError, WebauthnState, WebauthnStateId, WebauthnStatePayload, WebauthnStateStore,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::Future;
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

fn run<S: WebauthnStateStore>(make: impl Fn() -> S) -> TableRun {
    block_on(run_cases("fake", make, &contract::webauthn_state::cases()))
}

/// 2 回目以降の消費の返し方。
#[derive(Clone, Copy)]
enum Later {
    AlreadyConsumed,
    Consumable,
    AsNone,
    Retryable,
    Expired,
}

/// 保存と消費を 1 回のロックの中で行う。`later` と `wrong_payload` で壊し方を変える。
struct Fake {
    later: Later,
    wrong_payload: bool,
    issue_unknown: bool,
    rows: Mutex<HashMap<Vec<u8>, (WebauthnState, bool)>>,
}

impl Fake {
    fn new(later: Later) -> Self {
        Self {
            later,
            wrong_payload: false,
            issue_unknown: false,
            rows: Mutex::default(),
        }
    }
}

impl WebauthnStateStore for Fake {
    fn issue_webauthn_state(
        &self,
        state: &WebauthnState,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let r = if self.issue_unknown {
            Err(StoreError::Unknown)
        } else {
            let mut rows = self.rows.lock().expect("lock");
            match rows.entry(state.id().as_bytes().to_vec()) {
                Entry::Occupied(_) => Err(StoreError::Rejected(Rejection::AlreadyRegistered)),
                Entry::Vacant(e) => {
                    e.insert((state.clone(), false));
                    Ok(())
                }
            }
        };
        std::future::ready(r)
    }

    fn consume_webauthn_state(
        &self,
        id: &WebauthnStateId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<WebauthnState>, StoreError>> + Send {
        let mut rows = self.rows.lock().expect("lock");
        let r = match rows.get_mut(id.as_bytes()) {
            None => Ok(None),
            Some((state, used)) => {
                let first = !*used;
                if first && now_ms >= state.expires_at_ms() {
                    Err(StoreError::Rejected(Rejection::Expired))
                } else if first {
                    *used = true;
                    if self.wrong_payload {
                        let bad = WebauthnStatePayload::new(vec![0xFF]).expect("payload");
                        Ok(Some(WebauthnState::new(
                            state.id().clone(),
                            state.expires_at_ms(),
                            bad,
                        )))
                    } else {
                        Ok(Some(state.clone()))
                    }
                } else {
                    match self.later {
                        Later::AlreadyConsumed => {
                            Err(StoreError::Rejected(Rejection::AlreadyConsumed))
                        }
                        Later::Consumable => Ok(Some(state.clone())),
                        Later::AsNone => Ok(None),
                        Later::Retryable => Err(StoreError::Retryable),
                        Later::Expired => Err(StoreError::Rejected(Rejection::Expired)),
                    }
                }
            }
        };
        std::future::ready(r)
    }
}

#[test]
fn correct_store_passes() {
    let r = run(|| Fake::new(Later::AlreadyConsumed));
    assert_eq!((r.executed(), r.failed()), (2, 0));
}

#[test]
fn store_that_never_consumes_fails() {
    let r = run(|| Fake::new(Later::Consumable));
    assert_eq!((r.executed(), r.failed()), (2, 1));
}

#[test]
fn losers_as_none_are_not_counted_as_consumed() {
    let r = run(|| Fake::new(Later::AsNone));
    assert_eq!((r.executed(), r.failed()), (2, 1));
}

#[test]
fn retryable_losers_are_not_counted_as_consumed() {
    let r = run(|| Fake::new(Later::Retryable));
    assert_eq!((r.executed(), r.failed()), (2, 1));
}

#[test]
fn expired_losers_are_not_counted_as_consumed() {
    let r = run(|| Fake::new(Later::Expired));
    assert_eq!((r.executed(), r.failed()), (2, 1));
}

#[test]
fn unknown_issue_is_a_failure() {
    let r = run(|| Fake {
        issue_unknown: true,
        ..Fake::new(Later::AlreadyConsumed)
    });
    assert_eq!((r.executed(), r.failed()), (2, 2));
}

#[test]
fn winner_with_a_different_payload_fails() {
    let r = run(|| Fake {
        wrong_payload: true,
        ..Fake::new(Later::AlreadyConsumed)
    });
    assert_eq!((r.executed(), r.failed()), (2, 2));
}
