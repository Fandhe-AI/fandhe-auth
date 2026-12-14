//! ADB-17（AUDB-24）の退役した kid のケースを、試験専用の偽の実装で確かめる（TASK-600 3/6）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。変異フレームでの M17-1・M17-2 は #798。

use fandhe_auth_core::db_contract::{
    NewSigningKey, Rejection, SigningKeyId, SigningKeyStore, StoreError,
};
use fandhe_auth_core::signing_alg::SigningAlg;
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::runner::{Report, run_cases};
use std::collections::HashMap;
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

fn run<S: SigningKeyStore>(make: impl Fn() -> S) -> Report {
    block_on(run_cases("fake", make, &contract::signing_key::cases()))
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    Standby,
    Active,
    Retired,
}

#[derive(Clone, Copy)]
enum Mode {
    Correct,
    /// 切替で古い有効な行を退役にせず消す（M17-1 に相当）。
    DeletesRetired,
    /// 退役した行だけ一意を見ない。
    ReRegistersRetired,
}

struct Fake(Mode, Mutex<HashMap<String, (SigningAlg, State)>>);
impl Fake {
    fn new(m: Mode) -> Self {
        Self(m, Mutex::new(HashMap::new()))
    }
}

const ALREADY: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::AlreadyRegistered));

impl SigningKeyStore for Fake {
    fn register_signing_key(
        &self,
        k: &NewSigningKey,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut m = self.1.lock().expect("lock");
        let kid = k.kid().as_str().to_owned();
        let dup = match m.get(&kid) {
            Some((_, State::Retired)) => matches!(self.0, Mode::Correct | Mode::DeletesRetired),
            Some(_) => true,
            None => false,
        };
        std::future::ready(if dup {
            ALREADY
        } else {
            m.insert(kid, (k.alg(), State::Standby));
            Ok(())
        })
    }

    fn switch_active_signing_key(
        &self,
        k: &NewSigningKey,
        _now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut m = self.1.lock().expect("lock");
        let kid = k.kid().as_str().to_owned();
        if m.contains_key(&kid) {
            return std::future::ready(ALREADY);
        }
        let olds: Vec<String> = m
            .iter()
            .filter(|(_, (a, s))| *a == k.alg() && *s == State::Active)
            .map(|(n, _)| n.clone())
            .collect();
        for n in olds {
            if matches!(self.0, Mode::DeletesRetired) {
                m.remove(&n);
            } else if let Some(e) = m.get_mut(&n) {
                e.1 = State::Retired;
            }
        }
        m.insert(kid, (k.alg(), State::Active));
        std::future::ready(Ok(()))
    }

    fn active_signing_keys(
        &self,
        alg: SigningAlg,
    ) -> impl Future<Output = Result<Vec<SigningKeyId>, StoreError>> + Send {
        let m = self.1.lock().expect("lock");
        let v = m
            .iter()
            .filter(|(_, (a, s))| *a == alg && *s == State::Active)
            .filter_map(|(n, _)| SigningKeyId::new(n.clone()))
            .collect();
        std::future::ready(Ok(v))
    }
}

#[test]
fn correct_store_passes() {
    let r = run(|| Fake::new(Mode::Correct));
    assert_eq!((r.executed(), r.failed()), (2, 0));
}

#[test]
fn store_deleting_retired_rows_fails_only_the_retired_case() {
    let r = run(|| Fake::new(Mode::DeletesRetired));
    assert_eq!((r.executed(), r.failed()), (2, 1));
}

#[test]
fn store_reregistering_retired_kids_fails_only_the_retired_case() {
    let r = run(|| Fake::new(Mode::ReRegistersRetired));
    assert_eq!((r.executed(), r.failed()), (2, 1));
}
