//! 型の往復の枠の自己試験（AUDB-36・ADB-21。TASK-593 7/8）。メモリの偽の実装だけで流し、DB は使わない。

use fandhe_auth_core::db_contract::StoreError;
use fandhe_auth_db_tests::contract::type_roundtrip::{
    ROUNDTRIP_COUNT, RoundTripKind, RoundTripSamples, TypeRoundTrip, cases, judge_roundtrip,
    run_type_roundtrip,
};
use std::future::Future;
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

#[derive(Clone, Copy)]
enum Fault {
    None,
    Alter,
    Drop,
    Fail,
}

struct Mem(Fault);

fn apply<T: Clone>(f: Fault, v: &[T], alter: impl Fn(&mut T)) -> Result<Vec<T>, StoreError> {
    let mut out = v.to_vec();
    match f {
        Fault::None => {}
        Fault::Alter => alter(&mut out[0]),
        Fault::Drop => {
            out.pop();
        }
        Fault::Fail => return Err(StoreError::Retryable),
    }
    Ok(out)
}

impl TypeRoundTrip for Mem {
    async fn round_trip_uuid(&self, v: &[[u8; 16]]) -> Result<Vec<[u8; 16]>, StoreError> {
        apply(self.0, v, |x| x[0] ^= 1)
    }
    async fn round_trip_bytea(&self, v: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, StoreError> {
        apply(self.0, v, |x| x.push(1))
    }
    async fn round_trip_millis(&self, v: &[i64]) -> Result<Vec<i64>, StoreError> {
        apply(self.0, v, |x| *x = x.wrapping_add(1))
    }
    async fn round_trip_text(&self, v: &[String]) -> Result<Vec<String>, StoreError> {
        apply(self.0, v, |x| x.push('x'))
    }
}

fn judge_with(f: Fault) -> Result<(), String> {
    let samples = RoundTripSamples::generate(7);
    judge_roundtrip(&block_on(run_type_roundtrip(&Mem(f), &samples)))
}

#[test]
fn identity_passes() {
    assert_eq!(judge_with(Fault::None), Ok(()));
}

#[test]
fn judge_rejects_altered_missing_and_failed() {
    for f in [Fault::Alter, Fault::Drop, Fault::Fail] {
        let e = judge_with(f).expect_err("must fail");
        for kind in RoundTripKind::ALL {
            assert!(e.contains(kind.case_id()), "{e}");
        }
    }
}

#[test]
fn judge_rejects_empty_tally() {
    assert!(judge_roundtrip(&Default::default()).is_err());
}

#[test]
fn generation_is_deterministic_and_sized() {
    let a = RoundTripSamples::generate(1);
    let b = RoundTripSamples::generate(1);
    assert_eq!(a.uuids, b.uuids);
    assert_eq!(a.byteas, b.byteas);
    assert_eq!(a.millis, b.millis);
    assert_eq!(a.texts, b.texts);
    assert_ne!(a.millis, RoundTripSamples::generate(2).millis);
    for n in [a.uuids.len(), a.byteas.len(), a.millis.len(), a.texts.len()] {
        assert_eq!(n, ROUNDTRIP_COUNT);
    }
}

#[test]
fn samples_cover_edges() {
    let s = RoundTripSamples::generate(3);
    for v in [0, -1, 1, i64::MIN, i64::MAX, 4_102_444_800_000] {
        assert!(s.millis.contains(&v));
    }
    assert!(s.byteas.iter().any(Vec::is_empty));
    assert!(s.byteas.iter().any(|b| b.len() == 256));
    assert!(s.texts.iter().all(|t| !t.contains('\0')));
    assert!(s.texts.iter().any(|t| !t.is_ascii()));
    // 秒に丸めると変わる値が十分ある（変異 M21-2（`tests/mutation/type_roundtrip_m21_2.rs`）を検知できる）。
    let non_second = s.millis.iter().filter(|v| *v % 1000 != 0).count();
    assert!(non_second >= 9_000, "{non_second}");
}

#[test]
fn cases_table_has_four_kinds_in_order() {
    use fandhe_auth_db_tests::runner::run_cases;
    let table = cases::<Mem>();
    let ids: Vec<&str> = table.iter().map(|c| c.id).collect();
    let want: Vec<&str> = RoundTripKind::ALL.iter().map(|k| k.case_id()).collect();
    assert_eq!(ids, want);
    let ok = block_on(run_cases("mem", || Mem(Fault::None), &table));
    assert_eq!((ok.executed(), ok.failed()), (4, 0));
    for f in [Fault::Alter, Fault::Drop, Fault::Fail] {
        let r = block_on(run_cases("mem", || Mem(f), &table));
        assert_eq!((r.executed(), r.failed()), (4, 4));
    }
}

/// 型の往復の全ての表を入口で流す（TASK-718 2/10）。
#[test]
fn the_suite_entry_passes() {
    block_on(fandhe_auth_db_tests::suite::type_roundtrip("mem", || {
        Mem(Fault::None)
    }));
}
