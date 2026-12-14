//! 使用済み `jti` の保管の口の試験（AGCR-56・AGCR-23・SECR-11）。代替の口は形の確認用で、契約テストの本体ではない。

use std::cell::Cell;
use std::collections::HashSet;
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Waker};

use super::iat::check_iat;
use super::replay::{
    JtiUse, RecordOutcome, ReplayKey, ReplayStore, ReplayStoreError, record_proof_jti,
};
use super::test_support::{base, signed, window};
use super::thumbprint::Sha256Port;
use crate::ports::Clock;
use crate::ports::fixed::FixedClock;

struct Recording(Mutex<Vec<Vec<u8>>>);

impl Sha256Port for Recording {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        let mut seen = self.0.lock().unwrap();
        seen.push(input.to_vec());
        let mut out = [0u8; 32];
        for (i, b) in input.iter().enumerate() {
            out[i % 32] ^= b.wrapping_add(i as u8);
        }
        out[31] = out[31].wrapping_add(input.len() as u8);
        out
    }
}

fn rec() -> Recording {
    Recording(Mutex::new(vec![]))
}

fn run<T>(f: impl Future<Output = T>) -> T {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn assert_send<T: Send>(_: &T) {}

fn key(i: usize, jti: &str) -> ReplayKey {
    ReplayKey::from_signed(&signed(&base(i).p("jti", &format!("\"{jti}\""))), &rec())
}

#[derive(Default)]
struct MemStore(Mutex<HashSet<([u8; 32], [u8; 32])>>);

impl ReplayStore for MemStore {
    async fn record_once(
        &self,
        key: &ReplayKey,
        _now_ms: i64,
    ) -> Result<RecordOutcome, ReplayStoreError> {
        let k = (*key.thumbprint_bytes(), *key.jti_sha256());
        Ok(if self.0.lock().unwrap().insert(k) {
            RecordOutcome::Recorded
        } else {
            RecordOutcome::AlreadyUsed
        })
    }
}

struct Failing(bool);

impl ReplayStore for Failing {
    async fn record_once(&self, _: &ReplayKey, _: i64) -> Result<RecordOutcome, ReplayStoreError> {
        Err(if self.0 {
            ReplayStoreError::Unknown
        } else {
            ReplayStoreError::Unavailable
        })
    }
}

#[test]
fn agcr_23_debug_is_fixed_and_hides_values() {
    let k = key(1, "secret-jti");
    assert_eq!(format!("{k:?}"), "ReplayKey(..)");
    assert_eq!(
        format!("{:?}", RecordOutcome::Recorded),
        "RecordOutcome(..)"
    );
    assert_eq!(
        format!("{:?}", ReplayStoreError::Unknown),
        "ReplayStoreError(..)"
    );
    assert_eq!(
        format!("{:?}", ReplayStoreError::Unavailable),
        "ReplayStoreError(..)"
    );
}

#[test]
fn agcr_23_same_proof_gives_same_key() {
    let p = signed(&base(2));
    let (a, b) = (
        ReplayKey::from_signed(&p, &rec()),
        ReplayKey::from_signed(&p, &rec()),
    );
    assert_eq!(a.thumbprint_bytes(), b.thumbprint_bytes());
    assert_eq!(a.jti_sha256(), b.jti_sha256());
}

#[test]
fn agcr_23_key_separates_jti_and_key() {
    let (a, b) = (key(3, "a"), key(3, "b"));
    assert_eq!(a.thumbprint_bytes(), b.thumbprint_bytes());
    assert_ne!(a.jti_sha256(), b.jti_sha256());
    let (c, d) = (key(4, "same"), key(5, "same"));
    assert_ne!(c.thumbprint_bytes(), d.thumbprint_bytes());
    assert_eq!(c.jti_sha256(), d.jti_sha256());
}

#[test]
fn agcr_23_jti_is_hashed_as_received_bytes() {
    let sha = rec();
    let p = signed(&base(6).p("jti", "\"JTI-Abc\""));
    let _ = ReplayKey::from_signed(&p, &sha);
    let seen = sha.0.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert!(seen[0].starts_with(b"{\"crv\""));
    assert_eq!(seen[1], b"JTI-Abc".to_vec());
}

#[test]
fn agcr_23_record_once_records_first_only() {
    let store = MemStore::default();
    let k7 = key(7, "x");
    let fut = store.record_once(&k7, 0);
    assert_send(&fut);
    assert!(matches!(run(fut), Ok(RecordOutcome::Recorded)));
    assert!(matches!(
        run(store.record_once(&key(7, "x"), 1)),
        Ok(RecordOutcome::AlreadyUsed)
    ));
    assert!(matches!(
        run(store.record_once(&key(7, "y"), 1)),
        Ok(RecordOutcome::Recorded)
    ));
    assert!(matches!(
        run(store.record_once(&key(8, "x"), 1)),
        Ok(RecordOutcome::Recorded)
    ));
}

#[test]
fn host_24_failures_are_errors_without_values() {
    assert!(matches!(
        run(Failing(false).record_once(&key(9, "x"), 0)),
        Err(ReplayStoreError::Unavailable)
    ));
    assert!(matches!(
        run(Failing(true).record_once(&key(9, "x"), 0)),
        Err(ReplayStoreError::Unknown)
    ));
}

#[test]
fn host_1_clock_ms_feeds_iat_check() {
    let p = signed(&base(10));
    let iat_ms = 1_700_000_010_i64 * 1000;
    assert!(check_iat(&p, FixedClock::new(iat_ms).now(), window()).is_ok());
    assert!(check_iat(&p, FixedClock::new(iat_ms + 3_600_000).now(), window()).is_err());
}

fn jti_signed(i: usize, jti: &str) -> super::signature::SignedProof {
    signed(&base(i).p("jti", &format!("\"{jti}\"")))
}

#[test]
fn agcr_23_record_proof_jti_first_fresh_second_refused() {
    let store = MemStore::default();
    let p = jti_signed(11, "a");
    assert!(matches!(
        run(record_proof_jti(&p, &rec(), &store, 0)),
        JtiUse::Fresh
    ));
    assert!(matches!(
        run(record_proof_jti(&p, &rec(), &store, 1)),
        JtiUse::Refused
    ));
    let other_jti = jti_signed(11, "b");
    assert!(matches!(
        run(record_proof_jti(&other_jti, &rec(), &store, 1)),
        JtiUse::Fresh
    ));
    let other_key = jti_signed(12, "a");
    assert!(matches!(
        run(record_proof_jti(&other_key, &rec(), &store, 1)),
        JtiUse::Fresh
    ));
}

type StoreFn = fn() -> Result<RecordOutcome, ReplayStoreError>;

/// 呼び出し回数と受けた `now_ms` を数える試験用の口。
struct Counting {
    calls: AtomicUsize,
    last_now: Mutex<Option<i64>>,
    result: StoreFn,
}

impl ReplayStore for Counting {
    async fn record_once(
        &self,
        _: &ReplayKey,
        now_ms: i64,
    ) -> Result<RecordOutcome, ReplayStoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        *self.last_now.lock().unwrap() = Some(now_ms);
        (self.result)()
    }
}

fn counting(result: StoreFn) -> Counting {
    Counting {
        calls: AtomicUsize::new(0),
        last_now: Mutex::new(None),
        result,
    }
}

#[test]
fn audb_30_store_results_fold_without_retry() {
    let p = jti_signed(13, "a");
    let cases: [(StoreFn, bool); 4] = [
        (|| Ok(RecordOutcome::Recorded), true),
        (|| Ok(RecordOutcome::AlreadyUsed), false),
        (|| Err(ReplayStoreError::Unavailable), false),
        (|| Err(ReplayStoreError::Unknown), false),
    ];
    for (f, fresh) in cases {
        let s = counting(f);
        let r = run(record_proof_jti(&p, &rec(), &s, 5));
        assert_eq!(matches!(r, JtiUse::Fresh), fresh);
        assert_eq!(s.calls.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn audb_16_now_ms_is_passed_through() {
    let s = counting(|| Ok(RecordOutcome::Recorded));
    let _ = run(record_proof_jti(
        &jti_signed(14, "a"),
        &rec(),
        &s,
        1_234_567,
    ));
    assert_eq!(*s.last_now.lock().unwrap(), Some(1_234_567));
}

struct NotSyncSha(Cell<u8>);

impl Sha256Port for NotSyncSha {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        self.0.set(self.0.get().wrapping_add(1));
        rec().digest(input)
    }
}

#[test]
fn agcr_23_future_is_send_without_sync_sha_port() {
    let store = MemStore::default();
    let sha = NotSyncSha(Cell::new(0));
    let fut = record_proof_jti(&jti_signed(15, "a"), &sha, &store, 0);
    assert_send(&fut);
    assert!(matches!(run(fut), JtiUse::Fresh));
}

/// 同じ組を同時に書いても `Fresh` は 1 件だけ。形の確認で、AUDB-71 の契約テストの代わりではない（AUDB-6）。
#[test]
fn agcr_23_concurrent_same_pair_has_one_fresh() {
    for trial in 0..100 {
        let store = Arc::new(MemStore::default());
        let fresh = Arc::new(AtomicUsize::new(0));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let (store, fresh) = (store.clone(), fresh.clone());
                std::thread::spawn(move || {
                    let p = jti_signed(16, &format!("t{trial}"));
                    if matches!(run(record_proof_jti(&p, &rec(), &*store, 0)), JtiUse::Fresh) {
                        fresh.fetch_add(1, Ordering::SeqCst);
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(fresh.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn agcr_27_jti_use_debug_is_fixed() {
    assert_eq!(format!("{:?}", JtiUse::Fresh), "JtiUse(..)");
    assert_eq!(format!("{:?}", JtiUse::Refused), "JtiUse(..)");
}
