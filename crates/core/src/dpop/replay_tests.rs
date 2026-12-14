//! 使用済み `jti` の保管の口の試験（AGCR-56・AGCR-23・SECR-11）。代替の口は形の確認用で、契約テストの本体ではない。

use std::collections::HashSet;
use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Waker};

use super::iat::check_iat;
use super::replay::{RecordOutcome, ReplayKey, ReplayStore, ReplayStoreError};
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
