//! 開始の要求での D14 の試験（AGCR-23）。口は代替で、合格は proof の受理でも〔実機〕の証拠でもない（ACPT-7）。
//! 代替の口は形の確認用で、AUDB-71 の契約テストの代わりではない（AUDB-6）。

use std::sync::atomic::{AtomicUsize, Ordering};

use super::htu::check_htu;
use super::iat::check_iat;
use super::method::check_htm;
use super::rejection::{DpopRejection, ProofPlace};
use super::replay::{RecordOutcome, ReplayKey, ReplayStore, ReplayStoreError, check_jti_once};
use super::test_support::{MemStore, Proof, base, rec, run, signed, window};
use super::{DpopCheck, DpopError};

const START_URL: &str = "https://example.test/device_authorization";

fn start(i: usize) -> Proof {
    base(i).p("htu", &format!("\"{START_URL}\""))
}

fn now_ms(i: usize) -> i64 {
    (1_700_000_000 + i as i64) * 1000
}

/// D7 → D8 → D9 → D11 → D14 の順に通す。
fn present<S: ReplayStore>(p: &Proof, store: &S) -> Result<(), DpopError> {
    let s = signed(p);
    check_htm(&s, "POST")?;
    check_htu(&s, START_URL)?;
    check_iat(&s, now_ms(p.i), window())?;
    run(check_jti_once(&s, &rec(), store, now_ms(p.i)))
}

#[test]
fn agcr_23_start_positive_control_100_accepted() {
    let store = MemStore::default();
    for i in 0..100 {
        assert!(present(&start(i), &store).is_ok(), "{i}");
    }
}

#[test]
fn agcr_23_start_replay_100_all_refused() {
    let store = MemStore::default();
    for i in 0..100 {
        assert!(present(&start(i), &store).is_ok());
    }
    for i in 0..100 {
        let e = present(&start(i), &store).expect_err("replay");
        assert_eq!(e, DpopError::Jti);
        assert_eq!(e.check(), DpopCheck::JtiOnce);
        let r = e.rejection_at(ProofPlace::StartRequest);
        assert_eq!(r, DpopRejection::InvalidDpopProof);
        assert_eq!(r.oauth_error(), Some("invalid_dpop_proof"));
    }
}

#[test]
fn agcr_23_start_pair_is_jti_and_key() {
    let store = MemStore::default();
    let a = start(1).p("jti", "\"same\"");
    assert!(present(&a, &store).is_ok());
    // 同じ jti でも鍵が違えば別の組。
    assert!(present(&start(2).p("jti", "\"same\""), &store).is_ok());
    // 同じ鍵で jti が違えば別の組。
    assert!(present(&start(1).p("jti", "\"other\""), &store).is_ok());
    assert_eq!(present(&a, &store), Err(DpopError::Jti));
}

struct Counting(AtomicUsize);

impl ReplayStore for Counting {
    async fn record_once(&self, _: &ReplayKey, _: i64) -> Result<RecordOutcome, ReplayStoreError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(RecordOutcome::Recorded)
    }
}

#[test]
fn agcr_23_start_failed_proof_does_not_consume_jti() {
    let store = MemStore::default();
    let counting = Counting(AtomicUsize::new(0));
    let bad: [Proof; 3] = [
        start(3).p("htm", "\"GET\""),
        start(3).p("htu", "\"https://example.test/other\""),
        start(3).p("iat", "1600000000"),
    ];
    let checks = [DpopCheck::Htm, DpopCheck::Htu, DpopCheck::Iat];
    for (p, c) in bad.iter().zip(checks) {
        let e = present(p, &counting).expect_err("early check");
        assert_eq!(e.check(), c);
        assert_eq!(present(p, &store).expect_err("early").check(), c);
    }
    assert_eq!(counting.0.load(Ordering::SeqCst), 0);
    assert!(present(&start(3), &store).is_ok());
}

struct Fixed(fn() -> Result<RecordOutcome, ReplayStoreError>, AtomicUsize);

impl ReplayStore for Fixed {
    async fn record_once(&self, _: &ReplayKey, _: i64) -> Result<RecordOutcome, ReplayStoreError> {
        self.1.fetch_add(1, Ordering::SeqCst);
        (self.0)()
    }
}

#[test]
fn agcr_23_start_store_failures_refuse_without_retry() {
    let cases: [fn() -> Result<RecordOutcome, ReplayStoreError>; 3] = [
        || Err(ReplayStoreError::Unavailable),
        || Err(ReplayStoreError::Unknown),
        || Ok(RecordOutcome::AlreadyUsed),
    ];
    for f in cases {
        let store = Fixed(f, AtomicUsize::new(0));
        for i in 0..100 {
            assert_eq!(present(&start(i), &store), Err(DpopError::Jti));
        }
        assert_eq!(store.1.load(Ordering::SeqCst), 100);
    }
}

#[test]
fn agcr_27_start_jti_error_carries_no_value() {
    let e = DpopError::Jti;
    let debug = format!("{e:?}");
    let shown = e.to_string();
    assert_eq!(debug, "Jti");
    assert!(shown.contains("D14") && shown.is_ascii());
    assert!(!shown.contains("id-"));
}
