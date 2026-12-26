//! AUDB-72 のケースと判定を、試験専用の偽の実装で確かめる（TASK-707 5/8）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。合格は組込み先の合格にも `AUDB-72` の確定にも数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    ObtainOutcome, ObtainedSid, ObtainedSub, PairwiseIdStore, PairwiseSectorKind, PairwiseSid,
    PairwiseSidKey, PairwiseSub, PairwiseSubKey, SidLineageKind, StoreError,
};
use fandhe_auth_db_tests::contract::pairwise_id::race::{
    ObtainTally, candidate_of, judge_processes, judge_single_insert, race_obtain,
};
use fandhe_auth_db_tests::contract::pairwise_id::tamper::{
    PairwiseTamperOp, PairwiseTamperOutcome, PairwiseTamperProbe, tamper_cases,
};
use fandhe_auth_db_tests::contract::pairwise_id::use_order::use_order_cases;
use fandhe_auth_db_tests::contract::pairwise_id::{PairwiseIdReadBack, PairwiseTarget, cases};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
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

/// 1 回だけ `Pending` を返し、同時の呼び出しに割り込ませる。
async fn yield_once() {
    let mut yielded = false;
    std::future::poll_fn(|cx| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

type Key = (&'static str, Vec<u8>, String);

fn sub_key(key: &PairwiseSubKey) -> Key {
    let kind = match key.sector().kind() {
        PairwiseSectorKind::Registered => "sub-registered",
        _ => "sub-deemed",
    };
    let principal = key.principal().as_bytes().to_vec();
    (kind, principal, key.sector().as_str().to_owned())
}

fn sid_key(key: &PairwiseSidKey) -> Key {
    let kind = match key.lineage().kind() {
        SidLineageKind::Session => "sid-session",
        _ => "sid-agent",
    };
    let lineage = key.lineage().as_bytes().to_vec();
    (kind, lineage, key.client().as_str().to_owned())
}

/// 1 回のロックの中で「無ければ入れる」偽の実装。
///
/// - `allow_change`: 更新・削除を通してしまう対照。
/// - `unique_values`: 別の組に同じ値を保存しない実装。
#[derive(Default)]
struct Fake {
    rows: Mutex<HashMap<Key, String>>,
    allow_change: bool,
    unique_values: bool,
}

impl Fake {
    async fn put(
        &self,
        key: Key,
        candidate: String,
    ) -> Result<(String, ObtainOutcome), StoreError> {
        yield_once().await;
        let mut rows = self.rows.lock().expect("rows");
        match rows.get(&key) {
            Some(v) => Ok((v.clone(), ObtainOutcome::AlreadyStored)),
            None if self.unique_values && rows.values().any(|v| *v == candidate) => {
                Err(StoreError::Unknown)
            }
            None => {
                rows.insert(key, candidate.clone());
                Ok((candidate, ObtainOutcome::Inserted))
            }
        }
    }

    fn get(&self, key: &Key) -> Option<String> {
        self.rows.lock().expect("rows").get(key).cloned()
    }

    fn tamper(&self, key: &Key, op: PairwiseTamperOp) -> PairwiseTamperOutcome {
        if !self.allow_change {
            return PairwiseTamperOutcome::Denied;
        }
        let mut rows = self.rows.lock().expect("rows");
        let applied = match op {
            PairwiseTamperOp::Update => rows.get_mut(key).map(|v| v.push('x')).is_some(),
            PairwiseTamperOp::Delete => rows.remove(key).is_some(),
        };
        PairwiseTamperOutcome::Applied {
            rows: u64::from(applied),
        }
    }
}

impl PairwiseIdStore for Fake {
    async fn obtain_pairwise_sub(
        &self,
        key: &PairwiseSubKey,
        candidate: &PairwiseSub,
        _: i64,
    ) -> Result<ObtainedSub, StoreError> {
        let (value, outcome) = self
            .put(sub_key(key), candidate.as_str().to_owned())
            .await?;
        let value = PairwiseSub::new(value).ok_or(StoreError::Unknown)?;
        Ok(ObtainedSub::new(value, outcome))
    }

    async fn find_pairwise_sub(
        &self,
        key: &PairwiseSubKey,
    ) -> Result<Option<PairwiseSub>, StoreError> {
        Ok(self.get(&sub_key(key)).and_then(PairwiseSub::new))
    }

    async fn obtain_pairwise_sid(
        &self,
        key: &PairwiseSidKey,
        candidate: &PairwiseSid,
        _: i64,
    ) -> Result<ObtainedSid, StoreError> {
        let (value, outcome) = self
            .put(sid_key(key), candidate.as_str().to_owned())
            .await?;
        let value = PairwiseSid::new(value).ok_or(StoreError::Unknown)?;
        Ok(ObtainedSid::new(value, outcome))
    }

    async fn find_pairwise_sid(
        &self,
        key: &PairwiseSidKey,
    ) -> Result<Option<PairwiseSid>, StoreError> {
        Ok(self.get(&sid_key(key)).and_then(PairwiseSid::new))
    }
}

impl PairwiseIdReadBack for Fake {
    async fn count_sub_rows(&self, key: &PairwiseSubKey) -> Result<u64, StoreError> {
        Ok(u64::from(self.get(&sub_key(key)).is_some()))
    }

    async fn count_sid_rows(&self, key: &PairwiseSidKey) -> Result<u64, StoreError> {
        Ok(u64::from(self.get(&sid_key(key)).is_some()))
    }
}

impl PairwiseTamperProbe for Fake {
    async fn try_tamper_sub(
        &self,
        key: &PairwiseSubKey,
        op: PairwiseTamperOp,
    ) -> PairwiseTamperOutcome {
        self.tamper(&sub_key(key), op)
    }

    async fn try_tamper_sid(
        &self,
        key: &PairwiseSidKey,
        op: PairwiseTamperOp,
    ) -> PairwiseTamperOutcome {
        self.tamper(&sid_key(key), op)
    }
}

fn counts(report: &TableRun) -> (usize, usize) {
    (report.executed(), report.failed())
}

#[test]
fn every_table_passes_on_the_correct_fake() {
    // 値の一意の制約を足した実装も正しい実装として合格する。
    for unique_values in [false, true] {
        let make = || Fake {
            unique_values,
            ..Fake::default()
        };
        for (table, expected) in [
            (cases::<Fake>(), 3),
            (use_order_cases::<Fake>(), 1),
            (tamper_cases::<Fake>(), 1),
        ] {
            let report = block_on(run_cases("fake", make, &table));
            assert_eq!(
                counts(&report),
                (expected, 0),
                "{unique_values}: {report:?}"
            );
        }
    }
}

#[test]
fn tamper_case_fails_when_changes_are_applied() {
    let make = || Fake {
        allow_change: true,
        ..Fake::default()
    };
    let report = block_on(run_cases("fake", make, &tamper_cases()));
    assert_eq!(counts(&report), (1, 1), "{report:?}");
}

/// (b) の形（2 インスタンス相当）を、同じ保存先を 2 回渡して確かめる。
#[test]
fn two_instances_share_one_winner() {
    for target in PairwiseTarget::ALL {
        let store = Fake::default();
        let key = target.key(1);
        let candidate = |instance, conn| candidate_of(1, instance, conn);
        let tally = block_on(race_obtain(&[&store, &store], 32, &key, 0, candidate, 1));
        assert_eq!(judge_processes(&tally), Ok(()), "{}", target.label());
    }
}

#[test]
fn race_without_participants_is_a_failure() {
    let store = Fake::default();
    let key = PairwiseTarget::SidSession.key(1);
    let candidate = |instance, conn| candidate_of(1, instance, conn);
    let none: [&Fake; 0] = [];
    for tally in [
        block_on(race_obtain(&none, 32, &key, 0, candidate, 1)),
        block_on(race_obtain(&[&store], 0, &key, 0, candidate, 1)),
        block_on(race_obtain(&[&store], 32, &key, 2, candidate, 1)),
    ] {
        assert_eq!((tally.calls(), tally.failed()), (0, 1));
        assert!(judge_processes(&tally).is_err());
    }
}

#[test]
fn judge_rejects_missing_participation_extra_inserts_mismatches_and_failures() {
    let merged = |a: ObtainTally, b: ObtainTally| {
        let mut t = a;
        t.merge(&b);
        t
    };
    let first = |inserted, already, failed, mismatched| {
        let winner = Some((0, 0));
        ObtainTally::for_process(0, 32, inserted, already, failed, mismatched, winner)
    };
    let second = |inserted, already| ObtainTally::for_process(1, 32, inserted, already, 0, 0, None);
    assert_eq!(
        judge_processes(&merged(first(1, 31, 0, 0), second(0, 32))),
        Ok(())
    );
    for bad in [
        first(1, 31, 0, 0),
        merged(first(1, 31, 0, 0), second(1, 31)),
        merged(first(0, 32, 0, 0), second(0, 32)),
        merged(first(1, 31, 0, 1), second(0, 32)),
        merged(first(1, 30, 1, 0), second(0, 32)),
        merged(first(1, 30, 0, 0), second(0, 32)),
    ] {
        assert!(judge_processes(&bad).is_err(), "{bad:?}");
    }
    let empty = ObtainTally::default();
    assert!(judge_single_insert(&empty, 0, 0).is_err());
}

/// `pairwise_id` の全ての表を入口で流す（TASK-718 2/10）。
#[test]
fn the_suite_entry_passes() {
    block_on(fandhe_auth_db_tests::suite::pairwise_id(
        "fake",
        Fake::default,
    ));
}
