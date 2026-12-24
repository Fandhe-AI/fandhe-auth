//! pairwise の `sub`・`sid` の保存を壊した実装のモデル（TASK-707 7/8。AUDB-72・AUDB-2・AUDB-4・AUDB-6）。
//!
//! 変異 ID は仮称で人の確認待ち（spec にこの領域の変異 ID は無い。ACPT-7）。
//! 模擬の保存の結果は検知の根拠にしない。本命は adapter-pg の `pairwise_id_mutation_pg`・`pairwise_id_multiprocess_pg`。
//! どの変異も DB の誤りを返さない（誤りだけの不合格は検知に数えない）。

use super::frame::{Detection, Mutant, MutationSummary, Shape, run_mutant};
use super::{block_on, yield_once};
use fandhe_auth_core::db_contract::{
    ObtainOutcome, ObtainedSid, ObtainedSub, PairwiseIdStore, PairwiseSectorKind, PairwiseSid,
    PairwiseSidKey, PairwiseSub, PairwiseSubKey, SidLineageKind, StoreError,
};
use fandhe_auth_db_tests::contract::pairwise_id::race::{
    candidate_of, judge_single_insert, race_obtain,
};
use fandhe_auth_db_tests::contract::pairwise_id::use_order::use_order_cases;
use fandhe_auth_db_tests::contract::pairwise_id::{PairwiseIdReadBack, PairwiseTarget, cases};
use fandhe_auth_db_tests::runner::{Case, run_cases};
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Control,
    /// 読む往復と、条件なしに上書きする往復に分ける。
    Split,
    /// 一意の制約が無く、有無の確認の後に再確認せず行を足す。
    DropUnique,
    /// 保存済みでも呼び出し元の候補を返す。
    OwnCandidate,
    /// 保存済みの値を候補で上書きする。
    Overwrite,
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

/// 重複行を表せる模擬の保存。往復 1 回ごとに順を譲り、lock は await の向こうへ持ち越さない。
struct Sim {
    mode: Mode,
    rows: Mutex<Vec<(Key, String)>>,
}

fn sim(mode: Mode) -> Sim {
    Sim {
        mode,
        rows: Mutex::new(Vec::new()),
    }
}

impl Sim {
    async fn round_trip<T>(&self, f: impl FnOnce(&mut Vec<(Key, String)>) -> T + Send) -> T {
        yield_once().await;
        f(&mut self.rows.lock().expect("rows"))
    }

    async fn put(&self, key: Key, candidate: String) -> (String, ObtainOutcome) {
        let mode = self.mode;
        match mode {
            Mode::Split | Mode::DropUnique => {
                let seen = self.round_trip(|rows| first(rows, &key)).await;
                if let Some(stored) = seen {
                    return (stored, ObtainOutcome::AlreadyStored);
                }
                let value = candidate.clone();
                self.round_trip(move |rows| match rows.iter_mut().find(|(k, _)| *k == key) {
                    Some(row) if mode == Mode::Split => row.1 = value,
                    _ => rows.push((key, value)),
                })
                .await;
                (candidate, ObtainOutcome::Inserted)
            }
            Mode::Control | Mode::OwnCandidate | Mode::Overwrite => {
                self.round_trip(move |rows| {
                    let Some(row) = rows.iter_mut().find(|(k, _)| *k == key) else {
                        rows.push((key, candidate.clone()));
                        return (candidate, ObtainOutcome::Inserted);
                    };
                    if mode == Mode::Overwrite {
                        row.1 = candidate.clone();
                    }
                    let value = match mode {
                        Mode::Control => row.1.clone(),
                        _ => candidate,
                    };
                    (value, ObtainOutcome::AlreadyStored)
                })
                .await
            }
        }
    }

    async fn get(&self, key: Key) -> Option<String> {
        self.round_trip(move |rows| first(rows, &key)).await
    }

    async fn count(&self, key: Key) -> u64 {
        self.round_trip(move |rows| rows.iter().filter(|(k, _)| *k == key).count() as u64)
            .await
    }
}

fn first(rows: &[(Key, String)], key: &Key) -> Option<String> {
    rows.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
}

impl PairwiseIdStore for Sim {
    async fn obtain_pairwise_sub(
        &self,
        key: &PairwiseSubKey,
        candidate: &PairwiseSub,
        _: i64,
    ) -> Result<ObtainedSub, StoreError> {
        let (value, outcome) = self.put(sub_key(key), candidate.as_str().to_owned()).await;
        let value = PairwiseSub::new(value).ok_or(StoreError::Unknown)?;
        Ok(ObtainedSub::new(value, outcome))
    }

    async fn find_pairwise_sub(
        &self,
        key: &PairwiseSubKey,
    ) -> Result<Option<PairwiseSub>, StoreError> {
        Ok(self.get(sub_key(key)).await.and_then(PairwiseSub::new))
    }

    async fn obtain_pairwise_sid(
        &self,
        key: &PairwiseSidKey,
        candidate: &PairwiseSid,
        _: i64,
    ) -> Result<ObtainedSid, StoreError> {
        let (value, outcome) = self.put(sid_key(key), candidate.as_str().to_owned()).await;
        let value = PairwiseSid::new(value).ok_or(StoreError::Unknown)?;
        Ok(ObtainedSid::new(value, outcome))
    }

    async fn find_pairwise_sid(
        &self,
        key: &PairwiseSidKey,
    ) -> Result<Option<PairwiseSid>, StoreError> {
        Ok(self.get(sid_key(key)).await.and_then(PairwiseSid::new))
    }
}

impl PairwiseIdReadBack for Sim {
    async fn count_sub_rows(&self, key: &PairwiseSubKey) -> Result<u64, StoreError> {
        Ok(self.count(sub_key(key)).await)
    }

    async fn count_sid_rows(&self, key: &PairwiseSidKey) -> Result<u64, StoreError> {
        Ok(self.count(sid_key(key)).await)
    }
}

/// (a)(d)(e) と (c) のケース表。
fn table() -> Vec<Case<Sim>> {
    let mut table = cases::<Sim>();
    table.extend(use_order_cases::<Sim>());
    table
}

const CONCURRENT: &str = "AUDB-72/concurrent-first";
const KEEPS: &str = "AUDB-72/keeps-first-value";
const SAVED: &str = "AUDB-72/saved-before-use";

/// 変異と、不合格になるケースごとの理由に含まれる語（表の順）。
type Expected = &'static [(&'static str, &'static str)];

const INSERTED_ONLY: Expected = &[(CONCURRENT, "inserted=")];
const VALUE_BROKEN: Expected = &[
    (CONCURRENT, "mismatched="),
    (KEEPS, "value matches=false"),
    (SAVED, "not the first stored value"),
];

const fn mutant(id: &'static str, shape: Shape, targets: &'static [&'static str]) -> Mutant {
    Mutant { id, shape, targets }
}

const MUTANTS: [(Mutant, Mode, Expected); 4] = [
    (
        mutant("audb72-split", Shape::SplitReadThenWrite, &[CONCURRENT]),
        Mode::Split,
        INSERTED_ONLY,
    ),
    (
        mutant(
            "audb72-drop-unique",
            Shape::DropsPairUniqueness,
            &[CONCURRENT],
        ),
        Mode::DropUnique,
        INSERTED_ONLY,
    ),
    (
        mutant(
            "audb72-own-candidate",
            Shape::ReturnsOwnCandidate,
            &[CONCURRENT, KEEPS, SAVED],
        ),
        Mode::OwnCandidate,
        VALUE_BROKEN,
    ),
    (
        mutant(
            "audb72-overwrite",
            Shape::OverwritesFirstValue,
            &[CONCURRENT, KEEPS, SAVED],
        ),
        Mode::Overwrite,
        VALUE_BROKEN,
    ),
];

fn detect(m: &Mutant, mode: Mode) -> Detection {
    block_on(run_mutant(
        ("control", || sim(Mode::Control), &table()),
        (m, move || sim(mode), &table()),
    ))
}

#[test]
fn control_passes_the_tables_and_is_undetected_as_a_mutant() {
    let report = block_on(run_cases("control", || sim(Mode::Control), &table()));
    assert_eq!((report.executed(), report.failed()), (4, 0), "{report:?}");
    let detection = detect(&MUTANTS[0].0, Mode::Control);
    assert_eq!(detection, Detection::Undetected { failed: vec![] });
}

#[test]
fn every_mutant_fails_exactly_the_expected_cases() {
    let mut summary = MutationSummary::default();
    for (m, mode, expected) in MUTANTS {
        let report = block_on(run_cases(m.id, move || sim(mode), &table()));
        let failed: Vec<_> = report
            .outcomes
            .iter()
            .filter_map(|o| o.failure.as_deref().map(|f| (o.id, f)))
            .collect();
        assert_eq!(failed.len(), expected.len(), "{}: {failed:?}", m.id);
        for ((id, failure), (want_id, word)) in failed.iter().zip(expected) {
            assert_eq!(id, want_id, "{}", m.id);
            assert!(failure.contains(word), "{}: {failure}", m.id);
        }
        summary.push(&m, detect(&m, mode));
    }
    assert_eq!((summary.executed(), summary.undetected()), (4, 0));
}

/// ケースは最初の不合格で止まるため、対象の 4 種は同時の初回を別々に流して確かめる。
#[test]
fn every_mutant_is_rejected_for_every_target() {
    let modes = std::iter::once(Mode::Control).chain(MUTANTS.iter().map(|(_, mode, _)| *mode));
    for mode in modes {
        for target in PairwiseTarget::ALL {
            let store = sim(mode);
            let key = target.key(1);
            let candidate = |_, conn| candidate_of(1, 0, conn);
            let tally = block_on(race_obtain(&[&store], 64, &key, 0, candidate, 1));
            let verdict = judge_single_insert(&tally, 1, 64);
            assert_eq!(tally.failed(), 0, "{mode:?} {}", target.label());
            assert_eq!(
                verdict.is_ok(),
                mode == Mode::Control,
                "{mode:?} {}: {verdict:?}",
                target.label()
            );
        }
    }
}
