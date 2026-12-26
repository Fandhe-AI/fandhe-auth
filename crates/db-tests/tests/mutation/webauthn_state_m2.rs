//! 変異 M2-1・M2-2: WebAuthn state の消費を壊した実装（TASK-588 4/4。ADB-2・AUDB-9・AUDB-16）。
//!
//! M2-1 は「読んでから無条件に更新」の 2 往復に分け、同時の消費で破れる。
//! M2-2 は期限の比較を `<=` にし、期限ちょうどの消費が成功する。
//! 模擬の保存は往復ごとに順を譲り、結果は毎回同じになる（AUDB-15）。不合格の理由に ID・本体の値を入れない（SECR-23〜27）。

use super::block_on;
use super::frame::{Detection, Mutant, MutationSummary, Shape, run_mutant};
use super::yield_once;
use fandhe_auth_core::db_contract::{
    Rejection, StoreError, WebauthnState, WebauthnStateId, WebauthnStatePayload, WebauthnStateStore,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::Future;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

type Rows = HashMap<Vec<u8>, (WebauthnState, bool)>;
type Consumed = Result<Option<WebauthnState>, StoreError>;

/// 模擬の保存。往復 1 回ごとに順を譲り、往復の中は原子的に適用する。
#[derive(Default)]
struct SimStates {
    rows: Mutex<Rows>,
    round_trips: AtomicUsize,
}

impl SimStates {
    /// 往復 1 回。lock は await の向こうへ持ち越さない。
    async fn round_trip<T>(&self, f: impl FnOnce(&mut Rows) -> T + Send) -> T {
        self.round_trips.fetch_add(1, Ordering::SeqCst);
        yield_once().await;
        f(&mut self.rows.lock().unwrap())
    }

    fn round_trips(&self) -> usize {
        self.round_trips.load(Ordering::SeqCst)
    }

    async fn issue(&self, state: &WebauthnState) -> Result<(), StoreError> {
        let key = state.id().as_bytes().to_vec();
        let state = state.clone();
        self.round_trip(move |rows| {
            if let Entry::Vacant(e) = rows.entry(key) {
                e.insert((state, false));
                Ok(())
            } else {
                Err(StoreError::Rejected(Rejection::AlreadyRegistered))
            }
        })
        .await
    }
}

/// 消費の判定の比較。`inclusive` が真なら `now <= exp` を有効とする（M2-2）。
fn decide(
    row: Option<&(WebauthnState, bool)>,
    now_ms: i64,
    inclusive: bool,
) -> Result<WebauthnState, Consumed> {
    match row {
        None => Err(Ok(None)),
        Some((_, true)) => Err(Err(StoreError::Rejected(Rejection::AlreadyConsumed))),
        Some((s, false)) => {
            let valid = if inclusive {
                now_ms <= s.expires_at_ms()
            } else {
                now_ms < s.expires_at_ms()
            };
            if valid {
                Ok(s.clone())
            } else {
                Err(Err(StoreError::Rejected(Rejection::Expired)))
            }
        }
    }
}

/// 1 往復で判定と消費済みへの更新を行う。`inclusive` が真なら M2-2。
struct AtomicStates {
    sim: SimStates,
    inclusive: bool,
}

impl WebauthnStateStore for AtomicStates {
    fn issue_webauthn_state(
        &self,
        state: &WebauthnState,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.sim.issue(state)
    }

    fn consume_webauthn_state(
        &self,
        id: &WebauthnStateId,
        now_ms: i64,
    ) -> impl Future<Output = Consumed> + Send {
        let key = id.as_bytes().to_vec();
        let inclusive = self.inclusive;
        async move {
            self.sim
                .round_trip(
                    move |rows| match decide(rows.get(&key), now_ms, inclusive) {
                        Ok(s) => {
                            if let Some(row) = rows.get_mut(&key) {
                                row.1 = true;
                            }
                            Ok(Some(s))
                        }
                        Err(r) => r,
                    },
                )
                .await
        }
    }
}

/// 変異 M2-1（`Shape::SplitReadThenWrite`）。読む往復と、条件なしに消費済みへ書く往復の 2 つに分ける。
struct M21States(SimStates);

impl WebauthnStateStore for M21States {
    fn issue_webauthn_state(
        &self,
        state: &WebauthnState,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.0.issue(state)
    }

    fn consume_webauthn_state(
        &self,
        id: &WebauthnStateId,
        now_ms: i64,
    ) -> impl Future<Output = Consumed> + Send {
        let key = id.as_bytes().to_vec();
        async move {
            let k = key.clone();
            let read = self
                .0
                .round_trip(move |rows| decide(rows.get(&k), now_ms, false))
                .await;
            match read {
                Err(r) => r,
                Ok(s) => {
                    self.0
                        .round_trip(move |rows| {
                            if let Some(row) = rows.get_mut(&key) {
                                row.1 = true;
                            }
                        })
                        .await;
                    Ok(Some(s))
                }
            }
        }
    }
}

const M2_1: Mutant = Mutant {
    id: "M2-1",
    shape: Shape::SplitReadThenWrite,
    targets: &["ADB-2"],
};

const M2_2: Mutant = Mutant {
    id: "M2-2",
    shape: Shape::InclusiveExpiry,
    targets: &["ADB-2"],
};

fn atomic() -> AtomicStates {
    AtomicStates {
        sim: SimStates::default(),
        inclusive: false,
    }
}

fn m2_1() -> M21States {
    M21States(SimStates::default())
}

fn m2_2() -> AtomicStates {
    AtomicStates {
        sim: SimStates::default(),
        inclusive: true,
    }
}

fn state(tag: u8, exp: i64) -> WebauthnState {
    WebauthnState::new(
        WebauthnStateId::new(vec![tag; 32]).expect("id"),
        exp,
        WebauthnStatePayload::new(vec![tag]).expect("payload"),
    )
}

/// 変異に契約表を流した報告。落ちたケースの位置（[0] 同時消費、[1] 期限の境界）を見る。
fn report<S: WebauthnStateStore>(factory: impl Fn() -> S) -> TableRun {
    block_on(run_cases("m", factory, &contract::webauthn_state::cases()))
}

fn failed_positions(r: &TableRun) -> Vec<usize> {
    r.outcomes()
        .iter()
        .enumerate()
        .filter(|(_, o)| o.failure().is_some())
        .map(|(i, _)| i)
        .collect()
}

fn detect<M: WebauthnStateStore>(m: &Mutant, factory: impl Fn() -> M) -> Detection {
    block_on(run_mutant(
        ("atomic", atomic, &contract::webauthn_state::cases()),
        (m, factory, &contract::webauthn_state::cases()),
    ))
}

#[test]
fn m2_1_is_detected_by_concurrent_case_only() {
    assert_eq!(
        detect(&M2_1, m2_1),
        Detection::Detected {
            failed: vec!["ADB-2"]
        }
    );
    assert_eq!(failed_positions(&report(m2_1)), vec![0]);
}

#[test]
fn m2_2_is_detected_by_boundary_case_only() {
    assert_eq!(
        detect(&M2_2, m2_2),
        Detection::Detected {
            failed: vec!["ADB-2"]
        }
    );
    assert_eq!(failed_positions(&report(m2_2)), vec![1]);
}

#[test]
fn atomic_as_mutant_is_undetected() {
    assert_eq!(
        detect(&M2_1, atomic),
        Detection::Undetected { failed: vec![] }
    );
}

#[test]
fn atomic_passes_contract_table() {
    let r = report(atomic);
    assert_eq!((r.executed(), r.failed()), (2, 0));
}

#[test]
fn m2_1_is_correct_sequentially() {
    let s = m2_1();
    block_on(s.issue_webauthn_state(&state(1, 1_000))).expect("issue");
    block_on(s.issue_webauthn_state(&state(2, 1_000))).expect("issue");
    let id = WebauthnStateId::new(vec![1; 32]).expect("id");
    let before = s.0.round_trips();
    assert!(matches!(
        block_on(s.consume_webauthn_state(&id, 999)),
        Ok(Some(_))
    ));
    assert_eq!(s.0.round_trips() - before, 2);
    assert!(matches!(
        block_on(s.consume_webauthn_state(&id, 999)),
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    ));
    let id2 = WebauthnStateId::new(vec![2; 32]).expect("id");
    assert!(matches!(
        block_on(s.consume_webauthn_state(&id2, 1_000)),
        Err(StoreError::Rejected(Rejection::Expired))
    ));
}

#[test]
fn atomic_uses_one_round_trip_per_consume() {
    let s = atomic();
    block_on(s.issue_webauthn_state(&state(1, 1_000))).expect("issue");
    let id = WebauthnStateId::new(vec![1; 32]).expect("id");
    let before = s.sim.round_trips();
    assert!(matches!(
        block_on(s.consume_webauthn_state(&id, 999)),
        Ok(Some(_))
    ));
    assert_eq!(s.sim.round_trips() - before, 1);
}

#[test]
fn m2_2_accepts_exact_expiry() {
    let s = m2_2();
    block_on(s.issue_webauthn_state(&state(1, 1_000))).expect("issue");
    let id = WebauthnStateId::new(vec![1; 32]).expect("id");
    assert!(matches!(
        block_on(s.consume_webauthn_state(&id, 1_000)),
        Ok(Some(_))
    ));
}

#[test]
fn summary_records_m2_1_and_m2_2() {
    let mut summary = MutationSummary::default();
    summary.push(&M2_1, detect(&M2_1, m2_1));
    summary.push(&M2_2, detect(&M2_2, m2_2));
    assert_eq!(summary.executed(), 2);
    assert_eq!(summary.undetected(), 0);
}
