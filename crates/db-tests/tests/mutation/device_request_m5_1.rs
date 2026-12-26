//! 変異 M5-1: 遷移の更新から「前の状態」の条件を外し、どの状態からも書き換えられる実装
//! （TASK-591 4/4。ADB-5・AUDB-13）。本物の契約ケース表 `ADB-5` を流して検知を確かめる。
//!
//! 期限の条件と保存されていない ID の扱いは対照と同じに残し、欠けるのは前の状態の条件だけにする。
//! 模擬の保存は往復ごとに 1 回順を譲り、`join_all` が決まった順で回すので結果は毎回同じになる（AUDB-15）。
//! 不合格の理由には固定の文言だけを入れ、ID を入れない（SECR-23〜27）。

use super::block_on;
use super::frame::{Detection, Mutant, MutationSummary, Shape, run_mutant};
use super::yield_once;
use fandhe_auth_core::db_contract::{
    DeviceRequestId, DeviceRequestState as S, DeviceRequestStep as T, DeviceRequestStore,
    NewDeviceRequest, Rejection, StoreError,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::Future;
use std::sync::Mutex;

/// 模擬の保存。往復 1 回ごとに順を譲り、往復の中は原子的に適用する。
#[derive(Default)]
struct SimRequests {
    rows: Mutex<HashMap<Vec<u8>, (S, i64)>>,
}

impl SimRequests {
    /// 往復 1 回。lock は await の向こうへ持ち越さない。
    async fn round_trip<R>(
        &self,
        f: impl FnOnce(&mut HashMap<Vec<u8>, (S, i64)>) -> R + Send,
    ) -> R {
        yield_once().await;
        f(&mut self.rows.lock().unwrap())
    }
}

/// 遷移表から導く、種類ごとの元の状態と次の状態。
fn edge(step: T) -> (S, S) {
    S::ALL
        .into_iter()
        .filter(|s| *s != S::Expired)
        .find_map(|s| s.after(step).map(|n| (s, n)))
        .expect("edge")
}

/// 対照と変異の差は `drop_prev_state` だけ。
struct Requests {
    sim: SimRequests,
    drop_prev_state: bool,
}

impl Requests {
    async fn transition(&self, id: Vec<u8>, now: i64, step: T) -> Result<(), StoreError> {
        let (from, to) = edge(step);
        let drop_prev = self.drop_prev_state;
        let key = id.clone();
        let done = self
            .sim
            .round_trip(move |rows| match rows.get_mut(&key) {
                Some((state, exp)) if now < *exp && (drop_prev || *state == from) => {
                    *state = to;
                    true
                }
                _ => false,
            })
            .await;
        if done {
            return Ok(());
        }
        let row = self
            .sim
            .round_trip(move |rows| rows.get(&id).copied())
            .await;
        Err(StoreError::Rejected(match row {
            Some((s, exp)) if !s.is_terminal() && now >= exp => Rejection::Expired,
            _ => Rejection::AlreadyConsumed,
        }))
    }
}

impl DeviceRequestStore for Requests {
    fn start_device_request(
        &self,
        r: &NewDeviceRequest,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let id = r.id().as_bytes().to_vec();
        let exp = r.expires_at_ms();
        async move {
            self.sim
                .round_trip(move |rows| match rows.entry(id) {
                    Entry::Occupied(_) => Err(StoreError::Rejected(Rejection::AlreadyRegistered)),
                    Entry::Vacant(e) => {
                        e.insert((S::Pending, exp));
                        Ok(())
                    }
                })
                .await
        }
    }

    fn insert_unique_user_code(
        &self,
        _: &NewDeviceRequest,
        _: &fandhe_auth_core::db_contract::UserCodeHmac,
        _: i64,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        // 試験専用: この表では流さない。成否不明は失敗として扱う
        std::future::ready(Err(StoreError::Unknown))
    }
    fn approve_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.transition(id.as_bytes().to_vec(), now_ms, T::Approve)
    }

    fn deny_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.transition(id.as_bytes().to_vec(), now_ms, T::Deny)
    }

    fn exchange_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.transition(id.as_bytes().to_vec(), now_ms, T::Exchange)
    }

    fn device_request_state(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<S>, StoreError>> + Send {
        let key = id.as_bytes().to_vec();
        async move {
            let row = self
                .sim
                .round_trip(move |rows| rows.get(&key).copied())
                .await;
            Ok(row.map(|(s, exp)| {
                if !s.is_terminal() && now_ms >= exp {
                    S::Expired
                } else {
                    s
                }
            }))
        }
    }
}

const M5_1: Mutant = Mutant {
    id: "M5-1",
    shape: Shape::DropsStateCondition,
    targets: &["ADB-5"],
};

/// 対照。前の状態・期限の条件つきの 1 文の更新に当たる。
fn conditional() -> Requests {
    Requests {
        sim: SimRequests::default(),
        drop_prev_state: false,
    }
}

/// 変異 M5-1。前の状態の条件だけを外す。
fn m5_1() -> Requests {
    Requests {
        sim: SimRequests::default(),
        drop_prev_state: true,
    }
}

fn id(n: u8) -> DeviceRequestId {
    DeviceRequestId::new(vec![n; 32]).expect("request id")
}

const NOW: i64 = 1_700_000_000_000;

fn new_req(n: u8) -> NewDeviceRequest {
    NewDeviceRequest::new(id(n), NOW + 300_000)
}

fn detect() -> Detection {
    block_on(run_mutant(
        (
            "conditional",
            conditional,
            &contract::device_request::cases(),
        ),
        (&M5_1, m5_1, &contract::device_request::cases()),
    ))
}

fn failed_positions(r: &TableRun) -> Vec<usize> {
    (0..r.executed())
        .filter(|i| r.outcomes()[*i].failure().is_some())
        .collect()
}

#[test]
fn m5_1_is_detected_by_adb_5() {
    assert!(matches!(detect(), Detection::Detected { .. }));
}

#[test]
fn m5_1_fails_every_case_of_the_table() {
    let r = block_on(run_cases("m5-1", m5_1, &contract::device_request::cases()));
    assert_eq!(r.executed(), 4);
    assert_eq!(failed_positions(&r), vec![0, 1, 2, 3]);
}

#[test]
fn conditional_store_as_mutant_is_undetected() {
    let d = block_on(run_mutant(
        (
            "conditional",
            conditional,
            &contract::device_request::cases(),
        ),
        (&M5_1, conditional, &contract::device_request::cases()),
    ));
    assert_eq!(d, Detection::Undetected { failed: vec![] });
}

#[test]
fn conditional_store_passes_contract_table() {
    let r = block_on(run_cases(
        "conditional",
        conditional,
        &contract::device_request::cases(),
    ));
    assert_eq!((r.executed(), r.failed()), (4, 0));
}

#[test]
fn m5_1_still_works_on_the_happy_path() {
    let s = m5_1();
    assert_eq!(block_on(s.start_device_request(&new_req(1))), Ok(()));
    assert_eq!(block_on(s.approve_device_request(&id(1), NOW)), Ok(()));
    assert_eq!(block_on(s.exchange_device_request(&id(1), NOW)), Ok(()));
    assert_eq!(
        block_on(s.device_request_state(&id(1), NOW)),
        Ok(Some(S::Exchanged))
    );
}

#[test]
fn m5_1_allows_reverse_sequentially() {
    let s = m5_1();
    assert_eq!(block_on(s.start_device_request(&new_req(1))), Ok(()));
    assert_eq!(block_on(s.deny_device_request(&id(1), NOW)), Ok(()));
    assert_eq!(block_on(s.approve_device_request(&id(1), NOW)), Ok(()));
    assert_eq!(block_on(s.exchange_device_request(&id(1), NOW)), Ok(()));
    assert_eq!(block_on(s.deny_device_request(&id(1), NOW)), Ok(()));
    let c = conditional();
    assert_eq!(block_on(c.start_device_request(&new_req(1))), Ok(()));
    assert_eq!(block_on(c.deny_device_request(&id(1), NOW)), Ok(()));
    assert_eq!(
        block_on(c.approve_device_request(&id(1), NOW)),
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    );
}

#[test]
fn summary_records_m5_1() {
    let mut summary = MutationSummary::default();
    summary.push(&M5_1, detect());
    assert_eq!(summary.executed(), 1);
    assert_eq!(summary.undetected(), 0);
}
