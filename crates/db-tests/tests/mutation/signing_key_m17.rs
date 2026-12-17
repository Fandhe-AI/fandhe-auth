//! 変異 M17-1・M17-2: 署名鍵の保存の壊れ方（TASK-600 6/6。ADB-17・AUDB-24）。本物の契約ケース表を流して検知を確かめる。
//!
//! - M17-1: 退役した鍵の行を物理削除する。同じ kid を再登録できてしまう。
//! - M17-2: 方式ごとの有効な鍵の部分一意索引を外す。同時の切替で有効な鍵が複数残る。
//!
//! `fandhe-db` 向けの書き方（`alg` に UNIQUE を付けた別表）は TASK-629 の範囲（AUDB-40。移管済みで、実行は組込み先）。
//! PG の表に当てる検知の全数は TASK-627。模擬での検知は確定の範囲の拡大にも組込み先の合格にも数えない（ACPT-7）。
//! 不合格の理由には固定の文言だけを入れ、kid を入れない（SECR-23〜27）。

use super::block_on;
use super::frame::{Detection, Mutant, MutationSummary, Shape, run_mutant};
use super::{join_all, yield_once};
use fandhe_auth_core::db_contract::{
    NewSigningKey, Rejection, SigningKeyId, SigningKeyStore, StoreError,
};
use fandhe_auth_core::signing_alg::SigningAlg;
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::runner::run_cases;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Standby,
    Active,
    Retired,
}

type Row = (SigningAlg, State, Option<i64>);

/// 模擬の保存。往復 1 回ごとに順を譲り、往復の中は原子的に適用する。
#[derive(Default)]
struct SimKeys {
    rows: Mutex<HashMap<String, Row>>,
    trips: AtomicUsize,
}

impl SimKeys {
    /// 往復 1 回。lock は await の向こうへ持ち越さない。
    async fn round_trip<R>(&self, f: impl FnOnce(&mut HashMap<String, Row>) -> R + Send) -> R {
        yield_once().await;
        self.trips.fetch_add(1, Ordering::SeqCst);
        f(&mut self.rows.lock().unwrap())
    }

    fn trips(&self) -> usize {
        self.trips.load(Ordering::SeqCst)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Control,
    DeletesRetired,
    DropsActiveIndex,
}

/// 対照と変異の差は `mode` だけ。
struct Keys {
    sim: SimKeys,
    mode: Mode,
}

const ALREADY: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::AlreadyRegistered));

impl SigningKeyStore for Keys {
    fn register_signing_key(
        &self,
        key: &NewSigningKey,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let kid = key.kid().as_str().to_owned();
        let alg = key.alg();
        async move {
            self.sim
                .round_trip(move |rows| match rows.entry(kid) {
                    Entry::Occupied(_) => ALREADY,
                    Entry::Vacant(e) => {
                        e.insert((alg, State::Standby, None));
                        Ok(())
                    }
                })
                .await
        }
    }

    /// 2 往復。退役の後に挿入し、挿入が一意制約に当たれば退役を元に戻す（トランザクションの巻き戻し）。
    fn switch_active_signing_key(
        &self,
        key: &NewSigningKey,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let kid = key.kid().as_str().to_owned();
        let alg = key.alg();
        let mode = self.mode;
        async move {
            let touched = self
                .sim
                .round_trip(move |rows| {
                    let ids: Vec<String> = rows
                        .iter()
                        .filter(|(_, r)| r.0 == alg && r.1 == State::Active)
                        .map(|(k, _)| k.clone())
                        .collect();
                    let mut prev = Vec::new();
                    for id in ids {
                        let old = rows[&id];
                        if mode == Mode::DeletesRetired {
                            rows.remove(&id);
                        } else {
                            rows.insert(id.clone(), (alg, State::Retired, Some(now_ms)));
                        }
                        prev.push((id, old));
                    }
                    prev
                })
                .await;
            self.sim
                .round_trip(move |rows| {
                    let dup_kid = rows.contains_key(&kid);
                    let dup_active = mode != Mode::DropsActiveIndex
                        && rows.values().any(|r| r.0 == alg && r.1 == State::Active);
                    if dup_kid || dup_active {
                        for (id, old) in touched {
                            rows.insert(id, old);
                        }
                        ALREADY
                    } else {
                        rows.insert(kid, (alg, State::Active, None));
                        Ok(())
                    }
                })
                .await
        }
    }

    async fn active_signing_keys(&self, alg: SigningAlg) -> Result<Vec<SigningKeyId>, StoreError> {
        {
            let mut kids = self
                .sim
                .round_trip(move |rows| {
                    rows.iter()
                        .filter(|(_, r)| r.0 == alg && r.1 == State::Active)
                        .map(|(k, _)| k.clone())
                        .collect::<Vec<_>>()
                })
                .await;
            kids.sort();
            Ok(kids.into_iter().filter_map(SigningKeyId::new).collect())
        }
    }
}

const M17_1: Mutant = Mutant {
    id: "M17-1",
    shape: Shape::DeletesRetiredRow,
    targets: &["ADB-17/retired"],
};

const M17_2: Mutant = Mutant {
    id: "M17-2",
    shape: Shape::DropsActiveIndex,
    targets: &["ADB-17/concurrent-switch"],
};

fn keys(mode: Mode) -> Keys {
    Keys {
        sim: SimKeys::default(),
        mode,
    }
}

fn control() -> Keys {
    keys(Mode::Control)
}

fn m17_1() -> Keys {
    keys(Mode::DeletesRetired)
}

fn m17_2() -> Keys {
    keys(Mode::DropsActiveIndex)
}

type SwitchFuture<'a> = Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + 'a>>;

fn nk(kid: &str, alg: SigningAlg) -> NewSigningKey {
    NewSigningKey::new(SigningKeyId::new(kid.to_owned()).expect("kid"), alg)
}

fn detect(m: &Mutant, make: fn() -> Keys) -> Detection {
    block_on(run_mutant(
        ("control", control, &contract::signing_key::cases()),
        (m, make, &contract::signing_key::cases()),
    ))
}

#[test]
fn control_passes_contract_table() {
    let r = block_on(run_cases(
        "control",
        control,
        &contract::signing_key::cases(),
    ));
    assert_eq!((r.executed(), r.failed()), (3, 0));
}

#[test]
fn m17_1_is_detected() {
    assert_eq!(
        detect(&M17_1, m17_1),
        Detection::Detected {
            failed: vec!["ADB-17/retired", "ADB-17/concurrent-switch"]
        }
    );
}

#[test]
fn m17_2_is_detected() {
    assert_eq!(
        detect(&M17_2, m17_2),
        Detection::Detected {
            failed: vec!["ADB-17/concurrent-switch"]
        }
    );
}

#[test]
fn control_as_mutant_is_undetected() {
    for m in [&M17_1, &M17_2] {
        assert_eq!(detect(m, control), Detection::Undetected { failed: vec![] });
    }
}

#[test]
fn m17_2_keeps_one_active_sequentially() {
    let s = m17_2();
    let (a, b) = (nk("a", SigningAlg::Es256), nk("b", SigningAlg::Es256));
    assert_eq!(block_on(s.switch_active_signing_key(&a, 1)), Ok(()));
    assert_eq!(block_on(s.switch_active_signing_key(&b, 2)), Ok(()));
    let active = block_on(s.active_signing_keys(SigningAlg::Es256)).expect("active");
    assert_eq!(active, vec![b.kid().clone()]);
    assert_eq!(block_on(s.register_signing_key(&a)), ALREADY);
}

#[test]
fn m17_2_leaves_multiple_active_under_concurrency() {
    let s = m17_2();
    let runners: Vec<_> = (0..4)
        .map(|j| nk(&format!("k{j}"), SigningAlg::Es256))
        .collect();
    let futs: Vec<SwitchFuture<'_>> = runners
        .iter()
        .enumerate()
        .map(|(j, k)| Box::pin(s.switch_active_signing_key(k, j as i64)) as SwitchFuture<'_>)
        .collect();
    let results = block_on(join_all(futs));
    assert!(results.iter().all(|r| r.is_ok()));
    let active = block_on(s.active_signing_keys(SigningAlg::Es256)).expect("active");
    assert!(active.len() >= 2);
}

#[test]
fn m17_1_allows_reregistering_retired_kid() {
    let s = m17_1();
    let (a, b) = (nk("a", SigningAlg::Es256), nk("b", SigningAlg::Es256));
    assert_eq!(block_on(s.switch_active_signing_key(&a, 1)), Ok(()));
    assert_eq!(block_on(s.switch_active_signing_key(&b, 2)), Ok(()));
    assert_eq!(block_on(s.register_signing_key(&a)), Ok(()));
}

#[test]
fn control_switch_to_existing_kid_rolls_back() {
    let s = control();
    let (a, b) = (nk("a", SigningAlg::Es256), nk("b", SigningAlg::Es256));
    assert_eq!(block_on(s.switch_active_signing_key(&a, 1)), Ok(()));
    assert_eq!(block_on(s.register_signing_key(&b)), Ok(()));
    assert_eq!(block_on(s.switch_active_signing_key(&b, 2)), ALREADY);
    let active = block_on(s.active_signing_keys(SigningAlg::Es256)).expect("active");
    assert_eq!(active, vec![a.kid().clone()]);
}

#[test]
fn switch_uses_two_round_trips() {
    for make in [control, m17_1, m17_2] {
        let s = make();
        let a = nk("a", SigningAlg::Es256);
        assert_eq!(block_on(s.switch_active_signing_key(&a, 1)), Ok(()));
        assert_eq!(s.sim.trips(), 2);
    }
}

#[test]
fn summary_records_m17() {
    let mut summary = MutationSummary::default();
    summary.push(&M17_1, detect(&M17_1, m17_1));
    summary.push(&M17_2, detect(&M17_2, m17_2));
    assert_eq!(summary.executed(), 2);
    assert_eq!(summary.undetected(), 0);
}
