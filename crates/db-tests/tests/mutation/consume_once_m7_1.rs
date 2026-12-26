//! 変異 M7-1 のモデル〔モック〕: 一度だけの消費の条件を外し、プロセスの中のロックだけで守る形（AUDB-15。ADB-7）。
//!
//! 共有の模擬の保存を DB に見立て、別のインスタンスを別プロセスに見立てる。判定と枠がこの形の変異を落とせることの
//! 自己試験にとどまり、M7-1 の検知の根拠にしない。本命は複数の OS プロセスから参照実装に当てる試験
//! （`crates/adapter-pg/tests/consume_once_multiprocess_pg.rs`）。メモリの実装は区別できないので適用不能（PoC-15・PoC-16）。
//! 結果は毎回同じ（`join_all` が決まった順で回す）。不合格の理由は件数だけ（SECR-23〜27）。

use super::block_on;
use super::frame::{Detection, Mutant, MutationSummary, Shape, run_mutant};
use super::yield_once;
use fandhe_auth_core::db_contract::{
    Rejection, StoreError, WebauthnState, WebauthnStateId, WebauthnStatePayload, WebauthnStateStore,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::contract::consume_once::{
    AttemptOp, CONNECTIONS_PER_PROCESS, ConsumeOnceTarget, classify_state, judge_exactly_one,
    race_consume_attempts,
};
use fandhe_auth_db_tests::runner::{Case, CaseFuture, run_cases};
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;

const EXPIRES: i64 = 1_000_000;
const NOW: i64 = 1_000;
const ONE_PROCESS: &str = "AUDB-15/one-process";

type Rows = HashMap<Vec<u8>, (WebauthnState, bool)>;
type Consumed = Result<Option<WebauthnState>, StoreError>;

/// 共有の模擬の保存。往復 1 回ごとに順を譲り、往復の中は原子的に適用する。
#[derive(Default)]
struct Sim(Mutex<Rows>);

impl Sim {
    async fn round_trip<T>(&self, f: impl FnOnce(&mut Rows) -> T + Send) -> T {
        yield_once().await;
        f(&mut self.0.lock().unwrap())
    }
}

/// プロセスの中のロックの取得。取れるまで順を譲る。
struct Held<'a>(&'a AtomicBool);

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

async fn hold(flag: &AtomicBool) -> Held<'_> {
    std::future::poll_fn(|cx| {
        if flag
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            Poll::Ready(())
        } else {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
    Held(flag)
}

/// 1 つの「プロセス」。ロックはインスタンスごとで、保存は共有。`m7_1` が真なら変異。
struct Instance {
    sim: Arc<Sim>,
    lock: AtomicBool,
    m7_1: bool,
}

impl Instance {
    fn new(sim: &Arc<Sim>, m7_1: bool) -> Self {
        Self {
            sim: Arc::clone(sim),
            lock: AtomicBool::new(false),
            m7_1,
        }
    }
}

fn decide(row: Option<&(WebauthnState, bool)>, now_ms: i64) -> Result<WebauthnState, Consumed> {
    match row {
        None => Err(Ok(None)),
        Some((_, true)) => Err(Err(StoreError::Rejected(Rejection::AlreadyConsumed))),
        Some((s, false)) if now_ms < s.expires_at_ms() => Ok(s.clone()),
        Some(_) => Err(Err(StoreError::Rejected(Rejection::Expired))),
    }
}

impl WebauthnStateStore for Instance {
    fn issue_webauthn_state(
        &self,
        state: &WebauthnState,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let key = state.id().as_bytes().to_vec();
        let state = state.clone();
        async move {
            self.sim
                .round_trip(move |rows| match rows.entry(key) {
                    Entry::Vacant(e) => {
                        e.insert((state, false));
                        Ok(())
                    }
                    Entry::Occupied(_) => Err(StoreError::Rejected(Rejection::AlreadyRegistered)),
                })
                .await
        }
    }

    fn consume_webauthn_state(
        &self,
        id: &WebauthnStateId,
        now_ms: i64,
    ) -> impl Future<Output = Consumed> + Send {
        let key = id.as_bytes().to_vec();
        async move {
            if !self.m7_1 {
                return self
                    .sim
                    .round_trip(move |rows| match decide(rows.get(&key), now_ms) {
                        Ok(s) => {
                            if let Some(row) = rows.get_mut(&key) {
                                row.1 = true;
                            }
                            Ok(Some(s))
                        }
                        Err(r) => r,
                    })
                    .await;
            }
            // M7-1: 読む往復の後に、条件なしで消費済みへ書く往復。重なりはインスタンスのロックだけで防ぐ。
            let _held = hold(&self.lock).await;
            let k = key.clone();
            let read = self
                .sim
                .round_trip(move |rows| decide(rows.get(&k), now_ms))
                .await;
            match read {
                Err(r) => r,
                Ok(s) => {
                    self.sim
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

/// 2 つのインスタンス（2 プロセスに見立てる）。保存は共有。
struct Pair {
    a: Instance,
    b: Instance,
}

fn pair(m7_1: bool) -> Pair {
    let sim = Arc::new(Sim::default());
    Pair {
        a: Instance::new(&sim, m7_1),
        b: Instance::new(&sim, m7_1),
    }
}

/// SECR-23・SECR-26: 秘密値扱いの payload は固定のバイト列にせず、試験の実行ごとに生成する。
/// 標準ライブラリの `RandomState`（プロセスごとの乱数の種）から作り、新しい依存を足さない。
fn runtime_payload() -> Vec<u8> {
    use std::hash::{BuildHasher, RandomState};
    RandomState::new()
        .hash_one(b"consume-once-m7-1")
        .to_be_bytes()
        .to_vec()
}

async fn race(p: &Pair, procs: [&Instance; 2]) -> Result<(), String> {
    let id = WebauthnStateId::new(vec![7; 32]).expect("id");
    let state = WebauthnState::new(
        id.clone(),
        EXPIRES,
        WebauthnStatePayload::new(runtime_payload()).expect("payload"),
    );
    p.a.issue_webauthn_state(&state)
        .await
        .map_err(|_| "prepare failed".to_owned())?;
    let tally = race_consume_attempts(
        &procs,
        CONNECTIONS_PER_PROCESS,
        |inst: &Instance, _, _| -> AttemptOp<'_> {
            let id = id.clone();
            Box::pin(async move { classify_state(&inst.consume_webauthn_state(&id, NOW).await) })
        },
    )
    .await;
    judge_exactly_one(ConsumeOnceTarget::State, &tally)
}

fn across_instances(p: &Pair) -> CaseFuture<'_> {
    Box::pin(race(p, [&p.a, &p.b]))
}

fn within_one_instance(p: &Pair) -> CaseFuture<'_> {
    Box::pin(race(p, [&p.a, &p.a]))
}

fn table() -> Vec<Case<Pair>> {
    vec![
        Case {
            id: ConsumeOnceTarget::State.case_id(),
            run: across_instances,
        },
        Case {
            id: ONE_PROCESS,
            run: within_one_instance,
        },
    ]
}

const M7_1: Mutant = Mutant {
    id: "M7-1",
    shape: Shape::ProcessLocalLockOnly,
    targets: &["ADB-7/state"],
};

fn control() -> Pair {
    pair(false)
}

fn m7_1() -> Pair {
    pair(true)
}

fn detect(factory: impl Fn() -> Pair) -> Detection {
    block_on(run_mutant(
        ("control", control, &table()),
        (&M7_1, factory, &table()),
    ))
}

#[test]
fn m7_1_is_detected_only_across_instances() {
    assert_eq!(
        detect(m7_1),
        Detection::Detected {
            failed: vec!["ADB-7/state"]
        }
    );
    let r = block_on(run_cases("m7-1", m7_1, &table()));
    let failed: Vec<_> = r
        .outcomes()
        .iter()
        .filter(|o| o.failure().is_some())
        .map(|o| o.id())
        .collect();
    assert_eq!(failed, vec!["ADB-7/state"]);
}

#[test]
fn control_passes_and_is_undetected_as_mutant() {
    let r = block_on(run_cases("control", control, &table()));
    assert_eq!((r.executed(), r.failed()), (2, 0));
    assert_eq!(detect(control), Detection::Undetected { failed: vec![] });
}

#[test]
fn m7_1_single_instance_passes_adb_2_cases() {
    let r = block_on(run_cases(
        "m7-1",
        || Instance::new(&Arc::new(Sim::default()), true),
        &contract::webauthn_state::cases(),
    ));
    assert_eq!((r.executed(), r.failed()), (2, 0));
}

#[test]
fn summary_records_m7_1() {
    let mut summary = MutationSummary::default();
    summary.push(&M7_1, detect(m7_1));
    assert_eq!((summary.executed(), summary.undetected()), (1, 0));
}
