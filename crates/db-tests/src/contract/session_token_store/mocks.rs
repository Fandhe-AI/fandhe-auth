//! 契約ケースの対照と、ケースに流す模擬（試験専用。壊した実装は公開しない。`D-2026-12-24-8`）。
//! 模擬への合格は確定の根拠にしない（ACPT-7）。

mod branch;
mod delayed;
mod holding;
mod late;
mod local;
mod logout;
mod overlapping;
mod paced;
mod record;
mod subject;
mod suite_rules;
mod table;

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use fandhe_auth_client::refresh_coalesce::session_refresh::{RenewedTokens, SessionTokenStore};

use super::harness::poll_up_to;
use super::{
    EnvironmentFailed, KeySlot, SessionTokenStoreEnvironment, StoredRecord, TimePassage,
    UnconfirmedReason, Verdict,
};
use crate::suite::{SessionTokenStoreReport, interleaved_report, store_report};
use record::RefreshId;

const KEY: u32 = 1;
/// 別のセッションの key。
const SECOND_KEY: u32 = 2;
/// 一度も記録を作っていない key。
const ABSENT_KEY: u32 = 3;
/// 排他を持っている間に、別の口から見るケース。
const HELD_CASES: [&str; 4] = [
    "held mark",
    "held store",
    "held revoke",
    "held mark over time",
];
/// 対照を分けて流すスレッドの数。
const WORKERS: usize = 8;

/// ケースが記録を動かし、読み戻すための模擬の口。
trait Probe: SessionTokenStore<u32> {
    fn revoke(&self, key: u32);
    /// refresh を書き換えて記録を有効にする（世代は進み、印は消える）。
    fn login_again(&self, key: u32, refresh: RefreshId);
    fn pass_time(&self);
    /// 別の口の読み書きが保持者を待つ模擬は、環境の操作の前にここで待つ。
    async fn wait_for_holder(&self) {}
    /// 失効が効いた後の応答を遅らせる模擬は、ここで待つ。
    async fn answer_revocation(&self) {}
    /// 同じ共有の記録を指す、別のインスタンスの口。
    fn second_instance(&self) -> Self;
    /// 世代・保存中の refresh・アクセストークン・記録の有無。
    fn snapshot(&self, key: u32) -> (u64, RefreshId, RefreshId, bool);
}

async fn yield_once() {
    let mut yielded = false;
    std::future::poll_fn(move |cx| {
        if yielded {
            std::task::Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    })
    .await
}

fn block_on<T>(fut: impl Future<Output = T>) -> T {
    poll_up_to(std::pin::pin!(fut), 1_000).expect("future did not complete within the poll limit")
}

/// 模擬を組む環境。記録の組は模擬の原型 1 つで、口はその別のインスタンス。
struct ContractMockEnv<M> {
    make: Box<dyn Fn(RefreshId, RefreshId) -> M>,
    time: TimePassage,
    /// 失効済みの記録の失効だけが、記録を変えずに失敗する。
    fails_repeated_revocation: bool,
    /// ログアウトの環境の `pass_expiry` の振る舞い。
    expiry: Expiry,
}

/// 期限だけを過ぎさせる環境の口の模擬。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expiry {
    /// 時間を進められれば進め、進められなければ記録の期限を書き換える。
    Works,
    /// 何もせずに `Ok`。
    DoesNothing,
    /// `EnvironmentFailed`。
    Fails,
}

impl<M: Probe> ContractMockEnv<M> {
    fn new(make: impl Fn(RefreshId, RefreshId) -> M + 'static) -> Self {
        ContractMockEnv {
            make: Box::new(make),
            time: TimePassage::Passed,
            fails_repeated_revocation: false,
            expiry: Expiry::Works,
        }
    }
}

impl<M: Probe> SessionTokenStoreEnvironment for ContractMockEnv<M> {
    type Key = u32;
    type Records = M;
    type Store = M;

    async fn new_records(
        &self,
        first: &RenewedTokens,
        second: &RenewedTokens,
    ) -> Result<M, EnvironmentFailed> {
        Ok((self.make)(
            RefreshId::from_secret(first.refresh_token()),
            RefreshId::from_secret(second.refresh_token()),
        ))
    }

    fn key(&self, _: &M, slot: KeySlot) -> u32 {
        match slot {
            KeySlot::First => KEY,
            KeySlot::Second => SECOND_KEY,
            KeySlot::Absent => ABSENT_KEY,
        }
    }

    async fn open(&self, records: &M) -> Result<M, EnvironmentFailed> {
        Ok(records.second_instance())
    }

    async fn revoke(&self, store: &M, key: &u32) -> Result<(), EnvironmentFailed> {
        if self.fails_repeated_revocation && !store.snapshot(*key).3 {
            return Err(EnvironmentFailed);
        }
        store.wait_for_holder().await;
        store.revoke(*key);
        store.answer_revocation().await;
        Ok(())
    }

    async fn login_again(
        &self,
        store: &M,
        key: &u32,
        tokens: &RenewedTokens,
    ) -> Result<(), EnvironmentFailed> {
        store.wait_for_holder().await;
        store.login_again(*key, RefreshId::from_secret(tokens.refresh_token()));
        Ok(())
    }

    async fn read_back(&self, store: &M, key: &u32) -> Result<StoredRecord, EnvironmentFailed> {
        store.wait_for_holder().await;
        let (generation, refresh, access, present) = store.snapshot(*key);
        let kept = |value: RefreshId| (value != RefreshId::ERASED).then(|| value.to_secret());
        Ok(StoredRecord::new(
            generation,
            kept(refresh),
            kept(access),
            present,
        ))
    }

    async fn pass_time(&self, store: &M) -> Result<TimePassage, EnvironmentFailed> {
        if self.time == TimePassage::Passed {
            store.pass_time();
        }
        Ok(self.time)
    }
}

/// 互いに独立な対照を分けて流し、渡した順の結果を返す。
fn in_parallel<I: Sync, O: Send>(items: &[I], f: impl Fn(&I) -> O + Sync) -> Vec<O> {
    let next = AtomicUsize::new(0);
    let mut got: Vec<(usize, O)> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..WORKERS)
            .map(|_| {
                s.spawn(|| {
                    std::iter::from_fn(|| {
                        let index = next.fetch_add(1, Ordering::SeqCst);
                        items.get(index).map(|item| (index, f(item)))
                    })
                    .collect::<Vec<_>>()
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|w| w.join().expect("worker"))
            .collect()
    });
    got.sort_by_key(|(index, _)| *index);
    got.into_iter().map(|(_, output)| output).collect()
}

/// 模擬の時間はミリ秒を poll の回数に読み替える。
fn main_report<M: Probe>(
    mock: &ContractMockEnv<M>,
    declared: &[(&'static str, UnconfirmedReason)],
) -> SessionTokenStoreReport {
    store_report(
        "mock",
        mock,
        &super::poll_advance,
        super::POLL_BOUND,
        declared,
        false,
    )
}

/// 実際の保存先向けの 29 件と、割り込みの 3 件を続けた結果。
fn all_outcomes<M: Probe>(mock: &ContractMockEnv<M>) -> Vec<(&'static str, Verdict)> {
    let mut outcomes = main_report(mock, &[]).outcomes().to_vec();
    outcomes.extend_from_slice(interleaved_report("mock", mock).outcomes());
    outcomes
}

struct Ran {
    failed: Vec<(&'static str, &'static str)>,
    unconfirmed: Vec<&'static str>,
}

/// 32 件を流し、[`ORDER`] の並び（割り込みの総当たり 3 件を前の表の位置に置き、重ねる 3 件が末尾）に
/// 直して返す。
fn run_cases<M: Probe>(make: impl Fn(RefreshId, RefreshId) -> M + 'static) -> Ran {
    let mut outcomes = all_outcomes(&ContractMockEnv::new(make));
    assert_eq!(outcomes.len(), 32);
    outcomes.sort_by_key(|(name, _)| ORDER.iter().position(|n| n == name));
    let mut ran = Ran {
        failed: Vec::new(),
        unconfirmed: Vec::new(),
    };
    for (name, verdict) in outcomes {
        match verdict {
            Verdict::Passed => {}
            Verdict::Failed(reason) => ran.failed.push((name, reason)),
            Verdict::Unconfirmed(_) => ran.unconfirmed.push(name),
        }
    }
    ran
}

/// 対照表が理由を並べる順。
const ORDER: [&str; 32] = [
    "exclusion",
    "begin is unique",
    "begin order",
    "begin value",
    "release",
    "mark numbers",
    "store is unique",
    "refused store",
    "generation",
    "marks persist",
    "begin per key",
    "release per key",
    "store per key",
    "generation per key",
    "marks over time",
    "shared exclusion",
    "shared mark",
    "shared generation",
    "absent key",
    "unwinding",
    "held mark",
    "held store",
    "held revoke",
    "held mark over time",
    "interleaved begin",
    "interleaved store",
    "sequential calls",
    "calls across instances",
    "interleaved release",
    "overlap begin",
    "overlap store",
    "overlap release",
];

/// 違う操作を重ねるケース。対照は `mocks/overlapping.rs` が持つ。
const OVERLAP_CASES: [&str; 3] = ["overlap begin", "overlap store", "overlap release"];

/// 全ケースが確かめられる実装の、不合格のケース名と理由を返す。
fn failed_cases<M: Probe>(
    make: impl Fn(RefreshId, RefreshId) -> M + 'static,
) -> Vec<(&'static str, &'static str)> {
    let ran = run_cases(make);
    assert_eq!(ran.unconfirmed, Vec::<&str>::new());
    ran.failed
}

/// 重ねる 3 件を除いた、不合格のケース名と理由。3 件を足す前からの対照の期待はこれと比べる。
fn failed_without_overlap<M: Probe>(
    make: impl Fn(RefreshId, RefreshId) -> M + 'static,
) -> Vec<(&'static str, &'static str)> {
    let mut failed = failed_cases(make);
    failed.retain(|(name, _)| !OVERLAP_CASES.contains(name));
    failed
}

/// 全部の口と記録の組で共有する印。
fn flag() -> Arc<AtomicBool> {
    Arc::default()
}
