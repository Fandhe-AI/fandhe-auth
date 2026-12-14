//! 2 行にまたがる作成を別々の自動 commit に分けた壊した実装（TASK-585 3/4。AUDB-2・AUDB-4・AUDB-6）。
//!
//! 2 文目が失敗しても 1 文目を巻き戻さないので、途中の行が残り、途中の状態が見える。
//! 判定と書き込みの競合で同時の消費が通る形（`split_read_write`）とは別の壊れ方である。
//! 往復ごとに 1 回順を譲り、`join_all` が決まった順で回すので結果は毎回同じになる（AUDB-15）。
//! 契約は試験の中だけの例で、core の契約ではない（操作名は推測で置かない）。
//! 実際の領域の操作への変異は TASK-588 以降、全数の検知は TASK-627 が持つ。
//! 不合格の理由には固定の文言だけを入れる（SECR-23〜27）。

use super::block_on;
use super::frame::{Detection, Mutant, MutationSummary, Shape, run_mutant};
use super::{join_all, yield_once};
use fandhe_auth_db_tests::runner::{Case, CaseFuture, run_cases};
use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

/// 作成の結果。`TailTaken` は契約の結果としての拒否。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CreateOutcome {
    Created,
    TailTaken,
}

/// 行 H（`head`）と行 T（`tail`）を 1 操作で作る例の契約。T は一意で、拒否のときは H も T も作らない。
trait ExamplePairCreate: Send + Sync {
    fn create_pair(&self, head: u64, tail: u64) -> impl Future<Output = CreateOutcome> + Send;
    /// H・T の有無を 1 往復で読む。
    fn observe(&self, head: u64, tail: u64) -> impl Future<Output = (bool, bool)> + Send;
}

#[derive(Default)]
struct Tables {
    heads: HashSet<u64>,
    tails: HashSet<u64>,
}

/// 模擬の保存。往復 1 回ごとに順を譲り、往復の中は原子的に適用して commit とみなす。
#[derive(Default)]
struct SimPairs {
    tables: Mutex<Tables>,
    commits: AtomicUsize,
}

impl SimPairs {
    /// 往復 1 回。lock は await の向こうへ持ち越さない。
    async fn round_trip<T>(&self, f: impl FnOnce(&mut Tables) -> T + Send) -> T {
        self.commits.fetch_add(1, Ordering::SeqCst);
        yield_once().await;
        f(&mut self.tables.lock().unwrap())
    }

    fn commits(&self) -> usize {
        self.commits.load(Ordering::SeqCst)
    }

    async fn observe(&self, head: u64, tail: u64) -> (bool, bool) {
        self.round_trip(|t| (t.heads.contains(&head), t.tails.contains(&tail)))
            .await
    }
}

/// 対照。衝突の確認と 2 行の書き込みを 1 つのトランザクション（1 往復）で行う（AUDB-2）。
struct TxPairCreate(SimPairs);

impl ExamplePairCreate for TxPairCreate {
    async fn create_pair(&self, head: u64, tail: u64) -> CreateOutcome {
        self.0
            .round_trip(|t| {
                if t.tails.contains(&tail) {
                    CreateOutcome::TailTaken
                } else {
                    t.heads.insert(head);
                    t.tails.insert(tail);
                    CreateOutcome::Created
                }
            })
            .await
    }

    async fn observe(&self, head: u64, tail: u64) -> (bool, bool) {
        self.0.observe(head, tail).await
    }
}

/// 壊した実装（`Shape::SeparateAutocommit`）。H の文と T の文を別々の自動 commit にし、巻き戻さない。
struct AutocommitPairCreate(SimPairs);

impl ExamplePairCreate for AutocommitPairCreate {
    async fn create_pair(&self, head: u64, tail: u64) -> CreateOutcome {
        self.0
            .round_trip(|t| {
                t.heads.insert(head);
            })
            .await;
        self.0
            .round_trip(|t| {
                if t.tails.insert(tail) {
                    CreateOutcome::Created
                } else {
                    CreateOutcome::TailTaken
                }
            })
            .await
    }

    async fn observe(&self, head: u64, tail: u64) -> (bool, bool) {
        self.0.observe(head, tail).await
    }
}

type PairFuture<'a> = Pin<Box<dyn Future<Output = (CreateOutcome, (bool, bool))> + Send + 'a>>;

/// 拒否された作成が行を残さないことを確かめる。
fn reject_leaves_nothing<S: ExamplePairCreate>(s: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        if s.create_pair(1, 10).await != CreateOutcome::Created {
            return Err("first create rejected".to_string());
        }
        if s.create_pair(2, 10).await != CreateOutcome::TailTaken {
            return Err("duplicate tail not rejected".to_string());
        }
        if s.observe(2, 10).await.0 {
            return Err("rejected create left a partial row".to_string());
        }
        Ok(())
    })
}

/// 作成と観測を同時に出し、観測が途中の状態を見ないことを確かめる。
///
/// 順は作成、観測の固定。往復ごとに 1 回譲るので、変異では観測が H だけの状態を見る。
fn no_partial_view<S: ExamplePairCreate>(s: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let futs: Vec<PairFuture<'_>> = vec![
            Box::pin(async move { (s.create_pair(1, 10).await, (false, false)) }),
            Box::pin(async move { (CreateOutcome::Created, s.observe(1, 10).await) }),
        ];
        let r = join_all(futs).await;
        if r[0].0 != CreateOutcome::Created {
            return Err("create rejected".to_string());
        }
        match r[1].1 {
            (false, false) | (true, true) => Ok(()),
            _ => Err("observer saw a partial create".to_string()),
        }
    })
}

/// 順に 2 組を作る。別々の commit でも合格する（順に呼ぶだけでは検知できない見本）。
fn sequential_pairs<S: ExamplePairCreate>(s: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        if s.create_pair(1, 10).await != CreateOutcome::Created
            || s.create_pair(2, 11).await != CreateOutcome::Created
        {
            return Err("sequential create rejected".to_string());
        }
        if s.observe(1, 10).await != (true, true) || s.observe(2, 11).await != (true, true) {
            return Err("rows missing after create".to_string());
        }
        Ok(())
    })
}

const REJECT_ID: &str = "ex-pair-reject-leaves-nothing";
const VIEW_ID: &str = "ex-pair-no-partial-view";
const SEQUENTIAL_ID: &str = "ex-pair-sequential";

fn table<S: ExamplePairCreate>() -> Vec<Case<S>> {
    vec![
        Case {
            id: REJECT_ID,
            run: reject_leaves_nothing::<S>,
        },
        Case {
            id: VIEW_ID,
            run: no_partial_view::<S>,
        },
        Case {
            id: SEQUENTIAL_ID,
            run: sequential_pairs::<S>,
        },
    ]
}

fn tx() -> TxPairCreate {
    TxPairCreate(SimPairs::default())
}

fn autocommit() -> AutocommitPairCreate {
    AutocommitPairCreate(SimPairs::default())
}

const MUTANT: Mutant = Mutant {
    id: "example-separate-autocommit",
    shape: Shape::SeparateAutocommit,
    targets: &[REJECT_ID, VIEW_ID],
};

fn single_table<S: ExamplePairCreate>(
    id: &'static str,
    run: fn(&S) -> CaseFuture<'_>,
) -> Vec<Case<S>> {
    vec![Case { id, run }]
}

#[test]
fn separate_autocommit_is_detected() {
    let d = block_on(run_mutant(
        ("tx", tx, &table::<TxPairCreate>()),
        (&MUTANT, autocommit, &table::<AutocommitPairCreate>()),
    ));
    assert_eq!(
        d,
        Detection::Detected {
            failed: vec![REJECT_ID, VIEW_ID]
        }
    );
}

#[test]
fn sequential_case_alone_does_not_detect_autocommit() {
    let m = Mutant {
        targets: &[SEQUENTIAL_ID],
        ..MUTANT
    };
    let d = block_on(run_mutant(
        (
            "tx",
            tx,
            &single_table::<TxPairCreate>(SEQUENTIAL_ID, sequential_pairs::<TxPairCreate>),
        ),
        (
            &m,
            autocommit,
            &single_table::<AutocommitPairCreate>(
                SEQUENTIAL_ID,
                sequential_pairs::<AutocommitPairCreate>,
            ),
        ),
    ));
    assert_eq!(d, Detection::Undetected { failed: vec![] });
}

fn detect_alone(
    id: &'static str,
    targets: &'static [&'static str],
    c_run: for<'a> fn(&'a TxPairCreate) -> CaseFuture<'a>,
    m_run: for<'a> fn(&'a AutocommitPairCreate) -> CaseFuture<'a>,
) -> Detection {
    let m = Mutant { targets, ..MUTANT };
    block_on(run_mutant(
        ("tx", tx, &single_table::<TxPairCreate>(id, c_run)),
        (
            &m,
            autocommit,
            &single_table::<AutocommitPairCreate>(id, m_run),
        ),
    ))
}

#[test]
fn each_target_alone_detects() {
    let d = detect_alone(
        REJECT_ID,
        &[REJECT_ID],
        reject_leaves_nothing::<TxPairCreate>,
        reject_leaves_nothing::<AutocommitPairCreate>,
    );
    assert_eq!(
        d,
        Detection::Detected {
            failed: vec![REJECT_ID]
        }
    );
    let d = detect_alone(
        VIEW_ID,
        &[VIEW_ID],
        no_partial_view::<TxPairCreate>,
        no_partial_view::<AutocommitPairCreate>,
    );
    assert_eq!(
        d,
        Detection::Detected {
            failed: vec![VIEW_ID]
        }
    );
}

#[test]
fn tx_as_mutant_is_undetected() {
    let d = block_on(run_mutant(
        ("tx", tx, &table::<TxPairCreate>()),
        (&MUTANT, tx, &table::<TxPairCreate>()),
    ));
    assert_eq!(d, Detection::Undetected { failed: vec![] });
}

#[test]
fn tx_passes_all_cases() {
    let r = block_on(run_cases("tx", tx, &table::<TxPairCreate>()));
    assert_eq!(r.executed(), 3);
    assert_eq!(r.failed(), 0);
}

#[test]
fn autocommit_uses_two_commits() {
    let t = tx();
    assert_eq!(block_on(t.create_pair(1, 10)), CreateOutcome::Created);
    assert_eq!(t.0.commits(), 1);
    let a = autocommit();
    assert_eq!(block_on(a.create_pair(1, 10)), CreateOutcome::Created);
    assert_eq!(a.0.commits(), 2);
}

#[test]
fn rejected_create_returns_tail_taken_for_both() {
    let t = tx();
    block_on(t.create_pair(1, 10));
    assert_eq!(block_on(t.create_pair(2, 10)), CreateOutcome::TailTaken);
    let a = autocommit();
    block_on(a.create_pair(1, 10));
    assert_eq!(block_on(a.create_pair(2, 10)), CreateOutcome::TailTaken);
    assert!(!block_on(t.observe(2, 10)).0);
    assert!(block_on(a.observe(2, 10)).0);
}

#[test]
fn summary_records_autocommit_mutant() {
    let d = block_on(run_mutant(
        ("tx", tx, &table::<TxPairCreate>()),
        (&MUTANT, autocommit, &table::<AutocommitPairCreate>()),
    ));
    let mut summary = MutationSummary::default();
    summary.push(&MUTANT, d);
    assert_eq!(summary.executed(), 1);
    assert_eq!(summary.undetected(), 0);
}
