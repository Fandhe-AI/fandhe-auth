//! 消費を「読んでから無条件に書く」2 操作に分けた壊した実装（TASK-585 2/4。AUDB-2・AUDB-4・AUDB-6）。
//!
//! 順に呼ぶだけなら正しく動くため、同時の消費でだけ破れる。模擬の保存は往復ごとに 1 回順を譲り、
//! `join_all` が決まった順で回すので、結果は毎回同じになる（AUDB-15）。
//! 契約は試験の中だけの例で、core の契約ではない（操作名は推測で置かない）。
//! 実際の領域の操作への変異は TASK-588 以降、全数の検知は TASK-627 が持つ。
//! 不合格の理由には固定の文言だけを入れる（SECR-23〜27）。

use super::block_on;
use super::frame::{Detection, Mutant, MutationSummary, Shape, run_mutant};
use super::{join_all, yield_once};
use fandhe_auth_db_tests::runner::{Case, CaseFuture, run_cases};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

/// 消費の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Consumed,
    AlreadyConsumed,
    Expired,
    NotFound,
}

/// 一度だけ消費できる許可の例の契約。`now < expires_at` のときだけ有効（AUDB-16 の向き）。
trait ExampleConsume: Send + Sync {
    fn consume(&self, key: u64, now: i64) -> impl Future<Output = Outcome> + Send;
}

struct Grant {
    consumed: bool,
    expires_at: i64,
}

/// 模擬の保存。往復 1 回ごとに順を譲り、往復の中は原子的に適用する。
#[derive(Default)]
struct SimGrants {
    rows: Mutex<HashMap<u64, Grant>>,
    round_trips: AtomicUsize,
}

impl SimGrants {
    fn with_grant(key: u64, expires_at: i64) -> Self {
        let sim = Self::default();
        sim.rows.lock().unwrap().insert(
            key,
            Grant {
                consumed: false,
                expires_at,
            },
        );
        sim
    }

    /// 往復 1 回。lock は await の向こうへ持ち越さない。
    async fn round_trip<T>(&self, f: impl FnOnce(&mut HashMap<u64, Grant>) -> T + Send) -> T {
        self.round_trips.fetch_add(1, Ordering::SeqCst);
        yield_once().await;
        f(&mut self.rows.lock().unwrap())
    }

    fn round_trips(&self) -> usize {
        self.round_trips.load(Ordering::SeqCst)
    }
}

/// 対照。判定と書き込みを 1 往復でまとめて行う（AUDB-2・AUDB-15）。
struct AtomicConsume(SimGrants);

impl ExampleConsume for AtomicConsume {
    async fn consume(&self, key: u64, now: i64) -> Outcome {
        self.0
            .round_trip(|rows| match rows.get_mut(&key) {
                None => Outcome::NotFound,
                Some(g) if g.consumed => Outcome::AlreadyConsumed,
                Some(g) if now >= g.expires_at => Outcome::Expired,
                Some(g) => {
                    g.consumed = true;
                    Outcome::Consumed
                }
            })
            .await
    }
}

/// 壊した実装（`Shape::SplitReadThenWrite`）。読む往復と、条件なしに書く往復の 2 つに分ける。
struct SplitConsume(SimGrants);

impl ExampleConsume for SplitConsume {
    async fn consume(&self, key: u64, now: i64) -> Outcome {
        let seen = self
            .0
            .round_trip(|rows| rows.get(&key).map(|g| (g.consumed, now >= g.expires_at)))
            .await;
        match seen {
            None => Outcome::NotFound,
            Some((true, _)) => Outcome::AlreadyConsumed,
            Some((false, true)) => Outcome::Expired,
            Some((false, false)) => {
                self.0
                    .round_trip(|rows| {
                        if let Some(g) = rows.get_mut(&key) {
                            g.consumed = true;
                        }
                    })
                    .await;
                Outcome::Consumed
            }
        }
    }
}

const KEY: u64 = 1;
const NOW: i64 = 100;
const EXPIRES_AT: i64 = 200;
const CONCURRENCY: usize = 4;

/// 同じ許可への消費を同時に出し、成功がちょうど 1 件であることを確かめる。
fn concurrent_once<S: ExampleConsume>(s: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let futs: Vec<Pin<Box<dyn Future<Output = Outcome> + Send + '_>>> = (0..CONCURRENCY)
            .map(|_| Box::pin(s.consume(KEY, NOW)) as Pin<Box<dyn Future<Output = Outcome> + Send>>)
            .collect();
        let results = join_all(futs).await;
        let consumed = results.iter().filter(|o| **o == Outcome::Consumed).count();
        let rejected = results
            .iter()
            .filter(|o| **o == Outcome::AlreadyConsumed)
            .count();
        if consumed == 1 && rejected == CONCURRENCY - 1 {
            Ok(())
        } else {
            Err("concurrent consume succeeded more than once".to_string())
        }
    })
}

/// 順に 2 回消費する。2 操作に分けた形でも合格する（順に呼ぶだけでは検知できない見本）。
fn sequential_replay<S: ExampleConsume>(s: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        if s.consume(KEY, NOW).await != Outcome::Consumed {
            return Err("first consume rejected".to_string());
        }
        if s.consume(KEY, NOW).await != Outcome::AlreadyConsumed {
            return Err("second consume not rejected".to_string());
        }
        Ok(())
    })
}

const CONCURRENT_ID: &str = "ex-concurrent-once";
const SEQUENTIAL_ID: &str = "ex-sequential-replay";

fn table<S: ExampleConsume>() -> Vec<Case<S>> {
    vec![
        Case {
            id: CONCURRENT_ID,
            run: concurrent_once::<S>,
        },
        Case {
            id: SEQUENTIAL_ID,
            run: sequential_replay::<S>,
        },
    ]
}

fn atomic() -> AtomicConsume {
    AtomicConsume(SimGrants::with_grant(KEY, EXPIRES_AT))
}

fn split() -> SplitConsume {
    SplitConsume(SimGrants::with_grant(KEY, EXPIRES_AT))
}

const MUTANT: Mutant = Mutant {
    id: "example-split-read-then-write",
    shape: Shape::SplitReadThenWrite,
    targets: &[CONCURRENT_ID],
};

#[test]
fn split_consume_is_detected_by_concurrent_case() {
    let d = block_on(run_mutant(
        ("atomic", atomic, &table::<AtomicConsume>()),
        (&MUTANT, split, &table::<SplitConsume>()),
    ));
    assert_eq!(
        d,
        Detection::Detected {
            failed: vec![CONCURRENT_ID]
        }
    );
}

#[test]
fn sequential_case_alone_does_not_detect_split() {
    let m = Mutant {
        targets: &[SEQUENTIAL_ID],
        ..MUTANT
    };
    let atomic_seq = vec![Case {
        id: SEQUENTIAL_ID,
        run: sequential_replay::<AtomicConsume>,
    }];
    let split_seq = vec![Case {
        id: SEQUENTIAL_ID,
        run: sequential_replay::<SplitConsume>,
    }];
    let d = block_on(run_mutant(
        ("atomic", atomic, &atomic_seq),
        (&m, split, &split_seq),
    ));
    assert_eq!(d, Detection::Undetected { failed: vec![] });
}

#[test]
fn atomic_consume_as_mutant_is_undetected() {
    let d = block_on(run_mutant(
        ("atomic", atomic, &table::<AtomicConsume>()),
        (&MUTANT, atomic, &table::<AtomicConsume>()),
    ));
    assert_eq!(d, Detection::Undetected { failed: vec![] });
}

#[test]
fn atomic_consume_passes_all_cases() {
    let r = block_on(run_cases("atomic", atomic, &table::<AtomicConsume>()));
    assert_eq!(r.executed(), 2);
    assert_eq!(r.failed(), 0);
}

#[test]
fn split_consume_uses_two_round_trips() {
    let a = atomic();
    assert_eq!(block_on(a.consume(KEY, NOW)), Outcome::Consumed);
    assert_eq!(a.0.round_trips(), 1);
    let s = split();
    assert_eq!(block_on(s.consume(KEY, NOW)), Outcome::Consumed);
    assert_eq!(s.0.round_trips(), 2);
}

#[test]
fn expired_and_missing_are_rejected_by_both() {
    assert_eq!(
        block_on(atomic().consume(KEY, EXPIRES_AT)),
        Outcome::Expired
    );
    assert_eq!(block_on(split().consume(KEY, EXPIRES_AT)), Outcome::Expired);
    assert_eq!(block_on(atomic().consume(9, NOW)), Outcome::NotFound);
    assert_eq!(block_on(split().consume(9, NOW)), Outcome::NotFound);
}

#[test]
fn summary_records_split_mutant() {
    let d = block_on(run_mutant(
        ("atomic", atomic, &table::<AtomicConsume>()),
        (&MUTANT, split, &table::<SplitConsume>()),
    ));
    let mut summary = MutationSummary::default();
    summary.push(&MUTANT, d);
    assert_eq!(summary.executed(), 1);
    assert_eq!(summary.undetected(), 0);
}
