//! 同じ組の初回の保存を同時に呼ぶ枠と判定（TASK-707 5/8。AUDB-72 の (a)(b)）。
//!
//! - 本物の別プロセスは実装側の試験が起動し、件数と勝者の番号だけを返す。値は持たない（SECR-23〜27）。
//! - 規模は試験の値で要件の値ではない（AUDB-23）。

use super::{PairwiseKey, find, obtain};
use crate::contract::consume_once::{CONNECTIONS_PER_PROCESS, PROCESSES};
use crate::contract::join_all;
use fandhe_auth_core::db_contract::{ObtainOutcome, PairwiseIdStore, StoreError};
use std::future::Future;
use std::pin::Pin;

/// 番号 `n` の組の、呼び出し元（インスタンス・接続）ごとの候補。親と子のプロセスで同じ値を導く。
pub fn candidate_of(n: u64, instance: usize, conn: usize) -> String {
    format!("cand-{n}-{instance}-{conn}")
}

/// 同時呼び出しの結果の件数（別プロセスの結果は [`Self::merge`] で足す）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObtainTally {
    calls: Vec<usize>,
    inserted: usize,
    already_stored: usize,
    failed: usize,
    mismatched: usize,
    winner: Option<(usize, usize)>,
}

impl ObtainTally {
    /// 1 プロセスぶんの件数から作る（別プロセスの行の取り込み用）。
    ///
    /// `instance >= PROCESSES` のときは確保せず、失敗 1 件の空の集計を返す（合格と読ませない。AUDB-6）。
    pub fn for_process(
        instance: usize,
        calls: usize,
        inserted: usize,
        already_stored: usize,
        failed: usize,
        mismatched: usize,
        winner: Option<(usize, usize)>,
    ) -> Self {
        if instance >= PROCESSES {
            return Self {
                failed: failed.saturating_add(1),
                ..Self::default()
            };
        }
        let mut per_instance = vec![0; instance + 1];
        per_instance[instance] = calls;
        Self {
            calls: per_instance,
            inserted,
            already_stored,
            failed,
            mismatched,
            winner,
        }
    }

    /// 別の集計を足す。勝者は先にある方を残す（2 件以上は `inserted` で分かる）。
    pub fn merge(&mut self, other: &Self) {
        if self.calls.len() < other.calls.len() {
            self.calls.resize(other.calls.len(), 0);
        }
        for (i, n) in other.calls.iter().enumerate() {
            self.calls[i] += n;
        }
        self.inserted += other.inserted;
        self.already_stored += other.already_stored;
        self.failed += other.failed;
        self.mismatched += other.mismatched;
        self.winner = self.winner.or(other.winner);
    }

    /// 呼び出しの合計。
    pub fn calls(&self) -> usize {
        self.calls.iter().sum()
    }
    /// 保存した呼び出しの件数。
    pub fn inserted(&self) -> usize {
        self.inserted
    }
    /// 保存済みで返った件数。
    pub fn already_stored(&self) -> usize {
        self.already_stored
    }
    /// 失敗の件数。
    pub fn failed(&self) -> usize {
        self.failed
    }
    /// 保存値と違う値が返った件数（勝者の候補が保存値と違う場合を含む）。
    pub fn mismatched(&self) -> usize {
        self.mismatched
    }
    /// 保存した呼び出し元（インスタンス・接続）。
    pub fn winner(&self) -> Option<(usize, usize)> {
        self.winner
    }

    /// `instances` 個の全てが `per_instance` 回ずつ呼んだか（欠けた参加を合格と読ませない）。
    pub fn every_instance_called(&self, instances: usize, per_instance: usize) -> bool {
        instances > 0
            && per_instance > 0
            && self.calls.len() == instances
            && self.calls.iter().all(|&n| n == per_instance)
    }
}

type Attempt = Result<(String, ObtainOutcome), StoreError>;
type AttemptFuture<'a> = Pin<Box<dyn Future<Output = (usize, usize, Attempt)> + Send + 'a>>;

/// `stores` の各インスタンスから `per_instance` 本ずつ、同じ組の保存を同時に poll する。
///
/// - `first_instance`: `stores[0]` の番号（子プロセスは自分の番号を渡す）。
/// - 返った値は、終わった後に `find` で読んだ保存値と照合する。
/// - インスタンスが 0 個・番号が `PROCESSES` 以上・本数が 0 のときは実行せず、失敗 1 件を返す（AUDB-6）。
pub async fn race_obtain<S: PairwiseIdStore>(
    stores: &[&S],
    per_instance: usize,
    key: &PairwiseKey,
    first_instance: usize,
    candidate: impl Fn(usize, usize) -> String,
    at_ms: i64,
) -> ObtainTally {
    let mut tally = ObtainTally::default();
    let end = first_instance.saturating_add(stores.len());
    if stores.is_empty() || end > PROCESSES || per_instance == 0 {
        tally.failed = 1;
        return tally;
    }
    let mut futs: Vec<AttemptFuture<'_>> = Vec::with_capacity(stores.len() * per_instance);
    for (offset, store) in stores.iter().enumerate() {
        let instance = first_instance + offset;
        for conn in 0..per_instance {
            let value = candidate(instance, conn);
            futs.push(Box::pin(async move {
                (instance, conn, obtain(*store, key, value, at_ms).await)
            }));
        }
    }
    let results = join_all(futs).await;
    let stored = match find(stores[0], key).await {
        Ok(Some(value)) => Some(value),
        _ => {
            tally.failed += 1;
            None
        }
    };
    tally.calls.resize(end, 0);
    for (instance, conn, result) in results {
        tally.calls[instance] += 1;
        let Ok((value, outcome)) = result else {
            tally.failed += 1;
            continue;
        };
        let mut matches = stored.as_ref() == Some(&value);
        match outcome {
            ObtainOutcome::Inserted => {
                tally.inserted += 1;
                tally.winner = tally.winner.or(Some((instance, conn)));
                matches &= value == candidate(instance, conn);
            }
            ObtainOutcome::AlreadyStored => tally.already_stored += 1,
            _ => tally.failed += 1,
        }
        if !matches {
            tally.mismatched += 1;
        }
    }
    tally
}

/// 「保存がちょうど 1 件で、全員に同じ値が返る」の判定。不合格は件数だけの文言（SECR-23〜27）。
///
/// 全インスタンスの参加・保存 1・失敗 0（成否不明を含む。AUDB-28）・不一致 0・残りは保存済みを全部満たす。
pub fn judge_single_insert(
    t: &ObtainTally,
    instances: usize,
    per_instance: usize,
) -> Result<(), String> {
    if !t.every_instance_called(instances, per_instance) {
        return Err(format!(
            "not every instance called (per_instance={:?})",
            t.calls
        ));
    }
    if t.failed != 0 {
        return Err(format!("failed={} (want 0)", t.failed));
    }
    if t.inserted != 1 || t.winner.is_none() {
        return Err(format!("inserted={} (want 1)", t.inserted));
    }
    if t.mismatched != 0 {
        return Err(format!("mismatched={} (want 0)", t.mismatched));
    }
    let losers = t.calls() - 1;
    if t.already_stored != losers {
        return Err(format!(
            "already_stored={} (want {losers})",
            t.already_stored
        ));
    }
    Ok(())
}

/// 複数プロセスの流し（2 プロセス × 32 接続）の判定。
pub fn judge_processes(t: &ObtainTally) -> Result<(), String> {
    judge_single_insert(t, PROCESSES, CONNECTIONS_PER_PROCESS)
}
