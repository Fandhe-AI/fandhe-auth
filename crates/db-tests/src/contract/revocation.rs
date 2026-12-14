//! 領域「失効と送信」の契約テストの本体（TASK-599 4/8。ケースは TASK-602 で足す）。
//!
//! 多送信者の送出（ADB-14・AUDB-22）は戻り値だけで判定する。強制終了なしの範囲で、
//! 重複の送出（`jti` で数える）が 0 件・取りこぼしが 0 件であることを見る。
//! SIGKILL は #788、変異は #789、回復時間は #790、重複の記録は #791。
//! 〔モック〕・参照実装での合格は `AUDB-22` の確定の根拠にしない（ACPT-7）。
//! 不合格の理由は件数だけで、ID・`jti` を出さない（SECR-23〜27）。

use super::{StoreFuture, join_all};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    OutboxEntryId, OutboxJti, OutboxSenderId, RevocationStore, StoreError,
};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::num::NonZeroU32;
use std::pin::Pin;

/// 「プロセス」の数（TASK-599・PoC-1 の形。試験の値で要件の値ではない。AUDB-23）。
const PROCESSES: usize = 2;
/// 1 プロセスあたりの送信者の数（同上）。
const SENDERS: usize = 8;
/// 投入する通知の件数（同上）。
const NOTICES: usize = 10_000;
/// 投入を同時に出す本数。
const SEED_BATCH: usize = 100;
/// このケースの ID の先頭の印。ほかのケース・試験と衝突させない。
const ID_TAG: u8 = 0xB1;
/// 渡す現在時刻（固定。時計は読まない。AUDB-16）。期限が途中で切れないので判定が決定的になる。
const NOW_MS: i64 = 1_700_000_000_000;
/// 試験用の貸出の期限（要件の値ではない。AUDB-23）。
const LEASE_MS: u32 = 600_000;

/// 試験の準備専用の投入（仮称・人の確認待ち）。
///
/// outbox の記録の契約の操作ではない（記録は TASK-602）。既定の実装は置かない（HOST-23）。
// TODO(TASK-602): 記録の操作ができたら、それで置き換える。
pub trait OutboxNoticeSeed: Send + Sync {
    /// 未貸出・未完了の 1 件を保存する。
    fn seed_outbox_notice(
        &self,
        entry_id: &OutboxEntryId,
        jti: &OutboxJti,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

// TODO(TASK-602): ケースを足す。
/// 失効と送信の契約のケース表。0 件の間は実測なしで、契約の充足の根拠にならない（AUDB-6）。
pub fn cases<S: RevocationStore>() -> Vec<Case<S>> {
    Vec::new()
}

/// outbox の貸出の契約のケース表。[0] 多送信者の送出（ADB-14・AUDB-22。強制終了なし）。
pub fn outbox_lease_cases<S: RevocationStore + OutboxNoticeSeed>() -> Vec<Case<S>> {
    vec![Case {
        id: "ADB-14",
        run: multi_sender_no_kill::<S>,
    }]
}

/// 多送信者の送出の集計。欄は件数だけで、ID・`jti` を持たない（SECR-23〜27）。
#[derive(Clone, PartialEq, Eq)]
pub struct OutboxSendTally {
    seeded: usize,
    sent: usize,
    distinct_jti: usize,
    duplicate_sends: usize,
    missing: usize,
    unexpected: usize,
    complete_false: usize,
    errors: usize,
    over_limit: usize,
    leftover: usize,
}

impl OutboxSendTally {
    /// 投入した件数。
    pub fn seeded(&self) -> usize {
        self.seeded
    }
    /// 貸出が返った回数（送出の回数）。
    pub fn sent(&self) -> usize {
        self.sent
    }
    /// 送られた `jti` の種類の数。
    pub fn distinct_jti(&self) -> usize {
        self.distinct_jti
    }
    /// 同じ `jti` の 2 回目以降の送出の数。
    pub fn duplicate_sends(&self) -> usize {
        self.duplicate_sends
    }
    /// 投入したのに 1 回も送られなかった数。
    pub fn missing(&self) -> usize {
        self.missing
    }
    /// 投入していない `jti` が送られた数。
    pub fn unexpected(&self) -> usize {
        self.unexpected
    }
    /// 完了が `false` を返した数。
    pub fn complete_false(&self) -> usize {
        self.complete_false
    }
    /// 貸出・完了が誤りを返した数（再試行しない）。
    pub fn errors(&self) -> usize {
        self.errors
    }
    /// 送信者が貸出の上限を超えて打ち切られた数。
    pub fn over_limit(&self) -> usize {
        self.over_limit
    }
    /// 全送信者の終了後、期限切れの取り直しでまだ貸し出せた件数。
    pub fn leftover(&self) -> usize {
        self.leftover
    }

    /// 強制終了なしの期待（AUDB-22）を全て満たすか。
    pub fn is_clean(&self) -> bool {
        self.duplicate_sends == 0
            && self.missing == 0
            && self.unexpected == 0
            && self.complete_false == 0
            && self.errors == 0
            && self.over_limit == 0
            && self.leftover == 0
            && self.sent == self.seeded
            && self.distinct_jti == self.seeded
    }
}

impl fmt::Debug for OutboxSendTally {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "seeded={} sent={} distinct={} duplicates={} missing={} unexpected={} complete_false={} errors={} over_limit={} leftover={}",
            self.seeded,
            self.sent,
            self.distinct_jti,
            self.duplicate_sends,
            self.missing,
            self.unexpected,
            self.complete_false,
            self.errors,
            self.over_limit,
            self.leftover
        )
    }
}

fn ids(tag: u8, n: usize) -> Option<(OutboxEntryId, OutboxJti)> {
    let n = u64::try_from(n).ok()?;
    let mut entry = vec![tag; 16];
    entry[8..].copy_from_slice(&n.to_be_bytes());
    let mut jti = vec![tag, 0x6A];
    jti.extend_from_slice(&n.to_be_bytes());
    Some((OutboxEntryId::new(entry)?, OutboxJti::new(jti)?))
}

/// `tag` の印を付けた `count` 件を投入し、投入した `jti` を返す。準備の失敗は `Unknown` を含めて `Err`（AUDB-28）。
pub async fn seed_outbox_notices<S: OutboxNoticeSeed>(
    store: &S,
    tag: u8,
    count: usize,
) -> Result<Vec<OutboxJti>, String> {
    let mut seeded = Vec::with_capacity(count);
    let mut start = 0;
    while start < count {
        let end = (start + SEED_BATCH).min(count);
        let mut batch = Vec::with_capacity(end - start);
        for n in start..end {
            batch.push(ids(tag, n).ok_or_else(|| "outbox id".to_string())?);
        }
        let futs: Vec<StoreFuture<'_>> = batch
            .iter()
            .map(|(e, j)| -> StoreFuture<'_> { Box::pin(store.seed_outbox_notice(e, j)) })
            .collect();
        if join_all(futs).await.iter().any(Result::is_err) {
            return Err("seed failed".to_string());
        }
        seeded.extend(batch.into_iter().map(|(_, j)| j));
        start = end;
    }
    Ok(seeded)
}

/// 1 本の送信者が送った `jti` と、異常の件数。
#[derive(Default)]
struct SenderLog {
    sent: Vec<OutboxJti>,
    complete_false: usize,
    errors: usize,
    over_limit: usize,
}

fn sender_id(proc_no: usize, sender_no: usize) -> Option<OutboxSenderId> {
    OutboxSenderId::new(vec![
        ID_TAG,
        u8::try_from(proc_no).ok()?,
        u8::try_from(sender_no).ok()?,
    ])
}

/// 1 回だけ Pending を返して他の送信者へ制御を渡す（AUDB-22: 貸出の後・完了の前に他の送信者を進める）。
async fn yield_once() {
    let mut yielded = false;
    std::future::poll_fn(|cx| {
        if yielded {
            std::task::Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    })
    .await;
}

async fn run_sender<S: RevocationStore>(
    store: &S,
    sender: OutboxSenderId,
    now_ms: i64,
    lease_ms: NonZeroU32,
    limit: usize,
) -> SenderLog {
    let mut log = SenderLog::default();
    loop {
        match store.lease_outbox_notice(&sender, now_ms, lease_ms).await {
            Ok(Some(n)) => {
                if log.sent.len() >= limit {
                    log.over_limit += 1;
                    return log;
                }
                log.sent.push(n.jti().clone());
                yield_once().await;
                match store.complete_outbox_notice(n.entry_id(), now_ms).await {
                    Ok(true) => {}
                    Ok(false) => log.complete_false += 1,
                    Err(_) => {
                        log.errors += 1;
                        return log;
                    }
                }
            }
            Ok(None) => return log,
            Err(_) => {
                log.errors += 1;
                return log;
            }
        }
    }
}

/// 「プロセス」ごとに独立した store を受け、各 `senders_per_process` 本の送信者を同時に進めて集計する。
///
/// 送信者は貸出 → 送出（記録）→ 完了を、貸出が `None` になるまで繰り返す。終了後に
/// `now_ms + lease_ms` で 1 回貸出を呼び、期限切れの取り直しでまだ貸せる件数を `leftover` に数える。
pub async fn send_with_senders<S: RevocationStore + Sync>(
    processes: &[&S],
    senders_per_process: usize,
    now_ms: i64,
    lease_ms: NonZeroU32,
    seeded: &[OutboxJti],
) -> OutboxSendTally {
    let mut futs: Vec<Pin<Box<dyn Future<Output = SenderLog> + Send + '_>>> = Vec::new();
    for (p, store) in processes.iter().enumerate() {
        for s in 0..senders_per_process {
            let store: &S = store;
            futs.push(Box::pin(async move {
                match sender_id(p, s) {
                    Some(id) => run_sender(store, id, now_ms, lease_ms, seeded.len()).await,
                    None => SenderLog {
                        errors: 1,
                        ..SenderLog::default()
                    },
                }
            }));
        }
    }
    let logs = join_all(futs).await;

    let mut counts: HashMap<&OutboxJti, usize> = HashMap::new();
    let (mut complete_false, mut errors, mut over_limit, mut sent) = (0, 0, 0, 0);
    for log in &logs {
        complete_false += log.complete_false;
        errors += log.errors;
        over_limit += log.over_limit;
        sent += log.sent.len();
        for j in &log.sent {
            *counts.entry(j).or_default() += 1;
        }
    }
    let duplicate_sends = counts.values().map(|c| c - 1).sum();
    let missing = seeded.iter().filter(|j| !counts.contains_key(j)).count();
    let known: HashSet<&OutboxJti> = seeded.iter().collect();
    let unexpected = counts.keys().filter(|j| !known.contains(*j)).count();

    let mut leftover = 0;
    match (processes.first(), sender_id(processes.len(), 0)) {
        (Some(first), Some(id)) => {
            let probe = now_ms.saturating_add(i64::from(lease_ms.get()));
            match first.lease_outbox_notice(&id, probe, lease_ms).await {
                Ok(Some(_)) => leftover = 1,
                Ok(None) => {}
                Err(_) => errors += 1,
            }
        }
        // 取り直しの確認ができない形は黙って飛ばさず異常として数える。
        _ => errors += 1,
    }
    OutboxSendTally {
        seeded: seeded.len(),
        sent,
        distinct_jti: counts.len(),
        duplicate_sends,
        missing,
        unexpected,
        complete_false,
        errors,
        over_limit,
        leftover,
    }
}

fn multi_sender_no_kill<S: RevocationStore + OutboxNoticeSeed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let seeded = seed_outbox_notices(store, ID_TAG, NOTICES).await?;
        let lease = NonZeroU32::new(LEASE_MS).ok_or_else(|| "lease".to_string())?;
        // 1 インスタンスしか受けないので同じものを「プロセス」の数だけ渡す。
        let processes = [store; PROCESSES];
        let tally = send_with_senders(&processes, SENDERS, NOW_MS, lease, &seeded).await;
        if tally.is_clean() {
            Ok(())
        } else {
            Err(format!("multi-sender send: {tally:?}"))
        }
    })
}
