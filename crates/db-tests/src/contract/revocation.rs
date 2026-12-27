//! 領域「失効と送信」の契約テストの本体（TASK-599 4/8。失効と通知の原子性のケースは [`notice::notice_cases`]〔TASK-602 3/6〕）。
//!
//! 多送信者の送出（ADB-14・AUDB-22）は戻り値だけで判定する。強制終了なしの範囲で、
//! 重複の送出（`jti` で数える）が 0 件・取りこぼしが 0 件であることを見る。
//! SIGKILL からの回復は、送信者の駆動（`run_outbox_sender`）と集計（`tally_outbox_sends_after_kill`）を
//! 本ファイルが持ち、子プロセスの起動と kill は `crates/adapter-pg/tests/outbox_lease_sigkill_pg.rs`（#788）。
//! 強制終了ありの重複の送出は at-least-once として `duplicate_sends` に件数で記録し、合否に入れない。
//! 失敗した送出の再送・打ち切りは貸出の契約の外（`RVPG-28`〜`RVPG-37`）で、本ファイルは扱わない。
//! 変異 M14-1・M14-2 は `tests/mutation/outbox_lease_m14.rs`、変異 M13-1 は `tests/mutation/revocation_notice_m13_1.rs`、回復時間の測定は adapter-pg の試験が持つ。
//! 〔モック〕・参照実装での合格は `AUDB-22` の確定の根拠にしない（ACPT-7）。
//! 不合格の理由は件数だけで、ID・`jti` を出さない（SECR-23〜27）。

pub mod credential_delete;
pub mod notice;
pub mod principal_injection;
pub mod principal_notice;
pub mod principal_notice_only;
pub mod principal_scope;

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
/// 止まった貸出の回収のケースの印（ID・送信者 ID の先頭）。
const ABANDON_TAG: u8 = 0xB7;
/// 止まった貸出のケースで投入する件数（試験の値で要件の値ではない。AUDB-23）。
const ABANDON_NOTICES: usize = 2_000;
/// 止める側の送信者が、止まる前に完了する件数（同上）。
const ABANDON_COMPLETED: usize = 100;

/// 試験の準備専用の投入（仮称・人の確認待ち）。
///
/// outbox の記録の契約の操作ではない。既定の実装は置かない（HOST-23）。
///
/// `RevocationStore::revoke_*_with_notice` は通知の `entry_id`・`jti` を実装が付け、呼び出し側は選べない。
/// 貸出の表は投入した ID を数えて合否を決めるので、この口を置き換えない（AUDB-62・AUDB-6）。
pub trait OutboxNoticeSeed: Send + Sync {
    /// 未貸出・未完了の 1 件を保存する。
    fn seed_outbox_notice(
        &self,
        entry_id: &OutboxEntryId,
        jti: &OutboxJti,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 失効と送信の契約のケース表。0 件のままで、実測なしの表は契約の充足の根拠にならない（AUDB-6）。
/// 追加の trait 境界を要る原子性の表は [`notice::notice_cases`]、貸出の表は `outbox_lease_cases` が持つ。
/// ここへ移すと型が変わるので、空のまま残す（試験 `contract_domains` が 0 件を確かめる）。
pub fn cases<S: RevocationStore>() -> Vec<Case<S>> {
    Vec::new()
}

/// outbox の貸出の契約のケース表。
///
/// - [0] 多送信者の送出（ADB-14・AUDB-22。強制終了なし）
/// - [1] 完了せずに止まった貸出を、期限が切れた後に生き残りが回収する（プロセス内で止める〔モック〕の再現。
///   SIGKILL は adapter-pg の試験が持つ）
pub fn outbox_lease_cases<S: RevocationStore + OutboxNoticeSeed>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "ADB-14",
            run: multi_sender_no_kill::<S>,
        },
        Case {
            id: "ADB-14/abandoned-lease",
            run: abandoned_lease_recovered::<S>,
        },
    ]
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

/// 送出の後に完了するか、完了せずに止まるか（送出の途中で止まった状態の再現に使う）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutboxSendStep {
    /// 完了を呼んで続ける。
    Complete,
    /// 完了を呼ばずに駆動を終える（貸出を持ったままの未完了の行が残る）。
    Abandon,
}

/// 送信者 1 本の駆動の結果。件数だけで、ID・`jti` を持たない（SECR-23〜27）。
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct OutboxSenderOutcome {
    sent: usize,
    complete_false: usize,
    errors: usize,
    over_limit: usize,
    abandoned: usize,
}

impl OutboxSenderOutcome {
    /// 件数から作る（別プロセスの結果の取り込み用）。
    pub fn from_counts(
        sent: usize,
        complete_false: usize,
        errors: usize,
        over_limit: usize,
        abandoned: usize,
    ) -> Self {
        Self {
            sent,
            complete_false,
            errors,
            over_limit,
            abandoned,
        }
    }
    /// 貸出が返った回数。
    pub fn sent(&self) -> usize {
        self.sent
    }
    /// 完了が `false` を返した数。
    pub fn complete_false(&self) -> usize {
        self.complete_false
    }
    /// 貸出・完了が誤りを返した数。
    pub fn errors(&self) -> usize {
        self.errors
    }
    /// 貸出の上限を超えて打ち切られた数。
    pub fn over_limit(&self) -> usize {
        self.over_limit
    }
    /// 完了せずに止まった数。
    pub fn abandoned(&self) -> usize {
        self.abandoned
    }
    /// 別の結果を足す。
    pub fn merge(&mut self, other: &Self) {
        self.sent += other.sent;
        self.complete_false += other.complete_false;
        self.errors += other.errors;
        self.over_limit += other.over_limit;
        self.abandoned += other.abandoned;
    }
}

impl fmt::Debug for OutboxSenderOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "sent={} complete_false={} errors={} over_limit={} abandoned={}",
            self.sent, self.complete_false, self.errors, self.over_limit, self.abandoned
        )
    }
}

fn sender_id(proc_no: usize, sender_no: usize) -> Option<OutboxSenderId> {
    sender_id_tagged(ID_TAG, proc_no, sender_no)
}

fn sender_id_tagged(tag: u8, proc_no: usize, sender_no: usize) -> Option<OutboxSenderId> {
    OutboxSenderId::new(vec![
        tag,
        u8::try_from(proc_no).ok()?,
        u8::try_from(sender_no).ok()?,
    ])
}

/// 1 回だけ Pending を返して他の送信者へ制御を渡す（AUDB-22: 貸出の後・完了の前に他の送信者を進める）。
pub(super) async fn yield_once() {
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

/// 送信者 1 本を、貸出が `None` になるか、誤り・上限超過・`Abandon` が出るまで駆動する。
///
/// 貸出 → `on_sent`（送出の記録。ここで `Abandon` を返すと完了しない）→ 完了、の順。
/// 時刻は `now` から毎回読む。この関数自身は時計を持たない（AUDB-16）。
/// 戻り値の `sent` が `limit` を超える貸出は `over_limit` として打ち切る（同じ件を貸し続ける実装の検知）。
pub async fn run_outbox_sender<S: RevocationStore>(
    store: &S,
    sender: &OutboxSenderId,
    now: &(dyn Fn() -> i64 + Sync),
    lease_ms: NonZeroU32,
    limit: usize,
    on_sent: &mut (dyn FnMut(&OutboxJti) -> OutboxSendStep + Send),
) -> OutboxSenderOutcome {
    let mut out = OutboxSenderOutcome::default();
    loop {
        match store.lease_outbox_notice(sender, now(), lease_ms).await {
            Ok(Some(n)) => {
                if out.sent >= limit {
                    out.over_limit += 1;
                    return out;
                }
                out.sent += 1;
                if on_sent(n.jti()) == OutboxSendStep::Abandon {
                    out.abandoned += 1;
                    return out;
                }
                yield_once().await;
                match store.complete_outbox_notice(n.entry_id(), now()).await {
                    Ok(true) => {}
                    Ok(false) => out.complete_false += 1,
                    Err(_) => {
                        out.errors += 1;
                        return out;
                    }
                }
            }
            Ok(None) => return out,
            Err(_) => {
                out.errors += 1;
                return out;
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
    type SenderRun<'a> =
        Pin<Box<dyn Future<Output = (Vec<OutboxJti>, OutboxSenderOutcome)> + Send + 'a>>;
    let mut futs: Vec<SenderRun<'_>> = Vec::new();
    for (p, store) in processes.iter().enumerate() {
        for s in 0..senders_per_process {
            let store: &S = store;
            futs.push(Box::pin(async move {
                let mut sent = Vec::new();
                let out = match sender_id(p, s) {
                    Some(id) => {
                        run_outbox_sender(
                            store,
                            &id,
                            &|| now_ms,
                            lease_ms,
                            seeded.len(),
                            &mut |j: &OutboxJti| {
                                sent.push(j.clone());
                                OutboxSendStep::Complete
                            },
                        )
                        .await
                    }
                    None => OutboxSenderOutcome::from_counts(0, 0, 1, 0, 0),
                };
                (sent, out)
            }));
        }
    }
    let logs = join_all(futs).await;

    let mut counts: HashMap<&OutboxJti, usize> = HashMap::new();
    let mut total = OutboxSenderOutcome::default();
    for (sent, out) in &logs {
        total.merge(out);
        for j in sent {
            *counts.entry(j).or_default() += 1;
        }
    }
    let (complete_false, mut errors, over_limit, sent) = (
        total.complete_false,
        total.errors,
        total.over_limit,
        total.sent,
    );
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

/// 強制終了ありの送出の集計。欄は件数だけで、ID・`jti` を持たない（SECR-23〜27）。
#[derive(Clone, PartialEq, Eq)]
pub struct OutboxKillTally {
    seeded: usize,
    sent: usize,
    distinct: usize,
    duplicate_sends: usize,
    missing: usize,
    unexpected: usize,
    complete_false: usize,
    errors: usize,
    over_limit: usize,
    leftover: usize,
    held_at_kill: usize,
    held_recovered: usize,
    truncated_lines: usize,
}

impl OutboxKillTally {
    /// 投入した件数。
    pub fn seeded(&self) -> usize {
        self.seeded
    }
    /// 送出の記録の行の数（止めた側の完全な行と生き残った側の行の和）。
    pub fn sent(&self) -> usize {
        self.sent
    }
    /// 送られた `jti` の種類の数。
    pub fn distinct(&self) -> usize {
        self.distinct
    }
    /// 同じ `jti` の 2 回目以降の送出の数。at-least-once なので記録だけで、合否に入れない。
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
    /// 止める時点で、貸出を持ち未完了だった件数。
    pub fn held_at_kill(&self) -> usize {
        self.held_at_kill
    }
    /// その件のうち、生き残った側が送出した件数。
    pub fn held_recovered(&self) -> usize {
        self.held_recovered
    }
    /// 全送信者の終了後、期限切れの取り直しでまだ貸せた件数。
    pub fn leftover(&self) -> usize {
        self.leftover
    }
    /// kill で切れて数えなかった末尾の行の数（記録だけ）。
    pub fn truncated_lines(&self) -> usize {
        self.truncated_lines
    }

    fn common_clean(&self) -> bool {
        self.missing == 0
            && self.unexpected == 0
            && self.complete_false == 0
            && self.errors == 0
            && self.over_limit == 0
            && self.leftover == 0
            && self.distinct == self.seeded
    }

    /// 強制終了ありの期待（AUDB-22）。止める前の状態が作れていない（`held_at_kill` が 0）実行は不合格にする。
    /// 重複の送出は条件に入れない。
    pub fn is_clean_after_kill(&self) -> bool {
        self.held_at_kill >= 1 && self.held_recovered == self.held_at_kill && self.common_clean()
    }

    /// 強制終了なしの期待。重複 0・送出の回数が投入の件数と一致を足す。
    pub fn is_clean_without_kill(&self) -> bool {
        self.duplicate_sends == 0 && self.sent == self.seeded && self.common_clean()
    }
}

impl fmt::Debug for OutboxKillTally {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "seeded={} sent={} distinct={} duplicates={} missing={} unexpected={} complete_false={} errors={} over_limit={} leftover={} held_at_kill={} held_recovered={} truncated_lines={}",
            self.seeded,
            self.sent,
            self.distinct,
            self.duplicate_sends,
            self.missing,
            self.unexpected,
            self.complete_false,
            self.errors,
            self.over_limit,
            self.leftover,
            self.held_at_kill,
            self.held_recovered,
            self.truncated_lines
        )
    }
}

/// 止めた側の送出の記録（`victim_sent`）と生き残った側の記録（`survivor_sent`）から、取りこぼしと重複を数える。
///
/// `held` は止める直前に貸出を持ち未完了だった `jti`。`outcome` は生き残った側の合算、`leftover` は終了後の
/// 取り直しで貸せた件数、`truncated` は kill で切れた行の数。
pub fn tally_outbox_sends_after_kill(
    seeded: &[OutboxJti],
    victim_sent: &[OutboxJti],
    survivor_sent: &[OutboxJti],
    held: &[OutboxJti],
    outcome: &OutboxSenderOutcome,
    leftover: usize,
    truncated: usize,
) -> OutboxKillTally {
    let mut counts: HashMap<&OutboxJti, usize> = HashMap::new();
    for j in victim_sent.iter().chain(survivor_sent) {
        *counts.entry(j).or_default() += 1;
    }
    let known: HashSet<&OutboxJti> = seeded.iter().collect();
    let survivor: HashSet<&OutboxJti> = survivor_sent.iter().collect();
    let held_set: HashSet<&OutboxJti> = held.iter().collect();
    OutboxKillTally {
        seeded: seeded.len(),
        sent: victim_sent.len() + survivor_sent.len(),
        distinct: counts.keys().filter(|j| known.contains(*j)).count(),
        duplicate_sends: counts.values().map(|c| c - 1).sum(),
        missing: seeded.iter().filter(|j| !counts.contains_key(j)).count(),
        unexpected: counts.keys().filter(|j| !known.contains(*j)).count(),
        complete_false: outcome.complete_false,
        errors: outcome.errors,
        over_limit: outcome.over_limit,
        leftover,
        held_at_kill: held_set.len(),
        held_recovered: held_set.iter().filter(|j| survivor.contains(*j)).count(),
        truncated_lines: truncated,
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

/// 止める側の送信者を完了せずに止め、期限が切れた後に生き残りの送信者が回収できることを見る。
///
/// 時刻は引数で渡し時計を読まない（AUDB-16）。生き残りは期限ちょうど（`lease_expires_at_ms <= now`）で動かす。
/// 止める前の状態が作れない実行は `Err`（合格と読まない）。
fn abandoned_lease_recovered<S: RevocationStore + OutboxNoticeSeed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let seeded = seed_outbox_notices(store, ABANDON_TAG, ABANDON_NOTICES).await?;
        let lease = NonZeroU32::new(LEASE_MS).ok_or_else(|| "lease".to_string())?;
        let later = NOW_MS
            .checked_add(i64::from(LEASE_MS))
            .ok_or_else(|| "time".to_string())?;
        let probe = later
            .checked_add(i64::from(LEASE_MS) + 1)
            .ok_or_else(|| "time".to_string())?;
        let limit = seeded.len();
        let mut victim_sent = Vec::new();
        let mut held = Vec::new();
        for s in 0..SENDERS {
            let id = sender_id_tagged(ABANDON_TAG, 0, s).ok_or_else(|| "sender id".to_string())?;
            let mut sent_here = 0usize;
            let mut last = None;
            let out = run_outbox_sender(
                store,
                &id,
                &|| NOW_MS,
                lease,
                limit,
                &mut |j: &OutboxJti| {
                    sent_here += 1;
                    victim_sent.push(j.clone());
                    if sent_here > ABANDON_COMPLETED {
                        last = Some(j.clone());
                        OutboxSendStep::Abandon
                    } else {
                        OutboxSendStep::Complete
                    }
                },
            )
            .await;
            if out.abandoned() != 1 || out.errors() != 0 {
                return Err("abandoned lease: setup".to_string());
            }
            held.extend(last);
        }
        let mut survivor_sent = Vec::new();
        let mut total = OutboxSenderOutcome::default();
        for s in 0..SENDERS {
            let id = sender_id_tagged(ABANDON_TAG, 1, s).ok_or_else(|| "sender id".to_string())?;
            let out =
                run_outbox_sender(store, &id, &|| later, lease, limit, &mut |j: &OutboxJti| {
                    survivor_sent.push(j.clone());
                    OutboxSendStep::Complete
                })
                .await;
            total.merge(&out);
        }
        let mut leftover = 0;
        let probe_id =
            sender_id_tagged(ABANDON_TAG, 2, 0).ok_or_else(|| "sender id".to_string())?;
        match store.lease_outbox_notice(&probe_id, probe, lease).await {
            Ok(Some(_)) => leftover = 1,
            Ok(None) => {}
            Err(_) => total.errors += 1,
        }
        let tally = tally_outbox_sends_after_kill(
            &seeded,
            &victim_sent,
            &survivor_sent,
            &held,
            &total,
            leftover,
            0,
        );
        if tally.is_clean_after_kill() {
            Ok(())
        } else {
            Err(format!("abandoned lease: {tally:?}"))
        }
    })
}
