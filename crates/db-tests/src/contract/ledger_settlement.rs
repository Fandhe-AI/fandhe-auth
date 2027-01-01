//! 領域「欠番を済みにする操作の監査の記録」の契約テストの本体（`AUDB-70`・`HOST-12`。#8145）。
//!
//! - 台帳と適用の DB の組を 1 つの型で受ける。記録の読み返しと、記録だけを失敗させる口が要る。
//! - 欠番は、台帳の読み取りから記録を隠して作る。どのケースも番号が止まらない状態で終える。
//! - 前提はケースの間にほかの書き手が追記・再適用・欠番の記録をしないこと。
//! - 担当と時刻は試験の値。不合格の理由は固定の文言だけで、ID と番号の値を出さない（`SECR-23`）。
//!
//! 合格しても次は見つからない: 記録と番号の更新が別のトランザクションで、途中で止まる形。記録を後から書き換える
//! 口や権限。担当が本当に人かどうか。台帳の ID が未登録のときに残る記録。競合で負けた側の記録と、並行に
//! 成功した 2 回の記録の件数。番号 0 件のときの記録の失敗。
//!
//! 合格は `AUDB-70` の確定にならない（`ACPT-7`）。ID・名前は仮称で人の確認待ち。

use super::ledger_application::mark::{appended, drain, expect_number, try_mark};
use super::ledger_application::settle::{Hidden, approved, lag_confirmed, settle, settle_once};
use super::ledger_application::{applied, confirm::confirmed, rows};
use super::ledger_identity::cases::Retagged;
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    LedgerApplicationStore, LedgerApplyError, LedgerChange, LedgerGapSettlement, LedgerGaps,
    LedgerId, LedgerOperatorId, LedgerSeq, StoreError, TombstoneLedger,
};
use std::future::Future;
use std::num::NonZeroU32;

const PAGE: u32 = 1_000;
/// 2 人の担当と時刻（試験の値）。担当は UTF-8 でないバイトにし、文字列へ直して潰す保存を落とす。
const FIRST: (u8, i64) = (0xFF, 10);
const SECOND: (u8, i64) = (0xFE, 20);

/// 残った監査の記録 1 件（仮称）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LedgerSettlementEntry {
    /// 確かめた運用担当。
    pub operator: LedgerOperatorId,
    /// 操作に渡した時刻。
    pub at_ms: i64,
    /// 台帳の ID。
    pub ledger: LedgerId,
    /// 済みにした番号（渡した順）。
    pub numbers: Vec<LedgerSeq>,
}

impl LedgerSettlementEntry {
    /// 保存した欄から作る（読み返しの口の実装が使う）。
    pub fn new(
        operator: LedgerOperatorId,
        at_ms: i64,
        ledger: LedgerId,
        numbers: Vec<LedgerSeq>,
    ) -> Self {
        Self {
            operator,
            at_ms,
            ledger,
            numbers,
        }
    }
}

/// 欠番の操作の監査の記録を読み返す試験専用の口（仮称・人の確認待ち）。既定の実装は置かない（`HOST-23`）。
pub trait LedgerSettlementReadBack: Send + Sync {
    /// 残っている記録の全部を、古い順に返す。
    fn read_ledger_settlements(
        &self,
    ) -> impl Future<Output = Result<Vec<LedgerSettlementEntry>, StoreError>> + Send;
}

/// 監査の記録の保存だけを失敗させる試験専用の口（仮称・人の確認待ち）。既定の実装は置かない（`HOST-23`）。
/// 本番の構成に入れない。
///
/// - 業務の書き込みは [`LedgerApplicationStore::settle_ledger_gaps`] と同じ順・同じ単位で流し、失敗させるのは
///   記録の保存だけにする。状態を書く前に打ち切ると、この表は何も確かめない。
/// - 失敗の状態は呼び出しの中で解除する（誤りで抜けるときも）。
pub trait LedgerSettlementRecordFailure: Send + Sync {
    /// 記録の保存が失敗する `settle_ledger_gaps`。
    fn settle_ledger_gaps_failing_record(
        &self,
        settlement: &LedgerGapSettlement,
    ) -> impl Future<Output = Result<(), LedgerApplyError>> + Send;
}

/// 欠番の操作の監査の記録の契約のケース表（仮称）。
pub fn cases<
    S: TombstoneLedger
        + LedgerApplicationStore
        + LedgerSettlementReadBack
        + LedgerSettlementRecordFailure,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-70/settlement-is-recorded",
            run: is_recorded::<S>,
        },
        Case {
            id: "AUDB-70/settlement-record-failure-changes-nothing",
            run: record_failure_changes_nothing::<S>,
        },
        Case {
            id: "AUDB-70/refused-settlement-leaves-no-record",
            run: refusal_leaves_no_record::<S>,
        },
    ]
}

async fn entries<S: LedgerSettlementReadBack>(
    store: &S,
) -> Result<Vec<LedgerSettlementEntry>, String> {
    store
        .read_ledger_settlements()
        .await
        .map_err(|_| "settlement records: read failed".to_owned())
}

/// 記録が `before` のままに、`added` の 1 件だけを足した状態である。
async fn expect_added<S: LedgerSettlementReadBack>(
    store: &S,
    before: &mut Vec<LedgerSettlementEntry>,
    added: &LedgerGapSettlement,
    ctx: &str,
) -> Result<(), String> {
    before.push(LedgerSettlementEntry::new(
        added.operator().clone(),
        added.at_ms(),
        added.ledger(),
        added.numbers().to_vec(),
    ));
    if entries(store).await? != *before {
        return Err(format!("{ctx}: the settlement records differ"));
    }
    Ok(())
}

/// `hidden` を読み取りから隠して、`after` より後の欠番を確定する。
async fn gaps_of<S: TombstoneLedger>(
    ledger: &S,
    after: Option<LedgerSeq>,
    hidden: Vec<LedgerSeq>,
) -> Result<LedgerGaps, String> {
    let view = Hidden {
        inner: ledger,
        hidden,
    };
    let limit = NonZeroU32::new(PAGE).ok_or("page size")?;
    LedgerGaps::from_ledger(&view, after, limit)
        .await
        .map_err(|_| "gaps: the ledger read was not confirmed".to_owned())
}

fn marks<const N: usize>() -> [LedgerChange; N] {
    std::array::from_fn(|_| LedgerChange::automatic_mark())
}

/// 成功のたびに、担当・時刻・台帳の ID・番号が 1 件ずつ増え、前の記録は変わらない。番号が 0 件でも残す。
fn is_recorded<
    S: TombstoneLedger
        + LedgerApplicationStore
        + LedgerSettlementReadBack
        + LedgerSettlementRecordFailure,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        rows::prepare_ledger_id(store, store).await?;
        let base = drain(store).await?;
        let [hidden, last] = appended(store, base, marks()).await?;
        try_mark(store, &last)
            .await
            .map_err(|_| "the mark after the gap was refused".to_owned())?;
        let mut before = entries(store).await?;
        let gaps = gaps_of(store, base, vec![hidden.seq()]).await?;
        if !gaps.numbers().contains(&hidden.seq()) {
            return Err("the hidden number is not a gap".to_owned());
        }
        for ((operator, at_ms), ctx) in [(FIRST, "first"), (SECOND, "second")] {
            let settlement = approved(gaps.clone(), operator, at_ms)?;
            settle_once(store, &settlement)
                .await
                .map_err(|_| format!("{ctx}: settling failed"))?;
            expect_added(store, &mut before, &settlement, ctx).await?;
        }
        let none = gaps_of(store, Some(last.seq()), Vec::new()).await?;
        if !none.numbers().is_empty() {
            return Err("the empty gaps are not empty".to_owned());
        }
        let none = approved(none, FIRST.0, FIRST.1)?;
        settle_once(store, &none)
            .await
            .map_err(|_| "empty: settling failed".to_owned())?;
        expect_added(store, &mut before, &none, "empty").await
    })
}

/// 記録を書けなければ `Err` で、番号も区分も記録も変わらない。解いた後の同じ呼び出しは成功する。
fn record_failure_changes_nothing<
    S: TombstoneLedger
        + LedgerApplicationStore
        + LedgerSettlementReadBack
        + LedgerSettlementRecordFailure,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        rows::prepare_ledger_id(store, store).await?;
        // 1 回目は区分が残らないことを印の適用で見る。2 回目は同じ呼び出しを呼び直す。
        for retry in [false, true] {
            let previous = lag_confirmed(store).await?;
            let base = applied(store).await?;
            let [hidden, last] = appended(store, base, marks()).await?;
            try_mark(store, &last)
                .await
                .map_err(|_| "the mark after the gap was refused".to_owned())?;
            let mut before = entries(store).await?;
            let gaps = gaps_of(store, base, vec![hidden.seq()]).await?;
            let settlement = approved(gaps, FIRST.0, FIRST.1)?;
            match store.settle_ledger_gaps_failing_record(&settlement).await {
                Err(LedgerApplyError::Store(_)) => {}
                Err(_) => return Err("failing record: refused for the ledger id".to_owned()),
                Ok(()) => return Err("failing record: accepted".to_owned()),
            }
            expect_number(store, base, "failing record").await?;
            if confirmed(store).await? != Some(previous) {
                return Err("failing record: the confirmed seq moved".to_owned());
            }
            if entries(store).await? != before {
                return Err("failing record: the settlement records differ".to_owned());
            }
            if retry {
                settle_once(store, &settlement)
                    .await
                    .map_err(|_| "retry: settling failed".to_owned())?;
                expect_added(store, &mut before, &settlement, "retry").await?;
            } else {
                try_mark(store, &hidden)
                    .await
                    .map_err(|_| "failing record: the number was left as a gap".to_owned())?;
                // 元から飛び番になる台帳では、残る欠番を済みにしてから末尾まで進んだことを見る。
                settle(store, store, base).await?;
            }
            expect_number(store, Some(last.seq()), "after the failing record").await?;
        }
        Ok(())
    })
}

/// 適用済みの番号との食い違いと、台帳の ID の違いは、記録を残さない。
fn refusal_leaves_no_record<
    S: TombstoneLedger
        + LedgerApplicationStore
        + LedgerSettlementReadBack
        + LedgerSettlementRecordFailure,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let registered = rows::prepare_ledger_id(store, store).await?;
        let base = drain(store).await?;
        let [done, tail] = appended(store, base, marks()).await?;
        try_mark(store, &done)
            .await
            .map_err(|_| "the mark before the conflict was refused".to_owned())?;
        let before = entries(store).await?;
        let gaps = gaps_of(store, base, vec![done.seq()]).await?;
        let [fresh, _] = appended(store, Some(tail.seq()), marks()).await?;
        let mut other = registered.to_bytes();
        other[0] ^= 1;
        let foreign = Retagged {
            inner: store,
            id: LedgerId::new(other),
        };
        let foreign = gaps_of(&foreign, Some(tail.seq()), vec![fresh.seq()]).await?;
        if gaps.numbers().is_empty() || foreign.numbers().is_empty() {
            return Err("the gaps to be refused are empty".to_owned());
        }
        for (gaps, ctx) in [
            (gaps, "a gap over an applied record"),
            (foreign, "another ledger"),
        ] {
            let settlement = approved(gaps, FIRST.0, FIRST.1)?;
            if settle_once(store, &settlement).await.is_ok() {
                return Err(format!("{ctx}: accepted"));
            }
            if entries(store).await? != before {
                return Err(format!("{ctx}: a settlement record was left"));
            }
        }
        drain(store).await?;
        Ok(())
    })
}
