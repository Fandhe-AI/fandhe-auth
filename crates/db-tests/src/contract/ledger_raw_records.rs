//! 領域「追記の操作を通さずに保存先へ足された台帳の記録」の契約テストの本体（TASK-617 7/8。AUDB-68・AUDB-70・ORST-4・ORST-13）。
//!
//! - 足す口 [`LedgerRawAppend`] は試験専用で、契約の操作ではない。
//! - 期待する番号は足したときの戻り値から作る（読んだ記録の actor から作ると、書き換えて読む保存先を見逃す）。
//! - 足した記録は適用されず番号が止まったまま残るので、前のケースや前の回の記録が残っていても成り立つように見る。
//!   番号が止まる状態で終わるので、この表は候補に最後に流す。
//! - 前提はケースの間にほかの書き手が追記・再適用をしないこと。欠番は許す。
//! - 不合格の理由は件数・番号・固定の文言だけで、ID を出さない（SECR-23）。
//!
//! 合格は AUDB-68・AUDB-70 の確定にならない（ACPT-7）。ID・名前は仮称で人の確認待ち。

use super::ledger_application::{applied, expect_lists, reapply};
use super::tombstone_ledger::{all_changes, append, entry, last, principal_actor, read_rest, tag};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    LedgerActor, LedgerApplicationStore, LedgerChange, LedgerEntryKind, LedgerHead,
    LedgerReapplyReport, LedgerRecord, LedgerSeq, LedgerSeqMatch, LedgerWriterId, PrincipalId,
    StoreError, TombstoneLedger,
};
use fandhe_auth_core::external_login::ConnectionId;
use std::future::Future;

/// `Retryable` をやり直す回数の上限（試験の値）。
const RETRIES: usize = 20;

/// 追記の操作を通さずに台帳の保存先へ 1 件を足す、試験専用の口（仮称）。既定の実装は置かない（HOST-23）。
///
/// 実装の義務:
/// - actor を検査・補完しない。`None` は actor の無い記録として保存する。
/// - 番号は通常の追記と同じ採番で取り、重複させない。
/// - 本番の型・本番の依存に実装しない（試験の包みの型に実装する）。
/// - 保存先の制約で足せないときは `Err` を返す（そのケースは不合格になる）。
pub trait LedgerRawAppend: Send + Sync {
    /// 渡した値のまま 1 件を足し、採番した番号を返す。
    fn append_raw_ledger_record(
        &self,
        change: &LedgerChange,
        actor: Option<&LedgerActor>,
        at_ms: i64,
        writer: Option<LedgerWriterId>,
    ) -> impl Future<Output = Result<LedgerSeq, StoreError>> + Send;
}

/// 追記の操作を通さない記録の契約のケース表。
pub fn cases<S: TombstoneLedger + LedgerApplicationStore + LedgerRawAppend>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-68/raw-record-read-as-stored",
            run: read_as_stored::<S>,
        },
        Case {
            id: "ORST-13/raw-record-not-applied",
            run: not_applied::<S>,
        },
        Case {
            id: "AUDB-70/raw-record-keeps-difference",
            run: keeps_difference::<S>,
        },
    ]
}

/// 足す。`Retryable` だけ上限つきでやり直す。
async fn add<S: LedgerRawAppend>(
    store: &S,
    change: &LedgerChange,
    actor: Option<&LedgerActor>,
    at_ms: i64,
    writer: Option<LedgerWriterId>,
) -> Result<LedgerSeq, String> {
    for _ in 0..RETRIES {
        match store
            .append_raw_ledger_record(change, actor, at_ms, writer)
            .await
        {
            Ok(seq) => return Ok(seq),
            Err(StoreError::Retryable) => crate::contract::yield_once().await,
            Err(_) => return Err("raw append failed".to_owned()),
        }
    }
    Err("raw append: retries exhausted".to_owned())
}

/// 状態を変える種類が受けない actor。
fn refused_actors() -> [Option<LedgerActor>; 3] {
    [
        None,
        Some(LedgerActor::AutomaticMark),
        Some(LedgerActor::AutomaticRecord),
    ]
}

/// 印が受けない actor。
fn refused_mark_actors() -> Result<[Option<LedgerActor>; 3], String> {
    Ok([
        None,
        Some(LedgerActor::AutomaticRecord),
        Some(principal_actor()?),
    ])
}

/// AUDB-68: 足した記録は、actor の欠けと書き手の ID の欠けも含めて、入れたとおりに 1 回だけ読める。
fn read_as_stored<S: TombstoneLedger + LedgerRawAppend>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let after = last(store).await?;
        let tag = tag("raw-read", after);
        let mut wanted = Vec::new();
        for change in all_changes(&tag)? {
            for actor in refused_actors() {
                wanted.push((change.clone(), actor));
            }
        }
        for actor in refused_mark_actors()? {
            wanted.push((LedgerChange::automatic_mark(), actor));
        }
        let mut added = Vec::with_capacity(wanted.len());
        for ((change, actor), at_ms) in wanted.into_iter().zip(1_i64..) {
            let writer = (at_ms % 2 == 0).then(|| LedgerWriterId::new([0x62; 16]));
            let seq = add(store, &change, actor.as_ref(), at_ms, writer).await?;
            let ledger = store
                .ledger_head()
                .await
                .map_err(|_| "head: read failed")?
                .ledger();
            added.push(LedgerRecord::new(ledger, seq, change, actor, at_ms, writer));
        }
        let records = read_rest(store, after).await?;
        let differs = added
            .iter()
            .filter(|want| {
                let mut at_seq = records.iter().filter(|r| r.seq() == want.seq());
                at_seq.next() != Some(*want) || at_seq.next().is_some()
            })
            .count();
        if differs != 0 {
            return Err(format!(
                "added records not read as stored = {differs} of {}",
                added.len()
            ));
        }
        Ok(())
    })
}

/// 再適用の結果が、足した記録を全て飛ばしたと返し、最初の 1 件より手前で止まっていることを確かめる。
async fn expect_halted<S: LedgerApplicationStore>(
    store: &S,
    report: &LedgerReapplyReport,
    raw: &[LedgerSeq],
    ctx: &str,
) -> Result<LedgerSeq, String> {
    let skipped = report.skipped_without_actor();
    let not_once = raw
        .iter()
        .filter(|seq| skipped.iter().filter(|s| s == seq).count() != 1)
        .count();
    if not_once != 0 {
        return Err(format!(
            "{ctx}: added records missing from the report = {not_once}"
        ));
    }
    let first = raw.iter().min().copied().ok_or("no added record")?;
    let halted = report
        .halted_at_skipped()
        .filter(|seq| *seq <= first)
        .ok_or_else(|| format!("{ctx}: not halted before the added records"))?;
    if report.applied_seq() != applied(store).await? {
        return Err(format!("{ctx}: applied seq differs from the store"));
    }
    Ok(halted)
}

/// ORST-13: 足された記録は適用せず、後ろに人の記録があっても番号が手前で止まる。
///
/// 業務の状態は接続の 2 つの一覧で見る。本人・資格情報・鍵の状態は [`super::ledger_effects`] が見る。
fn not_applied<S: TombstoneLedger + LedgerApplicationStore + LedgerRawAppend>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let after = applied(store).await?;
        let tag = tag("raw-apply", last(store).await?);
        let connection = |name: &str| {
            ConnectionId::new(format!("{tag}-{name}")).map_err(|_| "connection id".to_owned())
        };
        let (off, on) = (connection("off")?, connection("on")?);
        let (only_raw, later) = (connection("only-raw")?, connection("later")?);
        let human = principal_actor()?;

        let mut humans = Vec::new();
        for (change, at_ms) in [
            LedgerChange::connection_disable(off.clone()),
            LedgerChange::connection_reenable(on.clone()),
        ]
        .into_iter()
        .zip(1_i64..)
        {
            humans.push(append(store, &entry(change, human.clone(), at_ms)?).await?);
        }
        let before = humans.iter().max().copied();

        let [none, mark, record] = refused_actors();
        let mut wanted = vec![
            (LedgerChange::connection_reenable(off.clone()), none),
            (LedgerChange::connection_disable(on.clone()), record),
            (LedgerChange::connection_disable(only_raw.clone()), mark),
        ];
        let others = all_changes(&tag)?.into_iter().filter(|c| {
            !matches!(
                c.kind(),
                LedgerEntryKind::ConnectionDisable | LedgerEntryKind::ConnectionReenable
            )
        });
        wanted.extend(others.zip(refused_actors().into_iter().cycle()));
        for actor in refused_mark_actors()? {
            wanted.push((LedgerChange::automatic_mark(), actor));
        }
        let mut raw = Vec::with_capacity(wanted.len());
        for ((change, actor), at_ms) in wanted.into_iter().zip(10_i64..) {
            let writer = (at_ms % 2 == 0).then(|| LedgerWriterId::new([0x62; 16]));
            raw.push(add(store, &change, actor.as_ref(), at_ms, writer).await?);
        }

        let next = PrincipalId::new(format!("{tag}-next").into_bytes()).ok_or("principal id")?;
        for (change, at_ms) in [
            LedgerChange::contact_change(next),
            LedgerChange::connection_disable(later.clone()),
        ]
        .into_iter()
        .zip(100_i64..)
        {
            humans.push(append(store, &entry(change, human.clone(), at_ms)?).await?);
        }

        let records = read_rest(store, after).await?;
        let mut reached = None;
        for ctx in ["first", "again"] {
            let report = reapply(store, after, &records, ctx).await?;
            let halted = expect_halted(store, &report, &raw, ctx).await?;
            if humans
                .iter()
                .any(|seq| report.skipped_without_actor().contains(seq))
            {
                return Err(format!("{ctx}: a record with a human actor was skipped"));
            }
            let now = report.applied_seq();
            // 止まった位置がこのケースの記録なら、直前の人の記録までは適用済み。
            let own = raw.iter().min() == Some(&halted);
            if now < after || (own && now < before) || reached.is_some_and(|r| r != now) {
                return Err(format!("{ctx}: applied seq is not the expected one"));
            }
            reached = Some(now);
            expect_lists(&report, &records, &records, ctx)?;
            let disabled = report.connections_to_disable();
            let enabled = report.connections_to_reenable();
            if !disabled.contains(&off)
                || !enabled.contains(&on)
                || !disabled.contains(&later)
                || disabled.contains(&only_raw)
                || enabled.contains(&only_raw)
            {
                return Err(format!("{ctx}: an added record changed a connection"));
            }
        }
        Ok(())
    })
}

/// AUDB-70: 足された記録で止まった状態は、台帳の最後の番号との「一致」にならない。
fn keeps_difference<S: TombstoneLedger + LedgerApplicationStore + LedgerRawAppend>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let after = applied(store).await?;
        let tag = tag("raw-confirm", last(store).await?);
        let id = PrincipalId::new(tag.into_bytes()).ok_or("principal id")?;
        let change = LedgerChange::principal_suspension(id);
        let raw = add(store, &change, None, 1, None).await?;
        let records = read_rest(store, after).await?;
        let report = reapply(store, after, &records, "difference").await?;
        expect_halted(store, &report, &[raw], "difference").await?;

        let read = async || {
            store
                .confirmed_ledger_seq()
                .await
                .map_err(|_| "confirmed seq: read failed".to_owned())
        };
        let before = read().await?;
        let end = last(store).await?.ok_or("last seq: empty")?;
        let id = super::ledger_application::rows::prepare_ledger_id(store, store).await?;
        let tip = LedgerHead::new(id, Some(end))
            .tip()
            .ok_or("last seq: no tip")?;
        let mut result = Err(StoreError::Retryable);
        for _ in 0..RETRIES {
            result = store.advance_confirmed_ledger_seq(tip).await;
            if result != Err(StoreError::Retryable) {
                break;
            }
            crate::contract::yield_once().await;
        }
        let got = result.map_err(|_| "confirm failed".to_owned())?;
        if matches!(got, LedgerSeqMatch::Matched) || read().await? != before {
            return Err("the number was confirmed across an added record".to_owned());
        }
        Ok(())
    })
}
