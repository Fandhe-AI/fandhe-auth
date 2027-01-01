//! 発行の記録を保存先へ届けてから成功を返す構成の契約テスト（`AAUD-11`・`AAUD-9`。名前は仮称）。
//!
//! 対象は転送の完了を待つ方式の実装だけで、方式の選択を組込み先に強制しない（`LIB-1`）。
//! 比べるのは記録の ID だけで、記録の中身は見ない。
//! 判定は戻り値と、試験用の口が返す記録の ID の一覧で行う。参照実装の合格は組込み先の合格にも
//! `AAUD-11` の確定にも数えない（`ACPT-7`）。実際の保存先・プロセスの停止・実際の復元は見ない。

use std::future::Future;

use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{IssuanceRecordTransfer, Rejection, StoreError};

/// トークンを発行する経路。
///
/// non_exhaustive を付けない理由: 試験側の口が全ての経路の値を用意する（足し忘れをコンパイルで落とす）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferRoute {
    /// 認可コードの交換。
    Exchange,
    /// refresh の回転。
    Rotate,
}

const ROUTES: [TransferRoute; 2] = [TransferRoute::Exchange, TransferRoute::Rotate];

/// 契約テストが使う試験専用の口。本番の実装には置かない。
///
/// 発行の値は実装の側が持ち、ケースは番号で指す。`Ok(())` は「発行の成功の値を呼び出し元へ渡した」こと
/// だけを表す。消費済みの値の再提示と再利用の検知（`ReuseDetected`。成功の値は渡していない）は
/// `Err(StoreError::Rejected(Rejection::AlreadyConsumed))` を返す。保存先が止まっていても変えない。
/// 結果が不明だった発行の再提示は、`Err` であればよい。
pub trait IssuanceTransferProbe: IssuanceRecordTransfer {
    /// 発行に使う値（認可コードか refresh）を 1 つ用意して番号を返す。
    fn prepare_issuance(
        &self,
        route: TransferRoute,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// 応答の前の待ちを通る発行。同じ番号をもう一度渡すと、同じ値の再提示になる。
    fn issue(&self, prepared: u64) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 業務の commit の後、転送の前で止まった形の発行。
    fn issue_stopping_before_transfer(
        &self,
        prepared: u64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 発行の記録の書き込みを失敗させた発行。
    fn issue_with_record_failure(
        &self,
        prepared: u64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 保存先を止める（`false`）か戻す（`true`）。
    fn set_sink_available(&self, available: bool);

    /// 業務の DB に commit 済みの発行の記録の ID。
    fn committed_records(&self) -> impl Future<Output = Result<Vec<String>, StoreError>> + Send;

    /// 保存先にある記録の ID。重複があれば重複したまま返す。
    fn sink_records(&self) -> impl Future<Output = Result<Vec<String>, StoreError>> + Send;
}

/// 転送の完了を待つ構成のケース表。`factory` はケースごとに空の保存先を返し、保存先は動いている。
pub fn cases<S: IssuanceTransferProbe>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AAUD-11/success-after-receipt",
            run: success_after_receipt::<S>,
        },
        Case {
            id: "AAUD-11/sink-down-then-backfill",
            run: sink_down_then_backfill::<S>,
        },
        Case {
            id: "AAUD-11/stopped-before-transfer",
            run: stopped_before_transfer::<S>,
        },
        Case {
            id: "AAUD-11/no-success-after-timeout",
            run: no_success_after_timeout::<S>,
        },
        Case {
            id: "AAUD-11/record-failure",
            run: record_failure::<S>,
        },
        Case {
            id: "AAUD-11/rejection-while-sink-down",
            run: rejection_while_sink_down::<S>,
        },
        Case {
            id: "AAUD-11/backfill-while-down-and-twice",
            run: backfill_while_down_and_twice::<S>,
        },
    ]
}

fn check(ok: bool, what: &str, route: TransferRoute) -> Result<(), String> {
    if ok {
        Ok(())
    } else {
        Err(format!("{what} ({route:?})"))
    }
}

async fn prepare<S: IssuanceTransferProbe>(s: &S, route: TransferRoute) -> Result<u64, String> {
    s.prepare_issuance(route)
        .await
        .map_err(|e| format!("prepare failed: {e:?} ({route:?})"))
}

async fn committed<S: IssuanceTransferProbe>(s: &S) -> Result<Vec<String>, String> {
    s.committed_records()
        .await
        .map_err(|e| format!("committed records unreadable: {e:?}"))
}

async fn in_sink<S: IssuanceTransferProbe>(s: &S) -> Result<Vec<String>, String> {
    s.sink_records()
        .await
        .map_err(|e| format!("sink records unreadable: {e:?}"))
}

/// `before` に無い記録の ID。ちょうど 1 件でなければ失敗にする。
fn one_new(before: &[String], after: &[String], route: TransferRoute) -> Result<String, String> {
    let new: Vec<&String> = after.iter().filter(|id| !before.contains(id)).collect();
    match new.as_slice() {
        [one] => Ok((*one).clone()),
        _ => Err(format!("new records: {} ({route:?})", new.len())),
    }
}

fn count(ids: &[String], id: &str) -> usize {
    ids.iter().filter(|i| *i == id).count()
}

/// commit 済みの全件が保存先に 1 件ずつあり、ほかの記録が無い。
async fn all_exactly_once<S: IssuanceTransferProbe>(
    s: &S,
    route: TransferRoute,
) -> Result<(), String> {
    let committed = committed(s).await?;
    let sink = in_sink(s).await?;
    check(
        sink.len() == committed.len() && committed.iter().all(|id| count(&sink, id) == 1),
        "sink does not hold every committed record exactly once",
        route,
    )
}

/// 保存先を止めて発行し、`Unknown` と commit 済み・未到達の 1 件になることを見て番号と ID を返す。
async fn issue_while_down<S: IssuanceTransferProbe>(
    s: &S,
    route: TransferRoute,
) -> Result<(u64, String), String> {
    let prepared = prepare(s, route).await?;
    let before = committed(s).await?;
    s.set_sink_available(false);
    let result = s.issue(prepared).await;
    check(
        result == Err(StoreError::Unknown),
        "issuance with the sink down is not Unknown",
        route,
    )?;
    let id = one_new(&before, &committed(s).await?, route)?;
    check(
        count(&in_sink(s).await?, &id) == 0,
        "record reached a stopped sink",
        route,
    )?;
    Ok((prepared, id))
}

async fn backfill<S: IssuanceTransferProbe>(s: &S, route: TransferRoute) -> Result<(), String> {
    check(
        s.transfer_pending_issuance_records().await == Ok(()),
        "back-fill failed",
        route,
    )
}

fn success_after_receipt<S: IssuanceTransferProbe>(s: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for route in ROUTES {
            let prepared = prepare(s, route).await?;
            let before = committed(s).await?;
            check(s.issue(prepared).await == Ok(()), "issuance failed", route)?;
            let id = one_new(&before, &committed(s).await?, route)?;
            check(
                count(&in_sink(s).await?, &id) == 1,
                "success without exactly one record in the sink",
                route,
            )?;
        }
        Ok(())
    })
}

fn sink_down_then_backfill<S: IssuanceTransferProbe>(s: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for route in ROUTES {
            issue_while_down(s, route).await?;
            s.set_sink_available(true);
            backfill(s, route).await?;
            all_exactly_once(s, route).await?;
        }
        Ok(())
    })
}

fn stopped_before_transfer<S: IssuanceTransferProbe>(s: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for route in ROUTES {
            let prepared = prepare(s, route).await?;
            let before = committed(s).await?;
            check(
                s.issue_stopping_before_transfer(prepared).await == Ok(()),
                "commit failed",
                route,
            )?;
            let id = one_new(&before, &committed(s).await?, route)?;
            check(
                count(&in_sink(s).await?, &id) == 0,
                "the stopped issuance already reached the sink",
                route,
            )?;
            backfill(s, route).await?;
            all_exactly_once(s, route).await?;
        }
        Ok(())
    })
}

fn no_success_after_timeout<S: IssuanceTransferProbe>(s: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for route in ROUTES {
            // 後送りの前の再提示と、後送りの後の再提示の両方を見る。
            for backfill_first in [false, true] {
                let (prepared, _) = issue_while_down(s, route).await?;
                s.set_sink_available(true);
                if backfill_first {
                    backfill(s, route).await?;
                }
                check(
                    s.issue(prepared).await.is_err(),
                    "the same value succeeded after an unknown result",
                    route,
                )?;
            }
        }
        Ok(())
    })
}

fn record_failure<S: IssuanceTransferProbe>(s: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for route in ROUTES {
            let prepared = prepare(s, route).await?;
            let before = committed(s).await?;
            let sink_before = in_sink(s).await?.len();
            check(
                s.issue_with_record_failure(prepared).await.is_err(),
                "issuance without a record succeeded",
                route,
            )?;
            check(
                committed(s).await?.len() == before.len(),
                "a record was committed",
                route,
            )?;
            check(
                in_sink(s).await?.len() == sink_before,
                "a record was sent before the commit",
                route,
            )?;
        }
        Ok(())
    })
}

fn rejection_while_sink_down<S: IssuanceTransferProbe>(s: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for route in ROUTES {
            s.set_sink_available(true);
            let prepared = prepare(s, route).await?;
            check(s.issue(prepared).await == Ok(()), "issuance failed", route)?;
            s.set_sink_available(false);
            check(
                matches!(
                    s.issue(prepared).await,
                    Err(StoreError::Rejected(Rejection::AlreadyConsumed))
                ),
                "a rejection changed while the sink is down",
                route,
            )?;
        }
        Ok(())
    })
}

fn backfill_while_down_and_twice<S: IssuanceTransferProbe>(s: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for route in ROUTES {
            issue_while_down(s, route).await?;
            check(
                s.transfer_pending_issuance_records().await == Err(StoreError::Retryable),
                "back-fill with the sink down is not Retryable",
                route,
            )?;
            s.set_sink_available(true);
            backfill(s, route).await?;
            backfill(s, route).await?;
            all_exactly_once(s, route).await?;
        }
        Ok(())
    })
}
