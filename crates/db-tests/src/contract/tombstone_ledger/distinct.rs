//! 台帳の ID が保存先ごとに決まることの表（名前は仮称で Claude の案。#8234）。
//!
//! 1 つの保存先を返す factory では確かめられないので、[`super::cases`] と分ける。`factory` は、別々に作った
//! 2 つの台帳と、1 つ目を開き直したハンドルを渡す。2 つの台帳は、保存先のほかは同じ設定で作る（違う設定を
//! 渡すと、設定から ID を返す形が合格する）。開き直しは、同じ保存先へ同じ設定で別に開いたハンドルにする
//! （1 つ目の複製を渡すと、ハンドルごとに ID を決める形が合格する）。
//!
//! `ledger_candidate` の入口には入らない。流さなければ、どの台帳も同じ ID の形は見つからない。
//! 合格しても、ID を起動時に控える形、ID と記録を別々の読みで取る形、設定から返す形に `factory` が別の設定を
//! 渡した場合、ホスト名や DB 名などの接続先から ID を計算する形、同じプロセスの中だけで ID を覚えておく形は
//! 見つからない（コードで確かめる）。DB の側の照合は [`crate::contract::ledger_identity`] の表が見る。

use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{LedgerId, TombstoneLedger};

/// 別々に作った 2 つの台帳。
pub struct DistinctLedgers<L> {
    /// 1 つ目の台帳。
    pub first: L,
    /// 1 つ目と別に作った台帳。保存先のほかは 1 つ目と同じ設定。
    pub second: L,
    /// 1 つ目の台帳を、同じ保存先へ同じ設定で開き直した別のハンドル。
    pub reopened: L,
}

/// 中身は出さない（SECR-23）。
impl<L> std::fmt::Debug for DistinctLedgers<L> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DistinctLedgers")
    }
}

/// 2 つの台帳の ID のケース表。
pub fn cases<L: TombstoneLedger>() -> Vec<Case<DistinctLedgers<L>>> {
    vec![
        Case {
            id: "AUDB-68/distinct-ledger-ids",
            run: distinct_ids::<L>,
        },
        Case {
            id: "AUDB-68/reopened-ledger-keeps-id",
            run: reopened_id::<L>,
        },
    ]
}

async fn id_of(ledger: &impl TombstoneLedger) -> Result<LedgerId, String> {
    let head = ledger.ledger_head().await;
    head.map(|h| h.ledger())
        .map_err(|_| "ledger id: read failed".to_owned())
}

fn distinct_ids<L: TombstoneLedger>(ledgers: &DistinctLedgers<L>) -> CaseFuture<'_> {
    Box::pin(async move {
        if id_of(&ledgers.first).await? == id_of(&ledgers.second).await? {
            return Err("two ledgers have the same id".to_owned());
        }
        Ok(())
    })
}

fn reopened_id<L: TombstoneLedger>(ledgers: &DistinctLedgers<L>) -> CaseFuture<'_> {
    Box::pin(async move {
        if id_of(&ledgers.first).await? != id_of(&ledgers.reopened).await? {
            return Err("the reopened ledger has another id".to_owned());
        }
        Ok(())
    })
}
