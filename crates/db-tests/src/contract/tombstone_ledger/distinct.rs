//! 別々の台帳は別の ID を持つことの表（名前は仮称で Claude の案。#8234）。
//!
//! 1 つの保存先を返す factory では確かめられないので、[`super::cases`] と分け、呼び出し元が別々の台帳を
//! 2 つ渡す。DB は ID をまだ照らさないので、合格しても別の台帳を防ぐものは増えない。

use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{LedgerId, TombstoneLedger};

/// 別々に作った 2 つの台帳。
pub struct DistinctLedgers<L> {
    /// 1 つ目の台帳。
    pub first: L,
    /// 1 つ目と別に作った台帳。
    pub second: L,
}

/// 中身は出さない（SECR-23）。
impl<L> std::fmt::Debug for DistinctLedgers<L> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DistinctLedgers")
    }
}

/// 2 つの台帳の ID のケース表。
pub fn cases<L: TombstoneLedger>() -> Vec<Case<DistinctLedgers<L>>> {
    vec![Case {
        id: "AUDB-68/distinct-ledger-ids",
        run: distinct_ids::<L>,
    }]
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
