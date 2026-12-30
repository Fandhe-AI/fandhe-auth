//! `tombstone_ledger` の表のうち、台帳を 2 つ要るものの入口。台帳を 2 つ作る factory が要るので `contracts!` の外に置く。
//! 表を足すときは、親の module の `contracts!` の `listed` にも足す。

use super::Report;
use crate::contract::tombstone_ledger::distinct::{self, DistinctLedgers};
use crate::runner::run_cases;
use fandhe_auth_core::db_contract::TombstoneLedger;

/// 台帳の ID が保存先ごとに決まることの表を流し、件数を読める報告を返す。
///
/// `factory` は、別々に作った 2 つの台帳と、1 つ目を開き直したハンドルを返す。2 つの台帳は、保存先の
/// ほかは同じ設定で作る。この表は `ledger_candidate` には入らない。流さなければ、どの台帳も同じ ID の形は
/// 見つからない。
pub async fn distinct_ledgers_report<L>(
    implementation: &'static str,
    factory: impl Fn() -> DistinctLedgers<L>,
) -> Report
where
    L: TombstoneLedger,
{
    let cases = distinct::cases::<L>();
    let tables = vec![(
        "tombstone_ledger::distinct::cases",
        run_cases(implementation, &factory, &cases).await,
    )];
    Report {
        contract: "tombstone_ledger",
        implementation,
        tables,
    }
}

/// [`distinct_ledgers_report`] を流し、不合格か 0 件なら試験を失敗させる。
///
/// 2 つの台帳は、保存先のほかは同じ設定で作る。`ledger_candidate` には入らないので、別に流す。流さなければ、
/// どの台帳も同じ ID の形は見つからない。
///
/// # Panics
///
/// [`Report::assert_clean`] の条件。
pub async fn distinct_ledgers<L>(
    implementation: &'static str,
    factory: impl Fn() -> DistinctLedgers<L>,
) where
    L: TombstoneLedger,
{
    distinct_ledgers_report(implementation, factory)
        .await
        .assert_clean();
}
