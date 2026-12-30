//! `tombstone_ledger` の表のうち、台帳を 2 つ要るものの入口。台帳を 2 つ作る factory が要るので `contracts!` の外に置く。
//! 表を足すときは、親の module の `contracts!` の `listed` にも足す。

use super::Report;
use crate::contract::tombstone_ledger::distinct::{self, DistinctLedgers};
use crate::runner::run_cases;
use fandhe_auth_core::db_contract::TombstoneLedger;

/// 別々の台帳の ID が違うことの表を流し、件数を読める報告を返す。`factory` は別々に作った 2 つを返す。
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
