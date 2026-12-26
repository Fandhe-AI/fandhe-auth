//! `pairwise_id` の入口。保存の口を名指すファイルは走査（`AUDB-72`）の表に載るので、ほかの契約と分ける。
//! 表を足すときは、親の module の `contracts!` の `listed` にも足す。

use super::Report;
use crate::contract::pairwise_id;
use crate::contract::pairwise_id::PairwiseIdReadBack;
use crate::contract::pairwise_id::tamper::PairwiseTamperProbe;
use crate::runner::run_cases;
use fandhe_auth_core::db_contract::PairwiseIdStore;

/// `pairwise_id` の全ての表を流し、件数を読める報告を返す。
pub async fn pairwise_id_report<S>(implementation: &'static str, factory: impl Fn() -> S) -> Report
where
    S: PairwiseIdStore + PairwiseIdReadBack + PairwiseTamperProbe,
{
    let cases = pairwise_id::cases::<S>();
    let tamper = pairwise_id::tamper::tamper_cases::<S>();
    let use_order = pairwise_id::use_order::use_order_cases::<S>();
    let tables = vec![
        (
            "pairwise_id::cases",
            run_cases(implementation, &factory, &cases).await,
        ),
        (
            "pairwise_id::tamper::tamper_cases",
            run_cases(implementation, &factory, &tamper).await,
        ),
        (
            "pairwise_id::use_order::use_order_cases",
            run_cases(implementation, &factory, &use_order).await,
        ),
    ];
    Report {
        contract: "pairwise_id",
        implementation,
        tables,
    }
}

/// `pairwise_id` の全ての表を流し、不合格か 0 件なら試験を失敗させる。
///
/// # Panics
///
/// [`Report::assert_clean`] の条件。
pub async fn pairwise_id<S>(implementation: &'static str, factory: impl Fn() -> S)
where
    S: PairwiseIdStore + PairwiseIdReadBack + PairwiseTamperProbe,
{
    pairwise_id_report(implementation, factory)
        .await
        .assert_clean();
}
