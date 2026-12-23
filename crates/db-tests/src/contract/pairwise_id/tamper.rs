//! (f) 保存した行の更新・削除が拒否されること（TASK-707 5/8。AUDB-72）。
//!
//! - 更新・削除は契約の操作に無い。実装する側がアプリの資格情報で試す口を、試験専用に受ける。
//! - 試行の回数は試験の値で要件の値ではない（AUDB-23）。

use super::{
    NOW, PairwiseIdReadBack, PairwiseKey, PairwiseTarget, expect_obtain, expect_stored, number,
    race,
};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ObtainOutcome, PairwiseIdStore, PairwiseSidKey, PairwiseSubKey,
};
use std::future::Future;

/// 更新・削除の各試行回数。
pub const TAMPER_ATTEMPTS: usize = 100;

/// 試す操作（仮称）。
///
/// non_exhaustive を付けない理由: 操作を足すときは、実装する側が気付けるようにする。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairwiseTamperOp {
    /// 保存した値の書き換え。
    Update,
    /// 行の削除。
    Delete,
}

/// 試行の結果（仮称）。
///
/// non_exhaustive を付けない理由: 判定は 3 つの区分の全てを扱う。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairwiseTamperOutcome {
    /// 権限により拒否された。
    Denied,
    /// 文が実行された（0 行も含む）。
    Applied {
        /// 影響を受けた行数。
        rows: u64,
    },
    /// 権限の拒否以外の失敗（成否不明）。
    Failed,
}

/// 試験の確認専用の更新・削除の試行の口（仮称）。契約の操作ではない。既定の実装は置かない（HOST-23）。
///
/// 実装はアプリの資格情報で、指定の組の既存の行に当たる正しい文を出す。
/// 権限による拒否だけを `Denied` に写し、ほかの誤り（構文・制約・接続）は `Failed` に写す。
pub trait PairwiseTamperProbe: Send + Sync {
    /// `sub` の組の行に試みる。
    fn try_tamper_sub(
        &self,
        key: &PairwiseSubKey,
        op: PairwiseTamperOp,
    ) -> impl Future<Output = PairwiseTamperOutcome> + Send;

    /// `sid` の組の行に試みる。
    fn try_tamper_sid(
        &self,
        key: &PairwiseSidKey,
        op: PairwiseTamperOp,
    ) -> impl Future<Output = PairwiseTamperOutcome> + Send;
}

/// (f) のケース表。
pub fn tamper_cases<S: PairwiseIdStore + PairwiseIdReadBack + PairwiseTamperProbe>() -> Vec<Case<S>>
{
    vec![Case {
        id: "AUDB-72/change-refused",
        run: change_refused::<S>,
    }]
}

fn change_refused<S: PairwiseIdStore + PairwiseIdReadBack + PairwiseTamperProbe>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(change_refused_run(store))
}

/// 拒否の前後で値と行数が変わらず、拒否の後も保存と取得ができることまで確かめる。
async fn change_refused_run<S: PairwiseIdStore + PairwiseIdReadBack + PairwiseTamperProbe>(
    store: &S,
) -> Result<(), String> {
    for target in PairwiseTarget::ALL {
        let n = number(6, target, 0);
        let key = target.key(n);
        let first = race::candidate_of(n, 0, 0);
        let label = target.label();
        let inserted = (first.as_str(), ObtainOutcome::Inserted);
        expect_obtain(store, &key, &first, NOW, inserted, label).await?;

        for op in [PairwiseTamperOp::Update, PairwiseTamperOp::Delete] {
            for i in 0..TAMPER_ATTEMPTS {
                let got = match &key {
                    PairwiseKey::Sub(k) => store.try_tamper_sub(k, op).await,
                    PairwiseKey::Sid(k) => store.try_tamper_sid(k, op).await,
                };
                if got != PairwiseTamperOutcome::Denied {
                    return Err(format!("{label} {op:?} attempt {i}: {got:?} (want Denied)"));
                }
            }
            expect_stored(store, &key, &first, &format!("{label} after {op:?}")).await?;
        }

        let kept = (first.as_str(), ObtainOutcome::AlreadyStored);
        expect_obtain(store, &key, &race::candidate_of(n, 0, 1), NOW, kept, label).await?;
        let n = number(6, target, 1);
        let other = race::candidate_of(n, 0, 0);
        let inserted = (other.as_str(), ObtainOutcome::Inserted);
        expect_obtain(store, &target.key(n), &other, NOW, inserted, label).await?;
    }
    Ok(())
}
