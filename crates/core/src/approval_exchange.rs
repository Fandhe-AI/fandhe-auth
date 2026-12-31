//! 承認済みの要求を 1 回だけ交換に使う判定（`TASK-789` 1/6。`HAPR-19`・`DGRT-9`・`DGRT-10`・`DGRT-36`・`ADLG-3`）。
//! 名前・置き場は仮称で人の確認待ち（`LIB-15`・`ACPT-7`）。
//!
//! 契約の原子的な遷移（`exchange_device_request`）の成功だけを「使えた」と読む。状態を先に読んで決めず、再試行もしない
//! （`AUDB-2`・`AUDB-28`・`AUDB-30`）。引数は要求の ID と時刻だけで、承認済みを示す値や文章を受けない（`ADLG-3`・`HAPR-9`）。
//!
//! 呼び出し側の義務: クライアント・鍵の照合はこの関数より前に済ませる。消費は取り消せず、後に置くと他人の失敗が
//! 正規の要求を失わせる（`DGRT-38`・`AGCR-9`。`TODO(TASK-416)`）。この段はその照合を持たない。
//! `Ok(())` は承認の証拠ではなく、証拠の型は作らない（`D-2026-12-11-5` の (5)(c) が未決）。
//! 呼び出し箇所が 1 つであることは `tests/approval_exchange_single_site.rs` が見る。

use crate::db_contract::{DeviceRequestId, DeviceRequestStore, Rejection, StoreError};

/// 拒否の内訳。内部の分類で、外へそのまま出さない（`THRT-25`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ApprovalExchangeRefusal {
    /// 交換済み・拒否済み・承認前・保存なしのいずれか。契約が区別せず返す（`DGRT-36`）。
    NotExchangeable,
    /// 期限切れ（`DGRT-34`）。
    Expired,
}

/// 交換の失敗の種別。値（ID）を運ばず、`Display` は持たない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ApprovalExchangeError {
    /// 契約の拒否。
    Refused(ApprovalExchangeRefusal),
    /// 保存の誤り（成否不明の `Unknown` を含む。成功と読まない。`AUDB-28`）。
    Store(StoreError),
    /// 交換では起きない想定の拒否の種類。
    Internal,
}

/// 承認済みの要求を 1 回だけ交換に使う。時刻は `now_ms` で受け、時計を読まない（`AUDB-16`）。
///
/// # Errors
///
/// [`ApprovalExchangeError`] の各種別。`Ok(())` 以外は全て使えなかったものとして扱う（fail-closed）。
pub(crate) async fn exchange_approval_once<S: DeviceRequestStore + ?Sized>(
    store: &S,
    id: &DeviceRequestId,
    now_ms: i64,
) -> Result<(), ApprovalExchangeError> {
    match store.exchange_device_request(id, now_ms).await {
        Ok(()) => Ok(()),
        Err(StoreError::Rejected(Rejection::AlreadyConsumed)) => Err(
            ApprovalExchangeError::Refused(ApprovalExchangeRefusal::NotExchangeable),
        ),
        Err(StoreError::Rejected(Rejection::Expired)) => Err(ApprovalExchangeError::Refused(
            ApprovalExchangeRefusal::Expired,
        )),
        Err(StoreError::Rejected(
            Rejection::AlreadyRegistered
            | Rejection::Reused
            | Rejection::CapacityReached
            | Rejection::AlreadyLinked
            | Rejection::LastLoginMethod
            | Rejection::Collision
            | Rejection::ActorNotAccepted
            | Rejection::DifferentLedger
            | Rejection::UnregisteredLedger
            | Rejection::LedgerRecordRequired
            | Rejection::StateMismatch,
        )) => Err(ApprovalExchangeError::Internal),
        Err(e @ (StoreError::Retryable | StoreError::Unknown)) => {
            Err(ApprovalExchangeError::Store(e))
        }
    }
}

#[cfg(test)]
mod tests;
