//! 開始した値の保存の口。同じ `state` の 2 回目と、保存に無い `state` を拒むための契約（`OCL-49`）。
//!
//! 本番の実装は置かない。原子性は型で縛れず、実装の義務になる。名前は仮称。

use std::fmt;
use std::future::Future;

use fandhe_auth_secret::SecretString;

use super::request_values::{Sha256Port, state_store_key};
use super::{CallbackGuard, PendingAuthorization};

#[cfg(test)]
pub(super) mod tests;

/// 保存の鍵。`state` の SHA-256 で、`state` そのものは持たない。
pub(crate) struct PendingKey(SecretString);

impl PendingKey {
    /// 未検証の提示値を渡してもよい。
    pub(super) fn derive(value: &SecretString, sha256: &dyn Sha256Port) -> Self {
        Self(state_store_key(value, sha256))
    }
}

impl fmt::Debug for PendingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingKey(<redacted>)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PutOutcome {
    Stored,
    /// 同じ鍵が既にある（消費済みの印を含む）。
    AlreadyExists,
}

pub(crate) enum PeekOutcome {
    /// 未消費。消費の前に確かめる値だけを返す。
    Pending(CallbackGuard),
    Consumed,
    NotFound,
}

impl fmt::Debug for PeekOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PeekOutcome(<redacted>)")
    }
}

pub(crate) enum ConsumeOutcome {
    /// この呼び出しが消費した。
    Consumed(Box<PendingAuthorization>),
    AlreadyConsumed,
    NotFound,
}

impl fmt::Debug for ConsumeOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConsumeOutcome(<redacted>)")
    }
}

/// 保存の口の失敗。値も原因も運ばない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PendingStoreFailed;

/// 開始した値の保存の口。既定の実装は置かない（`HOST-23`）。
///
/// 実装の義務（型では保証できない）:
/// - `put` は既存の鍵を上書きしない（消費済みの印がある鍵も同じ）。
/// - `peek` は状態を変えない。
/// - `consume_once` は未消費の判定と消費済みへの変更を 1 つの原子的な操作で行う。
///   消費後は中身を残さず印だけにし、印は少なくとも期限まで残す。
/// - 値と鍵を記録しない。
pub(crate) trait PendingAuthorizationStore: Send + Sync {
    fn put(
        &self,
        key: PendingKey,
        pending: PendingAuthorization,
    ) -> impl Future<Output = Result<PutOutcome, PendingStoreFailed>> + Send;

    fn peek(
        &self,
        key: &PendingKey,
    ) -> impl Future<Output = Result<PeekOutcome, PendingStoreFailed>> + Send;

    fn consume_once(
        &self,
        key: &PendingKey,
    ) -> impl Future<Output = Result<ConsumeOutcome, PendingStoreFailed>> + Send;
}
