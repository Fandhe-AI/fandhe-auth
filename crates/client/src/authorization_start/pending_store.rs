//! 開始した値の保存の口。同じ `state` の 2 回目と、保存に無い `state` を拒むための契約（`OCL-49`）。
//!
//! 本番の実装は置かない。原子性は型で縛れず、実装の義務になる。名前は仮称。
//!
//! 保存先に渡るのは、本体が全部を 1 つにまとめた中身の見えない値（[`SealedPending`]）と期限だけ
//! （`D-2026-12-30-2` の (3)(a)）。暗号の口は [`PendingSealPort`]。

use std::fmt;
use std::future::Future;

use fandhe_auth_secret::SecretString;

use super::request_values::{Sha256Port, state_store_key};

mod sealed;
pub(crate) use sealed::{PendingContext, PendingSealPort, SealedPending};
// 暗号の口を実装する側が使う型。本番の実装が無いので、今は試験だけが名指す。
#[cfg(test)]
pub(crate) use sealed::PendingSealFailed;

#[cfg(test)]
pub(super) mod tests;

/// 保存の鍵。`state` から SHA-256 で導き、`state` そのものは持たない。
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

/// [`PendingAuthorizationStore::peek`] の結果。持つのは中身の見えない値だけ。
pub(crate) enum PeekOutcome {
    /// 未消費。期限が過ぎていても返し、期限は本体が復号した中の値で判定する（`D-2026-12-30-7` の (3)(h)）。
    /// 代償として、期限切れの暗号文が片付けまで読める。
    Pending(SealedPending),
    Consumed,
    NotFound,
}

impl fmt::Debug for PeekOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PeekOutcome(<redacted>)")
    }
}

/// [`PendingAuthorizationStore::consume_once`] の結果。持つのは中身の見えない値だけ。
pub(crate) enum ConsumeOutcome {
    /// この呼び出しが消費し、変更が確定した。
    Consumed(SealedPending),
    AlreadyConsumed,
    /// 期限が過ぎていた。値は返さず、この呼び出しで使用済みにした。
    Expired,
    NotFound,
}

impl fmt::Debug for ConsumeOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConsumeOutcome(<redacted>)")
    }
}

/// 保存の口の失敗。成否が分からない場合を含む。値も原因も運ばない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PendingStoreFailed;

/// 開始した値の保存の口。既定の実装は置かない（`HOST-23`）。実装の義務（型では保証できない）:
/// - 1 回だけの消費は、保存を共有する全プロセス・全台で成り立つ。プロセス内のロックや、遅れた複製からの読み出しでは満たさない。
/// - 期限は、渡された時刻だけで判定する。`now < expires_at` の間だけ有効で、ちょうどは期限切れ。実装の側の時計
///   （DB の `now()` を含む）や TTL で代えず、時計のずれの余裕も足さない。台の時計を合わせるのは利用側の義務。
/// - 期限の過ぎた行は、[`Self::purge_expired`] で消す。呼ぶジョブは利用側が置く。
/// - 受けた値と鍵を記録しない。
///
/// 限界: 保存先に書ける者や復元が、行や使用済みの印を巻き戻すと、同じ値がもう一度通る。
pub(crate) trait PendingAuthorizationStore: Send + Sync {
    /// `expires_at_unix_secs` は期限。既存の鍵を上書きしない（消費済みの印がある鍵も同じ）。
    fn put(
        &self,
        key: PendingKey,
        sealed: SealedPending,
        expires_at_unix_secs: i64,
    ) -> impl Future<Output = Result<PutOutcome, PendingStoreFailed>> + Send;

    /// 状態を変えない。消費の前に、本体が開始したブラウザかを確かめるために読む。
    fn peek(
        &self,
        key: &PendingKey,
    ) -> impl Future<Output = Result<PeekOutcome, PendingStoreFailed>> + Send;

    /// 未消費の判定と消費済みへの変更を、1 つの条件付きの更新で行う（`AUDB-2`）。消費後は中身を残さず印だけにする。
    /// `now_unix_secs >= expires_at` なら値を返さず、同じ更新で中身を消して消費済みにし、`Expired` を返す
    /// （`D-2026-12-30-2` の (3)(b)）。本体は時刻が分からないとき `i64::MAX` を渡す。
    /// `Consumed` は変更が確定した後だけ返す。成否が分からなければ `Err` にする（`AUDB-28`）。
    fn consume_once(
        &self,
        key: &PendingKey,
        now_unix_secs: i64,
    ) -> impl Future<Output = Result<ConsumeOutcome, PendingStoreFailed>> + Send;

    /// `expires_at <= now_unix_secs` の行を、未消費の値も消費済みの印も消し、消した件数を返す。
    /// 1 回の件数は制限しない（返った時点で対象を残さない。中で分けて消してよい）。期限より前の行と印は消さない。
    fn purge_expired(
        &self,
        now_unix_secs: i64,
    ) -> impl Future<Output = Result<u64, PendingStoreFailed>> + Send;
}
