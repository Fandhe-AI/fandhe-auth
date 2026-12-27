//! 条件の確認の後・書き込みの前に、操作中のセッションの失効・値の入れ替えを挟む口の共通の型（`SESS-38`・`AUDB-2`）。
//! 名前は仮称で人の確認待ち。
//!
//! 口（`…Interleaved…` の trait）の実装の義務:
//!
//! - 渡された操作を、書き込みの条件の確認の後・書き込みの前という、保存先が許す限り遅い位置で最後まで進める。
//! - 確認でロックを取り確定まで持つ保存先は、割り込ませる操作を先に始め、書き込みが待ちに入ったことを確かめてから
//!   確定させる（時間の当て推量にしない）。
//! - 確認と書き込みを 1 回のロックで行う保存先は、書き込みの前に並べてよい。
//! - ロックを確定まで持たない保存先は、手放した後・書き込みの前に挟む。
//! - 割り込ませられなかったら `change_committed_first` を `false` にする。割り込ませる操作の失敗は外側の `Err`。

use fandhe_auth_core::db_contract::{PresentedSession, SessionStore, StoreError};
use std::future::Future;
use std::pin::Pin;

/// 割り込ませる契約の操作の future。
pub type InterleavedOperation<'a> =
    Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + 'a>>;

/// 割り込みの結果。
///
/// non_exhaustive を付けない理由: 口の実装（crate の外）が組み立てる。
#[derive(Debug)]
pub struct InterleavedOutcome<T> {
    /// 割り込ませた操作が、書き込みより先に確定した。`false` は注入が効かなかったことで、不合格にする。
    pub change_committed_first: bool,
    /// 書き込みの操作の結果。
    pub outcome: Result<T, StoreError>,
}

/// 値が `now_ms` の時刻に認証できないことを確かめる。期限内の時刻を渡す（期限切れでは確かめたことにならない）。
pub(crate) async fn expect_not_accepted<S: SessionStore>(
    store: &S,
    value: &PresentedSession,
    now_ms: i64,
    stage: &str,
) -> Result<(), String> {
    match store.authenticate_session(value, now_ms).await {
        Ok(None) => Ok(()),
        _ => Err(format!("{stage}: still accepted")),
    }
}
