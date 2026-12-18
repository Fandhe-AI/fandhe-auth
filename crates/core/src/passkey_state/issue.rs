//! state を保存して `StateId` だけを返す処理（TASK-190 2/8。`PKEY-9` の core の部分・`AUDB-9`）。名前・形は仮称で人の確認待ち（ACPT-7）。
//!
//! 返すのは不透明な `StateId` だけで、本体・種類・本人・期限は返さない。応答の本文や Cookie を付けないことの実行は組込み先。
//! 失敗は全て ID を返さない（fail-closed）。保存は 1 回だけ呼び、衝突でも再試行・上書きをしない（`AUDB-5`・`AUDB-30`）。

use super::{StateBinding, StateId, payload};
use crate::db_contract::{StoreError, WebauthnState, WebauthnStateStore};
use crate::ports::{Rng, RngError};
use fandhe_auth_secret::SecretString;

/// 保存の失敗の種別。値（ID・本体・本人）を運ばない（SECR-23）。外へ返すコードへの畳み方は後の段で決める（`THRT-25`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IssueStateError {
    /// 有効期間が 0 以下、または期限が溢れる。
    InvalidLifetime,
    /// 本体が空など、符号化できない。
    InvalidBody,
    /// 乱数の失敗（部分の値は使わない。`HOST-2`）。
    Rng(RngError),
    /// 保存の契約の誤り（成否不明の `Unknown` を含む。成功と読まない。`AUDB-28`）。
    Store(StoreError),
    /// 起きない想定の内部の不整合。
    Internal,
}

/// state を保存し、`StateId` だけを返す。時刻は `now_ms` と `ttl_ms`（ミリ秒）で受け、時計を読まない（`AUDB-16`）。
///
/// # Errors
///
/// [`IssueStateError`] の各種別。どれも ID を返さない。
pub(crate) async fn issue_state<S: WebauthnStateStore + ?Sized>(
    store: &S,
    rng: &dyn Rng,
    binding: &StateBinding,
    body: &SecretString,
    now_ms: i64,
    ttl_ms: i64,
) -> Result<StateId, IssueStateError> {
    if ttl_ms <= 0 {
        return Err(IssueStateError::InvalidLifetime);
    }
    let expires_at_ms = now_ms
        .checked_add(ttl_ms)
        .ok_or(IssueStateError::InvalidLifetime)?;
    let payload = payload::encode(binding, body).ok_or(IssueStateError::InvalidBody)?;
    let id = StateId::generate(rng).map_err(IssueStateError::Rng)?;
    let store_id = super::store_id_from_text(id.expose()).ok_or(IssueStateError::Internal)?;
    store
        .issue_webauthn_state(&WebauthnState::new(store_id, expires_at_ms, payload))
        .await
        .map_err(IssueStateError::Store)?;
    Ok(id)
}
