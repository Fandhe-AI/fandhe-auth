//! 試験の準備専用: 保存済みの行を復旧のスコープにする（IDLK-16・LIFE-29）。
//!
//! 参照実装の公開の口にはしない（後から復旧を付ける経路を増やさない）。

use fandhe_auth_core::db_contract::{SessionId, StoreError};
use sqlx::PgPool;

const SEED: &str = "UPDATE auth_sessions SET scope = 'recovery_passkey_registration' \
    WHERE session_id_sha256 = $1 AND scope IS NULL AND revoked_at_ms IS NULL";

/// スコープが未保存で未失効の行 1 件を復旧のスコープにする。該当が 1 行でなければ `Unknown`。
pub async fn seed_recovery_scope(pool: &PgPool, id: &SessionId) -> Result<(), StoreError> {
    // SECR-23: ID の平文は DB へ送らず、SHA-256 だけを送る。
    let done = sqlx::query(SEED)
        .bind(super::sha256(id.expose()))
        .execute(pool)
        .await
        .map_err(|_| StoreError::Unknown)?;
    if done.rows_affected() == 1 {
        Ok(())
    } else {
        Err(StoreError::Unknown)
    }
}
