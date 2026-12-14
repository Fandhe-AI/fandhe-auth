//! `IssuanceStore` の PostgreSQL 実装（AUDB-28）。

use std::fmt;

use fandhe_auth_core::db_contract::{IssuanceOutcome, IssuanceStore, NewIssuance, StoreError};
use sqlx::PgPool;

const UNIQUE_CONSTRAINT: &str = "issuances_request_id_key";

/// 表の定義。要求 ID の一意制約で冪等を守る（AUDB-2）。台帳（`operation_id`）と時刻の列は持たない。
const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS issuances (\
    request_id bytea NOT NULL CHECK (octet_length(request_id) > 0), \
    CONSTRAINT issuances_request_id_key UNIQUE (request_id))";

const INSERT: &str = "INSERT INTO issuances (request_id) VALUES ($1)";

/// 表を作る。試験の準備専用で migration ではない（本番の migration は組込み先）。
pub async fn install_issuance_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(SCHEMA).execute(pool).await.map(|_| ())
}

/// `IssuanceStore` の参照実装。
///
/// 発行は自動 commit の 1 文で、読んでから書かず、`ON CONFLICT` で握りつぶさない（AUDB-2）。
/// 同じ要求 ID は書かずに `Ok(AlreadyIssued)`、分類できない失敗は `Unknown`（AUDB-28）。
/// DB の誤りコード・文・値は外へ出さない（AUDB-5・SECR-23）。
pub struct PgIssuanceStore {
    pool: PgPool,
}

impl PgIssuanceStore {
    /// 接続プールから作る。
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl fmt::Debug for PgIssuanceStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgIssuanceStore(..)")
    }
}

/// SQLSTATE と制約名から契約の分類へ。既定は `Unknown` で、成功・拒否に倒さない（AUDB-28）。
fn classify(code: Option<&str>, constraint: Option<&str>) -> Result<IssuanceOutcome, StoreError> {
    match (code, constraint) {
        (Some("23505"), Some(UNIQUE_CONSTRAINT)) => Ok(IssuanceOutcome::AlreadyIssued),
        (Some("40001" | "40P01"), _) => Err(StoreError::Retryable),
        _ => Err(StoreError::Unknown),
    }
}

fn classify_sqlx(e: &sqlx::Error) -> Result<IssuanceOutcome, StoreError> {
    match e {
        sqlx::Error::PoolTimedOut => Err(StoreError::Retryable),
        sqlx::Error::Database(db) => classify(db.code().as_deref(), db.constraint()),
        _ => Err(StoreError::Unknown),
    }
}

impl IssuanceStore for PgIssuanceStore {
    fn issue_with_request_id(
        &self,
        issuance: &NewIssuance,
    ) -> impl std::future::Future<Output = Result<IssuanceOutcome, StoreError>> + Send {
        let pool = self.pool.clone();
        let rid = issuance.request_id().as_bytes().to_vec();
        async move {
            match sqlx::query(INSERT).bind(rid).execute(&pool).await {
                Ok(_) => Ok(IssuanceOutcome::Issued),
                Err(e) => classify_sqlx(&e),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_on_own_constraint_is_already_issued() {
        assert_eq!(
            classify(Some("23505"), Some(UNIQUE_CONSTRAINT)),
            Ok(IssuanceOutcome::AlreadyIssued)
        );
    }

    #[test]
    fn other_unique_violation_is_unknown() {
        assert_eq!(
            classify(Some("23505"), Some("other")),
            Err(StoreError::Unknown)
        );
        assert_eq!(classify(Some("23505"), None), Err(StoreError::Unknown));
    }

    #[test]
    fn serialization_and_deadlock_are_retryable() {
        assert_eq!(classify(Some("40001"), None), Err(StoreError::Retryable));
        assert_eq!(classify(Some("40P01"), None), Err(StoreError::Retryable));
    }

    #[test]
    fn unknown_codes_default_to_unknown() {
        assert_eq!(classify(Some("XX000"), None), Err(StoreError::Unknown));
        assert_eq!(classify(None, None), Err(StoreError::Unknown));
    }
}
