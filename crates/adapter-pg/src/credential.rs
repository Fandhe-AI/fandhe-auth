//! `CredentialStore` の PostgreSQL 実装（AUDB-8）。

use std::fmt;

use fandhe_auth_core::db_contract::{
    CredentialId, CredentialName, CredentialStore, NewCredential, PrincipalHandle, PrincipalId,
    Rejection, StoreError, StoredCredential,
};
use sqlx::PgPool;

pub(crate) const UNIQUE_CONSTRAINT: &str = "credentials_credential_id_key";

/// 表の定義。一意は名前付きの一意制約で守る（AUDB-2）。時刻の列は持たない（AUDB-16）。
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS credentials (\
    credential_id bytea NOT NULL CHECK (octet_length(credential_id) > 0), \
    principal_id bytea NOT NULL CHECK (octet_length(principal_id) > 0), \
    CONSTRAINT credentials_credential_id_key UNIQUE (credential_id))";

pub(crate) const INSERT: &str =
    "INSERT INTO credentials (credential_id, principal_id) VALUES ($1, $2)";

/// 表を作る。試験の準備専用で migration ではない（本番の migration は組込み先）。
pub async fn install_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(SCHEMA).execute(pool).await.map(|_| ())
}

/// `CredentialStore` の参照実装。
///
/// 登録は自動 commit の 1 文で、読んでから書かず、`ON CONFLICT` で握りつぶさない（AUDB-2・AUDB-15）。
/// 重複は `Rejected(AlreadyRegistered)`（AUDB-30）、分類できない失敗は `Unknown`（AUDB-28）。
/// DB の誤りコード・文・値は外へ出さない（AUDB-5・SECR-23）。
pub struct PgCredentialStore {
    pool: PgPool,
}

impl PgCredentialStore {
    /// 接続プールから作る。
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl fmt::Debug for PgCredentialStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgCredentialStore(..)")
    }
}

/// SQLSTATE と制約名から契約の分類へ。既定は `Unknown` で、成功・拒否に倒さない（AUDB-28）。
fn classify(code: Option<&str>, constraint: Option<&str>) -> StoreError {
    match (code, constraint) {
        (Some("23505"), Some(UNIQUE_CONSTRAINT)) => {
            StoreError::Rejected(Rejection::AlreadyRegistered)
        }
        (Some("40001" | "40P01"), _) => StoreError::Retryable,
        _ => StoreError::Unknown,
    }
}

fn classify_sqlx(e: &sqlx::Error) -> StoreError {
    match e {
        sqlx::Error::PoolTimedOut => StoreError::Retryable,
        sqlx::Error::Database(db) => classify(db.code().as_deref(), db.constraint()),
        _ => StoreError::Unknown,
    }
}

impl CredentialStore for PgCredentialStore {
    fn list_credentials(
        &self,
        _principal: &PrincipalId,
    ) -> impl std::future::Future<Output = Result<Vec<StoredCredential>, StoreError>> + Send {
        // TODO(TASK-606): 実装は #829（一覧・引き当て）・#830（カウンタ・名前の変更）。成功や 0 件と読まれる値は返さない。
        std::future::ready(Err(StoreError::Unknown))
    }
    fn update_sign_count(
        &self,
        _principal: &PrincipalId,
        _credential_id: &CredentialId,
        _sign_count: u32,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        // TODO(TASK-606): 実装は #829（一覧・引き当て）・#830（カウンタ・名前の変更）。成功や 0 件と読まれる値は返さない。
        std::future::ready(Err(StoreError::Unknown))
    }
    fn find_principal_by_handle(
        &self,
        _handle: &PrincipalHandle,
    ) -> impl std::future::Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        // TODO(TASK-606): 実装は #829（一覧・引き当て）・#830（カウンタ・名前の変更）。成功や 0 件と読まれる値は返さない。
        std::future::ready(Err(StoreError::Unknown))
    }
    fn rename_credential(
        &self,
        _principal: &PrincipalId,
        _credential_id: &CredentialId,
        _name: &CredentialName,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        // TODO(TASK-606): 実装は #829（一覧・引き当て）・#830（カウンタ・名前の変更）。成功や 0 件と読まれる値は返さない。
        std::future::ready(Err(StoreError::Unknown))
    }
    fn register_credential(
        &self,
        credential: &NewCredential,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let cid = credential.credential_id().as_bytes().to_vec();
        let pid = credential.principal().as_bytes().to_vec();
        async move {
            sqlx::query(INSERT)
                .bind(cid)
                .bind(pid)
                .execute(&pool)
                .await
                .map(|_| ())
                .map_err(|e| classify_sqlx(&e))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_on_own_constraint_is_already_registered() {
        assert_eq!(
            classify(Some("23505"), Some(UNIQUE_CONSTRAINT)),
            StoreError::Rejected(Rejection::AlreadyRegistered)
        );
    }

    #[test]
    fn other_unique_violation_is_unknown() {
        assert_eq!(classify(Some("23505"), Some("other")), StoreError::Unknown);
        assert_eq!(classify(Some("23505"), None), StoreError::Unknown);
    }

    #[test]
    fn serialization_and_deadlock_are_retryable() {
        assert_eq!(classify(Some("40001"), None), StoreError::Retryable);
        assert_eq!(classify(Some("40P01"), None), StoreError::Retryable);
    }

    #[test]
    fn unknown_codes_default_to_unknown() {
        assert_eq!(classify(Some("XX000"), None), StoreError::Unknown);
        assert_eq!(classify(None, None), StoreError::Unknown);
    }
}
