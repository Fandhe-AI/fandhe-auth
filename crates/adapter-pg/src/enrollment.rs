//! `EnrollmentStore` の PostgreSQL 実装（TASK-758 2/6。`IDLK-21`・`IDLK-25`・`AUDB-79`）。試験専用で、本番の DB 実装ではない。
//!
//! 登録状態は専用の表に保存し、passkey の件数から導かない。更新は credential を保存する文
//! （`credential::INSERT`）に含め、単独の書き込みの口は置かない。表名・列名は仮称で人の確認待ち。
//! 参照実装の合格は組込み先の合格に数えず、`IDLK-21`・`IDLK-25`・`AUDB-79` を確定にしない（ACPT-7）。

use std::fmt;

use fandhe_auth_core::db_contract::{
    CredentialEnrollment, EnrollmentStore, PrincipalId, StoreError,
};
use sqlx::PgPool;

use crate::credential::classify_sqlx;

/// 行が無い本人は未知で、`NotEnrolled` に倒さない。`DEFAULT` は置かない（既定値で全員が未登録に見えるのを避ける）。
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS principal_enrollments (\
    principal_id bytea NOT NULL CHECK (octet_length(principal_id) > 0), \
    enrolled boolean NOT NULL, \
    CONSTRAINT principal_enrollments_principal_id_key PRIMARY KEY (principal_id))";

/// 読み取りは保存された状態だけを見る（`credentials` は参照しない。`IDLK-25`）。
const READ: &str = "SELECT enrolled FROM principal_enrollments WHERE principal_id = $1";

/// 試験の準備専用。未登録の本人を 1 件作る。既にあれば失敗し、登録済みを戻せない。
const SEED_NOT_ENROLLED: &str =
    "INSERT INTO principal_enrollments (principal_id, enrolled) VALUES ($1, FALSE)";

/// 参照実装。読み取りは自動 commit の 1 文。
pub struct PgEnrollmentStore {
    pool: PgPool,
}

impl PgEnrollmentStore {
    /// 接続プールから作る。
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// 未登録の本人を作る。試験の準備専用で、契約の操作ではない（外部ログイン・JIT の記録は別 TASK）。
    pub async fn seed_not_enrolled(&self, principal: &PrincipalId) -> Result<(), StoreError> {
        sqlx::query(SEED_NOT_ENROLLED)
            .bind(principal.as_bytes())
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| classify_sqlx(&e))
    }
}

impl fmt::Debug for PgEnrollmentStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgEnrollmentStore(..)")
    }
}

impl EnrollmentStore for PgEnrollmentStore {
    fn credential_enrollment(
        &self,
        principal: &PrincipalId,
    ) -> impl std::future::Future<Output = Result<Option<CredentialEnrollment>, StoreError>> + Send
    {
        let pool = self.pool.clone();
        let pid = principal.as_bytes().to_vec();
        async move {
            let row: Option<(bool,)> = sqlx::query_as(READ)
                .bind(pid)
                .fetch_optional(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            Ok(row.map(|(enrolled,)| {
                if enrolled {
                    CredentialEnrollment::Enrolled
                } else {
                    CredentialEnrollment::NotEnrolled
                }
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_does_not_derive_from_credentials() {
        let q = READ.to_ascii_lowercase();
        for banned in ["credentials", "credential_revocations", "count"] {
            assert!(!q.contains(banned), "read must not touch {banned}");
        }
        assert!(!SCHEMA.to_ascii_lowercase().contains("default"));
    }

    #[test]
    fn credential_insert_updates_enrollment_only_when_not_enrolled() {
        let q = crate::credential::INSERT.to_ascii_lowercase();
        assert!(q.contains("principal_enrollments"));
        assert!(q.contains("where not principal_enrollments.enrolled"));
        assert!(!q.contains("false"));
        assert_eq!(q.matches("insert into credentials").count(), 1);
    }

    // SECR-23: Debug は内部（プール・接続設定）を出さない固定の文字列。
    #[tokio::test]
    async fn debug_is_fixed() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy_with(sqlx::postgres::PgConnectOptions::new());
        let store = PgEnrollmentStore::new(pool);
        assert_eq!(format!("{store:?}"), "PgEnrollmentStore(..)");
    }
}
