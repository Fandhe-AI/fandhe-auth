//! `RevocationStore` の PostgreSQL 実装（TASK-599 2/8。AUDB-22）。試験専用で、合格は確定の根拠にしない（ACPT-7）。
//!
//! 配送・再送の実行は組込み先の担当で、ここでは作らない。

use std::fmt;
use std::num::NonZeroU32;

use fandhe_auth_core::db_contract::{
    LeasedOutboxNotice, OutboxEntryId, OutboxJti, OutboxSenderId, Rejection, RevocationStore,
    StoreError, outbox_lease_expires_at_ms,
};
use sqlx::{PgPool, Row};

/// 表の定義。時刻は UTC ミリ秒の整数で、時刻の関数は使わない（AUDB-16・AUDB-36）。
const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS outbox_notices (\
    entry_id bytea NOT NULL CHECK (octet_length(entry_id) > 0), \
    jti bytea NOT NULL CHECK (octet_length(jti) > 0), \
    leased_by bytea NULL CHECK (leased_by IS NULL OR octet_length(leased_by) > 0), \
    lease_expires_at_ms bigint NULL, \
    completed_at_ms bigint NULL, \
    CONSTRAINT outbox_notices_entry_id_key PRIMARY KEY (entry_id), \
    CONSTRAINT outbox_notices_jti_key UNIQUE (jti), \
    CONSTRAINT outbox_notices_lease_pair CHECK ((leased_by IS NULL) = (lease_expires_at_ms IS NULL)))";

const SEED: &str = "INSERT INTO outbox_notices (entry_id, jti) VALUES ($1, $2)";

/// 貸出。1 文で選んで更新する（AUDB-2・AUDB-3）。外側の条件は、先に commit した別の貸出と二重にしないための重ね。
const LEASE: &str = "WITH pick AS (\
    SELECT entry_id FROM outbox_notices \
    WHERE completed_at_ms IS NULL AND (lease_expires_at_ms IS NULL OR lease_expires_at_ms <= $1) \
    LIMIT 1 FOR UPDATE SKIP LOCKED\
) \
UPDATE outbox_notices o SET lease_expires_at_ms = $2, leased_by = $3 \
FROM pick \
WHERE o.entry_id = pick.entry_id AND o.completed_at_ms IS NULL \
    AND (o.lease_expires_at_ms IS NULL OR o.lease_expires_at_ms <= $1) \
RETURNING o.entry_id, o.jti, o.lease_expires_at_ms";

const COMPLETE: &str = "UPDATE outbox_notices SET completed_at_ms = $2 WHERE entry_id = $1 AND completed_at_ms IS NULL";

/// 表を作る。試験の準備専用で migration ではない（本番の migration は組込み先）。
pub async fn install_revocation_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(SCHEMA).execute(pool).await.map(|_| ())
}

/// `RevocationStore` の参照実装。貸出の順序は保証しない。
///
/// 完了は持ち主・期限を照合しない（trait の暫定）。DB の誤りコード・文・制約名・値は外へ出さない（AUDB-5・LIB-3）。
pub struct PgRevocationStore {
    pool: PgPool,
}

impl PgRevocationStore {
    /// 接続プールから作る。
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// 試験の準備専用: 未貸出・未完了の 1 件を入れる。契約の操作ではない（記録の操作は `TASK-602`）。
    pub async fn seed_outbox_notice(
        &self,
        entry_id: &OutboxEntryId,
        jti: &OutboxJti,
    ) -> Result<(), StoreError> {
        sqlx::query(SEED)
            .bind(entry_id.as_bytes().to_vec())
            .bind(jti.as_bytes().to_vec())
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| classify_sqlx(&e))
    }
}

impl fmt::Debug for PgRevocationStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgRevocationStore(..)")
    }
}

/// SQLSTATE から契約の分類へ。既定は `Unknown`（AUDB-28）。
fn classify(code: Option<&str>, constraint: Option<&str>) -> StoreError {
    match (code, constraint) {
        (Some("23505"), Some("outbox_notices_entry_id_key" | "outbox_notices_jti_key")) => {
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

/// 完了の更新行数の写し。1 行だけが成功で、0 行は完了済み・不在。
fn completed_from_rows(rows: u64) -> Result<bool, StoreError> {
    match rows {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(StoreError::Unknown),
    }
}

/// 貸出の返却の包み。空の値・期限の食い違いは `Unknown`。
fn wrap_leased(
    entry: Vec<u8>,
    jti: Vec<u8>,
    exp: Option<i64>,
    want_exp: i64,
) -> Result<LeasedOutboxNotice, StoreError> {
    let entry_id = OutboxEntryId::new(entry).ok_or(StoreError::Unknown)?;
    let jti = OutboxJti::new(jti).ok_or(StoreError::Unknown)?;
    match exp {
        Some(e) if e == want_exp => Ok(LeasedOutboxNotice::new(entry_id, jti, e)),
        _ => Err(StoreError::Unknown),
    }
}

impl RevocationStore for PgRevocationStore {
    fn lease_outbox_notice(
        &self,
        sender: &OutboxSenderId,
        now_ms: i64,
        lease_ms: NonZeroU32,
    ) -> impl std::future::Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send
    {
        let pool = self.pool.clone();
        let sender = sender.as_bytes().to_vec();
        async move {
            // あふれは状態を変えず None（取りこぼしにならない側）。
            let Some(exp) = outbox_lease_expires_at_ms(now_ms, lease_ms) else {
                return Ok(None);
            };
            let row = sqlx::query(LEASE)
                .bind(now_ms)
                .bind(exp)
                .bind(sender)
                .fetch_optional(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            let Some(r) = row else { return Ok(None) };
            let col = |_| StoreError::Unknown;
            wrap_leased(
                r.try_get("entry_id").map_err(col)?,
                r.try_get("jti").map_err(col)?,
                r.try_get("lease_expires_at_ms").map_err(col)?,
                exp,
            )
            .map(Some)
        }
    }

    fn complete_outbox_notice(
        &self,
        entry_id: &OutboxEntryId,
        now_ms: i64,
    ) -> impl std::future::Future<Output = Result<bool, StoreError>> + Send {
        let pool = self.pool.clone();
        let id = entry_id.as_bytes().to_vec();
        async move {
            let r = sqlx::query(COMPLETE)
                .bind(id)
                .bind(now_ms)
                .execute(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            completed_from_rows(r.rows_affected())
        }
    }
    // TODO(#801): 失効と outbox を同じトランザクションで書く（AUDB-62）。
    fn revoke_session_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::SessionRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    // TODO(#801): 失効と outbox を同じトランザクションで書く（AUDB-62）。
    fn revoke_principal_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::PrincipalRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    // TODO(#801): 失効と outbox を同じトランザクションで書く（AUDB-62）。
    fn revoke_credential_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::CredentialRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    // TODO(#801): 失効と outbox を同じトランザクションで書く（AUDB-62）。
    fn revoke_agent_registration_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::AgentRegistrationRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_on_own_constraints_is_already_registered() {
        for c in ["outbox_notices_entry_id_key", "outbox_notices_jti_key"] {
            assert_eq!(
                classify(Some("23505"), Some(c)),
                StoreError::Rejected(Rejection::AlreadyRegistered)
            );
        }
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

    #[test]
    fn completion_rows_map() {
        assert_eq!(completed_from_rows(0), Ok(false));
        assert_eq!(completed_from_rows(1), Ok(true));
        assert_eq!(completed_from_rows(2), Err(StoreError::Unknown));
    }

    #[test]
    fn leased_wrap_rejects_empty_and_mismatch() {
        assert!(wrap_leased(vec![1], vec![2], Some(5), 5).is_ok());
        assert_eq!(
            wrap_leased(vec![], vec![2], Some(5), 5).err(),
            Some(StoreError::Unknown)
        );
        assert_eq!(
            wrap_leased(vec![1], vec![], Some(5), 5).err(),
            Some(StoreError::Unknown)
        );
        assert_eq!(
            wrap_leased(vec![1], vec![2], Some(6), 5).err(),
            Some(StoreError::Unknown)
        );
        assert_eq!(
            wrap_leased(vec![1], vec![2], None, 5).err(),
            Some(StoreError::Unknown)
        );
    }
}
