//! `SigningKeyStore` の PostgreSQL 実装（AUDB-24。TASK-600 2/6）。

use std::fmt;

use fandhe_auth_core::db_contract::{
    NewSigningKey, Rejection, SigningKeyId, SigningKeyStore, StoreError,
};
use fandhe_auth_core::signing_alg::SigningAlg;
use sqlx::{PgPool, Row};

const UNIQUE_CONSTRAINT: &str = "signing_keys_kid_key";
const ACTIVE_INDEX: &str = "signing_keys_active_alg_key";

/// 表の定義（試験の準備専用）。kid の一意は名前付きの一意制約で、状態をまたいで守る（AUDB-2・AUDB-24）。
/// 時刻の列は UTC ミリ秒の整数（AUDB-16）。
/// 方式ごとの有効な鍵は部分一意索引で 1 つに限る（`ACTIVE_INDEX_SCHEMA`）。
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS signing_keys (\
    kid text COLLATE \"C\" NOT NULL CHECK (length(kid) > 0), \
    alg text NOT NULL CHECK (alg IN ('ES256', 'RS256')), \
    state text NOT NULL CHECK (state IN ('standby', 'active', 'retired')), \
    retired_at bigint, \
    CONSTRAINT signing_keys_kid_key UNIQUE (kid), \
    CONSTRAINT signing_keys_retired_at_check CHECK ((state = 'retired') = (retired_at IS NOT NULL)))";

/// 有効な行は方式ごとに 1 つ（AUDB-24）。並行の切替で有効鍵が複数残るのを DB で防ぐ。
pub(crate) const ACTIVE_INDEX_SCHEMA: &str = "CREATE UNIQUE INDEX IF NOT EXISTS signing_keys_active_alg_key \
    ON signing_keys (alg) WHERE state = 'active'";

const INSERT_STANDBY: &str =
    "INSERT INTO signing_keys (kid, alg, state) VALUES ($1, $2, 'standby')";
const RETIRE_ACTIVE: &str = "UPDATE signing_keys SET state = 'retired', retired_at = $2 \
    WHERE alg = $1 AND state = 'active'";
const INSERT_ACTIVE: &str = "INSERT INTO signing_keys (kid, alg, state) VALUES ($1, $2, 'active')";
const SELECT_ACTIVE: &str = "SELECT kid FROM signing_keys WHERE alg = $1 AND state = 'active'";

/// 表を作る。試験の準備専用で migration ではない（本番の migration は組込み先）。
pub async fn install_signing_key_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(SCHEMA).execute(pool).await?;
    sqlx::query(ACTIVE_INDEX_SCHEMA)
        .execute(pool)
        .await
        .map(|_| ())
}

/// `SigningKeyStore` の参照実装。
///
/// 退役は UPDATE で行い、行を物理削除する文を持たない（AUDB-24）。DB の誤りコード・文・値は外へ出さない（AUDB-5・SECR-23）。
/// 方式ごとに有効な鍵が 1 つを超えないことは部分一意索引で守る。並行の切替で競合した側は
/// `AlreadyRegistered` になり、トランザクション全体（退役を含む）が巻き戻る。並行の試験は `tests/signing_key_pg.rs`。
pub struct PgSigningKeyStore {
    pool: PgPool,
}

impl PgSigningKeyStore {
    /// 接続プールから作る。
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl fmt::Debug for PgSigningKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgSigningKeyStore(..)")
    }
}

/// SQLSTATE と制約名から契約の分類へ。既定は `Unknown` で、成功・拒否に倒さない（AUDB-28）。
fn classify(code: Option<&str>, constraint: Option<&str>) -> StoreError {
    match (code, constraint) {
        (Some("23505"), Some(UNIQUE_CONSTRAINT | ACTIVE_INDEX)) => {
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

impl SigningKeyStore for PgSigningKeyStore {
    fn register_signing_key(
        &self,
        key: &NewSigningKey,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let kid = key.kid().as_str().to_owned();
        let alg = key.alg().header_name();
        async move {
            sqlx::query(INSERT_STANDBY)
                .bind(kid)
                .bind(alg)
                .execute(&pool)
                .await
                .map(|_| ())
                .map_err(|e| classify_sqlx(&e))
        }
    }

    // 順序は UPDATE → INSERT に固定する（先に INSERT すると部分一意索引に当たる）。
    fn switch_active_signing_key(
        &self,
        key: &NewSigningKey,
        now_ms: i64,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let kid = key.kid().as_str().to_owned();
        let alg = key.alg().header_name();
        async move {
            let mut tx = pool.begin().await.map_err(|e| classify_sqlx(&e))?;
            sqlx::query(RETIRE_ACTIVE)
                .bind(alg)
                .bind(now_ms)
                .execute(&mut *tx)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            // 失敗時は tx の drop で巻き戻り、退役も戻る。
            sqlx::query(INSERT_ACTIVE)
                .bind(kid)
                .bind(alg)
                .execute(&mut *tx)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            tx.commit().await.map_err(|e| classify_sqlx(&e))
        }
    }

    fn active_signing_keys(
        &self,
        alg: SigningAlg,
    ) -> impl std::future::Future<Output = Result<Vec<SigningKeyId>, StoreError>> + Send {
        let pool = self.pool.clone();
        let alg = alg.header_name();
        async move {
            let rows = sqlx::query(SELECT_ACTIVE)
                .bind(alg)
                .fetch_all(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            rows.iter()
                .map(|r| {
                    r.try_get::<String, _>("kid")
                        .ok()
                        .and_then(SigningKeyId::new)
                        .ok_or(StoreError::Unknown)
                })
                .collect()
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
    fn duplicate_on_active_index_is_already_registered() {
        assert_eq!(
            classify(Some("23505"), Some(ACTIVE_INDEX)),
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

    #[test]
    fn schema_check_lists_every_alg_name() {
        for a in SigningAlg::ALL {
            assert!(SCHEMA.contains(&format!("'{}'", a.header_name())));
        }
    }

    #[test]
    fn no_statement_deletes_rows() {
        for s in [
            SCHEMA,
            ACTIVE_INDEX_SCHEMA,
            INSERT_STANDBY,
            RETIRE_ACTIVE,
            INSERT_ACTIVE,
            SELECT_ACTIVE,
        ] {
            assert!(!s.to_ascii_uppercase().contains("DELETE"));
        }
    }

    #[test]
    fn active_index_schema_names_the_classified_index() {
        for part in [
            "UNIQUE INDEX",
            ACTIVE_INDEX,
            "ON signing_keys (alg)",
            "WHERE state = 'active'",
        ] {
            assert!(ACTIVE_INDEX_SCHEMA.contains(part), "{part}");
        }
    }

    #[test]
    fn unique_constraint_name_matches_schema() {
        assert!(SCHEMA.contains(&format!("CONSTRAINT {UNIQUE_CONSTRAINT} UNIQUE (kid)")));
    }

    #[test]
    fn switch_does_not_read_before_write() {
        for s in [RETIRE_ACTIVE, INSERT_ACTIVE] {
            let u = s.to_ascii_uppercase();
            for w in ["SELECT", "FOR UPDATE", "LOCK"] {
                assert!(!u.contains(w), "{w}");
            }
        }
    }
}
