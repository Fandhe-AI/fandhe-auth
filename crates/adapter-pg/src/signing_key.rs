//! `SigningKeyStore` の PostgreSQL 実装（AUDB-24。TASK-600 2/6）。

use std::fmt;

use fandhe_auth_core::db_contract::{
    NewSigningKey, Rejection, SigningKeyId, SigningKeyStore, StoreError,
};
use fandhe_auth_core::signing_alg::SigningAlg;
use sqlx::{PgPool, Row};

const UNIQUE_CONSTRAINT: &str = "signing_keys_kid_key";

/// 表の定義（試験の準備専用）。kid の一意は名前付きの一意制約で、状態をまたいで守る（AUDB-2・AUDB-24）。
/// 時刻の列は UTC ミリ秒の整数（AUDB-16）。部分一意索引は #796 で足す。
const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS signing_keys (\
    kid text COLLATE \"C\" NOT NULL CHECK (length(kid) > 0), \
    alg text NOT NULL CHECK (alg IN ('ES256', 'RS256')), \
    state text NOT NULL CHECK (state IN ('standby', 'active', 'retired')), \
    retired_at bigint, \
    CONSTRAINT signing_keys_kid_key UNIQUE (kid), \
    CONSTRAINT signing_keys_retired_at_check CHECK ((state = 'retired') = (retired_at IS NOT NULL)))";

const INSERT_STANDBY: &str =
    "INSERT INTO signing_keys (kid, alg, state) VALUES ($1, $2, 'standby')";
const RETIRE_ACTIVE: &str = "UPDATE signing_keys SET state = 'retired', retired_at = $2 \
    WHERE alg = $1 AND state = 'active'";
const INSERT_ACTIVE: &str = "INSERT INTO signing_keys (kid, alg, state) VALUES ($1, $2, 'active')";
const SELECT_ACTIVE: &str = "SELECT kid FROM signing_keys WHERE alg = $1 AND state = 'active'";

/// 表を作る。試験の準備専用で migration ではない（本番の migration は組込み先）。
pub async fn install_signing_key_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(SCHEMA).execute(pool).await.map(|_| ())
}

/// `SigningKeyStore` の参照実装。
///
/// 退役は UPDATE で行い、行を物理削除する文を持たない（AUDB-24）。DB の誤りコード・文・値は外へ出さない（AUDB-5・SECR-23）。
/// 方式ごとに有効な鍵がちょうど 1 つであることは、#796 の部分一意索引が入るまで DB では守られない。
/// それまで同時の切替の安全は未充足である。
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

    // TODO(TASK-600): #796 で (alg) WHERE state = 'active' の部分一意索引を足す。
    // 順序は UPDATE → INSERT に固定する（索引が入ったとき、先に INSERT すると索引に当たる）。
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
            INSERT_STANDBY,
            RETIRE_ACTIVE,
            INSERT_ACTIVE,
            SELECT_ACTIVE,
        ] {
            assert!(!s.to_ascii_uppercase().contains("DELETE"));
        }
    }
}
