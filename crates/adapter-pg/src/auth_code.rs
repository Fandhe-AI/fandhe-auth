//! `AuthCodeStore` の PostgreSQL 実装のうち、認可コードの発行（AUDB-10・AUDB-11）。試験専用で、本番の DB 実装ではない。
//!
//! コードは鍵なしの SHA-256 だけで保存する（SECR-1・SECR-2・SECR-34）。発行の条件と有効期間は Provider の側のもので、ここでは持たない。
//! 交換は #770・#771 で実装する。参照実装の合格は組込み先の合格に数えず、AUDB-10・AUDB-11 を確定にしない（ACPT-7）。

use std::fmt;

use fandhe_auth_core::db_contract::{
    AuthCodeGrantId, AuthCodeStore, AuthCodeValue, IssuedTokenSet, NewAuthCode, Rejection,
    StoreError,
};
use sqlx::PgPool;

const PRIMARY_KEY: &str = "auth_codes_code_sha256_key";

/// 1 コード 1 行。平文・可逆な形の列と、Provider の側の条件・DB の時計の列は持たない（SECR-1・AUDB-16）。
/// セッションの外部キーは張らない: 発行の時点ではセッションの有効性を条件にせず、交換の文で判定する（AUDB-11）。
const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS auth_codes (\
    code_sha256 bytea NOT NULL CHECK (octet_length(code_sha256) = 32), \
    grant_id bytea NOT NULL CHECK (octet_length(grant_id) > 0), \
    session_id_sha256 bytea NOT NULL CHECK (octet_length(session_id_sha256) = 32), \
    expires_at_ms bigint NOT NULL, \
    consumed boolean NOT NULL DEFAULT FALSE, \
    CONSTRAINT auth_codes_code_sha256_key PRIMARY KEY (code_sha256))";

/// 素の 1 文の INSERT。重複は上書きせず主キー違反にする（AUDB-2・AUDB-30）。
const INSERT: &str = "INSERT INTO auth_codes (code_sha256, grant_id, session_id_sha256, expires_at_ms) \
    VALUES ($1, $2, $3, $4)";

/// 表を作る。試験の準備専用で migration ではない（本番の migration は組込み先）。
pub async fn install_auth_code_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(SCHEMA).execute(pool).await.map(|_| ())
}

/// コードの SHA-256（鍵なし）。平文は DB へ送らない（SECR-23）。
fn code_sha256(value: &AuthCodeValue) -> Vec<u8> {
    // SECR-16: expose はハッシュ化の直前だけ。
    ring::digest::digest(&ring::digest::SHA256, value.secret().expose().as_bytes())
        .as_ref()
        .to_vec()
}

/// 挿入の行数から契約の結果へ。1 以外は成功に倒さない（AUDB-28）。
fn inserted_from_rows(rows_affected: u64) -> Result<(), StoreError> {
    match rows_affected {
        1 => Ok(()),
        _ => Err(StoreError::Unknown),
    }
}

/// SQLSTATE と制約名から契約の分類へ。既定は `Unknown`（AUDB-28）。
fn classify(code: Option<&str>, constraint: Option<&str>) -> StoreError {
    match (code, constraint) {
        (Some("23505"), Some(PRIMARY_KEY)) => StoreError::Rejected(Rejection::AlreadyRegistered),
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

/// `AuthCodeStore` の参照実装。DB の誤りコード・文・値は外へ出さない（AUDB-5・SECR-23）。
pub struct PgAuthCodeStore {
    pool: PgPool,
}

impl PgAuthCodeStore {
    /// 接続プールから作る。
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl fmt::Debug for PgAuthCodeStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgAuthCodeStore(..)")
    }
}

impl AuthCodeStore for PgAuthCodeStore {
    fn issue_auth_code(
        &self,
        code: &NewAuthCode,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        // 平文は future に持ち込まない（SECR-16・SECR-23）。
        let code_hash = code_sha256(code.value());
        let grant = code.grant().as_bytes().to_vec();
        let session_hash = super::session::session_id_sha256(code.session());
        let expires = code.expires_at_ms();
        async move {
            sqlx::query(INSERT)
                .bind(code_hash)
                .bind(grant)
                .bind(session_hash)
                .bind(expires)
                .execute(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))
                .and_then(|r| inserted_from_rows(r.rows_affected()))
        }
    }

    // TODO(TASK-589): 交換は #770（3/8）・#771（4/8）で実装する。実装まで DB に触れず失敗にする（安全側）。
    fn exchange_auth_code(
        &self,
        _code: &AuthCodeValue,
        _now_ms: i64,
        _issued: &IssuedTokenSet,
    ) -> impl std::future::Future<Output = Result<AuthCodeGrantId, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};

    use fandhe_auth_secret::SecretString;

    use super::*;

    fn rand_secret() -> String {
        (0..4)
            .map(|_| format!("{:016x}", RandomState::new().build_hasher().finish()))
            .collect()
    }

    fn value(s: &str) -> AuthCodeValue {
        AuthCodeValue::new(SecretString::new(s.to_owned())).expect("value")
    }

    #[test]
    fn primary_key_violation_is_already_registered() {
        assert_eq!(
            classify(Some("23505"), Some(PRIMARY_KEY)),
            StoreError::Rejected(Rejection::AlreadyRegistered)
        );
        assert_eq!(classify(Some("23505"), Some("other")), StoreError::Unknown);
        assert_eq!(classify(Some("23505"), None), StoreError::Unknown);
    }

    #[test]
    fn serialization_and_deadlock_are_retryable() {
        assert_eq!(classify(Some("40001"), None), StoreError::Retryable);
        assert_eq!(classify(Some("40P01"), None), StoreError::Retryable);
        assert_eq!(classify(Some("XX000"), None), StoreError::Unknown);
        assert_eq!(classify(None, None), StoreError::Unknown);
    }

    #[test]
    fn inserted_rows_other_than_one_is_unknown() {
        assert_eq!(inserted_from_rows(1), Ok(()));
        assert_eq!(inserted_from_rows(0), Err(StoreError::Unknown));
        assert_eq!(inserted_from_rows(2), Err(StoreError::Unknown));
    }

    #[test]
    fn hash_is_32_bytes_deterministic_and_not_plaintext() {
        let s = rand_secret();
        let h = code_sha256(&value(&s));
        assert_eq!(h.len(), 32);
        assert_eq!(h, code_sha256(&value(&s)));
        assert_ne!(h, code_sha256(&value(&rand_secret())));
    }
}
