//! `RecoveryCodeStore` の PostgreSQL 実装（AUDB-12）。試験専用で、本番の DB 実装ではない。
//!
//! 秘密部は鍵なしの SHA-256 だけで保存する（SECR-4）。参照実装の合格は組込み先の合格に数えず、
//! AUDB-12 の確定の範囲を広げない（ACPT-7）。同時消費・遅延・変異 M4-1 の契約テストは `tests/recovery_code_contract_pg.rs`（#734・#735）。

use std::fmt;

use fandhe_auth_core::db_contract::{
    PresentedRecoveryCode, RecoveryCodeStore, Rejection, StoreError,
};
use sqlx::{PgExecutor, PgPool};

const PRIMARY_KEY: &str = "recovery_codes_code_id_key";

/// 1 コード 1 行（SECR-3）。平文・可逆な形の列と時刻の列は持たない（SECR-4・AUDB-16）。
const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS recovery_codes (\
    code_id bytea NOT NULL CHECK (octet_length(code_id) > 0), \
    principal_id bytea NOT NULL CHECK (octet_length(principal_id) > 0), \
    secret_sha256 bytea NOT NULL CHECK (octet_length(secret_sha256) = 32), \
    consumed boolean NOT NULL DEFAULT FALSE, \
    CONSTRAINT recovery_codes_code_id_key PRIMARY KEY (code_id))";

const INSERT: &str =
    "INSERT INTO recovery_codes (code_id, principal_id, secret_sha256) VALUES ($1, $2, $3)";

/// 条件付きの 1 文の更新。読んでから書かない（AUDB-2・AUDB-15）。
const CONSUME: &str = "UPDATE recovery_codes SET consumed = TRUE \
    WHERE code_id = $1 AND principal_id = $2 AND secret_sha256 = $3 AND consumed = FALSE";

/// 表を作る。試験の準備専用で migration ではない（本番の migration は組込み先）。
pub async fn install_recovery_code_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(SCHEMA).execute(pool).await.map(|_| ())
}

/// 秘密部の SHA-256（鍵なし。SECR-4）。平文は DB へ送らない（SECR-23）。
fn secret_sha256(code: &PresentedRecoveryCode) -> Vec<u8> {
    // SECR-16: expose はハッシュ化の直前だけ。
    ring::digest::digest(&ring::digest::SHA256, code.secret().expose().as_bytes())
        .as_ref()
        .to_vec()
}

/// 更新の行数から契約の結果へ。1 以外は成功に倒さない（AUDB-28）。
fn outcome(rows_affected: u64) -> Result<(), StoreError> {
    match rows_affected {
        1 => Ok(()),
        0 => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
        _ => Err(StoreError::Unknown),
    }
}

async fn consume_hashed<'e, E: PgExecutor<'e>>(
    executor: E,
    id: Vec<u8>,
    principal: Vec<u8>,
    hash: Vec<u8>,
) -> Result<(), StoreError> {
    sqlx::query(CONSUME)
        .bind(id)
        .bind(principal)
        .bind(hash)
        .execute(executor)
        .await
        .map_err(|e| classify_sqlx(&e))
        .and_then(|r| outcome(r.rows_affected()))
}

/// 復旧コードを消費する。自分では commit しない。
///
/// TASK-621 の 1 操作の中で、同じトランザクション・同じ条件で呼ぶための口（`D-2026-12-12-14`）。
/// プール・接続・トランザクションのどれでも呼べる。
pub async fn consume_recovery_code_in<'e, E: PgExecutor<'e>>(
    executor: E,
    code: &PresentedRecoveryCode,
) -> Result<(), StoreError> {
    consume_hashed(
        executor,
        code.id().as_bytes().to_vec(),
        code.principal().as_bytes().to_vec(),
        secret_sha256(code),
    )
    .await
}

/// `RecoveryCodeStore` の参照実装。
///
/// 識別部が無い・別の本人・秘密部の不一致・消費済みは区別せず同じ拒否で、どの行も変えない（THRT-25・LIFE-24）。
/// DB の誤りコード・文・値・秘密部は外へ出さない（AUDB-5・SECR-23）。
pub struct PgRecoveryCodeStore {
    pool: PgPool,
}

impl PgRecoveryCodeStore {
    /// 接続プールから作る。
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// 試験の準備専用の登録。発行の契約の操作ではない（発行は TASK-505・TASK-257 の範囲）。
    pub async fn seed_recovery_code(&self, code: &PresentedRecoveryCode) -> Result<(), StoreError> {
        sqlx::query(INSERT)
            .bind(code.id().as_bytes().to_vec())
            .bind(code.principal().as_bytes().to_vec())
            .bind(secret_sha256(code))
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| classify_sqlx(&e))
    }
}

impl fmt::Debug for PgRecoveryCodeStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgRecoveryCodeStore(..)")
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

impl RecoveryCodeStore for PgRecoveryCodeStore {
    // TODO(TASK-610): 実装は #839。成功・0 件・None と読まれる値は返さない。
    fn find_recovery_code_owner(
        &self,
        _id: &fandhe_auth_core::db_contract::RecoveryCodeId,
        _secret: &fandhe_auth_core::db_contract::SecretString,
    ) -> impl std::future::Future<
        Output = Result<Option<fandhe_auth_core::db_contract::PrincipalId>, StoreError>,
    > + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_unused_recovery_codes(
        &self,
        _revocation: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::RecoveryCodeRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn reissue_recovery_codes(
        &self,
        _reissue: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::RecoveryCodeReissue,
        >,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn consume_recovery_code(
        &self,
        code: &PresentedRecoveryCode,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let id = code.id().as_bytes().to_vec();
        let principal = code.principal().as_bytes().to_vec();
        let hash = secret_sha256(code);
        async move { consume_hashed(&pool, id, principal, hash).await }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};

    use fandhe_auth_core::db_contract::SecretString;
    use fandhe_auth_core::db_contract::{PrincipalId, RecoveryCodeId};

    use super::*;

    fn rand_secret() -> String {
        let mut s = String::new();
        for _ in 0..4 {
            s.push_str(&format!(
                "{:016x}",
                RandomState::new().build_hasher().finish()
            ));
        }
        s
    }

    fn code(secret: &str) -> PresentedRecoveryCode {
        PresentedRecoveryCode::new(
            PrincipalId::new(vec![1; 16]).expect("principal"),
            RecoveryCodeId::new(vec![2; 16]).expect("id"),
            SecretString::new(secret.to_owned()),
        )
        .expect("code")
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
    fn outcome_maps_rows_affected() {
        assert_eq!(outcome(1), Ok(()));
        assert_eq!(
            outcome(0),
            Err(StoreError::Rejected(Rejection::AlreadyConsumed))
        );
        assert_eq!(outcome(2), Err(StoreError::Unknown));
    }

    #[test]
    fn hash_is_32_bytes_deterministic_and_not_plaintext() {
        let s = rand_secret();
        let h = secret_sha256(&code(&s));
        assert_eq!(h.len(), 32);
        assert_eq!(h, secret_sha256(&code(&s)));
        assert_ne!(h, secret_sha256(&code(&rand_secret())));
    }
}
