//! `AuthCodeStore` の PostgreSQL 実装のうち、認可コードの発行と交換（AUDB-10・AUDB-11）。試験専用で、本番の DB 実装ではない。
//!
//! コードは鍵なしの SHA-256 だけで保存する（SECR-1・SECR-2・SECR-34）。発行の条件と有効期間は Provider の側のもので、ここでは持たない。
//! 交換の消費は #770 の条件付き更新で、契約の交換は発行物の保存と再提示の失効（#771）まで失敗に倒す（成功も消費も確定しない）。
//! 参照実装の合格は組込み先の合格に数えず、AUDB-10・AUDB-11 を確定にしない（ACPT-7）。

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

/// 交換: 未消費・期限内・セッション有効を 1 文で判定して消費する（AUDB-10・AUDB-11）。
/// セッションの判定は `session.rs` の `TOUCH` と同じ形で、`FOR SHARE` により評価から書き込みまでの失効を待たせる。
/// 時刻は `$2` だけで判定し DB の時計は使わない（AUDB-16）。
const EXCHANGE: &str = "UPDATE auth_codes c SET consumed = TRUE \
    WHERE c.code_sha256 = $1 AND c.consumed = FALSE AND $2 < c.expires_at_ms \
    AND EXISTS (SELECT 1 FROM auth_sessions s \
    WHERE s.session_id_sha256 = c.session_id_sha256 \
    AND s.revoked_at_ms IS NULL AND $2 < s.expires_at_ms FOR SHARE OF s) \
    RETURNING c.grant_id";

/// 消費が 0 行だったときだけ、拒否の種類を決めるために読む。成否の判定には使わない。
const CLASSIFY: &str = "SELECT consumed FROM auth_codes WHERE code_sha256 = $1";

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

/// 0 行のときの拒否の種類。行なし・消費済みは `AlreadyConsumed`、未消費は `Expired`（契約の仮置き。利用者へは出さない。THRT-25）。
fn rejection_from_state(state: Option<bool>) -> StoreError {
    match state {
        Some(false) => StoreError::Rejected(Rejection::Expired),
        Some(true) | None => StoreError::Rejected(Rejection::AlreadyConsumed),
    }
}

/// 消費の結果の行から grant へ。0 行は呼び出し側で分類し、2 行以上は成功に倒さない（AUDB-28）。
fn exchanged_from_rows(mut grants: Vec<Vec<u8>>) -> Result<Option<AuthCodeGrantId>, StoreError> {
    match (grants.len(), grants.pop()) {
        (0, _) => Ok(None),
        (1, Some(g)) => AuthCodeGrantId::new(g).map(Some).ok_or(StoreError::Unknown),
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

    // TODO(#771): 成功時の `issued` の保存と、消費済みの再提示での refresh・jti の失効を足す。
    // それまでは契約の保存・失効を満たせないので、何も確定せず `Unknown` で失敗に倒す（AUDB-2・AUDB-10・AUDB-11）。
    fn exchange_auth_code(
        &self,
        code: &AuthCodeValue,
        now_ms: i64,
        _issued: &IssuedTokenSet,
    ) -> impl std::future::Future<Output = Result<AuthCodeGrantId, StoreError>> + Send {
        let pool = self.pool.clone();
        let code_hash = code_sha256(code);
        async move {
            let mut tx = pool.begin().await.map_err(|e| classify_sqlx(&e))?;
            match claim(&mut tx, &code_hash, now_ms).await? {
                // 発行物を保存できないので、消費も確定せず戻す。
                Ok(_) => {
                    let _ = tx.rollback().await;
                    Err(StoreError::Unknown)
                }
                Err(state) => match rejection_from_state(state) {
                    // 消費済みの再提示は系列の失効が要るが未実装なので、拒否で返さず失敗にする（AUDB-11）。
                    StoreError::Rejected(Rejection::AlreadyConsumed) if state == Some(true) => {
                        Err(StoreError::Unknown)
                    }
                    other => Err(other),
                },
            }
        }
    }
}

/// 条件付き更新で 1 回だけ消費する。成功は `Ok(Ok(grant))`、0 行は読んだ状態を `Ok(Err(state))` で返す。
async fn claim(
    tx: &mut sqlx::PgConnection,
    code_hash: &[u8],
    now_ms: i64,
) -> Result<Result<AuthCodeGrantId, Option<bool>>, StoreError> {
    let rows: Vec<(Vec<u8>,)> = sqlx::query_as(EXCHANGE)
        .bind(code_hash)
        .bind(now_ms)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    if let Some(grant) = exchanged_from_rows(rows.into_iter().map(|r| r.0).collect())? {
        return Ok(Ok(grant));
    }
    let state: Option<(bool,)> = sqlx::query_as(CLASSIFY)
        .bind(code_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    Ok(Err(state.map(|s| s.0)))
}

impl PgAuthCodeStore {
    /// 試験専用: 消費の条件付き更新だけを確定する（発行物の保存・失効は含まない。契約の交換ではない）。
    /// 同時交換で成功がちょうど 1 件であること（AUDB-10）を確かめるために使う。#771 で契約の交換に置き換える。
    #[doc(hidden)]
    pub async fn claim_once_for_test(
        &self,
        code: &AuthCodeValue,
        now_ms: i64,
    ) -> Result<AuthCodeGrantId, StoreError> {
        let code_hash = code_sha256(code);
        let mut tx = self.pool.begin().await.map_err(|e| classify_sqlx(&e))?;
        match claim(&mut tx, &code_hash, now_ms).await? {
            Ok(grant) => {
                tx.commit().await.map_err(|e| classify_sqlx(&e))?;
                Ok(grant)
            }
            Err(state) => Err(rejection_from_state(state)),
        }
    }
}

#[cfg(test)]
mod tests {
    use fandhe_auth_secret::SecretString;

    use super::*;
    use crate::test_util::rand_secret;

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
    fn exchange_is_one_conditional_update_with_session_condition() {
        assert!(EXCHANGE.starts_with("UPDATE auth_codes"));
        for needle in [
            "c.consumed = FALSE",
            "$2 < c.expires_at_ms",
            "s.revoked_at_ms IS NULL",
            "$2 < s.expires_at_ms",
            "FOR SHARE",
        ] {
            assert!(EXCHANGE.contains(needle), "{needle}");
        }
        for sql in [EXCHANGE, CLASSIFY] {
            let l = sql.to_lowercase();
            for clock in ["now(", "current_timestamp", "clock_timestamp"] {
                assert!(!l.contains(clock));
            }
        }
    }

    #[test]
    fn rejection_kinds() {
        let consumed = StoreError::Rejected(Rejection::AlreadyConsumed);
        assert_eq!(rejection_from_state(None), consumed);
        assert_eq!(rejection_from_state(Some(true)), consumed);
        assert_eq!(
            rejection_from_state(Some(false)),
            StoreError::Rejected(Rejection::Expired)
        );
    }

    #[test]
    fn exchanged_rows_zero_one_many() {
        assert_eq!(exchanged_from_rows(vec![]), Ok(None));
        assert!(matches!(
            exchanged_from_rows(vec![vec![1; 16]]),
            Ok(Some(_))
        ));
        assert_eq!(
            exchanged_from_rows(vec![vec![1], vec![2]]),
            Err(StoreError::Unknown)
        );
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
