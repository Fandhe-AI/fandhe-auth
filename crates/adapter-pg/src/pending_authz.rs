//! `PendingAuthzStore` の PostgreSQL 実装（TASK-609 3/8。AUDB-48・OPRV-17・OPRV-23・OPRV-24）。試験専用で、本番の DB 実装ではない。
//!
//! 鍵は鍵なしの SHA-256 だけで保存する（SECR-1・SECR-34）。合格は組込み先の合格に数えず、AUDB-48 を確定にしない（ACPT-7）。

use std::fmt;

use fandhe_auth_core::db_contract::{
    AuthCodeClientId, AuthCodeRedirectUri, AuthCodeScope, HeldPendingAuthz, NewPendingAuthz,
    PendingAuthzCapacity, PendingAuthzKey, PendingAuthzNonce, PendingAuthzPrompt,
    PendingAuthzRequest, PendingAuthzState, PendingAuthzStore, PkceS256Challenge, Rejection,
    SecretString, StoreError,
};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row};

const PRIMARY_KEY: &str = "pending_authz_requests_key_sha256_key";

/// 表の定義。時刻は UTC ミリ秒の整数で、時刻の関数・`timestamptz` は使わない（AUDB-16・AUDB-36）。鍵の平文の列は持たない。
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS pending_authz_requests (\
    key_sha256 bytea NOT NULL CHECK (octet_length(key_sha256) = 32), \
    client_id bytea NOT NULL CHECK (octet_length(client_id) > 0), \
    redirect_uri text NOT NULL CHECK (length(redirect_uri) > 0), \
    pkce_s256 bytea NOT NULL CHECK (octet_length(pkce_s256) = 32), \
    scope text[] NOT NULL CHECK (cardinality(scope) > 0), \
    nonce text NULL, \
    state text NULL, \
    max_age_s bigint NULL CHECK (max_age_s >= 0), \
    prompt text[] NULL, \
    created_at_ms bigint NOT NULL, \
    expires_at_ms bigint NOT NULL, \
    CONSTRAINT pending_authz_requests_time_order CHECK (expires_at_ms > created_at_ms), \
    CONSTRAINT pending_authz_requests_key_sha256_key PRIMARY KEY (key_sha256))";

/// 保存どうしを直列にする advisory lock の鍵（固定の定数）。
const LOCK: &str = "SELECT pg_advisory_xact_lock(609003)";

/// 数えることと挿入を 1 文で行う。直前のロックの取得の後に実行するので、文のスナップショットは前の保存の commit を含む。
const INSERT_IF_ROOM: &str = "INSERT INTO pending_authz_requests (key_sha256, client_id, redirect_uri, \
    pkce_s256, scope, nonce, state, max_age_s, prompt, created_at_ms, expires_at_ms) \
    SELECT $1::bytea, $2::bytea, $3::text, $4::bytea, $5::text[], $6::text, $7::text, $8::bigint, \
    $9::text[], $10::bigint, $11::bigint \
    WHERE (SELECT count(*) FROM pending_authz_requests) < $12::bigint";

/// 挿入が 0 行だったときだけ、同じ鍵の行の有無を同じトランザクション（ロック下）で読む。
const KEY_EXISTS: &str = "SELECT 1 FROM pending_authz_requests WHERE key_sha256 = $1";

const FIND: &str = "SELECT client_id, redirect_uri, pkce_s256, scope, nonce, state, max_age_s, prompt, \
    created_at_ms, expires_at_ms FROM pending_authz_requests WHERE key_sha256 = $1";

/// 再開: 未消費かつ期限内のときだけ 1 文で消して全項目を返す。
const RESUME: &str = "DELETE FROM pending_authz_requests WHERE key_sha256 = $1 AND $2 < expires_at_ms \
    RETURNING client_id, redirect_uri, pkce_s256, scope, nonce, state, max_age_s, prompt, \
    created_at_ms, expires_at_ms";

/// 再開が 0 行だったときだけ、結果の分類のために読む。
const EXPIRY_OF: &str = "SELECT expires_at_ms FROM pending_authz_requests WHERE key_sha256 = $1";

const PURGE: &str = "DELETE FROM pending_authz_requests WHERE expires_at_ms <= $1";

/// 表を作る。試験の準備専用で migration ではない（本番の migration は組込み先）。
pub async fn install_pending_authz_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(SCHEMA).execute(pool).await.map(|_| ())
}

/// `PendingAuthzStore` の参照実装。DB の誤りコード・文・値は外へ出さない（AUDB-5・LIB-3）。
pub struct PgPendingAuthzStore {
    pool: PgPool,
}

impl PgPendingAuthzStore {
    /// 接続プールから作る。
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl fmt::Debug for PgPendingAuthzStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgPendingAuthzStore(..)")
    }
}

fn key_sha256(key: &PendingAuthzKey) -> Vec<u8> {
    // SECR-16: expose はハッシュ化の直前だけ。
    ring::digest::digest(&ring::digest::SHA256, key.secret().expose().as_bytes())
        .as_ref()
        .to_vec()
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

/// 挿入の行数と同じ鍵の有無から契約の結果へ。1 行だけが成功。
/// 0 行は、同じ鍵があれば `AlreadyRegistered`、無ければ上限（同じ鍵の判定を上限より先にする。契約の優先順位）。
fn hold_outcome(rows: u64, key_exists: bool) -> Result<(), StoreError> {
    match (rows, key_exists) {
        (1, _) => Ok(()),
        (0, true) => Err(StoreError::Rejected(Rejection::AlreadyRegistered)),
        (0, false) => Err(StoreError::Rejected(Rejection::CapacityReached)),
        _ => Err(StoreError::Unknown),
    }
}

/// 再開が 0 行だったときの分類。行が無ければ `None`、期限後なら `Expired`。
/// 期限内なのに消せなかった（同じ鍵の再保存との競合）ときは成功にも拒否にも倒さず `Unknown`。
fn classify_resume_miss(
    expires_at_ms: Option<i64>,
    now_ms: i64,
) -> Result<Option<HeldPendingAuthz>, StoreError> {
    match expires_at_ms {
        None => Ok(None),
        Some(exp) if now_ms >= exp => Err(StoreError::Rejected(Rejection::Expired)),
        Some(_) => Err(StoreError::Unknown),
    }
}

fn opt_text<T>(
    v: Option<String>,
    make: impl Fn(SecretString) -> Option<T>,
) -> Result<Option<T>, StoreError> {
    match v {
        None => Ok(None),
        Some(s) => make(SecretString::new(s))
            .map(Some)
            .ok_or(StoreError::Unknown),
    }
}

/// 行を契約の型へ。型の検査に通らない値は `Unknown`。
fn decode(row: &PgRow) -> Result<HeldPendingAuthz, StoreError> {
    let u = |_| StoreError::Unknown;
    let client =
        AuthCodeClientId::new(row.try_get("client_id").map_err(u)?).ok_or(StoreError::Unknown)?;
    let uri = AuthCodeRedirectUri::new(row.try_get("redirect_uri").map_err(u)?)
        .ok_or(StoreError::Unknown)?;
    let pkce_bytes: Vec<u8> = row.try_get("pkce_s256").map_err(u)?;
    let pkce = PkceS256Challenge::new(&pkce_bytes).ok_or(StoreError::Unknown)?;
    let scope_v: Vec<String> = row.try_get("scope").map_err(u)?;
    let scope = AuthCodeScope::new(scope_v).ok_or(StoreError::Unknown)?;
    let nonce = opt_text(row.try_get("nonce").map_err(u)?, PendingAuthzNonce::new)?;
    let state = opt_text(row.try_get("state").map_err(u)?, PendingAuthzState::new)?;
    let max_age: Option<i64> = row.try_get("max_age_s").map_err(u)?;
    let max_age = max_age
        .map(|v| u32::try_from(v).map_err(|_| StoreError::Unknown))
        .transpose()?;
    let prompt_v: Option<Vec<String>> = row.try_get("prompt").map_err(u)?;
    let prompt = match prompt_v {
        None => None,
        Some(v) => Some(PendingAuthzPrompt::new(v).ok_or(StoreError::Unknown)?),
    };
    let created: i64 = row.try_get("created_at_ms").map_err(u)?;
    let exp: i64 = row.try_get("expires_at_ms").map_err(u)?;
    HeldPendingAuthz::new(
        PendingAuthzRequest::new(client, uri, pkce, scope, nonce, state, max_age, prompt),
        created,
        exp,
    )
    .ok_or(StoreError::Unknown)
}

impl PendingAuthzStore for PgPendingAuthzStore {
    fn hold_pending_authz(
        &self,
        pending: &NewPendingAuthz,
        capacity: PendingAuthzCapacity,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let hash = key_sha256(pending.key());
        let hash_again = hash.clone();
        let r = pending.request();
        let client = r.client().as_bytes().to_vec();
        let uri = r.redirect_uri().as_str().to_owned();
        let pkce = r.pkce().as_bytes().to_vec();
        let scope: Vec<String> = r.scope().iter().map(str::to_owned).collect();
        let nonce = r.nonce().map(|n| n.expose().to_owned());
        let state = r.state().map(|n| n.expose().to_owned());
        let max_age = r.max_age_s().map(i64::from);
        let prompt: Option<Vec<String>> = r.prompt().map(|p| p.iter().map(str::to_owned).collect());
        let (created, exp) = (pending.created_at_ms(), pending.expires_at_ms());
        let limit = i64::from(capacity.get());
        async move {
            let mut tx = pool.begin().await.map_err(|e| classify_sqlx(&e))?;
            let locked = sqlx::query(LOCK).execute(&mut *tx).await;
            if let Err(e) = locked {
                let _ = tx.rollback().await;
                return Err(classify_sqlx(&e));
            }
            let inserted = sqlx::query(INSERT_IF_ROOM)
                .bind(hash)
                .bind(client)
                .bind(uri)
                .bind(pkce)
                .bind(scope)
                .bind(nonce)
                .bind(state)
                .bind(max_age)
                .bind(prompt)
                .bind(created)
                .bind(exp)
                .bind(limit)
                .execute(&mut *tx)
                .await;
            let outcome = match inserted {
                Err(e) => Err(classify_sqlx(&e)),
                Ok(r) if r.rows_affected() == 0 => {
                    // 0 行は上限か同じ鍵。ロック下の同じトランザクションで鍵の有無を読んで分ける。
                    match sqlx::query(KEY_EXISTS)
                        .bind(hash_again)
                        .fetch_optional(&mut *tx)
                        .await
                    {
                        Ok(row) => hold_outcome(0, row.is_some()),
                        Err(e) => Err(classify_sqlx(&e)),
                    }
                }
                Ok(r) => hold_outcome(r.rows_affected(), false),
            };
            match outcome {
                Ok(()) => tx.commit().await.map_err(|_| StoreError::Unknown),
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(e)
                }
            }
        }
    }

    fn find_pending_authz(
        &self,
        key: &PendingAuthzKey,
        now_ms: i64,
    ) -> impl std::future::Future<Output = Result<Option<HeldPendingAuthz>, StoreError>> + Send
    {
        let pool = self.pool.clone();
        let hash = key_sha256(key);
        async move {
            let row = sqlx::query(FIND)
                .bind(hash)
                .fetch_optional(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            let Some(row) = row else { return Ok(None) };
            let held = decode(&row)?;
            if now_ms >= held.expires_at_ms() {
                return Err(StoreError::Rejected(Rejection::Expired));
            }
            Ok(Some(held))
        }
    }

    fn resume_pending_authz(
        &self,
        key: &PendingAuthzKey,
        now_ms: i64,
    ) -> impl std::future::Future<Output = Result<Option<HeldPendingAuthz>, StoreError>> + Send
    {
        let pool = self.pool.clone();
        let hash = key_sha256(key);
        async move {
            let rows = sqlx::query(RESUME)
                .bind(hash.clone())
                .bind(now_ms)
                .fetch_all(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            match rows.as_slice() {
                [row] => decode(row).map(Some),
                [] => {
                    let exp: Option<i64> = sqlx::query_scalar(EXPIRY_OF)
                        .bind(hash)
                        .fetch_optional(&pool)
                        .await
                        .map_err(|e| classify_sqlx(&e))?;
                    classify_resume_miss(exp, now_ms)
                }
                _ => Err(StoreError::Unknown),
            }
        }
    }

    fn purge_expired_pending_authz(
        &self,
        now_ms: i64,
    ) -> impl std::future::Future<Output = Result<u64, StoreError>> + Send {
        let pool = self.pool.clone();
        async move {
            sqlx::query(PURGE)
                .bind(now_ms)
                .execute(&pool)
                .await
                .map(|r| r.rows_affected())
                .map_err(|e| classify_sqlx(&e))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hold_rows_map_to_outcomes() {
        assert_eq!(hold_outcome(1, false), Ok(()));
        assert_eq!(
            hold_outcome(0, false),
            Err(StoreError::Rejected(Rejection::CapacityReached))
        );
        // 上限到達中でも同じ鍵は AlreadyRegistered（同じ鍵の判定が先）。
        assert_eq!(
            hold_outcome(0, true),
            Err(StoreError::Rejected(Rejection::AlreadyRegistered))
        );
        assert_eq!(hold_outcome(2, false), Err(StoreError::Unknown));
    }

    #[test]
    fn resume_miss_is_classified_by_stored_expiry() {
        assert!(matches!(classify_resume_miss(None, 5), Ok(None)));
        for now in [10, 11] {
            assert_eq!(
                classify_resume_miss(Some(10), now).err(),
                Some(StoreError::Rejected(Rejection::Expired))
            );
        }
        assert_eq!(
            classify_resume_miss(Some(10), 9).err(),
            Some(StoreError::Unknown)
        );
    }

    #[test]
    fn classification_defaults_to_unknown() {
        assert_eq!(
            classify(Some("23505"), Some(PRIMARY_KEY)),
            StoreError::Rejected(Rejection::AlreadyRegistered)
        );
        assert_eq!(classify(Some("23505"), Some("other")), StoreError::Unknown);
        assert_eq!(classify(Some("40001"), None), StoreError::Retryable);
        assert_eq!(classify(Some("40P01"), None), StoreError::Retryable);
        assert_eq!(classify(None, None), StoreError::Unknown);
    }
}
