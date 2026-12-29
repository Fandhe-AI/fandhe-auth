//! 同じ refresh の同時提示の試験が共有する store と統計の読み（試験専用。TASK-595）。
//!
//! 直す前の形は試験の中だけに置き、本番の経路に切り替えの口を作らない（DPOL-30〜32）。

use super::sha256;
use fandhe_auth_adapter_pg::PgTokenStore;
use fandhe_auth_core::db_contract::{
    NewRefresh, Recorded, RefreshJti, RefreshLineageRevocation, RefreshRotation,
    RefreshRotationOutcome, Rejection, StoreError, TokenStore,
};
use fandhe_auth_db_tests::contract::token::{
    RefreshReuseEffects, RefreshReuseReadBack, RefreshSeed,
};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{PgConnection, PgPool};
use std::future::Future;
use std::time::Duration;

/// 固定した実装（`PgTokenStore`）に読み返しを足した store。
pub struct Store {
    inner: PgTokenStore,
    pool: PgPool,
}

impl Store {
    pub fn new(pool: &PgPool) -> Self {
        Self {
            inner: PgTokenStore::new(pool.clone()),
            pool: pool.clone(),
        }
    }
}

impl TokenStore for Store {
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        self.inner.rotate_refresh(rotation)
    }

    fn revoke_refresh_lineage(
        &self,
        revocation: Recorded<RefreshLineageRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.revoke_refresh_lineage(revocation)
    }
}

impl RefreshSeed for Store {
    fn seed_refresh(
        &self,
        first: &NewRefresh,
        client: &fandhe_auth_core::db_contract::AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.seed_refresh(first, client)
    }
}

/// 読み返し（試験専用）。`$n` 束縛だけで、時刻は引数で渡す（AUDB-16）。
impl RefreshReuseReadBack for Store {
    async fn count_refresh_effects(
        &self,
        jtis: &[RefreshJti],
        now_ms: i64,
    ) -> Result<RefreshReuseEffects, StoreError> {
        let ids: Vec<Vec<u8>> = jtis.iter().map(|j| j.as_bytes().to_vec()).collect();
        let count = |sql: &'static str, with_now: bool| {
            let ids = ids.clone();
            let pool = self.pool.clone();
            async move {
                let mut q = sqlx::query_scalar::<_, i64>(sql).bind(ids);
                if with_now {
                    q = q.bind(now_ms);
                }
                let c = q.fetch_one(&pool).await.map_err(|_| StoreError::Unknown)?;
                usize::try_from(c).map_err(|_| StoreError::Unknown)
            }
        };
        Ok(RefreshReuseEffects {
            stored: count(
                "SELECT count(*) FROM refresh_tokens WHERE jti = ANY($1)",
                false,
            )
            .await?,
            active: count(
                concat!(
                    "SELECT count(*) FROM refresh_tokens t ",
                    "JOIN refresh_lineages l ON l.lineage_id = t.lineage_id ",
                    "WHERE t.jti = ANY($1) AND t.consumed_at_ms IS NULL ",
                    "AND l.revoked_at_ms IS NULL AND $2 < t.expires_at_ms"
                ),
                true,
            )
            .await?,
            revoked_records: count(
                concat!(
                    "SELECT count(DISTINCT jti) FROM refresh_change_records ",
                    "WHERE kind = 'revocation' AND jti = ANY($1)"
                ),
                false,
            )
            .await?,
        })
    }
}

/// 直す前の消費。系列を共有ロックで取り、ロックを持ったまま後の系列の UPDATE で排他へ格上げする。
const PRE_FIX_CONSUME: &str = "WITH l AS (SELECT l.lineage_id FROM refresh_lineages l \
    JOIN refresh_tokens t ON t.lineage_id = l.lineage_id \
    WHERE t.refresh_sha256 = $1 AND l.revoked_at_ms IS NULL FOR SHARE OF l) \
    UPDATE refresh_tokens t SET consumed_at_ms = $2 FROM l \
    WHERE t.refresh_sha256 = $1 AND t.lineage_id = l.lineage_id \
    AND t.consumed_at_ms IS NULL AND $2 < t.expires_at_ms \
    RETURNING t.lineage_id";
const PRE_FIX_CLASSIFY: &str =
    "SELECT consumed_at_ms IS NOT NULL, lineage_id FROM refresh_tokens WHERE refresh_sha256 = $1";
const PRE_FIX_REVOKE: &str = "UPDATE refresh_lineages SET revoked_at_ms = $2 \
    WHERE lineage_id = $1 AND revoked_at_ms IS NULL";
const PRE_FIX_INSERT: &str = "INSERT INTO refresh_tokens \
    (refresh_sha256, jti, lineage_id, expires_at_ms) VALUES ($1, $2, $3, $4)";

/// 直す前の形の store。値は SHA-256 だけを DB へ送る（SECR-1・SECR-4）。文は `$n` の束縛だけ（AUDB-43）。
pub struct PreFixShareLockStore {
    pub pool: PgPool,
    pub seeder: PgTokenStore,
}

/// 直す前の形の 1 試行の入力。同じ入力で最初からやり直せる。平文は持たない（SECR-1・SECR-4・SECR-16）。
pub struct PreFixRotation {
    presented: Vec<u8>,
    next_hash: Vec<u8>,
    next_jti: Vec<u8>,
    expires_at_ms: i64,
    now_ms: i64,
}

impl PreFixRotation {
    pub fn new(rotation: Recorded<RefreshRotation>) -> Self {
        let (change, _records) = rotation.into_parts();
        Self {
            presented: sha256(change.presented().secret().expose()),
            next_hash: sha256(change.next().secret().expose()),
            next_jti: change.next().jti().as_bytes().to_vec(),
            expires_at_ms: change.next().expires_at_ms(),
            now_ms: change.now_ms(),
        }
    }
}

pub async fn pre_fix_rotate(
    pool: &PgPool,
    rotation: Recorded<RefreshRotation>,
) -> Result<Result<RefreshRotationOutcome, StoreError>, sqlx::Error> {
    pre_fix_rotate_with(pool, &PreFixRotation::new(rotation)).await
}

/// 新しいトランザクションで 1 回試みる。失敗は `rollback` の完了を待ってから元の誤りを返す。
pub async fn pre_fix_rotate_with(
    pool: &PgPool,
    input: &PreFixRotation,
) -> Result<Result<RefreshRotationOutcome, StoreError>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    match pre_fix_statements(&mut tx, input).await {
        Ok(Ok(outcome)) => {
            tx.commit().await?;
            Ok(Ok(outcome))
        }
        Ok(Err(rejected)) => {
            tx.rollback().await?;
            Ok(Err(rejected))
        }
        Err(e) => {
            // 元の誤りを保つ。rollback の失敗で上書きしない。
            let _ = tx.rollback().await;
            Err(e)
        }
    }
}

async fn pre_fix_statements(
    conn: &mut PgConnection,
    input: &PreFixRotation,
) -> Result<Result<RefreshRotationOutcome, StoreError>, sqlx::Error> {
    let won: Vec<i64> = sqlx::query_scalar(PRE_FIX_CONSUME)
        .bind(&input.presented)
        .bind(input.now_ms)
        .fetch_all(&mut *conn)
        .await?;
    let outcome = if let [lineage] = won.as_slice() {
        sqlx::query(PRE_FIX_INSERT)
            .bind(&input.next_hash)
            .bind(&input.next_jti)
            .bind(*lineage)
            .bind(input.expires_at_ms)
            .execute(&mut *conn)
            .await?;
        RefreshRotationOutcome::Rotated
    } else {
        let row: Option<(bool, i64)> = sqlx::query_as(PRE_FIX_CLASSIFY)
            .bind(&input.presented)
            .fetch_optional(&mut *conn)
            .await?;
        match row {
            Some((true, lineage)) => {
                sqlx::query(PRE_FIX_REVOKE)
                    .bind(lineage)
                    .bind(input.now_ms)
                    .execute(&mut *conn)
                    .await?;
                RefreshRotationOutcome::ReuseDetected
            }
            _ => return Ok(Err(StoreError::Rejected(Rejection::Expired))),
        }
    };
    Ok(Ok(outcome))
}

impl TokenStore for PreFixShareLockStore {
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        let pool = self.pool.clone();
        async move {
            // 40001・40P01 は再試行可に畳む（契約と同じ。AUDB-28）。
            match pre_fix_rotate(&pool, rotation).await {
                Ok(r) => r,
                Err(sqlx::Error::Database(db))
                    if matches!(db.code().as_deref(), Some("40001" | "40P01")) =>
                {
                    Err(StoreError::Retryable)
                }
                Err(_) => Err(StoreError::Unknown),
            }
        }
    }

    fn revoke_refresh_lineage(
        &self,
        revocation: Recorded<fandhe_auth_core::db_contract::RefreshLineageRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.seeder.revoke_refresh_lineage(revocation)
    }
}

impl RefreshSeed for PreFixShareLockStore {
    fn seed_refresh(
        &self,
        first: &NewRefresh,
        client: &fandhe_auth_core::db_contract::AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.seeder.seed_refresh(first, client)
    }
}

/// この DB のデッドロックの累計。自動コミットの 1 文で読む。
pub async fn deadlocks(pool: &PgPool) -> i64 {
    sqlx::query_scalar::<_, i64>(
        "SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()",
    )
    .fetch_one(pool)
    .await
    .expect("read deadlocks")
}

/// 統計の安定を待つ読みの間隔と上限回数・安定とみなす連続回数（試験の値）。
const POLL: Duration = Duration::from_millis(500);
const POLL_MAX: u32 = 60;
const STABLE: u32 = 3;

/// 接続数の上限つきの pool を張る。
pub async fn pool(opts: &PgConnectOptions, max: u32) -> PgPool {
    PgPoolOptions::new()
        .max_connections(max)
        .acquire_timeout(Duration::from_secs(120))
        .connect_with(opts.clone())
        .await
        .expect("connect")
}

/// 接続を先に張り、勝者が先に終わって負けが直列になる事態を減らす。
pub async fn warm_up(pool: &PgPool, n: usize) {
    let mut held = Vec::with_capacity(n);
    for _ in 0..n {
        held.push(pool.acquire().await.expect("warm up"));
    }
    drop(held);
}

/// 負荷の接続を閉じた後、統計が書き出されて値が `STABLE` 回続けて同じになるまで待ち、増分を返す。
/// 安定しないときは `None`（0 件と読まない）。
pub async fn settled_delta(stats: &PgPool, before: i64) -> Option<i64> {
    let mut last = i64::MIN;
    let mut same = 0;
    for _ in 0..POLL_MAX {
        let now = deadlocks(stats).await - before;
        same = if now == last { same + 1 } else { 1 };
        if same >= STABLE {
            return Some(now);
        }
        last = now;
        tokio::time::sleep(POLL).await;
    }
    None
}
