//! 直す前の形の refresh 回転を、SQLSTATE の区分ごとに数える試験専用の store（TASK-799・AUDB-82・AUDB-19）。
//!
//! - `CountingPreFixStore`: 再試行しない。失敗はそのまま境界の外へ出る。
//! - `AbsorbingPreFixStore`: 境界の内側で `run_from_start` を回し、上限つきで最初からやり直す。
//!
//! 本番の経路に切り替えの口を作らない（DPOL-30〜32）。数えるのは件数だけで、誤りの本文・問い合わせ文は持たない（SECR-23〜27）。
//! 参照実装の結果は `AUDB-82` の確定にも組込み先の合格にも数えない（ACPT-7）。

use super::refresh::{PreFixRotation, pre_fix_rotate, pre_fix_rotate_with};
use super::serializable::RetryDistribution;
use fandhe_auth_adapter_pg::{AttemptError, PgTokenStore, RetryPolicy, run_from_start};
use fandhe_auth_core::db_contract::{
    NewRefresh, Recorded, RefreshLineageRevocation, RefreshRotation, RefreshRotationOutcome,
    StoreError, TokenStore,
};
use fandhe_auth_db_tests::contract::token::RefreshSeed;
use sqlx::PgPool;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};

/// 区分ごとの件数（ある時点の読み）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ErrorCounts {
    /// `40P01`。
    pub deadlock_detected: u64,
    /// `40001`。
    pub serialization_failure: u64,
    /// 上以外の SQLSTATE（コードなしを含む）。
    pub other_db_error: u64,
    /// DB の誤りでない sqlx の失敗。
    pub non_db_error: u64,
}

impl ErrorCounts {
    pub fn total(&self) -> u64 {
        self.deadlock_detected
            + self.serialization_failure
            + self.other_db_error
            + self.non_db_error
    }

    /// `self - earlier`（試行の前後の差）。
    pub fn since(&self, earlier: &Self) -> Self {
        Self {
            deadlock_detected: self.deadlock_detected - earlier.deadlock_detected,
            serialization_failure: self.serialization_failure - earlier.serialization_failure,
            other_db_error: self.other_db_error - earlier.other_db_error,
            non_db_error: self.non_db_error - earlier.non_db_error,
        }
    }
}

/// 区分ごとの累計。2 つの store が共有し、区分の判定はここだけが持つ。
#[derive(Default)]
struct Counters {
    deadlock: AtomicU64,
    serialization: AtomicU64,
    other_db: AtomicU64,
    non_db: AtomicU64,
}

impl Counters {
    /// 1 件数え、`40P01`・`40001` なら `true`。
    fn count(&self, e: &sqlx::Error) -> bool {
        let (counter, aborted) = match e {
            sqlx::Error::Database(db) => match db.code().as_deref() {
                Some("40P01") => (&self.deadlock, true),
                Some("40001") => (&self.serialization, true),
                _ => (&self.other_db, false),
            },
            _ => (&self.non_db, false),
        };
        counter.fetch_add(1, Ordering::SeqCst);
        aborted
    }

    fn snapshot(&self) -> ErrorCounts {
        ErrorCounts {
            deadlock_detected: self.deadlock.load(Ordering::SeqCst),
            serialization_failure: self.serialization.load(Ordering::SeqCst),
            other_db_error: self.other_db.load(Ordering::SeqCst),
            non_db_error: self.non_db.load(Ordering::SeqCst),
        }
    }
}

/// 直す前の形で回転し、失敗を数える store。
pub struct CountingPreFixStore {
    pub pool: PgPool,
    pub seeder: PgTokenStore,
    counters: Counters,
}

impl CountingPreFixStore {
    pub fn new(pool: &PgPool) -> Self {
        Self {
            pool: pool.clone(),
            seeder: PgTokenStore::new(pool.clone()),
            counters: Counters::default(),
        }
    }

    pub fn snapshot(&self) -> ErrorCounts {
        self.counters.snapshot()
    }

    /// 1 回の試み。失敗は区分を数え、再試行可（`40001`・`40P01`）は `Retryable`、他は `Unknown` に写す。
    async fn attempt(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> Result<RefreshRotationOutcome, StoreError> {
        match pre_fix_rotate(&self.pool, rotation).await {
            Ok(r) => r,
            Err(e) if self.counters.count(&e) => Err(StoreError::Retryable),
            Err(_) => Err(StoreError::Unknown),
        }
    }
}

impl TokenStore for CountingPreFixStore {
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        self.attempt(rotation)
    }

    fn revoke_refresh_lineage(
        &self,
        revocation: Recorded<RefreshLineageRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.seeder.revoke_refresh_lineage(revocation)
    }
}

impl RefreshSeed for CountingPreFixStore {
    fn seed_refresh(
        &self,
        first: &NewRefresh,
        client: &fandhe_auth_core::db_contract::AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.seeder.seed_refresh(first, client)
    }
}

/// 分布の対象名。
const TARGET: &str = "pre_fix_rotate";

/// 直す前の形の回転を、境界の内側の上限つきの再試行で包む store（AUDB-29・AUDB-82）。
///
/// 再試行するかは `run_from_start` と `AttemptError::from_sqlx` が決め、ここでは件数を数えるだけ。
pub struct AbsorbingPreFixStore {
    pool: PgPool,
    seeder: PgTokenStore,
    policy: RetryPolicy,
    counters: Counters,
    dist: RetryDistribution,
}

impl AbsorbingPreFixStore {
    pub fn new(pool: &PgPool, policy: RetryPolicy) -> Self {
        Self {
            pool: pool.clone(),
            seeder: PgTokenStore::new(pool.clone()),
            policy,
            counters: Counters::default(),
            dist: RetryDistribution::default(),
        }
    }

    /// 境界の内側で出た失敗の累計（呼び出し側には見えないものを含む）。
    pub fn snapshot(&self) -> ErrorCounts {
        self.counters.snapshot()
    }

    /// 呼び出しごとの試行の回数の分布。
    pub fn distribution(&self) -> &RetryDistribution {
        &self.dist
    }
}

impl TokenStore for AbsorbingPreFixStore {
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        // future には平文を持ち込まず、ハッシュだけを持つ。
        let input = PreFixRotation::new(rotation);
        async move {
            let (pool, counters, input) = (&self.pool, &self.counters, &input);
            let run = run_from_start(
                &self.policy,
                move || async move {
                    match pre_fix_rotate_with(pool, input).await {
                        Ok(Ok(outcome)) => Ok(outcome),
                        Ok(Err(rejected)) => Err(AttemptError::not_retried(rejected)),
                        Err(e) => {
                            counters.count(&e);
                            Err(AttemptError::from_sqlx(&e, StoreError::Unknown))
                        }
                    }
                },
                tokio::time::sleep,
            )
            .await;
            let attempts = run.attempts().get();
            let result = run.into_result();
            let exhausted = matches!(result, Err(StoreError::Retryable));
            self.dist.record(TARGET, attempts, exhausted);
            result
        }
    }

    fn revoke_refresh_lineage(
        &self,
        revocation: Recorded<RefreshLineageRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.seeder.revoke_refresh_lineage(revocation)
    }
}

impl RefreshSeed for AbsorbingPreFixStore {
    fn seed_refresh(
        &self,
        first: &NewRefresh,
        client: &fandhe_auth_core::db_contract::AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.seeder.seed_refresh(first, client)
    }
}
