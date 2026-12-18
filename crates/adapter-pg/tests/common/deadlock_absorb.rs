//! 直す前の形の refresh 回転を、SQLSTATE の区分ごとに数える試験専用の store（TASK-799 1/6・AUDB-82・AUDB-19）。
//!
//! 再試行はしない。アダプターの境界で出た失敗の種類と件数を取るだけで、吸収の確かめは後の段。
//! 本番の経路に切り替えの口を作らない（DPOL-30〜32）。数えるのは件数だけで、誤りの本文・問い合わせ文は持たない（SECR-23〜27）。
//! 参照実装の結果は `AUDB-82` の確定にも組込み先の合格にも数えない（ACPT-7）。

use super::refresh::pre_fix_rotate;
use fandhe_auth_adapter_pg::PgTokenStore;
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

/// 直す前の形で回転し、失敗を数える store。
pub struct CountingPreFixStore {
    pub pool: PgPool,
    pub seeder: PgTokenStore,
    deadlock: AtomicU64,
    serialization: AtomicU64,
    other_db: AtomicU64,
    non_db: AtomicU64,
}

impl CountingPreFixStore {
    pub fn new(pool: &PgPool) -> Self {
        Self {
            pool: pool.clone(),
            seeder: PgTokenStore::new(pool.clone()),
            deadlock: AtomicU64::new(0),
            serialization: AtomicU64::new(0),
            other_db: AtomicU64::new(0),
            non_db: AtomicU64::new(0),
        }
    }

    pub fn snapshot(&self) -> ErrorCounts {
        ErrorCounts {
            deadlock_detected: self.deadlock.load(Ordering::SeqCst),
            serialization_failure: self.serialization.load(Ordering::SeqCst),
            other_db_error: self.other_db.load(Ordering::SeqCst),
            non_db_error: self.non_db.load(Ordering::SeqCst),
        }
    }

    /// 1 回の試み。失敗は区分を数え、再試行可（`40001`・`40P01`）は `Retryable`、他は `Unknown` に写す。
    async fn attempt(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> Result<RefreshRotationOutcome, StoreError> {
        match pre_fix_rotate(&self.pool, rotation).await {
            Ok(r) => r,
            Err(sqlx::Error::Database(db)) => match db.code().as_deref() {
                Some("40P01") => {
                    self.deadlock.fetch_add(1, Ordering::SeqCst);
                    Err(StoreError::Retryable)
                }
                Some("40001") => {
                    self.serialization.fetch_add(1, Ordering::SeqCst);
                    Err(StoreError::Retryable)
                }
                _ => {
                    self.other_db.fetch_add(1, Ordering::SeqCst);
                    Err(StoreError::Unknown)
                }
            },
            Err(_) => {
                self.non_db.fetch_add(1, Ordering::SeqCst);
                Err(StoreError::Unknown)
            }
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
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.seeder.seed_refresh(first)
    }
}
