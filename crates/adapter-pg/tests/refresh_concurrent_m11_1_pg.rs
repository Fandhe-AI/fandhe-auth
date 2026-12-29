//! 変異 M11-1 の本命: 回転の消費を「消費済みかを読む」と「条件なしで書く」の 2 操作に分け、間に遅延を置く形を、
//! 同じ refresh の同時提示の判定が検知することの確認（AUDB-19・AUDB-2。ADB-11。TASK-595 6/8）。
//! Docker が要るので `#[ignore]`（`make it-db`）。変異は系列のロックを取らない（取ると直列になって生き残る）。
//!
//! 変異の store はこの試験の中の非公開の型にだけ置き、feature・環境変数・設定では切り替えない（DPOL-30〜32）。
//! 値は SHA-256 だけを DB へ送り、文は `$n` の束縛だけ（SECR-1・SECR-4・AUDB-43）。
//! 不合格の理由が `rotated count is not exactly one` であるものだけを検知と読む（別の理由の失敗は検知にしない）。
//! 試行回数・遅延は試験の値で要件の値ではない（AUDB-23）。出力は件数・並列数だけ（SECR-23〜27）。
//! 模擬のモデルは `crates/db-tests/tests/mutation/refresh_concurrent_m11_1.rs`。参照実装の結果は `AUDB-19` の確定にも組込み先の合格にも数えない（ACPT-7）。

mod common;

use common::{refresh::Store, sha256};
use fandhe_auth_adapter_pg::{PgTokenStore, install_token_schema};
use fandhe_auth_core::db_contract::{
    NewRefresh, Recorded, RefreshLineageRevocation, RefreshRotation, RefreshRotationOutcome,
    Rejection, StoreError, TokenStore,
};
use fandhe_auth_db_tests::contract::token::RefreshSeed;
use fandhe_auth_db_tests::contract::token::concurrent::{
    ConcurrentPresentConfig, Parallelism, judge_exactly_one_rotation, present_once,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::future::Future;
use std::time::Duration;

const WAIT_LIMIT: Duration = Duration::from_secs(300);
const POOL: u32 = 70;
/// 幅ごとの試行回数（試験の値）。
const TRIALS: u32 = 5;
/// 全員が読み終えるのを待つ長さ（試験の値）。
const GAP: Duration = Duration::from_millis(300);
const REJECTED_OR_FAILED: &str = "rejected or failed outcome";
const NOT_ONE: &str = "rotated count is not exactly one";

const READ: &str =
    "SELECT consumed_at_ms IS NOT NULL, lineage_id FROM refresh_tokens WHERE refresh_sha256 = $1";
const WRITE: &str = "UPDATE refresh_tokens SET consumed_at_ms = $2 WHERE refresh_sha256 = $1";
const INSERT: &str = "INSERT INTO refresh_tokens \
    (refresh_sha256, jti, lineage_id, expires_at_ms) VALUES ($1, $2, $3, $4)";

/// M11-1 の store。読んでから条件なしで書く 2 操作で、系列のロックを取らない。
struct SplitReadThenWriteStore {
    pool: PgPool,
    seeder: PgTokenStore,
}

async fn split_rotate(
    pool: &PgPool,
    rotation: Recorded<RefreshRotation>,
) -> Result<Result<RefreshRotationOutcome, StoreError>, sqlx::Error> {
    let (change, _records) = rotation.into_parts();
    let presented = sha256(change.presented().secret().expose());
    let next_hash = sha256(change.next().secret().expose());
    let next_jti = change.next().jti().as_bytes().to_vec();
    let mut tx = pool.begin().await?;
    let row: Option<(bool, i64)> = sqlx::query_as(READ)
        .bind(&presented)
        .fetch_optional(&mut *tx)
        .await?;
    let Some((consumed, lineage)) = row else {
        tx.rollback().await?;
        return Ok(Err(StoreError::Rejected(Rejection::Expired)));
    };
    if consumed {
        tx.rollback().await?;
        return Ok(Ok(RefreshRotationOutcome::ReuseDetected));
    }
    tokio::time::sleep(GAP).await;
    sqlx::query(WRITE)
        .bind(&presented)
        .bind(change.now_ms())
        .execute(&mut *tx)
        .await?;
    sqlx::query(INSERT)
        .bind(&next_hash)
        .bind(&next_jti)
        .bind(lineage)
        .bind(change.next().expires_at_ms())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Ok(RefreshRotationOutcome::Rotated))
}

impl TokenStore for SplitReadThenWriteStore {
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        let pool = self.pool.clone();
        async move {
            match split_rotate(&pool, rotation).await {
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
        revocation: Recorded<RefreshLineageRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.seeder.revoke_refresh_lineage(revocation)
    }
}

impl RefreshSeed for SplitReadThenWriteStore {
    fn seed_refresh(
        &self,
        first: &NewRefresh,
        client: &fandhe_auth_core::db_contract::AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.seeder.seed_refresh(first, client)
    }
}

/// 幅ごとに `TRIALS` 回流し、不合格の理由の一覧を返す（合格した試行は含まない）。
async fn failures<S: TokenStore + RefreshSeed>(store: &S, p: Parallelism) -> Vec<String> {
    let config = ConcurrentPresentConfig::new(p)
        .with_trials(TRIALS)
        .expect("trials");
    let mut out = Vec::new();
    for trial in 0..config.trials() {
        let tally = tokio::time::timeout(WAIT_LIMIT, present_once(store, &config, trial))
            .await
            .expect("within wait limit")
            .unwrap_or_else(|e| panic!("{e}"));
        if let Err(e) = judge_exactly_one_rotation(&config, trial, &tally) {
            out.push(e);
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn split_read_then_write_is_detected_and_fixed_store_passes() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");
    let opts = PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(&ep.dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require);
    let pool = PgPoolOptions::new()
        .max_connections(POOL)
        .acquire_timeout(Duration::from_secs(120))
        .connect_with(opts)
        .await
        .expect("connect");
    install_token_schema(&pool).await.expect("schema");

    let fixed = Store::new(&pool);
    let mutant = SplitReadThenWriteStore {
        pool: pool.clone(),
        seeder: PgTokenStore::new(pool.clone()),
    };
    for p in Parallelism::ALL {
        let detected = failures(&mutant, p).await;
        eprintln!(
            "refresh-m11-1 parallel={} mutant_failed_trials={}/{TRIALS}",
            p.label(),
            detected.len()
        );
        assert!(!detected.is_empty(), "M11-1 not detected at {}", p.label());
        assert!(
            detected.iter().all(|e| e.contains(NOT_ONE)),
            "detected for another reason at {}",
            p.label()
        );
        assert!(!detected.iter().any(|e| e.contains(REJECTED_OR_FAILED)));
    }
    // 固定した実装は、変異の行を消してから同じ値で流して全試行が合格する。
    sqlx::query(
        "TRUNCATE refresh_lineages, auth_sessions, agent_registrations, outbox_notices CASCADE",
    )
    .execute(&pool)
    .await
    .expect("truncate");
    for p in Parallelism::ALL {
        let failed = failures(&fixed, p).await;
        eprintln!(
            "refresh-m11-1 parallel={} fixed_failed_trials={}/{TRIALS}",
            p.label(),
            failed.len()
        );
        assert!(failed.is_empty(), "fixed store failed at {}", p.label());
    }
    pool.close().await;
    running.stop().expect("stops");
}
