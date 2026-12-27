//! 同時消費と再提示の契約ケースを PostgreSQL 参照実装に流す（TASK-590 3/4。ADB-4・AUDB-12）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格・`AUDB-12` の確定の範囲の拡大に数えない（ACPT-7）。
//! 契約ケースは戻り値だけを見る。行数の確認はここだけが持つ。

mod common;

use common::recovery_acting::delegate_session_store;
use fandhe_auth_adapter_pg::{
    PgRecoveryCodeStore, consume_recovery_code_in, install_recovery_code_schema,
    install_session_schema,
};
use fandhe_auth_core::db_contract::{
    PresentedRecoveryCode, PrincipalId, Recorded, RecoveryCodeStore, Rejection, StoreError,
};
use fandhe_auth_db_tests::contract::{
    self,
    acting_change::{InterleavedOperation, InterleavedOutcome},
    recovery_code::{
        RecoveryCodeDelayedConsume, RecoveryCodeInterleavedReissue, RecoveryCodeRecordCounts,
        RecoveryCodeRecordReadBack, RecoveryCodeSeed,
    },
};
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::future::Future;
use std::time::Duration;

/// 孤児規則のための包み。準備は参照実装の固有の登録へ、消費は契約の操作へ委譲する。
/// 遅延の消費は「照合の SELECT、`pg_sleep`、参照実装と同じ条件付き UPDATE」を別々の文で行う（1 つの
/// トランザクションで包まない）。`unconditional` のときだけ最後の UPDATE から未消費の条件を外す（変異 M4-1）。
struct Store {
    inner: PgRecoveryCodeStore,
    pool: PgPool,
    unconditional: bool,
}

impl Store {
    fn new(pool: &PgPool, unconditional: bool) -> Self {
        Self {
            inner: PgRecoveryCodeStore::new(pool.clone()),
            pool: pool.clone(),
            unconditional,
        }
    }
}

const MATCH: &str = "SELECT 1 FROM recovery_codes \
    WHERE code_id = $1 AND principal_id = $2 AND secret_sha256 = $3 AND consumed = FALSE";
const UNCONDITIONAL: &str = "UPDATE recovery_codes SET consumed = TRUE WHERE code_id = $1";

fn unknown<E>(_: E) -> StoreError {
    StoreError::Unknown
}

impl RecoveryCodeDelayedConsume for Store {
    fn consume_recovery_code_after_delay(
        &self,
        code: &PresentedRecoveryCode,
        delay: Duration,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let id = code.id().as_bytes().to_vec();
        let principal = code.principal().as_bytes().to_vec();
        let hash = ring::digest::digest(&ring::digest::SHA256, code.secret().expose().as_bytes())
            .as_ref()
            .to_vec();
        async move {
            let matched = sqlx::query(MATCH)
                .bind(&id)
                .bind(&principal)
                .bind(&hash)
                .fetch_optional(&self.pool)
                .await
                .map_err(unknown)?;
            sqlx::query("SELECT pg_sleep($1)")
                .bind(delay.as_secs_f64())
                .execute(&self.pool)
                .await
                .map_err(unknown)?;
            if matched.is_none() {
                return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
            }
            if self.unconditional {
                let r = sqlx::query(UNCONDITIONAL)
                    .bind(&id)
                    .execute(&self.pool)
                    .await
                    .map_err(unknown)?;
                return if r.rows_affected() == 1 {
                    Ok(())
                } else {
                    Err(StoreError::Unknown)
                };
            }
            consume_recovery_code_in(&self.pool, code).await
        }
    }
}

impl RecoveryCodeStore for Store {
    fn find_recovery_code_owner(
        &self,
        id: &fandhe_auth_core::db_contract::RecoveryCodeId,
        secret: &fandhe_auth_secret::SecretString,
    ) -> impl Future<Output = Result<Option<fandhe_auth_core::db_contract::PrincipalId>, StoreError>>
    + Send {
        self.inner.find_recovery_code_owner(id, secret)
    }
    fn revoke_unused_recovery_codes(
        &self,
        revocation: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::RecoveryCodeRevocation,
        >,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.revoke_unused_recovery_codes(revocation)
    }
    fn reissue_recovery_codes(
        &self,
        reissue: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::RecoveryCodeReissue,
        >,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.reissue_recovery_codes(reissue)
    }
    fn consume_recovery_code(
        &self,
        code: &PresentedRecoveryCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.consume_recovery_code(code)
    }
}

impl RecoveryCodeSeed for Store {
    fn seed_recovery_code(
        &self,
        code: &PresentedRecoveryCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.seed_recovery_code(code)
    }
}

delegate_session_store!(Store, pool);

impl RecoveryCodeInterleavedReissue for Store {
    async fn reissue_recovery_codes_with_interleaved_change<'a>(
        &'a self,
        reissue: Recorded<fandhe_auth_core::db_contract::RecoveryCodeReissue>,
        change: InterleavedOperation<'a>,
    ) -> Result<InterleavedOutcome<()>, StoreError> {
        let write = self.inner.reissue_recovery_codes(reissue);
        common::acting_change::drive(&self.pool, change, write).await
    }
}

const RECORD_COUNTS: &str = "SELECT count(*) FILTER (WHERE kind = 'issuance'), \
    count(*) FILTER (WHERE kind = 'revocation') \
    FROM recovery_code_change_records WHERE principal_id = $1";

impl RecoveryCodeRecordReadBack for Store {
    async fn recovery_code_record_counts(
        &self,
        principal: &PrincipalId,
    ) -> Result<RecoveryCodeRecordCounts, StoreError> {
        let (issuance, revocation): (i64, i64) = sqlx::query_as(RECORD_COUNTS)
            .bind(principal.as_bytes())
            .fetch_one(&self.pool)
            .await
            .map_err(unknown)?;
        Ok(RecoveryCodeRecordCounts {
            issuance: usize::try_from(issuance).map_err(unknown)?,
            revocation: usize::try_from(revocation).map_err(unknown)?,
        })
    }
}

async fn start() -> (fandhe_auth_it_harness::RunningHarness, PgPool) {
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
    // 64 本が複数の接続から同時に出るよう、接続数を並列数に合わせる。
    let pool = PgPoolOptions::new()
        .max_connections(64)
        .connect_with(opts)
        .await
        .expect("connect");
    install_recovery_code_schema(&pool).await.expect("schema");
    install_session_schema(&pool).await.expect("schema");
    (running, pool)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn concurrent_consume_leaves_every_code_consumed() {
    let (running, pool) = start().await;

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool, false),
        &contract::recovery_code::cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (3, 0));

    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM recovery_codes")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(total, 300);
    let unconsumed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM recovery_codes WHERE consumed = FALSE")
            .fetch_one(&pool)
            .await
            .expect("unconsumed count");
    assert_eq!(unconsumed, 0);
    let principals: i64 =
        sqlx::query_scalar("SELECT count(DISTINCT principal_id) FROM recovery_codes")
            .fetch_one(&pool)
            .await
            .expect("principal count");
    assert_eq!(principals, 10);

    pool.close().await;
    running.stop().expect("stops");
}

/// 別の本人・秘密部の不一致の拒否（LIFE-24・THRT-25）を参照実装に流す。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn rejection_cases_pass_on_reference_impl() {
    let (running, pool) = start().await;

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool, false),
        &contract::recovery_code::rejection_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (2, 0));

    // 参照実装に固有の確認: 置いた 600 本は、持ち主の正しい提示だけで消費されている。
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM recovery_codes")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(total, 600);
    let unconsumed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM recovery_codes WHERE consumed = FALSE")
            .fetch_one(&pool)
            .await
            .expect("unconsumed count");
    assert_eq!(unconsumed, 0);

    pool.close().await;
    running.stop().expect("stops");
}

/// 再発行・失効のケース（AUDB-49）を参照実装に流す。参照実装での合格は `AUDB-49` の確定に数えない（ACPT-7）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn reissue_cases_pass_on_reference_impl() {
    let (running, pool) = start().await;

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool, false),
        &contract::recovery_code::reissue_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (4, 0));

    // 参照実装に固有の確認: 同時の再発行のケース（識別部の先頭の印 0xAA）は、10 試行とも未使用が 1 組 8 本だけ残る。
    let unused: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM recovery_codes \
WHERE consumed = FALSE AND revoked = FALSE AND substring(code_id from 1 for 1) = $1",
    )
    .bind(vec![0xAAu8])
    .fetch_one(&pool)
    .await
    .expect("unused count");
    assert_eq!(unused, 80);

    // 書き込みの時の操作中のセッションの条件（SESS-38・AUDB-49）。
    common::acting_change::install_gate(&pool).await;
    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool, false),
        &contract::recovery_code::reissue_condition_cases(),
    )
    .await;
    assert_eq!(
        (report.executed(), report.failed()),
        (5, 0),
        "{:?}",
        report.outcomes()
    );

    pool.close().await;
    running.stop().expect("stops");
}

/// 変異 M4-1（未消費の条件を外した更新）は、遅延の 2 ケースで不合格になる（AUDB-12）。
/// 照合だけでは 1 件に絞れず、未消費を条件にした更新が絞ることの確かめ。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn m4_1_is_caught_by_the_delayed_cases() {
    let (running, pool) = start().await;

    let report = run_cases(
        "adapter-pg-m4-1",
        || Store::new(&pool, true),
        &contract::recovery_code::cases(),
    )
    .await;
    assert_eq!(report.executed(), 3);
    let failed: Vec<usize> = (0..report.executed())
        .filter(|i| report.outcomes()[*i].failure().is_some())
        .collect();
    assert_eq!(failed, vec![1, 2]);

    pool.close().await;
    running.stop().expect("stops");
}
