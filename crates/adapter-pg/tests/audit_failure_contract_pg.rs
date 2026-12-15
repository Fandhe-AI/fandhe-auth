//! 失敗の監査の契約ケースを PostgreSQL 参照実装に流す（TASK-601 3/4。AUDB-26）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格・AUDB-26 の確定に数えない（ACPT-7）。

use std::future::Future;

use fandhe_auth_adapter_pg::{PgAuditStore, install_audit_schema};
use fandhe_auth_core::db_contract::{AuditKind, AuditStore, NewAuditEntry, Rejection, StoreError};
use fandhe_auth_db_tests::contract::{
    self,
    audit::{
        AuditBusinessReadBack, AuditBusinessUnit, AuditReadBack, AuditedBusiness, BusinessUnitEnd,
        BusinessUnitOutcome, ReadBackAuditEntry,
    },
};
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{PgPool, Row};

/// 試験専用の業務の表（migration ではない）。
const CREATE_BUSINESS: &str =
    "CREATE TABLE IF NOT EXISTS adb_failure_business (key bigint PRIMARY KEY)";
/// 期限の判定を 1 文に入れる。0 行なら期限切れ。時刻は引数だけで、DB の時計を読まない（AUDB-16）。
const INSERT_BUSINESS: &str = "INSERT INTO adb_failure_business (key) SELECT $1 WHERE $2 < $3";
const INSERT_SUCCESS: &str = "INSERT INTO audit_entries (kind, at_ms) VALUES ($1, $2)";

/// 追記は `PgAuditStore`（プールの別の接続で独立した単位）、読み返しと業務の単位は参照実装の固有の SQL。
struct Store(PgAuditStore, PgPool);

impl AuditStore for Store {
    fn append_audit_entry(
        &self,
        entry: &NewAuditEntry,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.0.append_audit_entry(entry)
    }
}

impl AuditReadBack for Store {
    fn read_back_audit_entries(
        &self,
        kind: AuditKind,
    ) -> impl Future<Output = Result<Vec<ReadBackAuditEntry>, StoreError>> + Send {
        let pool = self.1.clone();
        async move {
            let rows = sqlx::query("SELECT kind, at_ms FROM audit_entries WHERE kind = $1")
                .bind(kind.as_str())
                .fetch_all(&pool)
                .await
                .map_err(|_| StoreError::Unknown)?;
            rows.iter()
                .map(|r| {
                    let k: String = r.try_get("kind").map_err(|_| StoreError::Unknown)?;
                    let at: i64 = r.try_get("at_ms").map_err(|_| StoreError::Unknown)?;
                    Ok(ReadBackAuditEntry::new(k, at))
                })
                .collect()
        }
    }
}

/// 直列化の失敗・デッドロックだけを `Retryable`、ほかは `Unknown`。DB のコード・文は外へ出さない。
fn classify(e: &sqlx::Error) -> StoreError {
    match e {
        sqlx::Error::Database(d) if matches!(d.code().as_deref(), Some("40001" | "40P01")) => {
            StoreError::Retryable
        }
        _ => StoreError::Unknown,
    }
}

impl AuditBusinessUnit for Store {
    fn run_audited_business(
        &self,
        unit: &AuditedBusiness,
        now_ms: i64,
        end: BusinessUnitEnd,
    ) -> impl Future<Output = Result<BusinessUnitOutcome, StoreError>> + Send {
        let pool = self.1.clone();
        let (key, expires) = (unit.key(), unit.expires_at_ms());
        let (kind, at) = (unit.success().kind(), unit.success().at_ms());
        async move {
            let mut tx = pool.begin().await.map_err(|e| classify(&e))?;
            let n = sqlx::query(INSERT_BUSINESS)
                .bind(key)
                .bind(now_ms)
                .bind(expires)
                .execute(&mut *tx)
                .await
                .map_err(|e| classify(&e))?
                .rows_affected();
            if n == 0 {
                tx.rollback().await.map_err(|e| classify(&e))?;
                return Err(StoreError::Rejected(Rejection::Expired));
            }
            // 成功の監査は業務と同じ単位に書く。
            sqlx::query(INSERT_SUCCESS)
                .bind(kind.as_str())
                .bind(at)
                .execute(&mut *tx)
                .await
                .map_err(|e| classify(&e))?;
            match end {
                BusinessUnitEnd::Commit => {
                    tx.commit().await.map_err(|e| classify(&e))?;
                    Ok(BusinessUnitOutcome::Committed)
                }
                BusinessUnitEnd::RollbackAfterWrites => {
                    tx.rollback().await.map_err(|e| classify(&e))?;
                    Ok(BusinessUnitOutcome::RolledBack)
                }
            }
        }
    }
}

impl AuditBusinessReadBack for Store {
    fn count_business_writes(
        &self,
        key: i64,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send {
        let pool = self.1.clone();
        async move {
            let n: i64 =
                sqlx::query_scalar("SELECT count(*) FROM adb_failure_business WHERE key = $1")
                    .bind(key)
                    .fetch_one(&pool)
                    .await
                    .map_err(|_| StoreError::Unknown)?;
            usize::try_from(n).map_err(|_| StoreError::Unknown)
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audit_failure_cases_pass_on_the_reference_implementation() {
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
        .max_connections(2)
        .connect_with(opts)
        .await
        .expect("connect");
    install_audit_schema(&pool).await.expect("schema");
    sqlx::query(CREATE_BUSINESS)
        .execute(&pool)
        .await
        .expect("business table");
    // 前の試験の行を持ち込まない。
    sqlx::query("TRUNCATE audit_entries, adb_failure_business")
        .execute(&pool)
        .await
        .expect("truncate");

    let report = run_cases(
        "adapter-pg",
        || Store(PgAuditStore::new(pool.clone()), pool.clone()),
        &contract::audit::failure_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (3, 0), "{report:?}");

    pool.close().await;
    running.stop().expect("stops");
}
