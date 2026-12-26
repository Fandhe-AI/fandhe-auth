//! 台帳の契約テスト（`crates/db-tests` の `tombstone_ledger`・`ledger_application`）を PostgreSQL 参照実装に流す
//! （TASK-616 7/8。AUDB-68）。Docker が要るので `#[ignore]`。
//! 台帳用と業務用は同じインスタンスの別のデータベースで、保存先の分離の証明にならない。
//! 合格は組込み先の合格に数えず、AUDB-68 の確定にならない（ACPT-7）。出力は件数・SQLSTATE と固定の名前だけ（SECR-23）。

use std::future::Future;
use std::num::NonZeroU32;

use fandhe_auth_adapter_pg::{
    PgLedgerApplicationStore, PgTombstoneLedger, install_ledger_application_schema,
    install_revocation_schema, install_signing_key_schema, install_tombstone_ledger_schema,
};
use fandhe_auth_core::db_contract::{
    LedgerApplicationStore, LedgerReapplyBatch, LedgerReapplyReport, LedgerRecord, LedgerSeq,
    NewLedgerEntry, StoreError, TombstoneLedger,
};
use fandhe_auth_db_tests::suite;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

/// 台帳と業務の DB をまとめて契約テストに渡す包み。
struct Store(PgTombstoneLedger, PgLedgerApplicationStore);

impl TombstoneLedger for Store {
    fn append_ledger_entry(
        &self,
        entry: &NewLedgerEntry,
    ) -> impl Future<Output = Result<LedgerSeq, StoreError>> + Send {
        self.0.append_ledger_entry(entry)
    }

    fn last_ledger_seq(
        &self,
    ) -> impl Future<Output = Result<Option<LedgerSeq>, StoreError>> + Send {
        self.0.last_ledger_seq()
    }

    fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> impl Future<Output = Result<Vec<LedgerRecord>, StoreError>> + Send {
        self.0.read_ledger_records_after(after, limit)
    }
}

impl LedgerApplicationStore for Store {
    fn applied_ledger_seq(
        &self,
    ) -> impl Future<Output = Result<Option<LedgerSeq>, StoreError>> + Send {
        self.1.applied_ledger_seq()
    }

    fn reapply_ledger_records(
        &self,
        batch: &LedgerReapplyBatch,
    ) -> impl Future<Output = Result<LedgerReapplyReport, StoreError>> + Send {
        self.1.reapply_ledger_records(batch)
    }
}

/// 失敗は SQLSTATE だけを出す（DB の誤りの文は値を含みうる）。
fn sql_ok<T>(what: &str, result: Result<T, sqlx::Error>) -> T {
    match result {
        Ok(value) => value,
        Err(e) => {
            let code = e.as_database_error().and_then(|db| db.code());
            panic!("{what}: sqlstate={code:?}")
        }
    }
}

async fn pool(opts: &PgConnectOptions, max: u32) -> PgPool {
    sql_ok(
        "connect",
        PgPoolOptions::new()
            .max_connections(max)
            .connect_with(opts.clone())
            .await,
    )
}

async fn exec(pool: &PgPool, sql: &'static str) {
    sql_ok("statement", sqlx::query(sql).execute(pool).await);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn ledger_contract_tables_run_against_the_reference_implementation() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let _running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");
    let opts = PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(&ep.dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require);
    let admin = pool(&opts, 2).await;
    exec(&admin, "CREATE DATABASE ledger_contract_ledger").await;
    exec(&admin, "CREATE DATABASE ledger_contract_business").await;

    // 同時の追記が複数の接続から出るように、台帳側の接続を増やす。
    let ledger = pool(&opts.clone().database("ledger_contract_ledger"), 64).await;
    sql_ok("ledger", install_tombstone_ledger_schema(&ledger).await);
    let business = pool(&opts.clone().database("ledger_contract_business"), 4).await;
    sql_ok("revocation", install_revocation_schema(&business).await);
    sql_ok("signing_key", install_signing_key_schema(&business).await);
    sql_ok(
        "ledger_application",
        install_ledger_application_schema(&business).await,
    );

    let store = || {
        Store(
            PgTombstoneLedger::new(ledger.clone()),
            PgLedgerApplicationStore::new(business.clone()),
        )
    };
    let report = suite::tombstone_ledger_report("adapter-pg", store).await;
    report.assert_clean();
    assert_eq!(report.executed(), 4);
    let report = suite::ledger_application_report("adapter-pg", store).await;
    report.assert_clean();
    assert_eq!(report.executed(), 3);
}
