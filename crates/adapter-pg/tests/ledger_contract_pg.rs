//! 台帳の契約テスト（`crates/db-tests` の `tombstone_ledger`・`ledger_application`）を PostgreSQL 参照実装に流す
//! （TASK-616 7/8・TASK-617 1/8。AUDB-68）。Docker が要るので `#[ignore]`。
//! 台帳の保存先の候補は、同じインスタンスの別のデータベースと、別のインスタンスの 2 つ。
//! 別のインスタンスも同じホストのコンテナで、`ORST-2` の確かめや保存先の分離の証明にならない。
//! 合格は組込み先の合格に数えず、AUDB-68 の確定にならない（ACPT-7）。出力は件数・SQLSTATE と固定の名前だけ（SECR-23）。

use fandhe_auth_adapter_pg::{
    PgLedgerApplicationStore, PgTombstoneLedger, install_ledger_application_schema,
    install_revocation_schema, install_signing_key_schema, install_tombstone_ledger_schema,
};
use fandhe_auth_db_tests::contract::ledger_pair::LedgerPair;
use fandhe_auth_db_tests::suite;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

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

/// ハーネスを 1 つ起動し、その接続の設定を返す。戻り値の 1 つ目を落とすと停止する。
fn start_instance() -> (impl Sized, PgConnectOptions) {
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
    (running, opts)
}

/// 作ってある 2 つのデータベースに表を置き、候補 1 つ分の契約テストを流す。
async fn run_candidate(
    candidate: &'static str,
    ledger: PgConnectOptions,
    business: PgConnectOptions,
) {
    // 同時の追記が複数の接続から出るように、台帳側の接続を増やす。
    let ledger = pool(&ledger, 64).await;
    sql_ok("ledger", install_tombstone_ledger_schema(&ledger).await);
    let business = pool(&business, 4).await;
    sql_ok("revocation", install_revocation_schema(&business).await);
    sql_ok("signing_key", install_signing_key_schema(&business).await);
    sql_ok(
        "ledger_application",
        install_ledger_application_schema(&business).await,
    );

    let report = suite::ledger_candidate_report(candidate, || {
        LedgerPair::new(
            PgTombstoneLedger::new(ledger.clone()),
            PgLedgerApplicationStore::new(business.clone()),
        )
    })
    .await;
    report.assert_clean();
    assert_eq!(report.ledger().executed(), 5);
    assert_eq!(report.application().executed(), 18);
    ledger.close().await;
    business.close().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn ledger_contract_tables_run_against_each_ledger_candidate() {
    let (_running, opts) = start_instance();
    let (_other_running, other) = start_instance();
    let admin = pool(&opts, 2).await;
    exec(&admin, "CREATE DATABASE ledger_contract_ledger").await;
    // 業務の DB は候補ごとに分ける（適用済みの番号は台帳ごとの値）。
    exec(&admin, "CREATE DATABASE ledger_contract_business").await;
    exec(&admin, "CREATE DATABASE ledger_contract_business_2").await;
    let other_admin = pool(&other, 2).await;
    exec(&other_admin, "CREATE DATABASE ledger_contract_ledger").await;

    run_candidate(
        "adapter-pg/same-instance",
        opts.clone().database("ledger_contract_ledger"),
        opts.clone().database("ledger_contract_business"),
    )
    .await;
    run_candidate(
        "adapter-pg/separate-instance",
        other.database("ledger_contract_ledger"),
        opts.database("ledger_contract_business_2"),
    )
    .await;
}
