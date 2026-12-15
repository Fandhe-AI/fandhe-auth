//! 発行と記録を同じ原子的な操作で書くことの確かめ（TASK-615 4/6。AUDB-67 (a)(b)）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格・`AUDB-67` の確定に数えない（ACPT-7）。
//! 回数は試験の条件で要件の値ではない（THRT-29）。失敗の注入は、この試験ファイルの中の DDL だけで行う（DPOL-30〜32）。
//! 同時の発行・停止との競合は 5/6 の範囲で、ここでは逐次だけを流す。

use fandhe_auth_adapter_pg::{PgIssuanceStore, install_issuance_schema};
use fandhe_auth_core::db_contract::{
    IssuanceOutcome, IssuanceRequestId, IssuanceStore, IssuedClientId, NewIssuance,
    PrincipalClientIssuance, PrincipalId, StoreError,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

const TRIALS: u8 = 100;
const HUNDRED: u8 = 100;

/// 注入点。表の順序は番号（要求 ID・本人の印）になる。
const POINTS: [&str; 4] = [
    "before_issue",
    "after_issue",
    "before_record",
    "after_record",
];

const FAULT_TABLE: &str =
    "CREATE TABLE IF NOT EXISTS issuance_fault_points (point text PRIMARY KEY)";
const FAULT_FUNCTION: &str = "CREATE OR REPLACE FUNCTION issuance_fault() RETURNS trigger \
    LANGUAGE plpgsql AS $f$ BEGIN \
    IF EXISTS (SELECT 1 FROM issuance_fault_points WHERE point = TG_ARGV[0]) THEN \
        RAISE EXCEPTION 'injected' USING ERRCODE = 'P0001'; \
    END IF; RETURN NEW; END $f$";
// CTE の中の 2 つの書き込みの順序は保証されない。4 点すべてに注入し、どの順序でも「行の作成の後・記録の前」の時点を含める。
const FAULT_TRIGGERS: [&str; 4] = [
    "CREATE TRIGGER before_issue BEFORE INSERT ON issuances FOR EACH ROW EXECUTE FUNCTION issuance_fault('before_issue')",
    "CREATE TRIGGER after_issue AFTER INSERT ON issuances FOR EACH ROW EXECUTE FUNCTION issuance_fault('after_issue')",
    "CREATE TRIGGER before_record BEFORE INSERT ON principal_client_issuances FOR EACH ROW EXECUTE FUNCTION issuance_fault('before_record')",
    "CREATE TRIGGER after_record AFTER INSERT ON principal_client_issuances FOR EACH ROW EXECUTE FUNCTION issuance_fault('after_record')",
];

/// 要求 ID・本人・クライアントを、印（kind）・注入点の番号・試行の番号で一意に作る。
#[derive(Clone)]
struct Ids {
    request: Vec<u8>,
    principal: Vec<u8>,
    client: Vec<u8>,
}

fn ids(kind: u8, point: u8, trial: u8) -> Ids {
    let mut request = vec![0xD0; 32];
    request[29] = kind;
    request[30] = point;
    request[31] = trial;
    let mut principal = vec![0xD1; 16];
    principal[13] = kind;
    principal[14] = point;
    principal[15] = trial;
    let mut client = vec![0xD2; 16];
    client[13] = kind;
    client[14] = point;
    client[15] = trial;
    Ids {
        request,
        principal,
        client,
    }
}

fn new_issuance(i: &Ids, request_tail: u8, at_ms: i64) -> NewIssuance {
    let mut request = i.request.clone();
    request[28] = request_tail;
    NewIssuance::new(
        IssuanceRequestId::new(request).expect("request id"),
        PrincipalClientIssuance::new(
            PrincipalId::new(i.principal.clone()).expect("principal"),
            IssuedClientId::new(i.client.clone()).expect("client"),
            at_ms,
        ),
    )
}

fn request_of(i: &Ids, tail: u8) -> Vec<u8> {
    let mut r = i.request.clone();
    r[28] = tail;
    r
}

async fn issuance_rows(pool: &sqlx::PgPool, request: &[u8]) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM issuances WHERE request_id = $1")
        .bind(request.to_vec())
        .fetch_one(pool)
        .await
        .expect("issuance rows")
}

async fn pair_rows(pool: &sqlx::PgPool, i: &Ids) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM principal_client_issuances WHERE principal_id = $1 AND client_id = $2",
    )
    .bind(i.principal.clone())
    .bind(i.client.clone())
    .fetch_one(pool)
    .await
    .expect("pair rows")
}

async fn first_issued_at(pool: &sqlx::PgPool, i: &Ids) -> i64 {
    sqlx::query_scalar(
        "SELECT first_issued_at_ms FROM principal_client_issuances WHERE principal_id = $1 AND client_id = $2",
    )
    .bind(i.principal.clone())
    .bind(i.client.clone())
    .fetch_one(pool)
    .await
    .expect("first issued at")
}

/// 「発行したのに記録が無い」件数: 発行の行があり、その組の記録が無いもの。
async fn issued_without_record(pool: &sqlx::PgPool, entries: &[(Vec<u8>, Ids)]) -> usize {
    let mut n = 0;
    for (request, i) in entries {
        if issuance_rows(pool, request).await > 0 && pair_rows(pool, i).await == 0 {
            n += 1;
        }
    }
    n
}

async fn set_fault(pool: &sqlx::PgPool, point: &str, on: bool) {
    let sql = if on {
        "INSERT INTO issuance_fault_points (point) VALUES ($1) ON CONFLICT DO NOTHING"
    } else {
        "DELETE FROM issuance_fault_points WHERE point = $1"
    };
    sqlx::query(sql)
        .bind(point)
        .execute(pool)
        .await
        .expect("fault switch");
}

async fn start() -> (fandhe_auth_it_harness::RunningHarness, sqlx::PgPool) {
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
    install_issuance_schema(&pool).await.expect("schema");
    (running, pool)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn hundred_issues_of_one_pair_keep_one_record_row() {
    let (running, pool) = start().await;
    let store = PgIssuanceStore::new(pool.clone());
    let pair = ids(0x01, 0, 0);
    for n in 0..HUNDRED {
        let got = store
            .issue_with_request_id(&new_issuance(&pair, n, 1_000 + i64::from(n)))
            .await;
        assert_eq!(got, Ok(IssuanceOutcome::Issued), "issue {n} was not Issued");
    }
    assert_eq!(pair_rows(&pool, &pair).await, 1);
    let total_records: i64 = sqlx::query_scalar("SELECT count(*) FROM principal_client_issuances")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(total_records, 1);
    let total_issues: i64 = sqlx::query_scalar("SELECT count(*) FROM issuances")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(total_issues, i64::from(HUNDRED));
    // 先に書いた行を残す。
    assert_eq!(first_issued_at(&pool, &pair).await, 1_000);
    let principal = PrincipalId::new(pair.principal.clone()).expect("principal");
    let clients = store
        .issued_clients_of_principal(&principal)
        .await
        .expect("read");
    assert_eq!(clients.len(), 1);
    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn injected_failure_never_leaves_issue_without_record() {
    let (running, pool) = start().await;
    for ddl in [FAULT_TABLE, FAULT_FUNCTION] {
        sqlx::query(ddl).execute(&pool).await.expect("fault ddl");
    }
    for ddl in FAULT_TRIGGERS {
        sqlx::query(ddl)
            .execute(&pool)
            .await
            .expect("fault trigger");
    }
    let store = PgIssuanceStore::new(pool.clone());
    let mut entries: Vec<(Vec<u8>, Ids)> = Vec::new();
    let mut injected = 0usize;

    // 新しい組: 注入点ごとに失敗し、行も記録も残らない。外して再試行すると 1 行と 1 記録になる。
    for (p, point) in POINTS.iter().enumerate() {
        for t in 0..TRIALS {
            let i = ids(0x02, p as u8, t);
            let new = new_issuance(&i, 0, 1_000);
            set_fault(&pool, point, true).await;
            let got = store.issue_with_request_id(&new).await;
            set_fault(&pool, point, false).await;
            assert_eq!(
                got,
                Err(StoreError::Unknown),
                "point {point} trial {t}: not injected"
            );
            injected += 1;
            let request = request_of(&i, 0);
            entries.push((request.clone(), i.clone()));
            assert_eq!(
                issuance_rows(&pool, &request).await,
                0,
                "point {point} trial {t}: row left"
            );
            assert_eq!(
                pair_rows(&pool, &i).await,
                0,
                "point {point} trial {t}: record left"
            );
            assert_eq!(store.issuance_exists(new.request_id()).await, Ok(false));
            assert_eq!(
                store.issue_with_request_id(&new).await,
                Ok(IssuanceOutcome::Issued)
            );
            assert_eq!(issuance_rows(&pool, &request).await, 1);
            assert_eq!(pair_rows(&pool, &i).await, 1);
        }
    }

    // 既存の組: 記録は書かない経路（after_record は発火しないので対象外）。失敗しても記録は不変。
    for (p, point) in POINTS.iter().take(3).enumerate() {
        for t in 0..TRIALS {
            let i = ids(0x03, p as u8, t);
            assert_eq!(
                store
                    .issue_with_request_id(&new_issuance(&i, 0, 1_000))
                    .await,
                Ok(IssuanceOutcome::Issued)
            );
            let second = new_issuance(&i, 1, 2_000);
            set_fault(&pool, point, true).await;
            let got = store.issue_with_request_id(&second).await;
            set_fault(&pool, point, false).await;
            assert_eq!(
                got,
                Err(StoreError::Unknown),
                "existing pair {point} trial {t}: not injected"
            );
            injected += 1;
            assert_eq!(issuance_rows(&pool, &request_of(&i, 1)).await, 0);
            assert_eq!(pair_rows(&pool, &i).await, 1);
            assert_eq!(first_issued_at(&pool, &i).await, 1_000);
            entries.push((request_of(&i, 1), i.clone()));
        }
    }
    assert_eq!(injected, 4 * usize::from(TRIALS) + 3 * usize::from(TRIALS));
    assert_eq!(issued_without_record(&pool, &entries).await, 0);

    // 対照: 2 文に分けた書き手は、同じ数え方で欠けを数える（数え方の確かめ。参照実装ではない）。
    let control = ids(0x04, 0, 0);
    let request = request_of(&control, 0);
    sqlx::query("INSERT INTO issuances (request_id) VALUES ($1)")
        .bind(request.clone())
        .execute(&pool)
        .await
        .expect("split write: issuance");
    set_fault(&pool, "before_record", true).await;
    let record = sqlx::query(
        "INSERT INTO principal_client_issuances (principal_id, client_id, first_issued_at_ms) VALUES ($1, $2, 1000)",
    )
    .bind(control.principal.clone())
    .bind(control.client.clone())
    .execute(&pool)
    .await;
    set_fault(&pool, "before_record", false).await;
    assert!(record.is_err(), "control record write was not injected");
    assert_eq!(issued_without_record(&pool, &[(request, control)]).await, 1);

    pool.close().await;
    running.stop().expect("stops");
}
