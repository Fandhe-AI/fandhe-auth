//! 発行の記録の書き込みが失敗したとき、その発行が取り消されることの確かめ（TASK-480 2/6。AAUD-9・AUDB-52・HOST-11）。
//! Docker が要るので `#[ignore]`。失敗の注入はこの試験ファイルの中の DDL（trigger）だけで行う（DPOL-30〜32）。
//! 交換は refresh の行とアクセストークンの行と記録、回転は新しい refresh の行と記録を 1 トランザクションで書く。
//! 回転にはアクセストークンの行が無い（契約の外）ので、回転の試験はその行の取り消しの証拠にならない。
//! 参照実装での合格で、組込み先の合格・`AAUD-9` の確定に数えない（ACPT-7）。回数は試験の条件で要件の値ではない。

mod common;

use common::issuance_same_tx::{
    auth_code_records_without_issue, auth_code_same_tx_triples, auth_code_unrecorded_issues,
    refresh_rows_and_issuance_records, refresh_tip_count, refresh_tip_same_tx_records,
};
use common::{rand_secret, sha256};
use fandhe_auth_adapter_pg::{
    PgAuthCodeStore, PgSessionStore, PgTokenStore, install_auth_code_schema,
    install_session_schema, install_token_schema,
};
use fandhe_auth_core::db_contract::{
    AccessTokenJti, AuthCodeGrantId, AuthCodeStore, AuthCodeValue, ChangeKind, IssuedTokenSet,
    NewAuthCode, NewRefresh, PresentedRefresh, Recorded, RefreshJti, RefreshRotation,
    RefreshRotationOutcome, SessionId, StoreError, TokenStore,
};
use fandhe_auth_db_tests::contract::auth_code::{binding_for, recorded_issued, test_grant};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

/// 試験の系列の発行先。
fn client() -> fandhe_auth_core::db_contract::AuthCodeClientId {
    fandhe_auth_core::db_contract::AuthCodeClientId::new(b"pg-test-client".to_vec())
        .expect("client id")
}

/// 注入点ごとの試行回数。
const TRIALS: u32 = 50;
const NOW_MS: i64 = 1_700_000_000_000;
const EXPIRES_MS: i64 = NOW_MS + 86_400_000;

const FAULT_TABLE: &str =
    "CREATE TABLE IF NOT EXISTS token_record_fault_points (point text PRIMARY KEY)";
const FAULT_FUNCTION: &str = "CREATE OR REPLACE FUNCTION token_record_fault() RETURNS trigger \
    LANGUAGE plpgsql AS $f$ BEGIN \
    IF EXISTS (SELECT 1 FROM token_record_fault_points WHERE point = TG_ARGV[0]) THEN \
        RAISE EXCEPTION 'injected' USING ERRCODE = 'P0001'; \
    END IF; RETURN NEW; END $f$";
/// 発行の記録の INSERT の前と後。発行の記録だけに当てる。
const FAULT_TRIGGERS: [&str; 4] = [
    "CREATE TRIGGER code_record_before BEFORE INSERT ON auth_code_change_records FOR EACH ROW WHEN (NEW.kind = 'issuance') EXECUTE FUNCTION token_record_fault('code_record_before')",
    "CREATE TRIGGER code_record_after AFTER INSERT ON auth_code_change_records FOR EACH ROW WHEN (NEW.kind = 'issuance') EXECUTE FUNCTION token_record_fault('code_record_after')",
    "CREATE TRIGGER refresh_record_before BEFORE INSERT ON refresh_change_records FOR EACH ROW WHEN (NEW.kind = 'issuance') EXECUTE FUNCTION token_record_fault('refresh_record_before')",
    "CREATE TRIGGER refresh_record_after AFTER INSERT ON refresh_change_records FOR EACH ROW WHEN (NEW.kind = 'issuance') EXECUTE FUNCTION token_record_fault('refresh_record_after')",
];
const CODE_POINTS: [&str; 2] = ["code_record_before", "code_record_after"];
const REFRESH_POINTS: [&str; 2] = ["refresh_record_before", "refresh_record_after"];

fn id_bytes(len: usize, tag: u8, n: u32) -> Vec<u8> {
    let mut v = vec![tag; len];
    v[len - 4..].copy_from_slice(&n.to_be_bytes());
    v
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
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect_with(opts)
        .await
        .expect("connect");
    install_session_schema(&pool).await.expect("session schema");
    install_auth_code_schema(&pool).await.expect("code schema");
    install_token_schema(&pool).await.expect("token schema");
    sqlx::query(FAULT_TABLE)
        .execute(&pool)
        .await
        .expect("fault table");
    sqlx::query(FAULT_FUNCTION)
        .execute(&pool)
        .await
        .expect("fault fn");
    for ddl in FAULT_TRIGGERS {
        sqlx::query(ddl)
            .execute(&pool)
            .await
            .expect("fault trigger");
    }
    (running, pool)
}

/// 認可コードを 1 つ発行して、交換の入力を返す。
async fn issue_code(
    pool: &PgPool,
    n: u32,
) -> (AuthCodeValue, fandhe_auth_core::db_contract::AuthCodeGrant) {
    let session = SessionId::new(rand_secret()).expect("session");
    let value = AuthCodeValue::new(SecretString::new(rand_secret())).expect("code");
    let grant = test_grant(
        AuthCodeGrantId::new(id_bytes(32, 0xC1, n)).expect("grant id"),
        0xC1,
    )
    .expect("grant");
    PgSessionStore::new(pool.clone())
        .seed_standard_session(&session, NOW_MS - 1_000, NOW_MS - 1_000, NOW_MS + 3_600_000)
        .await
        .expect("seed session");
    let new = NewAuthCode::new(
        AuthCodeValue::new(SecretString::new(value.secret().expose().to_owned())).expect("code"),
        grant.clone(),
        session,
        NOW_MS + 60_000,
    );
    PgAuthCodeStore::new(pool.clone())
        .issue_auth_code(&new)
        .await
        .expect("issue code");
    (value, grant)
}

async fn set_fault(pool: &PgPool, point: &str, on: bool) {
    let sql = if on {
        "INSERT INTO token_record_fault_points (point) VALUES ($1) ON CONFLICT DO NOTHING"
    } else {
        "DELETE FROM token_record_fault_points WHERE point = $1"
    };
    sqlx::query(sql)
        .bind(point)
        .execute(pool)
        .await
        .expect("set fault");
}

async fn count(pool: &PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(pool)
        .await
        .expect("count")
}

async fn refresh_row_state(pool: &PgPool, value: &str) -> (i64, i64) {
    sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE consumed_at_ms IS NULL) FROM refresh_tokens WHERE refresh_sha256 = $1",
    )
    .bind(sha256(value))
    .fetch_one(pool)
    .await
    .expect("refresh row state")
}

/// 回転の記録の書き込みが前でも後でも失敗したら、回転は誤りを返し、新しい行・記録・消費の何も残らない。
/// AAUD-9 の操作（記録の失敗注入）と期待 2（失敗した発行の取り消し）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn rotation_record_write_failure_cancels_issuance() {
    let (running, pool) = start().await;
    let store = PgTokenStore::new(pool.clone());
    let mut current = rand_secret();
    let first = NewRefresh::new(
        RefreshJti::new(id_bytes(16, 0xC4, 0)).expect("jti"),
        SecretString::new(current.clone()),
        EXPIRES_MS,
    )
    .expect("first");
    store.seed_refresh(&first, &client()).await.expect("seed");
    let (mut failures, mut successes, mut n) = (0u32, 0u32, 0u32);
    for point in REFRESH_POINTS {
        for trial in 0..TRIALS {
            n += 1;
            let next_value = rand_secret();
            let mk = |cur: &str, next: &str| {
                let next = NewRefresh::new(
                    RefreshJti::new(id_bytes(16, 0xC4, n)).expect("jti"),
                    SecretString::new(next.to_owned()),
                    EXPIRES_MS,
                )
                .expect("next");
                let presented =
                    PresentedRefresh::new(SecretString::new(cur.to_owned())).expect("p");
                let rotation =
                    RefreshRotation::new(presented, client(), next, NOW_MS).expect("rotation");
                Recorded::new(rotation, ChangeKind::Issuance).with_kind(ChangeKind::Revocation)
            };
            let before = refresh_rows_and_issuance_records(&pool).await;

            set_fault(&pool, point, true).await;
            let out = store.rotate_refresh(mk(&current, &next_value)).await;
            set_fault(&pool, point, false).await;
            assert_eq!(out, Err(StoreError::Unknown), "{point} trial {trial}");
            failures += 1;

            // 失敗した発行は何も残さない。
            assert_eq!(
                refresh_rows_and_issuance_records(&pool).await,
                before,
                "{point} trial {trial}: rows or records changed"
            );
            assert_eq!(
                refresh_row_state(&pool, &next_value).await.0,
                0,
                "{point} trial {trial}"
            );
            assert_eq!(
                refresh_row_state(&pool, &current).await,
                (1, 1),
                "{point} trial {trial}"
            );
            assert_eq!(refresh_tip_count(&pool).await, 1, "{point} trial {trial}");

            // 失敗を外した再試行は成功し、行と記録が同じトランザクションになる。
            let out = store.rotate_refresh(mk(&current, &next_value)).await;
            assert_eq!(
                out,
                Ok(RefreshRotationOutcome::Rotated),
                "{point} trial {trial}"
            );
            successes += 1;
            assert_eq!(refresh_tip_count(&pool).await, 1, "{point} trial {trial}");
            assert_eq!(
                refresh_tip_same_tx_records(&pool).await,
                1,
                "{point} trial {trial}"
            );
            current = next_value;
        }
    }
    assert_eq!(failures, 2 * TRIALS);
    // 準備の行（記録なし）を除いて、行と記録が成功の回数と同数。
    let (rows, recs) = refresh_rows_and_issuance_records(&pool).await;
    assert_eq!(
        (rows - 1, recs),
        (i64::from(successes), i64::from(successes))
    );

    pool.close().await;
    running.stop().expect("stops");
}

/// 交換の記録の書き込みが前でも後でも失敗したら、交換は誤りを返し、消費・発行物・記録の何も残らない。
/// 表全体で、記録の無い発行物・発行物の無い記録が 0 件のままになる。
/// AAUD-9 の操作（記録の失敗注入）と期待 2（失敗した発行の取り消し）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn exchange_record_write_failure_cancels_issuance() {
    let (running, pool) = start().await;
    let store = PgAuthCodeStore::new(pool.clone());
    let (mut failures, mut successes, mut n) = (0u32, 0u32, 0u32);
    for point in CODE_POINTS {
        for trial in 0..TRIALS {
            n += 1;
            let (value, grant) = issue_code(&pool, n).await;
            let set = |tag: u8| {
                IssuedTokenSet::new(
                    NewRefresh::new(
                        RefreshJti::new([&[0xAAu8][..], &id_bytes(24, tag, n)].concat())
                            .expect("refresh jti"),
                        SecretString::new(rand_secret()),
                        EXPIRES_MS,
                    )
                    .expect("refresh"),
                    AccessTokenJti::new(id_bytes(24, tag, n)).expect("jti"),
                    EXPIRES_MS,
                )
            };
            let code_hash = sha256(value.secret().expose());
            let before_issued = count(&pool, "SELECT count(*) FROM auth_code_issued_tokens").await;
            let before_records =
                count(&pool, "SELECT count(*) FROM auth_code_change_records").await;

            set_fault(&pool, point, true).await;
            let out = store
                .exchange_auth_code(
                    &value,
                    &binding_for(&grant),
                    NOW_MS,
                    recorded_issued(&set(0xC2)),
                )
                .await;
            set_fault(&pool, point, false).await;
            assert_eq!(out, Err(StoreError::Unknown), "{point} trial {trial}");
            failures += 1;

            assert_eq!(
                count(&pool, "SELECT count(*) FROM auth_code_issued_tokens").await,
                before_issued,
                "{point} trial {trial}: issued rows changed"
            );
            assert_eq!(
                count(&pool, "SELECT count(*) FROM auth_code_change_records").await,
                before_records,
                "{point} trial {trial}: records changed"
            );
            let consumed: bool =
                sqlx::query_scalar("SELECT consumed FROM auth_codes WHERE code_sha256 = $1")
                    .bind(code_hash)
                    .fetch_one(&pool)
                    .await
                    .expect("consumed");
            assert!(!consumed, "{point} trial {trial}: code consumed");

            let out = store
                .exchange_auth_code(
                    &value,
                    &binding_for(&grant),
                    NOW_MS,
                    recorded_issued(&set(0xC3)),
                )
                .await;
            assert_eq!(out, Ok(grant), "{point} trial {trial}");
            successes += 1;
        }
    }
    assert_eq!(failures, 2 * TRIALS);
    let issued = count(&pool, "SELECT count(*) FROM auth_code_issued_tokens").await;
    let records = count(
        &pool,
        "SELECT count(*) FROM auth_code_change_records WHERE kind = 'issuance'",
    )
    .await;
    assert_eq!(
        (issued, records),
        (i64::from(successes), i64::from(successes))
    );
    assert_eq!(auth_code_unrecorded_issues(&pool).await, 0);
    assert_eq!(auth_code_records_without_issue(&pool).await, 0);
    assert_eq!(auth_code_same_tx_triples(&pool).await, i64::from(successes));

    // 陰性対照: 記録を伴わない別のトランザクションで発行物だけを足すと、数えに出る。
    let (bare, _) = issue_code(&pool, n + 1).await;
    sqlx::query(concat!(
        "WITH l AS (INSERT INTO refresh_lineages (client_id) VALUES (convert_to('pg-test-client', 'UTF8')) RETURNING lineage_id) ",
        "INSERT INTO auth_code_issued_tokens (code_sha256, refresh_sha256, access_jti, ",
        "refresh_expires_at_ms, access_expires_at_ms, lineage_id) ",
        "SELECT $1, $2, $3, $4, $4, l.lineage_id FROM l",
    ))
    .bind(sha256(bare.secret().expose()))
    .bind(sha256(&rand_secret()))
    .bind(id_bytes(24, 0xC5, 0))
    .bind(EXPIRES_MS)
    .execute(&pool)
    .await
    .expect("bare insert");
    assert_eq!(auth_code_unrecorded_issues(&pool).await, 1);

    pool.close().await;
    running.stop().expect("stops");
}
