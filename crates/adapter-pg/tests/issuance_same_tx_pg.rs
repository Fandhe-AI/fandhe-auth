//! 発行物の行と発行の記録が同じトランザクションで書かれることの確かめ（TASK-480 1/6。AAUD-9・AUDB-52・HOST-11）。
//! Docker が要るので `#[ignore]`。行を書いたトランザクションの `xmin` で対応づける。
//! 認可コードの交換は refresh の行とアクセストークンの行（1 行の別の列）と記録を 1 トランザクションで書く。
//! refresh の回転にはアクセストークンの行が無い（契約の外）ので、回転の試験はその証拠にならない。
//! 参照実装での合格で、組込み先の合格・`AAUD-9` の確定に数えない（ACPT-7）。回数は試験の条件で要件の値ではない。

mod common;

use common::issuance_same_tx::{
    auth_code_records_without_issue, auth_code_same_tx_triples, auth_code_unrecorded_issues,
    refresh_rows_and_issuance_records, refresh_tip_count, refresh_tip_same_tx_records,
};
use common::rand_secret;
use fandhe_auth_adapter_pg::{
    PgAuthCodeStore, PgSessionStore, PgTokenStore, install_auth_code_schema,
    install_session_schema, install_token_schema,
};
use fandhe_auth_core::db_contract::{
    AccessTokenJti, AuthCodeGrantId, AuthCodeStore, AuthCodeValue, ChangeKind, IssuedTokenSet,
    NewAuthCode, NewRefresh, PresentedRefresh, Recorded, RefreshJti, RefreshRotation,
    RefreshRotationOutcome, SessionId, TokenStore,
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

const TRIALS: u32 = 100;
const NOW_MS: i64 = 1_700_000_000_000;
const EXPIRES_MS: i64 = NOW_MS + 86_400_000;

fn sha256(s: &str) -> Vec<u8> {
    common::sha256(s)
}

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
    (running, pool)
}

/// 認可コードを 1 つ発行して、交換の入力を返す。
async fn issue_code(
    pool: &PgPool,
    n: u32,
) -> (
    AuthCodeValue,
    fandhe_auth_core::db_contract::AuthCodeGrant,
    SessionId,
) {
    let session = SessionId::new(rand_secret()).expect("session");
    let value = AuthCodeValue::new(SecretString::new(rand_secret())).expect("code");
    let grant = test_grant(
        AuthCodeGrantId::new(id_bytes(32, 0xE1, n)).expect("grant id"),
        0xE1,
    )
    .expect("grant");
    PgSessionStore::new(pool.clone())
        .seed_standard_session(&session, NOW_MS - 1_000, NOW_MS - 1_000, NOW_MS + 3_600_000)
        .await
        .expect("seed session");
    let new = NewAuthCode::new(
        AuthCodeValue::new(SecretString::new(value.secret().expose().to_owned())).expect("code"),
        grant.clone(),
        session.clone(),
        NOW_MS + 60_000,
    );
    PgAuthCodeStore::new(pool.clone())
        .issue_auth_code(&new)
        .await
        .expect("issue code");
    (value, grant, session)
}

/// 交換 100 回で、消費・発行物・記録が同じトランザクションになる。記録を伴わない発行物は数えに出る（陰性対照）。
/// AAUD-9 の前提（同じトランザクション）と期待 1（行だけの発行 0 件）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn exchange_writes_tokens_and_record_in_one_transaction() {
    let (running, pool) = start().await;
    let store = PgAuthCodeStore::new(pool.clone());
    for n in 0..TRIALS {
        let (value, grant, _) = issue_code(&pool, n).await;
        let set = IssuedTokenSet::new(
            NewRefresh::new(
                RefreshJti::new([&[0xAAu8][..], &id_bytes(24, 0xE2, n)].concat())
                    .expect("refresh jti"),
                SecretString::new(rand_secret()),
                EXPIRES_MS,
            )
            .expect("refresh"),
            AccessTokenJti::new(id_bytes(24, 0xE2, n)).expect("jti"),
            EXPIRES_MS,
        );
        let r = store
            .exchange_auth_code(&value, &binding_for(&grant), NOW_MS, recorded_issued(&set))
            .await;
        assert_eq!(r, Ok(grant), "trial {n}");
    }
    let issued: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_code_issued_tokens")
        .fetch_one(&pool)
        .await
        .expect("issued");
    let records: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_code_change_records WHERE kind = 'issuance'")
            .fetch_one(&pool)
            .await
            .expect("records");
    assert_eq!((issued, records), (i64::from(TRIALS), i64::from(TRIALS)));
    assert_eq!(auth_code_unrecorded_issues(&pool).await, 0);
    assert_eq!(auth_code_records_without_issue(&pool).await, 0);
    assert_eq!(auth_code_same_tx_triples(&pool).await, i64::from(TRIALS));

    // 陰性対照: 記録を伴わない別のトランザクションで発行物だけを足すと、数えに出る。
    let (value, _, _) = issue_code(&pool, TRIALS).await;
    sqlx::query(concat!(
        "WITH l AS (INSERT INTO refresh_lineages (client_id) VALUES (convert_to('pg-test-client', 'UTF8')) RETURNING lineage_id) ",
        "INSERT INTO auth_code_issued_tokens (code_sha256, refresh_sha256, access_jti, ",
        "refresh_expires_at_ms, access_expires_at_ms, lineage_id) ",
        "SELECT $1, $2, $3, $4, $4, l.lineage_id FROM l",
    ))
    .bind(sha256(value.secret().expose()))
    .bind(sha256(&rand_secret()))
    .bind(id_bytes(24, 0xE3, 0))
    .bind(EXPIRES_MS)
    .execute(&pool)
    .await
    .expect("bare insert");
    assert_eq!(auth_code_unrecorded_issues(&pool).await, 1);
    assert_eq!(auth_code_same_tx_triples(&pool).await, i64::from(TRIALS));

    pool.close().await;
    running.stop().expect("stops");
}

/// 回転 100 回で、新しい refresh の行と発行の記録が同じトランザクションになる（アクセストークンの行は契約の外）。
/// AAUD-9 の前提（同じトランザクション）と期待 1（行だけの発行 0 件）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn rotation_writes_refresh_and_record_in_one_transaction() {
    let (running, pool) = start().await;
    let store = PgTokenStore::new(pool.clone());
    let mut current = rand_secret();
    let first = NewRefresh::new(
        RefreshJti::new(id_bytes(16, 0xE4, 0)).expect("jti"),
        SecretString::new(current.clone()),
        EXPIRES_MS,
    )
    .expect("first");
    store.seed_refresh(&first, &client()).await.expect("seed");
    for n in 1..=TRIALS {
        let next_value = rand_secret();
        let next = NewRefresh::new(
            RefreshJti::new(id_bytes(16, 0xE4, n)).expect("jti"),
            SecretString::new(next_value.clone()),
            EXPIRES_MS,
        )
        .expect("next");
        let presented = PresentedRefresh::new(SecretString::new(current.clone())).expect("p");
        let rotation = RefreshRotation::new(presented, client(), next, NOW_MS).expect("rotation");
        let recorded =
            Recorded::new(rotation, ChangeKind::Issuance).with_kind(ChangeKind::Revocation);
        let out = store.rotate_refresh(recorded).await;
        assert_eq!(out, Ok(RefreshRotationOutcome::Rotated), "trial {n}");
        assert_eq!(refresh_tip_count(&pool).await, 1, "trial {n}");
        assert_eq!(refresh_tip_same_tx_records(&pool).await, 1, "trial {n}");
        current = next_value;
    }
    // 準備の行（記録なし）を除いて、行と記録が同数。
    let (rows, recs) = refresh_rows_and_issuance_records(&pool).await;
    assert_eq!((rows - 1, recs), (i64::from(TRIALS), i64::from(TRIALS)));

    // 陰性対照: 記録を伴わない別のトランザクションの先頭の行は、同じトランザクションの記録を持たない。
    let lineage: i64 =
        sqlx::query_scalar("INSERT INTO refresh_lineages (client_id) VALUES (convert_to('pg-test-client', 'UTF8')) RETURNING lineage_id")
            .fetch_one(&pool)
            .await
            .expect("lineage");
    sqlx::query(
        "INSERT INTO refresh_tokens (refresh_sha256, jti, lineage_id, expires_at_ms) VALUES ($1, $2, $3, $4)",
    )
    .bind(sha256(&rand_secret()))
    .bind(id_bytes(16, 0xE5, 0))
    .bind(lineage)
    .bind(EXPIRES_MS)
    .execute(&pool)
    .await
    .expect("bare insert");
    assert_eq!(refresh_tip_count(&pool).await, 2);
    assert_eq!(refresh_tip_same_tx_records(&pool).await, 1);

    pool.close().await;
    running.stop().expect("stops");
}
