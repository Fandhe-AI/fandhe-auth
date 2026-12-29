//! 発行と同じトランザクションで書いた記録が追記専用の保存先へ転送されることの確かめ（TASK-482 3/8。AAUD-11・AAUD-9）。
//! Docker が要るので `#[ignore]`。転送元は試験の準備で列を足した表を読む（`common/transfer_source.rs`）。
//! 保存先はメモリの参照実装。試験専用の参照実装での合格で、組込み先の合格・AAUD-11 の確定に数えない（ACPT-7・CG-2）。
//! 回数は試験の条件で要件の値ではない。方式（TASK-29）は選ばない。

mod common;

use std::num::NonZeroUsize;

use common::issuance_same_tx::{auth_code_same_tx_triples, refresh_rows_and_issuance_records};
use common::rand_secret;
use common::transfer_source::{
    PgIssuanceRecordSource, install_transfer_columns, issuance_record_count,
};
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
use fandhe_auth_it_harness::transfer::memory::MemoryAppendOnlySink;
use fandhe_auth_it_harness::transfer::pump::{TransferStats, transfer_pass};
use fandhe_auth_it_harness::transfer::{AppendOnlySink, TransferSource};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

/// 試験の系列の発行先。
fn client() -> fandhe_auth_core::db_contract::AuthCodeClientId {
    fandhe_auth_core::db_contract::AuthCodeClientId::new(b"pg-test-client".to_vec())
        .expect("client id")
}

const TRIALS: u32 = 20;
const NOW_MS: i64 = 1_700_000_000_000;
const EXPIRES_MS: i64 = NOW_MS + 86_400_000;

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
        .max_connections(6)
        .connect_with(opts)
        .await
        .expect("connect");
    install_session_schema(&pool).await.expect("session schema");
    install_auth_code_schema(&pool).await.expect("code schema");
    install_token_schema(&pool).await.expect("token schema");
    install_transfer_columns(&pool).await;
    (running, pool)
}

/// 認可コードを 1 つ発行して交換する。
async fn exchange_one(pool: &PgPool, n: u32) {
    let session = SessionId::new(rand_secret()).expect("session");
    let value = AuthCodeValue::new(SecretString::new(rand_secret())).expect("code");
    let grant = test_grant(
        AuthCodeGrantId::new(id_bytes(32, 0xF1, n)).expect("grant id"),
        0xF1,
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
    let set = IssuedTokenSet::new(
        NewRefresh::new(
            RefreshJti::new([&[0xAAu8][..], &id_bytes(24, 0xF2, n)].concat()).expect("refresh jti"),
            SecretString::new(rand_secret()),
            EXPIRES_MS,
        )
        .expect("refresh"),
        AccessTokenJti::new(id_bytes(24, 0xF2, n)).expect("jti"),
        EXPIRES_MS,
    );
    let r = PgAuthCodeStore::new(pool.clone())
        .exchange_auth_code(&value, &binding_for(&grant), NOW_MS, recorded_issued(&set))
        .await;
    assert_eq!(r, Ok(grant), "exchange {n}");
}

/// refresh を 1 つ仕込み、`TRIALS` 回回転する。
async fn rotate_many(pool: &PgPool) {
    let store = PgTokenStore::new(pool.clone());
    let mut current = rand_secret();
    let first = NewRefresh::new(
        RefreshJti::new(id_bytes(16, 0xF4, 0)).expect("jti"),
        SecretString::new(current.clone()),
        EXPIRES_MS,
    )
    .expect("first");
    store.seed_refresh(&first, &client()).await.expect("seed");
    for n in 1..=TRIALS {
        let next_value = rand_secret();
        let next = NewRefresh::new(
            RefreshJti::new(id_bytes(16, 0xF4, n)).expect("jti"),
            SecretString::new(next_value.clone()),
            EXPIRES_MS,
        )
        .expect("next");
        let presented = PresentedRefresh::new(SecretString::new(current.clone())).expect("p");
        let rotation = RefreshRotation::new(presented, client(), next, NOW_MS).expect("rotation");
        let recorded =
            Recorded::new(rotation, ChangeKind::Issuance).with_kind(ChangeKind::Revocation);
        let out = store.rotate_refresh(recorded).await;
        assert_eq!(out, Ok(RefreshRotationOutcome::Rotated), "rotation {n}");
        current = next_value;
    }
}

fn nz(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).expect("non zero")
}

/// 転送の呼び出しは同期で `Handle::block_on` を使うので、`spawn_blocking` の中で流す。
/// 追いつくまで（回数の上限つきで）繰り返し、合計の進みを返す。
async fn pump(
    pool: &PgPool,
    mut sink: MemoryAppendOnlySink,
) -> (MemoryAppendOnlySink, TransferStats) {
    let pool = pool.clone();
    let rt = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        let mut src = PgIssuanceRecordSource::new(pool, rt);
        let mut total = TransferStats::default();
        for _ in 0..20 {
            let st = transfer_pass(&mut src, &mut sink, nz(16), nz(10)).expect("transfer");
            total.read += st.read;
            total.appended += st.appended;
            total.duplicates += st.duplicates;
            total.caught_up = st.caught_up;
            if st.caught_up {
                break;
            }
        }
        (sink, total)
    })
    .await
    .expect("join")
}

/// 受け入れ条件: 発行と同じトランザクションで書いた記録が、追記専用の保存先へ転送される（AAUD-11）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn issuance_records_written_with_issuance_are_transferred() {
    let (running, pool) = start().await;
    for n in 0..TRIALS {
        exchange_one(&pool, n).await;
    }
    rotate_many(&pool).await;

    // 前提: 記録が発行と同じトランザクションで書かれている。
    assert_eq!(auth_code_same_tx_triples(&pool).await, i64::from(TRIALS));
    let (rows, recs) = refresh_rows_and_issuance_records(&pool).await;
    // 準備の 1 行と、交換で始まった系列の最初の行（記録は認可コードの側）を除く。
    let rotated = rows - 1 - i64::from(TRIALS);
    assert_eq!((rotated, recs), (i64::from(TRIALS), i64::from(TRIALS)));
    let expected = issuance_record_count(&pool).await;
    assert_eq!(expected, i64::from(2 * TRIALS));

    let (sink, st) = pump(&pool, MemoryAppendOnlySink::new()).await;
    assert!(st.caught_up);
    assert_eq!(i64::try_from(sink.count().unwrap()).unwrap(), expected);
    assert_eq!(st.duplicates, 0);

    // 転送元を全部読み直して同じ保存先へ書くと、全件が重複で、衝突しない（位置と中身が再読で変わらない）。
    let rt = tokio::runtime::Handle::current();
    let p = pool.clone();
    let (mut sink, all) = tokio::task::spawn_blocking(move || {
        let mut src = PgIssuanceRecordSource::new(p, rt);
        let all = src.read_after(None, nz(1000)).expect("read all");
        (sink, all)
    })
    .await
    .expect("join");
    let out = sink.append(&all).expect("re-append");
    assert_eq!((out.appended, out.duplicates), (0, expected as u64));

    // もう一度流しても増えない。
    let (sink, st) = pump(&pool, sink).await;
    assert_eq!(st.appended, 0);
    assert_eq!(i64::try_from(sink.count().unwrap()).unwrap(), expected);

    // 陰性対照: 記録を伴わない発行物（revocation の記録だけ）では増えず、issuance を 1 件足すと 1 件だけ増える。
    let lineage: i64 =
        sqlx::query_scalar("INSERT INTO refresh_lineages (client_id) VALUES (convert_to('pg-test-client', 'UTF8')) RETURNING lineage_id")
            .fetch_one(&pool)
            .await
            .expect("lineage");
    let (sink, st) = pump(&pool, sink).await;
    assert_eq!(st.appended, 0);
    sqlx::query(
        "INSERT INTO refresh_change_records (lineage_id, kind, at_ms) VALUES ($1, 'issuance', $2)",
    )
    .bind(lineage)
    .bind(NOW_MS)
    .execute(&pool)
    .await
    .expect("one more record");
    let (sink, st) = pump(&pool, sink).await;
    assert_eq!(st.appended, 1);
    assert_eq!(i64::try_from(sink.count().unwrap()).unwrap(), expected + 1);

    pool.close().await;
    running.stop().expect("stops");
}

/// 並行時の欠け: 先に xid を取ったトランザクションが後で commit しても、地平より新しい行は転送されず、欠けない。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn open_transaction_holds_back_later_commits_without_loss() {
    let (running, pool) = start().await;

    async fn write_record(tx: &mut sqlx::PgConnection) {
        let lineage: i64 =
            sqlx::query_scalar("INSERT INTO refresh_lineages (client_id) VALUES (convert_to('pg-test-client', 'UTF8')) RETURNING lineage_id")
                .fetch_one(&mut *tx)
                .await
                .expect("lineage");
        sqlx::query(
            "INSERT INTO refresh_change_records (lineage_id, kind, at_ms) VALUES ($1, 'issuance', $2)",
        )
        .bind(lineage)
        .bind(NOW_MS)
        .execute(&mut *tx)
        .await
        .expect("record");
    }

    // A は先に xid を取るが、行は後で書く。
    let mut a = pool.begin().await.expect("begin a");
    sqlx::query("SELECT pg_current_xact_id()::text")
        .fetch_one(&mut *a)
        .await
        .expect("xid a");

    // B は後から xid を取り、先に commit する。
    let mut b = pool.begin().await.expect("begin b");
    write_record(&mut b).await;
    b.commit().await.expect("commit b");

    // A の commit の前: B の行は地平より新しいので転送されない。
    let (sink, st) = pump(&pool, MemoryAppendOnlySink::new()).await;
    assert_eq!((st.appended, issuance_record_count(&pool).await), (0, 1));

    write_record(&mut a).await;
    a.commit().await.expect("commit a");

    // A の commit の後: 2 件とも欠けずに転送される。
    let (sink, st) = pump(&pool, sink).await;
    assert_eq!(st.appended, 2);
    assert_eq!(sink.count(), Ok(2));
    let (sink, st) = pump(&pool, sink).await;
    assert_eq!((st.appended, sink.count()), (0, Ok(2)));

    pool.close().await;
    running.stop().expect("stops");
}
