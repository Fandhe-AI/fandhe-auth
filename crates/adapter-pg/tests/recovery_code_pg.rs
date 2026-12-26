//! 復旧コードの PostgreSQL 参照実装の確認（TASK-590 2/4。AUDB-12）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格に数えない（ACPT-7）。同時消費は `tests/recovery_code_contract_pg.rs`（#734）、遅延・変異 M4-1 は同ファイル（#735）。

mod common;

use common::{rand_secret, sha256};
use fandhe_auth_adapter_pg::{
    PgRecoveryCodeStore, consume_recovery_code_in, install_recovery_code_schema,
    install_session_schema,
};
use fandhe_auth_core::db_contract::{
    ActingSessionCondition, ChangeKind, NewRecoveryCode, PresentedRecoveryCode, PrincipalId,
    Recorded, RecoveryCodeId, RecoveryCodeReissue, RecoveryCodeStore, Rejection, StoreError,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

fn code(principal: u8, id: u8, secret: &str) -> PresentedRecoveryCode {
    PresentedRecoveryCode::new(
        PrincipalId::new(vec![principal; 16]).expect("principal"),
        RecoveryCodeId::new(vec![id; 16]).expect("id"),
        SecretString::new(secret.to_owned()),
    )
    .expect("code")
}

const REJECTED: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::AlreadyConsumed));

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn recovery_code_is_hashed_and_consumed_once() {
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
    install_recovery_code_schema(&pool).await.expect("schema");

    // (a) 列は 5 つで平文の列が無く、型は bytea・boolean、主キーは 1 件。
    let cols: Vec<(String, String)> = sqlx::query_as(concat!(
        "SELECT column_name::text, data_type::text FROM information_schema.columns ",
        "WHERE table_name = 'recovery_codes' ORDER BY column_name"
    ))
    .fetch_all(&pool)
    .await
    .expect("columns");
    let want = [
        ("code_id", "bytea"),
        ("consumed", "boolean"),
        ("principal_id", "bytea"),
        ("revoked", "boolean"),
        ("secret_sha256", "bytea"),
    ];
    assert_eq!(cols.len(), want.len());
    for (c, w) in cols.iter().zip(want) {
        assert_eq!((c.0.as_str(), c.1.as_str()), w);
    }
    let pk: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM information_schema.table_constraints ",
        "WHERE table_name = 'recovery_codes' AND constraint_type = 'PRIMARY KEY' ",
        "AND constraint_name = 'recovery_codes_code_id_key'"
    ))
    .fetch_one(&pool)
    .await
    .expect("pk");
    assert_eq!(pk, 1);

    let store = PgRecoveryCodeStore::new(pool.clone());
    let s1 = rand_secret();
    let c1 = code(1, 10, &s1);
    store.seed_recovery_code(&c1).await.expect("seed");

    // (b) 保存値は独立に計算した SHA-256 と一致し、平文はどの列にも無い。
    let matches: bool = sqlx::query_scalar(
        "SELECT secret_sha256 = sha256(convert_to($1, 'UTF8')) FROM recovery_codes WHERE code_id = $2",
    )
    .bind(&s1)
    .bind(vec![10u8; 16])
    .fetch_one(&pool)
    .await
    .expect("hash");
    assert!(matches);
    let leaked: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM recovery_codes ",
        "WHERE position(convert_to($1, 'UTF8') IN secret_sha256) > 0 ",
        "OR position(convert_to($1, 'UTF8') IN code_id) > 0 ",
        "OR position(convert_to($1, 'UTF8') IN principal_id) > 0"
    ))
    .bind(&s1)
    .fetch_one(&pool)
    .await
    .expect("leak");
    assert_eq!(leaked, 0);

    // (d) 一様の拒否: 別の本人・不一致・識別部なしは拒否で、持ち主のコードは未消費のまま残る（LIFE-24）。
    assert_eq!(
        store.consume_recovery_code(&code(2, 10, &s1)).await,
        REJECTED
    );
    assert_eq!(
        store
            .consume_recovery_code(&code(1, 10, &rand_secret()))
            .await,
        REJECTED
    );
    assert_eq!(
        store.consume_recovery_code(&code(1, 99, &s1)).await,
        REJECTED
    );
    let consumed: bool =
        sqlx::query_scalar("SELECT consumed FROM recovery_codes WHERE code_id = $1")
            .bind(vec![10u8; 16])
            .fetch_one(&pool)
            .await
            .expect("consumed");
    assert!(!consumed);

    // (c) 持ち主の消費は 1 回目だけ成功する。
    assert_eq!(store.consume_recovery_code(&c1).await, Ok(()));
    assert_eq!(store.consume_recovery_code(&c1).await, REJECTED);

    // (e) 同じトランザクションで呼べる。rollback なら未消費のまま、commit なら消費済み。
    let s2 = rand_secret();
    let c2 = code(1, 11, &s2);
    store.seed_recovery_code(&c2).await.expect("seed 2");
    let mut tx = pool.begin().await.expect("begin");
    assert_eq!(consume_recovery_code_in(&mut *tx, &c2).await, Ok(()));
    tx.rollback().await.expect("rollback");
    let mut tx = pool.begin().await.expect("begin");
    assert_eq!(consume_recovery_code_in(&mut *tx, &c2).await, Ok(()));
    tx.commit().await.expect("commit");
    assert_eq!(store.consume_recovery_code(&c2).await, REJECTED);

    // (f) 同じ識別部の再登録は拒否され、行は 1 コード 1 行のまま。
    assert_eq!(
        store.seed_recovery_code(&c2).await,
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    );
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM recovery_codes")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(rows, 2);

    pool.close().await;
    running.stop().expect("stops");
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// 8 本を作る。識別部は 16 バイトで本ごとに異なり、秘密部は実行時の乱数（写しは期待値の計算だけに使う）。
fn batch(tag: u8) -> Vec<(Vec<u8>, SecretString)> {
    (0..8u8)
        .map(|i| {
            (
                vec![tag.wrapping_mul(16).wrapping_add(i); 16],
                SecretString::new(rand_secret()),
            )
        })
        .collect()
}

async fn reissue(
    pool: &sqlx::PgPool,
    store: &PgRecoveryCodeStore,
    principal: &PrincipalId,
    codes: &[(Vec<u8>, SecretString)],
) {
    let new: Vec<NewRecoveryCode> = codes
        .iter()
        .map(|(id, s)| {
            NewRecoveryCode::new(RecoveryCodeId::new(id.clone()).expect("id"), s.clone())
                .expect("new code")
        })
        .collect();
    let current = common::recovery_acting::standard_session(pool, principal).await;
    let acting = ActingSessionCondition::new(current, 1_700_000_000_000);
    let change = RecoveryCodeReissue::new(acting, new).expect("reissue");
    let rec = Recorded::new(change, ChangeKind::Revocation).with_kind(ChangeKind::Issuance);
    store
        .reissue_recovery_codes(rec)
        .await
        .expect("reissue stored");
}

/// 新しい組の 8 行が、1 コード 1 行で秘密部は SHA-256 の 32 バイトだけであること。
async fn assert_one_row_per_code(pool: &sqlx::PgPool, codes: &[(Vec<u8>, SecretString)]) {
    let mut digests = std::collections::HashSet::new();
    for (id, secret) in codes {
        let rows: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = sqlx::query_as(
            "SELECT code_id, principal_id, secret_sha256 FROM recovery_codes WHERE code_id = $1",
        )
        .bind(id)
        .fetch_all(pool)
        .await
        .expect("rows");
        assert_eq!(rows.len(), 1, "one row per code");
        let (code_id, principal, digest) = &rows[0];
        assert_eq!(code_id.len(), 16, "code_id is the id part only");
        assert_eq!(digest.len(), 32, "secret part is a 32-byte digest");
        assert!(
            *digest == sha256(secret.expose()),
            "digest is SHA-256 of the secret part"
        );
        for col in [code_id, principal, digest] {
            assert!(
                !contains(col, secret.expose().as_bytes()),
                "no plaintext in any column"
            );
        }
        assert!(digests.insert(digest.clone()), "digests are distinct");
    }
    assert_eq!(digests.len(), codes.len());
}

/// 1 コード 1 行の形（SECR-3）と、秘密部が SHA-256 だけの列（SECR-4・SECR-2 の列の部分）。
/// 参照実装の合格で、組込み先の合格に数えない。SECR-3 の確定の範囲を広げず、SECR-4 は検討中のまま（ACPT-7）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn reissue_stores_one_row_per_code_with_sha256_only() {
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
    install_recovery_code_schema(&pool).await.expect("schema");
    install_session_schema(&pool).await.expect("schema");
    let store = PgRecoveryCodeStore::new(pool.clone());
    let principal = PrincipalId::new(vec![7u8; 16]).expect("principal");

    // 列に文字列・直列化の型が 0 件。陽性の対照として列は 0 件でない（AUDB-6）。
    let total: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.columns WHERE table_name = 'recovery_codes'",
    )
    .fetch_one(&pool)
    .await
    .expect("columns");
    assert!(total > 0, "column check must see the table");
    let bad: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM information_schema.columns WHERE table_name = 'recovery_codes' ",
        "AND data_type IN ('text','character varying','character','json','jsonb','xml','ARRAY','USER-DEFINED')"
    ))
    .fetch_one(&pool)
    .await
    .expect("bad columns");
    assert_eq!(bad, 0, "no delimited or serialized columns");
    // TASK-505: 列の集合は完全一致。argon2・鍵付きハッシュ・salt の列が 0 件。
    let mut cols: Vec<(String, String)> = sqlx::query_as(concat!(
        "SELECT column_name::text, data_type::text FROM information_schema.columns ",
        "WHERE table_name = 'recovery_codes'"
    ))
    .fetch_all(&pool)
    .await
    .expect("column set");
    cols.sort();
    let want: Vec<(String, String)> = [
        ("code_id", "bytea"),
        ("consumed", "boolean"),
        ("principal_id", "bytea"),
        ("revoked", "boolean"),
        ("secret_sha256", "bytea"),
    ]
    .iter()
    .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
    .collect();
    assert_eq!(cols, want, "recovery_codes column set is fixed");

    let first = batch(1);
    reissue(&pool, &store, &principal, &first).await;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM recovery_codes WHERE principal_id = $1")
        .bind(principal.as_bytes())
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(n, 8, "eight codes are eight rows");
    assert_one_row_per_code(&pool, &first).await;

    // 再発行しても 1 コード 1 行のまま。旧い組は失効、新しい組は未使用。
    let second = batch(2);
    reissue(&pool, &store, &principal, &second).await;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM recovery_codes WHERE principal_id = $1")
        .bind(principal.as_bytes())
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(n, 16, "reissue keeps one row per code");
    let revoked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM recovery_codes WHERE principal_id = $1 AND revoked",
    )
    .bind(principal.as_bytes())
    .fetch_one(&pool)
    .await
    .expect("revoked");
    assert_eq!(revoked, 8, "previous set is revoked");
    let fresh: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM recovery_codes WHERE principal_id = $1 AND NOT revoked AND NOT consumed",
    )
    .bind(principal.as_bytes())
    .fetch_one(&pool)
    .await
    .expect("fresh");
    assert_eq!(fresh, 8, "new set is unused");
    assert_one_row_per_code(&pool, &second).await;

    pool.close().await;
    running.stop().expect("stops");
}
