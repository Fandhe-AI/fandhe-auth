//! 復旧が SHA-256 の保存で通ることの PostgreSQL 参照実装の確認（TASK-505 3/6。SECR-3・SECR-4・AUDB-12・AUDB-54）。
//! Docker が要るので `#[ignore]`。発行 → 照合 → 開始 → 完了と再発行 → 再開始を 1 つの DB で続け、各段の保存が
//! 鍵なしの SHA-256 で 1 コード 1 行であることを確かめる。確認コードを含む流れは TASK-257。
//!
//! 参照実装での合格で、組込み先の合格にも SECR-2・SECR-3・SECR-4 の確定にも数えない（ACPT-7）。
//! 試験の数値は要件の値ではない。失敗メッセージに ID・秘密部の値を出さない（SECR-23〜27）。

mod common;

use common::{rand_secret, sha256};
use fandhe_auth_adapter_pg::{
    PgCredentialStore, PgRecoveryCodeStore, PgRecoveryFlowStore, install_recovery_flow_schema,
    install_session_schema,
};
use fandhe_auth_core::db_contract::{
    ActingSessionCondition, ChangeKind, CredentialId, CredentialStore, NewCredential,
    NewRecoveryCode, PresentedRecoveryCode, PrincipalId, Recorded, RecoveryCodeId,
    RecoveryCodeReissue, RecoveryCodeStore, RecoveryCompletion, RecoveryFlowStore, RecoveryStart,
    Rejection, SessionId, StoreError,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

const REJECTED: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::AlreadyConsumed));
const T0: i64 = 1_000;
const EXPIRES: i64 = 100_000;

type Batch = Vec<(Vec<u8>, SecretString)>;

fn pid(b: u8) -> PrincipalId {
    PrincipalId::new(vec![b; 16]).expect("principal")
}

fn rid(id: &[u8]) -> RecoveryCodeId {
    RecoveryCodeId::new(id.to_vec()).expect("id")
}

/// 識別部は本ごとに異なる 16 バイト、秘密部は実行時の乱数。
fn batch(tag: u8) -> Batch {
    (0..8u8)
        .map(|i| (vec![tag * 16 + i; 16], SecretString::new(rand_secret())))
        .collect()
}

fn presented(p: u8, id: &[u8], secret: &SecretString) -> PresentedRecoveryCode {
    PresentedRecoveryCode::new(pid(p), rid(id), secret.clone()).expect("code")
}

fn rec<C>(c: C) -> Recorded<C> {
    Recorded::new(c, ChangeKind::Revocation).with_kind(ChangeKind::Issuance)
}

fn new_codes(b: &Batch) -> Vec<NewRecoveryCode> {
    b.iter()
        .map(|(id, s)| NewRecoveryCode::new(rid(id), s.clone()).expect("new"))
        .collect()
}

async fn count(pool: &PgPool, sql: &'static str, p: &PrincipalId) -> i64 {
    sqlx::query_scalar(sql)
        .bind(p.as_bytes())
        .fetch_one(pool)
        .await
        .expect("count")
}

/// 本人の行が 1 コード 1 行で、組の各行が独立に計算した SHA-256（32 バイト）と一致し、どの列にも平文が無い。
/// 平文は DB へ送らず、取り出した列のバイト列を Rust 側で調べる（SECR-10・SECR-23）。
async fn assert_stored_as_sha256(pool: &PgPool, p: &PrincipalId, b: &Batch) {
    for (id, secret) in b {
        let rows: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
            "SELECT secret_sha256, principal_id FROM recovery_codes WHERE code_id = $1",
        )
        .bind(id)
        .fetch_all(pool)
        .await
        .expect("rows");
        assert_eq!(rows.len(), 1, "1 コード 1 行");
        let (stored, owner) = (&rows[0].0, &rows[0].1);
        assert_eq!(stored.len(), 32);
        assert!(
            *stored == sha256(secret.expose()),
            "保存値が SHA-256 と一致"
        );
        assert!(owner.as_slice() == p.as_bytes(), "本人の行");
        let needle = secret.expose().as_bytes();
        let leaked = [stored, owner, id]
            .iter()
            .any(|col| col.windows(needle.len()).any(|w| w == needle));
        assert!(!leaked, "平文は無い");
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn recovery_flow_passes_with_sha256_storage() {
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
        .max_connections(5)
        .connect_with(opts)
        .await
        .expect("connect");
    install_recovery_flow_schema(&pool).await.expect("schema");

    let codes = PgRecoveryCodeStore::new(pool.clone());
    let flow = PgRecoveryFlowStore::new(pool.clone());
    let p = pid(1);

    // 1. 契約の口で発行する（seed は使わない）。
    let first = batch(1);
    install_session_schema(&pool).await.expect("schema");
    let current = common::recovery_acting::standard_session(&pool, &p).await;
    let acting = ActingSessionCondition::new(current, T0);
    let reissue = RecoveryCodeReissue::new(acting, new_codes(&first)).expect("reissue");
    codes
        .reissue_recovery_codes(rec(reissue))
        .await
        .expect("issued");
    PgCredentialStore::new(pool.clone())
        .register_credential(&NewCredential::new(
            p.clone(),
            CredentialId::new(vec![9; 8]).expect("cid"),
        ))
        .await
        .expect("old credential");

    // 2. 保存の形。空振りでないよう、行があることを先に確かめる。
    let total = "SELECT count(*) FROM recovery_codes WHERE principal_id = $1";
    assert_eq!(count(&pool, total, &p).await, 8);
    assert_stored_as_sha256(&pool, &p, &first).await;

    // 3. 対照: 誤った秘密部・別の本人は同じ拒否で、行は変わらない。
    let (id0, s0) = (&first[0].0, &first[0].1);
    assert_eq!(
        codes
            .find_recovery_code_owner(&rid(id0), &SecretString::new(rand_secret()))
            .await,
        Ok(None)
    );
    for (who, secret) in &[(1u8, SecretString::new(rand_secret())), (2, s0.clone())] {
        let st = RecoveryStart::new(
            presented(*who, id0, secret),
            SessionId::new(rand_secret()).expect("sid"),
            EXPIRES,
            T0,
        )
        .expect("start");
        assert_eq!(flow.start_recovery(rec(st)).await, REJECTED);
    }
    let unused = "SELECT count(*) FROM recovery_codes WHERE principal_id = $1 AND NOT consumed AND NOT revoked";
    assert_eq!(count(&pool, unused, &p).await, 8, "拒否で消費されない");

    // 4. 照合と開始。1 本だけが消費され、行数は 8 のまま。
    assert_eq!(
        codes.find_recovery_code_owner(&rid(id0), s0).await,
        Ok(Some(p.clone()))
    );
    let sid = SessionId::new(rand_secret()).expect("sid");
    let st = RecoveryStart::new(presented(1, id0, s0), sid.clone(), EXPIRES, T0).expect("start");
    flow.start_recovery(rec(st)).await.expect("start ok");
    let consumed = "SELECT count(*) FROM recovery_codes WHERE principal_id = $1 AND consumed";
    assert_eq!(count(&pool, consumed, &p).await, 1);
    assert_eq!(count(&pool, total, &p).await, 8);

    // 5. 完了と再発行。新しい 8 本も SHA-256 で 1 コード 1 行。
    let second = batch(2);
    let credential = NewCredential::new(p.clone(), CredentialId::new(vec![50; 8]).expect("cid"));
    let done =
        RecoveryCompletion::new(sid, credential, new_codes(&second), T0 + 10).expect("completion");
    flow.complete_recovery(rec(done)).await.expect("complete");
    assert_eq!(count(&pool, total, &p).await, 16);
    assert_eq!(count(&pool, consumed, &p).await, 1);
    let revoked =
        "SELECT count(*) FROM recovery_codes WHERE principal_id = $1 AND revoked AND NOT consumed";
    assert_eq!(count(&pool, revoked, &p).await, 7);
    assert_eq!(count(&pool, unused, &p).await, 8);
    assert_stored_as_sha256(&pool, &p, &second).await;

    // 6. 再発行した 1 本で次の復旧が通り、失効した旧いコードは拒否される。
    let old = &first[1];
    let st = RecoveryStart::new(
        presented(1, &old.0, &old.1),
        SessionId::new(rand_secret()).expect("sid"),
        EXPIRES,
        T0 + 20,
    )
    .expect("start");
    assert_eq!(flow.start_recovery(rec(st)).await, REJECTED);
    let fresh = &second[0];
    let st = RecoveryStart::new(
        presented(1, &fresh.0, &fresh.1),
        SessionId::new(rand_secret()).expect("sid"),
        EXPIRES,
        T0 + 20,
    )
    .expect("start");
    flow.start_recovery(rec(st)).await.expect("restart ok");
    assert_eq!(count(&pool, consumed, &p).await, 2);
    assert_eq!(count(&pool, total, &p).await, 16);

    pool.close().await;
    running.stop().expect("stops");
}
