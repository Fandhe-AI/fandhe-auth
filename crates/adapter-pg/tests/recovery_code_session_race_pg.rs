//! 復旧コードの再発行と操作中のセッションの変更の競合（`SESS-38`・`AUDB-49`・`AUDB-2`）。Docker が要るので `#[ignore]`。
//! 参照実装・〔仮想〕での合格で、組込み先の実装の合格にも確定にも数えない（ACPT-7）。

mod common;

use common::rand_secret;
use common::recovery_acting::standard_session;
use fandhe_auth_adapter_pg::{
    PgRecoveryCodeStore, install_recovery_code_schema, install_session_schema,
};
use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, ChangeKind, NewRecoveryCode, PrincipalId,
    Recorded, RecoveryCodeId, RecoveryCodeReissue, RecoveryCodeStore, Rejection, StoreError,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::sync::Arc;
use std::time::Duration;

const AT: i64 = 1_500;
const REFUSED: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::AlreadyConsumed));
const REVOKE: &str = "UPDATE auth_sessions SET revoked_at_ms = 1500 WHERE row_id IN \
    (SELECT session_row_id FROM session_principals WHERE principal_id = $1)";
/// 値の入れ替え（行の鍵が変わる）。
const REPLACE: &str = "UPDATE auth_sessions SET session_id_sha256 = sha256(session_id_sha256) \
    WHERE row_id IN (SELECT session_row_id FROM session_principals WHERE principal_id = $1)";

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
        .max_connections(8)
        .connect_with(opts)
        .await
        .expect("connect");
    install_recovery_code_schema(&pool).await.expect("schema");
    install_session_schema(&pool).await.expect("schema");
    (running, pool)
}

fn principal(n: u8) -> PrincipalId {
    PrincipalId::new(vec![n; 16]).expect("principal")
}

fn reissue(current: &AuthenticatedSession, id: u8) -> Recorded<RecoveryCodeReissue> {
    let code = NewRecoveryCode::new(
        RecoveryCodeId::new(vec![id; 16]).expect("id"),
        SecretString::new(rand_secret()),
    )
    .expect("code");
    let acting = ActingSessionCondition::new(current.clone(), AT);
    let change = RecoveryCodeReissue::new(acting, vec![code]).expect("reissue");
    Recorded::new(change, ChangeKind::Revocation).with_kind(ChangeKind::Issuance)
}

/// 本人の（未使用の識別部の先頭, 全コード数, 記録数）。
async fn state(pool: &PgPool, p: &PrincipalId) -> (Vec<Vec<u8>>, i64, i64) {
    let unused = sqlx::query_scalar(
        "SELECT code_id FROM recovery_codes WHERE principal_id = $1 \
            AND NOT consumed AND NOT revoked ORDER BY code_id",
    )
    .bind(p.as_bytes())
    .fetch_all(pool)
    .await
    .expect("unused");
    let codes = sqlx::query_scalar("SELECT count(*) FROM recovery_codes WHERE principal_id = $1")
        .bind(p.as_bytes())
        .fetch_one(pool)
        .await
        .expect("codes");
    let records = sqlx::query_scalar(
        "SELECT count(*) FROM recovery_code_change_records WHERE principal_id = $1",
    )
    .bind(p.as_bytes())
    .fetch_one(pool)
    .await
    .expect("records");
    (unused, codes, records)
}

/// ロック待ちの接続が `want` 本になるまで待つ。ならなければ失敗。
async fn wait_for_lock_waiters(pool: &PgPool, want: i64) {
    let mut waiting = 0i64;
    for _ in 0..500 {
        waiting = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' \
                AND datname = current_database()",
        )
        .fetch_one(pool)
        .await
        .expect("activity");
        if waiting >= want {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(waiting, want, "lock waiters");
}

/// 操作中の行の変更が先に始まると、発行は commit を待ってから拒否され、何も変えない。
async fn change_first(pool: &PgPool, n: u8, change: &'static str) {
    let p = principal(n);
    let current = standard_session(pool, &p).await;
    let store = Arc::new(PgRecoveryCodeStore::new(pool.clone()));
    assert_eq!(
        store.reissue_recovery_codes(reissue(&current, n)).await,
        Ok(())
    );
    let before = state(pool, &p).await;
    assert_eq!(before.0.len(), 1);

    let mut tx = pool.begin().await.expect("begin");
    let changed = sqlx::query(change)
        .bind(p.as_bytes())
        .execute(&mut *tx)
        .await
        .expect("change");
    assert_eq!(changed.rows_affected(), 1);
    let next = reissue(&current, n + 100);
    let pending = tokio::spawn(async move { store.reissue_recovery_codes(next).await });
    wait_for_lock_waiters(pool, 1).await;
    tx.commit().await.expect("commit");

    assert_eq!(pending.await.expect("join"), REFUSED);
    assert_eq!(state(pool, &p).await, before);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_change_that_comes_first_refuses_the_reissue() {
    let (running, pool) = start().await;
    change_first(&pool, 1, REVOKE).await;
    change_first(&pool, 2, REPLACE).await;
    pool.close().await;
    running.stop().expect("stops");
}

/// 発行が行を押さえた後の失効は、発行の commit を待つ。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_revocation_after_the_reissue_waits_for_it() {
    let (running, pool) = start().await;
    let p = principal(3);
    let current = standard_session(&pool, &p).await;
    let store = PgRecoveryCodeStore::new(pool.clone());

    // 旧いコードの表を押さえ、発行を「行の確認の後」で止める。
    let mut gate = pool.begin().await.expect("begin");
    sqlx::query("LOCK TABLE recovery_codes IN EXCLUSIVE MODE")
        .execute(&mut *gate)
        .await
        .expect("gate");
    let next = reissue(&current, 3);
    let issuing = tokio::spawn(async move { store.reissue_recovery_codes(next).await });
    wait_for_lock_waiters(&pool, 1).await;
    let revoking = {
        let (pool, p) = (pool.clone(), p.clone());
        tokio::spawn(async move {
            sqlx::query(REVOKE)
                .bind(p.as_bytes())
                .execute(&pool)
                .await
                .map(|r| r.rows_affected())
        })
    };
    wait_for_lock_waiters(&pool, 2).await;
    gate.commit().await.expect("commit");

    assert_eq!(issuing.await.expect("join"), Ok(()));
    assert_eq!(revoking.await.expect("join").expect("revoke"), 1);
    assert_eq!(state(&pool, &p).await.0, vec![vec![3u8; 16]]);
    pool.close().await;
    running.stop().expect("stops");
}
