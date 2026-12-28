//! 開始を「コードの確認の後・消費の書き込みの前」で止める門（`AUDB-2`・`LIFE-28`）。
//! 2 本の試験が `mod consume_gate;` で取り込む。失敗の表示に値を出さない（`SECR-23`）。

use std::future::Future;
use std::time::Duration;

use fandhe_auth_core::db_contract::StoreError;
use fandhe_auth_db_tests::contract::acting_change::InterleavedOperation;
use sqlx::PgPool;

use crate::common::acting_change::blocked_by;

/// 消費の UPDATE（`SET consumed`）の文の前で止める。行のロックより先に止めるので文単位にする。止めるのは最初の
/// 1 本だけ（後の開始は素通りし、分けた実装では先に確定する）。再発行の UPDATE は `revoked` だけを書くので掛からない。
const CONSUME_GATE: &str = "CREATE FUNCTION consume_gate() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
    IF pg_try_advisory_xact_lock(8123) THEN PERFORM pg_advisory_xact_lock_shared(8122); END IF; \
    RETURN NULL; END $$; \
    CREATE TRIGGER consume_gate BEFORE UPDATE OF consumed ON recovery_codes \
    FOR EACH STATEMENT EXECUTE FUNCTION consume_gate()";
const CLOSE_CONSUME_GATE: &str = "SELECT pg_advisory_xact_lock(8122)";
/// 開始の最後の書き込み（セッションの記録）の後、確定の前で止める門。止めるのは最初の 1 本だけ。
const COMMIT_GATE: &str = "CREATE FUNCTION commit_gate() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
    IF pg_try_advisory_xact_lock(8133) THEN PERFORM pg_advisory_xact_lock_shared(8132); END IF; \
    RETURN NULL; END $$; \
    CREATE TRIGGER commit_gate AFTER INSERT ON session_change_records \
    FOR EACH STATEMENT EXECUTE FUNCTION commit_gate()";
const CLOSE_COMMIT_GATE: &str = "SELECT pg_advisory_xact_lock(8132)";
/// 待ちを見に行く間隔と回数（試験の値）。
const POLL: Duration = Duration::from_millis(20);
const POLLS: usize = 500;

/// 門を入れる。表を作った後に 1 回だけ呼ぶ。
pub async fn install_consume_gate(pool: &PgPool) {
    sqlx::raw_sql(CONSUME_GATE)
        .execute(pool)
        .await
        .expect("install consume gate");
}

/// 確定の直前の門を入れる。表を作った後に 1 回だけ呼ぶ。
#[allow(dead_code)]
pub async fn install_commit_gate(pool: &PgPool) {
    sqlx::raw_sql(COMMIT_GATE)
        .execute(pool)
        .await
        .expect("install commit gate");
}

/// 開始 `write` を確定の直前で止める。ほかは [`drive_before_consume`] と同じ。
#[allow(dead_code)]
pub async fn drive_before_commit(
    pool: &PgPool,
    write: impl Future<Output = Result<(), StoreError>>,
    operation: InterleavedOperation<'_>,
) -> (Result<(), StoreError>, Result<(), StoreError>, bool) {
    drive(pool, CLOSE_COMMIT_GATE, write, operation).await
}

/// 開始 `write` を消費の前で止め、`operation` を終わるか開始を待つまで進めてから、門を開ける。
/// 戻り値は (開始の結果, `operation` の結果, `operation` が開始より先に終わったか)。接続を同時に 4 本使える前提。
pub async fn drive_before_consume(
    pool: &PgPool,
    write: impl Future<Output = Result<(), StoreError>>,
    operation: InterleavedOperation<'_>,
) -> (Result<(), StoreError>, Result<(), StoreError>, bool) {
    drive(pool, CLOSE_CONSUME_GATE, write, operation).await
}

async fn drive(
    pool: &PgPool,
    close: &'static str,
    write: impl Future<Output = Result<(), StoreError>>,
    mut operation: InterleavedOperation<'_>,
) -> (Result<(), StoreError>, Result<(), StoreError>, bool) {
    let mut gate = pool.begin().await.expect("begin");
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *gate)
        .await
        .expect("pid");
    sqlx::query(close).execute(&mut *gate).await.expect("gate");

    tokio::pin!(write);
    let mut writer = None;
    for _ in 0..POLLS {
        tokio::select! {
            _ = &mut write => panic!("the start finished before the gate"),
            () = tokio::time::sleep(POLL) => {}
        }
        writer = blocked_by(pool, holder).await.expect("activity");
        if writer.is_some() {
            break;
        }
    }
    let writer = writer.expect("the start stops at the gate");

    let mut first = None;
    let mut waiting = false;
    for _ in 0..POLLS {
        tokio::select! {
            r = &mut operation => first = Some(r),
            () = tokio::time::sleep(POLL) => {}
        }
        if first.is_some() {
            break;
        }
        waiting = blocked_by(pool, writer).await.expect("activity").is_some();
        if waiting {
            break;
        }
    }
    assert!(
        first.is_some() || waiting,
        "the operation neither finishes nor waits for the start"
    );

    gate.commit().await.expect("commit");
    let finished_first = first.is_some();
    let both = async {
        match first {
            Some(done) => (write.await, done),
            None => tokio::join!(write, operation),
        }
    };
    let (started, done) = tokio::time::timeout(POLL * POLLS as u32, both)
        .await
        .expect("both finish after the gate");
    (started, done, finished_first)
}
