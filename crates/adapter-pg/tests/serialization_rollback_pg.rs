//! 巻き戻った試行で読んだ値を成功として返さない確認と、変異 M16-1 の検知（TASK-605 3/8。AUDB-29）。
//! Docker が要るので `#[ignore]`。参照実装での合格で、組込み先の合格にも AUDB-29 の確定にも数えない（ACPT-7）。
//!
//! 40001 の起こし方: 消費 A が SERIALIZABLE で最初の文（読み）を流して時点を取り、消費 B が同じ state を
//! 消費して commit した後に、A が条件付きの更新を流す。合図は 1 回目の試行だけで待つ。
//! 変異は、正しい処理を外す口を作らないため、この試験の中の非公開の関数だけに置く（DPOL-30〜32）。

use std::cell::Cell;
use std::time::Duration;

use fandhe_auth_adapter_pg::{
    AttemptError, RetryPolicy, TxIsolation, install_webauthn_state_schema, run_tx_from_start,
};
use fandhe_auth_core::db_contract::{Rejection, StoreError};
use fandhe_auth_db_tests::contract::consume_once::{ConsumeAttempt, classify_state};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{PgConnection, PgPool};
use tokio::sync::Notify;

mod common;

/// 試験の値で、要件の値ではない（AUDB-23）。
const WAIT: Duration = Duration::from_secs(20);
const ROUNDS: usize = 5;

type Outcome = Result<Option<()>, StoreError>;

fn reject() -> AttemptError {
    AttemptError::not_retried(StoreError::Rejected(Rejection::AlreadyConsumed))
}

fn cls(e: sqlx::Error) -> AttemptError {
    AttemptError::from_sqlx(&e, StoreError::Unknown)
}

async fn read_consumed(c: &mut PgConnection, id: &[u8]) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT consumed FROM webauthn_states WHERE state_id = $1")
        .bind(id)
        .fetch_one(c)
        .await
}

async fn update_consume(c: &mut PgConnection, id: &[u8]) -> Result<bool, sqlx::Error> {
    let r: Option<i32> = sqlx::query_scalar(concat!(
        "UPDATE webauthn_states SET consumed = TRUE ",
        "WHERE state_id = $1 AND consumed = FALSE RETURNING 1"
    ))
    .bind(id)
    .fetch_optional(c)
    .await?;
    Ok(r.is_some())
}

fn is_40001(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .and_then(|d| d.code())
        .is_some_and(|c| c == "40001")
}

async fn wait(n: &Notify) {
    tokio::time::timeout(WAIT, n.notified())
        .await
        .expect("handshake timed out");
}

fn policy() -> RetryPolicy {
    RetryPolicy::new(3.try_into().expect("non-zero"), Duration::from_millis(1))
}

/// 正しい消費。トランザクションはループが持ち、値は commit の後にだけ出る。
/// 返り値の 2 つ目は試行の回数。
async fn consume_correct(
    pool: &PgPool,
    id: &[u8],
    hook: Option<(&Notify, &Notify)>,
) -> (Outcome, u32) {
    let n = Cell::new(0u32);
    let run = run_tx_from_start(
        pool,
        TxIsolation::Serializable,
        &policy(),
        async |c: &mut PgConnection| {
            n.set(n.get() + 1);
            let seen = read_consumed(c, id).await.map_err(cls)?;
            if let (1, Some((read, done))) = (n.get(), hook) {
                read.notify_one();
                wait(done).await;
            }
            if seen {
                return Err(reject());
            }
            if update_consume(c, id).await.map_err(cls)? {
                Ok(())
            } else {
                Err(reject())
            }
        },
        |d| tokio::time::sleep(d),
    )
    .await;
    let attempts = run.attempts().get();
    (run.into_result().map(Some), attempts)
}

/// 変異 M16-1: 更新か commit が失敗したら、先に読んだ値（未消費）を成功として返す。
/// 返り値の 2 つ目は、失敗を実際に注入できたか。
async fn consume_m16_1(pool: &PgPool, id: &[u8], read: &Notify, done: &Notify) -> (Outcome, bool) {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE")
        .execute(&mut *tx)
        .await
        .expect("isolation");
    let seen = read_consumed(&mut tx, id).await.expect("read");
    read.notify_one();
    wait(done).await;
    if seen {
        return (Err(StoreError::Rejected(Rejection::AlreadyConsumed)), false);
    }
    let upd = update_consume(&mut tx, id).await;
    // 注入できたのは SQLSTATE 40001 のときだけ数える（他の失敗・Ok(false) は注入と読まない）。
    let failed = match upd {
        Ok(true) => tx.commit().await.err().is_some_and(|e| is_40001(&e)),
        Ok(false) => false,
        Err(e) => is_40001(&e),
    };
    (Ok(Some(())), failed)
}

/// 成功がちょうど 1 件か。
fn judge(a: &Outcome, b: &Outcome) -> Result<(), String> {
    let n = [a, b]
        .into_iter()
        .filter(|r| classify_state(r) == ConsumeAttempt::Succeeded)
        .count();
    if n == 1 {
        Ok(())
    } else {
        Err(format!("successes={n}"))
    }
}

async fn insert_state(pool: &PgPool, id: &[u8]) {
    sqlx::query(
        "INSERT INTO webauthn_states (state_id, expires_at_ms, payload) VALUES ($1, $2, $3)",
    )
    .bind(id)
    .bind(i64::MAX)
    .bind(vec![1u8])
    .execute(pool)
    .await
    .expect("insert");
}

async fn is_consumed(pool: &PgPool, id: &[u8]) -> bool {
    sqlx::query_scalar("SELECT consumed FROM webauthn_states WHERE state_id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("consumed")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb29_rolled_back_read_is_not_success_and_m16_1_is_detected() {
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
    install_webauthn_state_schema(&pool).await.expect("schema");

    for round in 0..ROUNDS {
        // 対照: 再試行の後に消費済みとして拒否され、成功は B の 1 件だけ。
        let id = common::rand_secret().into_bytes();
        insert_state(&pool, &id).await;
        let (read, done) = (Notify::new(), Notify::new());
        let ((a, attempts), b) =
            tokio::join!(consume_correct(&pool, &id, Some((&read, &done))), async {
                wait(&read).await;
                let (b, _) = consume_correct(&pool, &id, None).await;
                done.notify_one();
                b
            });
        assert_eq!(attempts, 2, "round {round}: 40001 was not injected");
        assert!(
            matches!(a, Err(StoreError::Rejected(Rejection::AlreadyConsumed))),
            "round {round}: control A not rejected"
        );
        assert_eq!(
            classify_state(&b),
            ConsumeAttempt::Succeeded,
            "round {round}"
        );
        assert!(is_consumed(&pool, &id).await);
        assert!(judge(&a, &b).is_ok(), "round {round}: control failed judge");

        // 変異: 巻き戻った試行で読んだ値が成功として返り、成功が 2 件になる（検知）。
        let id = common::rand_secret().into_bytes();
        insert_state(&pool, &id).await;
        let (read, done) = (Notify::new(), Notify::new());
        let ((a, injected), b) = tokio::join!(consume_m16_1(&pool, &id, &read, &done), async {
            wait(&read).await;
            let (b, _) = consume_correct(&pool, &id, None).await;
            done.notify_one();
            b
        });
        assert!(injected, "round {round}: 40001 was not injected (mutant)");
        let verdict = judge(&a, &b);
        assert!(verdict.is_err(), "round {round}: M16-1 was not detected");
        assert_eq!(verdict.err().as_deref(), Some("successes=2"));
    }
    drop(running);
}
