//! `55P03`（ロックの待機の上限）と `25P02`（中断したトランザクション）の注入の試験（TASK-605 5/8。AUDB-29・AUDB-31）。
//! Docker が要るので `#[ignore]`。参照実装での合格で、組込み先の合格にも AUDB-29・AUDB-31 の確定にも数えない（ACPT-7）。
//!
//! `55P03`: 相手が行ロックを持ったまま、`lock_timeout` を設けた接続の更新を待たせて起こす。
//! `25P02`: 本体が元の誤りを握ったまま次の文を流して起こし、`with_origin` で元の誤りを渡す。
//! 注入できなかった回は不合格にする（AUDB-6）。SQLSTATE の文字列は外へ出さず、`bool` だけを持つ。
//! 値（上限・間隔・`lock_timeout`・回数）は試験の値で、要件の値ではない（AUDB-23）。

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
use tokio::sync::{Notify, oneshot};

mod common;

const WAIT: Duration = Duration::from_secs(20);
const ROUNDS: usize = 5;
const MAX_ATTEMPTS: u32 = 3;

type Outcome = Result<Option<()>, StoreError>;

fn policy() -> RetryPolicy {
    RetryPolicy::new(
        MAX_ATTEMPTS.try_into().expect("non-zero"),
        Duration::from_millis(1),
    )
}

fn reject() -> AttemptError {
    AttemptError::not_retried(StoreError::Rejected(Rejection::AlreadyConsumed))
}

fn cls(e: &sqlx::Error) -> AttemptError {
    AttemptError::from_sqlx(e, StoreError::Unknown)
}

fn has_code(e: &sqlx::Error, want: &str) -> bool {
    e.as_database_error()
        .and_then(|d| d.code())
        .is_some_and(|c| c == want)
}

async fn wait(n: &Notify) {
    tokio::time::timeout(WAIT, n.notified())
        .await
        .expect("handshake timed out");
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

async fn aborted_sessions(pool: &PgPool) -> i64 {
    sqlx::query_scalar(concat!(
        "SELECT count(*) FROM pg_stat_activity ",
        "WHERE datname = current_database() AND state = 'idle in transaction (aborted)'"
    ))
    .fetch_one(pool)
    .await
    .expect("activity")
}

/// 成功がちょうど 1 件か。
fn exactly_one_success(outcomes: &[&Outcome]) -> bool {
    outcomes
        .iter()
        .filter(|r| classify_state(r) == ConsumeAttempt::Succeeded)
        .count()
        == 1
}

const OK: Outcome = Ok(Some(()));

fn not_success() -> Outcome {
    Err(StoreError::Unknown)
}

/// 別の接続で同じ行を更新してロックを持ち、決定（`true` = commit・`false` = rollback）を待つ。
/// ロックを取ったら `ready` を、終えたら `done` を通知する。返り値は commit が通ったか。
async fn holder(
    pool: &PgPool,
    id: &[u8],
    ready: &Notify,
    decision: oneshot::Receiver<bool>,
    done: &Notify,
) -> bool {
    let mut tx = pool.begin().await.expect("holder begin");
    assert!(update_consume(&mut tx, id).await.expect("holder update"));
    ready.notify_one();
    let commit = tokio::time::timeout(WAIT, decision)
        .await
        .expect("decision timed out")
        .expect("decision sender dropped");
    let ok = if commit {
        tx.commit().await.is_ok()
    } else {
        tx.rollback().await.expect("holder rollback");
        false
    };
    done.notify_one();
    ok
}

/// 生の更新で消費する本体。最初の失敗が `55P03` だったかを `seen_lock` に残す。
async fn lock_body(
    c: &mut PgConnection,
    id: &[u8],
    seen_lock: &Cell<bool>,
) -> Result<(), AttemptError> {
    if read_consumed(c, id).await.map_err(|e| cls(&e))? {
        return Err(reject());
    }
    match update_consume(c, id).await {
        Ok(true) => Ok(()),
        Ok(false) => Err(reject()),
        Err(e) => {
            if has_code(&e, "55P03") {
                seen_lock.set(true);
            }
            Err(cls(&e))
        }
    }
}

/// 55P03 の後の再試行の試験（A・B・C）の結果。
struct LockRun {
    outcome: Outcome,
    attempts: u32,
    sleeps: u32,
    seen_lock: bool,
}

/// `release` は 1 回目の再試行の前（sleep の直前）に 1 度だけ使う。送信 → 完了待ちの順。
async fn consume_with_lock(
    pool: &PgPool,
    id: &[u8],
    release: Option<(oneshot::Sender<bool>, bool, &Notify)>,
) -> LockRun {
    let seen = Cell::new(false);
    let sleeps = Cell::new(0u32);
    let slot = Cell::new(release);
    let run = run_tx_from_start(
        pool,
        TxIsolation::DbDefault,
        &policy(),
        async |c: &mut PgConnection| lock_body(c, id, &seen).await,
        |d| {
            sleeps.set(sleeps.get() + 1);
            let r = slot.take();
            async move {
                if let Some((tx, commit, done)) = r {
                    let _ = tx.send(commit);
                    wait(done).await;
                }
                tokio::time::sleep(d).await;
            }
        },
    )
    .await;
    let attempts = run.attempts().get();
    LockRun {
        outcome: run.into_result().map(Some),
        attempts,
        sleeps: sleeps.get(),
        seen_lock: seen.get(),
    }
}

/// シナリオ A・B: 1 回目が 55P03、再試行の前（ROLLBACK の後）に相手を commit / rollback させる。
async fn scenario_ab(pool: &PgPool, round: usize, commit: bool) {
    let id = common::rand_secret().into_bytes();
    insert_state(pool, &id).await;
    let (ready, done) = (Notify::new(), Notify::new());
    let (tx, rx) = oneshot::channel();
    let (a, b_ok) = tokio::join!(
        async {
            wait(&ready).await;
            consume_with_lock(pool, &id, Some((tx, commit, &done))).await
        },
        holder(pool, &id, &ready, rx, &done)
    );
    let tag = format!("round {round} commit={commit}");
    assert!(a.seen_lock, "{tag}: 55P03 was not injected");
    assert_eq!(a.attempts, 2, "{tag}");
    assert_eq!(a.sleeps, 1, "{tag}");
    assert!(is_consumed(pool, &id).await, "{tag}");
    if commit {
        assert!(b_ok, "{tag}");
        assert!(
            matches!(
                a.outcome,
                Err(StoreError::Rejected(Rejection::AlreadyConsumed))
            ),
            "{tag}: A not rejected"
        );
        assert!(exactly_one_success(&[&a.outcome, &OK]), "{tag}");
    } else {
        assert!(!b_ok, "{tag}");
        assert!(exactly_one_success(&[&a.outcome, &not_success()]), "{tag}");
    }
}

/// シナリオ C: 55P03 が続き、上限に達する。
async fn scenario_c(pool: &PgPool, round: usize) {
    let id = common::rand_secret().into_bytes();
    insert_state(pool, &id).await;
    let (ready, done) = (Notify::new(), Notify::new());
    let (tx, rx) = oneshot::channel();
    let (a, b_ok) = tokio::join!(
        async {
            wait(&ready).await;
            let a = consume_with_lock(pool, &id, None).await;
            let _ = tx.send(true);
            a
        },
        holder(pool, &id, &ready, rx, &done)
    );
    assert!(a.seen_lock, "round {round}: 55P03 was not injected");
    assert!(
        matches!(a.outcome, Err(StoreError::Retryable)),
        "round {round}"
    );
    assert_eq!(a.attempts, MAX_ATTEMPTS, "round {round}");
    assert_eq!(a.sleeps, MAX_ATTEMPTS - 1, "round {round}");
    assert!(b_ok && is_consumed(pool, &id).await, "round {round}");
    assert!(exactly_one_success(&[&a.outcome, &OK]), "round {round}");
}

/// 25P02 を起こす: 失敗した文の後の次の文。受けた誤りが 25P02 だったかを返す。
async fn trigger_aborted(c: &mut PgConnection) -> (sqlx::Error, bool) {
    let e = sqlx::query("SELECT 1")
        .execute(c)
        .await
        .expect_err("statement after failure must hit the aborted state");
    let ok = has_code(&e, "25P02");
    (e, ok)
}

/// 単発の消費（相手役）。
async fn plain_consume(pool: &PgPool, id: &[u8]) -> Outcome {
    run_tx_from_start(
        pool,
        TxIsolation::DbDefault,
        &policy(),
        async |c: &mut PgConnection| {
            if read_consumed(c, id).await.map_err(|e| cls(&e))? {
                return Err(reject());
            }
            if update_consume(c, id).await.map_err(|e| cls(&e))? {
                Ok(())
            } else {
                Err(reject())
            }
        },
        |d| tokio::time::sleep(d),
    )
    .await
    .into_result()
    .map(Some)
}

/// シナリオ D: 元の誤りが 55P03 の 25P02。ROLLBACK の後に分類し直し、再試行する。
async fn scenario_d(pool: &PgPool, round: usize) {
    let id = common::rand_secret().into_bytes();
    insert_state(pool, &id).await;
    let (ready, done) = (Notify::new(), Notify::new());
    let (tx, rx) = oneshot::channel();
    let n = Cell::new(0u32);
    let (seen_lock, seen_aborted) = (Cell::new(false), Cell::new(false));
    let leftover = Cell::new(-1i64);
    let slot = Cell::new(Some(tx));
    let (a, b_ok) = tokio::join!(
        async {
            wait(&ready).await;
            let run = run_tx_from_start(
                pool,
                TxIsolation::DbDefault,
                &policy(),
                async |c: &mut PgConnection| {
                    n.set(n.get() + 1);
                    if n.get() > 1 {
                        return lock_body(c, &id, &seen_lock).await;
                    }
                    let origin = update_consume(c, &id).await.expect_err("lock timeout");
                    seen_lock.set(has_code(&origin, "55P03"));
                    let (e, ok) = trigger_aborted(c).await;
                    seen_aborted.set(ok);
                    Err(cls(&e).with_origin(Some(&origin)))
                },
                |d| {
                    let t = slot.take();
                    let (leftover, done) = (&leftover, &done);
                    async move {
                        // ROLLBACK の後: 中断したままの接続が残っていない。
                        leftover.set(aborted_sessions(pool).await);
                        if let Some(t) = t {
                            let _ = t.send(true);
                            wait(done).await;
                        }
                        tokio::time::sleep(d).await;
                    }
                },
            )
            .await;
            let attempts = run.attempts().get();
            (run.into_result().map(Some), attempts)
        },
        holder(pool, &id, &ready, rx, &done)
    );
    let ((outcome, attempts), tag) = (a, format!("D round {round}"));
    assert!(seen_lock.get() && seen_aborted.get(), "{tag}: not injected");
    assert_eq!(
        leftover.get(),
        0,
        "{tag}: aborted session left after rollback"
    );
    assert_eq!(attempts, 2, "{tag}");
    assert!(
        matches!(
            outcome,
            Err(StoreError::Rejected(Rejection::AlreadyConsumed))
        ),
        "{tag}"
    );
    assert!(b_ok && exactly_one_success(&[&outcome, &OK]), "{tag}");
}

/// シナリオ E: 元の誤りが 40001 の 25P02。再試行し、成功は相手の 1 件だけ。
async fn scenario_e(pool: &PgPool, round: usize) {
    let id = common::rand_secret().into_bytes();
    insert_state(pool, &id).await;
    let (read, done) = (Notify::new(), Notify::new());
    let n = Cell::new(0u32);
    let (seen_origin, seen_aborted) = (Cell::new(false), Cell::new(false));
    let (a, b) = tokio::join!(
        async {
            let run = run_tx_from_start(
                pool,
                TxIsolation::Serializable,
                &policy(),
                async |c: &mut PgConnection| {
                    n.set(n.get() + 1);
                    let seen = read_consumed(c, &id).await.map_err(|e| cls(&e))?;
                    if n.get() > 1 {
                        return if seen { Err(reject()) } else { Ok(()) };
                    }
                    read.notify_one();
                    wait(&done).await;
                    let origin = update_consume(c, &id).await.expect_err("serialization");
                    seen_origin.set(has_code(&origin, "40001"));
                    let (e, ok) = trigger_aborted(c).await;
                    seen_aborted.set(ok);
                    Err(cls(&e).with_origin(Some(&origin)))
                },
                |d| tokio::time::sleep(d),
            )
            .await;
            let attempts = run.attempts().get();
            (run.into_result().map(Some), attempts)
        },
        async {
            wait(&read).await;
            let b = plain_consume(pool, &id).await;
            done.notify_one();
            b
        }
    );
    let ((outcome, attempts), tag) = (a, format!("E round {round}"));
    assert!(
        seen_origin.get() && seen_aborted.get(),
        "{tag}: not injected"
    );
    assert_eq!(attempts, 2, "{tag}");
    assert!(
        matches!(
            outcome,
            Err(StoreError::Rejected(Rejection::AlreadyConsumed))
        ),
        "{tag}"
    );
    assert!(exactly_one_success(&[&outcome, &b]), "{tag}");
}

/// シナリオ F: 元の誤りが対象外（23505）または渡さない 25P02。再試行せず、誤りを変えない。
async fn scenario_f(pool: &PgPool, round: usize, pass_origin: bool) {
    let id = common::rand_secret().into_bytes();
    insert_state(pool, &id).await;
    let n = Cell::new(0u32);
    let sleeps = Cell::new(0u32);
    let (seen_origin, seen_aborted) = (Cell::new(false), Cell::new(false));
    let run = run_tx_from_start(
        pool,
        TxIsolation::DbDefault,
        &policy(),
        async |c: &mut PgConnection| -> Result<(), AttemptError> {
            n.set(n.get() + 1);
            let origin = sqlx::query(
                "INSERT INTO webauthn_states (state_id, expires_at_ms, payload) VALUES ($1, $2, $3)",
            )
            .bind(&id)
            .bind(i64::MAX)
            .bind(vec![1u8])
            .execute(&mut *c)
            .await
            .expect_err("duplicate key");
            seen_origin.set(has_code(&origin, "23505"));
            let (e, ok) = trigger_aborted(c).await;
            seen_aborted.set(ok);
            let err = cls(&e);
            Err(if pass_origin { err.with_origin(Some(&origin)) } else { err.with_origin(None) })
        },
        |d| {
            sleeps.set(sleeps.get() + 1);
            tokio::time::sleep(d)
        },
    )
    .await;
    let tag = format!("F round {round} origin={pass_origin}");
    assert!(
        seen_origin.get() && seen_aborted.get(),
        "{tag}: not injected"
    );
    assert_eq!(
        (run.attempts().get(), sleeps.get(), n.get()),
        (1, 0, 1),
        "{tag}"
    );
    assert!(
        matches!(run.into_result(), Err(StoreError::Unknown)),
        "{tag}"
    );
    assert!(!is_consumed(pool, &id).await, "{tag}: A consumed");
    let b = plain_consume(pool, &id).await;
    assert!(exactly_one_success(&[&not_success(), &b]), "{tag}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb29_audb31_lock_timeout_and_aborted_injection() {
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
        .ssl_mode(PgSslMode::Require)
        .options([("lock_timeout", "200ms")]);
    let pool = PgPoolOptions::new()
        .max_connections(6)
        .connect_with(opts)
        .await
        .expect("connect");
    install_webauthn_state_schema(&pool).await.expect("schema");

    for round in 0..ROUNDS {
        scenario_ab(&pool, round, true).await;
        scenario_ab(&pool, round, false).await;
        scenario_c(&pool, round).await;
        scenario_d(&pool, round).await;
        scenario_e(&pool, round).await;
        scenario_f(&pool, round, true).await;
        scenario_f(&pool, round, false).await;
    }
    drop(running);
}
