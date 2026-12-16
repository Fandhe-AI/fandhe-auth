//! `53300`（接続数の上限）の間隔を空けた再接続の注入の試験（TASK-605 6/8。AUDB-29・AUDB-31・AUDB-32）。
//! Docker が要るので `#[ignore]`。参照実装での合格で、組込み先の合格にも AUDB-29・AUDB-31・AUDB-32 の確定にも数えない（ACPT-7）。
//!
//! 注入: 超ユーザーでないロールに `CONNECTION LIMIT 1` を付け、枠を持つ接続を開いたまま 2 本目を張って起こす。
//! プールは `53300` を隠すので、プールを使わず接続を直に作る。注入できなかった回は不合格にする（AUDB-6）。
//! 値（総数・間隔・倍率・上限・回数）は試験の値で、要件の値ではない（AUDB-23）。
//! SQLSTATE の文字列は外へ出さず `bool` だけ持つ。ロールのパスワードは実行のたびに作る（SECR-23）。

use std::cell::Cell;
use std::time::Duration;

use fandhe_auth_adapter_pg::{
    AttemptError, ReconnectPolicy, RetryPolicy, TxIsolation, install_webauthn_state_schema,
    run_tx_reconnecting,
};
use fandhe_auth_core::db_contract::{Rejection, StoreError};
use fandhe_auth_db_tests::contract::consume_once::{ConsumeAttempt, classify_state};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{Connection, PgConnection, PgPool};

mod common;

const ROUNDS: usize = 5;
const FREE_CONNECTS: u32 = 10;
const FREE_FIRST_MS: u64 = 5;
const STUCK_CONNECTS: u32 = 4;
const STUCK_FIRST_MS: u64 = 2;
const GROWTH: u32 = 2;
const MAX_MS: u64 = 40;
const STUCK_MAX_MS: u64 = 5;

type Outcome = Result<Option<()>, StoreError>;

fn nz(n: u32) -> std::num::NonZeroU32 {
    n.try_into().expect("non-zero")
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn has_code(e: &sqlx::Error, want: &str) -> bool {
    e.as_database_error()
        .and_then(|d| d.code())
        .is_some_and(|c| c == want)
}

/// 設定の規則とは別に、試験の側で書いた期待の列（`first` から倍々、`max` で頭打ち）。
fn expected(first: u64, max: u64, n: usize) -> Vec<Duration> {
    let mut v = Vec::new();
    let mut d = first.min(max);
    for _ in 0..n {
        v.push(ms(d));
        d = (d * u64::from(GROWTH)).min(max);
    }
    v
}

fn cls(e: &sqlx::Error) -> AttemptError {
    AttemptError::from_sqlx(e, StoreError::Unknown)
}

fn reject() -> AttemptError {
    AttemptError::not_retried(StoreError::Rejected(Rejection::AlreadyConsumed))
}

async fn consume_body(c: &mut PgConnection, id: &[u8]) -> Result<(), AttemptError> {
    let r: Option<i32> = sqlx::query_scalar(concat!(
        "UPDATE webauthn_states SET consumed = TRUE ",
        "WHERE state_id = $1 AND consumed = FALSE RETURNING 1"
    ))
    .bind(id)
    .fetch_optional(&mut *c)
    .await
    .map_err(|e| cls(&e))?;
    r.map(|_| ()).ok_or_else(reject)
}

const CREATE_ROLE_SQL: &str = "DO $$ BEGIN \
    EXECUTE format('CREATE ROLE %I LOGIN NOSUPERUSER CONNECTION LIMIT 1 PASSWORD %L', \
        current_setting('rc.role'), current_setting('rc.pw')); \
    EXECUTE format('GRANT SELECT, UPDATE ON webauthn_states TO %I', current_setting('rc.role')); \
    END $$";

const DROP_ROLE_SQL: &str = "DO $$ BEGIN \
    EXECUTE format('REVOKE ALL ON webauthn_states FROM %I', current_setting('rc.role')); \
    EXECUTE format('DROP ROLE %I', current_setting('rc.role')); \
    END $$";

async fn set_role_params(c: &mut PgConnection, role: &str, pw: &str) {
    sqlx::query("SELECT set_config('rc.role', $1, false), set_config('rc.pw', $2, false)")
        .bind(role)
        .bind(pw)
        .execute(&mut *c)
        .await
        .expect("set_config");
}

async fn clear_role_params(c: &mut PgConnection) {
    sqlx::query("SELECT set_config('rc.role', '', false), set_config('rc.pw', '', false)")
        .execute(&mut *c)
        .await
        .expect("clear_config");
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

/// 前の接続の終了が反映されるまで、枠が空くのを待って枠を持つ接続を開く。
async fn open_holder(opts: &PgConnectOptions) -> PgConnection {
    for _ in 0..100 {
        if let Ok(c) = PgConnection::connect_with(opts).await {
            return c;
        }
        tokio::time::sleep(ms(20)).await;
    }
    panic!("holder could not take the only slot");
}

fn exactly_one_success(outcomes: &[&Outcome]) -> bool {
    outcomes
        .iter()
        .filter(|r| classify_state(r) == ConsumeAttempt::Succeeded)
        .count()
        == 1
}

struct Run {
    outcome: Outcome,
    attempts: u32,
    reconnects: u32,
    connects: u32,
    seen_limit: bool,
    body_runs: u32,
    retry_sleeps: u32,
    sleeps: Vec<Duration>,
}

#[derive(Clone, Copy, PartialEq)]
enum Release {
    /// 1 回目の再接続の待ちの中で、枠を持つ接続を閉じる。
    Free,
    /// 枠を持つ接続を閉じる前に、相手が同じ行を消費する。
    PeerConsumesThenFree,
    /// 閉じない。
    Never,
}

async fn scenario(pool: &PgPool, lim: &PgConnectOptions, rel: Release) -> (Run, Vec<u8>) {
    let id = common::rand_secret().into_bytes();
    insert_state(pool, &id).await;
    let holder = Cell::new(Some(open_holder(lim).await));
    let (connects, first_53300) = (Cell::new(0u32), Cell::new(None::<bool>));
    let (body_runs, retry_sleeps) = (Cell::new(0u32), Cell::new(0u32));
    let sleeps = std::cell::RefCell::new(Vec::new());
    let (first, max, total) = if rel == Release::Never {
        (STUCK_FIRST_MS, STUCK_MAX_MS, STUCK_CONNECTS)
    } else {
        (FREE_FIRST_MS, MAX_MS, FREE_CONNECTS)
    };
    let rp = ReconnectPolicy::new(nz(total), ms(first), nz(GROWTH), ms(max));
    let policy = RetryPolicy::new(nz(3), ms(1));
    let idr = &id;
    let run = run_tx_reconnecting(
        || {
            connects.set(connects.get() + 1);
            let first_53300 = &first_53300;
            async move {
                let r = PgConnection::connect_with(lim).await;
                if let Err(e) = &r
                    && first_53300.get().is_none()
                {
                    first_53300.set(Some(has_code(e, "53300")));
                }
                r
            }
        },
        &rp,
        TxIsolation::DbDefault,
        &policy,
        async |c: &mut PgConnection| {
            body_runs.set(body_runs.get() + 1);
            consume_body(c, idr).await
        },
        |_| {
            retry_sleeps.set(retry_sleeps.get() + 1);
            async {}
        },
        |d| {
            sleeps.borrow_mut().push(d);
            let h = if rel == Release::Never {
                None
            } else {
                holder.take()
            };
            async move {
                if let Some(h) = h {
                    if rel == Release::PeerConsumesThenFree {
                        let r = sqlx::query(concat!(
                            "UPDATE webauthn_states SET consumed = TRUE ",
                            "WHERE state_id = $1 AND consumed = FALSE"
                        ))
                        .bind(idr)
                        .execute(pool)
                        .await
                        .expect("peer consume");
                        assert_eq!(r.rows_affected(), 1, "peer must consume first");
                    }
                    let _ = h.close().await;
                }
                tokio::time::sleep(d).await;
            }
        },
    )
    .await;
    let attempts = run.attempts().get();
    let reconnects = run.reconnects();
    let outcome = run.into_result().map(Some);
    if let Some(h) = holder.take() {
        let _ = h.close().await;
    }
    (
        Run {
            outcome,
            attempts,
            reconnects,
            connects: connects.get(),
            seen_limit: first_53300.get() == Some(true),
            body_runs: body_runs.get(),
            retry_sleeps: retry_sleeps.get(),
            sleeps: sleeps.into_inner(),
        },
        id,
    )
}

async fn r1(pool: &PgPool, lim: &PgConnectOptions, round: usize) {
    let (a, id) = scenario(pool, lim, Release::Free).await;
    let t = format!("R1 round {round}");
    assert!(a.seen_limit, "{t}: 53300 was not injected");
    assert!(a.reconnects >= 1, "{t}");
    assert_eq!((a.attempts, a.retry_sleeps, a.body_runs), (1, 0, 1), "{t}");
    assert_eq!(
        a.sleeps,
        expected(FREE_FIRST_MS, MAX_MS, a.sleeps.len()),
        "{t}"
    );
    assert_eq!(a.sleeps.len(), a.reconnects as usize, "{t}");
    assert!(is_consumed(pool, &id).await, "{t}");
    assert!(exactly_one_success(&[&a.outcome]), "{t}");
}

async fn r2(pool: &PgPool, lim: &PgConnectOptions, round: usize) {
    let (a, id) = scenario(pool, lim, Release::PeerConsumesThenFree).await;
    let t = format!("R2 round {round}");
    assert!(a.seen_limit, "{t}: 53300 was not injected");
    assert_eq!((a.attempts, a.retry_sleeps, a.body_runs), (1, 0, 1), "{t}");
    assert!(
        matches!(
            a.outcome,
            Err(StoreError::Rejected(Rejection::AlreadyConsumed))
        ),
        "{t}: not rejected"
    );
    assert!(is_consumed(pool, &id).await, "{t}");
    let peer: Outcome = Ok(Some(()));
    assert!(exactly_one_success(&[&a.outcome, &peer]), "{t}");
}

async fn r3(pool: &PgPool, lim: &PgConnectOptions, round: usize) {
    let (a, id) = scenario(pool, lim, Release::Never).await;
    let t = format!("R3 round {round}");
    assert!(a.seen_limit, "{t}: 53300 was not injected");
    assert!(matches!(a.outcome, Err(StoreError::Retryable)), "{t}");
    assert_eq!(a.connects, STUCK_CONNECTS, "{t}");
    assert_eq!((a.attempts, a.retry_sleeps, a.body_runs), (1, 0, 0), "{t}");
    let want = expected(STUCK_FIRST_MS, STUCK_MAX_MS, (STUCK_CONNECTS - 1) as usize);
    assert_eq!(a.sleeps, want, "{t}");
    assert!(!is_consumed(pool, &id).await, "{t}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb31_audb32_connection_limit_reconnect_injection() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");
    let base = PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .database(&ep.dbname)
        .ssl_mode(PgSslMode::Require);
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect_with(
            base.clone()
                .username(&ep.user)
                .password(ep.password.expose()),
        )
        .await
        .expect("connect");
    install_webauthn_state_schema(&pool).await.expect("schema");

    // ロール名とパスワードは SQL に埋め込まず、set_config の束縛で渡して静的な DO ブロックが
    // format の %I・%L で組み立てる（AUDB-43）。値は実行のたびに作る。
    let role = format!("rc_{}", &common::rand_secret()[..16]);
    let pw = SecretString::new(common::rand_secret());
    let mut admin = pool.acquire().await.expect("acquire");
    set_role_params(&mut admin, &role, pw.expose()).await;
    sqlx::query(CREATE_ROLE_SQL)
        .execute(&mut *admin)
        .await
        .expect("role");
    let lim = base.username(&role).password(pw.expose());

    for round in 0..ROUNDS {
        r1(&pool, &lim, round).await;
        r2(&pool, &lim, round).await;
        r3(&pool, &lim, round).await;
    }

    // ロールの接続が全て終わるのを待ってから消す。
    let _ = open_holder(&lim).await.close().await;
    sqlx::query(DROP_ROLE_SQL)
        .execute(&mut *admin)
        .await
        .expect("drop role");
    clear_role_params(&mut admin).await;
    drop(running);
}
