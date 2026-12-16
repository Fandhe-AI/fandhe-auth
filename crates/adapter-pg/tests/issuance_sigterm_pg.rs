//! 発行の途中で発行しているプロセスに SIGTERM を送っても、行はあるのに記録が無い発行が残らないことの確かめ
//! （TASK-480 3/6。AAUD-9・AUDB-52・HOST-11）。Docker が要るので `#[ignore]`。
//!
//! 子プロセスは、この試験のバイナリを引数付きで起動し直したもの（`issuance_stop_child`）。止める位置は
//! 試験の DDL（trigger と advisory lock）だけで決め、本番の経路に切り替えの口を作らない（DPOL-30〜32）。
//! 子の接続だけが止まり、親の準備・再試行は止まらない。接続設定と seed は stdin の 1 行で渡す（SECR-6・SECR-10）。
//! 子に signal の handler は無く、既定の終了だけを試す。組込み先の graceful な停止は範囲外（`TODO(TASK-716)`）。
//! 回転にはアクセストークンの行が無い（契約の外）ので、回転の試験はその行の証拠にならない。
//! 参照実装での合格で、組込み先の合格・`AAUD-9` の確定に数えない（ACPT-7）。回数は試験の条件で要件の値ではない。
#![cfg(unix)]

mod common;

use std::time::{Duration, Instant, SystemTime};

use common::issuance_same_tx::{
    auth_code_records_without_issue, auth_code_same_tx_triples, auth_code_unrecorded_issues,
    refresh_rows_and_issuance_records, refresh_tip_count, refresh_tip_same_tx_records,
};
use common::issuance_stop::{
    AFTER_RETURN, EXPIRES_MS, POINTS, Route, derive, hold, install_stop_points, prepare, release,
    run_issuance_child, run_op, set_point, spawn_child, wait_backends_gone, wait_parked,
};
use common::{rand_secret, sha256};
use fandhe_auth_adapter_pg::{
    install_auth_code_schema, install_session_schema, install_token_schema,
};
use fandhe_auth_it_harness::fault::FaultTimeline;
use fandhe_auth_it_harness::{
    Database, DatabaseConfig, DatabaseEndpoint, Harness, HarnessConfig, RunningHarness,
};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

/// 子の試験名。argv にこの名前があるときだけ子として動く。
const CHILD_NAME: &str = "issuance_stop_child";
/// 時点ごとの試行回数（試験の条件で要件の値ではない。THRT-29）。
const TRIALS: u32 = 50;
/// 止まる・終わる・消えるのを待つ上限（試験の値）。
const WAIT: Duration = Duration::from_secs(30);

/// 子の入口。親が引数付きで起動し直したときだけ動く。
#[test]
#[ignore = "child entry: spawned by the parent test"]
fn issuance_stop_child() {
    run_issuance_child(CHILD_NAME);
}

async fn start() -> (RunningHarness, PgPool, DatabaseEndpoint) {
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
    install_stop_points(&pool).await;
    (running, pool, ep)
}

/// 1 試行の前後で比べる状態。件数だけを持つ（値・jti・ハッシュは持たない。SECR-23）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct State {
    rows: i64,
    recs: i64,
    spent: bool,
}

async fn state(pool: &PgPool, route: Route, seed: &str) -> State {
    match route {
        Route::Exchange => {
            let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_code_issued_tokens")
                .fetch_one(pool)
                .await
                .expect("issued");
            let recs: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM auth_code_change_records WHERE kind = 'issuance'",
            )
            .fetch_one(pool)
            .await
            .expect("records");
            let spent: bool =
                sqlx::query_scalar("SELECT consumed FROM auth_codes WHERE code_sha256 = $1")
                    .bind(sha256(&derive(seed, "code")))
                    .fetch_one(pool)
                    .await
                    .expect("consumed");
            State { rows, recs, spent }
        }
        Route::Rotate => {
            let (rows, recs) = refresh_rows_and_issuance_records(pool).await;
            let spent: bool = sqlx::query_scalar(
                "SELECT consumed_at_ms IS NOT NULL FROM refresh_tokens WHERE refresh_sha256 = $1",
            )
            .bind(sha256(&derive(seed, "cur")))
            .fetch_one(pool)
            .await
            .expect("spent");
            State { rows, recs, spent }
        }
    }
}

fn done(before: State) -> State {
    State {
        rows: before.rows + 1,
        recs: before.recs + 1,
        spent: true,
    }
}

/// 表全体の不変条件。行はあるのに記録が無い発行・記録はあるのに行が無い発行が 0 件。
async fn assert_no_unrecorded(pool: &PgPool, route: Route, prepared: i64, ctx: &str) {
    match route {
        Route::Exchange => {
            assert_eq!(
                auth_code_unrecorded_issues(pool).await,
                0,
                "{ctx}: unrecorded"
            );
            assert_eq!(
                auth_code_records_without_issue(pool).await,
                0,
                "{ctx}: no row"
            );
        }
        Route::Rotate => {
            // 準備の行（記録なし）を除くと、行と記録は同数。
            let (rows, recs) = refresh_rows_and_issuance_records(pool).await;
            assert_eq!(
                (rows - prepared, recs),
                (recs, recs),
                "{ctx}: rows vs records"
            );
        }
    }
}

/// 1 試行。止めた点で SIGTERM を送り、子の接続が消えた後に数える。commit された発行なら true。
async fn trial(
    pool: &PgPool,
    ep: &DatabaseEndpoint,
    route: Route,
    point: &str,
    prepared: i64,
) -> bool {
    let ctx = format!("{route:?} {point} #{prepared}");
    let seed = SecretString::new(rand_secret());
    prepare(pool, route, seed.expose()).await;
    let before = state(pool, route, seed.expose()).await;
    assert!(!before.spent, "{ctx}: prepared state");

    let trigger = point != AFTER_RETURN;
    let mut lock = pool.acquire().await.expect("acquire");
    if trigger {
        set_point(pool, point, true).await;
        hold(&mut lock).await;
    }
    let mut child = spawn_child(CHILD_NAME, ep, route, &seed);

    // 止まったことを確かめる。確かめられない試行は失敗で、数に入れない。
    if trigger {
        assert!(wait_parked(pool, WAIT).await, "{ctx}: child did not park");
    } else {
        assert_eq!(
            child.wait_outcome(WAIT).await,
            Some(true),
            "{ctx}: no return"
        );
    }

    let mut tl = FaultTimeline::start(Instant::now(), SystemTime::now()).expect("timeline");
    child.handle.sigterm(&mut tl).expect("sigterm");
    let exit = child.handle.wait_exit(WAIT).expect("child exits");
    assert_eq!((exit.signal, exit.code), (Some(15), None), "{ctx}: exit");
    child.close_stdin();
    child.join_reader();

    // lock を解き、子の接続が消えてから数える。
    if trigger {
        release(&mut lock).await;
        assert_eq!(
            child.flags(),
            (false, false),
            "{ctx}: child passed the stop"
        );
    }
    drop(lock);
    assert!(
        wait_backends_gone(pool, WAIT).await,
        "{ctx}: backend remains"
    );
    if trigger {
        set_point(pool, point, false).await;
    }

    let after = state(pool, route, seed.expose()).await;
    let committed = match point {
        "at_commit" => {
            assert!(after == before || after == done(before), "{ctx}: {after:?}");
            after.spent
        }
        AFTER_RETURN => {
            assert_eq!(after, done(before), "{ctx}");
            true
        }
        _ => {
            assert_eq!(after, before, "{ctx}: something committed");
            false
        }
    };
    let prepared_now = prepared;
    assert_no_unrecorded(pool, route, prepared_now, &ctx).await;

    // 陽性の証拠: 何も commit されなかった入力は、同じ入力でもう一度成功する。
    if !committed {
        assert!(run_op(pool, route, seed.expose()).await, "{ctx}: retry");
        assert_eq!(
            state(pool, route, seed.expose()).await,
            done(before),
            "{ctx}: retry state"
        );
        assert_no_unrecorded(pool, route, prepared_now, &ctx).await;
    }
    committed
}

/// 対照: 点を有効にしても lock を取らなければ止まらず、子は返って正常に終わる。
async fn control(pool: &PgPool, ep: &DatabaseEndpoint, route: Route, prepared: i64) {
    let ctx = format!("{route:?} control");
    let seed = SecretString::new(rand_secret());
    prepare(pool, route, seed.expose()).await;
    let before = state(pool, route, seed.expose()).await;
    set_point(pool, "after_issue", true).await;
    let mut child = spawn_child(CHILD_NAME, ep, route, &seed);
    assert_eq!(
        child.wait_outcome(WAIT).await,
        Some(true),
        "{ctx}: no return"
    );
    child.close_stdin();
    let exit = child.handle.wait_exit(WAIT).expect("child exits");
    assert_eq!((exit.signal, exit.code), (None, Some(0)), "{ctx}: exit");
    child.join_reader();
    assert!(
        wait_backends_gone(pool, WAIT).await,
        "{ctx}: backend remains"
    );
    set_point(pool, "after_issue", false).await;
    assert_eq!(
        state(pool, route, seed.expose()).await,
        done(before),
        "{ctx}"
    );
    assert_no_unrecorded(pool, route, prepared, &ctx).await;
}

async fn run_route(route: Route) {
    let (running, pool, ep) = start().await;
    let mut prepared: i64 = 0;
    prepared += 1;
    control(&pool, &ep, route, prepared).await;
    let mut verified = 0i64;
    for point in POINTS.into_iter().chain([AFTER_RETURN]) {
        let mut ok = 0u32;
        let mut committed = 0u32;
        for _ in 0..TRIALS {
            prepared += 1;
            committed += u32::from(trial(&pool, &ep, route, point, prepared).await);
            ok += 1;
        }
        // 確かめた試行が時点ごとに 50 回以上。
        assert!(ok >= TRIALS, "{route:?} {point}: verified trials");
        verified += i64::from(ok);
        println!("{route:?} point={point} verified={ok} committed={committed}");
    }
    let total = verified + 1;
    assert_eq!(total, prepared);

    // 全試行が終わった後の表全体の数え。どの発行も行と記録が同じトランザクションにある。
    match route {
        Route::Exchange => {
            let issued: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_code_issued_tokens")
                .fetch_one(&pool)
                .await
                .expect("issued");
            assert_eq!(issued, total);
            assert_eq!(auth_code_unrecorded_issues(&pool).await, 0);
            assert_eq!(auth_code_records_without_issue(&pool).await, 0);
            assert_eq!(auth_code_same_tx_triples(&pool).await, total);

            // 陰性対照: 記録を伴わない別のトランザクションで発行物だけを足すと、数えに出る。
            let seed = rand_secret();
            prepare(&pool, route, &seed).await;
            sqlx::query(concat!(
                "INSERT INTO auth_code_issued_tokens (code_sha256, refresh_sha256, access_jti, ",
                "refresh_expires_at_ms, access_expires_at_ms) VALUES ($1, $2, $3, $4, $4)",
            ))
            .bind(sha256(&derive(&seed, "code")))
            .bind(sha256(&rand_secret()))
            .bind(sha256(&rand_secret())[..24].to_vec())
            .bind(EXPIRES_MS)
            .execute(&pool)
            .await
            .expect("bare insert");
            assert_eq!(auth_code_unrecorded_issues(&pool).await, 1);
        }
        Route::Rotate => {
            let (rows, recs) = refresh_rows_and_issuance_records(&pool).await;
            assert_eq!((rows - total, recs), (total, total));
            assert_eq!(refresh_tip_count(&pool).await, total);
            assert_eq!(refresh_tip_same_tx_records(&pool).await, total);

            // 陰性対照: 記録を伴わない別のトランザクションの先頭の行は、同じトランザクションの記録を持たない。
            let lineage: i64 = sqlx::query_scalar(
                "INSERT INTO refresh_lineages DEFAULT VALUES RETURNING lineage_id",
            )
            .fetch_one(&pool)
            .await
            .expect("lineage");
            sqlx::query(
                "INSERT INTO refresh_tokens (refresh_sha256, jti, lineage_id, expires_at_ms) VALUES ($1, $2, $3, $4)",
            )
            .bind(sha256(&rand_secret()))
            .bind(sha256(&rand_secret())[..16].to_vec())
            .bind(lineage)
            .bind(EXPIRES_MS)
            .execute(&pool)
            .await
            .expect("bare insert");
            assert_eq!(refresh_tip_count(&pool).await, total + 1);
            assert_eq!(refresh_tip_same_tx_records(&pool).await, total);
        }
    }

    pool.close().await;
    running.stop().expect("stops");
}

/// 交換の途中（消費の後・行の前、行の後・記録の前、記録の後、commit の処理の中、応答の後）で SIGTERM を送る。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn exchange_sigterm_at_each_point_leaves_no_unrecorded_issuance() {
    run_route(Route::Exchange).await;
}

/// 回転の途中の同じ 5 時点で SIGTERM を送る（アクセストークンの行は契約の外）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn rotation_sigterm_at_each_point_leaves_no_unrecorded_issuance() {
    run_route(Route::Rotate).await;
}
