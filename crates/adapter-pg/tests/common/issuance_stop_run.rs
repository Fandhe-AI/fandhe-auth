//! 発行の途中で止める試験（SIGTERM・SIGKILL）の駆動部（試験専用。TASK-480 3/6・4/6。AAUD-9・AUDB-52・HOST-11）。
//!
//! signal 以外は共通。止める位置は試験の DDL だけで決め、本番の経路に切り替えの口を作らない（DPOL-30〜32）。
//! 出力は印と件数だけで、値・jti・ハッシュを出さない（SECR-23・AAUD-30）。

use std::time::{Duration, Instant, SystemTime};

use super::issuance_double::{
    exchange_double_sessions, exchange_session_counts, rotate_double_lineages,
    rotate_lineage_counts,
};
use super::issuance_same_tx::{
    auth_code_records_without_issue, auth_code_same_tx_triples, auth_code_unrecorded_issues,
    refresh_row_has_one_same_tx_record, refresh_rows_and_issuance_records, refresh_tip_count,
    refresh_tip_same_tx_records,
};
use super::issuance_stop::{
    AFTER_RETURN, EXPIRES_MS, POINTS, Route, derive, hold, install_stop_points, prepare, release,
    run_op, set_point, spawn_child, wait_backends_gone, wait_parked,
};
use super::{rand_secret, sha256};
use fandhe_auth_adapter_pg::{
    install_auth_code_schema, install_session_schema, install_token_schema,
};
use fandhe_auth_it_harness::fault::{FaultTimeline, InstanceFaultHandle};
use fandhe_auth_it_harness::{
    Database, DatabaseConfig, DatabaseEndpoint, Harness, HarnessConfig, RunningHarness,
};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

/// 子へ送る signal。SIGKILL は捕まえられず、子は後片付けをしないで終わる。
#[derive(Clone, Copy, Debug)]
pub enum StopSignal {
    Term,
    Kill,
}

impl StopSignal {
    fn send(self, handle: &mut InstanceFaultHandle, tl: &mut FaultTimeline) {
        match self {
            Self::Term => handle.sigterm(tl).expect("sigterm"),
            Self::Kill => handle.sigkill(tl).expect("sigkill"),
        }
    }

    fn expected_signal(self) -> i32 {
        match self {
            Self::Term => 15,
            Self::Kill => 9,
        }
    }
}

/// 時点ごとの試行回数（試験の条件で要件の値ではない。THRT-29）。
const TRIALS: u32 = 50;
/// 止まる・終わる・消えるのを待つ上限（試験の値）。
const WAIT: Duration = Duration::from_secs(30);

pub async fn start() -> (RunningHarness, PgPool, DatabaseEndpoint) {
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

/// 1 試行。止めた点で signal を送り、子の接続が消えた後に数える。commit された発行なら true。
async fn trial(
    signal: StopSignal,
    child_name: &str,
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
    let mut child = spawn_child(child_name, ep, route, &seed);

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
    signal.send(&mut child.handle, &mut tl);
    let exit = child.handle.wait_exit(WAIT).expect("child exits");
    assert_eq!(
        (exit.signal, exit.code),
        (Some(signal.expected_signal()), None),
        "{ctx}: exit"
    );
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
    assert_no_unrecorded(pool, route, prepared, &ctx).await;
    if route == Route::Rotate {
        // トークン単位: この試行の新しい refresh の行があるなら、記録がちょうど 1 件ある。
        assert!(
            refresh_row_has_one_same_tx_record(pool, &sha256(&derive(seed.expose(), "next"))).await,
            "{ctx}: token without record"
        );
    }

    // 陽性の証拠: 何も commit されなかった入力は、同じ入力でもう一度成功する。
    if !committed {
        assert!(run_op(pool, route, seed.expose()).await, "{ctx}: retry");
        assert_eq!(
            state(pool, route, seed.expose()).await,
            done(before),
            "{ctx}: retry state"
        );
        assert_no_unrecorded(pool, route, prepared, &ctx).await;
    }
    // AVLB-33: 出し直しの後も、この試行のセッション・系列に二重の発行が無い。
    match route {
        Route::Exchange => {
            let (ev, rf, ac) =
                exchange_session_counts(pool, &sha256(&derive(seed.expose(), "code"))).await;
            assert!(
                ev <= 1 && rf <= 1 && ac <= 1,
                "{ctx}: double issue (exchange)"
            );
        }
        Route::Rotate => {
            let (ev, rows) =
                rotate_lineage_counts(pool, &sha256(&derive(seed.expose(), "cur"))).await;
            assert!(ev <= 1 && rows <= 1, "{ctx}: double issue (rotate)");
        }
    }
    committed
}

/// 対照: 点を有効にしても lock を取らなければ止まらず、子は返って正常に終わる。
async fn control(
    child_name: &str,
    pool: &PgPool,
    ep: &DatabaseEndpoint,
    route: Route,
    prepared: i64,
) {
    let ctx = format!("{route:?} control");
    let seed = SecretString::new(rand_secret());
    prepare(pool, route, seed.expose()).await;
    let before = state(pool, route, seed.expose()).await;
    set_point(pool, "after_issue", true).await;
    let mut child = spawn_child(child_name, ep, route, &seed);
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

pub async fn run_route(signal: StopSignal, child_name: &str, route: Route) {
    let (running, pool, ep) = start().await;
    let mut prepared: i64 = 0;
    prepared += 1;
    control(child_name, &pool, &ep, route, prepared).await;
    let mut verified = 0i64;
    for point in POINTS.into_iter().chain([AFTER_RETURN]) {
        let mut committed = 0u32;
        for _ in 0..TRIALS {
            prepared += 1;
            committed +=
                u32::from(trial(signal, child_name, &pool, &ep, route, point, prepared).await);
        }
        // 各試行の中の assert が通った試行が、時点ごとに TRIALS 回。
        verified += i64::from(TRIALS);
        println!("{signal:?} {route:?} point={point} verified={TRIALS} committed={committed}");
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
            // AVLB-33: 二重のセッションが 0 件。
            assert_eq!(exchange_double_sessions(&pool).await, (0, 0, 0));
            println!("{signal:?} {route:?} double_sessions events=0 refresh=0 access=0");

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

            // 陰性対照: 発行済みのコードと同じセッションに別のコードの発行を足すと、二重の数えに出る。
            let mut tx = pool.begin().await.expect("begin");
            let extra = sha256(&rand_secret());
            sqlx::query(concat!(
                "INSERT INTO auth_codes (code_sha256, grant_id, client_id, redirect_uri, pkce_s256, scope, ",
                "auth_time_ms, session_id_sha256, expires_at_ms, consumed) ",
                "SELECT $1, grant_id, client_id, redirect_uri, pkce_s256, scope, auth_time_ms, ",
                "session_id_sha256, expires_at_ms, consumed FROM auth_codes WHERE code_sha256 = ",
                "(SELECT i.code_sha256 FROM auth_code_issued_tokens i ",
                "JOIN auth_code_change_records r ON r.code_sha256 = i.code_sha256 LIMIT 1)",
            ))
            .bind(&extra)
            .execute(&mut *tx)
            .await
            .expect("copy code");
            sqlx::query(concat!(
                "INSERT INTO auth_code_issued_tokens (code_sha256, refresh_sha256, access_jti, ",
                "refresh_expires_at_ms, access_expires_at_ms) VALUES ($1, $2, $3, $4, $4)",
            ))
            .bind(&extra)
            .bind(sha256(&rand_secret()))
            .bind(sha256(&rand_secret())[..24].to_vec())
            .bind(EXPIRES_MS)
            .execute(&mut *tx)
            .await
            .expect("extra issued");
            sqlx::query(
                "INSERT INTO auth_code_change_records (code_sha256, kind, at_ms) VALUES ($1, 'issuance', 0)",
            )
            .bind(&extra)
            .execute(&mut *tx)
            .await
            .expect("extra record");
            tx.commit().await.expect("commit");
            assert_eq!(exchange_double_sessions(&pool).await, (1, 1, 1));
        }
        Route::Rotate => {
            let (rows, recs) = refresh_rows_and_issuance_records(&pool).await;
            assert_eq!((rows - total, recs), (total, total));
            assert_eq!(refresh_tip_count(&pool).await, total);
            assert_eq!(refresh_tip_same_tx_records(&pool).await, total);
            // AVLB-33: 二重の系列が 0 件。
            assert_eq!(rotate_double_lineages(&pool).await, (0, 0));
            println!("{signal:?} {route:?} double_lineages events=0 refresh=0");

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

            // 陰性対照: 回転済みの系列に発行をもう 1 つ足すと、二重の数えに出る。
            let mut tx = pool.begin().await.expect("begin");
            let dup: i64 = sqlx::query_scalar(concat!(
                "INSERT INTO refresh_tokens (refresh_sha256, jti, lineage_id, expires_at_ms) ",
                "SELECT $1, $2, lineage_id, $3 FROM refresh_change_records ",
                "WHERE kind = 'issuance' LIMIT 1 RETURNING lineage_id",
            ))
            .bind(sha256(&rand_secret()))
            .bind(sha256(&rand_secret())[..16].to_vec())
            .bind(EXPIRES_MS)
            .fetch_one(&mut *tx)
            .await
            .expect("extra token");
            sqlx::query(
                "INSERT INTO refresh_change_records (lineage_id, kind, at_ms) VALUES ($1, 'issuance', 0)",
            )
            .bind(dup)
            .execute(&mut *tx)
            .await
            .expect("extra record");
            tx.commit().await.expect("commit");
            assert_eq!(rotate_double_lineages(&pool).await, (1, 1));
        }
    }

    pool.close().await;
    running.stop().expect("stops");
}
