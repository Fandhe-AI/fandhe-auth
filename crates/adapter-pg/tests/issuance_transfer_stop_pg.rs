//! 発行を繰り返しながら停止と失敗を注入し、commit 済みの発行の記録が保存先に欠けないかを見る
//! （TASK-483 4/6・AAUD-11・AAUD-9）。復元の後の照合はこの試験の範囲外。
//! Docker が要るものは `#[ignore]`。回数は試験の条件で要件の値ではない（THRT-29）。
//! 参照実装の合格で、組込み先の合格にも `AAUD-11` の確定にも数えない（ACPT-7）。

#![cfg(unix)]

mod common;

use std::time::{Duration, Instant, SystemTime};

use common::issuance_record_fault::{
    CODE_POINTS, REFRESH_POINTS, install_record_faults, set_fault,
};
use common::issuance_stop::{
    CHILD_APP, OpOutcome, Route, hold, release, run_op, run_op_on, set_point, wait_backends_gone,
    wait_parked,
};
use common::issuance_stop_run::{StopSignal, TRIALS, WAIT, state};
use common::rand_secret;
use common::transfer_stop_run::{
    Env, SINK_BEFORE_WRITE, Store, prepare_linked, record_of, run_transfer_child,
    run_transfer_route, store, terminate_child_backends,
};
use common::transfer_store::{
    Copied, committed_issuances, compare, config, reconcile, stored_copies, writer_pool,
};
use fandhe_auth_core::db_contract::StoreError;
use fandhe_auth_it_harness::FaultTimeline;
use fandhe_auth_it_harness::fault::ExternalStoreFaultProxy;
use fandhe_auth_secret::SecretString;

fn copy(id: &str, route: &str, at_ms: i64) -> Copied {
    Copied {
        id: id.to_owned(),
        route: route.to_owned(),
        at_ms,
        principal: b"p".to_vec(),
        client: b"c".to_vec(),
        lineage: "l".to_owned(),
    }
}

#[test]
fn reconcile_counts_missing_extra_and_mismatched() {
    let committed = [copy("a", "exchange", 1), copy("b", "rotation", 2)];
    let counts = |stored: &[Copied]| reconcile(&committed, stored).counts();
    assert_eq!(counts(&committed), (0, 0, 0));
    assert_eq!(counts(&committed[..1]), (1, 0, 0));
    let mut extra = committed.to_vec();
    extra.push(copy("c", "exchange", 3));
    assert_eq!(counts(&extra), (0, 1, 0));
    assert_eq!(
        counts(&[copy("a", "exchange", 9), copy("b", "rotation", 2)]),
        (0, 0, 1)
    );
    assert_eq!(
        counts(&[copy("a", "rotation", 1), copy("b", "rotation", 2)]),
        (0, 0, 1)
    );
    let changes: [fn(&mut Copied); 3] = [
        |c| c.principal = b"x".to_vec(),
        |c| c.client = b"x".to_vec(),
        |c| c.lineage = "x".to_owned(),
    ];
    for change in changes {
        let mut stored = committed.to_vec();
        change(&mut stored[0]);
        assert_eq!(counts(&stored), (0, 0, 1));
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn sink_is_append_only_and_does_not_overwrite() {
    let env = Env::start().await;
    let seed = SecretString::new(rand_secret());
    prepare_linked(&env.pool, Route::Exchange, seed.expose()).await;
    assert!(run_op(&env.pool, Route::Exchange, seed.expose()).await);

    assert_eq!(env.backfill().await, Ok(()));
    assert_eq!(env.backfill().await, Ok(()));
    assert_eq!(stored_copies(&env.sink_admin).await.len(), 1);
    assert_eq!(
        compare(&env.pool, &env.sink_admin).await.counts(),
        (0, 0, 0)
    );

    for sql in [
        "UPDATE issuance_record_copies SET at_ms = at_ms + 1",
        "DELETE FROM issuance_record_copies",
    ] {
        let code = sqlx::query(sql)
            .execute(&env.sink_writer)
            .await
            .err()
            .and_then(|e| e.into_database_error())
            .and_then(|e| e.code().map(|c| c.into_owned()));
        assert_eq!(code.as_deref(), Some("42501"), "{sql}");
    }

    // 同じ ID で中身の違う記録は上書きせず、後送りは Unknown。
    sqlx::query("UPDATE issuance_record_copies SET at_ms = at_ms + 1")
        .execute(&env.sink_admin)
        .await
        .expect("plant");
    assert_eq!(env.backfill().await, Err(StoreError::Unknown));
    assert_eq!(
        compare(&env.pool, &env.sink_admin).await.counts(),
        (0, 0, 1)
    );
    env.stop().await;
}

/// 3 つの ID のどれが違っても、後送りは `Unknown` で上書きしない。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_differing_id_in_the_sink_is_not_overwritten() {
    let env = Env::start().await;
    let seed = SecretString::new(rand_secret());
    prepare_linked(&env.pool, Route::Exchange, seed.expose()).await;
    assert!(run_op(&env.pool, Route::Exchange, seed.expose()).await);
    assert_eq!(env.backfill().await, Ok(()));

    // 1 欄を書き換え、確かめた後は保存先を空にして入れ直す。
    for sql in [
        "UPDATE issuance_record_copies SET principal_id = '\\x01'",
        "UPDATE issuance_record_copies SET client_id = '\\x01'",
        "UPDATE issuance_record_copies SET lineage_id = gen_random_uuid()",
    ] {
        sqlx::query(sql)
            .execute(&env.sink_admin)
            .await
            .expect("plant");
        let planted = stored_copies(&env.sink_admin).await;
        assert_eq!(env.backfill().await, Err(StoreError::Unknown), "{sql}");
        assert!(
            stored_copies(&env.sink_admin).await == planted,
            "{sql}: overwritten"
        );
        assert_eq!(
            compare(&env.pool, &env.sink_admin).await.counts(),
            (0, 0, 1),
            "{sql}"
        );
        sqlx::query("DELETE FROM issuance_record_copies")
            .execute(&env.sink_admin)
            .await
            .expect("clear");
        assert_eq!(env.backfill().await, Ok(()), "{sql}");
    }
    env.stop().await;
}

// ---------------------------------------------------------------- 保存先の遅れと停止

/// 用意した 1 件を発行する。呼び出し全体の上限を超えたら不合格。所要時間は準備を含めない。
async fn issue(
    env: &Env,
    store: &Store,
    route: Route,
) -> (Result<OpOutcome, StoreError>, SecretString, Duration) {
    let seed = SecretString::new(rand_secret());
    prepare_linked(&env.pool, route, seed.expose()).await;
    let started = Instant::now();
    let out = tokio::time::timeout(WAIT, run_op_on(store, store, route, seed.expose()))
        .await
        .expect("issuance returns");
    (out, seed, started.elapsed())
}

/// 注入の下の 1 件。成功を返さず、上限まで待ち（超過の余裕は 3 秒）、業務の記録だけが 1 件増える。
async fn issue_unknown(env: &Env, store: &Store, route: Route, limit: Duration) -> Copied {
    let before = committed_issuances(&env.pool).await.len();
    let (out, seed, took) = issue(env, store, route).await;
    assert_eq!(out, Err(StoreError::Unknown), "{route:?}");
    assert!(took >= limit, "{route:?}: failed before the limit");
    assert!(
        took < limit + Duration::from_secs(3),
        "{route:?}: waited past the limit"
    );
    assert_eq!(committed_issuances(&env.pool).await.len(), before + 1);
    record_of(&env.pool, route, seed.expose())
        .await
        .expect("committed")
}

async fn assert_issues_ok(env: &Env, store: &Store, route: Route) {
    let (out, seed, _) = issue(env, store, route).await;
    assert_eq!(out, Ok(OpOutcome::Issued), "{route:?}");
    let own = record_of(&env.pool, route, seed.expose())
        .await
        .expect("committed");
    assert!(stored_copies(&env.sink_admin).await.contains(&own));
}

async fn stored_eventually(env: &Env, record: &Copied) -> bool {
    let started = Instant::now();
    while !stored_copies(&env.sink_admin).await.contains(record) {
        if started.elapsed() >= WAIT {
            return false;
        }
        common::issuance_stop::pause(10).await;
    }
    true
}

async fn assert_backfill_delivers(env: &Env, record: &Copied) {
    assert!(!stored_copies(&env.sink_admin).await.contains(record));
    assert_eq!(env.backfill().await, Ok(()));
    assert!(stored_copies(&env.sink_admin).await.contains(record));
    assert_eq!(
        compare(&env.pool, &env.sink_admin).await.counts(),
        (0, 0, 0)
    );
}

async fn sink_delay_and_stop(route: Route) {
    let env = Env::start().await;
    // 保存先の trigger が止める名前の接続と、経路を切れる接続。
    let parked_pool = writer_pool(&env.sink_ep, CHILD_APP).await;
    let mut proxy = ExternalStoreFaultProxy::start_for(env.sink_handle.clone()).expect("proxy");
    let proxied = proxy.proxied_endpoint().expect("proxied endpoint");
    let proxied_pool = writer_pool(&proxied, "it-issuance-sink-proxied").await;

    let default_limit = config(None).config().issuance_transfer_wait();
    assert_eq!(default_limit, Duration::from_secs(5));
    let short = Duration::from_secs(1);
    for (wait, limit, rounds) in [(None, default_limit, 3), (Some(short), short, 10)] {
        let parked = store(&env.pool, &parked_pool, wait);
        let cut = store(&env.pool, &proxied_pool, wait);
        assert_issues_ok(&env, &parked, route).await;
        assert_issues_ok(&env, &cut, route).await;
        for _ in 0..rounds {
            // 上限を超える遅れと、無応答の停止。
            for terminate in [false, true] {
                let mut lock = env.sink_admin.acquire().await.expect("acquire");
                set_point(&env.sink_admin, SINK_BEFORE_WRITE, true).await;
                hold(&mut lock).await;
                let (record, was_parked) = tokio::join!(
                    issue_unknown(&env, &parked, route, limit),
                    wait_parked(&env.sink_admin, WAIT),
                );
                assert!(was_parked, "{route:?}: did not park");
                set_point(&env.sink_admin, SINK_BEFORE_WRITE, false).await;
                if terminate {
                    terminate_child_backends(&env.sink_admin).await;
                    assert!(wait_backends_gone(&env.sink_admin, WAIT).await);
                    release(&mut lock).await;
                    assert_backfill_delivers(&env, &record).await;
                } else {
                    release(&mut lock).await;
                    // 遅れて届いた記録は、後送りなしで現れる。
                    assert!(stored_eventually(&env, &record).await, "{route:?}: late");
                }
            }
            // 経路の切断。
            let mut tl = FaultTimeline::start(Instant::now(), SystemTime::now()).expect("timeline");
            proxy.block(&mut tl).expect("block");
            let record = issue_unknown(&env, &cut, route, limit).await;
            proxy.release_block(&mut tl).expect("release");
            assert_backfill_delivers(&env, &record).await;
        }
        assert_issues_ok(&env, &parked, route).await;
        assert_issues_ok(&env, &cut, route).await;
        println!(
            "{route:?} limit={}s rounds={rounds} forms=3 ok_under_fault=0",
            limit.as_secs()
        );
    }

    // 対照: 上限より短い遅れは成功する。
    let parked = store(&env.pool, &parked_pool, Some(short));
    let mut lock = env.sink_admin.acquire().await.expect("acquire");
    set_point(&env.sink_admin, SINK_BEFORE_WRITE, true).await;
    hold(&mut lock).await;
    let delayed = async {
        let was_parked = wait_parked(&env.sink_admin, WAIT).await;
        common::issuance_stop::pause(200).await;
        release(&mut lock).await;
        was_parked
    };
    let ((), was_parked) = tokio::join!(assert_issues_ok(&env, &parked, route), delayed);
    assert!(was_parked, "{route:?}: did not park");
    drop(lock);

    proxy.stop();
    proxied_pool.close().await;
    parked_pool.close().await;
    env.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn exchange_gets_no_success_while_the_sink_is_slow_or_down() {
    sink_delay_and_stop(Route::Exchange).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn rotation_gets_no_success_while_the_sink_is_slow_or_down() {
    sink_delay_and_stop(Route::Rotate).await;
}

// ---------------------------------------------------------------- 記録の書き込みの失敗

/// 通常の発行と交互に、記録の `INSERT` の前・後で失敗させる。
async fn record_write_failure(route: Route, points: [&str; 2]) {
    let env = Env::start().await;
    install_record_faults(&env.pool).await;
    let transferred = store(&env.pool, &env.sink_writer, None);
    for point in points {
        for trial in 0..TRIALS {
            assert_issues_ok(&env, &transferred, route).await;

            let seed = SecretString::new(rand_secret());
            prepare_linked(&env.pool, route, seed.expose()).await;
            let before = state(&env.pool, route, seed.expose()).await;
            let stored = stored_copies(&env.sink_admin).await.len();
            set_fault(&env.pool, point, true).await;
            let out = run_op_on(&transferred, &transferred, route, seed.expose()).await;
            set_fault(&env.pool, point, false).await;
            assert_eq!(out, Err(StoreError::Unknown), "{point} trial {trial}");
            assert_eq!(
                state(&env.pool, route, seed.expose()).await,
                before,
                "{point} trial {trial}: business rows changed"
            );
            assert_eq!(
                stored_copies(&env.sink_admin).await.len(),
                stored,
                "{point} trial {trial}: sink changed"
            );

            let out = run_op_on(&transferred, &transferred, route, seed.expose()).await;
            assert_eq!(out, Ok(OpOutcome::Issued), "{point} trial {trial}: retry");
            let own = record_of(&env.pool, route, seed.expose())
                .await
                .expect("record");
            assert!(stored_copies(&env.sink_admin).await.contains(&own));
            assert_eq!(stored_copies(&env.sink_admin).await.len(), stored + 1);
        }
        assert_eq!(
            compare(&env.pool, &env.sink_admin).await.counts(),
            (0, 0, 0)
        );
        println!("{route:?} point={point} failed={TRIALS} missing=0");
    }
    env.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn exchange_record_write_failure_leaves_nothing_in_the_sink() {
    record_write_failure(Route::Exchange, CODE_POINTS).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn rotation_record_write_failure_leaves_nothing_in_the_sink() {
    record_write_failure(Route::Rotate, REFRESH_POINTS).await;
}

// ---------------------------------------------------------------- signal の停止

const CHILD: &str = "issuance_transfer_stop_child";

#[test]
#[ignore = "child entry: run only by the stop tests"]
fn issuance_transfer_stop_child() {
    run_transfer_child(CHILD);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn sigterm_during_repeated_exchange_loses_no_record() {
    run_transfer_route(StopSignal::Term, CHILD, Route::Exchange).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn sigterm_during_repeated_rotation_loses_no_record() {
    run_transfer_route(StopSignal::Term, CHILD, Route::Rotate).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn sigkill_during_repeated_exchange_loses_no_record() {
    run_transfer_route(StopSignal::Kill, CHILD, Route::Exchange).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn sigkill_during_repeated_rotation_loses_no_record() {
    run_transfer_route(StopSignal::Kill, CHILD, Route::Rotate).await;
}
