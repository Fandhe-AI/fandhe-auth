//! 同じ refresh の同時提示を契約規模（2・64 並列 × 既定の試行数）で一式流す結合試験（AUDB-19・AUDB-33・ADB-11。TASK-595 8/8）。
//! Docker が要るので `#[ignore]`（`make it-db`）。
//!
//! 成功 1 件・失効の記録と系列の整合・再ログイン・実行時間の分布・デッドロック（40P01）の増分を、同じ 1 回の実行で出す。
//! 時間の値に閾値は置かない（R = 3 の合否は `refresh_concurrent_ratio_pg`。AUDB-33）。デッドロックが 0 件でないときは再実行で 0 にせず、実測のまま失敗にする（AUDB-6）。
//! 数える道具の陽性対照は `refresh_deadlock_free_pg`。試行数・待ちは試験の値で要件の値ではない（AUDB-23）。
//! 出力は件数・並列数・時間だけ（SECR-23〜27）。参照実装での結果は `AUDB-19`・`AUDB-33` の確定にも組込み先の合格にも数えない（ACPT-7）。

mod common;

use common::refresh::{Store, deadlocks, pool, settled_delta, warm_up};
use fandhe_auth_adapter_pg::install_token_schema;
use fandhe_auth_db_tests::contract::token::concurrent::{
    ConcurrentPresentConfig, Parallelism, present_and_judge_all_timed,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use std::time::{Duration, Instant};

const WAIT_LIMIT: Duration = Duration::from_secs(900);
const POOL: u32 = 70;
const WORKERS: u32 = 4;

/// 行に載せる値は `[0-9a-z._-]` の 1〜32 文字だけ通し、外れたら `unknown`（行への差し込み対策。SECR-23〜27）。
fn safe_value(v: &str) -> String {
    let ok = !v.is_empty()
        && v.len() <= 32
        && v.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'z' | b'.' | b'_' | b'-'));
    if ok {
        v.to_owned()
    } else {
        "unknown".to_owned()
    }
}

/// 条件の行（`class=test_condition`。試験の値で要件の値ではない。AUDB-23）。
fn condition_line(
    trials: u32,
    server_version_num: &str,
    deadlock_timeout: &str,
    build_profile: &str,
) -> String {
    format!(
        "ratio_condition: trials={trials} pool={POOL} worker_threads={WORKERS} server_version_num={} deadlock_timeout={} build_profile={} class=test_condition refs=harness_config",
        safe_value(server_version_num),
        safe_value(deadlock_timeout),
        safe_value(build_profile),
    )
}

/// 実行ごとの行。標本 0 件の `min_ns`・`max_ns`・`sum_ns` は `none`。`sum_ns` は u128 で足して u64 に飽和させる。`deadlocks` が安定しなければ `none`。
fn run_line(parallel: usize, nanos: &[u64], deadlocks: Option<i64>) -> String {
    let n = nanos.len();
    // 標本 0 件は値が無いので 0 ではなく `none`（load.md の方針）。
    let (min, max, sum) = if nanos.is_empty() {
        ("none".to_owned(), "none".to_owned(), "none".to_owned())
    } else {
        let sum =
            u64::try_from(nanos.iter().map(|&v| u128::from(v)).sum::<u128>()).unwrap_or(u64::MAX);
        (
            nanos.iter().min().copied().unwrap_or(0).to_string(),
            nanos.iter().max().copied().unwrap_or(0).to_string(),
            sum.to_string(),
        )
    };
    let d = deadlocks.map_or_else(|| "none".to_owned(), |v| v.to_string());
    format!(
        "ratio_run: parallel={parallel} interval=present_window class=measured n={n} min_ns={min} max_ns={max} sum_ns={sum} deadlocks={d} refs=measured"
    )
}

/// 準備と読み返しを含む壁時計の区間（`present_window` とは別の量）。
fn run_wall_line(parallel: usize, wall: Duration) -> String {
    let ns = u64::try_from(wall.as_nanos()).unwrap_or(u64::MAX);
    format!(
        "ratio_run_wall: parallel={parallel} interval=run_wall class=measured ns={ns} refs=measured"
    )
}

/// 固定の `SHOW` 文だけ（外から入力を受けない）。
async fn show(stats: &sqlx::PgPool, sql: &'static str) -> String {
    let v: Option<String> = sqlx::query_scalar(sql).fetch_one(stats).await.ok();
    safe_value(v.as_deref().unwrap_or(""))
}

#[test]
fn ratio_lines_are_fixed_vocabulary_and_saturate() {
    let l = run_line(64, &[3, 1, 2], Some(0));
    assert_eq!(
        l,
        "ratio_run: parallel=64 interval=present_window class=measured n=3 min_ns=1 max_ns=3 sum_ns=6 deadlocks=0 refs=measured"
    );
    assert!(
        run_line(2, &[u64::MAX, u64::MAX], None)
            .contains("sum_ns=18446744073709551615 deadlocks=none")
    );
    assert_eq!(
        run_line(64, &[], Some(0)),
        "ratio_run: parallel=64 interval=present_window class=measured n=0 min_ns=none max_ns=none sum_ns=none deadlocks=0 refs=measured"
    );
    assert_eq!(
        run_wall_line(64, Duration::from_nanos(5)),
        "ratio_run_wall: parallel=64 interval=run_wall class=measured ns=5 refs=measured"
    );
}

#[test]
fn ratio_condition_rejects_injection_and_secret_words() {
    for bad in ["", "a b", "a\nb=1", "x=y", "A", &"a".repeat(33)] {
        assert_eq!(safe_value(bad), "unknown", "{bad:?}");
    }
    assert_eq!(safe_value("1s"), "1s");
    let line = condition_line(100, "170000", "1s\nevil", "unknown");
    assert!(line.contains("deadlock_timeout=unknown"));
    assert!(!line.contains('\n'));
    for w in ["jti", "host", "password", "/home", "postgres://"] {
        assert!(!line.to_lowercase().contains(w), "{w}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn contract_scale_suite_reports_rotation_timing_and_zero_deadlocks() {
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
    let stats = pool(&opts, 1).await;
    {
        let setup = pool(&opts, 1).await;
        install_token_schema(&setup).await.expect("schema");
        setup.close().await;
    }
    let machine = fandhe_auth_it_harness::transfer::measure::machine_conditions();
    let version = show(&stats, "SHOW server_version_num").await;
    let dl_timeout = show(&stats, "SHOW deadlock_timeout").await;
    // build_profile は推測せず machine_conditions の値（確かめる手段が無ければ unknown）を出す。
    let build_profile = machine
        .iter()
        .find(|(k, _)| *k == "build_profile")
        .map_or("unknown", |(_, v)| v.as_str());
    eprintln!(
        "{}",
        condition_line(
            ConcurrentPresentConfig::new(Parallelism::ALL[0]).trials(),
            &version,
            &dl_timeout,
            build_profile
        )
    );
    for (k, v) in &machine {
        let v = safe_value(v);
        eprintln!("condition_machine: {k} {v} class=test_condition refs=harness_config");
    }
    let mut deltas = Vec::new();
    for p in Parallelism::ALL {
        let load = pool(&opts, POOL).await;
        warm_up(&load, p.count() + 2).await;
        let before = deadlocks(&stats).await;
        let store = Store::new(&load);
        let config = ConcurrentPresentConfig::new(p);
        assert!(config.is_contract_scale());
        let trials = config.trials();
        let started = Instant::now();
        let report = tokio::time::timeout(WAIT_LIMIT, present_and_judge_all_timed(&store, config))
            .await
            .expect("within wait limit")
            .unwrap_or_else(|e| panic!("{e}"));
        let wall = started.elapsed();
        report.report().verdict().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(report.trial_nanos().len(), trials as usize);
        assert_eq!(report.distribution().count(), trials as usize);
        eprintln!("{}", report.summary_line());
        for t in 0..trials {
            if let Some(line) = report.trial_line(t) {
                eprintln!("{line}");
            }
        }
        drop(store);
        load.close().await;
        let settled = settled_delta(&stats, before).await;
        eprintln!("{}", run_line(p.count(), report.trial_nanos(), settled));
        eprintln!("{}", run_wall_line(p.count(), wall));
        let delta = settled.expect("statistics settle");
        eprintln!(
            "refresh-concurrent-suite parallel={} trials={trials} deadlocks={delta}",
            p.count()
        );
        deltas.push(delta);
    }
    running.stop().expect("stops");
    for d in deltas {
        assert_eq!(d, 0, "deadlocks observed: {d}");
    }
}
