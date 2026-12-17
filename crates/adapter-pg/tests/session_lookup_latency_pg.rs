//! 本番の構成の測定手順の試し実行（TASK-625 5/6。AUDB-59）。`AUDB-60`（照会の時間）は移管済みで、実行は組込み先。
//! 並行数を段階的に変えて `authenticate_session` の時間を測り、件数と ns だけを出す。
//! Docker の参照実装〔仮想〕での試し実行で、本番の構成の測定でも合否でもない（ACPT-7）。時間の値に閾値を置かない。
//! Docker が要るので `#[ignore]`。値・ハッシュ・接続情報は出力・誤りに載せない（SECR-23・SECR-24）。

mod common;

use fandhe_auth_adapter_pg::{
    PgRevocationStore, PgSessionStore, install_revocation_schema, install_session_schema,
};
use fandhe_auth_core::db_contract::{PresentedSession, PrincipalId, SessionStore};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

const NOW: i64 = 150;
// 試験の条件（既定値・推奨値・目標とは関係しない）: 並行数の段階・1 並行あたりの試行数・暖機の件数。
const STAGES: [usize; 3] = [1, 4, 16];
const PER_WORKER: usize = 50;
const WARMUP: usize = 10;

/// 最近順位法（補間なし）。k = ceil(p/100 * n)、1 <= k <= n。n = 0 は None（docs/harness/load.md）。
fn nearest_rank(sorted: &[u64], p: u64) -> Option<u64> {
    let n = sorted.len() as u64;
    if n == 0 {
        return None;
    }
    let k = (p * n).div_ceil(100).clamp(1, n);
    Some(sorted[(k - 1) as usize])
}

#[test]
fn nearest_rank_matches_known_inputs() {
    let hundred: Vec<u64> = (1..=100).collect();
    assert_eq!(nearest_rank(&hundred, 95), Some(95));
    assert_eq!(nearest_rank(&hundred, 99), Some(99));
    assert_eq!(hundred.last().copied(), Some(100));
    let ten: Vec<u64> = (1..=10).collect();
    assert_eq!(nearest_rank(&ten, 95), Some(10));
    assert_eq!(nearest_rank(&ten, 99), Some(10));
    assert_eq!(nearest_rank(&[], 95), None);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn lookup_latency_by_concurrency_runs_and_counts_hold() {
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
    // プールの大きさ = 最大の並行数。接続の取得待ちが値に混ざらないよう、暖機で接続を張り終える。
    let pool_size = *STAGES.iter().max().expect("stages");
    let pool = PgPoolOptions::new()
        .max_connections(pool_size as u32)
        .min_connections(pool_size as u32)
        .connect_with(opts)
        .await
        .expect("connect");
    install_session_schema(&pool).await.expect("schema");
    install_revocation_schema(&pool).await.expect("schema");
    let sessions = Arc::new(PgSessionStore::new(pool.clone()));
    let seeds = PgRevocationStore::new(pool.clone());

    let me = PrincipalId::new(vec![1; 8]).expect("principal");
    seeds.seed_principal(&me).await.expect("p");
    let presented = Arc::new(
        PresentedSession::new(SecretString::new(common::rand_secret())).expect("presented"),
    );
    let id = sessions.session_id_for_presented(&presented);
    sessions
        .seed_session(&id, 100, 90, 1_000)
        .await
        .expect("seed");
    seeds.seed_session_principal(&id, &me).await.expect("owner");
    let me = Arc::new(me);

    for (stage, &conc) in STAGES.iter().enumerate() {
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        // 暖機（除外）: 接続とキャッシュを温める。結果は分布に入れない。
        let mut warm = Vec::new();
        for _ in 0..pool_size {
            let (s, p) = (sessions.clone(), presented.clone());
            warm.push(tokio::spawn(async move {
                for _ in 0..WARMUP {
                    s.authenticate_session(&p, NOW).await.expect("warm");
                }
            }));
        }
        for w in warm {
            w.await.expect("join");
        }

        let mut tasks = Vec::new();
        for _ in 0..conc {
            let (s, p, m) = (sessions.clone(), presented.clone(), me.clone());
            let (a, pk) = (active.clone(), peak.clone());
            tasks.push(tokio::spawn(async move {
                let mut ok = Vec::new();
                let mut fail = 0usize;
                for _ in 0..PER_WORKER {
                    let now = a.fetch_add(1, Ordering::SeqCst) + 1;
                    pk.fetch_max(now, Ordering::SeqCst);
                    let t0 = Instant::now();
                    let r = s.authenticate_session(&p, NOW).await;
                    let d = t0.elapsed();
                    a.fetch_sub(1, Ordering::SeqCst);
                    match r {
                        Ok(Some(x)) if x.principal().as_bytes() == m.as_bytes() => {
                            ok.push(u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
                        }
                        _ => fail += 1,
                    }
                }
                (ok, fail)
            }));
        }
        let mut samples = Vec::new();
        let mut failure = 0usize;
        for t in tasks {
            let (ok, f) = t.await.expect("join");
            samples.extend(ok);
            failure += f;
        }
        samples.sort_unstable();
        let executed = conc * PER_WORKER;
        let success = samples.len();
        let n = success as u64;
        let (p50, p95, p99) = (
            nearest_rank(&samples, 50).expect("p50"),
            nearest_rank(&samples, 95).expect("p95"),
            nearest_rank(&samples, 99).expect("p99"),
        );
        let max = *samples.last().expect("max");
        println!(
            "stage={stage} concurrency={conc} pool={pool_size} n={n} p50_ns={p50} p95_ns={p95} p99_ns={p99} max_ns={max} executed={executed} success={success} failure={failure}"
        );
        // 形の不変条件だけ。時間の値に閾値は置かない（目標値は未決）。
        assert_eq!(executed, success + failure);
        assert_eq!(failure, 0);
        assert!(p50 <= p95 && p95 <= p99 && p99 <= max);
        assert!(peak.load(Ordering::SeqCst) <= conc);
    }
    drop(running);
}
