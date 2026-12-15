//! 今の失効の実装で、同じ refresh の 64 並列の提示がデッドロックを起こすことを再現する（AUDB-19・AUDB-33・ADB-11。TASK-595 2/8）。Docker が要るので `#[ignore]`。
//!
//! 負けた側が系列の共有ロックを持ったまま失効の UPDATE で排他へ上げようとし、2 件以上が互いに待つ、という仮説を
//! `pg_stat_database.deadlocks` の増分で数える（契約は 40P01 を再試行可に畳むので、戻り値の失敗数では証明にならない）。
//! 所要時間は試行ごとに `Instant` で測って出力するだけで、R・合否の判定には使わない（AUDB-33。計測点は 7/8）。
//! 試行回数は試験の値で要件の値ではない（AUDB-23）。出力は件数と時間だけ（SECR-23〜27）。
//! 参照実装での結果は `AUDB-19`・`AUDB-33` の確定にも組込み先の合格にも数えない（ACPT-7）。
//! 3/8（#1434）が失効を 1 文にするとデッドロックは起きなくなるので、そのときはこの試験を、直す前の形を試験の中の非公開の関数へ移すか
//! 6/8 の 0 件の試験へ置き換える（本番の経路に切り替えの口を作らない。DPOL-30〜32）。CI は it-db を流さないので壊れても気づかない。

use fandhe_auth_adapter_pg::{PgTokenStore, install_token_schema};
use fandhe_auth_core::db_contract::{
    NewRefresh, Recorded, RefreshRotation, RefreshRotationOutcome, StoreError, TokenStore,
};
use fandhe_auth_db_tests::contract::token::{
    RefreshSeed,
    concurrent::{ConcurrentPresentConfig, Parallelism, PresentTally, present_once},
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::future::Future;
use std::time::{Duration, Instant};

/// 試行回数（試験の値）。
const REPRO_TRIALS: u32 = 3;
/// 全体の待ちの上限（試験の値）。
const WAIT_LIMIT: Duration = Duration::from_secs(300);

/// 孤児規則のための包み。
struct Store {
    inner: PgTokenStore,
}

impl TokenStore for Store {
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        self.inner.rotate_refresh(rotation)
    }

    fn revoke_refresh_lineage(
        &self,
        revocation: Recorded<fandhe_auth_core::db_contract::RefreshLineageRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.revoke_refresh_lineage(revocation)
    }
}

impl RefreshSeed for Store {
    fn seed_refresh(
        &self,
        first: &NewRefresh,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.seed_refresh(first)
    }
}

/// この DB のデッドロックの累計。自動コミットの 1 文で読む。
async fn deadlocks(pool: &PgPool) -> i64 {
    sqlx::query_scalar::<_, i64>(
        "SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()",
    )
    .fetch_one(pool)
    .await
    .expect("read deadlocks")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn current_revocation_deadlocks_under_64_parallel() {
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
    let parallel = Parallelism::SixtyFour.count();
    let pool = PgPoolOptions::new()
        .max_connections(u32::try_from(parallel + 6).expect("fits"))
        .acquire_timeout(Duration::from_secs(120))
        .connect_with(opts.clone())
        .await
        .expect("connect");
    let stats = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .expect("connect stats");
    install_token_schema(&pool).await.expect("schema");

    // 準備運転: 接続を先に張り、勝者が先に終わって負けが直列になる事態を減らす。
    {
        let mut held = Vec::with_capacity(parallel);
        for _ in 0..parallel {
            held.push(pool.acquire().await.expect("warm up"));
        }
    }

    let before = deadlocks(&stats).await;
    let store = Store {
        inner: PgTokenStore::new(pool.clone()),
    };
    let config = ConcurrentPresentConfig::new(Parallelism::SixtyFour)
        .with_trials(REPRO_TRIALS)
        .expect("trials");

    let mut tallies: Vec<PresentTally> = Vec::new();
    let mut millis: Vec<u128> = Vec::new();
    let run = async {
        for trial in 0..config.trials() {
            let t0 = Instant::now();
            let tally = present_once(&store, &config, trial)
                .await
                .expect("present once");
            millis.push(t0.elapsed().as_millis());
            tallies.push(tally);
        }
    };
    tokio::time::timeout(WAIT_LIMIT, run)
        .await
        .expect("within wait limit");

    // 統計はバックエンドの終了時に書き出されるので、接続を閉じてから読み直す。
    drop(store);
    pool.close().await;
    let mut delta = 0;
    let mut last = -1;
    for _ in 0..30 {
        delta = deadlocks(&stats).await - before;
        if delta >= 1 && delta == last {
            break;
        }
        last = delta;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    let failed: usize = tallies.iter().map(PresentTally::failed).sum();
    let mut sorted = millis.clone();
    sorted.sort_unstable();
    eprintln!(
        "refresh-deadlock-repro parallel={parallel} trials={} deadlocks={delta} failed={failed}",
        config.trials()
    );
    eprintln!(
        "refresh-deadlock-repro elapsed_ms min={} median={} max={} each={millis:?}",
        sorted[0],
        sorted[sorted.len() / 2],
        sorted[sorted.len() - 1]
    );
    for (i, t) in tallies.iter().enumerate() {
        eprintln!(
            "refresh-deadlock-repro trial={i} rotated={} reuse_detected={} rejected={} failed={}",
            t.rotated(),
            t.reuse_detected(),
            t.rejected(),
            t.failed()
        );
    }

    // 区分の網羅（成功 1 件・失効の判定は 5/8）。
    assert!(
        tallies
            .iter()
            .all(|t| t.presented() == parallel && t.total() == parallel),
        "every present counted"
    );
    // 今の実装で 40P01 が起きる（再現）。0 件なら緩めずに止めて人に見せる。
    assert!(delta >= 1, "deadlocks observed: {delta}");
    drop(running);
}
