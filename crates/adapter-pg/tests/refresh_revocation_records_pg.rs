//! 同じ refresh の同時提示と途中失敗のもとで、失効した jti の記録と系列の失効が食い違わないことの確認
//! （AUDB-18・AUDB-19・AUDB-33。TASK-595 4/8）。Docker が要るので `#[ignore]`（`make it-db`）。
//!
//! 記録の文を失効の文と分けて後に置くのは、系列のロックを取った後のスナップショットで読み、勝者が commit した jti も入れるため。
//! 試行回数は試験の値で要件の値ではない（AUDB-23）。出力は件数・並列数・試行だけ（SECR-23〜27）。
//! 成功 1 件・デッドロック 0 件の判定は 5/8・6/8。参照実装の合格は `AUDB-18`・`AUDB-19`・`AUDB-33` の確定にも組込み先の合格にも数えない（ACPT-7）。

use fandhe_auth_adapter_pg::{PgTokenStore, ReuseFault, install_token_schema};
use fandhe_auth_core::db_contract::{
    NewRefresh, Recorded, RefreshJti, RefreshLineageRevocation, RefreshRotation,
    RefreshRotationOutcome, StoreError, TokenStore,
};
use fandhe_auth_db_tests::contract::token::{
    RefreshReuseEffects, RefreshReuseReadBack, RefreshSeed,
    concurrent::{
        ConcurrentPresentConfig, Parallelism, check_revocation_records, present_once, trial_jtis,
    },
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// 試行回数（試験の値）。
const TRIALS: u32 = 10;
/// SERIALIZABLE の構成の試行回数（試験の値）。
const SERIALIZABLE_TRIALS: u32 = 4;
const WAIT_LIMIT: Duration = Duration::from_secs(300);

/// 途中失敗の振り分け。呼び出し番号で、再利用の経路を注入つきの操作へ回すかを決める。
#[derive(Clone, Copy)]
enum Route {
    /// 注入しない。
    Never,
    /// 全部を注入つきへ。
    All(ReuseFault),
    /// 奇数番だけ注入つきへ（失敗する負けと成功する負けが混ざる）。
    Odd(ReuseFault),
}

struct Store {
    inner: PgTokenStore,
    pool: PgPool,
    route: Route,
    calls: AtomicUsize,
}

impl Store {
    fn new(pool: &PgPool, route: Route) -> Self {
        Self {
            inner: PgTokenStore::new(pool.clone()),
            pool: pool.clone(),
            route,
            calls: AtomicUsize::new(0),
        }
    }
}

impl TokenStore for Store {
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        let fault = match self.route {
            Route::Never => None,
            Route::All(f) => Some(f),
            Route::Odd(f) => (n % 2 == 1).then_some(f),
        };
        let inner = &self.inner;
        async move {
            match fault {
                Some(f) => inner.rotate_refresh_reuse_interrupted(rotation, f).await,
                None => inner.rotate_refresh(rotation).await,
            }
        }
    }

    fn revoke_refresh_lineage(
        &self,
        revocation: Recorded<RefreshLineageRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.revoke_refresh_lineage(revocation)
    }
}

impl RefreshSeed for Store {
    fn seed_refresh(
        &self,
        first: &NewRefresh,
        client: &fandhe_auth_core::db_contract::AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.seed_refresh(first, client)
    }
}

/// 読み返し（試験専用）。`$n` 束縛だけで、時刻は引数で渡す（AUDB-16）。
impl RefreshReuseReadBack for Store {
    async fn count_refresh_effects(
        &self,
        jtis: &[RefreshJti],
        now_ms: i64,
    ) -> Result<RefreshReuseEffects, StoreError> {
        let ids: Vec<Vec<u8>> = jtis.iter().map(|j| j.as_bytes().to_vec()).collect();
        let count = |sql: &'static str, with_now: bool| {
            let ids = ids.clone();
            let pool = self.pool.clone();
            async move {
                let mut q = sqlx::query_scalar::<_, i64>(sql).bind(ids);
                if with_now {
                    q = q.bind(now_ms);
                }
                let c = q.fetch_one(&pool).await.map_err(|_| StoreError::Unknown)?;
                usize::try_from(c).map_err(|_| StoreError::Unknown)
            }
        };
        Ok(RefreshReuseEffects {
            stored: count(
                "SELECT count(*) FROM refresh_tokens WHERE jti = ANY($1)",
                false,
            )
            .await?,
            active: count(
                concat!(
                    "SELECT count(*) FROM refresh_tokens t ",
                    "JOIN refresh_lineages l ON l.lineage_id = t.lineage_id ",
                    "WHERE t.jti = ANY($1) AND t.consumed_at_ms IS NULL ",
                    "AND l.revoked_at_ms IS NULL AND $2 < t.expires_at_ms"
                ),
                true,
            )
            .await?,
            revoked_records: count(
                concat!(
                    "SELECT count(DISTINCT jti) FROM refresh_change_records ",
                    "WHERE kind = 'revocation' AND jti = ANY($1)"
                ),
                false,
            )
            .await?,
        })
    }
}

/// 系列の失効と、記録・通知の結び付けの整合（重複を含む）。最初の jti から系列を引く。
async fn assert_lineage_consistent(pool: &PgPool, first: &RefreshJti, ctx: &str) -> bool {
    let lineage: i64 = sqlx::query_scalar("SELECT lineage_id FROM refresh_tokens WHERE jti = $1")
        .bind(first.as_bytes())
        .fetch_one(pool)
        .await
        .expect("lineage");
    let revoked: Option<i64> =
        sqlx::query_scalar("SELECT revoked_at_ms FROM refresh_lineages WHERE lineage_id = $1")
            .bind(lineage)
            .fetch_one(pool)
            .await
            .expect("revoked");
    let tokens: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT jti FROM refresh_tokens WHERE lineage_id = $1 ORDER BY jti")
            .bind(lineage)
            .fetch_all(pool)
            .await
            .expect("tokens");
    // jti が NULL の失効記録も取り込み、あれば不合格にする（見逃さない）。
    let raw_records: Vec<Option<Vec<u8>>> = sqlx::query_scalar(concat!(
        "SELECT jti FROM refresh_change_records ",
        "WHERE lineage_id = $1 AND kind = 'revocation' ORDER BY jti"
    ))
    .bind(lineage)
    .fetch_all(pool)
    .await
    .expect("records");
    assert!(
        raw_records.iter().all(Option::is_some),
        "{ctx}: revocation record without jti"
    );
    let records: Vec<Vec<u8>> = raw_records.into_iter().flatten().collect();
    let targets: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM refresh_lineage_notice_targets WHERE lineage_id = $1",
    )
    .bind(lineage)
    .fetch_one(pool)
    .await
    .expect("targets");
    if revoked.is_some() {
        // 保存済みの jti の集合と一致し、重複が無い（Vec の等価で行数も見る）。
        assert!(records == tokens, "{ctx}: records differ from stored jtis");
        assert_eq!(targets, 1, "{ctx}: notice targets of a revoked lineage");
        true
    } else {
        assert!(records.is_empty(), "{ctx}: records on a live lineage");
        assert_eq!(targets, 0, "{ctx}: notice targets on a live lineage");
        false
    }
}

async fn connect(max: u32, serializable: bool) -> (fandhe_auth_it_harness::RunningHarness, PgPool) {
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
    let opts = if serializable {
        opts.options([("default_transaction_isolation", "serializable")])
    } else {
        opts
    };
    let pool = PgPoolOptions::new()
        .max_connections(max)
        .acquire_timeout(Duration::from_secs(120))
        .connect_with(opts)
        .await
        .expect("connect");
    install_token_schema(&pool).await.expect("schema");
    (running, pool)
}

/// 接続を先に張り、勝者が先に終わって負けが直列になる事態を減らす。
/// 全部を同時に保持してから戻すので、プールには `n` 本の接続が張られたまま残る（戻した接続は閉じない）。
async fn warm_up(pool: &PgPool, n: usize) {
    let mut held = Vec::with_capacity(n);
    for _ in 0..n {
        held.push(pool.acquire().await.expect("warm up"));
    }
    drop(held);
}

const POOL: u32 = 70;

/// 試行の番号 `from..from + count` を流す。jti は並列数と試行の番号で決まるので、同じ DB で繰り返すときは `from` をずらす。
async fn run_width(
    pool: &PgPool,
    route: Route,
    p: Parallelism,
    from: u32,
    count: u32,
    ctx: &str,
) -> usize {
    let trials = from + count;
    let store = Store::new(pool, route);
    let config = ConcurrentPresentConfig::new(p)
        .with_trials(trials)
        .expect("trials");
    let mut revoked_trials = 0;
    for t in from..trials {
        let label = format!("{ctx} parallel {} trial {t}", p.label());
        let tally = tokio::time::timeout(WAIT_LIMIT, present_once(&store, &config, t))
            .await
            .expect("within wait limit")
            .expect("present once");
        check_revocation_records(&store, &config, t, &tally)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let first = trial_jtis(&config, t).expect("jtis").remove(0);
        if assert_lineage_consistent(pool, &first, &label).await {
            revoked_trials += 1;
        }
    }
    eprintln!(
        "refresh-revocation-records {ctx} parallel={} trials={count} revoked_trials={revoked_trials}",
        p.label()
    );
    revoked_trials
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn concurrent_presentation_keeps_records_and_revocation_consistent() {
    let (running, pool) = connect(POOL, false).await;
    warm_up(&pool, 66).await;
    for p in Parallelism::ALL {
        let revoked = run_width(&pool, Route::Never, p, 0, TRIALS, "plain").await;
        // 負けが 1 本以上いる並列なので、全試行で系列が失効している（対照: 0 件の素通りでない）。
        assert_eq!(revoked, TRIALS as usize, "plain parallel {}", p.label());
    }
    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn partial_failures_in_losers_keep_records_and_revocation_consistent() {
    let (running, pool) = connect(POOL, false).await;
    warm_up(&pool, 66).await;
    let points = [
        ReuseFault::AfterRevokeLineage,
        ReuseFault::AfterRevocationRecords,
        ReuseFault::AfterNotice,
    ];
    let mut from = 0;
    for at in points {
        let mut odd_revoked = 0;
        for p in Parallelism::ALL {
            // 全員が失敗: 系列は失効せず、記録も通知も 0 件。
            let r = run_width(&pool, Route::All(at), p, from, 3, &format!("all {at:?}")).await;
            assert_eq!(r, 0, "all {at:?} parallel {}", p.label());
            // 奇数番だけ失敗: 成功した負けがいれば全件の記録が揃う（整合は run_width が照らす）。
            let r = run_width(
                &pool,
                Route::Odd(at),
                p,
                from + 3,
                3,
                &format!("odd {at:?}"),
            )
            .await;
            eprintln!("odd {at:?} parallel {} revoked_trials={r}", p.label());
            odd_revoked += r;
            from += 6;
        }
        // 注入の当否は呼び出し番号（役の順）の偶奇で決まる。成功した負けがいる試行が全並列で 0 件なら
        // 「記録が全件揃う」の確認が空になるので不合格にする（0 件の素通りを合格と読まない）。
        assert!(
            odd_revoked > 0,
            "odd {at:?}: no trial with a successful loser"
        );
    }
    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn serializable_default_keeps_records_and_revocation_consistent() {
    let (running, pool) = connect(POOL, true).await;
    let level: String = sqlx::query_scalar("SHOW transaction_isolation")
        .fetch_one(&pool)
        .await
        .expect("isolation");
    // 確かめられない・違う分離レベルは不合格（0 件の素通りを合格と読まない）。
    assert_eq!(level, "serializable");
    warm_up(&pool, 66).await;
    for p in Parallelism::ALL {
        // 40001 の失敗は許す（再試行可。負けが全員失敗なら系列は失効しない）。不整合は 0 件。
        run_width(
            &pool,
            Route::Never,
            p,
            0,
            SERIALIZABLE_TRIALS,
            "serializable",
        )
        .await;
    }
    pool.close().await;
    running.stop().expect("stops");
}
