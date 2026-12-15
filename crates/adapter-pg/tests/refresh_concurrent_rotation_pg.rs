//! 同じ refresh の同時提示で、2 並列と 64 並列のどちらでも回転の成功がちょうど 1 件になり、
//! 系列に有効な refresh が残らない（本人は再ログイン）ことの確認（AUDB-19・ADB-11。TASK-595 5/8）。
//! Docker が要るので `#[ignore]`（`make it-db`）。分離レベルは既定（READ COMMITTED）。
//!
//! 試行回数は試験の値で要件の値ではない（AUDB-23）。出力は件数・並列数だけ（SECR-23〜27）。
//! デッドロック 0 件は 6/8、計測は 7/8。参照実装の合格は `AUDB-19` の確定にも組込み先の合格にも数えない（ACPT-7）。

use fandhe_auth_adapter_pg::{PgTokenStore, install_token_schema};
use fandhe_auth_core::db_contract::{
    NewRefresh, Recorded, RefreshJti, RefreshRotation, RefreshRotationOutcome, StoreError,
    TokenStore,
};
use fandhe_auth_db_tests::contract::token::{
    RefreshReuseEffects, RefreshReuseReadBack, RefreshSeed,
    concurrent::{
        ConcurrentPresentConfig, Parallelism, check_relogin_required, check_revocation_records,
        judge_exactly_one_rotation, present_once,
    },
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::future::Future;
use std::time::Duration;

const WAIT_LIMIT: Duration = Duration::from_secs(300);
const POOL: u32 = 70;

struct Store {
    inner: PgTokenStore,
    pool: PgPool,
}

impl Store {
    fn new(pool: &PgPool) -> Self {
        Self {
            inner: PgTokenStore::new(pool.clone()),
            pool: pool.clone(),
        }
    }
}

impl TokenStore for Store {
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        self.inner.rotate_refresh(rotation)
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

async fn connect(max: u32) -> (fandhe_auth_it_harness::RunningHarness, PgPool) {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn exactly_one_rotation_and_relogin_at_both_widths() {
    let (running, pool) = connect(POOL).await;
    warm_up(&pool, 66).await;
    let store = Store::new(&pool);
    for p in Parallelism::ALL {
        let config = ConcurrentPresentConfig::new(p);
        let mut relogin = 0u32;
        for t in 0..config.trials() {
            let one = async {
                let tally = present_once(&store, &config, t).await?;
                judge_exactly_one_rotation(&config, t, &tally)?;
                check_revocation_records(&store, &config, t, &tally).await?;
                check_relogin_required(&store, &config, t).await
            };
            tokio::time::timeout(WAIT_LIMIT, one)
                .await
                .expect("within wait limit")
                .unwrap_or_else(|e| panic!("{e}"));
            relogin += 1;
        }
        assert_eq!(relogin, config.trials());
        eprintln!(
            "refresh-concurrent-rotation parallel={} relogin_required_trials={relogin}/{}",
            p.label(),
            config.trials()
        );
    }
    pool.close().await;
    running.stop().expect("stops");
}
