//! `sub`・`sid` の保存の契約ケース（(a)(c)(d)(e)(f)）を PostgreSQL の参照実装に流す（TASK-707 5/8。AUDB-72）。Docker が要るので `#[ignore]`。
//! (b) の 2 プロセスは `pairwise_id_multiprocess_pg.rs`。失敗の表示には件数と区分だけを出す（SECR-23）。
//! 参照実装での合格で、組込み先の実装の合格・`AUDB-72` の確定に数えない（ACPT-7）。

use std::future::Future;

use fandhe_auth_adapter_pg::{PgPairwiseIdStore, install_pairwise_id_schema};
use fandhe_auth_core::db_contract::{
    ObtainedSid, ObtainedSub, PairwiseIdStore, PairwiseSectorKind, PairwiseSid, PairwiseSidKey,
    PairwiseSub, PairwiseSubKey, SidLineageKind, StoreError,
};
use fandhe_auth_db_tests::contract::consume_once::{CONNECTIONS_PER_PROCESS, PROCESSES};
use fandhe_auth_db_tests::contract::pairwise_id::race::{
    candidate_of, judge_processes, race_obtain,
};
use fandhe_auth_db_tests::contract::pairwise_id::tamper::{
    PairwiseTamperOp, PairwiseTamperOutcome, PairwiseTamperProbe, TAMPER_ATTEMPTS, tamper_cases,
};
use fandhe_auth_db_tests::contract::pairwise_id::use_order::use_order_cases;
use fandhe_auth_db_tests::contract::pairwise_id::{PairwiseIdReadBack, PairwiseTarget, cases};
use fandhe_auth_db_tests::runner::{Report, run_cases};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig, RunningHarness};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

/// 同時呼び出しの本数の分の接続。少ないと同時の呼び出しが直列になる。
const PARALLEL_CONNECTIONS: u32 = 64;

/// アプリのロール（`NOLOGIN`。資格情報は作らない。SECR-6）を試験の中だけで作る。
const CREATE_APP_ROLE: &str = "CREATE ROLE adb_pairwise_app NOLOGIN";
const GRANT_APP_ROLE: &str =
    "GRANT INSERT, SELECT ON pairwise_subs, pairwise_sids TO adb_pairwise_app";
/// 正の対照（更新・削除の権限まで広い）。
const CREATE_WIDE_ROLE: &str = "CREATE ROLE adb_pairwise_app_wide NOLOGIN";
const GRANT_WIDE_ROLE: &str =
    "GRANT INSERT, SELECT, UPDATE, DELETE ON pairwise_subs, pairwise_sids TO adb_pairwise_app_wide";
const TRUNCATES: [&str; 2] = ["TRUNCATE pairwise_subs", "TRUNCATE pairwise_sids"];
/// 権限の欠け（insufficient_privilege）。
const DENIED: &str = "42501";

/// 孤児規則のための包み。契約の操作と試行は `app` の接続、行数は `admin` の接続で流す。
struct Store {
    ops: PgPairwiseIdStore,
    app: PgPool,
    admin: PgPool,
}

impl Store {
    fn new(app: &PgPool, admin: &PgPool) -> Self {
        Self {
            ops: PgPairwiseIdStore::new(app.clone()),
            app: app.clone(),
            admin: admin.clone(),
        }
    }
}

impl PairwiseIdStore for Store {
    fn obtain_pairwise_sub(
        &self,
        key: &PairwiseSubKey,
        candidate: &PairwiseSub,
        at_ms: i64,
    ) -> impl Future<Output = Result<ObtainedSub, StoreError>> + Send {
        self.ops.obtain_pairwise_sub(key, candidate, at_ms)
    }

    fn find_pairwise_sub(
        &self,
        key: &PairwiseSubKey,
    ) -> impl Future<Output = Result<Option<PairwiseSub>, StoreError>> + Send {
        self.ops.find_pairwise_sub(key)
    }

    fn obtain_pairwise_sid(
        &self,
        key: &PairwiseSidKey,
        candidate: &PairwiseSid,
        at_ms: i64,
    ) -> impl Future<Output = Result<ObtainedSid, StoreError>> + Send {
        self.ops.obtain_pairwise_sid(key, candidate, at_ms)
    }

    fn find_pairwise_sid(
        &self,
        key: &PairwiseSidKey,
    ) -> impl Future<Output = Result<Option<PairwiseSid>, StoreError>> + Send {
        self.ops.find_pairwise_sid(key)
    }
}

/// 鍵の区分の列の値。未知の区分は SQL を送らない。
fn sector_column(kind: PairwiseSectorKind) -> Option<&'static str> {
    match kind {
        PairwiseSectorKind::Registered => Some("registered"),
        PairwiseSectorKind::ClientIdDeemed => Some("client_id_deemed"),
        _ => None,
    }
}

fn lineage_column(kind: SidLineageKind) -> Option<&'static str> {
    match kind {
        SidLineageKind::Session => Some("session"),
        SidLineageKind::AgentRegistration => Some("agent_registration"),
        _ => None,
    }
}

fn rows(count: Result<i64, sqlx::Error>) -> Result<u64, StoreError> {
    count
        .ok()
        .and_then(|n| u64::try_from(n).ok())
        .ok_or(StoreError::Unknown)
}

impl PairwiseIdReadBack for Store {
    async fn count_sub_rows(&self, key: &PairwiseSubKey) -> Result<u64, StoreError> {
        let kind = sector_column(key.sector().kind()).ok_or(StoreError::Unknown)?;
        rows(
            sqlx::query_scalar(concat!(
                "SELECT count(*) FROM pairwise_subs ",
                "WHERE principal_id = $1 AND sector_kind = $2 AND sector = $3",
            ))
            .bind(key.principal().as_bytes())
            .bind(kind)
            .bind(key.sector().as_str())
            .fetch_one(&self.admin)
            .await,
        )
    }

    async fn count_sid_rows(&self, key: &PairwiseSidKey) -> Result<u64, StoreError> {
        let kind = lineage_column(key.lineage().kind()).ok_or(StoreError::Unknown)?;
        rows(
            sqlx::query_scalar(concat!(
                "SELECT count(*) FROM pairwise_sids ",
                "WHERE lineage_kind = $1 AND lineage_id = $2 AND client_id = $3",
            ))
            .bind(kind)
            .bind(key.lineage().as_bytes())
            .bind(key.client().as_str())
            .fetch_one(&self.admin)
            .await,
        )
    }
}

fn outcome(r: Result<sqlx::postgres::PgQueryResult, sqlx::Error>) -> PairwiseTamperOutcome {
    match r {
        Ok(r) => PairwiseTamperOutcome::Applied {
            rows: r.rows_affected(),
        },
        Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some(DENIED) => {
            PairwiseTamperOutcome::Denied
        }
        Err(_) => PairwiseTamperOutcome::Failed,
    }
}

impl PairwiseTamperProbe for Store {
    async fn try_tamper_sub(
        &self,
        key: &PairwiseSubKey,
        op: PairwiseTamperOp,
    ) -> PairwiseTamperOutcome {
        let Some(kind) = sector_column(key.sector().kind()) else {
            return PairwiseTamperOutcome::Failed;
        };
        let sql = match op {
            PairwiseTamperOp::Update => concat!(
                "UPDATE pairwise_subs SET sub = 'tampered' ",
                "WHERE principal_id = $1 AND sector_kind = $2 AND sector = $3",
            ),
            PairwiseTamperOp::Delete => concat!(
                "DELETE FROM pairwise_subs ",
                "WHERE principal_id = $1 AND sector_kind = $2 AND sector = $3",
            ),
        };
        outcome(
            sqlx::query(sql)
                .bind(key.principal().as_bytes())
                .bind(kind)
                .bind(key.sector().as_str())
                .execute(&self.app)
                .await,
        )
    }

    async fn try_tamper_sid(
        &self,
        key: &PairwiseSidKey,
        op: PairwiseTamperOp,
    ) -> PairwiseTamperOutcome {
        let Some(kind) = lineage_column(key.lineage().kind()) else {
            return PairwiseTamperOutcome::Failed;
        };
        let sql = match op {
            PairwiseTamperOp::Update => concat!(
                "UPDATE pairwise_sids SET sid = 'tampered' ",
                "WHERE lineage_kind = $1 AND lineage_id = $2 AND client_id = $3",
            ),
            PairwiseTamperOp::Delete => concat!(
                "DELETE FROM pairwise_sids ",
                "WHERE lineage_kind = $1 AND lineage_id = $2 AND client_id = $3",
            ),
        };
        outcome(
            sqlx::query(sql)
                .bind(kind)
                .bind(key.lineage().as_bytes())
                .bind(key.client().as_str())
                .execute(&self.app)
                .await,
        )
    }
}

async fn start() -> (RunningHarness, PgConnectOptions, PgPool) {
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
    let admin = PgPoolOptions::new()
        .max_connections(4)
        .connect_with(opts.clone())
        .await
        .expect("connect");
    install_pairwise_id_schema(&admin).await.expect("schema");
    (running, opts, admin)
}

/// `connections` 本を先に開いたプール。`set_role` があれば各接続で流す（定数の `SET ROLE ...`）。
async fn pool(opts: &PgConnectOptions, connections: u32, set_role: Option<&'static str>) -> PgPool {
    let pool = PgPoolOptions::new()
        .max_connections(connections)
        .after_connect(move |conn, _| {
            Box::pin(async move {
                if let Some(set_role) = set_role {
                    sqlx::query(set_role).execute(conn).await?;
                }
                Ok(())
            })
        })
        .connect_with(opts.clone())
        .await
        .expect("connect");
    let mut held = Vec::new();
    for _ in 0..connections {
        held.push(pool.acquire().await.expect("acquire"));
    }
    drop(held);
    pool
}

async fn truncate(admin: &PgPool) {
    for sql in TRUNCATES {
        sqlx::query(sql).execute(admin).await.expect("truncate");
    }
}

fn counts(report: &Report) -> (usize, usize) {
    (report.executed(), report.failed())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn pairwise_id_cases_pass_on_the_reference_implementation() {
    let (running, opts, admin) = start().await;
    let app = pool(&opts, PARALLEL_CONNECTIONS, None).await;

    for (table, expected) in [(cases::<Store>(), 3), (use_order_cases::<Store>(), 1)] {
        truncate(&admin).await;
        let report = run_cases("adapter-pg", || Store::new(&app, &admin), &table).await;
        // 0 件を合格と読まない（AUDB-6）。
        assert_eq!(counts(&report), (expected, 0), "{report:?}");
    }

    app.close().await;
    admin.close().await;
    running.stop().expect("stops");
}

/// (a) を、別のプールを持つ 2 つのインスタンスから流す。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn two_instances_share_the_first_value() {
    let (running, opts, admin) = start().await;
    let per_instance = u32::try_from(CONNECTIONS_PER_PROCESS).expect("connections");
    let mut stores = Vec::new();
    for _ in 0..PROCESSES {
        stores.push(Store::new(&pool(&opts, per_instance, None).await, &admin));
    }
    let refs: Vec<&Store> = stores.iter().collect();

    for target in PairwiseTarget::ALL {
        for n in 0..100_u64 {
            let key = target.key(n);
            let candidate = |instance, conn| candidate_of(n, instance, conn);
            let tally =
                race_obtain(&refs, CONNECTIONS_PER_PROCESS, &key, 0, candidate, 1_000).await;
            assert_eq!(judge_processes(&tally), Ok(()), "{} {n}", target.label());
        }
    }
    // 組ごとに 1 行。
    let (subs, sids): (i64, i64) = sqlx::query_as(concat!(
        "SELECT (SELECT count(*) FROM pairwise_subs), ",
        "(SELECT count(*) FROM pairwise_sids)",
    ))
    .fetch_one(&admin)
    .await
    .expect("count");
    assert_eq!((subs, sids), (200, 200));

    for s in &stores {
        s.app.close().await;
    }
    admin.close().await;
    running.stop().expect("stops");
}

async fn run_tamper(admin: &PgPool, app: &PgPool) -> Report {
    truncate(admin).await;
    run_cases("adapter-pg", || Store::new(app, admin), &tamper_cases()).await
}

// SET ROLE は RESET ROLE で戻せる。実の主体の分離は組込み先の担当で、この試験の範囲外。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn change_refused_case_rejects_update_and_delete_from_app_role() {
    let (running, opts, admin) = start().await;
    for sql in [
        CREATE_APP_ROLE,
        GRANT_APP_ROLE,
        CREATE_WIDE_ROLE,
        GRANT_WIDE_ROLE,
    ] {
        sqlx::query(sql).execute(&admin).await.expect("role setup");
    }

    let app = pool(&opts, 2, Some("SET ROLE adb_pairwise_app")).await;
    // 空振りを防ぐ前提の確認。
    for table in ["pairwise_subs", "pairwise_sids"] {
        let (user, upd, del, ins): (String, bool, bool, bool) = sqlx::query_as(concat!(
            "SELECT current_user::text, ",
            "has_table_privilege($1, 'UPDATE'), ",
            "has_table_privilege($1, 'DELETE'), ",
            "has_table_privilege($1, 'INSERT')",
        ))
        .bind(table)
        .fetch_one(&app)
        .await
        .expect("privileges");
        assert_eq!(user, "adb_pairwise_app");
        assert!(!upd && !del && ins, "{table}");
    }

    // 正: 全て拒否され、値と行数が変わらず、保存と取得ができる。
    let report = run_tamper(&admin, &app).await;
    assert_eq!(counts(&report), (1, 0), "{report:?}");

    // TRUNCATE も削除の別の経路。
    for sql in TRUNCATES {
        for _ in 0..TAMPER_ATTEMPTS {
            let r = sqlx::query(sql).execute(&app).await;
            assert_eq!(outcome(r), PairwiseTamperOutcome::Denied);
        }
    }

    // 正の対照: 権限が広いロールと管理の主体では、ケースが「拒否されない」で不合格になる。
    let wide = pool(&opts, 2, Some("SET ROLE adb_pairwise_app_wide")).await;
    for control in [&wide, &admin] {
        let report = run_tamper(&admin, control).await;
        assert_eq!(counts(&report), (1, 1), "{report:?}");
        let failure = report.outcomes[0].failure.as_deref().unwrap_or_default();
        assert!(failure.contains("Applied"), "{failure}");
    }

    app.close().await;
    wide.close().await;
    admin.close().await;
    running.stop().expect("stops");
}
