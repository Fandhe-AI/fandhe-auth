//! 失敗の注入と同時消費の契約ケースを PostgreSQL 参照実装に流す（TASK-592 3/4。ADB-6・AUDB-14）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格・`AUDB-14` の確定の範囲の拡大に数えない（ACPT-7）。
//! 契約ケースは戻り値と読み返しだけを見る。表の全体の数え直しはここだけが持つ。

use fandhe_auth_adapter_pg::{InvitationFault, PgInvitationStore, install_invitation_schema};
use fandhe_auth_core::db_contract::{
    ChangeKind, CredentialId, InvitationRedemption, InvitationStore, PresentedInvitation,
    PrincipalId, Recorded, StoreError,
};
use fandhe_auth_db_tests::contract::{
    self,
    invitation::{
        InvitationInterruptedRedeem, InvitationReadBack, InvitationSeed, RedeemInjection,
        RedemptionEffects,
    },
};
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::future::Future;
use std::hash::{BuildHasher, Hasher};

/// 孤児規則のための包み。注入は参照実装の固有の口へ、ほかは契約の操作・固有の準備へ委譲する。
struct Store {
    inner: PgInvitationStore,
    pool: PgPool,
}

impl Store {
    fn new(pool: &PgPool) -> Self {
        Self {
            inner: PgInvitationStore::new(pool.clone()),
            pool: pool.clone(),
        }
    }
}

fn fault(at: RedeemInjection) -> InvitationFault {
    match at {
        RedeemInjection::AfterConsume => InvitationFault::AfterConsume,
        RedeemInjection::AfterPrincipal => InvitationFault::AfterPrincipal,
        RedeemInjection::BeforeCommit => InvitationFault::BeforeCommit,
    }
}

impl InvitationStore for Store {
    fn redeem_invitation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.redeem_invitation(redemption, now_ms)
    }
}

impl InvitationSeed for Store {
    fn seed_invitation(
        &self,
        invitation: &PresentedInvitation,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.seed_invitation(invitation, expires_at_ms)
    }
}

impl InvitationInterruptedRedeem for Store {
    fn redeem_invitation_interrupted(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
        at: RedeemInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner
            .redeem_invitation_interrupted(redemption, now_ms, fault(at))
    }
}

const COUNT_PRINCIPALS: &str = "SELECT count(*) FROM principals WHERE principal_id = ANY($1)";
const COUNT_CREDENTIALS: &str = "SELECT count(*) FROM credentials WHERE principal_id = ANY($1)";
const COUNT_RECORDS: &str = "SELECT count(*) FROM change_records WHERE principal_id = ANY($1)";

impl InvitationReadBack for Store {
    fn count_redemption_effects(
        &self,
        principals: &[PrincipalId],
    ) -> impl Future<Output = Result<RedemptionEffects, StoreError>> + Send {
        let ids: Vec<Vec<u8>> = principals.iter().map(|p| p.as_bytes().to_vec()).collect();
        async move {
            let mut n = [0usize; 3];
            for (slot, sql) in
                n.iter_mut()
                    .zip([COUNT_PRINCIPALS, COUNT_CREDENTIALS, COUNT_RECORDS])
            {
                let c: i64 = sqlx::query_scalar(sql)
                    .bind(&ids)
                    .fetch_one(&self.pool)
                    .await
                    .map_err(|_| StoreError::Unknown)?;
                *slot = usize::try_from(c).map_err(|_| StoreError::Unknown)?;
            }
            Ok(RedemptionEffects {
                principals: n[0],
                credentials: n[1],
                records: n[2],
            })
        }
    }
}

async fn start() -> (fandhe_auth_it_harness::RunningHarness, PgPool) {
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
    // 64 本が別の接続から同時に出るよう、接続数を並列数に合わせる。
    let pool = PgPoolOptions::new()
        .max_connections(64)
        .connect_with(opts)
        .await
        .expect("connect");
    install_invitation_schema(&pool).await.expect("schema");
    (running, pool)
}

async fn count(pool: &PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(pool)
        .await
        .expect("count")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn injection_and_concurrent_cases_pass_on_postgres() {
    let (running, pool) = start().await;

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::invitation::cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (2, 0));

    // 注入 300 招待 + 同時 100 招待。全部が消費済みで、本人・credential・記録が 1 件ずつ。
    assert_eq!(count(&pool, "SELECT count(*) FROM invitations").await, 400);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM invitations WHERE consumed = FALSE"
        )
        .await,
        0
    );
    for table in ["principals", "credentials", "change_records"] {
        let sql: &'static str = match table {
            "principals" => "SELECT count(*) FROM principals",
            "credentials" => "SELECT count(*) FROM credentials",
            _ => "SELECT count(*) FROM change_records",
        };
        assert_eq!(count(&pool, sql).await, 400);
    }

    pool.close().await;
    running.stop().expect("stops");
}

/// 注入点ごとに 100 回、注入つきの消費の直後に表の件数が変わらず、招待が未消費のままであること（AUDB-14）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn injection_leaves_no_partial_rows_on_postgres() {
    let (running, pool) = start().await;
    let store = PgInvitationStore::new(pool.clone());

    for (n, at) in [
        InvitationFault::AfterConsume,
        InvitationFault::AfterPrincipal,
        InvitationFault::BeforeCommit,
    ]
    .into_iter()
    .enumerate()
    {
        for attempt in 0..100u32 {
            // SECR-23: 招待の値は実行ごとに変わる値から作る。
            let r = std::collections::hash_map::RandomState::new()
                .build_hasher()
                .finish();
            let secret = SecretString::new(format!("{n}{attempt}{r:016x}"));
            let inv = |s: &SecretString| {
                PresentedInvitation::new(SecretString::new(s.expose().to_owned()))
                    .expect("non-empty")
            };
            let mut p = vec![0xC1, n as u8];
            p.extend_from_slice(&attempt.to_be_bytes());
            let mut c = p.clone();
            c[0] = 0xC2;
            let redemption = Recorded::new(
                InvitationRedemption::new(
                    inv(&secret),
                    PrincipalId::new(p).expect("principal"),
                    CredentialId::new(c).expect("credential"),
                ),
                ChangeKind::PrincipalCreation,
            );
            store
                .seed_invitation(&inv(&secret), 1_000_000)
                .await
                .expect("seed");

            let before = [
                count(&pool, "SELECT count(*) FROM principals").await,
                count(&pool, "SELECT count(*) FROM credentials").await,
                count(&pool, "SELECT count(*) FROM change_records").await,
                count(
                    &pool,
                    "SELECT count(*) FROM invitations WHERE consumed = FALSE",
                )
                .await,
            ];
            let r = store
                .redeem_invitation_interrupted(redemption, 1_000, at)
                .await;
            assert_eq!(r, Err(StoreError::Unknown));
            let after = [
                count(&pool, "SELECT count(*) FROM principals").await,
                count(&pool, "SELECT count(*) FROM credentials").await,
                count(&pool, "SELECT count(*) FROM change_records").await,
                count(
                    &pool,
                    "SELECT count(*) FROM invitations WHERE consumed = FALSE",
                )
                .await,
            ];
            assert_eq!(before, after, "partial rows at {at:?} attempt {attempt}");
        }
    }

    pool.close().await;
    running.stop().expect("stops");
}
