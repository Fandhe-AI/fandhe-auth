//! 停止（削除）の確定と別クライアントの発行の競合を PostgreSQL 参照実装に流す（TASK-615 5/6。AUDB-67 (c)）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格・`AUDB-67` の確定に数えない（ACPT-7）。(c) の期待と、確定を本人単位の失効で代える形は書き手の読み。
//! 6/6: 同じ DB の上で 4 通り (a)〜(d) を一式で流す（`record_suite_passes_on_one_database`。RVPG-25 の前提）。
//! 回数は試験の条件で要件の値ではない（THRT-29）。失敗の文に ID・接続文字列を出さない（SECR-23〜27）。

use fandhe_auth_adapter_pg::{
    PgIssuanceStore, PgRevocationStore, install_issuance_schema, install_revocation_schema,
};
use fandhe_auth_core::db_contract::{
    AgentRegistrationRevocation, ChangeKind, CredentialRevocation, IssuanceOutcome,
    IssuanceRequestId, IssuanceStore, IssuedClientId, LeasedOutboxNotice, NewIssuance,
    OutboxEntryId, OutboxSenderId, PrincipalClientIssuance, PrincipalId, PrincipalRevocation,
    PrincipalSessionsRevocation, Recorded, RevocationStore, SessionRevocation, StoreError,
};
use fandhe_auth_db_tests::contract::{self, issuance::IssuanceStopSeed};
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::future::Future;
use std::num::NonZeroU32;
use std::sync::Arc;

const TRIALS: u8 = 100;

/// 2 つの契約の包み。同じプールへ委譲する。
#[derive(Clone)]
struct Store {
    issuance: Arc<PgIssuanceStore>,
    revocation: Arc<PgRevocationStore>,
}

impl Store {
    fn new(pool: &PgPool) -> Self {
        Self {
            issuance: Arc::new(PgIssuanceStore::new(pool.clone())),
            revocation: Arc::new(PgRevocationStore::new(pool.clone())),
        }
    }
}

impl IssuanceStore for Store {
    fn issue_with_request_id(
        &self,
        i: &NewIssuance,
    ) -> impl Future<Output = Result<IssuanceOutcome, StoreError>> + Send {
        self.issuance.issue_with_request_id(i)
    }
    fn issuance_exists(
        &self,
        id: &IssuanceRequestId,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        self.issuance.issuance_exists(id)
    }
    fn issued_clients_of_principal(
        &self,
        p: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<IssuedClientId>, StoreError>> + Send {
        self.issuance.issued_clients_of_principal(p)
    }
}

impl RevocationStore for Store {
    fn lease_outbox_notice(
        &self,
        s: &OutboxSenderId,
        now_ms: i64,
        lease_ms: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        self.revocation.lease_outbox_notice(s, now_ms, lease_ms)
    }
    fn complete_outbox_notice(
        &self,
        e: &OutboxEntryId,
        now_ms: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        self.revocation.complete_outbox_notice(e, now_ms)
    }
    fn revoke_session_with_notice(
        &self,
        r: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation.revoke_session_with_notice(r)
    }
    fn revoke_principal_with_notice(
        &self,
        r: Recorded<PrincipalRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation.revoke_principal_with_notice(r)
    }
    fn revoke_principal_sessions_with_notice(
        &self,
        r: Recorded<PrincipalSessionsRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation.revoke_principal_sessions_with_notice(r)
    }
    fn revoke_credential_with_notice(
        &self,
        r: Recorded<CredentialRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation.revoke_credential_with_notice(r)
    }
    fn revoke_agent_registration_with_notice(
        &self,
        r: Recorded<AgentRegistrationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation.revoke_agent_registration_with_notice(r)
    }
}

impl IssuanceStopSeed for Store {
    fn seed_stop_principal(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation.seed_principal(principal)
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
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect_with(opts)
        .await
        .expect("connect");
    install_issuance_schema(&pool)
        .await
        .expect("issuance schema");
    install_revocation_schema(&pool)
        .await
        .expect("revocation schema");
    (running, pool)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn contract_cases_pass() {
    let (running, pool) = start().await;
    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::issuance::stop_race_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (3, 0));
    pool.close().await;
    running.stop().expect("stops");
}

fn ids(n: u8) -> (PrincipalId, IssuedClientId, IssuedClientId) {
    let mut p = vec![0xA9; 16];
    p[14] = 9;
    p[15] = n;
    let mut pre = vec![0xC9; 16];
    pre[14] = 9;
    pre[15] = n;
    let mut main = vec![0xCA; 16];
    main[14] = 9;
    main[15] = n;
    (
        PrincipalId::new(p).expect("principal"),
        IssuedClientId::new(pre).expect("client"),
        IssuedClientId::new(main).expect("client"),
    )
}

fn issuance(n: u8, sub: u8, p: &PrincipalId, c: &IssuedClientId) -> NewIssuance {
    let mut id = vec![0xB6; 32];
    id[29] = sub;
    id[30] = 0x6C;
    id[31] = n;
    NewIssuance::new(
        IssuanceRequestId::new(id).expect("request id"),
        PrincipalClientIssuance::new(p.clone(), c.clone(), 1_000),
    )
}

/// 別タスク・別接続で確定と発行を同時に出す実並行。分岐ごとの件数を数える。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn real_concurrency_never_loses_an_issued_record() {
    let (running, pool) = start().await;
    let (mut recorded, mut rejected, mut leaked, mut other) = (0usize, 0usize, 0usize, 0usize);
    for n in 0..TRIALS {
        let store = Store::new(&pool);
        let (p, pre_client, main_client) = ids(n);
        store.seed_stop_principal(&p).await.expect("seed");
        assert_eq!(
            store
                .issue_with_request_id(&issuance(n, 0, &p, &pre_client))
                .await,
            Ok(IssuanceOutcome::Issued)
        );
        let (s1, s2) = (store.clone(), store.clone());
        let p1 = p.clone();
        let new = issuance(n, 1, &p, &main_client);
        let stop = tokio::spawn(async move {
            let r = PrincipalRevocation::new(p1, 2_000);
            s1.revoke_principal_with_notice(Recorded::new(r, ChangeKind::Revocation))
                .await
        });
        let issue = tokio::spawn(async move { s2.issue_with_request_id(&new).await });
        assert_eq!(stop.await.expect("stop task"), Ok(()), "trial {n}: stop");
        let outcome = issue.await.expect("issue task");
        let got = store.issued_clients_of_principal(&p).await.expect("read");
        assert!(got.contains(&pre_client), "trial {n}: pre record missing");
        match outcome {
            Ok(IssuanceOutcome::Issued) if got.contains(&main_client) => recorded += 1,
            Ok(IssuanceOutcome::Issued) => leaked += 1,
            Err(StoreError::Rejected(_)) if !got.contains(&main_client) => rejected += 1,
            _ => other += 1,
        }
    }
    println!("stop-race: recorded={recorded} rejected={rejected} leaked={leaked} other={other}");
    assert_eq!(leaked, 0, "an issued client was missing from the records");
    assert_eq!(other, 0, "unexpected outcome");
    assert_eq!(recorded + rejected, usize::from(TRIALS));
    pool.close().await;
    running.stop().expect("stops");
}

/// 一式の ID（4 通り。AUDB-67）。
const SUITE_IDS: [&str; 6] = [
    "AUDB-67/hundred-issues-one-record",
    "AUDB-67/issued-implies-recorded",
    "AUDB-67/stop-race",
    "AUDB-67/issue-then-stop",
    "AUDB-67/stop-then-issue",
    "AUDB-67/read-own-records",
];

/// 契約の 2 つの表を同じ DB に流し、4 通りの全 ID が実行されて不合格 0 であること、
/// 記録の表に組の重複が無いことを確かめる。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn record_suite_passes_on_one_database() {
    let (running, pool) = start().await;
    let base = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::issuance::cases(),
    )
    .await;
    let race = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::issuance::stop_race_cases(),
    )
    .await;
    for id in SUITE_IDS {
        let n = [&base, &race]
            .iter()
            .flat_map(|r| r.outcomes().iter())
            .filter(|o| o.id() == id)
            .count();
        assert_eq!(n, 1, "case {id} not executed exactly once");
    }
    assert_eq!((base.failed(), race.failed()), (0, 0));
    let dup: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM (SELECT 1 FROM principal_client_issuances ",
        "GROUP BY principal_id, client_id HAVING count(*) > 1) d"
    ))
    .fetch_one(&pool)
    .await
    .expect("dup count");
    assert_eq!(dup, 0, "duplicate (principal, client) rows");
    pool.close().await;
    running.stop().expect("stops");
}
