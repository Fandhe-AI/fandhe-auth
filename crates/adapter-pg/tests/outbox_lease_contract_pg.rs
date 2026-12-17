//! 多送信者の送出の契約ケースを PostgreSQL 参照実装に流す（TASK-599 4/8。ADB-14・AUDB-22）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格・`AUDB-22` の確定に数えない（ACPT-7）。
//! 「2 プロセス」は接続プールを分けた 2 つの store で表す。OS のプロセスの分離は `outbox_lease_sigkill_pg.rs`（#788）が行う。

use std::future::Future;
use std::num::NonZeroU32;

use fandhe_auth_adapter_pg::{PgRevocationStore, install_revocation_schema};
use fandhe_auth_core::db_contract::{
    LeasedOutboxNotice, OutboxEntryId, OutboxJti, OutboxSenderId, RevocationStore, StoreError,
};
use fandhe_auth_db_tests::contract::{
    self,
    revocation::{OutboxNoticeSeed, seed_outbox_notices, send_with_senders},
};
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

/// 孤児規則のための包み。準備は参照実装の固有の投入へ、貸出と完了は契約の操作へ委譲する。
struct Store(PgRevocationStore);

impl RevocationStore for Store {
    fn revoke_principal_sessions_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::PrincipalSessionsRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn lease_outbox_notice(
        &self,
        sender: &OutboxSenderId,
        now_ms: i64,
        lease_ms: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        self.0.lease_outbox_notice(sender, now_ms, lease_ms)
    }

    fn complete_outbox_notice(
        &self,
        entry_id: &OutboxEntryId,
        now_ms: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        self.0.complete_outbox_notice(entry_id, now_ms)
    }
    fn revoke_session_with_notice(
        &self,
        r: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::SessionRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        self.0.revoke_session_with_notice(r)
    }
    fn revoke_principal_with_notice(
        &self,
        r: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::PrincipalRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        self.0.revoke_principal_with_notice(r)
    }
    fn revoke_credential_with_notice(
        &self,
        r: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::CredentialRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        self.0.revoke_credential_with_notice(r)
    }
    fn revoke_agent_registration_with_notice(
        &self,
        r: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::AgentRegistrationRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        self.0.revoke_agent_registration_with_notice(r)
    }
}

impl OutboxNoticeSeed for Store {
    fn seed_outbox_notice(
        &self,
        entry_id: &OutboxEntryId,
        jti: &OutboxJti,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.0.seed_outbox_notice(entry_id, jti)
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn multi_sender_send_has_no_duplicate_and_no_loss() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");

    let opts = || {
        PgConnectOptions::new()
            .host(&ep.host)
            .port(ep.port)
            .username(&ep.user)
            .database(&ep.dbname)
            .password(ep.password.expose())
            .ssl_mode(PgSslMode::Require)
    };
    let connect = |n: u32| PgPoolOptions::new().max_connections(n).connect_with(opts());
    // 16 本の送信者が同時に接続を持てる数。
    let pool = connect(20).await.expect("connect");
    install_revocation_schema(&pool).await.expect("schema");

    // (i) 契約の表。
    let report = run_cases(
        "adapter-pg",
        || Store(PgRevocationStore::new(pool.clone())),
        &contract::revocation::outbox_lease_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (2, 0));

    // (ii) 接続プールを分けた 2 つの store を「2 プロセス」として流す。
    let pool_a = connect(10).await.expect("connect a");
    let pool_b = connect(10).await.expect("connect b");
    let a = Store(PgRevocationStore::new(pool_a.clone()));
    let b = Store(PgRevocationStore::new(pool_b.clone()));
    let seeded = seed_outbox_notices(&a, 0xB2, 10_000).await.expect("seed");
    let lease = NonZeroU32::new(600_000).expect("nonzero");
    let tally = send_with_senders(&[&a, &b], 8, 1_700_000_000_000, lease, &seeded).await;
    eprintln!("outbox multi-sender tally: {tally:?}");
    assert!(tally.is_clean(), "{tally:?}");

    // 参照実装だけが持つ確認: 未完了の行が残らない。
    let open: i64 =
        sqlx::query_scalar("SELECT count(*) FROM outbox_notices WHERE completed_at_ms IS NULL")
            .fetch_one(&pool)
            .await
            .expect("count");
    assert_eq!(open, 0);

    pool_a.close().await;
    pool_b.close().await;
    pool.close().await;
    running.stop().expect("stops");
}
