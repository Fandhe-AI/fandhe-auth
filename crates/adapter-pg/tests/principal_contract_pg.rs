//! 連絡先の一意の契約ケースを PostgreSQL 参照実装に流す（TASK-610 6/8。AUDB-49）。Docker が要るので `#[ignore]`。
//! 参照実装での合格は組込み先の合格にも `AUDB-49` の確定にも数えない（ACPT-7）。
//! 受け入れ条件「連絡先が一意である」（#840）の分で、範囲外ではない。流す `contract::principal`・`PgPrincipalStore`・
//! `install_principal_schema` は main に既にあり、この変更はテストの追加だけである。

use fandhe_auth_adapter_pg::{PgPrincipalStore, install_principal_schema};
use fandhe_auth_core::db_contract::{
    ChangeKind, Contact, ContactRegistration, PrincipalId, PrincipalStore, Recorded, Rejection,
    RoleAssignment, StoreError,
};
use fandhe_auth_db_tests::contract::{
    self,
    principal::{PrincipalContactProbe, PrincipalSeed},
};
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::future::Future;

/// 準備は参照実装の固有の登録へ、読み返しは固定の文で数える。
struct Store {
    inner: PgPrincipalStore,
    pool: PgPool,
}

impl PrincipalStore for Store {
    fn register_principal_contact(
        &self,
        registration: Recorded<ContactRegistration>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.register_principal_contact(registration)
    }
    fn assign_principal_role(
        &self,
        assignment: Recorded<RoleAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.assign_principal_role(assignment)
    }
}

impl PrincipalSeed for Store {
    async fn seed_principal(&self, principal: &PrincipalId) -> Result<(), StoreError> {
        self.inner.seed_principal(principal).await
    }
}

impl PrincipalContactProbe for Store {
    fn count_contact_holders(
        &self,
        contact: &Contact,
        principals: &[PrincipalId],
    ) -> impl Future<Output = Result<usize, StoreError>> + Send {
        let ids: Vec<Vec<u8>> = principals.iter().map(|p| p.as_bytes().to_vec()).collect();
        let contact = contact.as_str().to_owned();
        async move {
            let n: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM principal_contacts WHERE contact = $1 AND principal_id = ANY($2)",
            )
            .bind(contact)
            .bind(ids)
            .fetch_one(&self.pool)
            .await
            .map_err(|_| StoreError::Unknown)?;
            usize::try_from(n).map_err(|_| StoreError::Unknown)
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn contact_unique_cases_pass_on_reference_impl() {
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
    // 64 本が複数の接続から同時に出るよう、接続数を並列数に合わせる。
    let pool = PgPoolOptions::new()
        .max_connections(64)
        .connect_with(opts)
        .await
        .expect("connect");
    install_principal_schema(&pool).await.expect("schema");

    let report = run_cases(
        "adapter-pg",
        || Store {
            inner: PgPrincipalStore::new(pool.clone()),
            pool: pool.clone(),
        },
        &contract::principal::cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (2, 0));

    // 参照実装に固有の確認: どの連絡先も 1 行だけ。
    let dup: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM (SELECT contact FROM principal_contacts GROUP BY contact HAVING count(*) > 1) d",
    )
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(dup, 0);

    // LIFE-18: 大文字小文字の変種は別の本人でも拒否する。
    let store = PgPrincipalStore::new(pool.clone());
    let ids = [0xD1u8, 0xD2].map(|b| PrincipalId::new(vec![b; 4]).expect("id"));
    for id in &ids {
        store.seed_principal(id).await.expect("seed");
    }
    let register = |id: &PrincipalId, value: &str| {
        let contact = Contact::new(value.to_owned()).expect("contact");
        store.register_principal_contact(Recorded::new(
            ContactRegistration::new(id.clone(), contact, 1),
            ChangeKind::Issuance,
        ))
    };
    assert_eq!(register(&ids[0], "variant@example.test").await, Ok(()));
    assert_eq!(
        register(&ids[1], "Variant@EXAMPLE.test").await,
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    );

    pool.close().await;
    running.stop().expect("stops");
}
