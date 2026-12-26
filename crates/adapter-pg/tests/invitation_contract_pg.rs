//! 失敗の注入・同時消費・全文の後の注入と再試行の契約ケースを PostgreSQL 参照実装に流す（TASK-592 3/4・TASK-620 3/4。ADB-6・AUDB-14・AUDB-53）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格・`AUDB-14` の確定の範囲の拡大に数えない（ACPT-7）。
//! 契約ケースは戻り値と読み返しだけを見る。表の全体の数え直しはここだけが持つ。
//! 変異 M6-1（全文を別々の自動 commit にする）は試験の中の包み `M6Store` で PostgreSQL に流す（TASK-592 4/4）。

use fandhe_auth_adapter_pg::{InvitationFault, PgInvitationStore, install_invitation_schema};
use fandhe_auth_core::db_contract::{
    ChangeKind, Contact, CredentialId, InvitationRedemption, InvitationStore, PresentedInvitation,
    PrincipalId, Recorded, RegistrationBinding, Rejection, StoreError, WebauthnStateId,
};
use fandhe_auth_db_tests::contract::{
    self,
    invitation::{
        InvitationContactSeed, InvitationInterruptedRedeem, InvitationReadBack, InvitationSeed,
        RedeemInjection, RedemptionEffects, ReinvitationSeed,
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
        RedeemInjection::AfterCredential => InvitationFault::AfterCredential,
        RedeemInjection::AfterContact => InvitationFault::AfterContact,
        RedeemInjection::AfterRole => InvitationFault::AfterRole,
        RedeemInjection::AfterAttempt => InvitationFault::AfterAttempt,
        RedeemInjection::BeforeCommit => InvitationFault::BeforeCommit,
    }
}

impl InvitationStore for Store {
    fn record_registration_attempt(
        &self,
        attempt: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::RegistrationAttempt,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        self.inner.record_registration_attempt(attempt)
    }
    fn match_registration_attempt(
        &self,
        replay: &fandhe_auth_core::db_contract::RegistrationReplay,
    ) -> impl std::future::Future<
        Output = Result<
            Option<fandhe_auth_core::db_contract::PrincipalId>,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        self.inner.match_registration_attempt(replay)
    }
    fn redeem_reinvitation(
        &self,
        redemption: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::ReinvitationRedemption,
        >,
        now_ms: i64,
    ) -> impl std::future::Future<
        Output = Result<fandhe_auth_core::db_contract::PrincipalId, StoreError>,
    > + Send {
        self.inner.redeem_reinvitation(redemption, now_ms)
    }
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

impl InvitationContactSeed for Store {
    fn seed_invitation_with_contact(
        &self,
        invitation: &PresentedInvitation,
        contact: &Contact,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner
            .seed_invitation_with_contact(invitation, contact, expires_at_ms)
    }
}

impl ReinvitationSeed for Store {
    fn seed_reinvitation(
        &self,
        reinvitation: &fandhe_auth_core::db_contract::PresentedReinvitation,
        principal: &PrincipalId,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner
            .seed_reinvitation(reinvitation, principal, expires_at_ms)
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
const COUNT_CONTACTS: &str = "SELECT count(*) FROM principal_contacts WHERE principal_id = ANY($1)";
const COUNT_ROLES: &str = "SELECT count(*) FROM principal_roles WHERE principal_id = ANY($1)";
const COUNT_ATTEMPTS: &str =
    "SELECT count(*) FROM registration_attempts WHERE principal_id = ANY($1)";

impl InvitationReadBack for Store {
    fn count_redemption_effects(
        &self,
        principals: &[PrincipalId],
    ) -> impl Future<Output = Result<RedemptionEffects, StoreError>> + Send {
        let ids: Vec<Vec<u8>> = principals.iter().map(|p| p.as_bytes().to_vec()).collect();
        async move {
            let mut n = [0usize; 6];
            for (slot, sql) in n.iter_mut().zip([
                COUNT_PRINCIPALS,
                COUNT_CREDENTIALS,
                COUNT_RECORDS,
                COUNT_CONTACTS,
                COUNT_ROLES,
                COUNT_ATTEMPTS,
            ]) {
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
                contacts: n[3],
                roles: n[4],
                attempts: n[5],
            })
        }
    }
}

const CONSUME: &str = concat!(
    "UPDATE invitations SET consumed = TRUE ",
    "WHERE secret_sha256 = $1 AND consumed = FALSE AND $2 < expires_at_ms ",
    "AND contact IS NOT NULL RETURNING contact"
);

/// 変異 M6-1: 参照実装と同じ文を、トランザクションなしで 1 文ずつ自動 commit で流す。
/// 変異は試験の中だけに置き、`src/` と `fault-injection` feature は広げない（DPOL-30〜32）。
struct M6Store {
    store: Store,
}

impl M6Store {
    fn new(pool: &PgPool) -> Self {
        Self {
            store: Store::new(pool),
        }
    }

    async fn redeem(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
        stop: Option<RedeemInjection>,
    ) -> Result<(), StoreError> {
        let (change, records) = redemption.into_parts();
        let kinds: Option<Vec<&'static str>> = records
            .iter()
            .map(|r| match r.kind() {
                ChangeKind::PrincipalCreation => Some("principal_creation"),
                _ => None,
            })
            .collect();
        let kinds = kinds.ok_or(StoreError::Unknown)?;
        // SECR-4・SECR-16: expose はハッシュ化の直前だけ。
        let hash = ring::digest::digest(
            &ring::digest::SHA256,
            change.invitation().secret().expose().as_bytes(),
        )
        .as_ref()
        .to_vec();
        let pool = &self.store.pool;
        let principal = change.principal().as_bytes();
        let unknown = |_: sqlx::Error| StoreError::Unknown;
        let injected = Err(StoreError::Unknown);
        let consumed: Vec<(String,)> = sqlx::query_as(CONSUME)
            .bind(&hash)
            .bind(now_ms)
            .fetch_all(pool)
            .await
            .map_err(unknown)?;
        let [(contact,)] = consumed.as_slice() else {
            // 未消費で期限切れのときだけ `Expired`（連絡先の有無によらず）。
            let row: Option<(bool, i64)> = sqlx::query_as(
                "SELECT consumed, expires_at_ms FROM invitations WHERE secret_sha256 = $1",
            )
            .bind(&hash)
            .fetch_optional(pool)
            .await
            .map_err(unknown)?;
            return Err(StoreError::Rejected(match row {
                Some((false, exp)) if now_ms >= exp => Rejection::Expired,
                _ => Rejection::AlreadyConsumed,
            }));
        };
        if stop == Some(RedeemInjection::AfterConsume) {
            return injected;
        }
        sqlx::query("INSERT INTO principals (principal_id) VALUES ($1)")
            .bind(principal)
            .execute(pool)
            .await
            .map_err(unknown)?;
        if stop == Some(RedeemInjection::AfterPrincipal) {
            return injected;
        }
        sqlx::query("INSERT INTO credentials (credential_id, principal_id) VALUES ($1, $2)")
            .bind(change.first_credential().credential_id().as_bytes())
            .bind(principal)
            .execute(pool)
            .await
            .map_err(unknown)?;
        if stop == Some(RedeemInjection::AfterCredential) {
            return injected;
        }
        sqlx::query(
            "INSERT INTO principal_contacts (principal_id, contact, at_ms) VALUES ($1, $2, $3)",
        )
        .bind(principal)
        .bind(contact)
        .bind(now_ms)
        .execute(pool)
        .await
        .map_err(unknown)?;
        if stop == Some(RedeemInjection::AfterContact) {
            return injected;
        }
        sqlx::query(
            "INSERT INTO principal_roles (principal_id, role, at_ms) VALUES ($1, 'member', $2)",
        )
        .bind(principal)
        .bind(now_ms)
        .execute(pool)
        .await
        .map_err(unknown)?;
        if stop == Some(RedeemInjection::AfterRole) {
            return injected;
        }
        sqlx::query(concat!(
            "INSERT INTO registration_attempts ",
            "(state_id, invitation_sha256, principal_id, credential_id, binding_sha256, at_ms) ",
            "VALUES ($1, $2, $3, $4, $5, $6)"
        ))
        .bind(change.state().as_bytes())
        .bind(&hash)
        .bind(principal)
        .bind(change.first_credential().credential_id().as_bytes())
        .bind(sha256(change.binding().secret()))
        .bind(now_ms)
        .execute(pool)
        .await
        .map_err(unknown)?;
        if stop == Some(RedeemInjection::AfterAttempt) {
            return injected;
        }
        for kind in kinds {
            sqlx::query("INSERT INTO change_records (principal_id, kind) VALUES ($1, $2)")
                .bind(principal)
                .bind(kind)
                .execute(pool)
                .await
                .map_err(unknown)?;
        }
        if stop == Some(RedeemInjection::BeforeCommit) {
            return injected;
        }
        Ok(())
    }
}

impl InvitationStore for M6Store {
    fn record_registration_attempt(
        &self,
        attempt: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::RegistrationAttempt,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        self.store.inner.record_registration_attempt(attempt)
    }
    fn match_registration_attempt(
        &self,
        replay: &fandhe_auth_core::db_contract::RegistrationReplay,
    ) -> impl std::future::Future<
        Output = Result<
            Option<fandhe_auth_core::db_contract::PrincipalId>,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        self.store.inner.match_registration_attempt(replay)
    }
    fn redeem_reinvitation(
        &self,
        redemption: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::ReinvitationRedemption,
        >,
        now_ms: i64,
    ) -> impl std::future::Future<
        Output = Result<fandhe_auth_core::db_contract::PrincipalId, StoreError>,
    > + Send {
        self.store.inner.redeem_reinvitation(redemption, now_ms)
    }
    fn redeem_invitation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.redeem(redemption, now_ms, None)
    }
}

impl InvitationSeed for M6Store {
    fn seed_invitation(
        &self,
        invitation: &PresentedInvitation,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.store.seed_invitation(invitation, expires_at_ms)
    }
}

impl InvitationContactSeed for M6Store {
    fn seed_invitation_with_contact(
        &self,
        invitation: &PresentedInvitation,
        contact: &Contact,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.store
            .seed_invitation_with_contact(invitation, contact, expires_at_ms)
    }
}

impl InvitationInterruptedRedeem for M6Store {
    fn redeem_invitation_interrupted(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
        at: RedeemInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.redeem(redemption, now_ms, Some(at))
    }
}

impl InvitationReadBack for M6Store {
    fn count_redemption_effects(
        &self,
        principals: &[PrincipalId],
    ) -> impl Future<Output = Result<RedemptionEffects, StoreError>> + Send {
        self.store.count_redemption_effects(principals)
    }
}

fn sha256(secret: &SecretString) -> Vec<u8> {
    // SECR-16: expose はハッシュ化の直前だけ。
    ring::digest::digest(&ring::digest::SHA256, secret.expose().as_bytes())
        .as_ref()
        .to_vec()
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
    assert_eq!((report.executed(), report.failed()), (6, 0));

    // 注入 300 + 同時 100 + 再試行 700 + 連絡先つきの同時 100 + IDLK-26 の連絡先なし 100・連絡先つきの対照 100。
    // AUDB-15 の重複は試行 10 × 4 種で、招待 80（未消費で残るのは連絡先の重複の 10）・本人 70。
    // 未消費で残るのは連絡先なしの 100 と上の 10 だけ。本人・credential・記録・role・冪等の記録・連絡先は 1 件ずつ。
    assert_eq!(
        count(&pool, "SELECT count(*) FROM invitations").await,
        1_480
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM invitations WHERE consumed = FALSE"
        )
        .await,
        110
    );
    for sql in [
        "SELECT count(*) FROM principals",
        "SELECT count(*) FROM credentials",
        "SELECT count(*) FROM change_records",
        "SELECT count(*) FROM principal_roles",
        "SELECT count(*) FROM registration_attempts",
    ] {
        assert_eq!(count(&pool, sql).await, 1_370);
    }
    assert_eq!(
        count(&pool, "SELECT count(*) FROM principal_contacts").await,
        1_370
    );

    pool.close().await;
    running.stop().expect("stops");
}

/// 再招待の契約ケース（AUDB-49）を流す。再招待は本人を作らないので、表の本人の行数は消費した招待の数と一致する。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn reinvitation_cases_pass_on_reference_impl() {
    let (running, pool) = start().await;

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::invitation::reinvitation_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (3, 0));

    // 本人は招待の消費だけが作る。流れ 10・拒否 10 × 2・同時 100 の計 130 人（P2 を含む）。
    assert_eq!(count(&pool, "SELECT count(*) FROM principals").await, 130);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM invitations WHERE consumed = FALSE"
        )
        .await,
        0
    );

    pool.close().await;
    running.stop().expect("stops");
}

/// 登録の再送の照合の契約ケース（LIFE-11・THRT-25）を流す。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn replay_cases_pass_on_reference_impl() {
    let (running, pool) = start().await;

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::invitation::replay::replay_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (4, 0));

    // 1 回につき本人は一致 1・混ぜ合わせ 2・期限 1・記録 2。冪等の記録と変更記録は単独の記録の分が 1 増える。
    assert_eq!(count(&pool, "SELECT count(*) FROM principals").await, 60);
    for sql in [
        "SELECT count(*) FROM registration_attempts",
        "SELECT count(*) FROM change_records",
    ] {
        assert_eq!(count(&pool, sql).await, 70);
    }
    // 期限切れで拒んだ招待だけが未消費で残る。
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM invitations WHERE consumed = FALSE"
        )
        .await,
        10
    );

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
        InvitationFault::AfterCredential,
        InvitationFault::AfterContact,
        InvitationFault::AfterRole,
        InvitationFault::AfterAttempt,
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
            let mut st = p.clone();
            st[0] = 0xC3;
            let redemption = Recorded::new(
                InvitationRedemption::new(
                    inv(&secret),
                    PrincipalId::new(p).expect("principal"),
                    CredentialId::new(c).expect("credential"),
                    WebauthnStateId::new(st).expect("state"),
                    RegistrationBinding::new(SecretString::new(format!("b{}", secret.expose())))
                        .expect("binding"),
                ),
                ChangeKind::PrincipalCreation,
            );
            // 連絡先は実行時に作り、予約済みの無効なドメインを使う（SECR-23）。
            let contact = Contact::new(format!("u{r:016x}@example.invalid")).expect("contact");
            store
                .seed_invitation_with_contact(&inv(&secret), &contact, 1_000_000)
                .await
                .expect("seed");

            let before = [
                count(&pool, "SELECT count(*) FROM principals").await,
                count(&pool, "SELECT count(*) FROM credentials").await,
                count(&pool, "SELECT count(*) FROM change_records").await,
                count(&pool, "SELECT count(*) FROM principal_contacts").await,
                count(&pool, "SELECT count(*) FROM principal_roles").await,
                count(&pool, "SELECT count(*) FROM registration_attempts").await,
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
                count(&pool, "SELECT count(*) FROM principal_contacts").await,
                count(&pool, "SELECT count(*) FROM principal_roles").await,
                count(&pool, "SELECT count(*) FROM registration_attempts").await,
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

/// 変異 M6-1 を PostgreSQL で流すと、注入のケースと再試行のケースだけが不合格になること（ADB-6・AUDB-53）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn m6_1_is_caught_by_the_injection_case() {
    let (running, pool) = start().await;

    let report = run_cases(
        "adapter-pg-m6-1",
        || M6Store::new(&pool),
        &contract::invitation::cases(),
    )
    .await;
    let failed: Vec<usize> = (0..report.executed())
        .filter(|i| report.outcomes()[*i].failure().is_some())
        .collect();
    assert_eq!(report.executed(), 6);
    assert_eq!(failed, vec![0, 2, 5]);

    pool.close().await;
    running.stop().expect("stops");
}
