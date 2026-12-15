//! 渡す時刻だけで期限を判定する契約を PostgreSQL 参照実装に流す（TASK-593 5/8。AUDB-16・ADB-8）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格・`AUDB-16` の確定に数えない（ACPT-7）。復旧コードは契約が時刻を受けず、流せない。
//! 近い過去の置き方（期限 1.7e12 ms）は DB の時計が 2028 年末を過ぎると 5 年の窓を外れ、基準時刻の検査で不合格になる。

use fandhe_auth_adapter_pg::{
    PgAuthCodeStore, PgDeviceRequestStore, PgInvitationStore, PgSessionStore, PgTokenStore,
    PgWebauthnStateStore, install_auth_code_schema, install_device_request_schema,
    install_invitation_schema, install_session_schema, install_token_schema,
    install_webauthn_state_schema,
};
use fandhe_auth_core::db_contract::{
    AuthCodeGrantId, AuthCodeStore, AuthCodeValue, InvitationRedemption, InvitationStore,
    IssuedTokenSet, NewAuthCode, NewRefresh, PresentedInvitation, PrincipalId, Recorded,
    RefreshRotation, RefreshRotationOutcome, RegistrationAttempt, RegistrationReplay,
    ReinvitationRedemption, SessionId, StoreError, TokenStore,
};
use fandhe_auth_db_tests::contract::expiry_boundary::{
    ExpiryTarget, REPEATS, TimePlacement, judge_boundary, run_auth_code_expiry,
    run_device_code_expiry, run_invitation_expiry, run_refresh_expiry, run_state_expiry,
};
use fandhe_auth_db_tests::contract::invitation::InvitationSeed;
use fandhe_auth_db_tests::contract::session::SessionExpirySeed;
use fandhe_auth_db_tests::contract::token::RefreshSeed;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::future::Future;

/// 孤児規則のための包み。契約の操作と準備は参照実装へ委譲する。
struct CodeStore {
    codes: PgAuthCodeStore,
    sessions: PgSessionStore,
}

impl AuthCodeStore for CodeStore {
    fn issue_auth_code(
        &self,
        code: &NewAuthCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.codes.issue_auth_code(code)
    }

    fn exchange_auth_code(
        &self,
        code: &AuthCodeValue,
        now_ms: i64,
        issued: &IssuedTokenSet,
    ) -> impl Future<Output = Result<AuthCodeGrantId, StoreError>> + Send {
        self.codes.exchange_auth_code(code, now_ms, issued)
    }
}

impl SessionExpirySeed for CodeStore {
    fn seed_session_with_expiry(
        &self,
        id: &SessionId,
        created_at_ms: i64,
        auth_time_ms: i64,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let sessions = &self.sessions;
        let id = id.clone();
        async move {
            sessions
                .seed_session(&id, created_at_ms, auth_time_ms, expires_at_ms)
                .await
        }
    }
}

struct InvStore(PgInvitationStore);

impl InvitationStore for InvStore {
    fn redeem_invitation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.0.redeem_invitation(redemption, now_ms)
    }

    fn redeem_reinvitation(
        &self,
        redemption: Recorded<ReinvitationRedemption>,
        now_ms: i64,
    ) -> impl Future<Output = Result<PrincipalId, StoreError>> + Send {
        self.0.redeem_reinvitation(redemption, now_ms)
    }

    fn record_registration_attempt(
        &self,
        attempt: Recorded<RegistrationAttempt>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.0.record_registration_attempt(attempt)
    }

    fn match_registration_attempt(
        &self,
        replay: &RegistrationReplay,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        self.0.match_registration_attempt(replay)
    }
}

impl InvitationSeed for InvStore {
    fn seed_invitation(
        &self,
        invitation: &PresentedInvitation,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.0.seed_invitation(invitation, expires_at_ms)
    }
}

struct TokStore(PgTokenStore);

impl TokenStore for TokStore {
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        self.0.rotate_refresh(rotation)
    }
}

impl RefreshSeed for TokStore {
    fn seed_refresh(
        &self,
        first: &NewRefresh,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.0.seed_refresh(first)
    }
}

async fn db_now_ms(pool: &PgPool) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT (extract(epoch FROM clock_timestamp()) * 1000)::bigint")
        .fetch_one(pool)
        .await
        .expect("db clock")
}

#[tokio::test(flavor = "multi_thread")]
// Docker が要るため通常の `cargo test` では流さず `make it-db` で流す（本 crate の PG 契約試験と同じ扱い。
// 追跡: TASK-593・DPOL-20。対象は期限判定の 5 種の置き場）。
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn expiry_is_judged_from_the_passed_time_only() {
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
    install_webauthn_state_schema(&pool)
        .await
        .expect("state schema");
    install_session_schema(&pool).await.expect("session schema");
    install_auth_code_schema(&pool).await.expect("code schema");
    install_device_request_schema(&pool)
        .await
        .expect("device schema");
    install_invitation_schema(&pool)
        .await
        .expect("invitation schema");
    install_token_schema(&pool).await.expect("token schema");

    // 基準時刻は試験プロセス側の単一ソースにし、判定は渡した時刻だけで行う（AUDB-3・AUDB-16）。
    // DB の時計は、置き方の向き（過去・近い過去・未来）の整合確認にだけ使う（AUDB-6）。
    let reference = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("fits i64");
    let db_reference = db_now_ms(&pool).await;
    for placement in TimePlacement::ALL {
        placement
            .check_against(db_reference)
            .expect("placement holds");
    }

    let state = PgWebauthnStateStore::new(pool.clone());
    let code = CodeStore {
        codes: PgAuthCodeStore::new(pool.clone()),
        sessions: PgSessionStore::new(pool.clone()),
    };
    let device = PgDeviceRequestStore::new(pool.clone());
    let inv = InvStore(PgInvitationStore::new(pool.clone()));
    let tok = TokStore(PgTokenStore::new(pool.clone()));

    let results = [
        (
            ExpiryTarget::State,
            run_state_expiry(&state, REPEATS, reference).await,
        ),
        (
            ExpiryTarget::AuthCode,
            run_auth_code_expiry(&code, REPEATS, reference).await,
        ),
        (
            ExpiryTarget::DeviceCode,
            run_device_code_expiry(&device, REPEATS, reference).await,
        ),
        (
            ExpiryTarget::Invitation,
            run_invitation_expiry(&inv, REPEATS, reference).await,
        ),
        (
            ExpiryTarget::Refresh,
            run_refresh_expiry(&tok, REPEATS, reference).await,
        ),
    ];
    let mut failures = Vec::new();
    for (target, tally) in &results {
        if let Err(msg) = judge_boundary(*target, tally, REPEATS) {
            failures.push(msg);
        }
    }
    pool.close().await;
    running.stop().expect("stops");
    assert!(failures.is_empty(), "{failures:?}");
}
