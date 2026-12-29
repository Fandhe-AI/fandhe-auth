//! 渡す時刻だけで期限を判定する契約を PostgreSQL 参照実装に流す（TASK-593 5/8。AUDB-16・ADB-8）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格・`AUDB-16` の確定に数えない（ACPT-7）。復旧コードは契約が時刻を受けず、流せない。
//! 6/8: 変異 M8-1（state の消費の期限比較で DB の現在時刻を使う）を `m8_1_state_is_detected` が検知する。
//! 参照実装での検知は AUDB-16 の確定に数えない（ACPT-7）。
//! 近い過去の置き方（期限 1.7e12 ms）は DB の時計が 2028 年末を過ぎると 5 年の窓を外れ、基準時刻の検査で不合格になる。

use fandhe_auth_adapter_pg::{
    PgAuthCodeStore, PgDeviceRequestStore, PgInvitationStore, PgSessionStore, PgTokenStore,
    PgWebauthnStateStore, install_auth_code_schema, install_device_request_schema,
    install_invitation_schema, install_session_schema, install_token_schema,
    install_webauthn_state_schema,
};
use fandhe_auth_core::db_contract::{
    AuthCodeBinding, AuthCodeGrant, AuthCodeStore, AuthCodeValue, Contact, InvitationRedemption,
    InvitationStore, IssuedTokenSet, NewAuthCode, NewRefresh, PresentedInvitation, PrincipalId,
    Recorded, RefreshRotation, RefreshRotationOutcome, RegistrationAttempt, RegistrationReplay,
    ReinvitationRedemption, Rejection, SessionId, StoreError, TokenStore, WebauthnState,
    WebauthnStateId, WebauthnStatePayload, WebauthnStateStore,
};
use fandhe_auth_db_tests::contract::expiry_boundary::{
    BoundaryPoint, ExpiryTally, ExpiryTarget, REPEATS, TimePlacement, judge_boundary,
    run_auth_code_expiry, run_device_code_expiry, run_invitation_expiry, run_refresh_expiry,
    run_state_expiry,
};
use fandhe_auth_db_tests::contract::invitation::InvitationContactSeed;
use fandhe_auth_db_tests::contract::session::SessionExpirySeed;
use fandhe_auth_db_tests::contract::token::RefreshSeed;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{PgPool, Row};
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
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
    ) -> impl Future<Output = Result<AuthCodeGrant, StoreError>> + Send {
        self.codes
            .exchange_auth_code(code, presented, now_ms, issued)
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
                .seed_standard_session(&id, created_at_ms, auth_time_ms, expires_at_ms)
                .await
        }
    }
}

struct InvStore(PgInvitationStore);

impl InvitationStore for InvStore {
    fn find_invitation(
        &self,
        invitation: &fandhe_auth_core::db_contract::PresentedInvitation,
    ) -> impl std::future::Future<
        Output = Result<
            fandhe_auth_core::invitation::InviteRecord,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        self.0.find_invitation(invitation)
    }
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

impl InvitationContactSeed for InvStore {
    fn seed_invitation_with_contact(
        &self,
        invitation: &PresentedInvitation,
        contact: &Contact,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.0
            .seed_invitation_with_contact(invitation, contact, expires_at_ms)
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

    fn revoke_refresh_lineage(
        &self,
        revocation: Recorded<fandhe_auth_core::db_contract::RefreshLineageRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.0.revoke_refresh_lineage(revocation)
    }
}

impl RefreshSeed for TokStore {
    fn seed_refresh(
        &self,
        first: &NewRefresh,
        client: &fandhe_auth_core::db_contract::AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.0.seed_refresh(first, client)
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

/// 変異 M8-1: 消費の期限の比較を、渡した時刻でなく DB の現在時刻で行う。
/// 試験内の非公開の型で、feature・環境変数で切り替えない（DPOL-30〜32）。
/// 時刻の規則（DB の現在時刻関数を使わない。AUDB-16）に意図して反するので、本番の実装に持ち込まない。
struct M81StateStore {
    pool: PgPool,
    inner: PgWebauthnStateStore,
}

const M81_CONSUME: &str = "WITH cur AS (\
    SELECT consumed FROM webauthn_states WHERE state_id = $1\
), upd AS (\
    UPDATE webauthn_states SET consumed = TRUE \
    WHERE state_id = $1 AND consumed = FALSE \
    AND (extract(epoch FROM now()) * 1000)::bigint < expires_at_ms \
    RETURNING expires_at_ms, payload\
) \
SELECT (SELECT consumed FROM cur) AS cur_consumed, \
    upd.expires_at_ms AS upd_exp, upd.payload AS upd_payload \
FROM (SELECT 1) AS one LEFT JOIN upd ON TRUE";

impl WebauthnStateStore for M81StateStore {
    fn issue_webauthn_state(
        &self,
        state: &WebauthnState,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.issue_webauthn_state(state)
    }

    fn consume_webauthn_state(
        &self,
        id: &WebauthnStateId,
        _now_ms: i64,
    ) -> impl Future<Output = Result<Option<WebauthnState>, StoreError>> + Send {
        let pool = self.pool.clone();
        let id = id.clone();
        async move {
            let r = sqlx::query(M81_CONSUME)
                .bind(id.as_bytes().to_vec())
                .fetch_one(&pool)
                .await
                .map_err(|_| StoreError::Unknown)?;
            let col = |_| StoreError::Unknown;
            let exp: Option<i64> = r.try_get("upd_exp").map_err(col)?;
            let bytes: Option<Vec<u8>> = r.try_get("upd_payload").map_err(col)?;
            let consumed: Option<bool> = r.try_get("cur_consumed").map_err(col)?;
            match (exp, bytes, consumed) {
                (Some(e), Some(b), _) => {
                    let payload = WebauthnStatePayload::new(b).ok_or(StoreError::Unknown)?;
                    Ok(Some(WebauthnState::new(id, e, payload)))
                }
                (None, None, None) => Ok(None),
                (None, None, Some(true)) => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
                (None, None, Some(false)) => Err(StoreError::Rejected(Rejection::Expired)),
                _ => Err(StoreError::Unknown),
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum M81Reading {
    Detected,
    Undetected,
    NoMeasure,
}

/// 実測のない・流し切れていない集計は `NoMeasure`（検知に数えない。AUDB-6）。
/// 検知は、未来側で期限切れであるべき点が受理された確定的な誤りだけ。
fn read_m8_1(tally: &ExpiryTally) -> M81Reading {
    let complete = tally.failed() == 0
        && tally.not_expressible() == 0
        && tally.sets() == TimePlacement::ALL.len() * REPEATS;
    if !complete {
        return M81Reading::NoMeasure;
    }
    if judge_boundary(ExpiryTarget::State, tally, REPEATS).is_ok() {
        return M81Reading::Undetected;
    }
    let wrong = [BoundaryPoint::Exactly, BoundaryPoint::AfterOneMs]
        .into_iter()
        .any(|p| tally.cell(TimePlacement::Future2100, p).valid > 0);
    if wrong {
        M81Reading::Detected
    } else {
        M81Reading::NoMeasure
    }
}

#[tokio::test(flavor = "multi_thread")]
// 変異は state だけ。対照の後に表を空にしてから変異を流す（実行関数の連番は呼び出しごとに 0 から数えるため、
// 同じ表に続けて流すと ID が衝突して見かけ上の検知になる）。追跡: TASK-593 6/8・AUDB-16。
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn m8_1_state_is_detected() {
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

    let control = PgWebauthnStateStore::new(pool.clone());
    let control_tally = run_state_expiry(&control, REPEATS, reference).await;
    let control_ok = judge_boundary(ExpiryTarget::State, &control_tally, REPEATS).is_ok();

    sqlx::query("TRUNCATE webauthn_states")
        .execute(&pool)
        .await
        .expect("truncate");
    let mutant = M81StateStore {
        pool: pool.clone(),
        inner: PgWebauthnStateStore::new(pool.clone()),
    };
    let tally = run_state_expiry(&mutant, REPEATS, reference).await;
    let reading = read_m8_1(&tally);
    pool.close().await;
    running.stop().expect("stops");
    assert!(control_ok, "state control did not pass");
    assert_eq!(reading, M81Reading::Detected);
}

#[tokio::test]
async fn reading_requires_a_complete_run_and_a_wrong_acceptance() {
    // 実行できない集計（繰り返し 0）は実測なし。
    let empty = run_state_expiry(&Rejecting, 0, 1_800_000_000_000).await;
    assert_eq!(read_m8_1(&empty), M81Reading::NoMeasure);

    // 完走しても未来側の誤受理が無ければ実測なし（AUDB-6）。
    let full = run_state_expiry(&Rejecting, REPEATS, 1_800_000_000_000).await;
    assert_eq!(read_m8_1(&full), M81Reading::NoMeasure);
}

/// 何も保存・消費しない偽の保存（読みの単体試験用）。
struct Rejecting;

impl WebauthnStateStore for Rejecting {
    fn issue_webauthn_state(
        &self,
        _: &WebauthnState,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Ok(()))
    }

    fn consume_webauthn_state(
        &self,
        _: &WebauthnStateId,
        _: i64,
    ) -> impl Future<Output = Result<Option<WebauthnState>, StoreError>> + Send {
        std::future::ready(Ok(None))
    }
}
