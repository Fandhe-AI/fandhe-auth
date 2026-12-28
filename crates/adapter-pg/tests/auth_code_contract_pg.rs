//! 同時交換と再提示（TASK-589 5/8。AUDB-10）、セッションの失効後と書き込み直前の失効（6/8。AUDB-11）、別クライアントの提示（TASK-609 5/8。AUDB-48）と交換の戻り値の反映（6/8。AUDB-48）の契約ケースを
//! PostgreSQL 参照実装に流す（ADB-3）。Docker が要るので `#[ignore]`。
//! 途中失敗の注入（TASK-619 3/4。AUDB-52）は `fault-injection` feature 限定の口で流し、行を数えて「発行だけ」「記録だけ」の孤児が無いことも確かめる。
//! 提示の不一致と再保存の拒否（TASK-718。OPRV-32・OPRV-34・AUDB-30）も流す。
//! 一式の入口（TASK-619 4/4。AUDB-52）は 6 表・17 ケースを表ごとに新しい DB へ流し、ID ごとの件数と不合格 0 を照らす。
//! 参照実装での合格で、組込み先の実装の合格・`AUDB-10`・`AUDB-11`・`AUDB-48`・`OPRV-32` の確定の範囲の拡大に数えない（ACPT-7）。
//! 契約ケースは戻り値と試験専用の読み出しだけを見る。行数の確認はここだけが持つ。
//! `fault-injection` は Cargo.toml の自己 dev-dependency で試験の build に常に有効になるので、この試験は feature の条件付けを要さない（既定の lib の build には入らない）。

use fandhe_auth_adapter_pg::{
    AuthCodeFault, PgAuthCodeStore, PgSessionStore, install_auth_code_schema,
    install_session_schema,
};
use fandhe_auth_core::db_contract::{
    AuthCodeBinding, AuthCodeGrant, AuthCodeStore, AuthCodeValue, IssuedTokenSet, NewAuthCode,
    Recorded, Rejection, SessionId, SessionOriginRevocation, SessionRevocation, SessionStore,
    SessionTouchInterval, SessionTouchOutcome, StoreError,
};
use fandhe_auth_db_tests::contract::{
    self,
    auth_code::{
        AuthCodeIssuedReadBack, AuthCodePausedExchange, ExchangePause, IssuedCounts,
        injection::{
            AuthCodeInterruptedExchange, AuthCodeRecordReadBack, ExchangeInjection, RecordCounts,
        },
    },
    session::SessionExpirySeed,
};
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::future::Future;

/// 孤児規則のための包み。契約の操作と準備は参照実装へ委譲し、読み出しは発行物の表の失効の印を数える。
struct Store {
    codes: PgAuthCodeStore,
    sessions: PgSessionStore,
    pool: PgPool,
}

impl Store {
    fn new(pool: &PgPool) -> Self {
        Self {
            codes: PgAuthCodeStore::new(pool.clone()),
            sessions: PgSessionStore::new(pool.clone()),
            pool: pool.clone(),
        }
    }
}

impl AuthCodeStore for Store {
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

impl SessionExpirySeed for Store {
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

impl SessionStore for Store {
    fn insert_session(
        &self,
        _record: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::SessionRecord,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn authenticate_session(
        &self,
        _presented: &fandhe_auth_core::db_contract::PresentedSession,
        _now_ms: i64,
    ) -> impl std::future::Future<
        Output = Result<
            Option<fandhe_auth_core::db_contract::AuthenticatedSession>,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn list_principal_sessions(
        &self,
        _: &fandhe_auth_core::db_contract::PrincipalId,
        _: Option<&fandhe_auth_core::db_contract::SessionId>,
        _: i64,
    ) -> impl std::future::Future<
        Output = Result<
            Vec<fandhe_auth_core::db_contract::PrincipalSessionSummary>,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn touch_session(
        &self,
        id: &SessionId,
        now_ms: i64,
        interval: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        self.sessions.touch_session(id, now_ms, interval)
    }

    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.sessions.revoke_session(revocation)
    }

    fn revoke_sessions_by_connection(
        &self,
        revocation: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.sessions.revoke_sessions_by_connection(revocation)
    }

    fn record_session_reauthentication(
        &self,
        reauthentication: Recorded<fandhe_auth_core::db_contract::SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.sessions
            .record_session_reauthentication(reauthentication)
    }

    fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl Future<
        Output = Result<Option<fandhe_auth_core::db_contract::SessionAuthentication>, StoreError>,
    > + Send {
        self.sessions.session_authentication(id, now_ms)
    }

    fn assign_session_scope(
        &self,
        assignment: Recorded<fandhe_auth_core::db_contract::SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.sessions.assign_session_scope(assignment)
    }
}

/// 交換の条件の読み 1 回（自動 commit。トランザクションもロックも張らない）。
const READ_LIVE: &str = "SELECT count(*) FROM auth_codes c \
    JOIN auth_sessions s ON s.session_id_sha256 = c.session_id_sha256 \
    WHERE c.code_sha256 = $1 AND c.consumed = FALSE AND $2 < c.expires_at_ms \
    AND s.revoked_at_ms IS NULL AND $2 < s.expires_at_ms";

impl AuthCodePausedExchange for Store {
    fn exchange_auth_code_paused(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
        pause: &ExchangePause,
    ) -> impl Future<Output = Result<AuthCodeGrant, StoreError>> + Send {
        let hash = sha256(code.secret().expose());
        async move {
            let live: i64 = sqlx::query_scalar(READ_LIVE)
                .bind(hash)
                .bind(now_ms)
                .fetch_one(&self.pool)
                .await
                .map_err(|_| StoreError::Unknown)?;
            pause.arrive();
            pause.released().await;
            if live == 0 {
                return Err(StoreError::Rejected(Rejection::Expired));
            }
            self.codes
                .exchange_auth_code(code, presented, now_ms, issued)
                .await
        }
    }
}

/// refresh の有効は系列の失効の印から、jti の有効は発行物の行の印から読む。
const COUNT: &str = "SELECT count(*), \
    count(*) FILTER (WHERE l.revoked_at_ms IS NULL), \
    count(*) FILTER (WHERE i.revoked_at_ms IS NULL) \
    FROM auth_code_issued_tokens i \
    JOIN refresh_lineages l ON l.lineage_id = i.lineage_id WHERE i.code_sha256 = $1";

impl AuthCodeIssuedReadBack for Store {
    fn count_issued(
        &self,
        code: &AuthCodeValue,
    ) -> impl Future<Output = Result<IssuedCounts, StoreError>> + Send {
        // 平文は DB へ送らない（SECR-23）。
        let hash = sha256(code.secret().expose());
        async move {
            let (stored, refresh, jti): (i64, i64, i64) = sqlx::query_as(COUNT)
                .bind(hash)
                .fetch_one(&self.pool)
                .await
                .map_err(|_| StoreError::Unknown)?;
            let count = |n| usize::try_from(n).map_err(|_| StoreError::Unknown);
            Ok(IssuedCounts {
                stored: count(stored)?,
                live_refresh: count(refresh)?,
                live_access_jti: count(jti)?,
            })
        }
    }
}

fn fault(at: ExchangeInjection) -> AuthCodeFault {
    match at {
        ExchangeInjection::AfterConsume => AuthCodeFault::AfterConsume,
        ExchangeInjection::AfterLineageStart => AuthCodeFault::AfterLineageStart,
        ExchangeInjection::AfterIssue => AuthCodeFault::AfterIssue,
        ExchangeInjection::AfterIssueRecord => AuthCodeFault::AfterIssueRecord,
        ExchangeInjection::AfterRevoke => AuthCodeFault::AfterRevoke,
        ExchangeInjection::AfterLineageRevoke => AuthCodeFault::AfterLineageRevoke,
        ExchangeInjection::AfterRevocationRecord => AuthCodeFault::AfterRevocationRecord,
    }
}

impl AuthCodeInterruptedExchange for Store {
    fn exchange_auth_code_interrupted(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
        at: ExchangeInjection,
    ) -> impl Future<Output = Result<AuthCodeGrant, StoreError>> + Send {
        self.codes
            .exchange_auth_code_interrupted(code, presented, now_ms, issued, fault(at))
    }
}

const COUNT_RECORDS: &str = "SELECT count(*) FILTER (WHERE kind = 'issuance'), \
    count(*) FILTER (WHERE kind = 'revocation') \
    FROM auth_code_change_records WHERE code_sha256 = $1";

impl AuthCodeRecordReadBack for Store {
    fn count_records(
        &self,
        code: &AuthCodeValue,
    ) -> impl Future<Output = Result<RecordCounts, StoreError>> + Send {
        let hash = sha256(code.secret().expose());
        async move {
            let (i, r): (i64, i64) = sqlx::query_as(COUNT_RECORDS)
                .bind(hash)
                .fetch_one(&self.pool)
                .await
                .map_err(|_| StoreError::Unknown)?;
            Ok(RecordCounts {
                issuance: usize::try_from(i).map_err(|_| StoreError::Unknown)?,
                revocation: usize::try_from(r).map_err(|_| StoreError::Unknown)?,
            })
        }
    }
}

fn sha256(s: &str) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, s.as_bytes())
        .as_ref()
        .to_vec()
}

/// 起動して接続し、表を作る。接続数は並列数に合わせる。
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
    // 64 本が複数の接続から同時に出るよう、接続数を並列数に合わせる。
    let pool = PgPoolOptions::new()
        .max_connections(64)
        .connect_with(opts)
        .await
        .expect("connect");
    install_session_schema(&pool).await.expect("session schema");
    install_auth_code_schema(&pool).await.expect("schema");
    (running, pool)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn concurrent_exchange_and_replay_leave_no_live_issued_tokens() {
    let (running, pool) = start().await;

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::auth_code::cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。cases() は [0] 同時交換・[1] 再提示・[2] 記録の種別の不備の 3 件（ADB-3。[2] は TASK-619 2/4（#6915）で `cases()` に入っており、base の 2 は表より古かった。期待を緩めたのではなく表に合わせた）。
    assert_eq!((report.executed(), report.failed()), (3, 0));

    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_codes")
        .fetch_one(&pool)
        .await
        .expect("count");
    // 同時交換 100・再提示 100・記録の種別の不備 100（最後に正しい交換が 1 回成功する）。
    assert_eq!(total, 300);
    let unconsumed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_codes WHERE consumed = FALSE")
            .fetch_one(&pool)
            .await
            .expect("unconsumed count");
    assert_eq!(unconsumed, 0);
    let issued: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_code_issued_tokens")
        .fetch_one(&pool)
        .await
        .expect("issued count");
    assert_eq!(issued, 300);
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_code_issued_tokens WHERE revoked_at_ms IS NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("live count");
    // 失効していないのは、記録の種別の不備のケース（ADB-3・AUDB-52）で、最後の正しい交換が成功した 100 件の発行物だけ。
    // 成功した交換の発行物は失効させない（失効するのは再提示・不備の拒否の経路）。孤児ではない。
    assert_eq!(live, 100);
    // 生きている発行物は全て、消費済みのコードに結び付く発行の記録を持つ（孤児 0）。
    let live_orphans: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_code_issued_tokens i WHERE i.revoked_at_ms IS NULL AND NOT EXISTS (SELECT 1 FROM auth_code_change_records r WHERE r.code_sha256 = i.code_sha256 AND r.kind = 'issuance')",
    )
    .fetch_one(&pool)
    .await
    .expect("live orphan count");
    assert_eq!(live_orphans, 0);

    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn revoked_or_paused_session_exchange_issues_nothing() {
    let (running, pool) = start().await;

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::auth_code::session_validity_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (2, 0));

    // 対象 200・対照 200。拒否されたコードは変わらず、発行物は対照の分だけ。
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_codes")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(total, 400);
    let unconsumed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_codes WHERE consumed = FALSE")
            .fetch_one(&pool)
            .await
            .expect("unconsumed count");
    assert_eq!(unconsumed, 200);
    let issued: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_code_issued_tokens")
        .fetch_one(&pool)
        .await
        .expect("issued count");
    assert_eq!(issued, 200);
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_code_issued_tokens WHERE revoked_at_ms IS NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("live count");
    assert_eq!(live, 200);
    let revoked: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_sessions WHERE revoked_at_ms IS NOT NULL")
            .fetch_one(&pool)
            .await
            .expect("revoked count");
    assert_eq!(revoked, 200);

    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn other_client_exchange_issues_nothing() {
    let (running, pool) = start().await;

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::auth_code::binding_mismatch_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (2, 0));
    contract::grant_suite::assert_table_matches(
        "auth_code::binding_mismatch_cases",
        report.outcomes().iter().map(|o| o.id()).collect(),
    );

    // 直列は対象と対照で 200、競合は 100。どのコードも消費済みになる。
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_codes")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(total, 300);
    let unconsumed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_codes WHERE consumed = FALSE")
            .fetch_one(&pool)
            .await
            .expect("unconsumed count");
    assert_eq!(unconsumed, 0);
    // 発行物は、対照の 100 件と、競合で持ち主が先に着いた試行の分（0〜100 件）だけ。
    let issued: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_code_issued_tokens")
        .fetch_one(&pool)
        .await
        .expect("issued count");
    assert!((100..=200).contains(&issued), "issued={issued}");
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_code_issued_tokens WHERE revoked_at_ms IS NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("live count");
    // 競合で持ち主が勝った後の提示は再利用として失効させるので、有効な分は対照の 100 件以上・発行物以下。
    assert!(
        (100..=issued).contains(&live),
        "live={live} issued={issued}"
    );

    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn grant_values_round_trip_through_exchange() {
    let (running, pool) = start().await;

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::auth_code::grant_reflection_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (1, 0));
    contract::grant_suite::assert_table_matches(
        "auth_code::grant_reflection_cases",
        report.outcomes().iter().map(|o| o.id()).collect(),
    );

    // 1 試行に 2 コード。全て消費済みで、発行物は 200 件とも有効。不一致の印は 0 件。
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_codes")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(total, 200);
    let consumed: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_codes WHERE consumed = TRUE")
        .fetch_one(&pool)
        .await
        .expect("consumed count");
    assert_eq!(consumed, 200);
    let mismatched: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_codes WHERE binding_mismatch = TRUE")
            .fetch_one(&pool)
            .await
            .expect("mismatch count");
    assert_eq!(mismatched, 0);
    let issued: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_code_issued_tokens")
        .fetch_one(&pool)
        .await
        .expect("issued count");
    assert_eq!(issued, 200);
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_code_issued_tokens WHERE revoked_at_ms IS NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("live count");
    assert_eq!(live, 200);

    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn injected_failures_leave_no_issued_only_or_record_only_state() {
    let (running, pool) = start().await;

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::auth_code::injection::injection_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (2, 0));

    // 孤児が無い: 発行物・記録は成功した交換の分だけで、どの行も消費済みのコードに結び付く。
    // 成功の経路は 4 点×100 回、再提示の経路は 3 点×100 回で、どの試行も最後は通常の交換が 1 回成功する。
    let (issued, records): (i64, i64) = (
        sqlx::query_scalar("SELECT count(*) FROM auth_code_issued_tokens")
            .fetch_one(&pool)
            .await
            .expect("issued count"),
        sqlx::query_scalar("SELECT count(*) FROM auth_code_change_records WHERE kind = 'issuance'")
            .fetch_one(&pool)
            .await
            .expect("issuance count"),
    );
    assert_eq!((issued, records), (700, 700));
    let revocations: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_code_change_records WHERE kind = 'revocation'",
    )
    .fetch_one(&pool)
    .await
    .expect("revocation count");
    assert_eq!(revocations, 300);
    let orphans: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_code_issued_tokens i LEFT JOIN auth_code_change_records r ON r.code_sha256 = i.code_sha256 AND r.kind = 'issuance' WHERE r.code_sha256 IS NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("orphan count");
    assert_eq!(orphans, 0);
    let unconsumed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_codes WHERE consumed = FALSE")
            .fetch_one(&pool)
            .await
            .expect("unconsumed count");
    assert_eq!(unconsumed, 0);

    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn mismatch_and_duplicate_issue_are_rejected() {
    let (running, pool) = start().await;

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::auth_code::rejection_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (7, 0));

    // 参照実装に固有の確認: 再保存・同時の保存で行は増えない。未消費は、提示しない別のコード 200 件だけ。
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_codes")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(total, 1300);
    let unconsumed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_codes WHERE consumed = FALSE")
            .fetch_one(&pool)
            .await
            .expect("unconsumed count");
    assert_eq!(unconsumed, 200);
    // 発行物は正しい交換の分だけで、再提示した 200 件の分が失効している。
    let issued: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_code_issued_tokens")
        .fetch_one(&pool)
        .await
        .expect("issued count");
    assert_eq!(issued, 700);
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_code_issued_tokens WHERE revoked_at_ms IS NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("live count");
    assert_eq!(live, 500);

    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn auth_code_issuance_suite_passes_on_postgres() {
    // 表ごとに新しい DB へ流す（表どうしの行の重なりに依存しない）。
    let mut outcomes = Vec::new();
    for table in [
        contract::auth_code::cases(),
        contract::auth_code::session_validity_cases(),
        contract::auth_code::binding_mismatch_cases(),
        contract::auth_code::grant_reflection_cases(),
        contract::auth_code::injection::injection_cases(),
        contract::auth_code::rejection_cases(),
    ] {
        let (running, pool) = start().await;
        let report = run_cases("adapter-pg", || Store::new(&pool), &table).await;
        // 0 件を合格と読まない（AUDB-6）。
        assert_eq!(report.executed(), table.len());
        outcomes.extend(report.outcomes().iter().cloned());
        pool.close().await;
        running.stop().expect("stops");
    }

    // ID ごとの期待件数。件数の合計だけで代えない（AUDB-6）。ADB-3 は 5 ケースで重複する。
    let expected: [(&str, usize); 13] = [
        ("ADB-3", 5),
        ("ADB-3/AUDB-52/success-path", 1),
        ("ADB-3/AUDB-52/replay-path", 1),
        ("AUDB-48/client_mismatch", 1),
        ("AUDB-48/client_mismatch_race", 1),
        ("AUDB-48/grant_reflection", 1),
        ("OPRV-34/redirect-uri-mismatch", 1),
        ("OPRV-32/pkce-mismatch", 1),
        ("AUDB-30/duplicate-code-unconsumed", 1),
        ("AUDB-30/duplicate-code-consumed", 1),
        ("AUDB-10/replay-with-mismatch", 1),
        ("OPRV-32/mismatch-expired", 1),
        ("AUDB-30/duplicate-code-concurrent", 1),
    ];
    for (id, n) in expected {
        let got = outcomes.iter().filter(|o| o.id() == id).count();
        assert_eq!(got, n, "case id {id}");
    }
    assert_eq!(outcomes.len(), 17);
    // 不合格の理由は段・番号・件数だけで、値を含まない（SECR-23〜27）。
    let failed: Vec<&str> = outcomes
        .iter()
        .filter(|o| o.failure().is_some())
        .map(|o| o.id())
        .collect();
    assert!(failed.is_empty(), "failed case ids: {failed:?}");
}
