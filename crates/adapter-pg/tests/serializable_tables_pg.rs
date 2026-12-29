//! SERIALIZABLE の構成で、読み返し・注入の trait が要る表（認可コード・復旧コードの本表・招待・token の再利用と注入）を流す
//! （TASK-605 8/8。AUDB-29・AUDB-15・ADB-7）。
//!
//! 接続の既定の分離レベルを SERIALIZABLE にしたプールへ、参照実装を包んで契約のケース表を流す。入力を作り直せる操作は
//! 試験側の包みで `run_from_start` に通し（ストアの中は未結線）、作り直せない入力は部品から組み直す。
//! 上限・間隔は試験の値で要件の値ではない（AUDB-23）。出力は件数・対象名・ケース ID だけ（SECR-23〜27）。
//! Docker が要る試験は `#[ignore]`。参照実装での合格は `AUDB-29` の確定にも組込み先の合格にも数えない（ACPT-7）。

mod common;

use std::future::Future;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use common::serializable::{RetryDistribution, restart, serializable_pool};
use fandhe_auth_adapter_pg::{
    AuthCodeFault, InvitationFault, PgAuthCodeStore, PgInvitationStore, PgRecoveryCodeStore,
    PgSessionStore, PgTokenStore, RefreshFault, RetryPolicy, consume_recovery_code_in,
    install_auth_code_schema, install_invitation_schema, install_recovery_code_schema,
    install_session_schema, install_token_schema,
};
use fandhe_auth_core::db_contract::{
    AuthCodeBinding, AuthCodeGrant, AuthCodeStore, AuthCodeValue, ChangeKind, Contact,
    InvitationRedemption, InvitationStore, IssuedTokenSet, NewAuthCode, NewRefresh,
    PresentedInvitation, PresentedRecoveryCode, PresentedRefresh, PrincipalId, Recorded,
    RecoveryCodeId, RecoveryCodeReissue, RecoveryCodeRevocation, RecoveryCodeStore, RefreshJti,
    RefreshLineageRevocation, RefreshRotation, RefreshRotationOutcome, RegistrationBinding,
    Rejection, SessionId, StoreError, TokenStore,
};
use fandhe_auth_db_tests::contract::auth_code::injection::{
    AuthCodeInterruptedExchange, AuthCodeRecordReadBack, ExchangeInjection, RecordCounts,
};
use fandhe_auth_db_tests::contract::auth_code::{AuthCodeIssuedReadBack, IssuedCounts};
use fandhe_auth_db_tests::contract::invitation::{
    InvitationContactSeed, InvitationInterruptedRedeem, InvitationReadBack, InvitationSeed,
    RedeemInjection, RedemptionEffects,
};
use fandhe_auth_db_tests::contract::recovery_code::{RecoveryCodeDelayedConsume, RecoveryCodeSeed};
use fandhe_auth_db_tests::contract::session::SessionExpirySeed;
use fandhe_auth_db_tests::contract::token::{
    RefreshInterruptedRotate, RefreshReuseEffects, RefreshReuseReadBack, RefreshSeed,
    RotateInjection,
};
use fandhe_auth_db_tests::contract::{self};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig, RunningHarness};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;

// 試験の値（要件の値ではない。AUDB-23）。4/8 の `serializable_consume_once_pg` と同じ。
const MAX_ATTEMPTS: u32 = 128;
const INTERVAL: Duration = Duration::from_millis(1);

fn policy() -> RetryPolicy {
    RetryPolicy::new(NonZeroU32::new(MAX_ATTEMPTS).expect("non-zero"), INTERVAL)
}

fn unknown<E>(_: E) -> StoreError {
    StoreError::Unknown
}

/// 変更と記録の種類から `Recorded` を組み直す。種類が無ければ `None`（成功に倒さない）。
fn rebuild<C>(change: C, kinds: &[ChangeKind]) -> Option<Recorded<C>> {
    let (first, rest) = kinds.split_first()?;
    Some(
        rest.iter()
            .fold(Recorded::new(change, *first), |r, k| r.with_kind(*k)),
    )
}

fn kinds_of(records: &[fandhe_auth_core::db_contract::ChangeRecord]) -> Vec<ChangeKind> {
    records.iter().map(|r| r.kind()).collect()
}

// ---------------------------------------------------------------- 認可コード

struct AuthCodeWrap {
    codes: PgAuthCodeStore,
    sessions: PgSessionStore,
    pool: PgPool,
    dist: Arc<RetryDistribution>,
}

const T_AUTH: &str = "table-auth-code";

impl AuthCodeStore for AuthCodeWrap {
    async fn issue_auth_code(&self, code: &NewAuthCode) -> Result<(), StoreError> {
        restart(&self.dist, T_AUTH, &policy(), || {
            self.codes.issue_auth_code(code)
        })
        .await
    }

    async fn exchange_auth_code(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
    ) -> Result<AuthCodeGrant, StoreError> {
        let (set, records) = issued.into_parts();
        let kinds = kinds_of(&records);
        restart(&self.dist, T_AUTH, &policy(), || async {
            let r = rebuild(set, &kinds).ok_or(StoreError::Unknown)?;
            self.codes
                .exchange_auth_code(code, presented, now_ms, r)
                .await
        })
        .await
    }
}

impl SessionExpirySeed for AuthCodeWrap {
    async fn seed_session_with_expiry(
        &self,
        id: &SessionId,
        created_at_ms: i64,
        auth_time_ms: i64,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        self.sessions
            .seed_standard_session(id, created_at_ms, auth_time_ms, expires_at_ms)
            .await
    }
}

/// refresh の有効は系列の失効の印から、jti の有効は発行物の行の印から読む。
const COUNT_ISSUED: &str = "SELECT count(*), \
    count(*) FILTER (WHERE l.revoked_at_ms IS NULL), \
    count(*) FILTER (WHERE i.revoked_at_ms IS NULL) \
    FROM auth_code_issued_tokens i \
    JOIN refresh_lineages l ON l.lineage_id = i.lineage_id WHERE i.code_sha256 = $1";

impl AuthCodeIssuedReadBack for AuthCodeWrap {
    async fn count_issued(&self, code: &AuthCodeValue) -> Result<IssuedCounts, StoreError> {
        // 平文は DB へ送らない（SECR-23）。
        let hash = common::sha256(code.secret().expose());
        let (stored, refresh, jti): (i64, i64, i64) = sqlx::query_as(COUNT_ISSUED)
            .bind(hash)
            .fetch_one(&self.pool)
            .await
            .map_err(unknown)?;
        let refresh = usize::try_from(refresh).map_err(unknown)?;
        Ok(IssuedCounts {
            stored: usize::try_from(stored).map_err(unknown)?,
            live_refresh: refresh,
            live_access_jti: usize::try_from(jti).map_err(unknown)?,
        })
    }
}

/// 契約の操作と同じ関数を通る注入つきの交換。再試行の包みは同じ。
impl AuthCodeInterruptedExchange for AuthCodeWrap {
    async fn exchange_auth_code_interrupted(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
        at: ExchangeInjection,
    ) -> Result<AuthCodeGrant, StoreError> {
        let fault = match at {
            ExchangeInjection::AfterConsume => AuthCodeFault::AfterConsume,
            ExchangeInjection::AfterLineageStart => AuthCodeFault::AfterLineageStart,
            ExchangeInjection::AfterIssue => AuthCodeFault::AfterIssue,
            ExchangeInjection::AfterIssueRecord => AuthCodeFault::AfterIssueRecord,
            ExchangeInjection::AfterRevoke => AuthCodeFault::AfterRevoke,
            ExchangeInjection::AfterLineageRevoke => AuthCodeFault::AfterLineageRevoke,
            ExchangeInjection::AfterRevocationRecord => AuthCodeFault::AfterRevocationRecord,
        };
        let (set, records) = issued.into_parts();
        let kinds = kinds_of(&records);
        restart(&self.dist, T_AUTH, &policy(), || async {
            let r = rebuild(set, &kinds).ok_or(StoreError::Unknown)?;
            self.codes
                .exchange_auth_code_interrupted(code, presented, now_ms, r, fault)
                .await
        })
        .await
    }
}

const COUNT_RECORDS: &str = "SELECT count(*) FILTER (WHERE kind = 'issuance'), \
    count(*) FILTER (WHERE kind = 'revocation') \
    FROM auth_code_change_records WHERE code_sha256 = $1";

impl AuthCodeRecordReadBack for AuthCodeWrap {
    async fn count_records(&self, code: &AuthCodeValue) -> Result<RecordCounts, StoreError> {
        // 平文は DB へ送らない（SECR-23）。
        let hash = common::sha256(code.secret().expose());
        let (i, r): (i64, i64) = sqlx::query_as(COUNT_RECORDS)
            .bind(hash)
            .fetch_one(&self.pool)
            .await
            .map_err(unknown)?;
        Ok(RecordCounts {
            issuance: usize::try_from(i).map_err(unknown)?,
            revocation: usize::try_from(r).map_err(unknown)?,
        })
    }
}

// ---------------------------------------------------------------- 復旧コード

struct RecoveryWrap {
    inner: PgRecoveryCodeStore,
    pool: PgPool,
    dist: Arc<RetryDistribution>,
}

const T_RECOVERY: &str = "table-recovery-code";

impl RecoveryCodeStore for RecoveryWrap {
    async fn consume_recovery_code(&self, code: &PresentedRecoveryCode) -> Result<(), StoreError> {
        restart(&self.dist, T_RECOVERY, &policy(), || {
            self.inner.consume_recovery_code(code)
        })
        .await
    }

    async fn find_recovery_code_owner(
        &self,
        id: &RecoveryCodeId,
        secret: &SecretString,
    ) -> Result<Option<PrincipalId>, StoreError> {
        restart(&self.dist, T_RECOVERY, &policy(), || {
            self.inner.find_recovery_code_owner(id, secret)
        })
        .await
    }

    async fn revoke_unused_recovery_codes(
        &self,
        revocation: Recorded<RecoveryCodeRevocation>,
    ) -> Result<(), StoreError> {
        self.inner.revoke_unused_recovery_codes(revocation).await
    }

    async fn reissue_recovery_codes(
        &self,
        reissue: Recorded<RecoveryCodeReissue>,
    ) -> Result<(), StoreError> {
        self.inner.reissue_recovery_codes(reissue).await
    }
}

impl RecoveryCodeSeed for RecoveryWrap {
    async fn seed_recovery_code(&self, code: &PresentedRecoveryCode) -> Result<(), StoreError> {
        self.inner.seed_recovery_code(code).await
    }
}

const MATCH: &str = "SELECT 1 FROM recovery_codes \
    WHERE code_id = $1 AND principal_id = $2 AND secret_sha256 = $3 AND consumed = FALSE";

/// 照合の SELECT、`pg_sleep`、参照実装と同じ条件付き UPDATE を別々の文で行う（1 つのトランザクションで包まない）。
/// 最後の更新だけ再試行の包みに通す。
impl RecoveryCodeDelayedConsume for RecoveryWrap {
    fn consume_recovery_code_after_delay(
        &self,
        code: &PresentedRecoveryCode,
        delay: Duration,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let id = code.id().as_bytes().to_vec();
        let principal = code.principal().as_bytes().to_vec();
        let hash = common::sha256(code.secret().expose());
        async move {
            let matched = sqlx::query(MATCH)
                .bind(&id)
                .bind(&principal)
                .bind(&hash)
                .fetch_optional(&self.pool)
                .await
                .map_err(unknown)?;
            sqlx::query("SELECT pg_sleep($1)")
                .bind(delay.as_secs_f64())
                .execute(&self.pool)
                .await
                .map_err(unknown)?;
            if matched.is_none() {
                return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
            }
            restart(&self.dist, T_RECOVERY, &policy(), || {
                consume_recovery_code_in(&self.pool, code)
            })
            .await
        }
    }
}

// ---------------------------------------------------------------- 招待

struct InvitationWrap {
    inner: PgInvitationStore,
    pool: PgPool,
    dist: Arc<RetryDistribution>,
}

const T_INVITATION: &str = "table-invitation";

/// 消費の入力を部品から組み直す。作れなければ `None`（成功に倒さない）。
fn rebuild_redemption(
    r: &InvitationRedemption,
    kinds: &[ChangeKind],
) -> Option<Recorded<InvitationRedemption>> {
    let change = InvitationRedemption::new(
        PresentedInvitation::new(r.invitation().secret().clone())?,
        r.principal().clone(),
        r.first_credential().credential_id().clone(),
        r.state().clone(),
        RegistrationBinding::new(r.binding().secret().clone())?,
    );
    rebuild(change, kinds)
}

impl InvitationStore for InvitationWrap {
    fn find_invitation(
        &self,
        invitation: &fandhe_auth_core::db_contract::PresentedInvitation,
    ) -> impl std::future::Future<
        Output = Result<
            fandhe_auth_core::invitation::InviteRecord,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        self.inner.find_invitation(invitation)
    }
    async fn record_registration_attempt(
        &self,
        attempt: Recorded<fandhe_auth_core::db_contract::RegistrationAttempt>,
    ) -> Result<(), StoreError> {
        self.inner.record_registration_attempt(attempt).await
    }

    async fn match_registration_attempt(
        &self,
        replay: &fandhe_auth_core::db_contract::RegistrationReplay,
    ) -> Result<Option<PrincipalId>, StoreError> {
        self.inner.match_registration_attempt(replay).await
    }

    async fn redeem_reinvitation(
        &self,
        redemption: Recorded<fandhe_auth_core::db_contract::ReinvitationRedemption>,
        now_ms: i64,
    ) -> Result<PrincipalId, StoreError> {
        self.inner.redeem_reinvitation(redemption, now_ms).await
    }

    async fn redeem_invitation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let (change, records) = redemption.into_parts();
        let kinds = kinds_of(&records);
        restart(&self.dist, T_INVITATION, &policy(), || async {
            let r = rebuild_redemption(&change, &kinds).ok_or(StoreError::Unknown)?;
            self.inner.redeem_invitation(r, now_ms).await
        })
        .await
    }
}

impl InvitationSeed for InvitationWrap {
    async fn seed_invitation(
        &self,
        invitation: &PresentedInvitation,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        self.inner.seed_invitation(invitation, expires_at_ms).await
    }
}

impl InvitationContactSeed for InvitationWrap {
    async fn seed_invitation_with_contact(
        &self,
        invitation: &PresentedInvitation,
        contact: &Contact,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        self.inner
            .seed_invitation_with_contact(invitation, contact, expires_at_ms)
            .await
    }
}

impl InvitationInterruptedRedeem for InvitationWrap {
    async fn redeem_invitation_interrupted(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
        at: RedeemInjection,
    ) -> Result<(), StoreError> {
        let fault = match at {
            RedeemInjection::AfterConsume => InvitationFault::AfterConsume,
            RedeemInjection::AfterPrincipal => InvitationFault::AfterPrincipal,
            RedeemInjection::AfterCredential => InvitationFault::AfterCredential,
            RedeemInjection::AfterContact => InvitationFault::AfterContact,
            RedeemInjection::AfterRole => InvitationFault::AfterRole,
            RedeemInjection::AfterAttempt => InvitationFault::AfterAttempt,
            RedeemInjection::BeforeCommit => InvitationFault::BeforeCommit,
        };
        let (change, records) = redemption.into_parts();
        let kinds = kinds_of(&records);
        restart(&self.dist, T_INVITATION, &policy(), || async {
            let r = rebuild_redemption(&change, &kinds).ok_or(StoreError::Unknown)?;
            self.inner
                .redeem_invitation_interrupted(r, now_ms, fault)
                .await
        })
        .await
    }
}

const COUNT_SQL: [&str; 6] = [
    "SELECT count(*) FROM principals WHERE principal_id = ANY($1)",
    "SELECT count(*) FROM credentials WHERE principal_id = ANY($1)",
    "SELECT count(*) FROM change_records WHERE principal_id = ANY($1)",
    "SELECT count(*) FROM principal_contacts WHERE principal_id = ANY($1)",
    "SELECT count(*) FROM principal_roles WHERE principal_id = ANY($1)",
    "SELECT count(*) FROM registration_attempts WHERE principal_id = ANY($1)",
];

impl InvitationReadBack for InvitationWrap {
    async fn read_redeemed_contact(
        &self,
        principal: &PrincipalId,
    ) -> Result<Option<String>, StoreError> {
        sqlx::query_scalar("SELECT contact FROM principal_contacts WHERE principal_id = $1")
            .bind(principal.as_bytes().to_vec())
            .fetch_optional(&self.pool)
            .await
            .map_err(unknown)
    }

    async fn count_redemption_effects(
        &self,
        principals: &[PrincipalId],
    ) -> Result<RedemptionEffects, StoreError> {
        let ids: Vec<Vec<u8>> = principals.iter().map(|p| p.as_bytes().to_vec()).collect();
        let mut n = [0usize; 6];
        for (slot, sql) in n.iter_mut().zip(COUNT_SQL) {
            let c: i64 = sqlx::query_scalar(sql)
                .bind(&ids)
                .fetch_one(&self.pool)
                .await
                .map_err(unknown)?;
            *slot = usize::try_from(c).map_err(unknown)?;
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

// ---------------------------------------------------------------- token

struct TokenWrap {
    inner: PgTokenStore,
    pool: PgPool,
    dist: Arc<RetryDistribution>,
}

const T_TOKEN: &str = "table-token";

/// 回転の入力を部品から組み直す。作れなければ `None`（成功に倒さない）。
fn rebuild_rotation(
    r: &RefreshRotation,
    kinds: &[ChangeKind],
) -> Option<Recorded<RefreshRotation>> {
    let next = r.next();
    let change = RefreshRotation::new(
        PresentedRefresh::new(r.presented().secret().clone())?,
        r.client().clone(),
        NewRefresh::new(
            next.jti().clone(),
            next.secret().clone(),
            next.expires_at_ms(),
        )?,
        r.now_ms(),
    )?;
    rebuild(change, kinds)
}

impl TokenStore for TokenWrap {
    async fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> Result<RefreshRotationOutcome, StoreError> {
        let (change, records) = rotation.into_parts();
        let kinds = kinds_of(&records);
        restart(&self.dist, T_TOKEN, &policy(), || async {
            let r = rebuild_rotation(&change, &kinds).ok_or(StoreError::Unknown)?;
            self.inner.rotate_refresh(r).await
        })
        .await
    }

    async fn revoke_refresh_lineage(
        &self,
        revocation: Recorded<RefreshLineageRevocation>,
    ) -> Result<(), StoreError> {
        self.inner.revoke_refresh_lineage(revocation).await
    }
}

impl RefreshSeed for TokenWrap {
    async fn seed_refresh(
        &self,
        first: &NewRefresh,
        client: &fandhe_auth_core::db_contract::AuthCodeClientId,
    ) -> Result<(), StoreError> {
        self.inner.seed_refresh(first, client).await
    }
}

impl RefreshInterruptedRotate for TokenWrap {
    async fn rotate_refresh_interrupted(
        &self,
        rotation: Recorded<RefreshRotation>,
        at: RotateInjection,
    ) -> Result<RefreshRotationOutcome, StoreError> {
        let fault = match at {
            RotateInjection::AfterConsume => RefreshFault::AfterConsume,
            RotateInjection::AfterIssue => RefreshFault::AfterIssue,
            RotateInjection::BeforeCommit => RefreshFault::BeforeCommit,
        };
        let (change, records) = rotation.into_parts();
        let kinds = kinds_of(&records);
        restart(&self.dist, T_TOKEN, &policy(), || async {
            let r = rebuild_rotation(&change, &kinds).ok_or(StoreError::Unknown)?;
            self.inner.rotate_refresh_interrupted(r, fault).await
        })
        .await
    }
}

const COUNT_STORED: &str = "SELECT count(*) FROM refresh_tokens WHERE jti = ANY($1)";
const COUNT_ACTIVE: &str = concat!(
    "SELECT count(*) FROM refresh_tokens t ",
    "JOIN refresh_lineages l ON l.lineage_id = t.lineage_id ",
    "WHERE t.jti = ANY($1) AND t.consumed_at_ms IS NULL ",
    "AND l.revoked_at_ms IS NULL AND $2 < t.expires_at_ms"
);
const COUNT_REVOKED: &str = concat!(
    "SELECT count(DISTINCT jti) FROM refresh_change_records ",
    "WHERE kind = 'revocation' AND jti = ANY($1)"
);

impl RefreshReuseReadBack for TokenWrap {
    async fn count_refresh_effects(
        &self,
        jtis: &[RefreshJti],
        now_ms: i64,
    ) -> Result<RefreshReuseEffects, StoreError> {
        let ids: Vec<Vec<u8>> = jtis.iter().map(|j| j.as_bytes().to_vec()).collect();
        let count = |sql: &'static str, with_now: bool| {
            let (ids, pool) = (ids.clone(), self.pool.clone());
            async move {
                let mut q = sqlx::query_scalar::<_, i64>(sql).bind(ids);
                if with_now {
                    q = q.bind(now_ms);
                }
                let c = q.fetch_one(&pool).await.map_err(unknown)?;
                usize::try_from(c).map_err(unknown)
            }
        };
        Ok(RefreshReuseEffects {
            stored: count(COUNT_STORED, false).await?,
            active: count(COUNT_ACTIVE, true).await?,
            revoked_records: count(COUNT_REVOKED, false).await?,
        })
    }
}

// ---------------------------------------------------------------- 実行

async fn start() -> (RunningHarness, PgPool) {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");
    // 64 本が複数の接続から同時に出るよう、接続数を並列数に合わせる。
    let pool = serializable_pool(&ep, 64).await;
    install_session_schema(&pool).await.expect("schema");
    install_auth_code_schema(&pool).await.expect("schema");
    install_recovery_code_schema(&pool).await.expect("schema");
    install_invitation_schema(&pool).await.expect("schema");
    install_token_schema(&pool).await.expect("schema");
    (running, pool)
}

/// 表の結果を数える。不合格は ID と失敗の種類だけを出す（値を出さない。SECR-23〜27）。
fn report(name: &str, r: &TableRun) -> (usize, usize) {
    for o in r.outcomes().iter().filter(|o| o.failure().is_some()) {
        println!("case-failure table={name} {} {:?}", o.id(), o.failure());
    }
    println!(
        "cases table={name} executed={} failed={}",
        r.executed(),
        r.failed()
    );
    (r.executed(), r.failed())
}

/// 4 表（6 つのケース表）を 1 つの DB へ順に流し、表ごとに 1 件以上実行・不合格 0 を確かめる（AUDB-6）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb29_serializable_remaining_tables_pass() {
    let (running, pool) = start().await;
    let dist = Arc::new(RetryDistribution::default());
    let mut results: Vec<(&str, usize, usize)> = Vec::new();

    let r = run_cases(
        "adapter-pg-serializable",
        || AuthCodeWrap {
            codes: PgAuthCodeStore::new(pool.clone()),
            sessions: PgSessionStore::new(pool.clone()),
            pool: pool.clone(),
            dist: Arc::clone(&dist),
        },
        &contract::auth_code::cases(),
    )
    .await;
    let (e, f) = report("auth_code", &r);
    results.push(("auth_code", e, f));

    let r = run_cases(
        "adapter-pg-serializable",
        || AuthCodeWrap {
            codes: PgAuthCodeStore::new(pool.clone()),
            sessions: PgSessionStore::new(pool.clone()),
            pool: pool.clone(),
            dist: Arc::clone(&dist),
        },
        &contract::auth_code::injection::injection_cases(),
    )
    .await;
    let (e, f) = report("auth_code_injection", &r);
    results.push(("auth_code_injection", e, f));

    let r = run_cases(
        "adapter-pg-serializable",
        || RecoveryWrap {
            inner: PgRecoveryCodeStore::new(pool.clone()),
            pool: pool.clone(),
            dist: Arc::clone(&dist),
        },
        &contract::recovery_code::cases(),
    )
    .await;
    let (e, f) = report("recovery_code", &r);
    results.push(("recovery_code", e, f));

    let r = run_cases(
        "adapter-pg-serializable",
        || InvitationWrap {
            inner: PgInvitationStore::new(pool.clone()),
            pool: pool.clone(),
            dist: Arc::clone(&dist),
        },
        &contract::invitation::cases(),
    )
    .await;
    let (e, f) = report("invitation", &r);
    results.push(("invitation", e, f));

    let new_token = || TokenWrap {
        inner: PgTokenStore::new(pool.clone()),
        pool: pool.clone(),
        dist: Arc::clone(&dist),
    };
    let r = run_cases(
        "adapter-pg-serializable",
        new_token,
        &contract::token::reuse_cases(),
    )
    .await;
    let (e, f) = report("token_reuse", &r);
    results.push(("token_reuse", e, f));

    let r = run_cases(
        "adapter-pg-serializable",
        new_token,
        &contract::token::injection_cases(),
    )
    .await;
    let (e, f) = report("token_injection", &r);
    results.push(("token_injection", e, f));

    for line in dist.lines() {
        println!("{line}");
    }
    println!(
        "retry-dist total restarted={} exhausted={}",
        dist.restarted(),
        dist.exhausted()
    );
    let restarted = dist.restarted();
    pool.close().await;
    running.stop().expect("stops");

    // 再試行が 0 件になる退行を見逃さない。
    assert!(restarted > 0, "no restart observed");
    // 0 件を合格と読まない（AUDB-6）。ケースは 1 件も除外しない。
    for (name, executed, failed) in results {
        assert!(executed > 0, "{name}: no case executed");
        assert_eq!(failed, 0, "{name}: failed cases");
    }
}
