//! 復旧の完了の失敗の注入・再試行・始め直しの契約ケースを PostgreSQL 参照実装に流す（TASK-621 3/6・4/6。AUDB-54）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格・`AUDB-54` の確定の範囲の拡大に数えない（ACPT-7）。
//! 契約ケースは戻り値と読み返しだけを見る。試験の数値は要件の値ではない。失敗の理由に ID・秘密部の値を出さない（SECR-23〜27）。

mod common;
mod consume_gate;

use common::acting_change::install_code_gate;
use common::recovery_acting::delegate_session_store;
use consume_gate::{
    drive_before_commit, drive_before_consume, install_commit_gate, install_consume_gate,
};
use fandhe_auth_adapter_pg::{
    PgCredentialStore, PgRecoveryCodeStore, PgRecoveryFlowStore, PgRevocationStore, PgSessionStore,
    RecoveryFault, RecoveryStartFault, ReissueFault, install_recovery_flow_schema,
};
use fandhe_auth_core::db_contract::{
    ChangeKind, CredentialStore, NewCredential, PresentedRecoveryCode, PrincipalId, Recorded,
    RecoveryCodeId, RecoveryCodeReissue, RecoveryCodeRevocation, RecoveryCodeStore,
    RecoveryCompletion, RecoveryFlowStore, RecoveryStart, SessionId, SessionScopeAssignment,
    SessionStore, StoreError,
};
use fandhe_auth_db_tests::contract::{
    self,
    acting_change::{InterleavedOperation, InterleavedOutcome},
    recovery_flow::{
        CompleteInjection, HeldOrder, HeldStartOutcome, RecoveryFlowInterleavedStart,
        RecoveryFlowInterruptedComplete, RecoveryFlowInterruptedStart, RecoveryFlowReadBack,
        RecoveryFlowReissueControl, RecoveryFlowSeed, RecoveryFlowUnscopedSessionSeed,
        RecoveryObservation, RecoverySeedPlan, ReissueInjectionPoint, StartInjection,
    },
};
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::future::Future;

const EXPIRES: i64 = 1_000_000;

/// 孤児規則のための包み。注入は参照実装の固有の口へ、ほかは契約の操作・固有の準備へ委譲する。
struct Store {
    inner: PgRecoveryFlowStore,
    pool: PgPool,
}

impl Store {
    fn new(pool: &PgPool) -> Self {
        Self {
            inner: PgRecoveryFlowStore::new(pool.clone()),
            pool: pool.clone(),
        }
    }
}

fn fault(at: CompleteInjection) -> RecoveryFault {
    match at {
        CompleteInjection::AfterMarkUsed => RecoveryFault::AfterMarkUsed,
        CompleteInjection::AfterRevokeCredentials => RecoveryFault::AfterRevokeCredentials,
        CompleteInjection::AfterRegisterCredential => RecoveryFault::AfterRegisterCredential,
        CompleteInjection::AfterRevokeCodes => RecoveryFault::AfterRevokeCodes,
        CompleteInjection::AfterReissueCodes => RecoveryFault::AfterReissueCodes,
        CompleteInjection::AfterRevocation => RecoveryFault::AfterRevocation,
        CompleteInjection::BeforeCommit => RecoveryFault::BeforeCommit,
    }
}

impl RecoveryFlowInterruptedStart for Store {
    fn start_recovery_interrupted(
        &self,
        start: Recorded<RecoveryStart>,
        at: StartInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let fault = match at {
            StartInjection::AfterConsume => RecoveryStartFault::AfterConsume,
            StartInjection::AfterIssueSession => RecoveryStartFault::AfterIssueSession,
            StartInjection::BeforeCommit => RecoveryStartFault::BeforeCommit,
        };
        self.inner.start_recovery_interrupted(start, fault)
    }
}

impl RecoveryFlowStore for Store {
    fn start_recovery(
        &self,
        start: Recorded<RecoveryStart>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.start_recovery(start)
    }
    fn complete_recovery(
        &self,
        completion: Recorded<RecoveryCompletion>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.complete_recovery(completion)
    }
}

impl RecoveryFlowSeed for Store {
    fn seed_recovery_flow(
        &self,
        plan: RecoverySeedPlan,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        async move {
            let creds = PgCredentialStore::new(pool.clone());
            for id in &plan.credentials {
                creds
                    .register_credential(&NewCredential::new(plan.principal.clone(), id.clone()))
                    .await?;
            }
            let codes = PgRecoveryCodeStore::new(pool.clone());
            for code in &plan.codes {
                codes.seed_recovery_code(code).await?;
            }
            PgSessionStore::new(pool.clone())
                .seed_session(&plan.other_session, 1, 1, EXPIRES)
                .await?;
            // 通常のスコープの有効なセッションにする（完了に使えないことを契約のケースが見る）。
            let scope = SessionScopeAssignment::standard(plan.other_session.clone(), 1);
            PgSessionStore::new(pool.clone())
                .assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))
                .await?;
            let revoc = PgRevocationStore::new(pool);
            revoc
                .seed_session_principal(&plan.other_session, &plan.principal)
                .await?;
            revoc
                .seed_session_client(&plan.other_session, &plan.other_client)
                .await
        }
    }
}

impl RecoveryFlowUnscopedSessionSeed for Store {
    fn seed_unscoped_session(
        &self,
        principal: &PrincipalId,
        session: &SessionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        async move {
            // 完了の照会と同じ鍵で置き、スコープは付けない（`auth_time` は入る）。
            PgSessionStore::new(pool.clone())
                .seed_session(session, 1, 1, EXPIRES)
                .await?;
            PgRevocationStore::new(pool)
                .seed_session_principal(session, principal)
                .await
        }
    }
}

impl RecoveryFlowInterruptedComplete for Store {
    fn complete_recovery_interrupted(
        &self,
        completion: Recorded<RecoveryCompletion>,
        at: CompleteInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner
            .complete_recovery_interrupted(completion, fault(at))
    }
}

delegate_session_store!(Store, pool);

/// 契約の操作は参照実装へそのまま渡す。
impl RecoveryCodeStore for Store {
    async fn consume_recovery_code(&self, code: &PresentedRecoveryCode) -> Result<(), StoreError> {
        PgRecoveryCodeStore::new(self.pool.clone())
            .consume_recovery_code(code)
            .await
    }
    async fn find_recovery_code_owner(
        &self,
        id: &RecoveryCodeId,
        secret: &SecretString,
    ) -> Result<Option<PrincipalId>, StoreError> {
        PgRecoveryCodeStore::new(self.pool.clone())
            .find_recovery_code_owner(id, secret)
            .await
    }
    async fn revoke_unused_recovery_codes(
        &self,
        revocation: Recorded<RecoveryCodeRevocation>,
    ) -> Result<(), StoreError> {
        PgRecoveryCodeStore::new(self.pool.clone())
            .revoke_unused_recovery_codes(revocation)
            .await
    }
    async fn reissue_recovery_codes(
        &self,
        reissue: Recorded<RecoveryCodeReissue>,
    ) -> Result<(), StoreError> {
        PgRecoveryCodeStore::new(self.pool.clone())
            .reissue_recovery_codes(reissue)
            .await
    }
}

fn reissue_fault(at: ReissueInjectionPoint) -> ReissueFault {
    match at {
        ReissueInjectionPoint::AfterRevokeCodes => ReissueFault::AfterRevokeCodes,
        ReissueInjectionPoint::AfterRevokeRecoverySessions => {
            ReissueFault::AfterRevokeRecoverySessions
        }
        ReissueInjectionPoint::BeforeCommit => ReissueFault::BeforeCommit,
    }
}

fn order(finished_first: bool) -> HeldOrder {
    if finished_first {
        HeldOrder::OperationCommittedFirst
    } else {
        HeldOrder::OperationWaited
    }
}

impl RecoveryFlowInterleavedStart for Store {
    fn holds_before_consume(&self) -> bool {
        true
    }

    async fn start_recovery_with_interleaved_change<'a>(
        &'a self,
        start: Recorded<RecoveryStart>,
        change: InterleavedOperation<'a>,
    ) -> Result<InterleavedOutcome<()>, StoreError> {
        let write = self.inner.start_recovery(start);
        common::acting_change::drive(&self.pool, change, write).await
    }

    async fn start_recovery_held_before_consume<'a>(
        &'a self,
        start: Recorded<RecoveryStart>,
        operation: InterleavedOperation<'a>,
    ) -> Result<HeldStartOutcome, StoreError> {
        let write = self.inner.start_recovery(start);
        let (start, operation, finished_first) =
            drive_before_consume(&self.pool, write, operation).await;
        Ok(HeldStartOutcome {
            start,
            operation,
            order: order(finished_first),
        })
    }
}

impl RecoveryFlowReissueControl for Store {
    fn holds_before_commit(&self) -> bool {
        true
    }

    async fn reissue_recovery_codes_interrupted(
        &self,
        reissue: Recorded<RecoveryCodeReissue>,
        at: ReissueInjectionPoint,
    ) -> Result<(), StoreError> {
        PgRecoveryCodeStore::new(self.pool.clone())
            .reissue_recovery_codes_interrupted(reissue, reissue_fault(at))
            .await
    }

    async fn revoke_unused_recovery_codes_interrupted(
        &self,
        revocation: Recorded<RecoveryCodeRevocation>,
        at: ReissueInjectionPoint,
    ) -> Result<(), StoreError> {
        PgRecoveryCodeStore::new(self.pool.clone())
            .revoke_unused_recovery_codes_interrupted(revocation, reissue_fault(at))
            .await
    }

    async fn start_recovery_held_before_commit<'a>(
        &'a self,
        start: Recorded<RecoveryStart>,
        operation: InterleavedOperation<'a>,
    ) -> Result<HeldStartOutcome, StoreError> {
        let write = self.inner.start_recovery(start);
        let (start, operation, finished_first) =
            drive_before_commit(&self.pool, write, operation).await;
        Ok(HeldStartOutcome {
            start,
            operation,
            order: order(finished_first),
        })
    }
}

const VALID: &str = "SELECT count(*) FROM credentials c WHERE c.principal_id = $1 AND NOT EXISTS (SELECT 1 FROM credential_revocations r WHERE r.credential_id = c.credential_id)";
const ROWS: &str = "SELECT count(*) FROM credentials WHERE principal_id = $1";
const UNUSED: &str =
    "SELECT count(*) FROM recovery_codes WHERE principal_id = $1 AND NOT revoked AND NOT consumed";
const CONSUMED: &str = "SELECT count(*) FROM recovery_codes WHERE principal_id = $1 AND consumed";
const REVOKED: &str = "SELECT count(*) FROM recovery_codes WHERE principal_id = $1 AND revoked";
const OTHER: &str = "SELECT count(*) FROM auth_sessions s JOIN session_principals p ON p.session_row_id = s.row_id WHERE p.principal_id = $1 AND s.revoked_at_ms IS NULL AND (s.scope IS NULL OR s.scope <> 'recovery_passkey_registration')";
const RECOVERY: &str = "SELECT count(*) FROM auth_sessions s JOIN session_principals p ON p.session_row_id = s.row_id WHERE p.principal_id = $1 AND s.revoked_at_ms IS NULL AND s.scope = 'recovery_passkey_registration'";
/// 通知と記録は表全体の数で、直列の前後比較でだけ意味を持つ。
const NOTICES: &str = "SELECT count(*) FROM outbox_notices";
const RECORDS: &str = "SELECT (SELECT count(*) FROM session_change_records) + (SELECT count(*) FROM recovery_code_change_records) + (SELECT count(*) FROM revocation_change_records)";
/// 失効の通知の宛先に結び付かない通知（通知だけが孤児で残った状態）。
const ORPHAN_NOTICES: &str = "SELECT count(*) FROM outbox_notices n WHERE NOT EXISTS (SELECT 1 FROM revocation_notice_targets t WHERE t.entry_id = n.entry_id)";
/// 旧い passkey が全部失効しているのに、有効な passkey が 1 件も無い本人。
const LOCKED_OUT: &str = "SELECT count(DISTINCT c.principal_id) FROM credentials c WHERE NOT EXISTS (SELECT 1 FROM credentials c2 WHERE c2.principal_id = c.principal_id AND NOT EXISTS (SELECT 1 FROM credential_revocations r WHERE r.credential_id = c2.credential_id))";

impl RecoveryFlowReadBack for Store {
    fn observe_recovery(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<RecoveryObservation, StoreError>> + Send {
        let pool = self.pool.clone();
        let id = principal.as_bytes().to_vec();
        async move {
            let mut n = [0usize; 9];
            for (slot, sql) in n.iter_mut().zip([
                VALID, ROWS, UNUSED, CONSUMED, REVOKED, OTHER, RECOVERY, NOTICES, RECORDS,
            ]) {
                let q = sqlx::query_scalar::<_, i64>(sql);
                let q = if sql.contains("$1") { q.bind(&id) } else { q };
                let c = q.fetch_one(&pool).await.map_err(|_| StoreError::Unknown)?;
                *slot = usize::try_from(c).map_err(|_| StoreError::Unknown)?;
            }
            Ok(RecoveryObservation {
                valid_credentials: n[0],
                credential_rows: n[1],
                unused_codes: n[2],
                consumed_codes: n[3],
                revoked_codes: n[4],
                active_other_sessions: n[5],
                active_recovery_sessions: n[6],
                notices: n[7],
                records: n[8],
            })
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn recovery_complete_retry_contract_passes_on_reference_impl() {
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
        // 開始の 64 並列が別々の接続から出るようにする。
        .max_connections(64)
        .connect_with(opts)
        .await
        .expect("connect");
    install_recovery_flow_schema(&pool).await.expect("schema");

    install_code_gate(&pool).await;
    install_consume_gate(&pool).await;
    install_commit_gate(&pool).await;

    let mut ids: Vec<&'static str> = Vec::new();
    let tables: [(usize, Vec<_>); 4] = [
        (5, contract::recovery_flow::cases()),
        (2, contract::recovery_flow::start_cases()),
        (3, contract::recovery_flow::race_cases()),
        (2, contract::recovery_flow::session_condition_cases()),
    ];
    for (want, table) in &tables {
        let report = run_cases("pg", || Store::new(&pool), table).await;
        for o in report.outcomes() {
            if let Some(f) = o.failure() {
                eprintln!("case {} failed: {f}", o.id());
            }
            ids.push(o.id());
        }
        assert_eq!(
            (report.executed(), report.failed()),
            (*want, 0),
            "0 件の実行を合格と読まない（AUDB-6）"
        );
    }
    // 一式: 対応表の全ケースがちょうど 1 回流れた。
    let mut want: Vec<&str> = contract::recovery_flow::SUITE
        .iter()
        .map(|(c, _)| *c)
        .collect();
    ids.sort_unstable();
    want.sort_unstable();
    assert_eq!(ids, want);

    // 開始の拒否の表（TASK-718）。`SUITE` の対応表には含まれないので別に流す。
    let report = run_cases(
        "pg",
        || Store::new(&pool),
        &contract::recovery_flow::rejection_cases(),
    )
    .await;
    for o in report.outcomes() {
        if let Some(f) = o.failure() {
            eprintln!("case {} failed: {f}", o.id());
        }
    }
    assert_eq!((report.executed(), report.failed()), (3, 0));

    // 開始が作った復旧セッションのスコープの表（`IDLK-16`）。対応表 `SUITE` には含まれないので別に流す。
    let report = run_cases(
        "pg",
        || Store::new(&pool),
        &contract::recovery_flow::started_session_scope_cases(),
    )
    .await;
    for o in report.outcomes() {
        if let Some(f) = o.failure() {
            eprintln!("case {} failed: {f}", o.id());
        }
    }
    assert_eq!((report.executed(), report.failed()), (1, 0));

    // スコープが未保存のセッションの表（TASK-753 6/6）。対応表 `SUITE` には含まれないので別に流す。
    let report = run_cases(
        "pg",
        || Store::new(&pool),
        &contract::recovery_flow::unscoped_session_cases(),
    )
    .await;
    for o in report.outcomes() {
        if let Some(f) = o.failure() {
            eprintln!("case {} failed: {f}", o.id());
        }
    }
    assert_eq!((report.executed(), report.failed()), (1, 0));
    // 置いた 1 行にスコープが付いていない（成功の完了で失効するので、失効は問わない）。
    let unscoped: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_sessions WHERE scope IS NULL")
            .fetch_one(&pool)
            .await
            .expect("count");
    assert_eq!(unscoped, 1, "unscoped session row");

    // 開始と再発行・別の開始との競合の表。対応表 `SUITE` には含まれないので別に流す。
    let report = run_cases(
        "pg",
        || Store::new(&pool),
        &contract::recovery_flow::start_race_cases(),
    )
    .await;
    for o in report.outcomes() {
        if let Some(f) = o.failure() {
            eprintln!("case {} failed: {f}", o.id());
        }
    }
    assert_eq!((report.executed(), report.failed()), (5, 0));

    // 再発行と完了が復旧セッションを失効させる表。
    let report = run_cases(
        "pg",
        || Store::new(&pool),
        &contract::recovery_flow::reissue_revocation_cases(),
    )
    .await;
    for o in report.outcomes() {
        if let Some(f) = o.failure() {
            eprintln!("case {} failed: {f}", o.id());
        }
    }
    assert_eq!((report.executed(), report.failed()), (8, 0));

    // 開始を止めて挟む表。
    let report = run_cases(
        "pg",
        || Store::new(&pool),
        &contract::recovery_flow::reissue_held_revocation_cases(),
    )
    .await;
    for o in report.outcomes() {
        if let Some(f) = o.failure() {
            eprintln!("case {} failed: {f}", o.id());
        }
    }
    assert_eq!((report.executed(), report.failed()), (3, 0));

    // 全ケースの後に、旧い passkey を消したのに有効な passkey が無い本人が残っていない。
    let locked: i64 = sqlx::query_scalar(LOCKED_OUT)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(locked, 0, "locked-out principals");
    let orphans: i64 = sqlx::query_scalar(ORPHAN_NOTICES)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(orphans, 0, "orphan notices");
    running.stop().expect("stops");
}
