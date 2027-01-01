//! 本人の複数のセッション行を変える操作で、DB がデッドロックを検出して操作の側を打ち切ったときの返し方
//! （TASK-231。`SESS-29`・`AUDB-62`）。Docker が要るので `#[ignore]`。
//!
//! 相手は試験の生のトランザクションで、1 行をロックしてから操作が持つ別の行を要求する。`deadlock_timeout` は
//! 操作の側を短く、相手を長くして、打ち切られる側を操作に固定する（試験の値で、要件の値ではない。AUDB-23）。
//! どちらが打ち切られるかは、本来は DB が選ぶ。起きなかった実行を「起きない」の根拠にしない。
//! 合格は組込み先の合格にも確定にも数えない（ACPT-7）。失敗の表示に ID・秘密値を出さない（SECR-23）。

mod common;

use common::own_session::{AT, EXPIRES, Login, login_as};
use common::rand_secret;
use common::refresh::deadlocks;
use fandhe_auth_adapter_pg::{
    PgCredentialStore, PgRecoveryCodeStore, PgRecoveryFlowStore, PgRevocationStore,
    install_recovery_flow_schema, install_session_schema,
};
use fandhe_auth_core::db_contract::{
    ActingSessionAfter, ActingSessionCondition, AuthenticatedSession, ChangeKind, CredentialId,
    CredentialRevocation, CredentialStore, NewCredential, NewRecoveryCode, OwnSessionRevocation,
    PresentedRecoveryCode, PrincipalId, PrincipalRevocation, PrincipalSessionsRevocation, Recorded,
    RecoveryCodeId, RecoveryCompletion, RecoveryFlowStore, RecoveryStart, RevocationStore,
    SessionHandle, SessionId, StoreError,
};
use fandhe_auth_it_harness::{
    Database, DatabaseConfig, EndpointHandle, Harness, HarnessConfig, RunningHarness,
};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::time::Duration;
use tokio::task::JoinHandle;

const OP_NAME: &str = "it-own-revoke-deadlock-op";
/// 操作の側の検査は、相手の要求が届いた後に走る長さにする。
const OP_TIMEOUT: &str = "3s";
const COUNTERPART_TIMEOUT: &str = "60s";

/// 件数の写し。値は読まない。
const COUNTS: [&str; 10] = [
    "SELECT count(*) FROM auth_sessions WHERE revoked_at_ms IS NOT NULL",
    "SELECT count(*) FROM refresh_lineages WHERE revoked_at_ms IS NOT NULL",
    "SELECT count(*) FROM credentials",
    "SELECT count(*) FROM credential_revocations",
    "SELECT count(*) FROM recovery_codes",
    "SELECT count(*) FROM recovery_codes WHERE consumed OR revoked",
    "SELECT count(*) FROM session_change_records",
    "SELECT count(*) FROM revocation_change_records",
    "SELECT count(*) FROM outbox_notices",
    "SELECT count(*) FROM revocation_notice_targets",
];

/// 1 つの DB と、準備・操作・相手の 3 つのプール。
struct Env {
    running: RunningHarness,
    admin: PgPool,
    op: PgPool,
    counterpart: PgPool,
}

async fn pool(endpoint: &EndpointHandle, name: &str, timeout: Option<&str>, max: u32) -> PgPool {
    let ep = endpoint.get().expect("endpoint");
    let mut opts = PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(&ep.dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require)
        .application_name(name);
    if let Some(t) = timeout {
        opts = opts.options([("deadlock_timeout", t)]);
    }
    PgPoolOptions::new()
        .max_connections(max)
        .connect_with(opts)
        .await
        .expect("connect")
}

impl Env {
    async fn start() -> Self {
        let db = Database::new(DatabaseConfig::new());
        let endpoint = db.endpoint_handle();
        let running =
            Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
        let admin = pool(&endpoint, "it-own-revoke-deadlock-admin", None, 4).await;
        install_recovery_flow_schema(&admin).await.expect("schema");
        install_session_schema(&admin).await.expect("schema");
        let op = pool(&endpoint, OP_NAME, Some(OP_TIMEOUT), 1).await;
        let counterpart = pool(
            &endpoint,
            "it-own-revoke-deadlock-counterpart",
            Some(COUNTERPART_TIMEOUT),
            1,
        )
        .await;
        Self {
            running,
            admin,
            op,
            counterpart,
        }
    }

    async fn stop(self) {
        self.op.close().await;
        self.counterpart.close().await;
        self.admin.close().await;
        self.running.stop().expect("stops");
    }

    async fn counts(&self) -> Vec<i64> {
        let mut out = Vec::with_capacity(COUNTS.len());
        for sql in COUNTS {
            let n = sqlx::query_scalar(sql).fetch_one(&self.admin).await;
            out.push(n.expect("count"));
        }
        out
    }

    /// `owner` のセッションの行の番号（作成の順）。
    async fn rows(&self, owner: &PrincipalId) -> Vec<i64> {
        sqlx::query_scalar(concat!(
            "SELECT s.row_id FROM auth_sessions s ",
            "JOIN session_principals p ON p.session_row_id = s.row_id ",
            "WHERE p.principal_id = $1 AND s.revoked_at_ms IS NULL ORDER BY s.row_id",
        ))
        .bind(owner.as_bytes().to_vec())
        .fetch_all(&self.admin)
        .await
        .expect("rows")
    }

    /// 操作の接続がロック待ちに入るまで待ち、その接続の番号を返す。
    async fn blocked_backend(&self) -> i32 {
        for _ in 0..500 {
            let pid: Option<i32> = sqlx::query_scalar(concat!(
                "SELECT pid FROM pg_stat_activity ",
                "WHERE wait_event_type = 'Lock' AND application_name = $1",
            ))
            .bind(OP_NAME)
            .fetch_optional(&self.admin)
            .await
            .expect("activity");
            if let Some(pid) = pid {
                return pid;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the operation did not wait for the row lock");
    }

    /// `row` を今ほかのトランザクションが持っているか。
    async fn is_locked(&self, row: i64) -> bool {
        let got = sqlx::query("SELECT 1 FROM auth_sessions WHERE row_id = $1 FOR UPDATE NOWAIT")
            .bind(row)
            .execute(&self.admin)
            .await;
        match got {
            Ok(_) => false,
            Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("55P03") => true,
            Err(_) => panic!("the lock probe failed"),
        }
    }

    /// `rows` の 2 行で循環を作り、操作の戻り値を返す。操作が先に取る行は実行計画で変わるので、
    /// 相手が先に持つ行を入れ替えて試し、どちらでも作れなければ失敗にする。
    async fn deadlock(
        &self,
        rows: [i64; 2],
        operation: &dyn Fn(PgPool) -> JoinHandle<Result<(), StoreError>>,
    ) -> Result<(), StoreError> {
        const LOCK: &str = "SELECT 1 FROM auth_sessions WHERE row_id = $1 FOR UPDATE";
        for (held, wanted) in [(rows[0], rows[1]), (rows[1], rows[0])] {
            let mut tx = self.counterpart.begin().await.expect("begin");
            sqlx::query(LOCK)
                .bind(held)
                .execute(&mut *tx)
                .await
                .expect("lock");
            let running = operation(self.op.clone());
            let backend = self.blocked_backend().await;
            if !self.is_locked(wanted).await {
                // 操作が別の行を持っていないので、何も反映させずに取り消してから入れ替える。
                sqlx::query("SELECT pg_cancel_backend($1)")
                    .bind(backend)
                    .execute(&self.admin)
                    .await
                    .expect("cancel");
                assert!(running.await.expect("join").is_err(), "not cancelled");
                tx.rollback().await.expect("rollback");
                continue;
            }
            let before = deadlocks(&self.admin).await;
            sqlx::query(LOCK)
                .bind(wanted)
                .execute(&mut *tx)
                .await
                .expect("the counterpart is not the victim");
            let got = running.await.expect("join");
            tx.rollback().await.expect("rollback");
            // 統計は遅れて出る。
            for _ in 0..100 {
                if deadlocks(&self.admin).await > before {
                    return got;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            panic!("no deadlock was counted");
        }
        panic!("no cycle could be made");
    }

    /// デッドロックの側は `Retryable` で何も変えず、呼び直しは成功する。
    async fn expect_retryable(
        &self,
        rows: [i64; 2],
        operation: &dyn Fn(PgPool) -> JoinHandle<Result<(), StoreError>>,
    ) {
        let before = self.counts().await;
        let got = self.deadlock(rows, operation).await;
        assert_eq!(got, Err(StoreError::Retryable));
        assert_eq!(self.counts().await, before);
        assert_eq!(operation(self.op.clone()).await.expect("join"), Ok(()));
        assert_ne!(self.counts().await, before, "the retry changed nothing");
    }

    /// `owner` のセッションを `n` 件作る。
    async fn sessions(&self, owner: &PrincipalId, n: u8) -> Vec<Login> {
        let mut out = Vec::new();
        for i in 0..n {
            let lineage = owner.as_bytes()[0] * 10 + i;
            out.push(login_as(&self.admin, owner.clone(), lineage).await);
        }
        out
    }
}

fn pid(b: u8) -> PrincipalId {
    PrincipalId::new(vec![b; 16]).expect("principal")
}

fn rec<C>(change: C) -> Recorded<C> {
    Recorded::new(change, ChangeKind::Revocation)
}

fn two(rows: &[i64]) -> [i64; 2] {
    rows.try_into().expect("two rows")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn an_own_revocation_in_a_deadlock_is_retryable() {
    let env = Env::start().await;
    let owner = pid(1);
    let sessions = env.sessions(&owner, 2).await;
    let rows = two(&env.rows(&owner).await);
    let handle = sessions[1].handle.expose().to_owned();
    let current = sessions[0].id.clone();

    env.expect_retryable(rows, &|op| {
        let handle = SessionHandle::new(&handle).expect("handle");
        let change = OwnSessionRevocation::new(pid(1), handle, current.clone(), AT);
        tokio::spawn(async move {
            PgRevocationStore::new(op)
                .revoke_own_session_with_notice(rec(change))
                .await
                .map(|_| ())
        })
    })
    .await;
    env.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn principal_wide_revocations_in_a_deadlock_are_retryable() {
    let env = Env::start().await;

    // 本人単位の失効。
    let owner = pid(1);
    env.sessions(&owner, 2).await;
    let rows = two(&env.rows(&owner).await);
    env.expect_retryable(rows, &|op| {
        let change = PrincipalRevocation::new(pid(1), AT);
        tokio::spawn(async move {
            PgRevocationStore::new(op)
                .revoke_principal_with_notice(rec(change))
                .await
        })
    })
    .await;

    // 操作中以外の全セッションの失効。
    let owner = pid(2);
    let keep = env.sessions(&owner, 3).await[0].id.clone();
    let rows = two(&env.rows(&owner).await[1..]);
    env.expect_retryable(rows, &|op| {
        let change = PrincipalSessionsRevocation::new(pid(2), Some(keep.clone()), AT);
        tokio::spawn(async move {
            PgRevocationStore::new(op)
                .revoke_principal_sessions_with_notice(rec(change))
                .await
        })
    })
    .await;

    // passkey の削除。
    let owner = pid(3);
    let keep = env.sessions(&owner, 3).await[0].id.clone();
    let rows = two(&env.rows(&owner).await[1..]);
    let credentials = PgCredentialStore::new(env.admin.clone());
    for c in [1u8, 2] {
        let id = CredentialId::new(vec![c; 8]).expect("credential");
        credentials
            .register_credential(&NewCredential::new(pid(3), id))
            .await
            .expect("credential");
    }
    env.expect_retryable(rows, &|op| {
        let id = CredentialId::new(vec![1; 8]).expect("credential");
        let current = AuthenticatedSession::new(keep.clone(), pid(3));
        let acting = ActingSessionCondition::new(current, AT);
        let change = CredentialRevocation::new(acting, id, ActingSessionAfter::Keep);
        tokio::spawn(async move {
            PgRevocationStore::new(op)
                .revoke_credential_with_notice(rec(change))
                .await
        })
    })
    .await;
    env.stop().await;
}

/// 復旧コード 1 本。
fn code(secret: &str) -> PresentedRecoveryCode {
    let id = RecoveryCodeId::new(vec![1; 16]).expect("id");
    PresentedRecoveryCode::new(pid(1), id, SecretString::new(secret.to_owned())).expect("code")
}

fn completion(session: &SessionId) -> Recorded<RecoveryCompletion> {
    let credential = NewCredential::new(pid(1), CredentialId::new(vec![9; 8]).expect("cid"));
    let next = NewRecoveryCode::new(
        RecoveryCodeId::new(vec![2; 16]).expect("id"),
        SecretString::new(rand_secret()),
    )
    .expect("code");
    let change =
        RecoveryCompletion::new(session.clone(), credential, vec![next], AT).expect("completion");
    rec(change).with_kind(ChangeKind::Issuance)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_recovery_completion_in_a_deadlock_is_retryable() {
    let env = Env::start().await;
    let owner = pid(1);
    env.sessions(&owner, 1).await;
    let secret = rand_secret();
    PgRecoveryCodeStore::new(env.admin.clone())
        .seed_recovery_code(&code(&secret))
        .await
        .expect("code");
    let session = SessionId::new(rand_secret()).expect("sid");
    let start =
        RecoveryStart::new(code(&secret), session.clone(), EXPIRES, AT).expect("recovery start");
    PgRecoveryFlowStore::new(env.admin.clone())
        .start_recovery(rec(start).with_kind(ChangeKind::Issuance))
        .await
        .expect("start");
    // 既存のセッションと復旧セッションの 2 行。
    let rows = two(&env.rows(&owner).await);

    env.expect_retryable(rows, &|op| {
        let change = completion(&session);
        tokio::spawn(async move { PgRecoveryFlowStore::new(op).complete_recovery(change).await })
    })
    .await;
    env.stop().await;
}
