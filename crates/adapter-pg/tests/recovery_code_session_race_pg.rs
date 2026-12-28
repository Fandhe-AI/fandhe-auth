//! 復旧コードの再発行と操作中のセッションの変更の競合（`SESS-38`・`AUDB-49`・`AUDB-2`）。Docker が要るので `#[ignore]`。
//! 相手は行を直接書き換える文と、参照実装の実際の全失効・復旧の完了・値の入れ替えの両方。
//! 参照実装・〔仮想〕での合格で、組込み先の実装の合格にも確定にも数えない（ACPT-7）。

mod common;

use common::acting_change::{blocked_by, drive, install_gate};
use common::rand_secret;
use common::recovery_acting::{standard_session, standard_session_with_value, value_hash};
use fandhe_auth_adapter_pg::{
    PgRecoveryCodeStore, PgRecoveryFlowStore, PgRevocationStore, PgSessionStore,
    install_recovery_flow_schema,
};
use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, ChangeKind, CredentialId, NewCredential,
    NewRecoveryCode, PresentedRecoveryCode, PresentedSession, PrincipalId,
    PrincipalSessionsRevocation, Recorded, RecoveryCodeId, RecoveryCodeReissue, RecoveryCodeStore,
    RecoveryCompletion, RecoveryFlowStore, RecoveryStart, Rejection, RevocationStore, SessionId,
    SessionRenewal, SessionStore, StoreError,
};
use fandhe_auth_db_tests::contract::acting_change::InterleavedOperation;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::sync::Arc;
use std::time::Duration;

const AT: i64 = 1_500;
const REFUSED: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::AlreadyConsumed));
const REVOKE: &str = "UPDATE auth_sessions SET revoked_at_ms = 1500 WHERE row_id IN \
    (SELECT session_row_id FROM session_principals WHERE principal_id = $1)";
/// 値の入れ替え（行の鍵が変わる）。
const REPLACE: &str = "UPDATE auth_sessions SET session_id_sha256 = sha256(session_id_sha256) \
    WHERE row_id IN (SELECT session_row_id FROM session_principals WHERE principal_id = $1)";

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
        .max_connections(8)
        .connect_with(opts)
        .await
        .expect("connect");
    install_recovery_flow_schema(&pool).await.expect("schema");
    install_gate(&pool).await;
    (running, pool)
}

fn principal(n: u8) -> PrincipalId {
    PrincipalId::new(vec![n; 16]).expect("principal")
}

fn reissue(current: &AuthenticatedSession, id: u8) -> Recorded<RecoveryCodeReissue> {
    let code = NewRecoveryCode::new(
        RecoveryCodeId::new(vec![id; 16]).expect("id"),
        SecretString::new(rand_secret()),
    )
    .expect("code");
    let acting = ActingSessionCondition::new(current.clone(), AT);
    let change = RecoveryCodeReissue::new(acting, vec![code]).expect("reissue");
    Recorded::new(change, ChangeKind::Revocation).with_kind(ChangeKind::Issuance)
}

/// 本人の（未使用の識別部の先頭, 全コード数, 記録数）。
async fn state(pool: &PgPool, p: &PrincipalId) -> (Vec<Vec<u8>>, i64, i64) {
    let unused = sqlx::query_scalar(
        "SELECT code_id FROM recovery_codes WHERE principal_id = $1 \
            AND NOT consumed AND NOT revoked ORDER BY code_id",
    )
    .bind(p.as_bytes())
    .fetch_all(pool)
    .await
    .expect("unused");
    let codes = sqlx::query_scalar("SELECT count(*) FROM recovery_codes WHERE principal_id = $1")
        .bind(p.as_bytes())
        .fetch_one(pool)
        .await
        .expect("codes");
    let records = sqlx::query_scalar(
        "SELECT count(*) FROM recovery_code_change_records WHERE principal_id = $1",
    )
    .bind(p.as_bytes())
    .fetch_one(pool)
    .await
    .expect("records");
    (unused, codes, records)
}

/// ロック待ちの接続が `want` 本になるまで待つ。ならなければ失敗。
async fn wait_for_lock_waiters(pool: &PgPool, want: i64) {
    let mut waiting = 0i64;
    for _ in 0..500 {
        waiting = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' \
                AND datname = current_database()",
        )
        .fetch_one(pool)
        .await
        .expect("activity");
        if waiting >= want {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(waiting, want, "lock waiters");
}

/// 操作中の行の変更が先に始まると、発行は commit を待ってから拒否され、何も変えない。
async fn change_first(pool: &PgPool, n: u8, change: &'static str) {
    let p = principal(n);
    let current = standard_session(pool, &p).await;
    let store = Arc::new(PgRecoveryCodeStore::new(pool.clone()));
    assert_eq!(
        store.reissue_recovery_codes(reissue(&current, n)).await,
        Ok(())
    );
    let before = state(pool, &p).await;
    assert_eq!(before.0.len(), 1);

    let mut tx = pool.begin().await.expect("begin");
    let changed = sqlx::query(change)
        .bind(p.as_bytes())
        .execute(&mut *tx)
        .await
        .expect("change");
    assert_eq!(changed.rows_affected(), 1);
    let next = reissue(&current, n + 100);
    let pending = tokio::spawn(async move { store.reissue_recovery_codes(next).await });
    wait_for_lock_waiters(pool, 1).await;
    tx.commit().await.expect("commit");

    assert_eq!(pending.await.expect("join"), REFUSED);
    assert_eq!(state(pool, &p).await, before);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_change_that_comes_first_refuses_the_reissue() {
    let (running, pool) = start().await;
    change_first(&pool, 1, REVOKE).await;
    change_first(&pool, 2, REPLACE).await;
    pool.close().await;
    running.stop().expect("stops");
}

/// 発行が行を押さえた後の失効は、発行の commit を待つ。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_revocation_after_the_reissue_waits_for_it() {
    let (running, pool) = start().await;
    let p = principal(3);
    let current = standard_session(&pool, &p).await;
    let store = PgRecoveryCodeStore::new(pool.clone());

    // 旧いコードの表を押さえ、発行を「行の確認の後」で止める。
    let mut gate = pool.begin().await.expect("begin");
    sqlx::query("LOCK TABLE recovery_codes IN EXCLUSIVE MODE")
        .execute(&mut *gate)
        .await
        .expect("gate");
    let next = reissue(&current, 3);
    let issuing = tokio::spawn(async move { store.reissue_recovery_codes(next).await });
    wait_for_lock_waiters(&pool, 1).await;
    let revoking = {
        let (pool, p) = (pool.clone(), p.clone());
        tokio::spawn(async move {
            sqlx::query(REVOKE)
                .bind(p.as_bytes())
                .execute(&pool)
                .await
                .map(|r| r.rows_affected())
        })
    };
    wait_for_lock_waiters(&pool, 2).await;
    gate.commit().await.expect("commit");

    assert_eq!(issuing.await.expect("join"), Ok(()));
    assert_eq!(revoking.await.expect("join").expect("revoke"), 1);
    assert_eq!(state(&pool, &p).await.0, vec![vec![3u8; 16]]);
    pool.close().await;
    running.stop().expect("stops");
}

/// 復旧の開始に使うコードの識別部。
const START_CODE: u8 = 0x5C;

/// 発行と重ねる参照実装の実際の操作。
#[derive(Clone, Copy, Debug, PartialEq)]
enum Other {
    RevokeAll,
    CompleteRecovery,
    Renew,
}

/// 重ねる操作の準備。
struct Prepared {
    principal: PrincipalId,
    value: PresentedSession,
    current: AuthenticatedSession,
    /// 復旧の完了に使う復旧セッション。
    recovery: Option<SessionId>,
    /// 値の入れ替えの後の値。
    next: PresentedSession,
}

/// 操作中のセッションと旧い組を作る。復旧の完了では、開始まで済ませる。
async fn prepare(pool: &PgPool, n: u8, other: Other) -> Prepared {
    let p = principal(n);
    let (value, current) = standard_session_with_value(pool, &p).await;
    let secret = SecretString::new(rand_secret());
    let id = RecoveryCodeId::new(vec![START_CODE, n]).expect("id");
    let code = NewRecoveryCode::new(id.clone(), secret.clone()).expect("code");
    let acting = ActingSessionCondition::new(current.clone(), AT);
    let change = RecoveryCodeReissue::new(acting, vec![code]).expect("reissue");
    let first = Recorded::new(change, ChangeKind::Revocation).with_kind(ChangeKind::Issuance);
    PgRecoveryCodeStore::new(pool.clone())
        .reissue_recovery_codes(first)
        .await
        .expect("first issue");

    let recovery = if other == Other::CompleteRecovery {
        let sid = SessionId::new(rand_secret()).expect("sid");
        let presented = PresentedRecoveryCode::new(p.clone(), id, secret).expect("code");
        let start = RecoveryStart::new(presented, sid.clone(), 100_000, AT).expect("start");
        PgRecoveryFlowStore::new(pool.clone())
            .start_recovery(
                Recorded::new(start, ChangeKind::Revocation).with_kind(ChangeKind::Issuance),
            )
            .await
            .expect("start recovery");
        Some(sid)
    } else {
        None
    };
    // 重ねる直前に、操作中のセッションがまだ有効なこと。
    assert!(
        authenticates(pool, &value).await,
        "{other:?}: acting session"
    );
    Prepared {
        principal: p,
        value,
        current,
        recovery,
        next: PresentedSession::new(SecretString::new(rand_secret())).expect("value"),
    }
}

async fn authenticates(pool: &PgPool, value: &PresentedSession) -> bool {
    PgSessionStore::new(pool.clone())
        .authenticate_session(value, AT)
        .await
        .expect("authenticate")
        .is_some()
}

/// 完了が出す組の識別部。
fn completed_code(n: u8) -> Vec<u8> {
    vec![0xC0, n]
}

/// 重ねる操作そのもの。
fn operation<'a>(
    pool: &'a PgPool,
    prepared: &'a Prepared,
    n: u8,
    other: Other,
) -> InterleavedOperation<'a> {
    Box::pin(async move {
        match other {
            Other::RevokeAll => {
                let revocation =
                    PrincipalSessionsRevocation::new(prepared.principal.clone(), None, AT);
                PgRevocationStore::new(pool.clone())
                    .revoke_principal_sessions_with_notice(Recorded::new(
                        revocation,
                        ChangeKind::Revocation,
                    ))
                    .await
            }
            Other::CompleteRecovery => {
                let credential = NewCredential::new(
                    prepared.principal.clone(),
                    CredentialId::new(vec![n; 8]).expect("credential id"),
                );
                let code = NewRecoveryCode::new(
                    RecoveryCodeId::new(completed_code(n)).expect("id"),
                    SecretString::new(rand_secret()),
                )
                .expect("code");
                let session = prepared.recovery.clone().expect("recovery session");
                let completion = RecoveryCompletion::new(session, credential, vec![code], AT + 10)
                    .expect("completion");
                PgRecoveryFlowStore::new(pool.clone())
                    .complete_recovery(
                        Recorded::new(completion, ChangeKind::Revocation)
                            .with_kind(ChangeKind::Issuance),
                    )
                    .await
            }
            Other::Renew => {
                let renewal = SessionRenewal::new(value_hash(&prepared.next), AT);
                PgSessionStore::new(pool.clone())
                    .renew_session_value(
                        &prepared.value,
                        Recorded::new(renewal, ChangeKind::Reauthentication),
                    )
                    .await
            }
        }
    })
}

/// 実際の操作が先に始まると、発行は commit を待ってから拒否される。
async fn operation_first(pool: &PgPool, n: u8, other: Other) {
    let prepared = prepare(pool, n, other).await;
    let p = &prepared.principal;
    let before = state(pool, p).await;
    let store = PgRecoveryCodeStore::new(pool.clone());
    let write = store.reissue_recovery_codes(reissue(&prepared.current, n));
    let got = drive(pool, operation(pool, &prepared, n, other), write)
        .await
        .expect("interleave");
    assert!(got.change_committed_first, "{other:?}: the reissue waits");
    assert_eq!(got.outcome, REFUSED, "{other:?}");
    let after = state(pool, p).await;
    assert!(!after.0.contains(&vec![n; 16]), "{other:?}: reissued");
    if other == Other::CompleteRecovery {
        assert_eq!(after.0, vec![completed_code(n)], "{other:?}");
        assert_eq!(after.1, before.1 + 1, "{other:?}: codes");
    } else {
        assert_eq!(after, before, "{other:?}");
    }
    assert!(!authenticates(pool, &prepared.value).await, "{other:?}");
}

/// 発行が行を押さえた後の実際の操作は、発行の commit を待つ。失効と値の入れ替えは成立し、復旧の完了は
/// 再発行が復旧セッションを失効させた後なので拒否される（`LIFE-28`）。
async fn reissue_first(pool: &PgPool, n: u8, other: Other) {
    let prepared = prepare(pool, n, other).await;
    let p = &prepared.principal;

    let mut gate = pool.begin().await.expect("begin");
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *gate)
        .await
        .expect("pid");
    sqlx::query("LOCK TABLE recovery_codes IN EXCLUSIVE MODE")
        .execute(&mut *gate)
        .await
        .expect("gate");
    let store = PgRecoveryCodeStore::new(pool.clone());
    let next = reissue(&prepared.current, n);
    let issuing = tokio::spawn(async move { store.reissue_recovery_codes(next).await });
    let issuer = wait_until_blocked_by(pool, holder).await;

    let mut operation = operation(pool, &prepared, n, other);
    let mut waited = false;
    for _ in 0..500 {
        tokio::select! {
            r = &mut operation => panic!("{other:?}: finished before the reissue: {r:?}"),
            () = tokio::time::sleep(Duration::from_millis(10)) => {}
        }
        waited = blocked_by(pool, issuer).await.expect("activity").is_some();
        if waited {
            break;
        }
    }
    assert!(waited, "{other:?}: the operation waits for the reissue");
    gate.commit().await.expect("commit");

    let expected = if other == Other::CompleteRecovery {
        REFUSED
    } else {
        Ok(())
    };
    assert_eq!(operation.await, expected, "{other:?}");
    assert_eq!(issuing.await.expect("join"), Ok(()), "{other:?}");
    let unused = state(pool, p).await.0;
    match other {
        Other::RevokeAll => {
            assert_eq!(unused, vec![vec![n; 16]]);
            assert!(!authenticates(pool, &prepared.value).await);
        }
        Other::CompleteRecovery => {
            assert_eq!(unused, vec![vec![n; 16]]);
            assert!(authenticates(pool, &prepared.value).await);
        }
        Other::Renew => {
            assert_eq!(unused, vec![vec![n; 16]]);
            assert!(!authenticates(pool, &prepared.value).await);
            assert!(authenticates(pool, &prepared.next).await);
        }
    }
}

/// `holder` に待たされる接続が出るまで待つ。出なければ失敗。
async fn wait_until_blocked_by(pool: &PgPool, holder: i32) -> i32 {
    for _ in 0..500 {
        if let Some(pid) = blocked_by(pool, holder).await.expect("activity") {
            return pid;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no lock waiter");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_real_operation_that_comes_first_refuses_the_reissue() {
    let (running, pool) = start().await;
    operation_first(&pool, 11, Other::RevokeAll).await;
    operation_first(&pool, 12, Other::CompleteRecovery).await;
    operation_first(&pool, 13, Other::Renew).await;
    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_real_operation_after_the_reissue_waits_for_it() {
    let (running, pool) = start().await;
    reissue_first(&pool, 21, Other::RevokeAll).await;
    reissue_first(&pool, 22, Other::CompleteRecovery).await;
    reissue_first(&pool, 23, Other::Renew).await;
    pool.close().await;
    running.stop().expect("stops");
}

/// 全失効の後に本人の状態を読む（復旧セッションの残り, 通常のセッションの残り）。
async fn live_sessions(pool: &PgPool, p: &PrincipalId) -> (i64, i64) {
    sqlx::query_as(
        "SELECT count(*) FILTER (WHERE s.scope = 'recovery_passkey_registration'), \
            count(*) FILTER (WHERE s.scope = 'standard') \
            FROM auth_sessions s JOIN session_principals p ON p.session_row_id = s.row_id \
            WHERE p.principal_id = $1 AND s.revoked_at_ms IS NULL",
    )
    .bind(p.as_bytes())
    .fetch_one(pool)
    .await
    .expect("sessions")
}

/// 全失効と再発行を実際に重ねる。どちらが負けても、片方の操作の一部だけが残らない（`LIFE-28`・`AUDB-2`）。
/// 操作中のセッションの行を後ろへ置き直し、全失効が行を取る順と `row_id` の順が違う形にする。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_whole_revocation_overlapping_the_reissue_leaves_no_half_state() {
    let (running, pool) = start().await;
    for n in 0..40u8 {
        let prepared = prepare(&pool, n + 1, Other::CompleteRecovery).await;
        let p = prepared.principal.clone();
        sqlx::query(
            "UPDATE auth_sessions SET last_active_at_ms = last_active_at_ms + 1 \
                WHERE scope = 'standard' AND row_id IN \
                (SELECT session_row_id FROM session_principals WHERE principal_id = $1)",
        )
        .bind(p.as_bytes())
        .execute(&pool)
        .await
        .expect("move the acting row");
        let before = state(&pool, &p).await;
        assert_eq!(live_sessions(&pool, &p).await, (1, 1));

        let store = PgRecoveryCodeStore::new(pool.clone());
        let next = reissue(&prepared.current, n + 101);
        let revoking = operation(&pool, &prepared, n + 1, Other::RevokeAll);
        let (issued, revoked) = tokio::join!(store.reissue_recovery_codes(next), revoking);

        assert!(
            matches!(
                issued,
                Ok(()) | Err(StoreError::Retryable) | Err(StoreError::Rejected(_))
            ),
            "round {n}: {issued:?}"
        );
        assert!(
            matches!(revoked, Ok(()) | Err(StoreError::Retryable)),
            "round {n}: {revoked:?}"
        );
        let after = state(&pool, &p).await;
        if issued.is_ok() {
            assert_eq!(after.0, vec![vec![n + 101; 16]], "round {n}: codes");
        } else {
            assert_eq!(after, before, "round {n}: codes of a failed reissue");
        }
        let expected = match (issued.is_ok(), revoked.is_ok()) {
            (_, true) => (0, 0),
            (true, false) => (0, 1),
            (false, false) => (1, 1),
        };
        assert_eq!(live_sessions(&pool, &p).await, expected, "round {n}");
    }
    pool.close().await;
    running.stop().expect("stops");
}
