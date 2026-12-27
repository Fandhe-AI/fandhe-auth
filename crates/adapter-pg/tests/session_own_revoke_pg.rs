//! 個別失効の PostgreSQL 参照実装だけの確認（TASK-231 5/8。SESS-29・AUDB-2・AUDB-62）。Docker が要るので `#[ignore]`。
//! 件数（系列・通知・記録）、識別子の重複と保存の形、並行する操作中のセッションの失効・値の入れ替えを見る。
//! 戻り値の条件は db-tests の `own_session_revocation_cases`。合格は組込み先の合格にも確定にも数えない（ACPT-7）。
//! 失敗の表示に提示値・識別子・ハッシュを出さない（SECR-23）。

mod common;
use common::{rand_secret, sha256};

use fandhe_auth_adapter_pg::{
    PgRevocationStore, PgSessionStore, install_revocation_schema, install_session_schema,
};
use fandhe_auth_core::db_contract::{
    ChangeKind, NewRefresh, OwnSessionRevocation, OwnSessionRevoked, PresentedSession, PrincipalId,
    Recorded, RefreshJti, Rejection, RevocationStore, SessionHandle, SessionId, SessionLineageId,
    SessionRecord, SessionScope, SessionScopeAssignment, SessionStore, SessionValueHash,
    StoreError,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig, RunningHarness};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::time::Duration;

const CREATED: i64 = 1_000;
const AT: i64 = 2_000;
const EXPIRES: i64 = 100_000;

const REFUSED: Result<OwnSessionRevoked, StoreError> =
    Err(StoreError::Rejected(Rejection::AlreadyConsumed));

/// 失効した行・失効した系列・通知・失効の記録の件数。
const EFFECTS: &str = "SELECT \
    (SELECT count(*) FROM auth_sessions WHERE revoked_at_ms IS NOT NULL), \
    (SELECT count(*) FROM refresh_lineages WHERE revoked_at_ms IS NOT NULL), \
    (SELECT count(*) FROM outbox_notices), \
    (SELECT count(*) FROM revocation_change_records)";

async fn start_database() -> (RunningHarness, PgPool) {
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
    install_session_schema(&pool).await.expect("schema");
    install_revocation_schema(&pool).await.expect("schema");
    (running, pool)
}

fn principal() -> PrincipalId {
    PrincipalId::new(vec![1]).expect("principal")
}

struct Login {
    id: SessionId,
    handle: SecretString,
}

/// 本体が作る形の識別子の文字列。
fn handle_text() -> String {
    format!("{}A", &rand_secret()[..21])
}

fn handle(text: &str) -> SessionHandle {
    SessionHandle::new(text).expect("canonical")
}

fn record(lineage: u8, value: &str, handle_text: &str) -> SessionRecord {
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&sha256(value));
    SessionRecord::at_login(
        SessionLineageId::new(vec![lineage]).expect("lineage"),
        principal(),
        SessionValueHash::new(hash),
        CREATED,
        EXPIRES,
        fandhe_auth_core::auth_config::AuthConfig::new().session_idle_timeout(),
        CREATED,
    )
    .expect("row")
    .with_handle(handle(handle_text))
}

/// 通常のスコープの行を置き、通知の宛先と系列を 1 つずつ結び付ける。
async fn login(pool: &PgPool, lineage: u8) -> Login {
    let sessions = PgSessionStore::new(pool.clone());
    let revocations = PgRevocationStore::new(pool.clone());
    let (value, handle) = (rand_secret(), handle_text());
    let row = Recorded::new(record(lineage, &value, &handle), ChangeKind::Issuance);
    sessions.insert_session(row).await.expect("insert");
    let presented = PresentedSession::new(SecretString::new(value)).expect("presented");
    let id = sessions
        .authenticate_session(&presented, CREATED)
        .await
        .expect("authenticate")
        .expect("found")
        .session()
        .clone();
    let scope = SessionScopeAssignment::new(id.clone(), SessionScope::Standard, CREATED);
    sessions
        .assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))
        .await
        .expect("scope");
    revocations
        .seed_session_client(&id, b"client-a")
        .await
        .expect("client");
    let jti = RefreshJti::new(rand_secret().into_bytes()).expect("jti");
    let first = NewRefresh::new(jti, SecretString::new(rand_secret()), EXPIRES).expect("refresh");
    revocations
        .seed_session_lineage(&id, &first)
        .await
        .expect("lineage");
    let handle = SecretString::new(handle);
    Login { id, handle }
}

async fn revoke(
    store: &PgRevocationStore,
    target: &str,
    current: &SessionId,
) -> Result<OwnSessionRevoked, StoreError> {
    let r = OwnSessionRevocation::new(principal(), handle(target), current.clone(), AT);
    store
        .revoke_own_session_with_notice(Recorded::new(r, ChangeKind::Revocation))
        .await
}

async fn effects(pool: &PgPool) -> (i64, i64, i64, i64) {
    sqlx::query_as(EFFECTS)
        .fetch_one(pool)
        .await
        .expect("effects")
}

async fn live(pool: &PgPool, login: &Login) -> bool {
    PgSessionStore::new(pool.clone())
        .session_authentication(&login.id, AT)
        .await
        .expect("read")
        .is_some()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn one_revocation_writes_its_lineage_notices_and_records_and_refusals_write_nothing() {
    let (running, pool) = start_database().await;
    let store = PgRevocationStore::new(pool.clone());
    let current = login(&pool, 1).await;
    let target = login(&pool, 2).await;
    assert_eq!(effects(&pool).await, (0, 0, 0, 0));

    assert_eq!(revoke(&store, &"A".repeat(22), &current.id).await, REFUSED);
    assert_eq!(effects(&pool).await, (0, 0, 0, 0));

    let got = revoke(&store, target.handle.expose(), &current.id).await;
    assert_eq!(got, Ok(OwnSessionRevoked::Other));
    let after = effects(&pool).await;
    // 行 1・系列 1・通知 2（クライアント 1 と系列 1）・失効の記録 1。
    assert_eq!(after, (1, 1, 2, 1));
    assert!(live(&pool, &current).await && !live(&pool, &target).await);

    assert_eq!(
        revoke(&store, target.handle.expose(), &current.id).await,
        REFUSED
    );
    assert_eq!(
        revoke(&store, current.handle.expose(), &target.id).await,
        REFUSED
    );
    assert_eq!(effects(&pool).await, after);

    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn the_handle_is_stored_as_a_unique_sha256() {
    let (running, pool) = start_database().await;
    let sessions = PgSessionStore::new(pool.clone());
    let first = login(&pool, 1).await;
    let stored: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM auth_sessions a WHERE handle_sha256 = $1 ",
        "AND position($2 IN a::text) = 0",
    ))
    .bind(sha256(first.handle.expose()))
    .bind(first.handle.expose())
    .fetch_one(&pool)
    .await
    .expect("stored");
    assert_eq!(stored, 1);

    let duplicate = record(2, &rand_secret(), first.handle.expose());
    let got = sessions
        .insert_session(Recorded::new(duplicate, ChangeKind::Issuance))
        .await;
    assert_eq!(got, Err(StoreError::Rejected(Rejection::AlreadyRegistered)));
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_sessions")
        .fetch_one(&pool)
        .await
        .expect("rows");
    assert_eq!(rows, 1);

    pool.close().await;
    running.stop().expect("stops");
}

/// 別のトランザクションが操作中の行を変えている間に失効を始め、ロック待ちに入ってから commit する。
/// 事前に読むだけの実装は commit 前の値を読んで失効させる。
async fn revoke_while_current_changes(pool: &PgPool, lineage: u8, change: &'static str) {
    let current = login(pool, lineage).await;
    let target = login(pool, lineage + 1).await;
    let before = effects(pool).await;

    let mut tx = pool.begin().await.expect("begin");
    let changed = sqlx::query(change)
        .bind(sha256(current.handle.expose()))
        .execute(&mut *tx)
        .await
        .expect("change");
    assert_eq!(changed.rows_affected(), 1);

    let store = PgRevocationStore::new(pool.clone());
    let target_handle = SecretString::new(target.handle.expose().to_owned());
    let id = current.id.clone();
    let pending = tokio::spawn(async move { revoke(&store, target_handle.expose(), &id).await });

    let mut waiting = 0i64;
    for _ in 0..500 {
        waiting = sqlx::query_scalar(concat!(
            "SELECT count(*) FROM pg_stat_activity ",
            "WHERE wait_event_type = 'Lock' AND datname = current_database()",
        ))
        .fetch_one(pool)
        .await
        .expect("activity");
        if waiting > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(waiting, 1, "the revocation waits for the current row");
    tx.commit().await.expect("commit");

    assert_eq!(pending.await.expect("join"), REFUSED);
    assert!(live(pool, &target).await);
    let after = effects(pool).await;
    assert_eq!((after.1, after.2, after.3), (before.1, before.2, before.3));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_concurrent_change_of_the_current_row_refuses_the_revocation() {
    let (running, pool) = start_database().await;
    revoke_while_current_changes(
        &pool,
        1,
        "UPDATE auth_sessions SET revoked_at_ms = 1500 WHERE handle_sha256 = $1",
    )
    .await;
    // 値の入れ替え（行の鍵が変わる）。
    revoke_while_current_changes(
        &pool,
        3,
        concat!(
            "UPDATE auth_sessions SET session_id_sha256 = sha256(session_id_sha256) ",
            "WHERE handle_sha256 = $1",
        ),
    )
    .await;

    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn two_sessions_pointing_at_each_other_end_only_one() {
    const TRIALS: u8 = 20;
    let (running, pool) = start_database().await;
    for trial in 0..TRIALS {
        let a = login(&pool, trial * 2 + 1).await;
        let b = login(&pool, trial * 2 + 2).await;
        let store = PgRevocationStore::new(pool.clone());
        let got = tokio::join!(
            revoke(&store, b.handle.expose(), &a.id),
            revoke(&store, a.handle.expose(), &b.id)
        );
        let ok = Ok(OwnSessionRevoked::Other);
        assert!(
            got == (ok, REFUSED) || got == (REFUSED, ok),
            "trial {trial}"
        );
        assert!(
            live(&pool, &a).await != live(&pool, &b).await,
            "trial {trial}"
        );
    }

    pool.close().await;
    running.stop().expect("stops");
}
