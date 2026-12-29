//! セッション行の作成・保存の PostgreSQL 参照実装の確認（TASK-213 3/8。SESS-2・SESS-13・HOST-11）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の合格にも `SESS-2`・`SESS-13` の確定にも数えない（ACPT-7）。
//! 提示値は実行時に作り、ソースに値を書かない。失敗メッセージに値・ハッシュ・本人を出さない（SECR-23〜27）。

mod common;
use common::{rand_secret, sha256};

use fandhe_auth_adapter_pg::{
    PgRevocationStore, PgSessionStore, install_revocation_schema, install_session_schema,
};
use fandhe_auth_core::db_contract::{
    ChangeKind, PresentedSession, PrincipalId, PrincipalSessionsRevocation, Recorded, Rejection,
    RevocationStore, SessionLineageId, SessionReauthentication, SessionRecord, SessionRevocation,
    SessionScopeAssignment, SessionStore, SessionTouchOutcome, SessionValueHash, StoreError,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig, RunningHarness};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

const CREATED: i64 = 1_000;
const EXPIRES: i64 = 100_000;

fn pid(b: u8) -> PrincipalId {
    PrincipalId::new(vec![b; 4]).expect("principal")
}

/// 実行時に作った提示値と、その値の SHA-256 から作る行。
fn new_row(
    principal: &PrincipalId,
    lineage_tag: u8,
) -> (PresentedSession, Recorded<SessionRecord>) {
    let raw = rand_secret();
    let digest: [u8; 32] = sha256(&raw).try_into().expect("32 bytes");
    let row = SessionRecord::at_login(
        SessionLineageId::new(vec![lineage_tag, 0x11]).expect("lineage"),
        principal.clone(),
        SessionValueHash::new(digest),
        CREATED,
        EXPIRES,
        fandhe_auth_core::auth_config::AuthConfig::new().session_idle_timeout(),
        CREATED,
    )
    .expect("row");
    let presented = PresentedSession::new(SecretString::new(raw)).expect("presented");
    (presented, Recorded::new(row, ChangeKind::Issuance))
}

async fn count(pool: &PgPool, table: &str) -> i64 {
    let sql = match table {
        "auth_sessions" => "SELECT count(*) FROM auth_sessions",
        "session_principals" => "SELECT count(*) FROM session_principals",
        "session_change_records" => "SELECT count(*) FROM session_change_records",
        _ => panic!("unknown table"),
    };
    sqlx::query_scalar(sql)
        .fetch_one(pool)
        .await
        .expect("count")
}

/// 試験用の DB を起動して接続する。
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
        .max_connections(4)
        .connect_with(opts)
        .await
        .expect("connect");
    (running, pool)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn insert_session_is_reachable_by_existing_operations() {
    let (running, pool) = start_database().await;
    install_revocation_schema(&pool).await.expect("schema");
    install_session_schema(&pool).await.expect("schema");
    let store = PgSessionStore::new(pool.clone());
    let revocations = PgRevocationStore::new(pool.clone());

    // 受入基準 1: 作った行が、提示値から引け、延長・失効の対象になる。
    let who = pid(1);
    let (presented, row) = new_row(&who, 1);
    assert_eq!(store.insert_session(row).await, Ok(()));
    let auth = store
        .authenticate_session(&presented, CREATED + 1)
        .await
        .expect("authenticate")
        .expect("created row is found");
    assert_eq!(auth.principal().as_bytes(), who.as_bytes());
    assert_eq!(
        store
            .touch_session(auth.session(), CREATED + 2, touch_interval())
            .await,
        Ok(SessionTouchOutcome::Recorded)
    );
    let revoke = Recorded::new(
        SessionRevocation::new(auth.session().clone(), CREATED + 3),
        ChangeKind::Revocation,
    );
    assert_eq!(store.revoke_session(revoke).await, Ok(()));
    assert!(
        store
            .authenticate_session(&presented, CREATED + 4)
            .await
            .expect("authenticate")
            .is_none()
    );

    // 記録と本人の結び付きは同じ単位で 1 件ずつ。
    assert_eq!(count(&pool, "session_principals").await, 1);
    let issuance: i64 =
        sqlx::query_scalar("SELECT count(*) FROM session_change_records WHERE kind = 'issuance'")
            .fetch_one(&pool)
            .await
            .expect("issuance");
    assert_eq!(issuance, 1);

    // 受入基準 2: 本人単位の失効・一覧と整合する。
    let other = pid(2);
    let (presented2, row2) = new_row(&other, 2);
    assert_eq!(store.insert_session(row2).await, Ok(()));
    assert_eq!(
        store
            .list_principal_sessions(&other, None, CREATED + 5)
            .await
            .expect("list")
            .len(),
        1
    );
    let rev = Recorded::new(
        PrincipalSessionsRevocation::new(other.clone(), None, CREATED + 6),
        ChangeKind::Revocation,
    );
    assert_eq!(
        revocations.revoke_principal_sessions_with_notice(rev).await,
        Ok(())
    );
    assert!(
        store
            .authenticate_session(&presented2, CREATED + 7)
            .await
            .expect("authenticate")
            .is_none()
    );
    assert!(
        store
            .list_principal_sessions(&other, None, CREATED + 7)
            .await
            .expect("list")
            .is_empty()
    );

    // 渡した系譜 ID はそのまま行に残る（TASK-213 の行の項目。CLM-14 の前提。CLM-14 の期待は見ない）。
    // 行は本人から引く（系譜で引くと比較が自明になる）。値は `new_row` の固定のバイト列。
    for (owner, expected) in [(&who, [1u8, 0x11]), (&other, [2u8, 0x11])] {
        let stored: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT s.session_lineage_id FROM auth_sessions s \
            JOIN session_principals p ON p.session_row_id = s.row_id WHERE p.principal_id = $1",
        )
        .bind(owner.as_bytes())
        .fetch_one(&pool)
        .await
        .expect("lineage");
        assert!(stored.as_deref() == Some(expected.as_slice()), "lineage");
    }

    // 提示値そのものは保存されない。
    for (p, _) in [(&presented, ()), (&presented2, ())] {
        let hits: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM auth_sessions WHERE session_id_sha256 = $1 OR encode(session_id_sha256, 'escape') = $2",
        )
        .bind(sha256(p.secret().expose()))
        .bind(p.secret().expose())
        .fetch_one(&pool)
        .await
        .expect("scan");
        assert_eq!(
            hits, 0,
            "stored key must not be the plain or the single hash"
        );
    }

    // 重複の拒否の後に行数が変わらない。
    let sessions_before = count(&pool, "auth_sessions").await;
    let records_before = count(&pool, "session_change_records").await;
    let (_, dup) = new_row(&pid(3), 1); // 系譜が既存と同じ
    assert_eq!(
        store.insert_session(dup).await,
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    );
    assert_eq!(count(&pool, "auth_sessions").await, sessions_before);
    assert_eq!(count(&pool, "session_change_records").await, records_before);

    // 原子性: 記録の挿入が失敗すれば、行も本人の結び付きも残らない（試験の DB だけに置く罠）。
    sqlx::query(
        "CREATE FUNCTION fail_record() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'blocked'; END $$",
    )
    .execute(&pool)
    .await
    .expect("function");
    sqlx::query(
        "CREATE TRIGGER fail_record BEFORE INSERT ON session_change_records FOR EACH ROW EXECUTE FUNCTION fail_record()",
    )
    .execute(&pool)
    .await
    .expect("trigger");
    let (principals_before, sessions_before) = (
        count(&pool, "session_principals").await,
        count(&pool, "auth_sessions").await,
    );
    let (_, row3) = new_row(&pid(4), 4);
    assert!(store.insert_session(row3).await.is_err());
    assert_eq!(count(&pool, "auth_sessions").await, sessions_before);
    assert_eq!(count(&pool, "session_principals").await, principals_before);
    sqlx::query("DROP TRIGGER fail_record ON session_change_records")
        .execute(&pool)
        .await
        .expect("drop trigger");

    // 契約ケースを流す。
    let report = run_cases(
        "adapter-pg",
        || PgSessionStore::new(pool.clone()),
        &contract::session::insertion_cases(),
    )
    .await;
    assert_eq!((report.executed(), report.failed()), (6, 0));

    pool.close().await;
    running.stop().expect("stops");
}

/// 再認証の前後で比べる行。順に作成・認証・最終操作・期限・失効の時刻、スコープ、系譜、値のハッシュ。
type SessionRow = (
    i64,
    i64,
    i64,
    i64,
    Option<i64>,
    Option<String>,
    Option<Vec<u8>>,
    Vec<u8>,
);

async fn read_row(pool: &PgPool) -> SessionRow {
    sqlx::query_as(
        "SELECT created_at_ms, auth_time_ms, last_active_at_ms, expires_at_ms, revoked_at_ms, \
        scope, session_lineage_id, session_id_sha256 FROM auth_sessions",
    )
    .fetch_one(pool)
    .await
    .expect("row")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn reauthentication_updates_only_auth_time() {
    const REAUTHENTICATED: i64 = 50_000;
    let (running, pool) = start_database().await;
    install_revocation_schema(&pool).await.expect("schema");
    install_session_schema(&pool).await.expect("schema");
    let store = PgSessionStore::new(pool.clone());

    let (presented, row) = new_row(&pid(1), 1);
    assert_eq!(store.insert_session(row).await, Ok(()));
    let auth = store
        .authenticate_session(&presented, CREATED + 1)
        .await
        .expect("authenticate")
        .expect("created row is found");
    let scope = SessionScopeAssignment::standard(auth.session().clone(), CREATED);
    assert_eq!(
        store
            .assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))
            .await,
        Ok(())
    );
    let before = read_row(&pool).await;
    let records_before = count(&pool, "session_change_records").await;

    let reauth = Recorded::new(
        SessionReauthentication::new(auth.session().clone(), REAUTHENTICATED),
        ChangeKind::Issuance,
    );
    assert_eq!(store.record_session_reauthentication(reauth).await, Ok(()));
    let after = read_row(&pool).await;

    // SESS-13: 変わるのは認証時刻だけ。
    assert_eq!(before.1, CREATED);
    assert_eq!(after.1, REAUTHENTICATED);
    assert_eq!(after.0, before.0, "created_at");
    assert_eq!(after.2, before.2, "last_active_at");
    assert_eq!(after.3, before.3, "expires_at");
    assert_eq!(after.4, before.4, "revoked_at");
    assert_eq!(after.5, before.5, "scope");
    assert!(after.6 == before.6, "lineage");
    assert!(after.7 == before.7, "value hash");
    assert_eq!(count(&pool, "auth_sessions").await, 1);
    assert_eq!(
        count(&pool, "session_change_records").await,
        records_before + 1
    );

    pool.close().await;
    running.stop().expect("stops");
}

// SESS-19: 表は上限（1 時間）を超える無操作の長さの行を受け付けない。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn schema_rejects_an_idle_timeout_over_one_hour() {
    let (running, pool) = start_database().await;
    install_session_schema(&pool).await.expect("schema");
    for (tag, idle_ms, accepted) in [(1u8, 3_600_000_i64, true), (2, 3_600_001, false)] {
        let out = sqlx::query(
            "INSERT INTO auth_sessions \
            (session_id_sha256, created_at_ms, expires_at_ms, last_active_at_ms, idle_timeout_ms) \
            VALUES ($1, 0, 1, 0, $2)",
        )
        .bind(vec![tag; 32])
        .bind(idle_ms)
        .execute(&pool)
        .await;
        match out {
            Ok(_) => assert!(accepted, "{idle_ms} accepted"),
            Err(e) => {
                assert!(!accepted, "{idle_ms} rejected");
                // 検査制約の違反であること（ほかの理由の失敗を合格にしない）。
                let code = e.as_database_error().and_then(|d| d.code());
                assert_eq!(code.as_deref(), Some("23514"));
            }
        }
    }
    running.stop().expect("stops");
}

/// 時刻の差が小さいので、最小の間引きを渡す。
fn touch_interval() -> fandhe_auth_core::db_contract::SessionTouchInterval {
    let config = fandhe_auth_core::auth_config::AuthConfig::new()
        .with_session_touch_interval(std::time::Duration::from_millis(1));
    fandhe_auth_core::db_contract::SessionTouchInterval::from_config(&config).expect("interval")
}
