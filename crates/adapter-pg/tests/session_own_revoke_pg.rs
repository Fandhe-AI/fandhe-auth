//! 個別失効の PostgreSQL 参照実装だけの確認（TASK-231 5/8。SESS-29・AUDB-2・AUDB-62）。Docker が要るので `#[ignore]`。
//! 件数（系列・通知・記録）、識別子の重複と保存の形、並行する操作中のセッションの失効・値の入れ替えを見る。
//! 戻り値の条件は db-tests の `own_session_revocation_cases`。合格は組込み先の合格にも確定にも数えない（ACPT-7）。
//! 失敗の表示に提示値・識別子・ハッシュを出さない（SECR-23）。

mod common;
use common::acting_change::drive_write_first;
use common::{rand_secret, sha256};

use fandhe_auth_adapter_pg::{
    PgRevocationStore, PgSessionStore, install_revocation_schema, install_session_schema,
};
use fandhe_auth_core::db_contract::{
    ChangeKind, NewRefresh, OwnSessionRevocation, OwnSessionRevoked, PresentedSession, PrincipalId,
    Recorded, RefreshJti, Rejection, RevocationStore, SessionHandle, SessionId, SessionLineageId,
    SessionRecord, SessionRenewal, SessionRevocation, SessionScope, SessionScopeAssignment,
    SessionStore, SessionValueHash, StoreError,
};
use fandhe_auth_db_tests::contract::acting_change::InterleavedOperation;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig, RunningHarness};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::process::Command;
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
    let (running, pool, _) = start_named_database().await;
    (running, pool)
}

/// [`start_database`] に、ログを読むコンテナの名前を足したもの。
async fn start_named_database() -> (RunningHarness, PgPool, String) {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let container = format!("{}-postgres-1", db.project());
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
    (running, pool, container)
}

fn principal() -> PrincipalId {
    PrincipalId::new(vec![1]).expect("principal")
}

struct Login {
    id: SessionId,
    handle: SecretString,
    value: PresentedSession,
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
    Login {
        id,
        handle,
        value: presented,
    }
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
async fn the_handle_is_stored_as_is_and_unique() {
    let (running, pool) = start_database().await;
    let sessions = PgSessionStore::new(pool.clone());
    let first = login(&pool, 1).await;
    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_sessions WHERE session_handle = $1")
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
        .bind(current.handle.expose())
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
        "UPDATE auth_sessions SET revoked_at_ms = 1500 WHERE session_handle = $1",
    )
    .await;
    // 値の入れ替え（行の鍵が変わる）。
    revoke_while_current_changes(
        &pool,
        3,
        concat!(
            "UPDATE auth_sessions SET session_id_sha256 = sha256(session_id_sha256) ",
            "WHERE session_handle = $1",
        ),
    )
    .await;

    pool.close().await;
    running.stop().expect("stops");
}

/// 個別失効だけが書く記録の表を押さえる文。
const GATE_LOCK: &str = "LOCK TABLE revocation_change_records IN EXCLUSIVE MODE";

/// 失効が操作中の行を確かめた後の実際の失効・値の入れ替えは、失効の確定を待ってから成立する（確認のロックを手放さない）。
async fn revocation_first(pool: &PgPool, lineage: u8, renew: bool) {
    let current = login(pool, lineage).await;
    let target = login(pool, lineage + 1).await;
    let sessions = PgSessionStore::new(pool.clone());
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&sha256(&rand_secret()));
    let operation: InterleavedOperation<'_> = if renew {
        let renewal = SessionRenewal::new(SessionValueHash::new(hash), AT);
        Box::pin(sessions.renew_session_value(
            &current.value,
            Recorded::new(renewal, ChangeKind::Reauthentication),
        ))
    } else {
        let revocation = SessionRevocation::new(current.id.clone(), AT);
        Box::pin(sessions.revoke_session(Recorded::new(revocation, ChangeKind::Revocation)))
    };
    let store = PgRevocationStore::new(pool.clone());
    let write = revoke(&store, target.handle.expose(), &current.id);
    let (revoked, operated) = drive_write_first(pool, GATE_LOCK, write, operation).await;
    assert_eq!(revoked, Ok(OwnSessionRevoked::Other), "renew={renew}");
    assert_eq!(operated, Ok(()), "renew={renew}");
    assert!(!live(pool, &target).await, "renew={renew}: target");
    let accepted = sessions
        .authenticate_session(&current.value, AT)
        .await
        .expect("authenticate");
    assert!(accepted.is_none(), "renew={renew}: still accepted");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_real_operation_after_the_revocation_waits_for_it() {
    let (running, pool) = start_database().await;
    revocation_first(&pool, 11, false).await;
    revocation_first(&pool, 13, true).await;
    pool.close().await;
    running.stop().expect("stops");
}

const SHAPE_CHECK: &str = "auth_sessions_session_handle_shape_check";

/// 指した行の識別子を書き換える。成否は返り値で見る。
async fn overwrite_handle(pool: &PgPool, old: &str, new: &str) -> Result<u64, sqlx::Error> {
    sqlx::query("UPDATE auth_sessions SET session_handle = $2 WHERE session_handle = $1")
        .bind(old)
        .bind(new)
        .execute(pool)
        .await
        .map(|r| r.rows_affected())
}

// SESS-29: 表の制約は生成の形だけを通す。制約を通らない書き込みで形に合わない値が入ったときは、
// 一覧は `None` や別の値に倒さず `Unknown` で失敗し、誤りに値を出さない（SECR-23）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_stored_handle_of_another_shape_fails_the_list() {
    let (running, pool) = start_database().await;
    let sessions = PgSessionStore::new(pool.clone());
    let target = login(&pool, 1).await;
    login(&pool, 2).await;
    let base = "A".repeat(21);
    let malformed = [
        String::new(),
        base.clone(),
        format!("{base}AA"),
        format!("{base}B"),
        format!("{base}="),
        format!("+{}A", "A".repeat(20)),
        format!("{base}A\n"),
        "あ".repeat(22),
    ];

    // 制約があるうちは、どの形も書けない。正準な末尾の 4 文字は書ける。
    for (i, bad) in malformed.iter().enumerate() {
        let refused = overwrite_handle(&pool, target.handle.expose(), bad).await;
        let constraint = match &refused {
            Err(sqlx::Error::Database(e)) => e.constraint(),
            _ => None,
        };
        assert!(constraint == Some(SHAPE_CHECK), "accepted shape #{i}");
    }
    let mut current = target.handle.expose().to_owned();
    for last in ["A", "Q", "g", "w"] {
        let next = format!("{}{last}", "-_".repeat(10) + "z");
        let n = overwrite_handle(&pool, &current, &next).await;
        assert!(matches!(n, Ok(1)), "canonical tail is refused");
        current = next;
    }

    sqlx::query(
        "ALTER TABLE auth_sessions DROP CONSTRAINT auth_sessions_session_handle_shape_check",
    )
    .execute(&pool)
    .await
    .expect("drop check");
    for (i, bad) in malformed.iter().enumerate() {
        let n = overwrite_handle(&pool, &current, bad).await;
        assert!(matches!(n, Ok(1)), "seed #{i}");
        let got = sessions
            .list_principal_sessions(&principal(), None, AT)
            .await;
        // 不合格の表示に行の中身を出さない。
        assert!(
            matches!(got, Err(StoreError::Unknown)),
            "shape #{i} is listed"
        );
        if let (Err(e), false) = (&got, bad.is_empty()) {
            let shown = format!("{e:?} {e}");
            assert!(
                !shown.contains(bad.as_str()),
                "shape #{i} leaks into the error"
            );
        }
        current.clone_from(bad);
    }

    // 対照: 形に合う値へ戻すと、2 件とも識別子つきで返る。
    let fixed = handle_text();
    let n = overwrite_handle(&pool, &current, &fixed).await;
    assert!(matches!(n, Ok(1)), "restore");
    let rows = sessions
        .list_principal_sessions(&principal(), None, AT)
        .await
        .expect("list");
    assert_eq!(rows.iter().filter(|r| r.handle().is_some()).count(), 2);

    pool.close().await;
    running.stop().expect("stops");
}

/// コンテナのログの全体。中身は表示しない（SECR-23）。
fn container_log(container: &str) -> String {
    let out = Command::new("docker")
        .args(["logs", container])
        .output()
        .expect("docker logs");
    assert!(out.status.success(), "docker logs failed");
    let mut log = String::from_utf8_lossy(&out.stdout).into_owned();
    log.push_str(&String::from_utf8_lossy(&out.stderr));
    log
}

// SESS-29: 同梱の開発用の構成（`dev/postgres` の compose）を変えずに、制約の違反と文のログを起こしても
// DB のログに識別子が出ないことを確かめる。一意制約と CHECK の違反の `DETAIL` には、既定の設定なら行の値が載る。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn constraint_violations_do_not_log_the_handle() {
    let (running, pool, container) = start_named_database().await;
    for (name, want) in [
        ("log_error_verbosity", "terse"),
        ("log_parameter_max_length", "0"),
        ("log_parameter_max_length_on_error", "0"),
    ] {
        let got: String = sqlx::query_scalar("SELECT current_setting($1)")
            .bind(name)
            .fetch_one(&pool)
            .await
            .expect("setting");
        assert_eq!(got, want, "{name}");
    }

    // 文のログを有効にした接続で、保存・一覧・個別失効を通す。ログの詳細さと束縛値の長さは構成のまま。
    let options = (*pool.connect_options())
        .clone()
        .options([("log_statement", "all")]);
    let logged = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .expect("connect");
    let current = login(&logged, 3).await;
    let target = login(&logged, 4).await;
    let listed = PgSessionStore::new(logged.clone())
        .list_principal_sessions(&principal(), None, AT)
        .await
        .expect("list");
    assert_eq!(listed.len(), 2);
    let revocations = PgRevocationStore::new(logged.clone());
    let revoked = revoke(&revocations, target.handle.expose(), &current.id).await;
    assert_eq!(revoked, Ok(OwnSessionRevoked::Other));
    logged.close().await;

    let first = login(&pool, 1).await;
    let duplicate = record(2, &rand_secret(), first.handle.expose());
    let got = PgSessionStore::new(pool.clone())
        .insert_session(Recorded::new(duplicate, ChangeKind::Issuance))
        .await;
    assert_eq!(got, Err(StoreError::Rejected(Rejection::AlreadyRegistered)));
    let bad = format!("{}B", &handle_text()[..21]);
    let refused = overwrite_handle(&pool, first.handle.expose(), &bad).await;
    assert!(refused.is_err(), "malformed value is accepted");
    // 目印の誤りがログに出るまで待つ（ログは非同期）。
    let marker = "handle-log-marker";
    let failed = sqlx::query("SELECT CAST($1::text AS integer)")
        .bind(marker)
        .execute(&pool)
        .await;
    assert!(failed.is_err(), "marker statement");

    let mut log = container_log(&container);
    for _ in 0..150 {
        if log.contains(marker) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        log = container_log(&container);
    }
    assert!(log.contains(marker), "marker is not logged");
    // 違反そのものは記録されている（空の合格を防ぐ）。
    assert!(log.contains("auth_sessions_session_handle_key"));
    assert!(log.contains(SHAPE_CHECK));
    assert!(
        log.lines()
            .any(|l| l.contains("LOG:  execute ") && l.contains("session_handle")),
        "statement logging did not run"
    );
    for login in [&current, &target] {
        assert!(
            !log.contains(login.handle.expose()),
            "a logged statement carries a handle"
        );
    }
    assert!(
        !log.contains(first.handle.expose()),
        "a stored handle is in the database log"
    );
    assert!(
        !log.contains(&bad),
        "a refused handle is in the database log"
    );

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
