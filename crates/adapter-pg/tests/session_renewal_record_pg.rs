//! 引き継ぐ再認証の完了の記録が、値の入れ替えと同じトランザクションで残ることの確かめ（TASK-219 5/8。SESS-12・AAUD-36・HOST-11）。
//! Docker が要るので `#[ignore]`。失敗の注入はこの試験ファイルの中の DDL（trigger）だけで行う（DPOL-30〜32）。
//! 参照実装での合格で、組込み先の合格・`SESS-12` や `AAUD-36` の確定に数えない（ACPT-7）。回数は試験の条件で要件の値ではない。

mod common;

use common::{rand_secret, sha256};
use fandhe_auth_adapter_pg::{PgSessionStore, install_session_schema};
use fandhe_auth_core::db_contract::{
    ChangeKind, PresentedSession, PrincipalId, Recorded, SessionLineageId, SessionRecord,
    SessionRenewal, SessionScope, SessionScopeAssignment, SessionStore, SessionValueHash,
    StoreError,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

const CREATED_MS: i64 = 1_700_000_000_000;
const EXPIRES_MS: i64 = CREATED_MS + 3_600_000;
/// 成功の入れ替えと、注入点ごとの試行の回数。
const TRIALS: u32 = 20;
const PRINCIPAL: &[u8] = b"renewal-record-principal";

const FAULT_TABLE: &str = "CREATE TABLE renewal_record_fault_points (point text PRIMARY KEY)";
const FAULT_FUNCTION: &str = "CREATE FUNCTION renewal_record_fault() RETURNS trigger \
    LANGUAGE plpgsql AS $f$ BEGIN \
    IF EXISTS (SELECT 1 FROM renewal_record_fault_points WHERE point = TG_ARGV[0]) THEN \
        RAISE EXCEPTION 'injected' USING ERRCODE = 'P0001'; \
    END IF; RETURN NEW; END $f$";
/// 再認証の記録の INSERT の前と後だけに当てる。
const FAULT_TRIGGERS: [&str; 2] = [
    "CREATE TRIGGER renewal_record_before BEFORE INSERT ON session_change_records FOR EACH ROW WHEN (NEW.kind = 'reauthentication') EXECUTE FUNCTION renewal_record_fault('before')",
    "CREATE TRIGGER renewal_record_after AFTER INSERT ON session_change_records FOR EACH ROW WHEN (NEW.kind = 'reauthentication') EXECUTE FUNCTION renewal_record_fault('after')",
];
const FAULT_POINTS: [&str; 2] = ["before", "after"];

/// 行と、同じトランザクションで書かれた再認証の記録の組の数。
const SAME_TX: &str = "SELECT count(*) FROM auth_sessions s \
    JOIN session_principals p ON p.session_row_id = s.row_id \
    JOIN session_change_records r ON r.session_row_id = s.row_id \
    WHERE p.principal_id = $1 AND r.kind = 'reauthentication' AND r.at_ms = $2 AND s.xmin = r.xmin";
const BARE_RECORD: &str = "INSERT INTO session_change_records (session_row_id, kind, at_ms) \
    SELECT session_row_id, 'reauthentication', $2 FROM session_principals WHERE principal_id = $1";
/// 本人の行の `auth_time` と、記録の総数。
const STATE: &str = "SELECT s.auth_time_ms, (SELECT count(*) FROM session_change_records) \
    FROM auth_sessions s JOIN session_principals p ON p.session_row_id = s.row_id \
    WHERE p.principal_id = $1";
const RECORDS_AT: &str =
    "SELECT count(*) FROM session_change_records WHERE kind = 'reauthentication' AND at_ms = $1";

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
        .max_connections(4)
        .connect_with(opts)
        .await
        .expect("connect");
    install_session_schema(&pool).await.expect("session schema");
    (running, pool)
}

fn presented(value: &str) -> PresentedSession {
    PresentedSession::new(SecretString::new(value.to_owned())).expect("presented")
}

fn value_hash(value: &str) -> SessionValueHash {
    let mut out = [0u8; 32];
    out.copy_from_slice(&sha256(value));
    SessionValueHash::new(out)
}

/// ログイン直後の 1 行を作り、値を返す。
async fn login(store: &PgSessionStore) -> String {
    let value = rand_secret();
    let record = SessionRecord::at_login(
        SessionLineageId::new(b"renewal-record-lineage".to_vec()).expect("lineage"),
        PrincipalId::new(PRINCIPAL.to_vec()).expect("principal"),
        value_hash(&value),
        CREATED_MS,
        EXPIRES_MS,
        fandhe_auth_core::auth_config::AuthConfig::new().session_idle_timeout(),
        CREATED_MS,
    )
    .expect("row");
    store
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .expect("insert");
    // LIFE-29: 入れ替えは通常のスコープの行だけを書く。
    let auth = store
        .authenticate_session(&presented(&value), CREATED_MS)
        .await
        .expect("authenticate")
        .expect("created row is found");
    let scope =
        SessionScopeAssignment::new(auth.session().clone(), SessionScope::Standard, CREATED_MS);
    store
        .assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))
        .await
        .expect("assign scope");
    value
}

fn renewal(new: &str, at_ms: i64) -> Recorded<SessionRenewal> {
    Recorded::new(
        SessionRenewal::new(value_hash(new), at_ms),
        ChangeKind::Reauthentication,
    )
}

async fn accepted(store: &PgSessionStore, value: &str, now_ms: i64) -> bool {
    store
        .authenticate_session(&presented(value), now_ms)
        .await
        .expect("authenticate")
        .is_some()
}

async fn same_tx(pool: &PgPool, at_ms: i64) -> i64 {
    sqlx::query_scalar(SAME_TX)
        .bind(PRINCIPAL)
        .bind(at_ms)
        .fetch_one(pool)
        .await
        .expect("same tx")
}

async fn records_at(pool: &PgPool, at_ms: i64) -> i64 {
    sqlx::query_scalar(RECORDS_AT)
        .bind(at_ms)
        .fetch_one(pool)
        .await
        .expect("records")
}

async fn state(pool: &PgPool) -> (i64, i64) {
    sqlx::query_as(STATE)
        .bind(PRINCIPAL)
        .fetch_one(pool)
        .await
        .expect("state")
}

async fn set_fault(pool: &PgPool, point: &str, on: bool) {
    let sql = if on {
        "INSERT INTO renewal_record_fault_points (point) VALUES ($1)"
    } else {
        "DELETE FROM renewal_record_fault_points WHERE point = $1"
    };
    sqlx::query(sql)
        .bind(point)
        .execute(pool)
        .await
        .expect("set fault");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn renewal_and_record_share_one_transaction() {
    let (running, pool) = start().await;
    let store = PgSessionStore::new(pool.clone());
    let mut current = login(&store).await;
    for i in 1..=TRIALS {
        let at_ms = CREATED_MS + i64::from(i) * 1_000;
        let next = rand_secret();
        store
            .renew_session_value(&presented(&current), renewal(&next, at_ms))
            .await
            .expect("renew");
        // 次の入れ替えで行の `xmin` が変わるので、直後に数える。
        assert_eq!(same_tx(&pool, at_ms).await, 1, "trial {i}");
        current = next;
    }

    // 陰性対照: 別のトランザクションで足した記録は一致に数えられない。
    let bare_at = CREATED_MS + 500;
    sqlx::query(BARE_RECORD)
        .bind(PRINCIPAL)
        .bind(bare_at)
        .execute(&pool)
        .await
        .expect("bare insert");
    assert_eq!(records_at(&pool, bare_at).await, 1);
    assert_eq!(same_tx(&pool, bare_at).await, 0);

    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn record_write_failure_cancels_renewal() {
    let (running, pool) = start().await;
    for ddl in [FAULT_TABLE, FAULT_FUNCTION]
        .into_iter()
        .chain(FAULT_TRIGGERS)
    {
        sqlx::query(ddl).execute(&pool).await.expect("fault ddl");
    }
    let store = PgSessionStore::new(pool.clone());
    let mut current = login(&store).await;
    let mut n = 0i64;
    for point in FAULT_POINTS {
        for trial in 0..TRIALS {
            n += 1;
            let at_ms = CREATED_MS + n * 1_000;
            let next = rand_secret();
            let before = state(&pool).await;

            set_fault(&pool, point, true).await;
            let out = store
                .renew_session_value(&presented(&current), renewal(&next, at_ms))
                .await;
            set_fault(&pool, point, false).await;
            assert_eq!(out, Err(StoreError::Unknown), "{point} trial {trial}");
            assert!(accepted(&store, &current, at_ms).await, "{point} {trial}");
            assert!(!accepted(&store, &next, at_ms).await, "{point} {trial}");
            assert_eq!(state(&pool).await, before, "{point} trial {trial}");

            // 注入を外した同じ入力の再試行は成功し、記録は 1 件。
            store
                .renew_session_value(&presented(&current), renewal(&next, at_ms))
                .await
                .expect("retry");
            assert_eq!(records_at(&pool, at_ms).await, 1, "{point} {trial}");
            current = next;
        }
    }

    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn renewal_with_wrong_record_kinds_changes_nothing() {
    let (running, pool) = start().await;
    let store = PgSessionStore::new(pool.clone());
    let current = login(&store).await;
    let at_ms = CREATED_MS + 1_000;
    let next = rand_secret();
    let change = || SessionRenewal::new(value_hash(&next), at_ms);
    let before = state(&pool).await;
    for bad in [
        Recorded::new(change(), ChangeKind::Issuance),
        Recorded::new(change(), ChangeKind::Reauthentication).with_kind(ChangeKind::Revocation),
    ] {
        let out = store.renew_session_value(&presented(&current), bad).await;
        assert_eq!(out, Err(StoreError::Unknown));
        assert!(accepted(&store, &current, at_ms).await);
        assert_eq!(state(&pool).await, before);
    }

    pool.close().await;
    running.stop().expect("stops");
}
