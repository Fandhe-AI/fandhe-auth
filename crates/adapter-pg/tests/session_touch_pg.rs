//! 延長の 1 文の、ロック待ちと書き込み回数の試験（TASK-224 3/8・6/8。`SESS-19`・`SESS-20`・`AUDB-21`）。Docker が要るので `#[ignore]`。
//! 参照実装だけの確認で、組込み先の合格にも `AUDB-21` の確定にも数えない（`ACPT-7`）。

mod common;
use common::{rand_secret, sha256};

use std::time::Duration;

use fandhe_auth_adapter_pg::{PgSessionStore, install_session_schema};
use fandhe_auth_core::auth_config::AuthConfig;
use fandhe_auth_core::db_contract::{
    ChangeKind, PresentedSession, PrincipalId, Recorded, Rejection, SessionId, SessionLineageId,
    SessionRecord, SessionStore, SessionTouchInterval, SessionTouchOutcome, SessionValueHash,
    StoreError,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

const CREATED: i64 = 1_000_000;
const EXPIRES: i64 = CREATED + 3_600_000;
/// 間隔（1 分）の外の時刻。内側だと行をロックせずに返り、待ちが起きない。
const DUE: i64 = CREATED + 120_000;
/// ロック待ちに入るのを確かめる回数の上限（10 ms 間隔）。
const WAIT_POLLS: usize = 1_000;

// セッション値の平文は DB へ送らず、`$1` には SHA-256 だけを束ねる（SECR-23）。
const HOLD_REVOKE: &str = "UPDATE auth_sessions SET revoked_at_ms = $2 \
    WHERE session_id_sha256 = $1";
const HOLD_TOUCH: &str = "UPDATE auth_sessions SET last_active_at_ms = $2 \
    WHERE session_id_sha256 = $1";
const HOLD_REAUTH: &str = "UPDATE auth_sessions SET auth_time_ms = $2 \
    WHERE session_id_sha256 = $1";
const WAITERS: &str = "SELECT count(*) FROM pg_stat_activity \
    WHERE wait_event_type = 'Lock' AND query LIKE 'WITH thin AS MATERIALIZED%'";
const ROW_STATE: &str = "SELECT last_active_at_ms, ctid::text, xmax::text FROM auth_sessions \
    WHERE session_id_sha256 = $1";
// 文は固定の文字列だけ。順序は巻き戻らないので、書き込みの回数を数えられる。
const COUNT_SETUP: [&str; 3] = [
    "CREATE SEQUENCE session_writes",
    "CREATE FUNCTION count_write() RETURNS trigger LANGUAGE plpgsql AS \
    $$ BEGIN PERFORM nextval('session_writes'); RETURN NEW; END $$",
    "CREATE TRIGGER count_write AFTER UPDATE ON auth_sessions \
    FOR EACH ROW EXECUTE FUNCTION count_write()",
];
const WRITES: &str = "SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM session_writes";

fn interval() -> SessionTouchInterval {
    SessionTouchInterval::from_config(&AuthConfig::new()).expect("default interval")
}

async fn seeded(store: &PgSessionStore) -> (String, SessionId) {
    let value = rand_secret();
    let id = SessionId::new(value.clone()).expect("id");
    store
        .seed_session(&id, CREATED, CREATED, EXPIRES)
        .await
        .expect("seed");
    (value, id)
}

async fn row_state(pool: &PgPool, value: &str) -> (i64, String, String) {
    sqlx::query_as(ROW_STATE)
        .bind(sha256(value))
        .fetch_one(pool)
        .await
        .expect("row")
}

async fn writes(pool: &PgPool) -> i64 {
    sqlx::query_scalar(WRITES)
        .fetch_one(pool)
        .await
        .expect("writes")
}

/// `hold` を commit せずに持ち、延長がロックを待った後で確定する（`commit` が偽なら取り消す）。
async fn touch_behind(
    pool: &PgPool,
    value: &str,
    id: &SessionId,
    hold: &'static str,
    held_at_ms: i64,
    commit: bool,
) -> Result<SessionTouchOutcome, StoreError> {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query(hold)
        .bind(sha256(value))
        .bind(held_at_ms)
        .execute(&mut *tx)
        .await
        .expect("hold");
    let (store, id) = (PgSessionStore::new(pool.clone()), id.clone());
    let touch = tokio::spawn(async move { store.touch_session(&id, DUE, interval()).await });
    let mut waiting = false;
    for _ in 0..WAIT_POLLS {
        let n: i64 = sqlx::query_scalar(WAITERS)
            .fetch_one(pool)
            .await
            .expect("waiters");
        if n == 1 {
            waiting = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(waiting, "touch did not wait for the row lock");
    if commit {
        tx.commit().await.expect("commit");
    } else {
        tx.rollback().await.expect("rollback");
    }
    touch.await.expect("join")
}

/// 1 件を「確認してから延長」の順で通すのを 1,000 件、T_touch の窓（半開）で流す。
/// 書き込みは保存先のトリガで数え、窓ごとにちょうど 1 回であることを確かめる（`SESS-20`）。
async fn thousand_requests_write_once_per_interval(pool: &PgPool, store: &PgSessionStore) {
    let value = rand_secret();
    let digest: [u8; 32] = sha256(&value).try_into().expect("32 bytes");
    let row = SessionRecord::at_login(
        SessionLineageId::new(vec![6, 0x11]).expect("lineage"),
        PrincipalId::new(vec![6; 4]).expect("principal"),
        SessionValueHash::new(digest),
        CREATED,
        EXPIRES,
        AuthConfig::new().session_idle_timeout(),
        CREATED,
    )
    .expect("row");
    store
        .insert_session(Recorded::new(row, ChangeKind::Issuance))
        .await
        .expect("insert");
    let presented =
        PresentedSession::new(SecretString::new(value.clone())).expect("presented value");
    // 参照実装が作る行の鍵は、値の SHA-256 の 16 進の SHA-256（`row_state` の引数はその 16 進）。
    let key: String = digest.iter().map(|b| format!("{b:02x}")).collect();

    // 2 つ目の窓は、途中で前の記録から T_touch が過ぎる。
    for (start, record) in [(DUE, DUE), (DUE + 30_000, DUE + 60_000)] {
        let times: Vec<i64> = (0..1_000).map(|k| start + k * 59_999 / 999).collect();
        let record = times
            .iter()
            .copied()
            .find(|&t| t >= record)
            .expect("in window");
        let base = writes(pool).await;
        let mut recorded = 0;
        let mut after_first = None;
        for &now in &times {
            let session = store
                .authenticate_session(&presented, now)
                .await
                .expect("authenticate")
                .expect("live session");
            match store
                .touch_session(session.session(), now, interval())
                .await
            {
                Ok(SessionTouchOutcome::Recorded) => recorded += 1,
                got => assert_eq!(got, Ok(SessionTouchOutcome::Thinned)),
            }
            if start == DUE && after_first.is_none() {
                after_first = Some(row_state(pool, &key).await);
            }
        }
        assert_eq!((recorded, writes(pool).await - base), (1, 1), "{start}");
        let after_last = row_state(pool, &key).await;
        assert_eq!(after_last.0, record, "{start}");
        // 1 件目で書く窓では、残りの要求は行を書き換えもロックもしない。
        if let Some(first) = after_first {
            assert_eq!(after_last, first);
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn touch_waits_for_concurrent_writes_and_writes_once() {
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
        .max_connections(10)
        .connect_with(opts)
        .await
        .expect("connect");
    install_session_schema(&pool).await.expect("schema");
    let store = PgSessionStore::new(pool.clone());

    // 失効の commit を待った後は拒否で、記録は変わらない。
    let (value, id) = seeded(&store).await;
    let got = touch_behind(&pool, &value, &id, HOLD_REVOKE, DUE, true).await;
    assert_eq!(got, Err(StoreError::Rejected(Rejection::Expired)));
    assert_eq!(row_state(&pool, &value).await.0, CREATED);

    // 最後の操作の時刻を変えない更新の commit を待った後は書く。
    let (value, id) = seeded(&store).await;
    let got = touch_behind(&pool, &value, &id, HOLD_REAUTH, DUE - 1, true).await;
    assert_eq!(got, Ok(SessionTouchOutcome::Recorded));
    assert_eq!(row_state(&pool, &value).await.0, DUE);

    // 別の延長の commit を待った後は間引き、rollback の後は書く。
    for (commit, want, record) in [
        (true, SessionTouchOutcome::Thinned, DUE - 1),
        (false, SessionTouchOutcome::Recorded, DUE),
    ] {
        let (value, id) = seeded(&store).await;
        let got = touch_behind(&pool, &value, &id, HOLD_TOUCH, DUE - 1, commit).await;
        assert_eq!(got, Ok(want), "commit={commit}");
        assert_eq!(row_state(&pool, &value).await.0, record, "commit={commit}");
    }

    // 保存先の書き込みを独立に数える。
    for sql in COUNT_SETUP {
        sqlx::query(sql).execute(&pool).await.expect("counter");
    }
    let (value, id) = seeded(&store).await;
    let calls: Vec<_> = (0..8_i64)
        .map(|i| {
            let (store, id) = (PgSessionStore::new(pool.clone()), id.clone());
            tokio::spawn(async move { store.touch_session(&id, DUE + i, interval()).await })
        })
        .collect();
    let mut recorded = 0;
    for call in calls {
        match call.await.expect("join").expect("touch") {
            SessionTouchOutcome::Recorded => recorded += 1,
            other => assert_eq!(other, SessionTouchOutcome::Thinned),
        }
    }
    assert_eq!((recorded, writes(&pool).await), (1, 1));

    // 間引いた要求は行を書き換えもロックもしない。
    let before = row_state(&pool, &value).await;
    let got = store.touch_session(&id, DUE + 100, interval()).await;
    assert_eq!(got, Ok(SessionTouchOutcome::Thinned));
    assert_eq!(row_state(&pool, &value).await, before);
    assert_eq!(writes(&pool).await, 1);

    thousand_requests_write_once_per_interval(&pool, &store).await;

    pool.close().await;
    running.stop().expect("stops");
}
