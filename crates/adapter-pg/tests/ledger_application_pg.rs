//! 台帳の適用済みの番号の記録と再適用の PostgreSQL 参照実装（TASK-616 5/8。AUDB-68・ORST-5）。Docker が要るので `#[ignore]`。
//! 台帳用と業務用は同じインスタンスの別のデータベースで、保存先の分離の証明にならない。
//! 合格は組込み先の合格に数えず、AUDB-68 の確定にならない（ACPT-7）。出力は件数・番号・SQLSTATE と固定の名前だけで、ID・DB の誤りの文を出さない（SECR-23）。

mod ledger_rows;
mod raw_ledger;

use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use fandhe_auth_adapter_pg::{
    PgLedgerApplicationStore, PgTombstoneLedger, install_ledger_application_schema,
    install_revocation_schema, install_signing_key_schema, install_tombstone_ledger_schema,
};
use fandhe_auth_core::db_contract::{
    CredentialId, LedgerActor, LedgerApplicationStore, LedgerApplyError, LedgerChange,
    LedgerGapSettlement, LedgerGaps, LedgerHead, LedgerId, LedgerIdRegistration, LedgerOperatorId,
    LedgerReapplyBatch, LedgerReapplyReport, LedgerRecord, LedgerSeq, LedgerSeqMatch, LedgerTip,
    LedgerWriterId, NewLedgerEntry, PrincipalId, SigningKeyId, StoreError, TombstoneLedger,
};
use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig, RunningHarness};
use ledger_rows::{ROWS_LEDGER, Rows, batch_of, batch_of_with, retag};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

/// 業務の DB の状態の全体。比較にだけ使い、出力しない。
const SNAPSHOT: &str = "SELECT coalesce(string_agg(x, ';' ORDER BY x), '') FROM (\
    SELECT 'c:' || encode(credential_id, 'hex') || ':' || revoked_at_ms AS x \
        FROM credential_revocations \
    UNION ALL SELECT 'p:' || encode(principal_id, 'hex') || ':' || coalesce(state, '-') || ':' \
        || coalesce(state_seq::text, '-') || ':' || coalesce(api_keys_revoked_seq::text, '-') \
        || ':' || coalesce(contact_reconfirm_seq::text, '-') FROM principal_ledger_states \
    UNION ALL SELECT 'k:' || kid || ':' || state || ':' || coalesce(retired_at::text, '-') \
        FROM signing_keys \
    UNION ALL SELECT 'n:' || encode(connection_id, 'hex') || ':' || disabled::text || ':' || seq \
        FROM connection_ledger_states \
    UNION ALL SELECT 'r:' || encode(kid, 'hex') || ':' || retired_at || ':' || seq \
        FROM signing_key_ledger_states \
    UNION ALL SELECT 'a:' || seq || ':' || disposition FROM ledger_applied_records) s";
const PRINCIPAL_STATE: &str = "SELECT coalesce(state, '-') FROM principal_ledger_states \
    WHERE principal_id = '\\x01'::bytea";
const KEYS_SEQ: &str = "SELECT api_keys_revoked_seq FROM principal_ledger_states \
    WHERE principal_id = '\\x01'::bytea";
const APPLIED_COUNT: &str = "SELECT count(*) FROM ledger_applied_records";
const LOCK_NUMBER_ROW: &str =
    "SELECT applied_seq FROM ledger_application_state WHERE state_id = 1 FOR UPDATE";
const LOCK_WAITERS: &str =
    "SELECT count(*) FROM pg_stat_activity WHERE datname = $1 AND wait_event_type = 'Lock'";

struct Env {
    _running: RunningHarness,
    admin: PgPool,
    opts: PgConnectOptions,
}

async fn env() -> Env {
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
    let admin = pool(&opts).await;
    Env {
        _running: running,
        admin,
        opts,
    }
}

/// 失敗は SQLSTATE だけを出す（DB の誤りの文は値を含みうる）。
fn sql_ok<T>(what: &str, result: Result<T, sqlx::Error>) -> T {
    match result {
        Ok(value) => value,
        Err(e) => {
            let code = e.as_database_error().and_then(|db| db.code());
            panic!("{what}: sqlstate={code:?}")
        }
    }
}

async fn pool(opts: &PgConnectOptions) -> PgPool {
    sql_ok(
        "connect",
        PgPoolOptions::new()
            .max_connections(4)
            .connect_with(opts.clone())
            .await,
    )
}

async fn exec(pool: &PgPool, sql: &'static str) {
    sql_ok("statement", sqlx::query(sql).execute(pool).await);
}

/// 別のデータベースを作る。
async fn database(env: &Env, create: &'static str, name: &str) -> (PgConnectOptions, PgPool) {
    exec(&env.admin, create).await;
    let opts = env.opts.clone().database(name);
    let pool = pool(&opts).await;
    (opts, pool)
}

/// 再適用に要る表と、有効な署名鍵 1 件を持つ業務の DB。
async fn prepare(pool: &PgPool) {
    sql_ok("revocation", install_revocation_schema(pool).await);
    sql_ok("signing_key", install_signing_key_schema(pool).await);
    sql_ok(
        "ledger_application",
        install_ledger_application_schema(pool).await,
    );
    exec(
        pool,
        "INSERT INTO signing_keys (kid, alg, state) VALUES ('k1', 'ES256', 'active')",
    )
    .await;
}

/// [`prepare`] に加えて、[`Rows`] の台帳の ID を登録する（運用担当の役）。
async fn prepare_rows(pool: &PgPool) {
    prepare(pool).await;
    register(&PgLedgerApplicationStore::new(pool.clone()), ROWS_LEDGER).await;
}

async fn register(store: &PgLedgerApplicationStore, id: LedgerId) {
    let got = store.register_ledger_id(id).await.expect("register");
    assert_eq!(got, LedgerIdRegistration::Registered);
}

async fn register_from(ledger: &PgTombstoneLedger, store: &PgLedgerApplicationStore) {
    register(store, ledger.ledger_head().await.expect("head").ledger()).await;
}

fn tip(last: LedgerSeq) -> LedgerTip {
    LedgerHead::new(ROWS_LEDGER, Some(last)).tip().expect("tip")
}

async fn text(pool: &PgPool, sql: &'static str) -> String {
    sql_ok("text", sqlx::query_scalar(sql).fetch_one(pool).await)
}

async fn number(pool: &PgPool, sql: &'static str) -> i64 {
    sql_ok("number", sqlx::query_scalar(sql).fetch_one(pool).await)
}

fn principal() -> PrincipalId {
    PrincipalId::new(vec![1]).expect("principal")
}

fn connection(id: &str) -> ConnectionId {
    ConnectionId::new(id).expect("connection")
}

/// 作れる 10 種類。
fn ten_changes() -> Vec<LedgerChange> {
    type C = LedgerChange;
    let p = |n| PrincipalId::new(vec![n]).expect("principal");
    let credential = |n| CredentialId::new(vec![n]).expect("credential");
    vec![
        C::credential_removal(credential(1)),
        C::recovery_credential_removal(credential(2)),
        C::principal_suspension(p(1)),
        C::principal_reactivation(p(1)),
        C::principal_deletion(p(2)),
        C::principal_api_keys_revocation(p(3)),
        C::contact_change(p(4)),
        C::signing_key_retirement(SigningKeyId::new("k1".to_owned()).expect("key")),
        C::connection_disable(connection("c1")),
        C::connection_reenable(connection("c2")),
    ]
}

fn record(seq: i64, change: LedgerChange) -> LedgerRecord {
    LedgerRecord::new(
        ROWS_LEDGER,
        LedgerSeq::new(seq).expect("seq"),
        change,
        Some(LedgerActor::Principal(principal())),
        seq * 10,
        Some(LedgerWriterId::new([7; 16])),
    )
}

fn batch(after: i64, records: Vec<LedgerRecord>) -> LedgerReapplyBatch {
    batch_of(LedgerSeq::new(after), records)
}

fn seq_of(report: &LedgerReapplyReport) -> i64 {
    report.applied_seq().map_or(0, LedgerSeq::get)
}

async fn applied(store: &PgLedgerApplicationStore) -> i64 {
    let seq = store.applied_ledger_seq().await.expect("applied");
    seq.map_or(0, LedgerSeq::get)
}

/// `Retryable` は最初からやり直す。
async fn reapply(
    store: &PgLedgerApplicationStore,
    batch: &LedgerReapplyBatch,
) -> LedgerReapplyReport {
    for _ in 0..20 {
        match store.reapply_ledger_records(batch).await {
            Ok(report) => return report,
            Err(LedgerApplyError::Store(StoreError::Retryable)) => {}
            Err(_) => panic!("reapply failed"),
        }
    }
    panic!("retries exhausted")
}

/// 番号が止まらないことを確かめる再適用。
async fn apply_all(store: &PgLedgerApplicationStore, batch: &LedgerReapplyBatch) {
    let report = reapply(store, batch).await;
    assert_eq!(report.halted_at_skipped(), None);
}

/// `from` より後を `limit` 件ずつ読んで、空になるまで再適用する。
async fn replay(ledger: &PgTombstoneLedger, store: &PgLedgerApplicationStore, limit: u32) {
    let limit = NonZeroU32::new(limit).expect("limit");
    loop {
        let after = store.applied_ledger_seq().await.expect("applied");
        let batch = LedgerReapplyBatch::from_ledger(ledger, after, limit)
            .await
            .expect("read");
        if batch.records().is_empty() {
            return;
        }
        let report = reapply(store, &batch).await;
        assert!(report.applied_seq() > after, "no progress");
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn replaying_the_ledger_rebuilds_the_same_state() {
    let env = env().await;
    let (_, ledger_db) = database(&env, "CREATE DATABASE ledger_side", "ledger_side").await;
    let (_, partial_db) = database(&env, "CREATE DATABASE partial_side", "partial_side").await;
    sql_ok("ledger", install_tombstone_ledger_schema(&ledger_db).await);
    prepare(&env.admin).await;
    prepare(&partial_db).await;
    let ledger = PgTombstoneLedger::new(ledger_db);
    for (change, n) in ten_changes().into_iter().zip(1i64..) {
        let actor = LedgerActor::Principal(principal());
        let writer = LedgerWriterId::new([7; 16]);
        let entry = NewLedgerEntry::new(change, actor, n, writer).expect("entry");
        ledger.append_ledger_entry(&entry).await.expect("append");
    }

    let full = PgLedgerApplicationStore::new(env.admin.clone());
    register_from(&ledger, &full).await;
    let partial = PgLedgerApplicationStore::new(partial_db.clone());
    register_from(&ledger, &partial).await;
    let four = NonZeroU32::new(4).expect("limit");
    let first = LedgerReapplyBatch::from_ledger(&ledger, None, four)
        .await
        .expect("read");
    let report = reapply(&partial, &first).await;
    assert_eq!(seq_of(&report), 4);
    replay(&ledger, &full, 3).await;
    replay(&ledger, &partial, 100).await;

    assert_eq!((applied(&full).await, applied(&partial).await), (10, 10));
    assert_eq!(number(&env.admin, APPLIED_COUNT).await, 10);
    let snapshot = text(&env.admin, SNAPSHOT).await;
    assert!(
        snapshot == text(&partial_db, SNAPSHOT).await,
        "state differs"
    );
    assert_eq!(
        number(&env.admin, "SELECT count(*) FROM credential_revocations").await,
        2
    );
    assert_eq!(
        number(&env.admin, "SELECT count(*) FROM principal_ledger_states").await,
        4
    );
    assert_eq!(
        text(
            &env.admin,
            "SELECT state FROM signing_keys WHERE kid = 'k1'"
        )
        .await,
        "retired"
    );

    // 2 回目は何も変えず、番号も減らない。
    let limit = NonZeroU32::new(100).expect("limit");
    let all = LedgerReapplyBatch::from_ledger(&ledger, None, limit)
        .await
        .expect("read");
    let again = reapply(&full, &all).await;
    assert_eq!(seq_of(&again), 10);
    assert!(
        again.connections_to_disable() == [connection("c1")],
        "disable list"
    );
    assert!(
        again.connections_to_reenable() == [connection("c2")],
        "reenable list"
    );
    assert!(
        snapshot == text(&env.admin, SNAPSHOT).await,
        "state changed"
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn principal_state_follows_the_latest_record_and_deletion_stays() {
    let env = env().await;
    prepare_rows(&env.admin).await;
    let store = PgLedgerApplicationStore::new(env.admin.clone());
    let suspend = || LedgerChange::principal_suspension(principal());
    let reactivate = || LedgerChange::principal_reactivation(principal());

    // 状態の無い行（連絡先の変更だけ）にも停止が反映される。
    let contact = LedgerChange::contact_change(principal());
    apply_all(&store, &batch(0, vec![record(1, contact)])).await;
    apply_all(&store, &batch(1, vec![record(2, suspend())])).await;
    assert_eq!(text(&env.admin, PRINCIPAL_STATE).await, "suspended");
    assert_eq!(number(&env.admin, KEYS_SEQ).await, 2);

    let records = vec![record(3, reactivate()), record(4, suspend())];
    apply_all(&store, &batch(2, records)).await;
    assert_eq!(text(&env.admin, PRINCIPAL_STATE).await, "suspended");
    apply_all(&store, &batch(4, vec![record(6, reactivate())])).await;
    assert_eq!(text(&env.admin, PRINCIPAL_STATE).await, "active");

    // 古い記録は、より大きい番号の状態を戻さない。
    let report = reapply(&store, &batch(4, vec![record(5, suspend())])).await;
    assert_eq!(seq_of(&report), 6);
    assert_eq!(text(&env.admin, PRINCIPAL_STATE).await, "active");

    let deletion = LedgerChange::principal_deletion(principal());
    let records = vec![record(7, deletion), record(8, reactivate())];
    apply_all(&store, &batch(6, records)).await;
    assert_eq!(text(&env.admin, PRINCIPAL_STATE).await, "deleted");
    assert_eq!(number(&env.admin, KEYS_SEQ).await, 7);
}

/// `database` でロック待ちの接続が 2 件以上になるまで待つ（上限つき）。
async fn wait_for_two_lock_waiters(admin: &PgPool, database: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let query = sqlx::query_scalar(LOCK_WAITERS).bind(database);
        let waiters: i64 = sql_ok("waiters", query.fetch_one(admin).await);
        if waiters >= 2 {
            return;
        }
        assert!(Instant::now() < deadline, "lock waiters: {waiters}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// 番号の行を先に押さえ、2 つの再適用がともにロック待ちになってから離して、重なりを作る。
async fn reapply_overlapped(
    admin: &PgPool,
    name: &str,
    opts: &PgConnectOptions,
    db: &PgPool,
    first: &LedgerReapplyBatch,
    second: &LedgerReapplyBatch,
) {
    let a = PgLedgerApplicationStore::new(db.clone());
    let b = PgLedgerApplicationStore::new(pool(opts).await);
    let mut blocker = sql_ok("begin", db.begin().await);
    let lock = sqlx::query(LOCK_NUMBER_ROW).execute(&mut *blocker).await;
    sql_ok("lock", lock);
    let release = async {
        wait_for_two_lock_waiters(admin, name).await;
        sql_ok("release", blocker.commit().await);
    };
    tokio::join!(apply_all(&a, first), apply_all(&b, second), release);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn concurrent_reapply_records_each_number_once() {
    let env = env().await;
    let all: Vec<LedgerRecord> = ten_changes()
        .into_iter()
        .zip(1..)
        .map(|(change, n)| record(n, change))
        .collect();
    let whole = batch(0, all.clone());
    let head = batch(0, all[..6].to_vec());
    // 比較の基準は、競合なしで適用した状態。
    prepare_rows(&env.admin).await;
    apply_all(&PgLedgerApplicationStore::new(env.admin.clone()), &whole).await;
    let expected = text(&env.admin, SNAPSHOT).await;

    // 組ごとに未適用の DB を使い、適用どうしを競合させる。
    let cases = [
        ("CREATE DATABASE race_a", "race_a", &whole, &whole),
        ("CREATE DATABASE race_b", "race_b", &head, &whole),
        ("CREATE DATABASE race_c", "race_c", &whole, &head),
    ];
    for (create, name, first, second) in cases {
        let (opts, db) = database(&env, create, name).await;
        prepare_rows(&db).await;
        reapply_overlapped(&env.admin, name, &opts, &db, first, second).await;
        let a = PgLedgerApplicationStore::new(db.clone());
        assert_eq!(number(&db, APPLIED_COUNT).await, 10, "{name}");
        assert_eq!(applied(&a).await, 10, "{name}");
        assert!(expected == text(&db, SNAPSHOT).await, "state differs");
    }
}

/// 書き込みを数える、試験専用の表と trigger。表の名前と操作だけを残し、ID は入れない。
/// 効果の表と適用済みの記録の表は追加・更新・削除を数える。番号の行は追加・削除と、番号が減った更新だけを数える。
/// 通知とセッションの表は数えない（今の再適用は書かない。#7896 の答えで書くようになれば足す）。
const COUNT_WRITES: [&str; 11] = [
    "CREATE TABLE public.ledger_write_log (relation text NOT NULL, op text NOT NULL)",
    "CREATE FUNCTION public.ledger_count_write() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN \
        INSERT INTO public.ledger_write_log (relation, op) VALUES (TG_TABLE_NAME, TG_OP); \
        RETURN NULL; END $f$",
    // 番号が減った更新だけを別の名前で残す。
    "CREATE FUNCTION public.ledger_count_decrease() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN \
        IF NEW.applied_seq < OLD.applied_seq THEN \
        INSERT INTO public.ledger_write_log (relation, op) VALUES ('decrease', TG_OP); END IF; \
        RETURN NULL; END $f$",
    "CREATE TRIGGER x_count AFTER INSERT OR UPDATE OR DELETE ON public.credential_revocations \
        FOR EACH ROW EXECUTE FUNCTION public.ledger_count_write()",
    "CREATE TRIGGER x_count AFTER INSERT OR UPDATE OR DELETE ON public.principal_ledger_states \
        FOR EACH ROW EXECUTE FUNCTION public.ledger_count_write()",
    "CREATE TRIGGER x_count AFTER INSERT OR UPDATE OR DELETE ON public.signing_keys \
        FOR EACH ROW EXECUTE FUNCTION public.ledger_count_write()",
    "CREATE TRIGGER x_count AFTER INSERT OR UPDATE OR DELETE ON public.connection_ledger_states \
        FOR EACH ROW EXECUTE FUNCTION public.ledger_count_write()",
    "CREATE TRIGGER x_count AFTER INSERT OR UPDATE OR DELETE ON public.signing_key_ledger_states \
        FOR EACH ROW EXECUTE FUNCTION public.ledger_count_write()",
    "CREATE TRIGGER x_count AFTER INSERT OR UPDATE OR DELETE ON public.ledger_applied_records \
        FOR EACH ROW EXECUTE FUNCTION public.ledger_count_write()",
    "CREATE TRIGGER x_count AFTER INSERT OR DELETE ON public.ledger_application_state \
        FOR EACH ROW EXECUTE FUNCTION public.ledger_count_write()",
    "CREATE TRIGGER x_decrease AFTER UPDATE ON public.ledger_application_state \
        FOR EACH ROW EXECUTE FUNCTION public.ledger_count_decrease()",
];
/// 表と操作ごとの書き込みの行数。
const WRITES: &str = "SELECT coalesce(string_agg(x, ';' ORDER BY x), '') FROM (\
    SELECT relation || ':' || op || ':' || count(*) AS x FROM public.ledger_write_log \
    GROUP BY relation, op) s";
const CLEAR_WRITES: &str = "DELETE FROM public.ledger_write_log";
const LOWER_NUMBER: &str =
    "UPDATE public.ledger_application_state SET applied_seq = applied_seq - 1 WHERE state_id = 1";

/// [`prepare`] した業務の DB に、書き込みの回数を数える仕掛けを足す。
async fn prepare_counted(pool: &PgPool) {
    prepare_rows(pool).await;
    for sql in COUNT_WRITES {
        exec(pool, sql).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb68_repeated_and_concurrent_reapply_writes_each_effect_once() {
    let env = env().await;
    let all: Vec<LedgerRecord> = ten_changes()
        .into_iter()
        .zip(1..)
        .map(|(change, n)| record(n, change))
        .collect();
    let whole = batch(0, all.clone());
    let head = batch(0, all[..6].to_vec());

    // 基準は競合なしの 1 回の適用。空でないことを確かめて、数え漏れで通る形を除く。
    let (opts, db) = database(&env, "CREATE DATABASE once", "once").await;
    prepare_counted(&db).await;
    let store = PgLedgerApplicationStore::new(db.clone());
    apply_all(&store, &whole).await;
    let expected = text(&db, SNAPSHOT).await;
    let once = text(&db, WRITES).await;
    // 基準の側に番号の減少があると、下の一致では見つからない。
    assert!(!once.contains("decrease"), "{once}");
    for relation in [
        "credential_revocations",
        "principal_ledger_states",
        "signing_keys",
        "connection_ledger_states",
        "signing_key_ledger_states",
        "ledger_applied_records",
    ] {
        assert!(once.contains(relation), "{relation}: {once}");
    }

    // 2 回続けて。古い前半だけの並びも、数える対象の書き込みは 0。
    let rows = state_rows(&db).await;
    exec(&db, CLEAR_WRITES).await;
    for (again, name) in [(&whole, "again"), (&head, "older half")] {
        apply_all(&store, again).await;
        assert_eq!(changed_rows(&db, &rows).await, 0, "{name}");
        assert_eq!(text(&db, WRITES).await, "", "{name}");
        assert_eq!(applied(&store).await, 10, "{name}");
    }
    // 適用済みの DB への同時の再適用も、数える対象の書き込みは 0。
    reapply_overlapped(&env.admin, "once", &opts, &db, &whole, &whole).await;
    assert_eq!(text(&db, WRITES).await, "", "concurrent on applied");
    assert!(expected == text(&db, SNAPSHOT).await, "state differs");

    // 未適用の DB への同時の再適用は、1 回の適用と同じ回数だけ書く（番号の減少があれば一致しない）。
    let cases = [
        ("CREATE DATABASE count_a", "count_a", &whole, &whole),
        ("CREATE DATABASE count_b", "count_b", &head, &whole),
        ("CREATE DATABASE count_c", "count_c", &whole, &head),
    ];
    for (create, name, first, second) in cases {
        let (opts, db) = database(&env, create, name).await;
        prepare_counted(&db).await;
        reapply_overlapped(&env.admin, name, &opts, &db, first, second).await;
        assert_eq!(text(&db, WRITES).await, once, "{name}");
        assert!(expected == text(&db, SNAPSHOT).await, "state differs");
    }

    // 陽性対照: 新しい記録の適用は数えられる。
    exec(&db, CLEAR_WRITES).await;
    let next = record(11, LedgerChange::connection_reenable(connection("c1")));
    apply_all(&store, &batch(10, vec![next])).await;
    let added = text(&db, WRITES).await;
    assert_ne!(added, "");
    assert!(!added.contains("decrease"), "{added}");
    // 減少の数え方の陽性対照。参照実装は番号を戻さないので、試験の SQL で戻す。
    exec(&db, LOWER_NUMBER).await;
    assert!(text(&db, WRITES).await.contains("decrease:UPDATE:1"));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_batch_ahead_of_the_database_or_failing_midway_leaves_nothing() {
    let env = env().await;
    prepare_rows(&env.admin).await;
    let store = PgLedgerApplicationStore::new(env.admin.clone());
    let suspend = LedgerChange::principal_suspension(principal());
    let empty = text(&env.admin, SNAPSHOT).await;

    let ahead = batch(5, vec![record(6, suspend.clone())]);
    let result = store.reapply_ledger_records(&ahead).await;
    assert_eq!(result, Err(LedgerApplyError::Store(StoreError::Unknown)));
    assert!(empty == text(&env.admin, SNAPSHOT).await, "state changed");
    assert_eq!(applied(&store).await, 0);

    // 後ろの記録の適用先を失くすと、前の記録の適用も残らない。
    exec(&env.admin, "DROP TABLE connection_ledger_states").await;
    let disable = LedgerChange::connection_disable(connection("c1"));
    let midway = batch(0, vec![record(1, suspend), record(2, disable)]);
    let result = store.reapply_ledger_records(&midway).await;
    assert_eq!(result, Err(LedgerApplyError::Store(StoreError::Unknown)));
    assert_eq!(number(&env.admin, APPLIED_COUNT).await, 0);
    assert_eq!(
        number(&env.admin, "SELECT count(*) FROM principal_ledger_states").await,
        0
    );
    assert_eq!(applied(&store).await, 0);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn records_without_a_human_actor_are_reported_and_hold_the_number() {
    let env = env().await;
    prepare(&env.admin).await;
    sql_ok("ledger", install_tombstone_ledger_schema(&env.admin).await);
    let ledger = PgTombstoneLedger::new(env.admin.clone());
    // 契約を通らずに足した行。2 は actor なし、3 は自動の actor の再開。
    for sql in [
        "SELECT public.append_tombstone_ledger('principal_suspension', 'principal', \
            '\\x01'::bytea, 'principal', '\\x01'::bytea, 1, NULL)",
        "SELECT public.append_tombstone_ledger('principal_deletion', 'principal', \
            '\\x02'::bytea, NULL, NULL, 2, NULL)",
        "SELECT public.append_tombstone_ledger('principal_reactivation', 'principal', \
            '\\x01'::bytea, 'automatic_mark', NULL, 3, NULL)",
        "SELECT public.append_tombstone_ledger('contact_change', 'principal', \
            '\\x01'::bytea, 'principal', '\\x01'::bytea, 4, NULL)",
    ] {
        exec(&env.admin, sql).await;
    }
    let limit = NonZeroU32::new(10).expect("limit");
    let all = LedgerReapplyBatch::from_ledger(&ledger, None, limit)
        .await
        .expect("read");
    let store = PgLedgerApplicationStore::new(env.admin.clone());
    register_from(&ledger, &store).await;
    for _ in 0..2 {
        let report = reapply(&store, &all).await;
        assert_eq!(seq_of(&report), 1);
        let skipped: Vec<i64> = report
            .skipped_without_actor()
            .iter()
            .map(|s| s.get())
            .collect();
        assert_eq!(skipped, [2, 3]);
        assert_eq!(report.halted_at_skipped().map(LedgerSeq::get), Some(2));
        assert_eq!(text(&env.admin, PRINCIPAL_STATE).await, "suspended");
        assert_eq!(number(&env.admin, APPLIED_COUNT).await, 2);
        assert_eq!(
            number(&env.admin, "SELECT count(*) FROM principal_ledger_states").await,
            1
        );
    }
}

/// AUDB-68・ORST-13: 追記の操作を通さずに足した 10 種類 × actor 3 通りは、業務の DB の状態を変えない。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn orst13_raw_records_change_no_state() {
    let env = env().await;
    let (_, ledger_db) = database(&env, "CREATE DATABASE ledger_side", "ledger_side").await;
    let (_, control_db) = database(&env, "CREATE DATABASE control_side", "control_side").await;
    sql_ok("ledger", install_tombstone_ledger_schema(&ledger_db).await);
    prepare(&env.admin).await;
    prepare(&control_db).await;
    let ledger = PgTombstoneLedger::new(ledger_db.clone());
    let store = PgLedgerApplicationStore::new(env.admin.clone());
    register_from(&ledger, &store).await;
    // 適用されれば変化が見える前の状態（停止中の本人・無効と有効の接続・有効な鍵）。
    let prior = || {
        [
            LedgerChange::principal_suspension(principal()),
            LedgerChange::connection_disable(connection("c2")),
            LedgerChange::connection_reenable(connection("c1")),
        ]
    };
    for change in prior() {
        append_by(&ledger, change, LedgerActor::Principal(principal())).await;
    }
    replay(&ledger, &store, 100).await;
    assert_eq!(applied(&store).await, 3);
    let snapshot = text(&env.admin, SNAPSHOT).await;
    let untouched = number(&env.admin, UNTOUCHED_ROWS).await;

    let actors = [
        None,
        Some(LedgerActor::AutomaticMark),
        Some(LedgerActor::AutomaticRecord),
    ];
    let mut added = Vec::new();
    for actor in &actors {
        for change in ten_changes() {
            let seq = raw_ledger::append_raw(&ledger_db, &change, actor.as_ref(), 1, None)
                .await
                .expect("raw append");
            added.push(seq);
        }
    }
    let after = LedgerSeq::new(3);
    let limit = NonZeroU32::new(100).expect("limit");
    let all = LedgerReapplyBatch::from_ledger(&ledger, after, limit)
        .await
        .expect("read");
    assert_eq!((all.records().len(), added.len()), (30, 30));
    for _ in 0..2 {
        let report = reapply(&store, &all).await;
        assert_eq!(report.skipped_without_actor(), added);
        assert_eq!(report.halted_at_skipped(), added.first().copied());
        assert_eq!((seq_of(&report), applied(&store).await), (3, 3));
        assert!(
            text(&env.admin, SNAPSHOT).await == snapshot,
            "state changed"
        );
        assert_eq!(number(&env.admin, UNTOUCHED_ROWS).await, untouched);
    }

    // 陽性対照: 同じ前の状態に人の actor で 1 種類ずつ適用すると、毎回この比較で見える。
    let control = PgLedgerApplicationStore::new(control_db.clone());
    register(&control, ROWS_LEDGER).await;
    let records = prior().into_iter().zip(1_i64..).map(|(c, n)| record(n, c));
    apply_all(&control, &batch(0, records.collect())).await;
    for (change, seq) in ten_changes().into_iter().zip(4_i64..) {
        let kind = change.kind();
        let before = state_rows(&control_db).await;
        apply_all(&control, &batch(seq - 1, vec![record(seq, change)])).await;
        let changed = changed_rows(&control_db, &before).await;
        assert!(changed > 0, "the comparison sees no change: {kind:?}");
    }
}

/// ID で拒む番号の比較は、追い付ける番号があっても適用済みの番号を進めない（`AUDB-70`）。契約の操作では
/// 追い付いていない状態を作れないので、参照実装だけで適用済みの番号を SQL で戻して見る。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb70_a_refused_ledger_id_does_not_catch_up() {
    let env = env().await;
    let (_, ledger_db) = database(&env, "CREATE DATABASE ledger_side", "ledger_side").await;
    sql_ok("ledger", install_tombstone_ledger_schema(&ledger_db).await);
    prepare(&env.admin).await;
    let ledger = PgTombstoneLedger::new(ledger_db.clone());
    let store = PgLedgerApplicationStore::new(env.admin.clone());
    register_from(&ledger, &store).await;
    let change = LedgerChange::principal_suspension(principal());
    append_by(&ledger, change, LedgerActor::Principal(principal())).await;
    replay(&ledger, &store, 100).await;
    let ours = ledger
        .ledger_head()
        .await
        .expect("head")
        .tip()
        .expect("tip");
    let other = LedgerHead::new(LedgerId::new([0xee; 16]), Some(ours.last()))
        .tip()
        .expect("tip");
    exec(
        &env.admin,
        "UPDATE public.ledger_application_state SET applied_seq = 0",
    )
    .await;

    let advance = |tip| store.advance_confirmed_ledger_seq(tip);
    let refused = advance(other).await.expect("advance");
    assert_eq!(refused, LedgerSeqMatch::DifferentLedger);
    assert_eq!(applied(&store).await, 0);
    exec(
        &env.admin,
        "UPDATE public.ledger_application_state SET ledger_id = NULL",
    )
    .await;
    let refused = advance(ours).await.expect("advance");
    assert_eq!(refused, LedgerSeqMatch::UnregisteredLedger);
    assert_eq!(applied(&store).await, 0);
    // 対照: 登録して同じ値で呼ぶと、追い付いて確かめる。
    register_from(&ledger, &store).await;
    let matched = advance(ours).await.expect("advance");
    assert_eq!(matched, LedgerSeqMatch::Matched);
    assert_eq!(applied(&store).await, 1);
}

/// 飛ばした記録で番号が止まると、ページ送りでは後ろの削除・失効に届かない。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_skipped_record_is_reported_as_halted_until_all_the_rest_is_passed() {
    let env = env().await;
    prepare(&env.admin).await;
    sql_ok("ledger", install_tombstone_ledger_schema(&env.admin).await);
    let ledger = PgTombstoneLedger::new(env.admin.clone());
    // 2 は actor なし。1 ページ（2 件）の外に削除（4）と失効（5）がある。
    for sql in [
        "SELECT public.append_tombstone_ledger('contact_change', 'principal', \
            '\\x01'::bytea, 'principal', '\\x01'::bytea, 1, NULL)",
        "SELECT public.append_tombstone_ledger('principal_suspension', 'principal', \
            '\\x02'::bytea, NULL, NULL, 2, NULL)",
        "SELECT public.append_tombstone_ledger('contact_change', 'principal', \
            '\\x01'::bytea, 'principal', '\\x01'::bytea, 3, NULL)",
        "SELECT public.append_tombstone_ledger('principal_deletion', 'principal', \
            '\\x01'::bytea, 'principal', '\\x01'::bytea, 4, NULL)",
        "SELECT public.append_tombstone_ledger('credential_removal', 'credential', \
            '\\x09'::bytea, 'principal', '\\x01'::bytea, 5, NULL)",
    ] {
        exec(&env.admin, sql).await;
    }
    let store = PgLedgerApplicationStore::new(env.admin.clone());
    register_from(&ledger, &store).await;
    let limit = NonZeroU32::new(2).expect("limit");
    let read = async |after| {
        LedgerReapplyBatch::from_ledger(&ledger, after, limit)
            .await
            .expect("read")
    };
    let revoked = "SELECT count(*) FROM credential_revocations";

    // (1) 適用済みの番号から読み直すページ送りは、同じ結果を返して進まない。
    for _ in 0..3 {
        let after = store.applied_ledger_seq().await.expect("applied");
        let page = read(after).await;
        let report = reapply(&store, &page).await;
        assert_eq!(seq_of(&report), 1);
        assert_eq!(report.halted_at_skipped().map(LedgerSeq::get), Some(2));
    }
    // 次のページの位置を `after` にすると拒まれる。
    let after = LedgerSeq::new(3);
    let next = read(after).await;
    let result = store.reapply_ledger_records(&next).await;
    assert_eq!(result, Err(LedgerApplyError::Store(StoreError::Unknown)));
    assert_eq!(text(&env.admin, PRINCIPAL_STATE).await, "-");
    assert_eq!(number(&env.admin, revoked).await, 0);
    assert_eq!(applied(&store).await, 1);

    // (2) 台帳を分けて読んだ残り全部を 1 回で渡すと、後ろの削除・失効が適用される。
    let start = store.applied_ledger_seq().await.expect("applied");
    let all = LedgerReapplyBatch::rest_from_ledger(&ledger, start, limit)
        .await
        .expect("read");
    for _ in 0..2 {
        let report = reapply(&store, &all).await;
        // (3) 番号は飛ばした記録を越えず、止まったままと返る。
        assert_eq!(seq_of(&report), 1);
        assert_eq!(report.halted_at_skipped().map(LedgerSeq::get), Some(2));
        assert_eq!(text(&env.admin, PRINCIPAL_STATE).await, "deleted");
        assert_eq!(number(&env.admin, revoked).await, 1);
        assert_eq!(applied(&store).await, 1);
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn gaps_connections_and_a_missing_counter_row() {
    let env = env().await;
    prepare_rows(&env.admin).await;
    let store = PgLedgerApplicationStore::new(env.admin.clone());
    assert_eq!(store.applied_ledger_seq().await, Ok(None));
    let contact = || LedgerChange::contact_change(principal());

    // 並びの中の欠番では止まらない。
    let report = reapply(
        &store,
        &batch(0, vec![record(1, contact()), record(3, contact())]),
    )
    .await;
    assert_eq!(seq_of(&report), 3);
    // 先に済んだ続きの番号まで進み、並びの外の欠番は越えない。
    let four = LedgerSeq::new(4).expect("seq");
    let skipped_head = LedgerRecord::new(ROWS_LEDGER, four, contact(), None, 0, None);
    let later = vec![
        skipped_head,
        record(5, contact()),
        record(6, contact()),
        record(8, contact()),
    ];
    assert_eq!(seq_of(&reapply(&store, &batch(3, later)).await), 3);
    let report = reapply(&store, &batch(3, vec![record(4, contact())])).await;
    assert_eq!(seq_of(&report), 6);

    let disable = |id| LedgerChange::connection_disable(connection(id));
    let reenable = |id| LedgerChange::connection_reenable(connection(id));
    let records = vec![
        record(9, disable("c2")),
        record(10, disable("c1")),
        record(11, reenable("c2")),
        record(12, reenable("c3")),
        record(13, disable("c3")),
    ];
    let connections = batch(6, records);
    for _ in 0..2 {
        let report = reapply(&store, &connections).await;
        assert_eq!(seq_of(&report), 13);
        let off = [connection("c1"), connection("c3")];
        assert!(report.connections_to_disable() == off, "disable list");
        let on = [connection("c2")];
        assert!(report.connections_to_reenable() == on, "reenable list");
    }

    sql_ok(
        "reinstall",
        install_ledger_application_schema(&env.admin).await,
    );
    assert_eq!(applied(&store).await, 13);
    exec(&env.admin, "DELETE FROM ledger_application_state").await;
    assert_eq!(store.applied_ledger_seq().await, Err(StoreError::Unknown));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn connection_lists_are_rebuilt_by_reading_again() {
    let env = env().await;
    prepare_rows(&env.admin).await;
    let store = PgLedgerApplicationStore::new(env.admin.clone());
    let records = vec![
        record(1, LedgerChange::connection_disable(connection("c1"))),
        record(2, LedgerChange::connection_disable(connection("c2"))),
        record(3, LedgerChange::connection_reenable(connection("c2"))),
    ];

    // ページごとの一覧は、そのページの接続だけ。同じ接続は後の結果が新しい。
    let first = reapply(&store, &batch(0, records[..2].to_vec())).await;
    let both = [connection("c1"), connection("c2")];
    assert!(first.connections_to_disable() == both, "first page");
    let second = reapply(&store, &batch(2, records[2..].to_vec())).await;
    assert!(second.connections_to_disable().is_empty(), "second page");
    let on = [connection("c2")];
    assert!(second.connections_to_reenable() == on, "second page");

    // 適用済みの番号から読むと並びが空になり、一覧も空になる。
    let empty = reapply(&store, &batch(3, Vec::new())).await;
    assert!(empty.connections_to_disable().is_empty(), "empty batch");
    assert!(empty.connections_to_reenable().is_empty(), "empty batch");

    // 前の `after` から読み直すと一覧が再現し、状態は変わらない。
    let snapshot = text(&env.admin, SNAPSHOT).await;
    let again = reapply(&store, &batch(0, records)).await;
    let off = [connection("c1")];
    assert!(again.connections_to_disable() == off, "disable list");
    assert!(again.connections_to_reenable() == on, "reenable list");
    assert!(
        snapshot == text(&env.admin, SNAPSHOT).await,
        "state changed"
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn retirement_is_kept_when_the_key_row_is_missing() {
    let env = env().await;
    prepare_rows(&env.admin).await;
    let store = PgLedgerApplicationStore::new(env.admin.clone());
    // バックアップより後に登録した鍵は、復元後の `signing_keys` に行が無い。
    let kid = SigningKeyId::new("k2".to_owned()).expect("key");
    let retirement = batch(
        0,
        vec![record(1, LedgerChange::signing_key_retirement(kid))],
    );
    let report = reapply(&store, &retirement).await;
    assert_eq!(seq_of(&report), 1);
    let kept = "SELECT count(*) FROM signing_key_ledger_states \
        WHERE kid = convert_to('k2', 'UTF8') AND retired_at = 10 AND seq = 1";
    assert_eq!(number(&env.admin, kept).await, 1);
    assert_eq!(
        number(&env.admin, "SELECT count(*) FROM signing_keys").await,
        1
    );
    assert_eq!(
        text(
            &env.admin,
            "SELECT state FROM signing_keys WHERE kid = 'k1'"
        )
        .await,
        "active"
    );

    let snapshot = text(&env.admin, SNAPSHOT).await;
    apply_all(&store, &retirement).await;
    assert!(
        snapshot == text(&env.admin, SNAPSHOT).await,
        "state changed"
    );
}

/// AUDB-68: 退役済みの鍵への別の記録の再適用は、最初の退役の時刻を動かさない（`D-2026-12-31-3` の (3)(r)）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_later_retirement_record_keeps_the_first_retirement_time() {
    let env = env().await;
    prepare_rows(&env.admin).await;
    let store = PgLedgerApplicationStore::new(env.admin.clone());
    // 通常の切替で退役済みの鍵の形。時刻はどの記録の時刻（番号の 10 倍）とも違う。
    exec(
        &env.admin,
        "INSERT INTO signing_keys (kid, alg, state, retired_at) VALUES ('k3', 'ES256', 'retired', 5)",
    )
    .await;
    let retire = |seq, kid: &str| {
        let kid = SigningKeyId::new(kid.to_owned()).expect("key");
        record(seq, LedgerChange::signing_key_retirement(kid))
    };
    let first = batch(0, vec![retire(1, "k1"), retire(2, "k3")]);
    assert_eq!(seq_of(&reapply(&store, &first).await), 2);
    // 番号は後で、時刻は最初の記録より小さい（書き手の時計のずれ）。
    let kid = SigningKeyId::new("k1".to_owned()).expect("key");
    let early = LedgerRecord::new(
        ROWS_LEDGER,
        LedgerSeq::new(3).expect("seq"),
        LedgerChange::signing_key_retirement(kid),
        Some(LedgerActor::Principal(principal())),
        1,
        Some(LedgerWriterId::new([7; 16])),
    );
    assert_eq!(seq_of(&reapply(&store, &batch(2, vec![early])).await), 3);
    let later = batch(3, vec![retire(4, "k1"), retire(5, "k3")]);
    assert_eq!(seq_of(&reapply(&store, &later).await), 5);
    for (label, sql) in [
        (
            "retired by reapplication",
            "SELECT count(*) FROM signing_keys WHERE kid = 'k1' AND retired_at = 10",
        ),
        (
            "retired before reapplication",
            "SELECT count(*) FROM signing_keys WHERE kid = 'k3' AND retired_at = 5",
        ),
        // 行の無い鍵では、この表だけが退役の時刻を持つ。
        (
            "kept retirement",
            "SELECT count(*) FROM signing_key_ledger_states \
                WHERE kid = convert_to('k1', 'UTF8') AND retired_at = 10 AND seq = 4",
        ),
    ] {
        assert_eq!(number(&env.admin, sql).await, 1, "{label}");
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn each_kind_writes_its_own_column_and_the_writer() {
    let env = env().await;
    prepare_rows(&env.admin).await;
    let store = PgLedgerApplicationStore::new(env.admin.clone());
    let mut records: Vec<LedgerRecord> = ten_changes()
        .into_iter()
        .zip(1..)
        .map(|(change, n)| record(n, change))
        .collect();
    // 書き手の ID が無い記録。
    let p5 = PrincipalId::new(vec![5]).expect("principal");
    records.push(LedgerRecord::new(
        ROWS_LEDGER,
        LedgerSeq::new(11).expect("seq"),
        LedgerChange::contact_change(p5),
        Some(LedgerActor::Principal(principal())),
        110,
        None,
    ));
    assert_eq!(seq_of(&reapply(&store, &batch(0, records)).await), 11);

    // 失敗の出力に ID や値を出さないように、条件に合う行の件数で比べる。
    for (label, rows, sql) in [
        (
            "credential removal",
            1,
            "SELECT count(*) FROM credential_revocations \
                WHERE credential_id = '\\x01'::bytea AND revoked_at_ms = 10",
        ),
        (
            "recovery credential removal",
            1,
            "SELECT count(*) FROM credential_revocations \
                WHERE credential_id = '\\x02'::bytea AND revoked_at_ms = 20",
        ),
        (
            "suspension then reactivation",
            1,
            "SELECT count(*) FROM principal_ledger_states WHERE principal_id = '\\x01'::bytea \
                AND state = 'active' AND state_seq = 4 AND api_keys_revoked_seq = 3 \
                AND contact_reconfirm_seq IS NULL",
        ),
        (
            "deletion",
            1,
            "SELECT count(*) FROM principal_ledger_states WHERE principal_id = '\\x02'::bytea \
                AND state = 'deleted' AND state_seq = 5 AND api_keys_revoked_seq = 5 \
                AND contact_reconfirm_seq IS NULL",
        ),
        (
            "api keys revocation",
            1,
            "SELECT count(*) FROM principal_ledger_states WHERE principal_id = '\\x03'::bytea \
                AND state IS NULL AND api_keys_revoked_seq = 6 AND contact_reconfirm_seq IS NULL",
        ),
        (
            "contact change",
            1,
            "SELECT count(*) FROM principal_ledger_states WHERE principal_id = '\\x04'::bytea \
                AND state IS NULL AND api_keys_revoked_seq IS NULL AND contact_reconfirm_seq = 7",
        ),
        (
            "signing key retirement",
            1,
            "SELECT count(*) FROM signing_keys k JOIN signing_key_ledger_states l ON l.kid = convert_to(k.kid, 'UTF8') \
                WHERE k.kid = 'k1' AND k.state = 'retired' AND k.retired_at = 80 \
                AND l.retired_at = 80 AND l.seq = 8",
        ),
        (
            "connections",
            2,
            "SELECT count(*) FROM connection_ledger_states \
                WHERE (connection_id = convert_to('c1', 'UTF8') AND disabled AND seq = 9) \
                OR (connection_id = convert_to('c2', 'UTF8') AND NOT disabled AND seq = 10)",
        ),
        (
            "writer",
            10,
            "SELECT count(*) FROM ledger_applied_records \
                WHERE seq <= 10 AND writer = decode(repeat('07', 16), 'hex')",
        ),
        (
            "no writer",
            1,
            "SELECT count(*) FROM ledger_applied_records WHERE seq = 11 AND writer IS NULL",
        ),
    ] {
        assert_eq!(number(&env.admin, sql).await, rows, "{label}");
    }
}

/// btree の主キーに入らない長さで、圧縮でも縮みにくい英数字。
fn long_text(seed: u64) -> String {
    let mut state = seed;
    (0..8_000)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            char::from(b'a' + u8::try_from((state >> 33) % 26).expect("letter"))
        })
        .collect()
}

/// 台帳に追記できる ID は、NUL を含んでも長くても再適用でき、後ろの失効・削除に届く。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn ids_the_ledger_accepts_are_all_reapplied() {
    let env = env().await;
    prepare(&env.admin).await;
    sql_ok("ledger", install_tombstone_ledger_schema(&env.admin).await);
    let ledger = PgTombstoneLedger::new(env.admin.clone());
    let store = PgLedgerApplicationStore::new(env.admin.clone());
    register_from(&ledger, &store).await;

    // この長さは btree の主キーに入らない（SQLSTATE 54000）。
    exec(&env.admin, "CREATE TABLE probe (v bytea PRIMARY KEY)").await;
    let probe = sqlx::query("INSERT INTO probe (v) VALUES ($1)")
        .bind(long_text(1).into_bytes())
        .execute(&env.admin)
        .await;
    let code = probe
        .err()
        .and_then(|e| e.as_database_error()?.code().map(|c| c.into_owned()));
    assert_eq!(code.as_deref(), Some("54000"));

    let kid = |v: String| SigningKeyId::new(v).expect("key");
    let long_connection = long_text(2);
    let changes = [
        LedgerChange::connection_disable(connection("c\0x")),
        LedgerChange::signing_key_retirement(kid("k\0x".to_owned())),
        LedgerChange::connection_disable(connection(&long_connection)),
        LedgerChange::signing_key_retirement(kid(long_text(3))),
        LedgerChange::principal_suspension(
            PrincipalId::new(long_text(4).into_bytes()).expect("principal"),
        ),
        LedgerChange::credential_removal(
            CredentialId::new(long_text(5).into_bytes()).expect("credential"),
        ),
        LedgerChange::principal_deletion(principal()),
        LedgerChange::credential_removal(CredentialId::new(vec![9]).expect("credential")),
    ];
    for (change, n) in changes.into_iter().zip(1i64..) {
        let actor = LedgerActor::Principal(principal());
        let writer = LedgerWriterId::new([7; 16]);
        let entry = NewLedgerEntry::new(change, actor, n, writer).expect("entry");
        ledger.append_ledger_entry(&entry).await.expect("append");
    }
    let limit = NonZeroU32::new(100).expect("limit");
    let all = LedgerReapplyBatch::from_ledger(&ledger, None, limit)
        .await
        .expect("read");

    let mut snapshots = Vec::new();
    for _ in 0..2 {
        let report = reapply(&store, &all).await;
        assert_eq!(seq_of(&report), 8);
        assert_eq!(report.halted_at_skipped(), None);
        let off = [connection("c\0x"), connection(&long_connection)];
        assert!(report.connections_to_disable() == off, "disable list");
        for (label, rows, sql) in [
            (
                "credentials",
                2,
                "SELECT count(*) FROM credential_revocations",
            ),
            (
                "retired kids",
                2,
                "SELECT count(*) FROM signing_key_ledger_states",
            ),
            (
                "principals",
                2,
                "SELECT count(*) FROM principal_ledger_states \
                    WHERE state IN ('suspended', 'deleted')",
            ),
        ] {
            assert_eq!(number(&env.admin, sql).await, rows, "{label}");
        }
        assert_eq!(text(&env.admin, PRINCIPAL_STATE).await, "deleted");
        snapshots.push(text(&env.admin, SNAPSHOT).await);
    }
    assert!(snapshots.windows(2).all(|w| w[0] == w[1]), "state changed");
}

fn mark(seq: i64) -> LedgerRecord {
    LedgerRecord::new(
        ROWS_LEDGER,
        LedgerSeq::new(seq).expect("seq"),
        LedgerChange::automatic_mark(),
        Some(LedgerActor::AutomaticMark),
        seq * 10,
        Some(LedgerWriterId::new([7; 16])),
    )
}

const STATE_ROWS: &str = "SELECT (SELECT count(*) FROM credential_revocations) \
    + (SELECT count(*) FROM principal_ledger_states) \
    + (SELECT count(*) FROM connection_ledger_states) \
    + (SELECT count(*) FROM signing_key_ledger_states)";

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb70_marks_advance_the_number_up_to_the_ledger() {
    let env = env().await;
    let (_, ledger_db) = database(&env, "CREATE DATABASE ledger_side", "ledger_side").await;
    sql_ok("ledger", install_tombstone_ledger_schema(&ledger_db).await);
    prepare(&env.admin).await;
    let ledger = PgTombstoneLedger::new(ledger_db);
    let store = PgLedgerApplicationStore::new(env.admin.clone());
    register_from(&ledger, &store).await;
    let entry = NewLedgerEntry::new(
        LedgerChange::automatic_mark(),
        LedgerActor::AutomaticMark,
        1,
        LedgerWriterId::new([7; 16]),
    )
    .expect("entry");
    for n in 1..=3 {
        let receipt = ledger.append_ledger_entry(&entry).await.expect("append");
        store
            .apply_ledger_mark(&retag(receipt.ledger(), &mark(receipt.seq().get())))
            .await
            .expect("mark");
        assert_eq!(applied(&store).await, n);
    }
    assert_eq!(
        ledger.ledger_head().await.map(|h| h.last()),
        Ok(LedgerSeq::new(3))
    );
    // 同じ記録の 2 回目は何も変えない。
    let id = ledger.ledger_head().await.expect("head").ledger();
    let again = retag(id, &mark(3));
    store.apply_ledger_mark(&again).await.expect("again");
    assert_eq!(applied(&store).await, 3);
    assert_eq!(number(&env.admin, APPLIED_COUNT).await, 3);
    assert_eq!(number(&env.admin, STATE_ROWS).await, 0);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb70_a_mark_never_crosses_an_unapplied_record() {
    let env = env().await;
    prepare_rows(&env.admin).await;
    let store = PgLedgerApplicationStore::new(env.admin.clone());
    store.apply_ledger_mark(&mark(1)).await.expect("mark");
    // 2 番（失効）は未適用のまま、3 番の印を適用する。
    store.apply_ledger_mark(&mark(3)).await.expect("mark");
    assert_eq!(applied(&store).await, 1);
    let revocation = record(
        2,
        LedgerChange::credential_removal(CredentialId::new(vec![1]).expect("credential")),
    );
    apply_all(&store, &batch(1, vec![revocation])).await;
    assert_eq!(applied(&store).await, 3);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb70_only_an_automatic_mark_is_accepted() {
    let env = env().await;
    prepare_rows(&env.admin).await;
    let store = PgLedgerApplicationStore::new(env.admin.clone());
    let with_actor = |change, actor| {
        let one = LedgerSeq::new(1).expect("seq");
        LedgerRecord::new(ROWS_LEDGER, one, change, actor, 1, None)
    };
    let person = Some(LedgerActor::Principal(principal()));
    for refused in [
        record(1, LedgerChange::principal_deletion(principal())),
        with_actor(
            LedgerChange::principal_deletion(principal()),
            Some(LedgerActor::AutomaticMark),
        ),
        with_actor(LedgerChange::automatic_mark(), person),
        with_actor(LedgerChange::automatic_mark(), None),
    ] {
        assert_eq!(
            store.apply_ledger_mark(&refused).await,
            Err(LedgerApplyError::Store(StoreError::Unknown))
        );
    }
    assert_eq!(applied(&store).await, 0);
    assert_eq!(number(&env.admin, APPLIED_COUNT).await, 0);
    assert_eq!(number(&env.admin, STATE_ROWS).await, 0);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb70_reapply_takes_marks_between_revocations() {
    let env = env().await;
    prepare_rows(&env.admin).await;
    let store = PgLedgerApplicationStore::new(env.admin.clone());
    let revocation = |seq: i64, id: u8| {
        record(
            seq,
            LedgerChange::credential_removal(CredentialId::new(vec![id]).expect("credential")),
        )
    };
    let records = vec![revocation(1, 1), mark(2), revocation(3, 2), mark(4)];
    let report = reapply(&store, &batch(0, records)).await;
    assert_eq!(report.halted_at_skipped(), None);
    assert_eq!(report.applied_seq(), LedgerSeq::new(4));
    assert!(report.skipped_without_actor().is_empty());
    assert_eq!(applied(&store).await, 4);
    assert_eq!(number(&env.admin, APPLIED_COUNT).await, 4);
    // 状態の行は失効の 2 件だけ。
    assert_eq!(number(&env.admin, STATE_ROWS).await, 2);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb70_reapply_never_counts_an_invalid_mark() {
    let env = env().await;
    prepare_rows(&env.admin).await;
    let store = PgLedgerApplicationStore::new(env.admin.clone());
    let seq = |n| LedgerSeq::new(n).expect("seq");
    for actor in [None, Some(LedgerActor::Principal(principal()))] {
        let change = LedgerChange::automatic_mark();
        let invalid = LedgerRecord::new(ROWS_LEDGER, seq(1), change, actor, 1, None);
        let report = reapply(&store, &batch(0, vec![invalid, mark(2)])).await;
        assert_eq!(report.halted_at_skipped(), Some(seq(1)));
        assert_eq!(report.skipped_without_actor(), [seq(1)]);
        assert_eq!(applied(&store).await, 0);
    }
    // 続く正しい印だけが記録され、番号は越えない。
    assert_eq!(number(&env.admin, APPLIED_COUNT).await, 1);
    assert_eq!(number(&env.admin, STATE_ROWS).await, 0);
}

/// 適用した番号の記録（`a:`）を除いた状態の行。比較にだけ使い、出力しない。
async fn state_rows(pool: &PgPool) -> BTreeSet<String> {
    text(pool, SNAPSHOT)
        .await
        .split(';')
        .filter(|row| !row.is_empty() && !row.starts_with("a:"))
        .map(str::to_owned)
        .collect()
}

/// `before` との対称差の件数。
async fn changed_rows(pool: &PgPool, before: &BTreeSet<String>) -> usize {
    before.symmetric_difference(&state_rows(pool).await).count()
}

/// 印が触れない表の行数の合計。
const UNTOUCHED_ROWS: &str = "SELECT (SELECT count(*) FROM outbox_notices) \
    + (SELECT count(*) FROM session_token_clients) \
    + (SELECT count(*) FROM agent_registrations) \
    + (SELECT count(*) FROM revocation_change_records) \
    + (SELECT count(*) FROM revocation_notice_targets) \
    + (SELECT count(*) FROM refresh_lineage_owners)";

async fn append_by(ledger: &PgTombstoneLedger, change: LedgerChange, actor: LedgerActor) {
    let entry = NewLedgerEntry::new(change, actor, 1, LedgerWriterId::new([7; 16])).expect("entry");
    ledger.append_ledger_entry(&entry).await.expect("append");
}

async fn read_after(ledger: &PgTombstoneLedger, after: Option<LedgerSeq>) -> Vec<LedgerRecord> {
    let limit = NonZeroU32::new(100).expect("limit");
    ledger
        .read_ledger_records_after(after, limit)
        .await
        .expect("read")
        .into_records()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb70_reapplying_marks_changes_no_target() {
    let env = env().await;
    let (_, ledger_db) = database(&env, "CREATE DATABASE ledger_side", "ledger_side").await;
    sql_ok("ledger", install_tombstone_ledger_schema(&ledger_db).await);
    prepare(&env.admin).await;
    let ledger = PgTombstoneLedger::new(ledger_db);
    let store = PgLedgerApplicationStore::new(env.admin.clone());
    register_from(&ledger, &store).await;
    for change in ten_changes() {
        append_by(&ledger, change, LedgerActor::Principal(principal())).await;
    }
    replay(&ledger, &store, 100).await;
    assert_eq!(applied(&store).await, 10);

    let state = state_rows(&env.admin).await;
    for prefix in ["c:", "p:", "k:", "n:", "r:"] {
        assert!(state.iter().any(|row| row.starts_with(prefix)), "{prefix}");
    }
    let untouched = number(&env.admin, UNTOUCHED_ROWS).await;

    for _ in 0..5 {
        let change = LedgerChange::automatic_mark();
        append_by(&ledger, change, LedgerActor::AutomaticMark).await;
    }
    let after = LedgerSeq::new(10);
    let marks = read_after(&ledger, after).await;
    let history = read_after(&ledger, None).await;
    assert_eq!((marks.len(), history.len()), (5, 15));

    let mut reached = 10;
    for (from, records) in [
        (after, &marks[..2]),
        (after, &marks[..]),
        (after, &marks[..]),
        (after, &marks[..1]),
        (None, &history[..]),
    ] {
        let id = ledger.ledger_head().await.expect("head").ledger();
        let batch = batch_of_with(id, from, records.to_vec());
        apply_all(&store, &batch).await;
        let now = applied(&store).await;
        assert!(now >= reached, "applied seq went back");
        reached = now;
        assert_eq!(changed_rows(&env.admin, &state).await, 0);
    }
    let last = ledger.ledger_head().await.map(|h| h.last()).expect("last");
    assert_eq!(Some(reached), last.map(LedgerSeq::get));
    assert_eq!(number(&env.admin, APPLIED_COUNT).await, 15);

    let change = LedgerChange::automatic_mark();
    append_by(&ledger, change, LedgerActor::AutomaticMark).await;
    let next = read_after(&ledger, last).await;
    let [next] = &next[..] else {
        panic!("one mark expected")
    };
    store.apply_ledger_mark(next).await.expect("mark");
    assert_eq!(applied(&store).await, next.seq().get());
    assert_eq!(changed_rows(&env.admin, &state).await, 0);
    assert_eq!(number(&env.admin, UNTOUCHED_ROWS).await, untouched);

    // 陽性対照: 状態を変える記録は、この比較で見える。
    let suspend = LedgerChange::principal_suspension(principal());
    append_by(&ledger, suspend, LedgerActor::Principal(principal())).await;
    replay(&ledger, &store, 100).await;
    let changed = changed_rows(&env.admin, &state).await;
    assert!(changed > 0, "the comparison sees no change");
}

const CONFIRMED: &str = "SELECT confirmed_seq FROM ledger_application_state WHERE state_id = 1";

/// 確かめる操作の結果に対する、操作の後の列の値（0 は未確認）。
fn column_after(got: LedgerSeqMatch, last: LedgerSeq) -> i64 {
    match got {
        LedgerSeqMatch::Matched => last.get(),
        LedgerSeqMatch::Unmatched { confirmed } => confirmed.map_or(0, LedgerSeq::get),
        LedgerSeqMatch::DifferentLedger | LedgerSeqMatch::UnregisteredLedger => {
            panic!("the ledger id was refused")
        }
    }
}

/// 台帳の最後の番号を読んで確かめる操作を呼ぶ。戻り値は今回一致したかと列の値。
async fn confirm_last(
    env: &Env,
    ledger: &PgTombstoneLedger,
    store: &PgLedgerApplicationStore,
) -> (bool, i64) {
    let last = ledger
        .ledger_head()
        .await
        .expect("head")
        .tip()
        .expect("tip");
    let got = store
        .advance_confirmed_ledger_seq(last)
        .await
        .expect("confirm");
    let column = number(&env.admin, CONFIRMED).await;
    assert_eq!(column_after(got, last.last()), column);
    let read = store.confirmed_ledger_seq().await.expect("read");
    assert_eq!(read.map_or(0, LedgerSeq::get), column);
    (got == LedgerSeqMatch::Matched, column)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb70_the_number_is_confirmed_only_when_it_matches_the_ledger() {
    let env = env().await;
    let (_, ledger_db) = database(&env, "CREATE DATABASE ledger_side", "ledger_side").await;
    sql_ok("ledger", install_tombstone_ledger_schema(&ledger_db).await);
    prepare(&env.admin).await;
    let ledger = PgTombstoneLedger::new(ledger_db);
    let store = PgLedgerApplicationStore::new(env.admin.clone());
    register_from(&ledger, &store).await;

    assert_eq!(store.confirmed_ledger_seq().await.expect("read"), None);
    let change = LedgerChange::automatic_mark();
    append_by(&ledger, change, LedgerActor::AutomaticMark).await;
    assert_eq!(confirm_last(&env, &ledger, &store).await, (false, 0));
    replay(&ledger, &store, 100).await;
    assert_eq!(confirm_last(&env, &ledger, &store).await, (true, 1));

    let suspend = LedgerChange::principal_suspension(principal());
    append_by(&ledger, suspend, LedgerActor::Principal(principal())).await;
    assert_eq!(confirm_last(&env, &ledger, &store).await, (false, 1));

    // 適用した番号の記録だけがあり、適用済みの番号が手前に残る形は、確かめる操作が追い付かせる。
    exec(
        &env.admin,
        "INSERT INTO ledger_applied_records (seq) VALUES (2)",
    )
    .await;
    assert_eq!(applied(&store).await, 1);
    assert_eq!(confirm_last(&env, &ledger, &store).await, (true, 2));
    assert_eq!(applied(&store).await, 2);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb70_the_confirmed_number_fails_closed_and_is_bounded() {
    let env = env().await;
    prepare_rows(&env.admin).await;
    let store = PgLedgerApplicationStore::new(env.admin.clone());
    let refused = sqlx::query("UPDATE ledger_application_state SET confirmed_seq = 1")
        .execute(&env.admin)
        .await;
    let code = refused.err().and_then(|e| {
        e.as_database_error()
            .and_then(|d| d.code().map(String::from))
    });
    assert_eq!(code.as_deref(), Some("23514"));

    exec(&env.admin, "DELETE FROM ledger_application_state").await;
    assert_eq!(store.confirmed_ledger_seq().await, Err(StoreError::Unknown));
    // 台帳の ID の行が無い形は、未登録と読まない。
    assert_eq!(store.registered_ledger_id().await, Err(StoreError::Unknown));
    assert_eq!(
        store.register_ledger_id(ROWS_LEDGER).await,
        Err(StoreError::Unknown)
    );
    let one = LedgerSeq::new(1).expect("seq");
    assert_eq!(
        store.advance_confirmed_ledger_seq(tip(one)).await,
        Err(StoreError::Unknown)
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb70_marks_and_confirmations_in_parallel_keep_the_bound() {
    let env = env().await;
    prepare_rows(&env.admin).await;
    let store = PgLedgerApplicationStore::new(env.admin.clone());
    let mut confirmed = 0;
    for seq in 1..=20 {
        let next = mark(seq);
        let last = LedgerSeq::new(seq).expect("seq");
        let (applied_result, confirm_result) = tokio::join!(
            store.apply_ledger_mark(&next),
            store.advance_confirmed_ledger_seq(tip(last))
        );
        applied_result.expect("mark");
        let got = column_after(confirm_result.expect("confirm"), last);
        assert!(got >= confirmed, "the confirmed seq went back");
        assert!(got <= applied(&store).await);
        confirmed = got;
    }
    let last = LedgerSeq::new(20).expect("seq");
    assert_eq!(
        store
            .advance_confirmed_ledger_seq(tip(last))
            .await
            .expect("confirm"),
        LedgerSeqMatch::Matched
    );
}

const SETTLEMENT_COUNT: &str = "SELECT count(*) FROM ledger_gap_settlements";

/// 欠番を運用担当が確かめた役。試験なので、欠番の番号をそのまま見せた番号にする。
async fn gaps_of(ledger: &Rows, after: i64) -> LedgerGapSettlement {
    let limit = NonZeroU32::new(100).expect("limit");
    let gaps = LedgerGaps::from_ledger(ledger, LedgerSeq::new(after), limit)
        .await
        .expect("gaps");
    let (id, shown) = (gaps.ledger(), gaps.numbers().to_vec());
    let operator = LedgerOperatorId::new(b"operator".to_vec()).expect("operator");
    LedgerGapSettlement::new(gaps, id, &shown, operator, 1).expect("confirmed")
}

fn removal(seq: i64, writer: Option<LedgerWriterId>) -> LedgerRecord {
    let change = LedgerChange::credential_removal(CredentialId::new(vec![9]).expect("credential"));
    let actor = Some(LedgerActor::Principal(principal()));
    let seq = LedgerSeq::new(seq).expect("seq");
    LedgerRecord::new(ROWS_LEDGER, seq, change, actor, 1, writer)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb70_settled_gaps_advance_the_number_and_refuse_late_records() {
    let env = env().await;
    prepare_rows(&env.admin).await;
    let store = PgLedgerApplicationStore::new(env.admin.clone());
    let before = state_rows(&env.admin).await;
    store.apply_ledger_mark(&mark(4)).await.expect("mark");
    assert_eq!(applied(&store).await, 0);
    let gaps = gaps_of(&Rows(vec![mark(4)]), 0).await;
    for _ in 0..2 {
        store.settle_ledger_gaps(&gaps).await.expect("settle");
        assert_eq!(applied(&store).await, 4);
    }
    assert_eq!(changed_rows(&env.admin, &before).await, 0);
    // 書き手なしの失効も、欠番の行と同じ扱いにしない。
    let writer = Some(LedgerWriterId::new([7; 16]));
    for writer in [None, writer] {
        let late = batch(0, vec![removal(2, writer)]);
        let result = store.reapply_ledger_records(&late).await;
        assert_eq!(result, Err(LedgerApplyError::Store(StoreError::Unknown)));
    }
    assert_eq!(
        store.apply_ledger_mark(&mark(2)).await,
        Err(LedgerApplyError::Store(StoreError::Unknown))
    );
    assert_eq!(changed_rows(&env.admin, &before).await, 0);
    assert_eq!(number(&env.admin, APPLIED_COUNT).await, 4);
    // 成功の 2 回がそれぞれ記録を残し、拒否は残さない。
    assert_eq!(number(&env.admin, SETTLEMENT_COUNT).await, 2);
    // 適用済みの番号を欠番と渡すと、ほかの番号も書かない。
    let overlapping = gaps_of(&Rows(vec![mark(7)]), 3).await;
    let result = store.settle_ledger_gaps(&overlapping).await;
    assert_eq!(result, Err(LedgerApplyError::Store(StoreError::Unknown)));
    assert_eq!(number(&env.admin, APPLIED_COUNT).await, 4);
    assert_eq!(number(&env.admin, SETTLEMENT_COUNT).await, 2);
}

/// 台帳を正しく読んだ並びの中の飛び番は越えて進むが、欠番とは記録しない（`D-2026-10-30-3`）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb70_a_gap_inside_a_batch_is_not_settled() {
    const GAP_ROWS: &str = "SELECT count(*) FROM ledger_applied_records WHERE disposition = 'gap'";
    let env = env().await;
    prepare_rows(&env.admin).await;
    let store = PgLedgerApplicationStore::new(env.admin.clone());
    apply_all(&store, &batch(0, vec![mark(1), mark(3)])).await;
    assert_eq!(applied(&store).await, 3);
    assert_eq!(number(&env.admin, GAP_ROWS).await, 0);
    // 後から来た番号 2 の失効は適用される。
    apply_all(&store, &batch(0, vec![removal(2, None)])).await;
    let revoked = "SELECT count(*) FROM credential_revocations";
    assert_eq!(number(&env.admin, revoked).await, 1);
    assert_eq!(applied(&store).await, 3);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb70_a_gap_and_an_application_of_one_number_never_both_succeed() {
    let env = env().await;
    prepare_rows(&env.admin).await;
    let store = PgLedgerApplicationStore::new(env.admin.clone());
    let mut succeeded = 0;
    for seq in 1..=20 {
        let gaps = gaps_of(&Rows(vec![mark(seq + 1)]), seq - 1).await;
        let record = batch(seq - 1, vec![removal(seq, None)]);
        let (settled, reapplied) = tokio::join!(
            store.settle_ledger_gaps(&gaps),
            store.reapply_ledger_records(&record),
        );
        assert_ne!(settled.is_ok(), reapplied.is_ok(), "seq {seq}");
        assert_eq!(applied(&store).await, seq);
        succeeded += i64::from(settled.is_ok());
        assert_eq!(number(&env.admin, SETTLEMENT_COUNT).await, succeeded);
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb70_parallel_settlements_of_the_same_gaps_both_succeed() {
    let env = env().await;
    prepare_rows(&env.admin).await;
    let store = PgLedgerApplicationStore::new(env.admin.clone());
    for round in 0..10 {
        let after = round * 5;
        let gaps = gaps_of(&Rows(vec![mark(after + 5)]), after).await;
        let (a, b) = tokio::join!(
            store.settle_ledger_gaps(&gaps),
            store.settle_ledger_gaps(&gaps),
        );
        // 競合で取り下げられた側は呼び直す。
        for result in [a, b] {
            match result {
                Err(LedgerApplyError::Store(StoreError::Retryable)) => {
                    store.settle_ledger_gaps(&gaps).await.expect("retry");
                }
                other => other.expect("settle"),
            }
        }
        store
            .apply_ledger_mark(&mark(after + 5))
            .await
            .expect("mark");
        assert_eq!(applied(&store).await, after + 5);
        assert_eq!(number(&env.admin, APPLIED_COUNT).await, after + 5);
        assert_eq!(number(&env.admin, SETTLEMENT_COUNT).await, 2 * (round + 1));
    }
}

/// 別の台帳の印と、ID を登録していない DB への印は、番号を書かずに拒む（AUDB-68）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb68_a_mark_of_another_ledger_is_refused_without_writing() {
    let env = env().await;
    prepare(&env.admin).await;
    let store = PgLedgerApplicationStore::new(env.admin.clone());
    assert_eq!(
        store.apply_ledger_mark(&mark(1)).await,
        Err(LedgerApplyError::UnregisteredLedger)
    );
    assert_eq!(number(&env.admin, APPLIED_COUNT).await, 0);
    register(&store, ROWS_LEDGER).await;
    let other = retag(LedgerId::new([8; 16]), &mark(1));
    assert_eq!(
        store.apply_ledger_mark(&other).await,
        Err(LedgerApplyError::DifferentLedger)
    );
    assert_eq!(number(&env.admin, APPLIED_COUNT).await, 0);
    assert_eq!(applied(&store).await, 0);
    store.apply_ledger_mark(&mark(1)).await.expect("control");
    // 適用済みの番号でも照らす。
    assert_eq!(
        store.apply_ledger_mark(&other).await,
        Err(LedgerApplyError::DifferentLedger)
    );
    assert_eq!(applied(&store).await, 1);
}
