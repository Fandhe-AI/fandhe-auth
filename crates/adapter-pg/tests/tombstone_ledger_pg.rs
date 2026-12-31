//! 墓標の台帳の PostgreSQL 参照実装の採番と追記（TASK-616 4/8。AUDB-68）。Docker が要るので `#[ignore]`。
//! `SET ROLE` と 1 つのインスタンスでの確かめは、主体の分離・別インスタンス・複製の証明にならない。
//! 合格は組込み先の合格に数えず、AUDB-68・ORST-3 の確定にならない（ACPT-7）。出力は件数・SQLSTATE・制約名だけ（SECR-23）。

use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::time::Duration;

use fandhe_auth_adapter_pg::{PgTombstoneLedger, install_tombstone_ledger_schema};
use fandhe_auth_core::db_contract::{
    LedgerActor, LedgerChange, LedgerEntryKind, LedgerHead, LedgerPage, LedgerSeq, LedgerWriterId,
    NewLedgerEntry, PrincipalId, StoreError, TombstoneLedger,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig, RunningHarness};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

/// 2 つの書き手がそれぞれ追記する件数。試験の条件で、要件の値ではない。
const PER_WRITER: usize = 100;

const APPEND_SQL: &str = "SELECT seq FROM public.append_tombstone_ledger(\
    'principal_deletion', 'principal', '\\x01'::bytea, 'principal', '\\x01'::bytea, 0, NULL)";
const LOCK_WAITERS: &str = "SELECT count(*) FROM pg_stat_activity \
    WHERE wait_event_type = 'Lock' AND query LIKE '%append_tombstone_ledger%' \
    AND pid <> pg_backend_pid()";
const COUNT: &str = "SELECT count(*) FROM public.tombstone_ledger_records";
const COUNTER: &str = "SELECT last_seq FROM public.tombstone_ledger_counter";

async fn connect() -> (RunningHarness, PgConnectOptions, PgPool) {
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
    let pool = pool(&opts).await;
    install_tombstone_ledger_schema(&pool)
        .await
        .expect("schema");
    (running, opts, pool)
}

async fn pool(opts: &PgConnectOptions) -> PgPool {
    PgPoolOptions::new()
        .max_connections(4)
        .connect_with(opts.clone())
        .await
        .expect("connect")
}

fn entry(n: u8) -> NewLedgerEntry {
    let id = PrincipalId::new(vec![n; 16]).expect("principal");
    NewLedgerEntry::new(
        LedgerChange::principal_deletion(id.clone()),
        LedgerActor::Principal(id),
        i64::from(n),
        LedgerWriterId::new([n; 16]),
    )
    .expect("entry")
}

fn limit(n: u32) -> NonZeroU32 {
    NonZeroU32::new(n).expect("limit")
}

async fn counter(pool: &PgPool) -> i64 {
    sqlx::query_scalar(COUNTER)
        .fetch_one(pool)
        .await
        .expect("counter")
}

async fn count(pool: &PgPool) -> i64 {
    sqlx::query_scalar(COUNT)
        .fetch_one(pool)
        .await
        .expect("count")
}

async fn exec(pool: &PgPool, sql: &'static str) {
    sqlx::query(sql).execute(pool).await.expect("statement");
}

/// 拒否された文の SQLSTATE と制約名。成功したら失敗にする。
async fn denial(pool: &PgPool, sql: &'static str) -> (String, Option<String>) {
    match sqlx::query(sql).execute(pool).await {
        Err(sqlx::Error::Database(e)) => (
            e.code().unwrap_or_default().into_owned(),
            e.constraint().map(str::to_owned),
        ),
        Err(_) => panic!("not a database error"),
        Ok(_) => panic!("statement succeeded"),
    }
}

async fn append_many(store: PgTombstoneLedger, n: u8) -> Vec<(i64, u8)> {
    let mut out = Vec::new();
    for _ in 0..PER_WRITER {
        let receipt = store.append_ledger_entry(&entry(n)).await.expect("append");
        let seq = receipt.seq();
        out.push((seq.get(), n));
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn appends_are_numbered_once_and_read_back_in_order() {
    let (running, opts, admin) = connect().await;
    let store = PgTombstoneLedger::new(admin.clone());
    assert_eq!(store.ledger_head().await.map(|h| h.last()), Ok(None));
    let id = store.ledger_head().await.expect("head").ledger();
    let empty = store.read_ledger_records_after(None, limit(10)).await;
    assert_eq!(empty, Ok(LedgerPage::new(id, Vec::new())));

    for n in 1..=3u8 {
        let receipt = store.append_ledger_entry(&entry(n)).await.expect("append");
        let seq = receipt.seq();
        assert_eq!(seq.get(), i64::from(n));
    }
    assert_eq!(
        store.ledger_head().await.map(|h| h.last()),
        Ok(LedgerSeq::new(3))
    );
    let all = store
        .read_ledger_records_after(None, limit(10))
        .await
        .expect("read")
        .into_records();
    assert_eq!(all.len(), 3);
    for (record, n) in all.iter().zip(1..=3u8) {
        let sent = entry(n);
        assert_eq!(record.seq().get(), i64::from(n));
        assert_eq!(record.kind(), LedgerEntryKind::PrincipalDeletion);
        assert_eq!(record.target(), sent.target());
        assert_eq!(record.actor(), Some(sent.actor()));
        assert_eq!(record.at_ms(), sent.at_ms());
        assert_eq!(record.writer(), Some(sent.writer()));
    }
    let middle = store
        .read_ledger_records_after(LedgerSeq::new(1), limit(1))
        .await
        .expect("read");
    assert_eq!(middle.ledger(), id);
    assert_eq!(middle.records(), &all[1..2]);
    let end = store
        .read_ledger_records_after(LedgerSeq::new(3), limit(10))
        .await;
    assert_eq!(end, Ok(LedgerPage::new(id, Vec::new())));

    // DDL を適用し直しても番号は戻らない。
    install_tombstone_ledger_schema(&admin)
        .await
        .expect("schema again");
    assert_eq!(
        store.ledger_head().await,
        Ok(LedgerHead::new(id, LedgerSeq::new(3)))
    );
    // `ledger_head` は記録の表を読むので、採番の行も直接確かめる。
    let counter: i64 = sqlx::query_scalar(COUNTER)
        .fetch_one(&admin)
        .await
        .expect("counter");
    assert_eq!(counter, 3);

    // 別々のプール 2 つから同時に追記する。
    let a = tokio::spawn(append_many(PgTombstoneLedger::new(pool(&opts).await), 11));
    let b = tokio::spawn(append_many(PgTombstoneLedger::new(pool(&opts).await), 12));
    let mut returned = a.await.expect("writer a");
    returned.extend(b.await.expect("writer b"));
    let distinct: BTreeSet<i64> = returned.iter().map(|r| r.0).collect();
    assert_eq!(distinct.len(), 2 * PER_WRITER);
    let records = store
        .read_ledger_records_after(LedgerSeq::new(3), limit(1000))
        .await
        .expect("read")
        .into_records();
    let stored: Vec<(i64, u8)> = records
        .iter()
        .map(|r| (r.seq().get(), u8::try_from(r.at_ms()).expect("at")))
        .collect();
    returned.sort_unstable();
    assert_eq!(stored, returned);
    println!(
        "concurrent: returned={} distinct={}",
        returned.len(),
        distinct.len()
    );

    // 採番したまま commit しない書き手がいる間は次の追記が待ち、巻き戻すと記録は残らない。
    let before = count(&admin).await;
    let mut tx = admin.begin().await.expect("begin");
    let held: i64 = sqlx::query_scalar(APPEND_SQL)
        .fetch_one(&mut *tx)
        .await
        .expect("held append");
    let other = PgTombstoneLedger::new(pool(&opts).await);
    let waiting = tokio::spawn(async move { other.append_ledger_entry(&entry(13)).await });
    let watcher = pool(&opts).await;
    let mut waiters = 0i64;
    for _ in 0..200 {
        waiters = sqlx::query_scalar(LOCK_WAITERS)
            .fetch_one(&watcher)
            .await
            .expect("waiters");
        if waiters > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(waiters, 1);
    assert!(!waiting.is_finished());
    tx.rollback().await.expect("rollback");
    let seq = waiting.await.expect("join").expect("append after rollback");
    assert_eq!(seq.seq().get(), held);
    assert_eq!(count(&admin).await, before + 1);
    admin.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn broken_counter_and_foreign_rows_fail_closed() {
    let (running, _, admin) = connect().await;
    let store = PgTombstoneLedger::new(admin.clone());
    for n in 1..=2u8 {
        store.append_ledger_entry(&entry(n)).await.expect("append");
    }
    let before = store
        .read_ledger_records_after(None, limit(10))
        .await
        .expect("read")
        .into_records();

    // 管理の主体が番号を巻き戻すと一意制約が止め、既存の行は変わらない。
    exec(
        &admin,
        "UPDATE public.tombstone_ledger_counter SET last_seq = 0",
    )
    .await;
    assert_eq!(
        store.append_ledger_entry(&entry(3)).await,
        Err(StoreError::Unknown)
    );
    let kept = store.read_ledger_records_after(None, limit(10)).await;
    assert_eq!(kept.map(LedgerPage::into_records), Ok(before));
    let duplicate = "INSERT INTO public.tombstone_ledger_records \
        (seq, kind, target_kind, target_id, at_ms) VALUES (1, 'x', 'y', '\\x01', 0)";
    let (code, constraint) = denial(&admin, duplicate).await;
    println!("duplicate: sqlstate={code} constraint={constraint:?}");
    assert_eq!(code, "23505");
    assert_eq!(
        constraint.as_deref(),
        Some("tombstone_ledger_records_seq_key")
    );

    exec(
        &admin,
        "UPDATE public.tombstone_ledger_counter SET last_seq = 9223372036854775807",
    )
    .await;
    assert_eq!(
        store.append_ledger_entry(&entry(3)).await,
        Err(StoreError::Unknown)
    );
    exec(&admin, "DELETE FROM public.tombstone_ledger_counter").await;
    assert_eq!(
        store.append_ledger_entry(&entry(3)).await,
        Err(StoreError::Unknown)
    );
    assert_eq!(count(&admin).await, 2);
    install_tombstone_ledger_schema(&admin)
        .await
        .expect("schema again");

    // 契約を通らずに足された actor の無い行は `None` で読め、知らない種類の行は読み取りを失敗させる。
    exec(
        &admin,
        "INSERT INTO public.tombstone_ledger_records (seq, kind, target_kind, target_id, at_ms) \
        VALUES (3, 'principal_deletion', 'principal', '\\x01', 0)",
    )
    .await;
    let records = store
        .read_ledger_records_after(LedgerSeq::new(2), limit(10))
        .await
        .expect("read")
        .into_records();
    assert_eq!(records.len(), 1);
    assert_eq!((records[0].actor(), records[0].writer()), (None, None));
    exec(
        &admin,
        "INSERT INTO public.tombstone_ledger_records (seq, kind, target_kind, target_id, at_ms) \
        VALUES (4, 'other', 'principal', '\\x01', 0)",
    )
    .await;
    assert_eq!(
        store.read_ledger_records_after(None, limit(10)).await,
        Err(StoreError::Unknown)
    );

    // ID の行が無い台帳は、番号も記録も返さない。入れ直すと別の ID になる。
    let id = store.ledger_head().await.expect("head").ledger();
    exec(&admin, "DELETE FROM public.tombstone_ledger_identity").await;
    assert_eq!(store.ledger_head().await, Err(StoreError::Unknown));
    for after in [None, LedgerSeq::new(4)] {
        let read = store.read_ledger_records_after(after, limit(10)).await;
        assert_eq!(read, Err(StoreError::Unknown));
    }
    // ID の行が無い追記は、番号も記録も足さない。
    let (rows, last) = (count(&admin).await, counter(&admin).await);
    let appended = store.append_ledger_entry(&entry(9)).await;
    assert_eq!(appended, Err(StoreError::Unknown));
    assert_eq!((count(&admin).await, counter(&admin).await), (rows, last));
    install_tombstone_ledger_schema(&admin)
        .await
        .expect("schema again");
    let again = store.ledger_head().await.expect("head").ledger();
    assert!(again != id, "ledger id");
    admin.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn appender_can_only_call_the_function_and_read() {
    let (running, opts, admin) = connect().await;
    for sql in [
        "CREATE ROLE fa_ledger_owner NOLOGIN",
        "CREATE ROLE fa_ledger_appender NOLOGIN",
        "CREATE ROLE fa_ledger_other NOLOGIN",
        "ALTER TABLE public.tombstone_ledger_counter OWNER TO fa_ledger_owner",
        "ALTER TABLE public.tombstone_ledger_records OWNER TO fa_ledger_owner",
        "ALTER FUNCTION public.append_tombstone_ledger(\
        text, text, bytea, text, bytea, bigint, bytea) OWNER TO fa_ledger_owner",
        "GRANT EXECUTE ON FUNCTION public.append_tombstone_ledger(\
        text, text, bytea, text, bytea, bigint, bytea) TO fa_ledger_appender",
        "GRANT SELECT ON public.tombstone_ledger_records TO fa_ledger_appender",
        "ALTER TABLE public.tombstone_ledger_identity OWNER TO fa_ledger_owner",
        "GRANT SELECT ON public.tombstone_ledger_identity TO fa_ledger_appender",
    ] {
        exec(&admin, sql).await;
    }
    let appender = role_pool(&opts, "SET ROLE fa_ledger_appender").await;
    let store = PgTombstoneLedger::new(appender.clone());
    assert_eq!(
        store
            .append_ledger_entry(&entry(1))
            .await
            .map(|r| r.seq().get()),
        Ok(1)
    );
    assert_eq!(
        store.ledger_head().await.map(|h| h.last()),
        Ok(LedgerSeq::new(1))
    );
    let read = store.read_ledger_records_after(None, limit(10)).await;
    assert_eq!(read.map(|r| r.records().len()), Ok(1));
    for sql in [
        "UPDATE public.tombstone_ledger_counter SET last_seq = 0",
        "UPDATE public.tombstone_ledger_identity SET id = id",
        "DELETE FROM public.tombstone_ledger_identity",
        "INSERT INTO public.tombstone_ledger_records (seq, kind, target_kind, target_id, at_ms) \
        VALUES (9, 'x', 'y', '\\x01', 0)",
        "UPDATE public.tombstone_ledger_records SET at_ms = 1",
        "DELETE FROM public.tombstone_ledger_records",
    ] {
        assert_eq!(denial(&appender, sql).await.0, "42501", "{sql}");
    }
    let other = role_pool(&opts, "SET ROLE fa_ledger_other").await;
    assert_eq!(denial(&other, APPEND_SQL).await.0, "42501");
    assert_eq!(
        PgTombstoneLedger::new(other.clone())
            .append_ledger_entry(&entry(2))
            .await,
        Err(StoreError::Unknown)
    );
    assert_eq!(count(&admin).await, 1);
    appender.close().await;
    other.close().await;
    admin.close().await;
    running.stop().expect("stops");
}

/// 各接続で定数の `SET ROLE` を流すプール。
async fn role_pool(opts: &PgConnectOptions, set_role: &'static str) -> PgPool {
    PgPoolOptions::new()
        .max_connections(2)
        .after_connect(move |conn, _| {
            Box::pin(async move {
                sqlx::query(set_role).execute(conn).await?;
                Ok(())
            })
        })
        .connect_with(opts.clone())
        .await
        .expect("connect as role")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb70_marks_consume_numbers_and_read_back_without_a_target() {
    let (running, _opts, admin) = connect().await;
    let store = PgTombstoneLedger::new(admin.clone());
    let mark = NewLedgerEntry::new(
        LedgerChange::automatic_mark(),
        LedgerActor::AutomaticMark,
        5,
        LedgerWriterId::new([1; 16]),
    )
    .expect("entry");
    for n in 1..=2 {
        let receipt = store.append_ledger_entry(&mark).await.expect("append");
        let seq = receipt.seq();
        assert_eq!(seq.get(), n);
    }
    let read = store
        .read_ledger_records_after(None, limit(10))
        .await
        .expect("read")
        .into_records();
    assert_eq!(read.len(), 2);
    for record in &read {
        assert_eq!(record.kind(), LedgerEntryKind::Mark);
        assert_eq!(record.target(), mark.target());
        assert_eq!(record.actor(), Some(&LedgerActor::AutomaticMark));
    }

    // 対象の無い形は `none` だけで、食い違う行は制約で拒む。
    for sql in [
        "INSERT INTO public.tombstone_ledger_records (seq, kind, target_kind, target_id, at_ms) \
        VALUES (9, 'mark', 'none', '\\x01', 0)",
        "INSERT INTO public.tombstone_ledger_records (seq, kind, target_kind, target_id, at_ms) \
        VALUES (9, 'principal_deletion', 'principal', NULL, 0)",
    ] {
        let (code, constraint) = denial(&admin, sql).await;
        assert_eq!(code, "23514");
        assert_eq!(
            constraint.as_deref(),
            Some("tombstone_ledger_records_target_check")
        );
    }
    // 印と `none` は互いの組だけ。
    for sql in [
        "INSERT INTO public.tombstone_ledger_records (seq, kind, target_kind, target_id, at_ms) \
        VALUES (9, 'mark', 'principal', '\\x01', 0)",
        "INSERT INTO public.tombstone_ledger_records (seq, kind, target_kind, target_id, at_ms) \
        VALUES (9, 'principal_deletion', 'none', NULL, 0)",
    ] {
        let (code, constraint) = denial(&admin, sql).await;
        assert_eq!(code, "23514");
        assert_eq!(
            constraint.as_deref(),
            Some("tombstone_ledger_records_mark_check")
        );
    }
    assert_eq!(count(&admin).await, 2);
    admin.close().await;
    running.stop().expect("stops");
}
