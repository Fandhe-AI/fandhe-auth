//! TASK-510 (5/8): 論理バックアップの取得とリストアで、認証 DB が取得した時点の状態に戻る（SECR-6・SECR-24）。
//!
//! Docker が要るので `#[ignore]`（`make it-db`）。手順の確認で、走査の合格ではない。
//! 参照実装・〔仮想〕の結果は確定に数えない（ACPT-7・CG-2）。失敗の文言は件数と固定の語だけ（SECR-23）。

mod common;

use common::dump_lines::differing_lines;
use common::idle::wait_sessions_gone;
use common::rand_secret;
use fandhe_auth_it_harness::{
    Database, DatabaseConfig, DatabaseEndpoint, DumpError, DumpHandle, Harness, HarnessConfig,
};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

async fn connect(ep: &DatabaseEndpoint) -> PgPool {
    let opts = PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(&ep.dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require);
    PgPoolOptions::new()
        .max_connections(2)
        .connect_with(opts)
        .await
        .expect("connect")
}

fn plain(dump: &DumpHandle) -> Vec<u8> {
    dump.plain_dump().expect("dump")
}

/// 所有者と権限。`plain_dump` は `--no-owner --no-privileges` で比較に出ないので、SQL で読む。
/// 並びは、表の所有者、付与した SELECT、付与していない INSERT、DB 単位で付与した CREATE。
async fn access(pool: &PgPool) -> (String, bool, bool, bool) {
    sqlx::query_as(concat!(
        "SELECT tableowner::text, ",
        "has_table_privilege('backup_reader', 'public.backup_probe', 'SELECT'), ",
        "has_table_privilege('backup_reader', 'public.backup_probe', 'INSERT'), ",
        "has_database_privilege('backup_reader', current_database(), 'CREATE') ",
        "FROM pg_tables WHERE schemaname = 'public' AND tablename = 'backup_probe'",
    ))
    .fetch_one(pool)
    .await
    .expect("access")
}

async fn run(pool: &PgPool, sql: &'static str) {
    sqlx::query(sql).execute(pool).await.expect("sql");
}

async fn insert(pool: &PgPool, sql: &'static str) {
    sqlx::query(sql)
        .bind(rand_secret())
        .execute(pool)
        .await
        .expect("insert");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn restore_returns_the_database_to_the_backup() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let dump = db.dump_handle();
    let backup = db.backup_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");

    let pool = connect(&ep).await;
    for sql in [
        "CREATE TABLE public.backup_probe (v text)",
        "CREATE SCHEMA backup_other",
        "CREATE TABLE backup_other.backup_probe (v text)",
        "CREATE SEQUENCE public.backup_seq",
        "CREATE ROLE backup_owner NOLOGIN",
        "CREATE ROLE backup_reader NOLOGIN",
        "ALTER TABLE public.backup_probe OWNER TO backup_owner",
        "GRANT SELECT ON public.backup_probe TO backup_reader",
        "GRANT CREATE ON DATABASE postgres TO backup_reader",
    ] {
        run(&pool, sql).await;
    }
    insert(&pool, "INSERT INTO public.backup_probe (v) VALUES ($1)").await;
    insert(
        &pool,
        "INSERT INTO backup_other.backup_probe (v) VALUES ($1)",
    )
    .await;
    insert(&pool, "SELECT lo_from_bytea(0, convert_to($1, 'UTF8'))").await;
    run(&pool, "SELECT setval('public.backup_seq', 41)").await;

    let granted = ("backup_owner".to_owned(), true, false, true);
    assert!(access(&pool).await == granted, "access before the backup");

    let taken = plain(&dump);
    let archive = backup.backup().expect("backup");
    let text = backup.backup_text(&archive).expect("backup text");
    for line in [
        &b"COPY public.backup_probe (v) FROM stdin;"[..],
        b"COPY backup_other.backup_probe (v) FROM stdin;",
        b"ALTER TABLE public.backup_probe OWNER TO backup_owner;",
        b"GRANT SELECT ON TABLE public.backup_probe TO backup_reader;",
    ] {
        assert!(
            text.split(|c| *c == b'\n').any(|l| l == line),
            "backup text lacks an expected line"
        );
    }

    // 取得の後の変更。
    for sql in [
        "DELETE FROM public.backup_probe",
        "CREATE TABLE public.backup_later (v text)",
        "SELECT setval('public.backup_seq', 99)",
        "SELECT lo_unlink(oid) FROM pg_largeobject_metadata",
    ] {
        run(&pool, sql).await;
    }
    insert(
        &pool,
        "INSERT INTO backup_other.backup_probe (v) VALUES ($1)",
    )
    .await;
    let changed = plain(&dump);
    assert!(
        differing_lines(&changed, &taken) != 0,
        "change is not visible in the dump"
    );

    // 接続が残ったままでは戻せず、DB は元のまま読める。
    assert!(
        backup.restore(&archive) == Err(DumpError::Failed),
        "restore with an open session"
    );
    assert!(
        differing_lines(&plain(&dump), &changed) == 0,
        "failed restore changed the database"
    );
    run(&pool, "SELECT 1").await;
    pool.close().await;

    wait_sessions_gone(&ep).await;
    backup.restore(&archive).expect("restore");
    assert!(
        differing_lines(&plain(&dump), &taken) == 0,
        "restored database differs"
    );
    // 所有者と表の権限は戻り、DB 単位の権限は戻らない（手順の限界）。
    let pool = connect(&ep).await;
    let restored = ("backup_owner".to_owned(), true, false, false);
    assert!(access(&pool).await == restored, "access after the restore");
    pool.close().await;

    // 途切れたバックアップは誤りで、その後も正しいバックアップで戻せる。
    let cut = &archive[..archive.len() / 2];
    assert!(
        backup.backup_text(cut) == Err(DumpError::Failed),
        "cut text"
    );
    // 途中で失敗させる復元なので、直前の接続の残りで先に拒まれないようにする。
    wait_sessions_gone(&ep).await;
    assert!(backup.restore(cut) == Err(DumpError::Failed), "cut restore");
    wait_sessions_gone(&ep).await;
    backup.restore(&archive).expect("restore after a failure");
    assert!(
        differing_lines(&plain(&dump), &taken) == 0,
        "database differs after the retry"
    );

    let (_, stopped) = running.stop_with(|| ());
    stopped.expect("stops");
    assert!(backup.backup() == Err(DumpError::NotRunning), "backup");
    assert!(
        backup.backup_text(&archive) == Err(DumpError::NotRunning),
        "backup text"
    );
    assert!(
        backup.restore(&archive) == Err(DumpError::NotRunning),
        "restore"
    );
}
