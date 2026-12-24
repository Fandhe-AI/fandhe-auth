//! TASK-510 (1/8): 試験の後処理で取った DB 全体のダンプの面に、全スキーマの表とラージオブジェクトが入る（SECR-6）。
//!
//! Docker が要るので `#[ignore]`（`make it-db`）。値を取り出せていることの陽性対照で、走査の合格ではない。
//! 参照実装・〔仮想〕の結果は確定に数えない（ACPT-7・CG-2）。失敗の文言は件数と固定の語だけ（SECR-23）。

mod common;

use std::collections::BTreeSet;

use common::rand_secret;
use fandhe_auth_it_harness::scan_registry::{RegistryKind, StageLabel, ValueRegistry};
use fandhe_auth_it_harness::secret_scan::{
    Form, ScanPlan, ScanReport, SurfaceKind, collect_db_dump, scan,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, DumpError, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

const PUBLIC: &str = "public-table";
const OTHER: &str = "other-schema";
const LARGE: &str = "large-object";

/// `COPY <schema>.<table> (` の行から表の名前だけを取る（行の中身は返さない）。
fn copied_tables(dump: &[u8]) -> BTreeSet<String> {
    String::from_utf8_lossy(dump)
        .lines()
        .filter_map(|l| l.strip_prefix("COPY "))
        .filter_map(|l| l.split_once(" (").map(|(n, _)| n.to_owned()))
        .collect()
}

fn matches(report: &ScanReport, stage: &str, form: Form) -> usize {
    report
        .detections
        .iter()
        .filter(|d| d.stage == stage && d.form == form)
        .map(|d| d.matches)
        .sum()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn post_processing_takes_every_schema_and_large_object() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let dump = db.dump_handle();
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
        .max_connections(2)
        .connect_with(opts)
        .await
        .expect("connect");

    let mut registry = ValueRegistry::new();
    let mut stages = Vec::new();
    let mut values = Vec::new();
    for name in [PUBLIC, OTHER, LARGE] {
        let stage = StageLabel::new(name).expect("stage");
        let value = rand_secret();
        registry
            .record_bytes(RegistryKind::AccessToken, &stage, value.as_bytes())
            .expect("record");
        stages.push(stage);
        values.push(value);
    }
    // 使い捨ての DB の試験専用の表にだけ入れる。
    for sql in [
        "CREATE TABLE public.dump_probe (v text)",
        "CREATE SCHEMA dump_other",
        "CREATE TABLE dump_other.dump_probe (v text)",
    ] {
        sqlx::query(sql).execute(&pool).await.expect("setup");
    }
    for (sql, value) in [
        ("INSERT INTO public.dump_probe (v) VALUES ($1)", &values[0]),
        (
            "INSERT INTO dump_other.dump_probe (v) VALUES ($1)",
            &values[1],
        ),
        (
            "SELECT lo_from_bytea(0, convert_to($1, 'UTF8'))",
            &values[2],
        ),
    ] {
        sqlx::query(sql)
            .bind(value)
            .execute(&pool)
            .await
            .expect("insert");
    }

    // 停止の前: 全スキーマの表がダンプに入っている。
    let catalog: BTreeSet<String> = sqlx::query_scalar(concat!(
        "SELECT n.nspname::text || '.' || c.relname::text FROM pg_class c ",
        "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind = 'r' ",
        "AND n.nspname <> 'information_schema' AND n.nspname !~ '^pg_'"
    ))
    .fetch_all(&pool)
    .await
    .expect("catalog")
    .into_iter()
    .collect();
    assert!(!catalog.is_empty(), "catalog is empty");
    let tables = copied_tables(&dump.plain_dump().expect("dump"));
    assert!(tables == catalog, "dump tables differ from catalog");

    // 後処理。
    pool.close().await;
    let (surface, stopped) = running.stop_with(|| collect_db_dump(&dump));
    stopped.expect("stops");
    let plan = ScanPlan {
        expected_stages: stages,
        expected_surfaces: vec![SurfaceKind::DbDump],
        registry_path: None,
    };
    let report = scan(&registry, &plan, &[surface]);
    assert!(report.unscannable_total() == 0, "unscannable surface");
    assert!(matches(&report, PUBLIC, Form::Raw) >= 1, "public row");
    assert!(matches(&report, OTHER, Form::Raw) >= 1, "other schema row");
    // ラージオブジェクトは 16 進で出る。
    assert!(matches(&report, LARGE, Form::Hex) >= 1, "large object");

    // 停止の後は取れず、検査不能になる。
    assert!(
        matches!(dump.plain_dump(), Err(DumpError::NotRunning)),
        "dump after stop"
    );
    let after = scan(&registry, &plan, &[collect_db_dump(&dump)]);
    assert!(after.exit_code() == 2, "exit code after stop");
}
