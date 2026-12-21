//! TASK-518 (4/6): 監査の応答・core の誤りの見本・結果ファイルに、実行の中で作った登録簿の値を掛ける走査
//! （SECR-23・SECR-26・AAUD-30・AAUD-31）。Docker が要るので `#[ignore]`（`make it-db`）。
//! 走査は `checked_scan` だけを使う。登録簿は DB のパスワード（`DbPassword`）と、実行時の乱数 1 つ。
//! 6 種の面は揃わない（`Log`・`StubStore` はこの試験に無く、`DbDump` は TASK-510）。欠けは既知として完全一致で固定する。
//! 参照実装・〔仮想〕の実行での合格で、確定に数えない（ACPT-7）。

use std::collections::BTreeMap;
use std::path::Path;

use fandhe_auth_adapter_pg::{PgAuditStore, install_audit_schema};
use fandhe_auth_core::db_contract::{
    AuditAuthnEventId, AuditAuthnEventPair, AuditClientId, AuditIssuance, AuditKind,
    AuditSectorAuthnEventId, AuditSid, AuditStore, NewAuditEntry,
};
use fandhe_auth_it_harness::scan_registry::{RegistryKind, StageLabel, ValueRegistry};
use fandhe_auth_it_harness::secret_scan::{
    CheckedScan, ErrorSamples, RecordSamples, ScanPlan, Surface, SurfaceKind, Unscannable,
    builtin_control, checked_scan,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig, VersionInfo};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{PgPool, Row};

const ALL_KINDS: [SurfaceKind; 6] = [
    SurfaceKind::Log,
    SurfaceKind::ErrorSample,
    SurfaceKind::Audit,
    SurfaceKind::DbDump,
    SurfaceKind::ResultFile,
    SurfaceKind::StubStore,
];

fn runtime_value() -> String {
    use std::hash::{BuildHasher, Hasher};
    let h = std::collections::hash_map::RandomState::new();
    let mut s = String::new();
    for i in 0..4u64 {
        let mut x = h.build_hasher();
        x.write_u64(i);
        s.push_str(&format!("{:016x}", x.finish()));
    }
    s
}

fn entry(client: Vec<u8>) -> NewAuditEntry {
    NewAuditEntry::new(
        AuditKind::new("probe_event").expect("kind"),
        1_700_000_000_000,
    )
    .with_issuance(AuditIssuance::new(
        AuditClientId::new(client).expect("client"),
        AuditSid::new(vec![6]).expect("sid"),
        AuditAuthnEventPair::new(
            AuditAuthnEventId::new(vec![5, 4]).expect("event"),
            AuditSectorAuthnEventId::new(vec![0x5E, 1]).expect("sector"),
        ),
    ))
}

/// 表の全ての列を行ごとに JSON の文字列にして読み戻す。
async fn read_rows(pool: &PgPool) -> Vec<String> {
    sqlx::query("SELECT row_to_json(a)::text AS r FROM audit_entries a ORDER BY id")
        .fetch_all(pool)
        .await
        .expect("select")
        .iter()
        .map(|r| r.get::<String, _>("r"))
        .collect()
}

fn matches_for(c: &CheckedScan, kind: SurfaceKind) -> usize {
    let d: usize = c
        .main
        .detections
        .iter()
        .filter(|d| d.surface_kind == kind)
        .map(|d| d.matches)
        .sum();
    let j: usize = c
        .main
        .jwt
        .iter()
        .filter(|j| j.surface_kind == kind)
        .map(|j| j.matches)
        .sum();
    d + j
}

/// `post_scan` と同じ形: 登録簿を外に書いて読み戻し、6 種すべてを期待して `checked_scan` に通す。
fn scan(
    password: &str,
    value: &str,
    rows: &[String],
    errs: ErrorSamples,
    result_dir: &Path,
) -> CheckedScan {
    let stage = StageLabel::new("task518-db-run").unwrap();
    let mut reg = ValueRegistry::new();
    reg.record_bytes(RegistryKind::DbPassword, &stage, password.as_bytes())
        .unwrap();
    reg.record_bytes(RegistryKind::SessionValue, &stage, value.as_bytes())
        .unwrap();
    let file = reg.write_new(&std::env::temp_dir(), &[result_dir]).unwrap();
    let read = ValueRegistry::read_from(file.path()).unwrap();
    let mut audit = RecordSamples::audit();
    for r in rows {
        audit.push_field("audit_row", r);
    }
    let surfaces = vec![
        audit.into_surface(),
        errs.into_surface(),
        Surface::dir(SurfaceKind::ResultFile, result_dir),
    ];
    let plan = ScanPlan {
        expected_stages: vec![stage],
        expected_surfaces: ALL_KINDS.to_vec(),
        registry_path: Some(file.path().to_path_buf()),
    };
    let out = checked_scan(&read, &plan, &surfaces, &builtin_control());
    file.close().unwrap();
    out
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn secr26_task518_db_surfaces_scan_with_run_registry() {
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
        .max_connections(2)
        .connect_with(opts.clone())
        .await
        .expect("connect");
    install_audit_schema(&pool).await.expect("schema");
    let store = PgAuditStore::new(pool.clone());
    let value = runtime_value();

    // 実行で実際に返る core の誤り（閉じた pool への追記）。範囲は `StoreError` に限る。
    let closed = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .expect("connect");
    let closed_store = PgAuditStore::new(closed.clone());
    closed.close().await;
    let store_err = closed_store
        .append_audit_entry(&entry(vec![1, 2, 3]))
        .await
        .expect_err("closed pool must fail");
    let errs = |extra: Option<&str>| {
        let mut e = ErrorSamples::new();
        e.push_debug(&store_err);
        if let Some(x) = extra {
            e.push_display(&format!("failed with {x}"));
        }
        e
    };

    // 結果ファイル（実行の記録）。値は入らない。
    let result_dir =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("task518-db-{}", std::process::id()));
    running
        .run_record(VersionInfo::detect().expect("version"))
        .expect("record")
        .write_new(&result_dir)
        .expect("write record");

    // 植えない構成: 値を含まない行だけ。一致 0 件で、検査不能は既知の欠け 3 件（Log・DbDump・StubStore）に完全一致。
    assert_eq!(
        store.append_audit_entry(&entry(vec![9, 9, 9])).await,
        Ok(())
    );
    let rows = read_rows(&pool).await;
    assert_eq!(rows.len(), 1);
    let out = scan(ep.password.expose(), &value, &rows, errs(None), &result_dir);
    assert!(out.controls.passed(), "controls did not pass");
    assert!(out.main.total_matches() == 0, "registered value was found");
    let known: BTreeMap<Unscannable, usize> =
        [(Unscannable::MissingSurfaceKind, 3)].into_iter().collect();
    assert!(out.main.unscannable == known, "unscannable set changed");
    assert!(out.exit_code() == 2, "unscannable was hidden");

    // 植えた構成（Audit）: 登録した値を監査の列に入れると Audit だけで当たる。
    assert_eq!(
        store
            .append_audit_entry(&entry(value.as_bytes().to_vec()))
            .await,
        Ok(())
    );
    let rows = read_rows(&pool).await;
    let out = scan(ep.password.expose(), &value, &rows, errs(None), &result_dir);
    assert!(out.controls.passed(), "controls did not pass");
    assert!(out.exit_code() == 1, "planted audit value was not reported");
    assert!(matches_for(&out, SurfaceKind::Audit) > 0, "no audit match");
    for k in ALL_KINDS.into_iter().filter(|k| *k != SurfaceKind::Audit) {
        assert!(matches_for(&out, k) == 0, "match in another kind");
    }

    // 植えた構成（ErrorSample）: 誤りの見本に値が出れば当たる。
    let rows = vec!["{\"id\":1}".to_owned()];
    let out = scan(
        ep.password.expose(),
        &value,
        &rows,
        errs(Some(&value)),
        &result_dir,
    );
    assert!(out.controls.passed(), "controls did not pass");
    assert!(out.exit_code() == 1, "planted error value was not reported");
    assert!(
        matches_for(&out, SurfaceKind::ErrorSample) > 0,
        "no error match"
    );
    assert!(matches_for(&out, SurfaceKind::Audit) == 0, "match in audit");

    let _ = std::fs::remove_dir_all(&result_dir);
    running.stop().expect("stop");
}
