//! 監査の応答の収集と走査（TASK-518 3/6。SECR-23・SECR-26・AAUD-30・AAUD-31）。Docker が要るので `#[ignore]`。
//! 実行時の乱数の値を監査の列に入れて追記し、表の行を平文で読み戻して `RecordSamples::audit` へ渡す。
//! `ReadBackAuditEntry` の `Debug` は値を伏せるので使わない。参照実装での合格で、確定に数えない（ACPT-7）。

use fandhe_auth_adapter_pg::{PgAuditStore, install_audit_schema};
use fandhe_auth_core::db_contract::{
    AuditAuthnEventId, AuditAuthnEventPair, AuditClientId, AuditConfirmation, AuditConfirmationId,
    AuditConfirmationMethod, AuditIssuance, AuditKind, AuditSectorAuthnEventId, AuditSid,
    AuditStore, NewAuditEntry,
};
use fandhe_auth_it_harness::scan_registry::{RegistryKind, StageLabel, ValueRegistry};
use fandhe_auth_it_harness::secret_scan::{
    RecordSamples, ScanPlan, SurfaceKind, builtin_control, checked_scan,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{PgPool, Row};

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

fn scan_exit_and_raw(secret: &str, rows: &[String]) -> (i32, usize) {
    let stage = StageLabel::new("prod").unwrap();
    let mut reg = ValueRegistry::new();
    reg.record_bytes(RegistryKind::RefreshToken, &stage, secret.as_bytes())
        .unwrap();
    let mut s = RecordSamples::audit();
    for r in rows {
        s.push_field("audit_row", r);
    }
    let plan = ScanPlan {
        expected_stages: vec![stage],
        expected_surfaces: vec![SurfaceKind::Audit],
        registry_path: None,
    };
    let c = checked_scan(&reg, &plan, &[s.into_surface()], &builtin_control());
    let hex = c
        .main
        .count_by_form(fandhe_auth_it_harness::secret_scan::Form::Hex);
    let raw = c
        .main
        .count_by_form(fandhe_auth_it_harness::secret_scan::Form::Raw);
    (c.exit_code(), hex + raw)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audit_rows_are_collected_and_scanned() {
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
        .connect_with(opts)
        .await
        .expect("connect");
    install_audit_schema(&pool).await.expect("schema");
    let store = PgAuditStore::new(pool.clone());

    // 空の表は面にしても検査不能（一致 0 件の合格にしない）。
    let secret = runtime_value();
    assert_eq!(scan_exit_and_raw(&secret, &read_rows(&pool).await).0, 2);

    // 値を入れた構成では、生か 16 進の形で 1 件以上当たる（bytea は `\x` の 16 進で出る）。
    let e = NewAuditEntry::new(
        AuditKind::new("probe_event").expect("kind"),
        1_700_000_000_000,
    )
    .with_issuance(AuditIssuance::new(
        AuditClientId::new(secret.as_bytes().to_vec()).expect("client"),
        AuditSid::new(vec![6]).expect("sid"),
        AuditAuthnEventPair::new(
            AuditAuthnEventId::new(vec![5, 4]).expect("event"),
            AuditSectorAuthnEventId::new(vec![0x5E, 1]).expect("sector"),
        ),
    ))
    .with_confirmation(AuditConfirmation::new(
        true,
        AuditConfirmationMethod::VideoCall,
        AuditConfirmationId::new("conf-1").expect("id"),
    ));
    assert_eq!(store.append_audit_entry(&e).await, Ok(()));
    let rows = read_rows(&pool).await;
    assert_eq!(rows.len(), 1);
    let (code, found) = scan_exit_and_raw(&secret, &rows);
    assert_eq!(code, 1, "inserted value was not reported");
    assert!(found > 0, "no match in raw or hex form");

    // 入れていない値の登録簿では一致 0 件。
    let other = runtime_value();
    assert_eq!(scan_exit_and_raw(&other, &rows).0, 0);

    running.stop().expect("stop");
}
