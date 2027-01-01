//! TASK-509 (5/8): 合成の試行の passkey の鍵が、参照実装の認証 DB・論理バックアップ・復元後の DB・DB のログ・
//! 監査の行に無い（`SECR-9`）。同じ経路に鍵を置く変異が見つかることも同じ試験で確かめる。
//!
//! 本体に鍵を読む・作る口は無く、鍵は DB にも渡していないので、変異の前の 0 件は当然の結果である。
//! 本物の主体・権限・組込み先のログは確かめていない。Docker が要るので `#[ignore]`（`make it-db`）。
//! 参照実装・〔仮想〕の結果は確定に数えない（`ACPT-7`・`CG-2`）。失敗の文言は固定の語と段の名前だけ（`SECR-23`）。
#![cfg(unix)]

mod common;

use std::time::{Duration, Instant};

use common::audit_rows::read_rows;
use common::backup_values::encoded;
use common::db_outputs::{OUTPUTS, catalog, outputs};
use common::dump_catalog::copied_tables;
use common::ops_run::connect;
use common::statement_log::{container_log, marker};
use common::storage_dump::run_all;
use common::synthetic_passkey::{
    STAGES, found, key_bytes, registry_of, scan_db_output, scan_surface,
};
use fandhe_auth_adapter_pg::{
    PgAuditStore, install_audit_schema, install_pairwise_id_schema, install_signing_key_schema,
};
use fandhe_auth_core::db_contract::{
    AuditAuthnEventId, AuditAuthnEventPair, AuditClientId, AuditIssuance, AuditKind,
    AuditSectorAuthnEventId, AuditSid, AuditStore, NewAuditEntry,
};
use fandhe_auth_it_harness::secret_scan::{Form, SurfaceKind};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

/// 文のログを有効にした 1 本だけの接続。束縛値は開発の構成の `log_parameter_max_length=0` で出ない。
async fn logged(pool: &PgPool) -> PgPool {
    let options = (*pool.connect_options())
        .clone()
        .options([("log_statement", "all")]);
    PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .expect("connect")
}

/// `marker_text` が出るまで上限付きで待ってログを返す（ログは非同期）。
async fn log_up_to(container: &str, marker_text: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let log = container_log(container);
        if log.contains(marker_text) {
            return log;
        }
        assert!(Instant::now() < deadline, "log marker not found");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn append(pool: &PgPool, client: Vec<u8>) {
    let entry = NewAuditEntry::new(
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
    ));
    let appended = PgAuditStore::new(pool.clone())
        .append_audit_entry(&entry)
        .await;
    assert!(appended.is_ok(), "audit append");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn the_synthetic_passkey_key_is_on_no_surface() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let dump = db.dump_handle();
    let backup = db.backup_handle();
    let container = format!("{}-postgres-1", db.project());
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");
    let registry = registry_of(&STAGES);

    let pool = connect(&ep).await;
    run_all(&pool).await;
    install_signing_key_schema(&pool)
        .await
        .expect("signing key schema");
    install_audit_schema(&pool).await.expect("audit schema");
    install_pairwise_id_schema(&pool)
        .await
        .expect("pairwise id schema");
    let session = logged(&pool).await;
    append(&session, b"synthetic-passkey-probe".to_vec()).await;
    marker(&session, "SELECT 1 AS syn_passkey_clean_end").await;
    session.close().await;

    // 変異の前: 5 つの面の全てに鍵が無い。
    let log = log_up_to(&container, "syn_passkey_clean_end").await;
    assert!(log.contains("INSERT INTO audit_entries"), "statement log");
    let rows = read_rows(&pool).await.join("\n");
    for (kind, surface) in [(SurfaceKind::Log, &log), (SurfaceKind::Audit, &rows)] {
        let scan = scan_surface(&registry, kind, surface.as_bytes());
        println!("bytes={}\n{}", scan.bytes, scan.checked.summary());
        assert!(scan.is_separated(), "log or audit: not separated");
    }
    let tables = catalog(&pool).await;
    pool.close().await;
    for (name, output) in OUTPUTS.iter().zip(outputs(&ep, &dump, &backup).await) {
        assert!(copied_tables(&output) == tables, "{name}: tables differ");
        let scan = scan_db_output(&registry, &output).expect("readable");
        println!(
            "{name}: bytes={} value bytes={}\n{}{}",
            scan.text_bytes,
            scan.column_bytes,
            scan.text.summary(),
            scan.columns.summary()
        );
        assert!(scan.is_separated(), "{name}: not separated");
    }

    // 変異: DB の表（この試験の中だけ）・監査の欄・DB の誤りのログに、実際の経路で鍵を置く。
    let pool = connect(&ep).await;
    sqlx::query("CREATE TABLE synthetic_passkey_mutant (as_bytes bytea, as_text text)")
        .execute(&pool)
        .await
        .expect("mutant table");
    let session = logged(&pool).await;
    for label in STAGES {
        let key = key_bytes(&registry, label);
        let text = |form| String::from_utf8(encoded(&key, form)).unwrap_or_default();
        let stored = sqlx::query("INSERT INTO synthetic_passkey_mutant VALUES ($1, $2)")
            .bind(&key)
            .bind(text(Form::Base64))
            .execute(&pool)
            .await;
        assert!(stored.is_ok(), "{label}: mutant row");
        append(&pool, key.clone()).await;
        for form in [Form::Base64, Form::Hex] {
            // 型の変換の失敗の文言に値が載る。値は SQL の文字列に組み込まない。
            let failed = sqlx::query("SELECT CAST($1::text AS integer)")
                .bind(text(form))
                .execute(&session)
                .await;
            assert!(failed.is_err(), "{label}: cast did not fail");
        }
    }
    marker(&session, "SELECT 1 AS syn_passkey_mutant_end").await;
    session.close().await;

    let log = log_up_to(&container, "syn_passkey_mutant_end").await;
    let scan = scan_surface(&registry, SurfaceKind::Log, log.as_bytes());
    println!("log (mutant):\n{}", scan.checked.summary());
    for label in STAGES {
        for form in [Form::Base64, Form::Hex] {
            assert!(found(&scan.checked, label, form), "{label}: not in the log");
        }
    }
    assert!(scan.checked.exit_code() == 1 && !scan.is_separated());
    let rows = read_rows(&pool).await.join("\n");
    let scan = scan_surface(&registry, SurfaceKind::Audit, rows.as_bytes());
    println!("audit (mutant):\n{}", scan.checked.summary());
    for label in STAGES {
        let in_audit = found(&scan.checked, label, Form::Hex);
        assert!(in_audit, "{label}: not in the audit rows");
    }
    assert!(scan.checked.exit_code() == 1 && !scan.is_separated());
    let tables = catalog(&pool).await;
    pool.close().await;
    for (name, output) in OUTPUTS.iter().zip(outputs(&ep, &dump, &backup).await) {
        assert!(copied_tables(&output) == tables, "{name}: tables differ");
        let scan = scan_db_output(&registry, &output).expect("readable");
        println!(
            "{name} (mutant):\n{}{}",
            scan.text.summary(),
            scan.columns.summary()
        );
        for label in STAGES {
            for form in [Form::Hex, Form::Base64] {
                assert!(found(&scan.text, label, form), "{name}: {label} text");
            }
            for form in [Form::Raw, Form::Base64] {
                assert!(found(&scan.columns, label, form), "{name}: {label} columns");
            }
        }
        assert!(!scan.is_separated(), "{name}: mutant passed");
    }

    let (_, stopped) = running.stop_with(|| ());
    stopped.expect("stops");
}
