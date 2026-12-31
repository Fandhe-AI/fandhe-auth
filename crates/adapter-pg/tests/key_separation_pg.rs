//! TASK-509 (4/8): 参照実装の認証 DB に、KEK と HMAC 鍵が無い（`SECR-9`）。
//! 認証 DB 全体のダンプ・論理バックアップ・復元後のダンプを走査し、同じ DB の表に鍵を置く変異が
//! 見つかることも同じ試験で確かめる。
//!
//! ユーザーコードの鍵だけが発行の流れで実際に使った値で、ほかは DB に渡していない代役（0 件は当然の結果）。
//! 本物の保管先は確かめていない。Docker が要るので `#[ignore]`（`make it-db`）。
//! 参照実装・〔仮想〕の結果は確定に数えない（`ACPT-7`・`CG-2`）。失敗の文言は固定の語と用途の名前だけ（`SECR-23`）。
#![cfg(unix)]

mod common;

use std::collections::BTreeSet;

use common::backup_values::encoded;
use common::dump_catalog::{catalog_tables, containers_without_dumped_rows, copied_tables};
use common::idle::wait_sessions_gone;
use common::key_separation::{KeyUse, carry_user_code_key, scan_output, stand_ins};
use common::ops_run::connect;
use common::outbox_proc::unhex;
use common::storage_dump::run_all;
use fandhe_auth_adapter_pg::{
    install_audit_schema, install_pairwise_id_schema, install_signing_key_schema,
};
use fandhe_auth_it_harness::scan_registry::ValueRegistry;
use fandhe_auth_it_harness::secret_scan::{CheckedScan, Detail, Form};
use fandhe_auth_it_harness::{
    BackupHandle, Database, DatabaseConfig, DatabaseEndpoint, DumpHandle, Harness, HarnessConfig,
};
use sqlx::PgPool;

const OUTPUTS: [&str; 3] = ["db dump", "backup text", "restored dump"];

/// 認証 DB のダンプ・バックアップのテキスト・復元後のダンプ（順は `OUTPUTS`）。接続は閉じてから呼ぶ。
async fn outputs(ep: &DatabaseEndpoint, dump: &DumpHandle, backup: &BackupHandle) -> [Vec<u8>; 3] {
    wait_sessions_gone(ep).await;
    let taken = dump.plain_dump().expect("dump");
    let archive = backup.backup().expect("backup");
    let text = backup.backup_text(&archive).expect("backup text");
    wait_sessions_gone(ep).await;
    backup.restore(&archive).expect("restore");
    let restored = dump.plain_dump().expect("restored dump");
    [taken, text, restored]
}

/// 表の集合がカタログと一致し、行に値が出ない入れ物が無いことを確かめて、表の集合を返す。
async fn catalog(pool: &PgPool) -> BTreeSet<String> {
    let hidden = containers_without_dumped_rows(pool).await;
    assert!(hidden == 0, "values outside the dumped rows: {hidden}");
    let tables = catalog_tables(pool).await;
    assert!(!tables.is_empty(), "catalog is empty");
    tables
}

fn key_of(registry: &ValueRegistry, key_use: KeyUse) -> Vec<u8> {
    registry
        .entries()
        .iter()
        .find(|e| e.stage().as_str() == key_use.label())
        .and_then(|e| unhex(e.hex_value().expose()))
        .expect("key of use")
}

/// 全ての用途の鍵を、生のバイト列と base64 の文字列で同じ DB の表に置く（変異。この試験の中だけ）。
async fn store_keys_in_db(pool: &PgPool, registry: &ValueRegistry) {
    sqlx::query(concat!(
        "CREATE TABLE key_separation_mutant ",
        "(key_use text NOT NULL, as_bytes bytea NOT NULL, as_text text NOT NULL)"
    ))
    .execute(pool)
    .await
    .expect("mutant table");
    for key_use in KeyUse::ALL {
        let key = key_of(registry, key_use);
        let Ok(text) = String::from_utf8(encoded(&key, Form::Base64)) else {
            panic!("ascii");
        };
        sqlx::query(concat!(
            "INSERT INTO key_separation_mutant (key_use, as_bytes, as_text) ",
            "VALUES ($1, $2, $3)"
        ))
        .bind(key_use.label())
        .bind(key)
        .bind(text)
        .execute(pool)
        .await
        .expect("mutant row");
    }
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM key_separation_mutant")
        .fetch_one(pool)
        .await
        .expect("mutant rows");
    assert!(rows == KeyUse::ALL.len() as i64, "mutant row count");
}

fn detected(checked: &CheckedScan, key_use: KeyUse, form: Form) -> bool {
    checked.main.detections.iter().any(|d| {
        d.stage == key_use.label()
            && d.secret_kind == key_use.kind()
            && d.form == form
            && d.detail == Detail::Primary
            && !d.wrapped
    })
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn keys_are_not_stored_on_the_authentication_database_surface() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let dump = db.dump_handle();
    let backup = db.backup_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");

    let pool = connect(&ep).await;
    let flow = run_all(&pool).await;
    install_signing_key_schema(&pool)
        .await
        .expect("signing key schema");
    install_audit_schema(&pool).await.expect("audit schema");
    install_pairwise_id_schema(&pool)
        .await
        .expect("pairwise id schema");

    let others: Vec<KeyUse> = KeyUse::ALL
        .into_iter()
        .filter(|u| *u != KeyUse::UserCode)
        .collect();
    let mut registry = stand_ins(&others);
    carry_user_code_key(&mut registry, &flow.registry).expect("one used key");

    // 鍵で計算した結果は DB にある。
    let macs: i64 =
        sqlx::query_scalar("SELECT count(*) FROM device_requests WHERE user_code_hmac IS NOT NULL")
            .fetch_one(&pool)
            .await
            .expect("mac rows");
    assert!(macs > 0, "no stored mac");

    let tables = catalog(&pool).await;
    pool.close().await;
    for (label, output) in OUTPUTS.iter().zip(outputs(&ep, &dump, &backup).await) {
        assert!(copied_tables(&output) == tables, "{label}: tables differ");
        let scan = scan_output(&registry, &output).expect("readable");
        println!(
            "{label}: bytes={} value bytes={}\n{}{}",
            scan.text_bytes,
            scan.column_bytes,
            scan.text.summary(),
            scan.columns.summary()
        );
        assert!(scan.is_separated(), "{label}: not separated");
    }

    let pool = connect(&ep).await;
    store_keys_in_db(&pool, &registry).await;
    let tables = catalog(&pool).await;
    pool.close().await;
    for (label, output) in OUTPUTS.iter().zip(outputs(&ep, &dump, &backup).await) {
        assert!(copied_tables(&output) == tables, "{label}: tables differ");
        let scan = scan_output(&registry, &output).expect("readable");
        println!(
            "{label} (mutant): bytes={} value bytes={}\n{}{}",
            scan.text_bytes,
            scan.column_bytes,
            scan.text.summary(),
            scan.columns.summary()
        );
        for key_use in KeyUse::ALL {
            let name = key_use.label();
            for form in [Form::Hex, Form::Base64] {
                let found = detected(&scan.text, key_use, form);
                assert!(found, "{label}: {name} not found in the text");
            }
            for form in [Form::Raw, Form::Base64] {
                let found = detected(&scan.columns, key_use, form);
                assert!(found, "{label}: {name} not found in the columns");
            }
        }
        for checked in [&scan.text, &scan.columns] {
            assert!(checked.exit_code() == 1, "{label}: {}", checked.summary());
        }
        assert!(!scan.is_separated(), "{label}: mutant passed");
    }

    let (_, stopped) = running.stop_with(|| ());
    stopped.expect("stops");
}
