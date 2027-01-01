//! 認証 DB の 3 つの出力（ダンプ・バックアップのテキスト・復元後のダンプ）を取る部品（TASK-509。試験専用）。

use std::collections::BTreeSet;

use super::dump_catalog::{catalog_tables, containers_without_dumped_rows};
use super::idle::wait_sessions_gone;
use fandhe_auth_it_harness::{BackupHandle, DatabaseEndpoint, DumpHandle};
use sqlx::PgPool;

pub const OUTPUTS: [&str; 3] = ["db dump", "backup text", "restored dump"];

/// 認証 DB のダンプ・バックアップのテキスト・復元後のダンプ（順は `OUTPUTS`）。接続は閉じてから呼ぶ。
pub async fn outputs(
    ep: &DatabaseEndpoint,
    dump: &DumpHandle,
    backup: &BackupHandle,
) -> [Vec<u8>; 3] {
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
pub async fn catalog(pool: &PgPool) -> BTreeSet<String> {
    let hidden = containers_without_dumped_rows(pool).await;
    assert!(hidden == 0, "values outside the dumped rows: {hidden}");
    let tables = catalog_tables(pool).await;
    assert!(!tables.is_empty(), "catalog is empty");
    tables
}
