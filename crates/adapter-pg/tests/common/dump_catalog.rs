//! ダンプの表の集合とカタログを突き合わせる部品（試験専用）。

use std::collections::BTreeSet;

use super::ops_registry::table_rows;
use sqlx::PgPool;

/// `COPY` の本体を持つ表の集合。
pub fn copied_tables(dump: &[u8]) -> BTreeSet<String> {
    let rows = table_rows(dump).expect("copy blocks");
    rows.into_iter().map(|t| t.0).collect()
}

/// システム以外のスキーマの通常の表（`schema.table`）。
pub async fn catalog_tables(pool: &PgPool) -> BTreeSet<String> {
    sqlx::query_scalar(concat!(
        "SELECT n.nspname::text || '.' || c.relname::text FROM pg_class c ",
        "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind = 'r' ",
        "AND n.nspname <> 'information_schema' AND n.nspname !~ '^pg_'"
    ))
    .fetch_all(pool)
    .await
    .expect("catalog")
    .into_iter()
    .collect()
}

/// ダンプの表の行に値が出ない入れ物（マテリアライズドビュー・外部表・保存される生成列・ラージオブジェクト）の数。
pub async fn containers_without_dumped_rows(pool: &PgPool) -> i64 {
    sqlx::query_scalar(concat!(
        "SELECT count(*) + (SELECT count(*) FROM pg_largeobject_metadata) FROM pg_class c ",
        "JOIN pg_namespace n ON n.oid = c.relnamespace ",
        "LEFT JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 ",
        "AND NOT a.attisdropped AND a.attgenerated <> '' ",
        "WHERE n.nspname <> 'information_schema' AND n.nspname !~ '^pg_' ",
        "AND (c.relkind IN ('m', 'f') OR a.attname IS NOT NULL)"
    ))
    .fetch_one(pool)
    .await
    .expect("catalog")
}
