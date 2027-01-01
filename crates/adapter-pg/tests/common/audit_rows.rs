//! 監査の表の行を平文で読み戻す部品（試験専用）。

use sqlx::{PgPool, Row};

/// 表の全ての列を行ごとに JSON の文字列にして読み戻す。
pub async fn read_rows(pool: &PgPool) -> Vec<String> {
    sqlx::query("SELECT row_to_json(a)::text AS r FROM audit_entries a ORDER BY id")
        .fetch_all(pool)
        .await
        .expect("select")
        .iter()
        .map(|r| r.get::<String, _>("r"))
        .collect()
}
