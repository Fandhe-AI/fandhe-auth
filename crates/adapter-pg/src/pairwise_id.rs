//! pairwise の `sub`・`sid` の保存の表（TASK-707 2/8。AUDB-72）。試験専用で、本番の DB 実装・migration ではない。
//!
//! 組ごとの一意は DB の一意制約で守る（AUDB-2）。一意の鍵に区分を含め、別の単位に同じ値を返さない（CLM-7）。
//! 鍵の列を `NOT NULL` にするのは、`UNIQUE` が NULL 同士を別の値と扱うため。
//! sector の無いクライアントは `client_id_deemed` と `sector = client_id` で表す（CLM-9）。
//! 読み出し・逆引き・一覧の口は置かない（AAUD-42）。
//! この表の合格は組込み先の合格に数えず、AUDB-72 を確定にしない（ACPT-7）。

use sqlx::PgPool;

/// 本人と sector の組ごとの `sub`。
pub(crate) const SUBS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS pairwise_subs (\
    principal_id bytea NOT NULL CHECK (octet_length(principal_id) > 0), \
    sector_kind text COLLATE \"C\" NOT NULL CHECK (sector_kind IN ('registered', 'client_id_deemed')), \
    sector text COLLATE \"C\" NOT NULL CHECK (length(sector) > 0), \
    sub text COLLATE \"C\" NOT NULL CHECK (length(sub) > 0), \
    stored_at_ms bigint NOT NULL, \
    CONSTRAINT pairwise_subs_principal_sector_key UNIQUE (principal_id, sector_kind, sector))";

/// 系譜と `client_id` の組ごとの `sid`。
pub(crate) const SIDS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS pairwise_sids (\
    lineage_kind text COLLATE \"C\" NOT NULL CHECK (lineage_kind IN ('session', 'agent_registration')), \
    lineage_id bytea NOT NULL CHECK (octet_length(lineage_id) > 0), \
    client_id text COLLATE \"C\" NOT NULL CHECK (length(client_id) > 0), \
    sid text COLLATE \"C\" NOT NULL CHECK (length(sid) > 0), \
    stored_at_ms bigint NOT NULL, \
    CONSTRAINT pairwise_sids_lineage_client_key UNIQUE (lineage_kind, lineage_id, client_id))";

/// 表を作る。試験の準備専用で migration ではない（本番の migration は組込み先）。
pub async fn install_pairwise_id_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    for ddl in [SUBS_SCHEMA, SIDS_SCHEMA] {
        sqlx::query(ddl).execute(pool).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (DDL, 一意の制約, 列の名前)。
    fn tables() -> [(&'static str, &'static str, [&'static str; 5]); 2] {
        [
            (
                SUBS_SCHEMA,
                "CONSTRAINT pairwise_subs_principal_sector_key UNIQUE (principal_id, sector_kind, sector)",
                [
                    "principal_id",
                    "sector_kind",
                    "sector",
                    "sub",
                    "stored_at_ms",
                ],
            ),
            (
                SIDS_SCHEMA,
                "CONSTRAINT pairwise_sids_lineage_client_key UNIQUE (lineage_kind, lineage_id, client_id)",
                [
                    "lineage_kind",
                    "lineage_id",
                    "client_id",
                    "sid",
                    "stored_at_ms",
                ],
            ),
        ]
    }

    #[test]
    fn each_table_has_exactly_one_named_unique_key() {
        for (ddl, unique, _) in tables() {
            assert!(ddl.contains(unique), "{unique}");
            assert_eq!(ddl.matches("UNIQUE").count(), 1, "{unique}");
            for banned in ["PRIMARY KEY", "REFERENCES", "DEFAULT", "now("] {
                assert!(!ddl.contains(banned), "{banned}");
            }
        }
    }

    #[test]
    fn every_column_is_not_null() {
        for (ddl, _, columns) in tables() {
            for column in columns {
                let definition = ddl
                    .split_once('(')
                    .expect("column list")
                    .1
                    .split(", ")
                    .find(|d| d.split_whitespace().next() == Some(column))
                    .unwrap_or_else(|| panic!("column missing: {column}"));
                // `CHECK ... IN ('a', 'b')` の中で切れても、`NOT NULL` は切れ目より前にある。
                assert!(definition.contains(" NOT NULL"), "{column}");
            }
        }
    }

    #[test]
    fn kind_columns_accept_only_the_two_known_values() {
        assert!(SUBS_SCHEMA.contains("sector_kind IN ('registered', 'client_id_deemed')"));
        assert!(SIDS_SCHEMA.contains("lineage_kind IN ('session', 'agent_registration')"));
    }
}
