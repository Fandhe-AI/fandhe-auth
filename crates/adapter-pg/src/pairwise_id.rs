//! pairwise の `sub`・`sid` の保存の表と `PairwiseIdStore` の PostgreSQL 実装（TASK-707 2/8・3/8。AUDB-72）。
//! 試験専用で、本番の DB 実装・migration ではない。
//!
//! 組ごとの一意は DB の一意制約で守る（AUDB-2）。一意の鍵に区分を含め、別の単位に同じ値を返さない（CLM-7）。
//! 鍵の列を `NOT NULL` にするのは、`UNIQUE` が NULL 同士を別の値と扱うため。
//! sector の無いクライアントは `client_id_deemed` と `sector = client_id` で表す（CLM-9）。
//! 読み出しは組の完全一致だけで、逆引き・一覧・外へ返す口は置かない（AAUD-42・CLM-41）。更新・削除もしない。
//! この実装の合格は組込み先の合格に数えず、AUDB-72 を確定にしない（ACPT-7）。

use std::fmt;
use std::future::Future;

use fandhe_auth_core::db_contract::{
    ObtainOutcome, ObtainedSid, ObtainedSub, PairwiseIdStore, PairwiseSectorKind, PairwiseSid,
    PairwiseSidKey, PairwiseSub, PairwiseSubKey, SidLineageKind, StoreError,
};
use sqlx::PgPool;

use crate::credential::classify_sqlx;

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

/// 重複なら何もしない 1 文の書き込み（AUDB-2）。行が返るのは自分が保存したときだけ。
const INSERT_SUB: &str = "INSERT INTO pairwise_subs \
    (principal_id, sector_kind, sector, sub, stored_at_ms) VALUES ($1, $2, $3, $4, $5) \
    ON CONFLICT ON CONSTRAINT pairwise_subs_principal_sector_key DO NOTHING RETURNING sub";

const READ_SUB: &str = "SELECT sub FROM pairwise_subs \
    WHERE principal_id = $1 AND sector_kind = $2 AND sector = $3";

const INSERT_SID: &str = "INSERT INTO pairwise_sids \
    (lineage_kind, lineage_id, client_id, sid, stored_at_ms) VALUES ($1, $2, $3, $4, $5) \
    ON CONFLICT ON CONSTRAINT pairwise_sids_lineage_client_key DO NOTHING RETURNING sid";

const READ_SID: &str = "SELECT sid FROM pairwise_sids \
    WHERE lineage_kind = $1 AND lineage_id = $2 AND client_id = $3";

/// 未知の区分は `None`（呼び出し側は SQL を送らない）。
fn sector_kind_column(kind: PairwiseSectorKind) -> Option<&'static str> {
    match kind {
        PairwiseSectorKind::Registered => Some("registered"),
        PairwiseSectorKind::ClientIdDeemed => Some("client_id_deemed"),
        _ => None,
    }
}

/// 未知の区分は `None`（呼び出し側は SQL を送らない）。
fn lineage_kind_column(kind: SidLineageKind) -> Option<&'static str> {
    match kind {
        SidLineageKind::Session => Some("session"),
        SidLineageKind::AgentRegistration => Some("agent_registration"),
        _ => None,
    }
}

/// `sub` の鍵の列の値。
struct SubColumns {
    principal: Vec<u8>,
    kind: &'static str,
    sector: String,
}

impl SubColumns {
    fn of(key: &PairwiseSubKey) -> Option<Self> {
        Some(Self {
            principal: key.principal().as_bytes().to_vec(),
            kind: sector_kind_column(key.sector().kind())?,
            sector: key.sector().as_str().to_owned(),
        })
    }
}

/// `sid` の鍵の列の値。
struct SidColumns {
    kind: &'static str,
    lineage: Vec<u8>,
    client: String,
}

impl SidColumns {
    fn of(key: &PairwiseSidKey) -> Option<Self> {
        Some(Self {
            kind: lineage_kind_column(key.lineage().kind())?,
            lineage: key.lineage().as_bytes().to_vec(),
            client: key.client().as_str().to_owned(),
        })
    }
}

/// 保存値は型の制約を通し直し、通らなければ成功にしない。
fn stored_sub(value: String) -> Result<PairwiseSub, StoreError> {
    PairwiseSub::new(value).ok_or(StoreError::Unknown)
}

fn stored_sid(value: String) -> Result<PairwiseSid, StoreError> {
    PairwiseSid::new(value).ok_or(StoreError::Unknown)
}

async fn read_sub(pool: &PgPool, key: &SubColumns) -> Result<Option<PairwiseSub>, StoreError> {
    let value: Option<String> = sqlx::query_scalar(READ_SUB)
        .bind(&key.principal)
        .bind(key.kind)
        .bind(&key.sector)
        .fetch_optional(pool)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    value.map(stored_sub).transpose()
}

async fn read_sid(pool: &PgPool, key: &SidColumns) -> Result<Option<PairwiseSid>, StoreError> {
    let value: Option<String> = sqlx::query_scalar(READ_SID)
        .bind(key.kind)
        .bind(&key.lineage)
        .bind(&key.client)
        .fetch_optional(pool)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    value.map(stored_sid).transpose()
}

/// 参照実装。書き込みは自動 commit の 1 文で、組が保存済みのときだけ読み取りの 1 文が続く。
///
/// 読み返しは別の文なので、既定の分離レベル（READ COMMITTED）では競合の勝者の行が見える。
pub struct PgPairwiseIdStore {
    pool: PgPool,
}

impl PgPairwiseIdStore {
    /// 接続プールから作る。
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl fmt::Debug for PgPairwiseIdStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgPairwiseIdStore(..)")
    }
}

impl PairwiseIdStore for PgPairwiseIdStore {
    fn obtain_pairwise_sub(
        &self,
        key: &PairwiseSubKey,
        candidate: &PairwiseSub,
        at_ms: i64,
    ) -> impl Future<Output = Result<ObtainedSub, StoreError>> + Send {
        let pool = self.pool.clone();
        let columns = SubColumns::of(key);
        let candidate = candidate.as_str().to_owned();
        async move {
            let key = columns.ok_or(StoreError::Unknown)?;
            let inserted: Option<String> = sqlx::query_scalar(INSERT_SUB)
                .bind(&key.principal)
                .bind(key.kind)
                .bind(&key.sector)
                .bind(candidate)
                .bind(at_ms)
                .fetch_optional(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            if let Some(value) = inserted {
                return Ok(ObtainedSub::new(
                    stored_sub(value)?,
                    ObtainOutcome::Inserted,
                ));
            }
            // 0 行は保存済み。読めなければ候補を返さず成否不明にする（AUDB-28）。
            let sub = read_sub(&pool, &key).await?.ok_or(StoreError::Unknown)?;
            Ok(ObtainedSub::new(sub, ObtainOutcome::AlreadyStored))
        }
    }

    fn find_pairwise_sub(
        &self,
        key: &PairwiseSubKey,
    ) -> impl Future<Output = Result<Option<PairwiseSub>, StoreError>> + Send {
        let pool = self.pool.clone();
        let columns = SubColumns::of(key);
        async move { read_sub(&pool, &columns.ok_or(StoreError::Unknown)?).await }
    }

    fn obtain_pairwise_sid(
        &self,
        key: &PairwiseSidKey,
        candidate: &PairwiseSid,
        at_ms: i64,
    ) -> impl Future<Output = Result<ObtainedSid, StoreError>> + Send {
        let pool = self.pool.clone();
        let columns = SidColumns::of(key);
        let candidate = candidate.as_str().to_owned();
        async move {
            let key = columns.ok_or(StoreError::Unknown)?;
            let inserted: Option<String> = sqlx::query_scalar(INSERT_SID)
                .bind(key.kind)
                .bind(&key.lineage)
                .bind(&key.client)
                .bind(candidate)
                .bind(at_ms)
                .fetch_optional(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            if let Some(value) = inserted {
                return Ok(ObtainedSid::new(
                    stored_sid(value)?,
                    ObtainOutcome::Inserted,
                ));
            }
            // 0 行は保存済み。読めなければ候補を返さず成否不明にする（AUDB-28）。
            let sid = read_sid(&pool, &key).await?.ok_or(StoreError::Unknown)?;
            Ok(ObtainedSid::new(sid, ObtainOutcome::AlreadyStored))
        }
    }

    fn find_pairwise_sid(
        &self,
        key: &PairwiseSidKey,
    ) -> impl Future<Output = Result<Option<PairwiseSid>, StoreError>> + Send {
        let pool = self.pool.clone();
        let columns = SidColumns::of(key);
        async move { read_sid(&pool, &columns.ok_or(StoreError::Unknown)?).await }
    }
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

    #[test]
    fn inserts_do_nothing_on_the_ddl_constraint() {
        for (insert, (ddl, unique, _)) in [INSERT_SUB, INSERT_SID].into_iter().zip(tables()) {
            let name = unique.split_whitespace().nth(1).expect("constraint name");
            assert!(ddl.contains(name), "{name}");
            let clause = format!("ON CONFLICT ON CONSTRAINT {name} DO NOTHING RETURNING");
            assert!(insert.contains(&clause), "{name}");
            for banned in ["DO UPDATE", "now(", "CURRENT_TIMESTAMP"] {
                assert!(!insert.contains(banned), "{banned}");
            }
        }
    }

    #[test]
    fn statements_never_update_or_delete() {
        for sql in [INSERT_SUB, READ_SUB, INSERT_SID, READ_SID] {
            assert!(!sql.contains("UPDATE"));
            assert!(!sql.contains("DELETE"));
        }
        assert!(READ_SUB.starts_with("SELECT "));
        assert!(READ_SID.starts_with("SELECT "));
    }

    #[test]
    fn kind_columns_match_the_ddl_check_values() {
        let sector = [
            PairwiseSectorKind::Registered,
            PairwiseSectorKind::ClientIdDeemed,
        ]
        .map(|k| sector_kind_column(k).expect("known kind"));
        let list = format!("IN ('{}', '{}')", sector[0], sector[1]);
        assert!(SUBS_SCHEMA.contains(&list), "{list}");
        let lineage = [SidLineageKind::Session, SidLineageKind::AgentRegistration]
            .map(|k| lineage_kind_column(k).expect("known kind"));
        let list = format!("IN ('{}', '{}')", lineage[0], lineage[1]);
        assert!(SIDS_SCHEMA.contains(&list), "{list}");
    }

    // SECR-23: Debug は内部（プール・接続設定）を出さない固定の文字列。
    #[tokio::test]
    async fn debug_is_fixed() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy_with(sqlx::postgres::PgConnectOptions::new());
        let store = PgPairwiseIdStore::new(pool);
        assert_eq!(format!("{store:?}"), "PgPairwiseIdStore(..)");
    }
}
