//! `sub`・`sid` の保存を壊した PostgreSQL の実装（TASK-707 7/8。AUDB-72・AUDB-2・AUDB-4）。
//!
//! 変異 ID は仮称で人の確認待ち（ACPT-7）。`None` は参照実装をそのまま使う対照。
//! どの変異も DB の誤りを返さない文にする。誤りは `StoreError::Unknown` で、検知に数えない（AUDB-6）。
//! 束縛の順は全ての文で ID・区分・名前・候補・時刻。文は定数だけにする（AUDB-43）。

use std::future::Future;
use std::time::Duration;

use fandhe_auth_adapter_pg::PgPairwiseIdStore;
use fandhe_auth_core::db_contract::{
    ObtainOutcome, ObtainedSid, ObtainedSub, PairwiseIdStore, PairwiseSectorKind, PairwiseSid,
    PairwiseSidKey, PairwiseSub, PairwiseSubKey, SidLineageKind, StoreError,
};
use fandhe_auth_db_tests::contract::pairwise_id::PairwiseIdReadBack;
use sqlx::PgPool;

/// 読みと書きの間の待ち（試験の値で要件の値ではない。AUDB-23）。`Sql::gap_insert` の秒数と揃える。
const GAP: Duration = Duration::from_millis(300);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairwiseMutation {
    /// 読む文と、条件なしに上書きする文に分ける。一意の制約は残す。
    Split,
    /// 有無の確認と追加を 1 文で行う。表の一意の制約は呼び出し側が外す。
    DropUnique,
    /// 重複なら何もしないが、保存値でなく自分の候補を返す。
    OwnCandidate,
    /// 重複のとき先の値を自分の候補で上書きする。
    Overwrite,
}

impl PairwiseMutation {
    pub const ALL: [Self; 4] = [
        Self::Split,
        Self::DropUnique,
        Self::OwnCandidate,
        Self::Overwrite,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Split => "audb72-split",
            Self::DropUnique => "audb72-drop-unique",
            Self::OwnCandidate => "audb72-own-candidate",
            Self::Overwrite => "audb72-overwrite",
        }
    }

    pub fn from_label(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.label() == s)
    }
}

/// 1 つの表に対する文。
struct Sql {
    read: &'static str,
    upsert: &'static str,
    gap_insert: &'static str,
    keep_insert: &'static str,
    overwrite: &'static str,
}

const SUBS: Sql = Sql {
    read: "SELECT sub FROM pairwise_subs \
        WHERE principal_id = $1 AND sector_kind = $2 AND sector = $3",
    upsert: "INSERT INTO pairwise_subs \
        (principal_id, sector_kind, sector, sub, stored_at_ms) VALUES ($1, $2, $3, $4, $5) \
        ON CONFLICT ON CONSTRAINT pairwise_subs_principal_sector_key \
        DO UPDATE SET sub = EXCLUDED.sub",
    gap_insert: "WITH gap AS MATERIALIZED (SELECT pg_sleep(0.3)) \
        INSERT INTO pairwise_subs (principal_id, sector_kind, sector, sub, stored_at_ms) \
        SELECT $1, $2, $3, $4, $5 FROM gap WHERE NOT EXISTS (SELECT 1 FROM pairwise_subs \
        WHERE principal_id = $1 AND sector_kind = $2 AND sector = $3) RETURNING sub",
    keep_insert: "INSERT INTO pairwise_subs \
        (principal_id, sector_kind, sector, sub, stored_at_ms) VALUES ($1, $2, $3, $4, $5) \
        ON CONFLICT ON CONSTRAINT pairwise_subs_principal_sector_key DO NOTHING RETURNING sub",
    overwrite: "INSERT INTO pairwise_subs \
        (principal_id, sector_kind, sector, sub, stored_at_ms) VALUES ($1, $2, $3, $4, $5) \
        ON CONFLICT ON CONSTRAINT pairwise_subs_principal_sector_key \
        DO UPDATE SET sub = EXCLUDED.sub RETURNING (xmax = 0)",
};

const SIDS: Sql = Sql {
    read: "SELECT sid FROM pairwise_sids \
        WHERE lineage_id = $1 AND lineage_kind = $2 AND client_id = $3",
    upsert: "INSERT INTO pairwise_sids \
        (lineage_id, lineage_kind, client_id, sid, stored_at_ms) VALUES ($1, $2, $3, $4, $5) \
        ON CONFLICT ON CONSTRAINT pairwise_sids_lineage_client_key \
        DO UPDATE SET sid = EXCLUDED.sid",
    gap_insert: "WITH gap AS MATERIALIZED (SELECT pg_sleep(0.3)) \
        INSERT INTO pairwise_sids (lineage_id, lineage_kind, client_id, sid, stored_at_ms) \
        SELECT $1, $2, $3, $4, $5 FROM gap WHERE NOT EXISTS (SELECT 1 FROM pairwise_sids \
        WHERE lineage_id = $1 AND lineage_kind = $2 AND client_id = $3) RETURNING sid",
    keep_insert: "INSERT INTO pairwise_sids \
        (lineage_id, lineage_kind, client_id, sid, stored_at_ms) VALUES ($1, $2, $3, $4, $5) \
        ON CONFLICT ON CONSTRAINT pairwise_sids_lineage_client_key DO NOTHING RETURNING sid",
    overwrite: "INSERT INTO pairwise_sids \
        (lineage_id, lineage_kind, client_id, sid, stored_at_ms) VALUES ($1, $2, $3, $4, $5) \
        ON CONFLICT ON CONSTRAINT pairwise_sids_lineage_client_key \
        DO UPDATE SET sid = EXCLUDED.sid RETURNING (xmax = 0)",
};

/// 鍵の列の値。
struct Columns {
    sql: &'static Sql,
    id: Vec<u8>,
    kind: &'static str,
    name: String,
}

fn sub_columns(key: &PairwiseSubKey) -> Option<Columns> {
    let kind = match key.sector().kind() {
        PairwiseSectorKind::Registered => "registered",
        PairwiseSectorKind::ClientIdDeemed => "client_id_deemed",
        _ => return None,
    };
    Some(Columns {
        sql: &SUBS,
        id: key.principal().as_bytes().to_vec(),
        kind,
        name: key.sector().as_str().to_owned(),
    })
}

fn sid_columns(key: &PairwiseSidKey) -> Option<Columns> {
    let kind = match key.lineage().kind() {
        SidLineageKind::Session => "session",
        SidLineageKind::AgentRegistration => "agent_registration",
        _ => return None,
    };
    Some(Columns {
        sql: &SIDS,
        id: key.lineage().as_bytes().to_vec(),
        kind,
        name: key.client().as_str().to_owned(),
    })
}

fn unknown(_: sqlx::Error) -> StoreError {
    StoreError::Unknown
}

async fn read(pool: &PgPool, c: &Columns) -> Result<Option<String>, StoreError> {
    sqlx::query_scalar(c.sql.read)
        .bind(&c.id)
        .bind(c.kind)
        .bind(&c.name)
        .fetch_optional(pool)
        .await
        .map_err(unknown)
}

/// 壊した取得。戻り値は呼び出し元へ返す値と結果の種類。
async fn broken(
    pool: &PgPool,
    mutation: PairwiseMutation,
    c: Columns,
    candidate: String,
    at_ms: i64,
) -> Result<(String, ObtainOutcome), StoreError> {
    match mutation {
        PairwiseMutation::Split => {
            if let Some(stored) = read(pool, &c).await? {
                return Ok((stored, ObtainOutcome::AlreadyStored));
            }
            tokio::time::sleep(GAP).await;
            sqlx::query(c.sql.upsert)
                .bind(&c.id)
                .bind(c.kind)
                .bind(&c.name)
                .bind(&candidate)
                .bind(at_ms)
                .execute(pool)
                .await
                .map_err(unknown)?;
            Ok((candidate, ObtainOutcome::Inserted))
        }
        PairwiseMutation::DropUnique | PairwiseMutation::OwnCandidate => {
            let sql = if mutation == PairwiseMutation::DropUnique {
                c.sql.gap_insert
            } else {
                c.sql.keep_insert
            };
            let inserted: Option<String> = sqlx::query_scalar(sql)
                .bind(&c.id)
                .bind(c.kind)
                .bind(&c.name)
                .bind(&candidate)
                .bind(at_ms)
                .fetch_optional(pool)
                .await
                .map_err(unknown)?;
            if let Some(value) = inserted {
                return Ok((value, ObtainOutcome::Inserted));
            }
            let value = if mutation == PairwiseMutation::DropUnique {
                read(pool, &c).await?.ok_or(StoreError::Unknown)?
            } else {
                candidate
            };
            Ok((value, ObtainOutcome::AlreadyStored))
        }
        PairwiseMutation::Overwrite => {
            let inserted: bool = sqlx::query_scalar(c.sql.overwrite)
                .bind(&c.id)
                .bind(c.kind)
                .bind(&c.name)
                .bind(&candidate)
                .bind(at_ms)
                .fetch_one(pool)
                .await
                .map_err(unknown)?;
            let outcome = if inserted {
                ObtainOutcome::Inserted
            } else {
                ObtainOutcome::AlreadyStored
            };
            Ok((candidate, outcome))
        }
    }
}

/// 操作は `pool`、行数は書き込みと別の `admin` の接続で流す。読み取りは参照実装に委ねる。
pub struct MutantStore {
    ops: PgPairwiseIdStore,
    pool: PgPool,
    admin: PgPool,
    mutation: Option<PairwiseMutation>,
}

impl MutantStore {
    pub fn new(pool: &PgPool, admin: &PgPool, mutation: Option<PairwiseMutation>) -> Self {
        Self {
            ops: PgPairwiseIdStore::new(pool.clone()),
            pool: pool.clone(),
            admin: admin.clone(),
            mutation,
        }
    }
}

impl PairwiseIdStore for MutantStore {
    async fn obtain_pairwise_sub(
        &self,
        key: &PairwiseSubKey,
        candidate: &PairwiseSub,
        at_ms: i64,
    ) -> Result<ObtainedSub, StoreError> {
        let Some(mutation) = self.mutation else {
            return self.ops.obtain_pairwise_sub(key, candidate, at_ms).await;
        };
        let columns = sub_columns(key).ok_or(StoreError::Unknown)?;
        let candidate = candidate.as_str().to_owned();
        let (value, outcome) = broken(&self.pool, mutation, columns, candidate, at_ms).await?;
        let value = PairwiseSub::new(value).ok_or(StoreError::Unknown)?;
        Ok(ObtainedSub::new(value, outcome))
    }

    fn find_pairwise_sub(
        &self,
        key: &PairwiseSubKey,
    ) -> impl Future<Output = Result<Option<PairwiseSub>, StoreError>> + Send {
        self.ops.find_pairwise_sub(key)
    }

    async fn obtain_pairwise_sid(
        &self,
        key: &PairwiseSidKey,
        candidate: &PairwiseSid,
        at_ms: i64,
    ) -> Result<ObtainedSid, StoreError> {
        let Some(mutation) = self.mutation else {
            return self.ops.obtain_pairwise_sid(key, candidate, at_ms).await;
        };
        let columns = sid_columns(key).ok_or(StoreError::Unknown)?;
        let candidate = candidate.as_str().to_owned();
        let (value, outcome) = broken(&self.pool, mutation, columns, candidate, at_ms).await?;
        let value = PairwiseSid::new(value).ok_or(StoreError::Unknown)?;
        Ok(ObtainedSid::new(value, outcome))
    }

    fn find_pairwise_sid(
        &self,
        key: &PairwiseSidKey,
    ) -> impl Future<Output = Result<Option<PairwiseSid>, StoreError>> + Send {
        self.ops.find_pairwise_sid(key)
    }
}

async fn row_count(admin: &PgPool, sql: &'static str, c: Columns) -> Result<u64, StoreError> {
    let n: i64 = sqlx::query_scalar(sql)
        .bind(c.id)
        .bind(c.kind)
        .bind(c.name)
        .fetch_one(admin)
        .await
        .map_err(unknown)?;
    u64::try_from(n).map_err(|_| StoreError::Unknown)
}

impl PairwiseIdReadBack for MutantStore {
    async fn count_sub_rows(&self, key: &PairwiseSubKey) -> Result<u64, StoreError> {
        let sql = "SELECT count(*) FROM pairwise_subs \
            WHERE principal_id = $1 AND sector_kind = $2 AND sector = $3";
        row_count(
            &self.admin,
            sql,
            sub_columns(key).ok_or(StoreError::Unknown)?,
        )
        .await
    }

    async fn count_sid_rows(&self, key: &PairwiseSidKey) -> Result<u64, StoreError> {
        let sql = "SELECT count(*) FROM pairwise_sids \
            WHERE lineage_id = $1 AND lineage_kind = $2 AND client_id = $3";
        row_count(
            &self.admin,
            sql,
            sid_columns(key).ok_or(StoreError::Unknown)?,
        )
        .await
    }
}

/// 一意の制約を外す（試験の使い捨ての DB だけ。参照実装の表の定義は変えない）。
pub async fn drop_unique_constraints(admin: &PgPool) {
    for sql in [
        "ALTER TABLE pairwise_subs DROP CONSTRAINT pairwise_subs_principal_sector_key",
        "ALTER TABLE pairwise_sids DROP CONSTRAINT pairwise_sids_lineage_client_key",
    ] {
        sqlx::query(sql)
            .execute(admin)
            .await
            .expect("drop constraint");
    }
}

pub async fn truncate(admin: &PgPool) {
    for sql in ["TRUNCATE pairwise_subs", "TRUNCATE pairwise_sids"] {
        sqlx::query(sql).execute(admin).await.expect("truncate");
    }
}
