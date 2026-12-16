//! 発行の記録の表を読む転送元（試験専用。TASK-482 3/8。AAUD-11）。実物の保存先・組込み先の転送元ではない（ACPT-7）。
//!
//! 2 つの `*_change_records` の `kind = 'issuance'` の行を読む（仮。`TASK-480` の未決 (c) は決めない）。
//! 表に連番の列が無いので、試験の準備で列を足す（組込み先が outbox の列を足す形をまねた試験の準備で、`adapter-pg/src` は変えない）。
//! 位置は `(行を書いたトップレベルのトランザクションの xid << 20) | その中の序数`。
//! 地平（`pg_snapshot_xmin`）より古いトランザクションの行だけを返す。終わったトランザクションの行は後から増えないので、
//! 並行する commit の順が入れ替わっても欠けず、再読しても位置と中身が変わらない（`TransferSource::read_after` の前提）。
//! 中身は表の印と列の連番だけで、jti・ハッシュは載せない（SECR-23・AAUD-30）。件数だけを返す補助は値を返さない。

use std::fmt;
use std::num::NonZeroUsize;

use fandhe_auth_it_harness::transfer::{
    TransferRecord, TransferSeq, TransferSource, TransferSourceError,
};
use sqlx::{PgPool, Row};
use tokio::runtime::Handle;

const ORD_BITS: u32 = 20;
const XID_LIMIT: i64 = 1 << 44;

/// 2 つの記録の表に転送用の列を足す。最初の行を入れる前に呼ぶ（行を書き換えると `xmin` が変わるため、空でなければ失敗する）。
pub async fn install_transfer_columns(pool: &PgPool) {
    const ADD: [&str; 2] = [
        concat!(
            "ALTER TABLE auth_code_change_records ",
            "ADD COLUMN IF NOT EXISTS transfer_xid xid8 NOT NULL DEFAULT pg_current_xact_id(), ",
            "ADD COLUMN IF NOT EXISTS transfer_ord bigint GENERATED ALWAYS AS IDENTITY",
        ),
        concat!(
            "ALTER TABLE refresh_change_records ",
            "ADD COLUMN IF NOT EXISTS transfer_xid xid8 NOT NULL DEFAULT pg_current_xact_id(), ",
            "ADD COLUMN IF NOT EXISTS transfer_ord bigint GENERATED ALWAYS AS IDENTITY",
        ),
    ];
    let n: i64 = sqlx::query_scalar(concat!(
        "SELECT (SELECT count(*) FROM auth_code_change_records) ",
        "+ (SELECT count(*) FROM refresh_change_records)",
    ))
    .fetch_one(pool)
    .await
    .expect("count");
    assert_eq!(n, 0, "transfer columns must be added before any row");
    for sql in ADD {
        sqlx::query(sql)
            .execute(pool)
            .await
            .expect("add transfer columns");
    }
}

/// 2 表の `issuance` の記録の件数（件数だけ）。
pub async fn issuance_record_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar(concat!(
        "SELECT (SELECT count(*) FROM auth_code_change_records WHERE kind = 'issuance') ",
        "+ (SELECT count(*) FROM refresh_change_records WHERE kind = 'issuance')",
    ))
    .fetch_one(pool)
    .await
    .expect("count")
}

/// 直前に commit した自分の発行の記録の位置（8/8）。試験の発行は 1 本ずつ逐次で、他の書き込みと並行しない前提。
/// 最大の xid の行の件数が、その中の最後の序数になる（`READ_SQL` と同じ付け方）。桁あふれは `Internal`。
pub async fn latest_issuance_record_seq(pool: &PgPool) -> Result<TransferSeq, TransferSourceError> {
    let row = sqlx::query(concat!(
        "SELECT x, count(*) AS ord FROM (",
        " SELECT transfer_xid::text::bigint AS x FROM auth_code_change_records WHERE kind = 'issuance'",
        " UNION ALL",
        " SELECT transfer_xid::text::bigint FROM refresh_change_records WHERE kind = 'issuance'",
        ") u GROUP BY x ORDER BY x DESC LIMIT 1",
    ))
    .fetch_optional(pool)
    .await
    .map_err(map_err)?
    .ok_or(TransferSourceError::Internal)?;
    let x: i64 = row.try_get("x").map_err(map_err)?;
    let ord: i64 = row.try_get("ord").map_err(map_err)?;
    if !(0..XID_LIMIT).contains(&x) || !(1..(1 << ORD_BITS)).contains(&ord) {
        return Err(TransferSourceError::Internal);
    }
    Ok(TransferSeq(((x as u64) << ORD_BITS) | ord as u64))
}

const READ_SQL: &str = concat!(
    "SELECT x, ord, tbl, rec_ord FROM (",
    " SELECT x, tbl, rec_ord, row_number() OVER (PARTITION BY x ORDER BY tbl, rec_ord) AS ord FROM (",
    "  SELECT transfer_xid::text::bigint AS x, 0 AS tbl, transfer_ord AS rec_ord",
    "   FROM auth_code_change_records WHERE kind = 'issuance'",
    "   AND transfer_xid < pg_snapshot_xmin(pg_current_snapshot())",
    "  UNION ALL",
    "  SELECT transfer_xid::text::bigint, 1, transfer_ord",
    "   FROM refresh_change_records WHERE kind = 'issuance'",
    "   AND transfer_xid < pg_snapshot_xmin(pg_current_snapshot())",
    " ) u) w WHERE (x, ord) > ($1, $2) ORDER BY x, ord LIMIT $3",
);

/// 発行の記録を読む転送元。同期の口から `Handle::block_on` で sqlx を呼ぶので、
/// 非同期の文脈からは `tokio::task::spawn_blocking` の中で使う。
pub struct PgIssuanceRecordSource {
    pool: PgPool,
    rt: Handle,
}

impl PgIssuanceRecordSource {
    pub fn new(pool: PgPool, rt: Handle) -> Self {
        Self { pool, rt }
    }
}

impl fmt::Debug for PgIssuanceRecordSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgIssuanceRecordSource")
    }
}

fn map_err(e: sqlx::Error) -> TransferSourceError {
    match e {
        sqlx::Error::Io(_) | sqlx::Error::PoolTimedOut | sqlx::Error::PoolClosed => {
            TransferSourceError::Unavailable
        }
        _ => TransferSourceError::Internal,
    }
}

impl TransferSource for PgIssuanceRecordSource {
    fn read_after(
        &mut self,
        after: Option<TransferSeq>,
        limit: NonZeroUsize,
    ) -> Result<Vec<TransferRecord>, TransferSourceError> {
        let (ax, ao) = after.map_or((-1_i64, 0_i64), |s| {
            // 先頭の位置は xid 0・序数 0 より前（(x, ord) > (-1, 0)）。
            (
                (s.0 >> ORD_BITS) as i64,
                (s.0 & ((1 << ORD_BITS) - 1)) as i64,
            )
        });
        let limit = i64::try_from(limit.get()).map_err(|_| TransferSourceError::Internal)?;
        let rows = self
            .rt
            .block_on(
                sqlx::query(READ_SQL)
                    .bind(ax)
                    .bind(ao)
                    .bind(limit)
                    .fetch_all(&self.pool),
            )
            .map_err(map_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let x: i64 = r.try_get("x").map_err(map_err)?;
            let ord: i64 = r.try_get("ord").map_err(map_err)?;
            let tbl: i32 = r.try_get("tbl").map_err(map_err)?;
            let rec_ord: i64 = r.try_get("rec_ord").map_err(map_err)?;
            if !(0..XID_LIMIT).contains(&x) || !(0..(1 << ORD_BITS)).contains(&ord) {
                return Err(TransferSourceError::Internal);
            }
            let seq = ((x as u64) << ORD_BITS) | ord as u64;
            let mut payload = vec![u8::try_from(tbl).map_err(|_| TransferSourceError::Internal)?];
            payload.extend_from_slice(&rec_ord.to_be_bytes());
            out.push(TransferRecord::new(TransferSeq(seq), payload));
        }
        Ok(out)
    }
}
