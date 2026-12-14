//! 外部ログインの進行中の状態の PostgreSQL 参照実装（TASK-793 4/6。AUDB-73）。試験専用で、合格は確定の根拠にしない（ACPT-7）。
//!
//! core の `FlowStateStore` は `pub(crate)` で crate の外から実装できないため、まだつないでいない
//! （TASK-793 の記録（docs/records 配下）の 5 章 1・2。人の判断待ち）。
//! 行の水準（鍵・期限・不透明な本体のバイト列）の同じ意味の操作を、この crate の型で持つ。

use std::fmt;

use sqlx::{PgPool, Row};

/// 表の定義。期限は UTC ミリ秒の整数で、時刻の関数は使わない（AUDB-16・AUDB-36）。
/// 消費の後は本体を残さず印だけを残すことを CHECK でも縛る。
const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS flow_states (\
    state_key bytea NOT NULL CHECK (octet_length(state_key) > 0), \
    expires_at_ms bigint NOT NULL, \
    payload bytea NULL, \
    consumed boolean NOT NULL DEFAULT FALSE, \
    CONSTRAINT flow_states_state_key_pkey PRIMARY KEY (state_key), \
    CONSTRAINT flow_states_payload_check CHECK (\
        (consumed AND payload IS NULL) OR \
        (NOT consumed AND payload IS NOT NULL AND octet_length(payload) > 0)))";

/// 既存の鍵は上書きしない（消費済みも未消費に戻さない）。
const INSERT: &str = "INSERT INTO flow_states (state_key, expires_at_ms, payload) \
    VALUES ($1, $2, $3) ON CONFLICT (state_key) DO NOTHING";

/// 消費。成功は `upd` が行を返したときだけ出す（AUDB-2）。
/// `UPDATE ... RETURNING` は更新後の値（NULL）を返すため、本体は同じ文のスナップショットの `cur` から取る。
/// `upd` が更新できたなら、そのスナップショットで行は未消費で、本体は消費まで変わらない。
const CONSUME: &str = "WITH cur AS (\
    SELECT consumed, expires_at_ms, payload FROM flow_states WHERE state_key = $1\
), upd AS (\
    UPDATE flow_states SET consumed = TRUE, payload = NULL \
    WHERE state_key = $1 AND consumed = FALSE AND $2 < expires_at_ms \
    RETURNING expires_at_ms\
) \
SELECT (SELECT consumed FROM cur) AS cur_consumed, \
    (SELECT expires_at_ms FROM cur) AS cur_exp, \
    (SELECT payload FROM cur) AS cur_payload, \
    (SELECT expires_at_ms FROM upd) AS upd_exp";

/// 保存の鍵のバイト列。組込み先が作った不可逆な鍵を受ける想定（SECR-34）。空は作れない。
pub struct PgFlowKey(Vec<u8>);

impl PgFlowKey {
    /// 空なら `None`。
    pub fn new(bytes: Vec<u8>) -> Option<Self> {
        if bytes.is_empty() {
            None
        } else {
            Some(Self(bytes))
        }
    }
}

impl fmt::Debug for PgFlowKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgFlowKey(..)")
    }
}

/// 状態の本体の不透明なバイト列。中身の形は core の直列化の担当で、この crate は解釈しない。空は作れない。
pub struct PgFlowPayload(Vec<u8>);

impl PgFlowPayload {
    /// 空なら `None`。
    pub fn new(bytes: Vec<u8>) -> Option<Self> {
        if bytes.is_empty() {
            None
        } else {
            Some(Self(bytes))
        }
    }

    /// 中身の複製を返す。
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.clone()
    }
}

impl fmt::Debug for PgFlowPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgFlowPayload(..)")
    }
}

/// 保存の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgPutOutcome {
    Stored,
    AlreadyExists,
}

/// 消費の結果（PLG-3 の 4 区分）。
pub enum PgConsumeOutcome {
    Consumed {
        expires_at_ms: i64,
        payload: PgFlowPayload,
    },
    AlreadyConsumed,
    Expired,
    NotFound,
}

impl fmt::Debug for PgConsumeOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Consumed { .. } => "Consumed(..)",
            Self::AlreadyConsumed => "AlreadyConsumed",
            Self::Expired => "Expired",
            Self::NotFound => "NotFound",
        })
    }
}

/// 誤り。原因・SQLSTATE・文は運ばない（AUDB-5・LIB-3）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgFlowStoreError {
    Retryable,
    Unknown,
}

/// 表を作る。試験の準備専用で migration ではない（本番の migration は組込み先）。
pub async fn install_flow_state_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(SCHEMA).execute(pool).await.map(|_| ())
}

/// 外部ログインの進行中の状態の参照実装。保存・消費とも自動 commit の 1 文で、消費は行を消さず印だけを残す。
pub struct PgFlowStateStore {
    pool: PgPool,
}

impl PgFlowStateStore {
    /// 接続プールから作る。
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// 保存。既存の鍵は上書きしない（`AlreadyExists`）。
    pub fn put(
        &self,
        key: &PgFlowKey,
        expires_at_ms: i64,
        payload: &PgFlowPayload,
    ) -> impl std::future::Future<Output = Result<PgPutOutcome, PgFlowStoreError>> + Send {
        let pool = self.pool.clone();
        let key = key.0.clone();
        let payload = payload.to_bytes();
        async move {
            let r = sqlx::query(INSERT)
                .bind(key)
                .bind(expires_at_ms)
                .bind(payload)
                .execute(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            Ok(if r.rows_affected() == 1 {
                PgPutOutcome::Stored
            } else {
                PgPutOutcome::AlreadyExists
            })
        }
    }

    /// 一度だけの消費。有効（`now_ms < expires_at_ms`）なときだけ成功する（AUDB-16・AUDB-73）。
    pub fn consume_once(
        &self,
        key: &PgFlowKey,
        now_ms: i64,
    ) -> impl std::future::Future<Output = Result<PgConsumeOutcome, PgFlowStoreError>> + Send {
        let pool = self.pool.clone();
        let key = key.0.clone();
        async move {
            let r = sqlx::query(CONSUME)
                .bind(key)
                .bind(now_ms)
                .fetch_one(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            let col = |_| PgFlowStoreError::Unknown;
            let row = ConsumeRow {
                cur_consumed: r.try_get("cur_consumed").map_err(col)?,
                cur_exp: r.try_get("cur_exp").map_err(col)?,
                cur_payload: r.try_get("cur_payload").map_err(col)?,
                upd_exp: r.try_get("upd_exp").map_err(col)?,
            };
            classify_consume(now_ms, row)
        }
    }
}

impl fmt::Debug for PgFlowStateStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgFlowStateStore(..)")
    }
}

/// SQLSTATE から分類する。既定は `Unknown`（AUDB-28。成否不明を成功と読まない）。
fn classify(code: Option<&str>) -> PgFlowStoreError {
    match code {
        Some("40001" | "40P01") => PgFlowStoreError::Retryable,
        _ => PgFlowStoreError::Unknown,
    }
}

fn classify_sqlx(e: &sqlx::Error) -> PgFlowStoreError {
    match e {
        sqlx::Error::PoolTimedOut => PgFlowStoreError::Retryable,
        sqlx::Error::Database(db) => classify(db.code().as_deref()),
        _ => PgFlowStoreError::Unknown,
    }
}

/// 消費の 1 文の結果の写し。
struct ConsumeRow {
    cur_consumed: Option<bool>,
    cur_exp: Option<i64>,
    cur_payload: Option<Vec<u8>>,
    upd_exp: Option<i64>,
}

/// 結果の分類。`Consumed` は更新の行がある場合だけ。
fn classify_consume(now_ms: i64, row: ConsumeRow) -> Result<PgConsumeOutcome, PgFlowStoreError> {
    if let Some(exp) = row.upd_exp {
        let payload = row
            .cur_payload
            .and_then(PgFlowPayload::new)
            .ok_or(PgFlowStoreError::Unknown)?;
        return Ok(PgConsumeOutcome::Consumed {
            expires_at_ms: exp,
            payload,
        });
    }
    match (row.cur_consumed, row.cur_exp) {
        (None, None) => Ok(PgConsumeOutcome::NotFound),
        (Some(true), Some(_)) => Ok(PgConsumeOutcome::AlreadyConsumed),
        (Some(false), Some(exp)) if now_ms >= exp => Ok(PgConsumeOutcome::Expired),
        // 未消費・有効なのに更新が 0 行: 同時の消費に先を越されたときだけ起きる。
        (Some(false), Some(_)) => Ok(PgConsumeOutcome::AlreadyConsumed),
        _ => Err(PgFlowStoreError::Unknown),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(c: Option<bool>, e: Option<i64>, p: Option<Vec<u8>>, u: Option<i64>) -> ConsumeRow {
        ConsumeRow {
            cur_consumed: c,
            cur_exp: e,
            cur_payload: p,
            upd_exp: u,
        }
    }

    #[test]
    fn serialization_and_deadlock_are_retryable() {
        assert_eq!(classify(Some("40001")), PgFlowStoreError::Retryable);
        assert_eq!(classify(Some("40P01")), PgFlowStoreError::Retryable);
    }

    #[test]
    fn other_codes_default_to_unknown() {
        for c in [Some("23505"), Some("XX000"), None] {
            assert_eq!(classify(c), PgFlowStoreError::Unknown);
        }
    }

    #[test]
    fn updated_row_is_consumed_with_payload() {
        match classify_consume(5, row(Some(false), Some(10), Some(vec![9]), Some(10))) {
            Ok(PgConsumeOutcome::Consumed {
                expires_at_ms,
                payload,
            }) => {
                assert_eq!(expires_at_ms, 10);
                assert_eq!(payload.to_bytes(), vec![9]);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn updated_row_without_payload_is_unknown() {
        for p in [None, Some(vec![])] {
            let r = classify_consume(5, row(Some(false), Some(10), p, Some(10)));
            assert_eq!(r.err(), Some(PgFlowStoreError::Unknown));
        }
    }

    #[test]
    fn missing_row_is_not_found() {
        assert!(matches!(
            classify_consume(5, row(None, None, None, None)),
            Ok(PgConsumeOutcome::NotFound)
        ));
    }

    #[test]
    fn consumed_wins_over_expired() {
        assert!(matches!(
            classify_consume(99, row(Some(true), Some(10), None, None)),
            Ok(PgConsumeOutcome::AlreadyConsumed)
        ));
    }

    #[test]
    fn expired_at_and_after_boundary() {
        for now in [10, 11] {
            assert!(matches!(
                classify_consume(now, row(Some(false), Some(10), Some(vec![1]), None)),
                Ok(PgConsumeOutcome::Expired)
            ));
        }
    }

    #[test]
    fn valid_but_no_update_never_succeeds() {
        assert!(matches!(
            classify_consume(9, row(Some(false), Some(10), Some(vec![1]), None)),
            Ok(PgConsumeOutcome::AlreadyConsumed)
        ));
    }

    #[test]
    fn inconsistent_columns_are_unknown() {
        let r = classify_consume(9, row(Some(false), None, None, None));
        assert_eq!(r.err(), Some(PgFlowStoreError::Unknown));
    }

    #[test]
    fn empty_key_and_payload_are_rejected() {
        assert!(PgFlowKey::new(vec![]).is_none());
        assert!(PgFlowPayload::new(vec![]).is_none());
    }

    #[test]
    fn debug_does_not_show_values() {
        let k = PgFlowKey::new(vec![7; 4]).expect("key");
        let p = PgFlowPayload::new(vec![8; 4]).expect("payload");
        assert_eq!(format!("{k:?}"), "PgFlowKey(..)");
        assert_eq!(format!("{p:?}"), "PgFlowPayload(..)");
    }
}
