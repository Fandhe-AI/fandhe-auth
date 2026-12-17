//! `WebauthnStateStore` の PostgreSQL 実装（TASK-588 2/4。AUDB-9）。試験専用で、合格は確定の根拠にしない（ACPT-7）。

use std::fmt;

use fandhe_auth_core::db_contract::{
    Rejection, StoreError, WebauthnState, WebauthnStateId, WebauthnStatePayload, WebauthnStateStore,
};
use sqlx::{PgPool, Row};

const UNIQUE_CONSTRAINT: &str = "webauthn_states_state_id_key";

/// 表の定義。期限は UTC ミリ秒の整数で、時刻の関数は使わない（AUDB-16・AUDB-36）。
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS webauthn_states (\
    state_id bytea NOT NULL CHECK (octet_length(state_id) > 0), \
    expires_at_ms bigint NOT NULL, \
    payload bytea NOT NULL CHECK (octet_length(payload) > 0), \
    consumed boolean NOT NULL DEFAULT FALSE, \
    CONSTRAINT webauthn_states_state_id_key PRIMARY KEY (state_id))";

const INSERT: &str =
    "INSERT INTO webauthn_states (state_id, expires_at_ms, payload) VALUES ($1, $2, $3)";

/// 消費。成功は `upd` の 1 文の条件付きの更新だけから出す。`cur` は拒否の分類にだけ使う。
const CONSUME: &str = "WITH cur AS (\
    SELECT consumed, expires_at_ms FROM webauthn_states WHERE state_id = $1\
), upd AS (\
    UPDATE webauthn_states SET consumed = TRUE \
    WHERE state_id = $1 AND consumed = FALSE AND $2 < expires_at_ms \
    RETURNING expires_at_ms, payload\
) \
SELECT (SELECT consumed FROM cur) AS cur_consumed, \
    (SELECT expires_at_ms FROM cur) AS cur_exp, \
    upd.expires_at_ms AS upd_exp, upd.payload AS upd_payload \
FROM (SELECT 1) AS one LEFT JOIN upd ON TRUE";

/// 表を作る。試験の準備専用で migration ではない（本番の migration は組込み先）。
pub async fn install_webauthn_state_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(SCHEMA).execute(pool).await.map(|_| ())
}

/// `WebauthnStateStore` の参照実装。
///
/// 保存は自動 commit の 1 文で、上書きしない。消費は印を付けるだけで行を消さない
/// （消すと再保存が通り、再提示が `AlreadyConsumed` にならない）。
/// DB の誤りコード・文・値は外へ出さない（AUDB-5・LIB-3）。
pub struct PgWebauthnStateStore {
    pool: PgPool,
}

impl PgWebauthnStateStore {
    /// 接続プールから作る。
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl fmt::Debug for PgWebauthnStateStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgWebauthnStateStore(..)")
    }
}

/// SQLSTATE と制約名から契約の分類へ。既定は `Unknown`（AUDB-28）。
fn classify(code: Option<&str>, constraint: Option<&str>) -> StoreError {
    match (code, constraint) {
        (Some("23505"), Some(UNIQUE_CONSTRAINT)) => {
            StoreError::Rejected(Rejection::AlreadyRegistered)
        }
        (Some("40001" | "40P01"), _) => StoreError::Retryable,
        _ => StoreError::Unknown,
    }
}

fn classify_sqlx(e: &sqlx::Error) -> StoreError {
    match e {
        sqlx::Error::PoolTimedOut => StoreError::Retryable,
        sqlx::Error::Database(db) => classify(db.code().as_deref(), db.constraint()),
        _ => StoreError::Unknown,
    }
}

/// 消費の 1 文の結果の写し。
struct ConsumeRow {
    cur_consumed: Option<bool>,
    cur_exp: Option<i64>,
    /// 取得直後に専用型へ包んで持つ（SECR-30・SECR-33。生の `Vec<u8>` を持ち回らない）。
    upd: Option<(i64, WebauthnStatePayload)>,
}

/// 取得した更新の行の payload を専用型へ包む。空は拒否（`Unknown`）。
fn wrap_upd(exp: i64, bytes: Vec<u8>) -> Result<(i64, WebauthnStatePayload), StoreError> {
    let payload = WebauthnStatePayload::new(bytes).ok_or(StoreError::Unknown)?;
    Ok((exp, payload))
}

/// 結果の分類。`Some` を返す分岐は更新の行がある場合だけ。
fn classify_consume(
    id: &WebauthnStateId,
    now_ms: i64,
    row: ConsumeRow,
) -> Result<Option<WebauthnState>, StoreError> {
    if let Some((exp, payload)) = row.upd {
        return Ok(Some(WebauthnState::new(id.clone(), exp, payload)));
    }
    match (row.cur_consumed, row.cur_exp) {
        (None, None) => Ok(None),
        (Some(true), Some(_)) => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
        (Some(false), Some(exp)) if now_ms >= exp => Err(StoreError::Rejected(Rejection::Expired)),
        // 未消費・有効なのに更新が 0 行: 同時の消費に先を越されたときだけ起きる（行は消さず期限も変えない）。
        (Some(false), Some(_)) => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
        _ => Err(StoreError::Unknown),
    }
}

impl WebauthnStateStore for PgWebauthnStateStore {
    fn issue_webauthn_state(
        &self,
        state: &WebauthnState,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let id = state.id().as_bytes().to_vec();
        let exp = state.expires_at_ms();
        let payload = state.payload().expose();
        async move {
            sqlx::query(INSERT)
                .bind(id)
                .bind(exp)
                .bind(payload)
                .execute(&pool)
                .await
                .map(|_| ())
                .map_err(|e| classify_sqlx(&e))
        }
    }

    fn consume_webauthn_state(
        &self,
        id: &WebauthnStateId,
        now_ms: i64,
    ) -> impl std::future::Future<Output = Result<Option<WebauthnState>, StoreError>> + Send {
        let pool = self.pool.clone();
        let id = id.clone();
        async move {
            let r = sqlx::query(CONSUME)
                .bind(id.as_bytes().to_vec())
                .bind(now_ms)
                .fetch_one(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            let col = |_| StoreError::Unknown;
            let upd_exp: Option<i64> = r.try_get("upd_exp").map_err(col)?;
            let upd_payload: Option<Vec<u8>> = r.try_get("upd_payload").map_err(col)?;
            let upd = match (upd_exp, upd_payload) {
                (Some(e), Some(p)) => Some(wrap_upd(e, p)?),
                (None, None) => None,
                _ => return Err(StoreError::Unknown),
            };
            let row = ConsumeRow {
                cur_consumed: r.try_get("cur_consumed").map_err(col)?,
                cur_exp: r.try_get("cur_exp").map_err(col)?,
                upd,
            };
            classify_consume(&id, now_ms, row)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id() -> WebauthnStateId {
        WebauthnStateId::new(vec![1; 8]).expect("id")
    }

    fn row(c: Option<bool>, e: Option<i64>, upd: Option<(i64, Vec<u8>)>) -> ConsumeRow {
        ConsumeRow {
            cur_consumed: c,
            cur_exp: e,
            upd: upd.map(|(x, b)| wrap_upd(x, b).expect("payload")),
        }
    }

    #[test]
    fn duplicate_on_own_constraint_is_already_registered() {
        assert_eq!(
            classify(Some("23505"), Some(UNIQUE_CONSTRAINT)),
            StoreError::Rejected(Rejection::AlreadyRegistered)
        );
    }

    #[test]
    fn other_unique_violation_is_unknown() {
        assert_eq!(classify(Some("23505"), Some("other")), StoreError::Unknown);
        assert_eq!(classify(Some("23505"), None), StoreError::Unknown);
    }

    #[test]
    fn serialization_and_deadlock_are_retryable() {
        assert_eq!(classify(Some("40001"), None), StoreError::Retryable);
        assert_eq!(classify(Some("40P01"), None), StoreError::Retryable);
    }

    #[test]
    fn unknown_codes_default_to_unknown() {
        assert_eq!(classify(Some("XX000"), None), StoreError::Unknown);
        assert_eq!(classify(None, None), StoreError::Unknown);
    }

    #[test]
    fn updated_row_is_success() {
        let s = classify_consume(&id(), 5, row(Some(false), Some(10), Some((10, vec![9]))))
            .expect("ok")
            .expect("some");
        assert_eq!(s.expires_at_ms(), 10);
        assert_eq!(s.payload().expose(), vec![9]);
    }

    #[test]
    fn empty_payload_in_updated_row_is_unknown() {
        assert_eq!(wrap_upd(10, vec![]).err(), Some(StoreError::Unknown));
    }

    #[test]
    fn missing_row_is_none() {
        assert!(matches!(
            classify_consume(&id(), 5, row(None, None, None)),
            Ok(None)
        ));
    }

    #[test]
    fn consumed_wins_over_expired() {
        let r = classify_consume(&id(), 99, row(Some(true), Some(10), None));
        assert_eq!(
            r.err(),
            Some(StoreError::Rejected(Rejection::AlreadyConsumed))
        );
    }

    #[test]
    fn expired_at_and_after_boundary() {
        for now in [10, 11] {
            let r = classify_consume(&id(), now, row(Some(false), Some(10), None));
            assert_eq!(r.err(), Some(StoreError::Rejected(Rejection::Expired)));
        }
    }

    #[test]
    fn valid_but_no_update_never_succeeds() {
        let r = classify_consume(&id(), 9, row(Some(false), Some(10), None));
        assert_eq!(
            r.err(),
            Some(StoreError::Rejected(Rejection::AlreadyConsumed))
        );
    }

    #[test]
    fn inconsistent_columns_are_unknown() {
        let r = classify_consume(&id(), 9, row(Some(false), None, None));
        assert_eq!(r.err(), Some(StoreError::Unknown));
    }
}
