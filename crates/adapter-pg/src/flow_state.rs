//! 外部ログインの進行中の状態の PostgreSQL 参照実装（TASK-793 4/6。AUDB-73）。試験専用で、合格は確定の根拠にしない（ACPT-7）。
//!
//! core の `FlowStateStore` は `pub(crate)` で crate の外から実装できないため、まだつないでいない
//! （TASK-793 の記録（docs/records 配下）の 5 章 1・2。人の判断待ち）。
//! 行の水準（鍵・期限・不透明な本体のバイト列）の同じ意味の操作を、この crate の型で持つ。

use std::fmt;

use fandhe_auth_core::db_contract::SecretString;
use sqlx::{PgPool, Row};

/// 表の定義。期限は UTC ミリ秒の整数で、時刻の関数は使わない（AUDB-16・AUDB-36）。
/// 消費の後は本体を残さず印だけを残すことを CHECK でも縛る。
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS flow_states (\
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

/// 消費。期限の内外によらず、未消費の行は `upd` が本体を消して消費済みにする（AUDB-2・AUDB-73・D-2026-12-30-9 の (3)(d)）。
/// `UPDATE ... RETURNING` は更新後の値（NULL）を返すため、本体は同じ文のスナップショットの `cur` から取る。
/// `upd` が更新できたなら、そのスナップショットで行は未消費で、本体は消費まで変わらない。
/// 本体を返すのは、更新できて期限内（`$2 < expires_at_ms`）のときだけ（SECR-30・SECR-33）。
const CONSUME: &str = "WITH cur AS (\
    SELECT consumed, expires_at_ms, payload FROM flow_states WHERE state_key = $1\
), upd AS (\
    UPDATE flow_states SET consumed = TRUE, payload = NULL \
    WHERE state_key = $1 AND consumed = FALSE \
    RETURNING expires_at_ms\
) \
SELECT (SELECT consumed FROM cur) AS cur_consumed, \
    (SELECT expires_at_ms FROM cur) AS cur_exp, \
    CASE WHEN $2 < (SELECT expires_at_ms FROM upd) THEN (SELECT payload FROM cur) END AS cur_payload, \
    (SELECT expires_at_ms FROM upd) AS upd_exp";

/// 保存の鍵。組込み先が作った不可逆な鍵を受ける想定（SECR-34）。空は作れない。
/// バイト列は 16 進にして `SecretString` で持ち、DB へ渡す直前だけ crate 内で戻す（SECR-10・SECR-29・SECR-30）。
pub struct PgFlowKey(SecretString);

impl PgFlowKey {
    /// 空なら `None`。
    pub fn new(bytes: Vec<u8>) -> Option<Self> {
        if bytes.is_empty() {
            None
        } else {
            Some(Self(SecretString::new(to_hex(&bytes))))
        }
    }

    /// DB への bind の直前だけで使う（crate 内。取り出しは `expose` に一本化する。SECR-16）。
    fn db_bytes(&self) -> Result<Vec<u8>, PgFlowStoreError> {
        from_hex(self.0.expose()).ok_or(PgFlowStoreError::Unknown)
    }
}

impl fmt::Debug for PgFlowKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgFlowKey(..)")
    }
}

/// 状態の本体の不透明なバイト列。中身の形は core の直列化の担当で、この crate は解釈しない。空は作れない。
/// 16 進にして `SecretString` で持つ（SECR-10・SECR-29・SECR-30）。
pub struct PgFlowPayload(SecretString);

impl PgFlowPayload {
    /// 空なら `None`。
    pub fn new(bytes: Vec<u8>) -> Option<Self> {
        if bytes.is_empty() {
            None
        } else {
            Some(Self(SecretString::new(to_hex(&bytes))))
        }
    }

    /// 値を明示的に取り出す唯一の経路（16 進。SECR-16）。ログ・誤り・記録に渡さない。
    pub fn expose(&self) -> &str {
        self.0.expose()
    }

    /// DB への bind の直前だけで使う（crate 内）。
    fn db_bytes(&self) -> Result<Vec<u8>, PgFlowStoreError> {
        from_hex(self.0.expose()).ok_or(PgFlowStoreError::Unknown)
    }
}

impl fmt::Debug for PgFlowPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgFlowPayload(..)")
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    s.as_bytes()
        .chunks(2)
        .map(|p| Some(nib(p[0])? << 4 | nib(p[1])?))
        .collect()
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
        let bound = key
            .db_bytes()
            .and_then(|k| payload.db_bytes().map(|p| (k, p)));
        async move {
            let (key, payload) = bound?;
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
    /// 期限切れは本体を消して消費済みにし、値は返さず `Expired`。以後は `AlreadyConsumed`。
    pub fn consume_once(
        &self,
        key: &PgFlowKey,
        now_ms: i64,
    ) -> impl std::future::Future<Output = Result<PgConsumeOutcome, PgFlowStoreError>> + Send {
        let pool = self.pool.clone();
        let bound = key.db_bytes();
        async move {
            let key = bound?;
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
                cur_payload: r
                    .try_get::<Option<Vec<u8>>, _>("cur_payload")
                    .map_err(col)?
                    .and_then(PgFlowPayload::new),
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

/// 消費の 1 文の結果の写し。本体は取得直後に `PgFlowPayload` へ包んで持つ（`Debug` は実装しない。SECR-10・SECR-29）。
struct ConsumeRow {
    cur_consumed: Option<bool>,
    cur_exp: Option<i64>,
    cur_payload: Option<PgFlowPayload>,
    upd_exp: Option<i64>,
}

/// 結果の分類。`Consumed` は更新の行があり、期限内の場合だけ。
fn classify_consume(now_ms: i64, row: ConsumeRow) -> Result<PgConsumeOutcome, PgFlowStoreError> {
    if let Some(exp) = row.upd_exp {
        // 期限切れは、本体が読めていても外へ出さない。
        if now_ms >= exp {
            return Ok(PgConsumeOutcome::Expired);
        }
        let payload = row.cur_payload.ok_or(PgFlowStoreError::Unknown)?;
        return Ok(PgConsumeOutcome::Consumed {
            expires_at_ms: exp,
            payload,
        });
    }
    match (row.cur_consumed, row.cur_exp) {
        (None, None) => Ok(PgConsumeOutcome::NotFound),
        // 更新が 0 行: 消費済みか、スナップショットでは未消費でも同時の消費に先を越された
        // （期限切れどうしでも `Expired` は更新できた 1 件だけ）。
        (Some(_), Some(_)) => Ok(PgConsumeOutcome::AlreadyConsumed),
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
            cur_payload: p.and_then(PgFlowPayload::new),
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
                assert_eq!(payload.expose(), "09");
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
    fn expired_at_and_after_boundary_never_returns_payload() {
        for now in [10, 11] {
            for p in [None, Some(vec![1])] {
                assert!(matches!(
                    classify_consume(now, row(Some(false), Some(10), p, Some(10))),
                    Ok(PgConsumeOutcome::Expired)
                ));
            }
        }
    }

    #[test]
    fn lost_race_is_already_consumed_at_any_time() {
        for now in [9, 10, 11] {
            assert!(matches!(
                classify_consume(now, row(Some(false), Some(10), None, None)),
                Ok(PgConsumeOutcome::AlreadyConsumed)
            ));
        }
    }

    /// SQL の側でも期限切れの本体を返さないことは公開の口から見えないので、文を直接流して確かめる。
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "requires docker (dev/postgres); run via make it-db"]
    async fn consume_statement_returns_payload_only_before_expiry() {
        use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

        let db = Database::new(DatabaseConfig::new());
        let handle = db.endpoint_handle();
        let running =
            Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
        let ep = handle.get().expect("endpoint");
        let opts = PgConnectOptions::new()
            .host(&ep.host)
            .port(ep.port)
            .username(&ep.user)
            .database(&ep.dbname)
            .password(ep.password.expose())
            .ssl_mode(PgSslMode::Require);
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .expect("connect");
        install_flow_state_schema(&pool).await.expect("schema");

        for (n, now, returned) in [(1u8, 9i64, true), (2, 10, false), (3, 11, false)] {
            sqlx::query(INSERT)
                .bind(vec![n])
                .bind(10i64)
                .bind(vec![n])
                .execute(&pool)
                .await
                .expect("insert");
            let r = sqlx::query(CONSUME)
                .bind(vec![n])
                .bind(now)
                .fetch_one(&pool)
                .await
                .expect("consume");
            let payload: Option<Vec<u8>> = r.try_get("cur_payload").expect("payload column");
            let upd: Option<i64> = r.try_get("upd_exp").expect("upd column");
            assert_eq!(payload.is_some(), returned, "now {now}");
            assert_eq!(upd, Some(10), "now {now}");
        }

        pool.close().await;
        running.stop().expect("stops");
    }

    #[test]
    fn inconsistent_columns_are_unknown() {
        let r = classify_consume(9, row(Some(false), None, None, None));
        assert_eq!(r.err(), Some(PgFlowStoreError::Unknown));
    }

    #[test]
    fn hex_round_trips_and_rejects_bad_input() {
        let b = vec![0, 1, 0xab, 0xff];
        assert_eq!(from_hex(&to_hex(&b)), Some(b));
        assert_eq!(from_hex("abc"), None);
        assert_eq!(from_hex("zz"), None);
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
        // SECR-30・SECR-32: 消費の結果も本体を出さない。
        let c = PgConsumeOutcome::Consumed {
            payload: p,
            expires_at_ms: 1,
        };
        assert_eq!(format!("{c:?}"), "Consumed(..)");
    }
}
