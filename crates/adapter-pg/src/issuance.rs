//! `IssuanceStore` の PostgreSQL 実装（AUDB-28）。

use std::fmt;

use fandhe_auth_core::db_contract::{
    IssuanceOutcome, IssuanceRequestId, IssuanceStore, IssuedClientId, NewIssuance, PrincipalId,
    StoreError,
};
use sqlx::PgPool;

const UNIQUE_CONSTRAINT: &str = "issuances_request_id_key";

/// 表の定義。要求 ID の一意制約で冪等を守る（AUDB-2）。台帳（`operation_id`）と時刻の列は持たない。
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS issuances (\
    request_id bytea NOT NULL CHECK (octet_length(request_id) > 0), \
    CONSTRAINT issuances_request_id_key UNIQUE (request_id))";

/// 本人とクライアントの組に一意な記録の表（AUDB-67）。試験の準備専用で migration ではない。
pub(crate) const RECORD_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS principal_client_issuances (\
    principal_id bytea NOT NULL CHECK (octet_length(principal_id) > 0), \
    client_id bytea NOT NULL CHECK (octet_length(client_id) > 0), \
    first_issued_at_ms bigint NOT NULL, \
    CONSTRAINT principal_client_issuances_key UNIQUE (principal_id, client_id))";

/// 発行と記録を 1 文で書く（AUDB-67）。記録の重複は `DO NOTHING` で吸収し、外側の `issuances` の 1 行だけが影響行数になる。
/// 要求 ID の重複は文全体を巻き戻し、記録も増えない。
const INSERT: &str = "WITH rec AS (\
    INSERT INTO principal_client_issuances (principal_id, client_id, first_issued_at_ms) \
    VALUES ($2, $3, $4) \
    ON CONFLICT ON CONSTRAINT principal_client_issuances_key DO NOTHING) \
    INSERT INTO issuances (request_id) VALUES ($1)";

/// 照会は読み取りの 1 文。要求 ID の完全一致だけで、書かない。
const LOOKUP: &str = "SELECT EXISTS (SELECT 1 FROM issuances WHERE request_id = $1)";

/// 本人の記録のクライアント ID を引く読み取りの 1 文（AUDB-67）。本人の完全一致だけで、書かない。
const READ_CLIENTS: &str =
    "SELECT client_id FROM principal_client_issuances WHERE principal_id = $1";

/// 表（発行と、本人とクライアントの記録）を作る。試験の準備専用で migration ではない（本番の migration は組込み先）。
pub async fn install_issuance_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(SCHEMA).execute(pool).await?;
    sqlx::query(RECORD_SCHEMA).execute(pool).await.map(|_| ())
}

/// `IssuanceStore` の参照実装。
///
/// 発行は自動 commit の 1 文で、読んでから書かず、要求 ID の重複を `ON CONFLICT` で握りつぶさない（AUDB-2）。
/// 同じ文で本人とクライアントの記録を 1 行書く。組の重複は意図して `DO NOTHING` で吸収する（AUDB-67）。
/// 同じ要求 ID は書かずに `Ok(AlreadyIssued)`、分類できない失敗は `Unknown`（AUDB-28）。
/// DB の誤りコード・文・値は外へ出さない（AUDB-5・SECR-23）。
pub struct PgIssuanceStore {
    pool: PgPool,
}

impl PgIssuanceStore {
    /// 接続プールから作る。
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl fmt::Debug for PgIssuanceStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgIssuanceStore(..)")
    }
}

/// SQLSTATE と制約名から契約の分類へ。既定は `Unknown` で、成功・拒否に倒さない（AUDB-28）。
fn classify(code: Option<&str>, constraint: Option<&str>) -> Result<IssuanceOutcome, StoreError> {
    match (code, constraint) {
        (Some("23505"), Some(UNIQUE_CONSTRAINT)) => Ok(IssuanceOutcome::AlreadyIssued),
        (Some("40001" | "40P01"), _) => Err(StoreError::Retryable),
        _ => Err(StoreError::Unknown),
    }
}

/// 影響した行数から結果を決める。1 行を確かめたときだけ成功で、それ以外は成功に倒さない（AUDB-28）。
fn outcome(rows_affected: u64) -> Result<IssuanceOutcome, StoreError> {
    match rows_affected {
        1 => Ok(IssuanceOutcome::Issued),
        _ => Err(StoreError::Unknown),
    }
}

fn classify_sqlx(e: &sqlx::Error) -> Result<IssuanceOutcome, StoreError> {
    match e {
        // 接続の取得の時間切れで、文を送る前の失敗（sqlx-core 0.9.1 の pool/inner.rs）。
        sqlx::Error::PoolTimedOut => Err(StoreError::Retryable),
        sqlx::Error::Database(db) => classify(db.code().as_deref(), db.constraint()),
        _ => Err(StoreError::Unknown),
    }
}

/// 照会の失敗の分類。`Ok(true)`・`Ok(false)` には倒さない。`23505` も発行の結果に写さない。
fn classify_lookup(e: &sqlx::Error) -> StoreError {
    match e {
        sqlx::Error::PoolTimedOut => StoreError::Retryable,
        sqlx::Error::Database(db) => classify_lookup_code(db.code().as_deref()),
        _ => StoreError::Unknown,
    }
}

/// 照会の SQLSTATE の分類。直列化失敗・デッドロックだけ `Retryable`、ほかは `Unknown`。
fn classify_lookup_code(code: Option<&str>) -> StoreError {
    match code {
        Some("40001" | "40P01") => StoreError::Retryable,
        _ => StoreError::Unknown,
    }
}

impl IssuanceStore for PgIssuanceStore {
    fn issue_with_request_id(
        &self,
        issuance: &NewIssuance,
    ) -> impl std::future::Future<Output = Result<IssuanceOutcome, StoreError>> + Send {
        let pool = self.pool.clone();
        let rid = issuance.request_id().as_bytes().to_vec();
        let rec = issuance.record();
        let principal = rec.principal().as_bytes().to_vec();
        let client = rec.client().as_bytes().to_vec();
        let at_ms = rec.at_ms();
        async move {
            // `execute` は応答を最後まで読んでから `Ok` を返す。commit 後の応答を受ける前に
            // 接続が切れれば `Err` となり `Unknown` に倒れる（sqlx-postgres 0.9.1 の connection/executor.rs）。
            match sqlx::query(INSERT)
                .bind(rid)
                .bind(principal)
                .bind(client)
                .bind(at_ms)
                .execute(&pool)
                .await
            {
                Ok(r) => outcome(r.rows_affected()),
                Err(e) => classify_sqlx(&e),
            }
        }
    }

    fn issuance_exists(
        &self,
        request_id: &IssuanceRequestId,
    ) -> impl std::future::Future<Output = Result<bool, StoreError>> + Send {
        let pool = self.pool.clone();
        let rid = request_id.as_bytes().to_vec();
        async move {
            sqlx::query_scalar::<_, bool>(LOOKUP)
                .bind(rid)
                .fetch_one(&pool)
                .await
                .map_err(|e| classify_lookup(&e))
        }
    }

    fn issued_clients_of_principal(
        &self,
        principal: &PrincipalId,
    ) -> impl std::future::Future<Output = Result<Vec<IssuedClientId>, StoreError>> + Send {
        let pool = self.pool.clone();
        let principal = principal.as_bytes().to_vec();
        async move {
            let rows = sqlx::query_scalar::<_, Vec<u8>>(READ_CLIENTS)
                .bind(principal)
                .fetch_all(&pool)
                .await
                .map_err(|e| classify_lookup(&e))?;
            // 変換できない値は捨てず全体を失敗にする（空に倒さない）。
            rows.into_iter()
                .map(|b| IssuedClientId::new(b).ok_or(StoreError::Unknown))
                .collect()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_on_own_constraint_is_already_issued() {
        assert_eq!(
            classify(Some("23505"), Some(UNIQUE_CONSTRAINT)),
            Ok(IssuanceOutcome::AlreadyIssued)
        );
    }

    #[test]
    fn other_unique_violation_is_unknown() {
        assert_eq!(
            classify(Some("23505"), Some("other")),
            Err(StoreError::Unknown)
        );
        assert_eq!(classify(Some("23505"), None), Err(StoreError::Unknown));
    }

    // AUDB-67: 記録の制約名の 23505 は発行の結果に写さない（起きない想定。起きたら `Unknown`）。
    #[test]
    fn record_unique_violation_is_unknown() {
        assert_eq!(
            classify(Some("23505"), Some("principal_client_issuances_key")),
            Err(StoreError::Unknown)
        );
    }

    #[test]
    fn serialization_and_deadlock_are_retryable() {
        assert_eq!(classify(Some("40001"), None), Err(StoreError::Retryable));
        assert_eq!(classify(Some("40P01"), None), Err(StoreError::Retryable));
    }

    #[test]
    fn unknown_codes_default_to_unknown() {
        assert_eq!(classify(Some("XX000"), None), Err(StoreError::Unknown));
        assert_eq!(classify(None, None), Err(StoreError::Unknown));
    }

    // AUDB-28: 1 行を確かめられない結果を成功にしない。
    #[test]
    fn only_one_affected_row_is_issued() {
        assert_eq!(outcome(1), Ok(IssuanceOutcome::Issued));
        assert_eq!(outcome(0), Err(StoreError::Unknown));
        assert_eq!(outcome(2), Err(StoreError::Unknown));
    }

    // AUDB-28: 接続断・完了不明の SQLSTATE は再試行にも成功にも倒さない。
    // 40003 は statement_completion_unknown、08007 は transaction_resolution_unknown、
    // 08006 は connection_failure、57P01 は admin_shutdown。
    #[test]
    fn unresolved_sqlstates_are_unknown() {
        for code in ["40003", "08007", "08006", "57P01"] {
            assert_eq!(
                classify(Some(code), None),
                Err(StoreError::Unknown),
                "{code}"
            );
        }
    }

    // AUDB-28・AUDB-5: 応答を確かめられない失敗は `Unknown`。
    #[test]
    fn lost_connection_errors_are_unknown() {
        let io = |k| sqlx::Error::Io(std::io::Error::from(k));
        for e in [
            io(std::io::ErrorKind::ConnectionReset),
            io(std::io::ErrorKind::UnexpectedEof),
            sqlx::Error::Protocol(String::from("x")),
            sqlx::Error::PoolClosed,
            sqlx::Error::WorkerCrashed,
        ] {
            assert_eq!(classify_sqlx(&e), Err(StoreError::Unknown));
        }
        assert_eq!(
            classify_sqlx(&sqlx::Error::PoolTimedOut),
            Err(StoreError::Retryable)
        );
    }

    // AUDB-28: 照会の失敗は `Ok(false)` にも `Ok(true)` にも倒れない。
    #[test]
    fn lookup_failures_are_classified_without_success() {
        let io = |k| sqlx::Error::Io(std::io::Error::from(k));
        for e in [
            io(std::io::ErrorKind::ConnectionReset),
            io(std::io::ErrorKind::UnexpectedEof),
            sqlx::Error::Protocol(String::from("x")),
            sqlx::Error::PoolClosed,
            sqlx::Error::WorkerCrashed,
        ] {
            assert_eq!(classify_lookup(&e), StoreError::Unknown);
        }
        assert_eq!(
            classify_lookup(&sqlx::Error::PoolTimedOut),
            StoreError::Retryable
        );
    }

    // AUDB-28: 照会の SQLSTATE。40001・40P01 だけ再試行、一意制約違反・接続断系は `Unknown`。
    #[test]
    fn lookup_sqlstates_are_classified() {
        for code in ["40001", "40P01"] {
            assert_eq!(classify_lookup_code(Some(code)), StoreError::Retryable);
        }
        for code in ["23505", "40003", "08007", "08006", "57P01", "XX000"] {
            assert_eq!(
                classify_lookup_code(Some(code)),
                StoreError::Unknown,
                "{code}"
            );
        }
        assert_eq!(classify_lookup_code(None), StoreError::Unknown);
    }
}
