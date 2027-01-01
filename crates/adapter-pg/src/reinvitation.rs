//! 管理者の再招待の発行の手順（`LIFE-40`・`SESS-38`。試験専用の参照実装）。
//!
//! `AUDB-2` の「1 つのトランザクション」の形。セッション・状態・役割の行を先にロックし、確定まで押さえる。
//! 書き込みの文は条件を全部持つ条件付きの書き込みで、前の読みの結果だけを根拠に書かない（契約の
//! 「読んでから書く 2 往復にしない」との対応は Claude の読みで、人の確認待ち）。
//! ロックと書き込みは 1 文にしない。READ COMMITTED では文は開始の時点の行しか見ず、ロックを待つ間に
//! 確定した再招待を取りこぼす。
//! ロックの順はセッション → 状態（ID の順）→ 役割 → `reinvitations` → `change_records`。

use fandhe_auth_core::db_contract::{PrincipalState, Rejection, StoreError};
use sqlx::{Postgres, Transaction};

use crate::invitation::{INSERT_RECORD, classify_sqlx, expect_one, require_qualified_issuer};
use crate::ledger_application::begin_ledger_backed;
use crate::principal_state::{PRINCIPAL_EXISTS, lock_states, stored_state};
use crate::session::require_acting_session;

/// 操作中のセッション・発行者・対象の条件が全部成り立つときだけ、同じ対象の未消費の旧い再招待を
/// （発行した本人によらず）使えなくし、新しい行を 1 件書く。成り立たなければ 0 行で、何も変えない。
const ISSUE: &str = "WITH allowed AS (SELECT 1 WHERE EXISTS (\
    SELECT 1 FROM auth_sessions s \
    JOIN session_principals p ON p.session_row_id = s.row_id \
    WHERE s.session_id_sha256 = $1 AND p.principal_id = $2 AND s.revoked_at_ms IS NULL \
    AND $3 < s.expires_at_ms AND s.scope = 'standard' \
    AND CASE WHEN s.last_active_at_ms <= 9223372036854775807 - s.idle_timeout_ms \
    THEN $3 < s.last_active_at_ms + s.idle_timeout_ms ELSE false END) \
    AND EXISTS (SELECT 1 FROM principal_roles r \
    JOIN public.principal_ledger_states t ON sha256(t.principal_id) = sha256(r.principal_id) \
    AND t.principal_id = r.principal_id \
    WHERE r.principal_id = $2 AND r.role = 'administrator' \
    AND (t.state IS NULL OR t.state = 'active')) \
    AND EXISTS (SELECT 1 FROM principals n \
    JOIN public.principal_ledger_states u ON sha256(u.principal_id) = sha256(n.principal_id) \
    AND u.principal_id = n.principal_id \
    WHERE n.principal_id = $4 AND (u.state IS NULL OR u.state = 'active'))), \
    old AS (UPDATE reinvitations SET revoked = TRUE FROM allowed \
    WHERE principal_id = $4 AND NOT consumed AND NOT revoked) \
    INSERT INTO reinvitations (secret_sha256, principal_id, expires_at_ms, issuer_principal_id) \
    SELECT $5, $4, $6, $2 FROM allowed";

/// 発行の入力。ID を持つので `Debug` は付けない（SECR-23）。
pub(crate) struct IssueArgs<'a> {
    pub(crate) session: &'a [u8],
    pub(crate) issuer: &'a [u8],
    pub(crate) target: &'a [u8],
    /// 値の SHA-256。平文は受け取らない（SECR-1）。
    pub(crate) hash: &'a [u8],
    pub(crate) kind: &'static str,
    pub(crate) at_ms: i64,
    pub(crate) expires_at_ms: i64,
}

/// 発行のトランザクション内の全文。
///
/// - 前提: `BEGIN` の直後に呼ぶ。commit・rollback は呼び出し側（拒否は rollback で何も残さない。HOST-11）。
/// - エラー: 条件・発行者・対象の不成立は区別しない拒否（THRT-25）。値の重複は `AlreadyRegistered`。
pub(crate) async fn issue_statements(
    tx: &mut Transaction<'_, Postgres>,
    a: &IssueArgs<'_>,
) -> Result<(), StoreError> {
    let db = |e| classify_sqlx(&e);
    let refused = StoreError::Rejected(Rejection::AlreadyConsumed);
    begin_ledger_backed(tx).await?;
    require_acting_session(tx, a.session, a.issuer, a.at_ms).await?;
    // 対象の状態の行の排他が、同じ対象への同時の発行を直列にする。
    let states = lock_states(tx, vec![a.issuer.to_vec(), a.target.to_vec()]).await?;
    require_qualified_issuer(tx, a.issuer).await?;

    let exists: bool = sqlx::query_scalar(PRINCIPAL_EXISTS)
        .bind(a.target)
        .fetch_one(&mut **tx)
        .await
        .map_err(db)?;
    let (_, state) = states
        .iter()
        .find(|(id, _)| id.as_slice() == a.target)
        .ok_or(StoreError::Unknown)?;
    if !exists || stored_state(state.as_deref())? != PrincipalState::Active {
        return Err(refused);
    }

    let n = sqlx::query(ISSUE)
        .bind(a.session)
        .bind(a.issuer)
        .bind(a.at_ms)
        .bind(a.target)
        .bind(a.hash)
        .bind(a.expires_at_ms)
        .execute(&mut **tx)
        .await
        .map_err(db)?
        .rows_affected();
    if n == 0 {
        return Err(refused);
    }
    expect_one(n)?;
    // 記録は最後。対象は発行した本人。
    let n = sqlx::query(INSERT_RECORD)
        .bind(a.issuer)
        .bind(a.kind)
        .execute(&mut **tx)
        .await
        .map_err(db)?
        .rows_affected();
    expect_one(n)
}

#[cfg(test)]
mod tests {
    use super::ISSUE;

    // AUDB-2: 書き込みの文は、条件を全部持つ 1 文である。
    #[test]
    fn issue_write_is_one_statement_with_every_condition() {
        for part in [
            "s.session_id_sha256 = $1",
            "p.principal_id = $2",
            "s.revoked_at_ms IS NULL",
            "$3 < s.expires_at_ms",
            "s.scope = 'standard'",
            "THEN $3 < s.last_active_at_ms + s.idle_timeout_ms ELSE false END",
            "r.principal_id = $2 AND r.role = 'administrator'",
            "(t.state IS NULL OR t.state = 'active')",
            "n.principal_id = $4 AND (u.state IS NULL OR u.state = 'active')",
            "UPDATE reinvitations SET revoked = TRUE FROM allowed",
            "SELECT $5, $4, $6, $2 FROM allowed",
            // 条件の結合・桁あふれの守り・旧い行の条件。
            "SELECT 1 WHERE EXISTS (SELECT 1 FROM auth_sessions s \
            JOIN session_principals p ON p.session_row_id = s.row_id WHERE ",
            "s.session_id_sha256 = $1 AND p.principal_id = $2 AND s.revoked_at_ms IS NULL \
            AND $3 < s.expires_at_ms AND s.scope = 'standard' AND CASE ",
            "CASE WHEN s.last_active_at_ms <= 9223372036854775807 - s.idle_timeout_ms",
            "ELSE false END) AND EXISTS (SELECT 1 FROM principal_roles r JOIN ",
            "(t.state IS NULL OR t.state = 'active')) AND EXISTS (SELECT 1 FROM principals n JOIN ",
            "WHERE principal_id = $4 AND NOT consumed AND NOT revoked)",
        ] {
            assert!(ISSUE.contains(part), "{part}");
        }
        assert!(!ISSUE.contains("ON CONFLICT"));
        assert!(!ISSUE.contains(';'));
    }
}
