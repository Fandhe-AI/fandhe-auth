//! 管理者の再招待の発行の手順（`LIFE-40`・`SESS-38`。試験専用の参照実装）。
//!
//! 読み取りと書き込みを 1 文にまとめず、先にロックして後の文で書く。READ COMMITTED では、ロックを待った後も
//! 同じ文の中の UPDATE は文の開始の時点の行しか見ず、並行して確定した再招待を取りこぼす（`AUDB-2`）。
//! ロックの順はセッション → 状態（ID の順）→ 役割 → `reinvitations` → `change_records`。

use fandhe_auth_core::db_contract::{PrincipalState, Rejection, StoreError};
use sqlx::{Postgres, Transaction};

use crate::invitation::{INSERT_RECORD, classify_sqlx, expect_one, require_qualified_issuer};
use crate::ledger_application::begin_ledger_backed;
use crate::principal_state::{PRINCIPAL_EXISTS, lock_states, stored_state};
use crate::session::require_acting_session;

/// 同じ対象の未消費の旧い再招待を、発行した本人によらず使えなくする。
const REVOKE_PREVIOUS: &str = "UPDATE reinvitations SET revoked = TRUE \
    WHERE principal_id = $1 AND NOT consumed AND NOT revoked";
const INSERT: &str = "INSERT INTO reinvitations \
    (secret_sha256, principal_id, expires_at_ms, issuer_principal_id) VALUES ($1, $2, $3, $4)";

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

    sqlx::query(REVOKE_PREVIOUS)
        .bind(a.target)
        .execute(&mut **tx)
        .await
        .map_err(db)?;
    let n = sqlx::query(INSERT)
        .bind(a.hash)
        .bind(a.target)
        .bind(a.expires_at_ms)
        .bind(a.issuer)
        .execute(&mut **tx)
        .await
        .map_err(db)?
        .rows_affected();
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
