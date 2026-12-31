//! 追記の操作を通さずに、参照実装の台帳へ 1 件を足す試験専用の部品（TASK-617 7/8）。
//!
//! 本番の型には置かない。参照実装の関数を直接呼び、actor と書き手の欠けは NULL で入れる。値は全て bind で渡す。
//! 失敗は固定の誤りに倒し、DB の誤りの文を出さない（SECR-23）。

use fandhe_auth_core::db_contract::{
    LedgerActor, LedgerChange, LedgerEntryKind, LedgerSeq, LedgerTarget, LedgerWriterId, StoreError,
};
use sqlx::PgPool;

const APPEND: &str = "SELECT seq FROM public.append_tombstone_ledger($1, $2, $3, $4, $5, $6, $7)";

/// 参照実装の保存の語。この試験が使う種類だけを持ち、ほかは足さない。
fn kind_text(kind: LedgerEntryKind) -> Result<&'static str, StoreError> {
    use LedgerEntryKind as K;
    Ok(match kind {
        K::CredentialRemoval => "credential_removal",
        K::RecoveryCredentialRemoval => "recovery_credential_removal",
        K::PrincipalSuspension => "principal_suspension",
        K::PrincipalReactivation => "principal_reactivation",
        K::PrincipalDeletion => "principal_deletion",
        K::SigningKeyRetirement => "signing_key_retirement",
        K::PrincipalApiKeysRevocation => "principal_api_keys_revocation",
        K::ContactChange => "contact_change",
        K::ConnectionDisable => "connection_disable",
        K::ConnectionReenable => "connection_reenable",
        K::Mark => "mark",
        _ => return Err(StoreError::Unknown),
    })
}

fn target_columns(target: &LedgerTarget) -> Result<(&'static str, Option<Vec<u8>>), StoreError> {
    let (kind, id): (_, &[u8]) = match target {
        LedgerTarget::Principal(id) => ("principal", id.as_bytes()),
        LedgerTarget::Credential(id) => ("credential", id.as_bytes()),
        LedgerTarget::SigningKey(id) => ("signing_key", id.as_str().as_bytes()),
        LedgerTarget::Connection(id) => ("connection", id.as_str().as_bytes()),
        LedgerTarget::NoTarget => return Ok(("none", None)),
        _ => return Err(StoreError::Unknown),
    };
    Ok((kind, Some(id.to_vec())))
}

type ActorColumns = (Option<&'static str>, Option<Vec<u8>>);

fn actor_columns(actor: Option<&LedgerActor>) -> Result<ActorColumns, StoreError> {
    let (kind, id) = match actor {
        None => return Ok((None, None)),
        Some(LedgerActor::Principal(id)) => ("principal", Some(id.as_bytes().to_vec())),
        Some(LedgerActor::Operator(id)) => ("operator", Some(id.as_bytes().to_vec())),
        Some(LedgerActor::AutomaticMark) => ("automatic_mark", None),
        Some(LedgerActor::AutomaticRecord) => ("automatic_record", None),
        Some(_) => return Err(StoreError::Unknown),
    };
    Ok((Some(kind), id))
}

/// 1 件を足して、採番した番号を返す。
pub async fn append_raw(
    ledger: &PgPool,
    change: &LedgerChange,
    actor: Option<&LedgerActor>,
    at_ms: i64,
    writer: Option<LedgerWriterId>,
) -> Result<LedgerSeq, StoreError> {
    let kind = kind_text(change.kind())?;
    let (target_kind, target_id) = target_columns(change.target())?;
    let (actor_kind, actor_id) = actor_columns(actor)?;
    let seq: Option<i64> = sqlx::query_scalar(APPEND)
        .bind(kind)
        .bind(target_kind)
        .bind(target_id)
        .bind(actor_kind)
        .bind(actor_id)
        .bind(at_ms)
        .bind(writer.map(|w| w.to_bytes().to_vec()))
        .fetch_optional(ledger)
        .await
        .map_err(|_| StoreError::Unknown)?;
    seq.and_then(LedgerSeq::new).ok_or(StoreError::Unknown)
}
