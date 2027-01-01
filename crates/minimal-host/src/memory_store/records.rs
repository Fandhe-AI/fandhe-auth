//! 変更の記録と、呼び出し側が渡す種別の検査（`HOST-11`・`HOST-12`）。
//!
//! 記録は対象の内部の鍵・種別・時刻だけを持ち、秘密値と自由文を持たない（`HOST-10`・`SECR-23`）。

use fandhe_auth_core::db_contract::{
    AgentRegistrationId, ChangeKind, ChangeRecord, CredentialId, PrincipalId, RefreshJti,
    StoreError,
};
use fandhe_auth_core::external_login::ConnectionId;

use super::digest::Digest;

/// 記録の対象。
#[derive(Clone, PartialEq, Eq)]
pub(super) enum Target {
    AuthCode(Digest),
    RefreshJti(RefreshJti),
    Principal(PrincipalId),
    RecoveryCodes(PrincipalId),
    Session(Digest),
    Credential(CredentialId),
    Agent(AgentRegistrationId),
    Connection(ConnectionId),
}

/// 状態の変更と同じ単位で残す 1 件。
#[derive(Clone, PartialEq, Eq)]
pub(super) struct ChangeEntry {
    pub(super) target: Target,
    pub(super) kind: ChangeKind,
    pub(super) at_ms: i64,
}

/// 知らない種別が 1 件でもある、または `required` が欠けるときは `Unknown`。状態に触れる前に呼ぶ。
pub(super) fn check_kinds(
    records: &[ChangeRecord],
    required: &[ChangeKind],
) -> Result<Vec<ChangeKind>, StoreError> {
    let kinds: Vec<ChangeKind> = records.iter().map(ChangeRecord::kind).collect();
    let known = kinds.iter().all(|k| {
        matches!(
            k,
            ChangeKind::Issuance
                | ChangeKind::Revocation
                | ChangeKind::Link
                | ChangeKind::Unlink
                | ChangeKind::PrincipalCreation
                | ChangeKind::FirstPasskeyGrantIssuance
                | ChangeKind::FirstPasskeyGrantConsumption
                | ChangeKind::Reauthentication
                | ChangeKind::AdministratorInvitationIssuance
                | ChangeKind::AdministratorReinvitationIssuance
        )
    });
    if known && required.iter().all(|r| kinds.contains(r)) {
        Ok(kinds)
    } else {
        Err(StoreError::Unknown)
    }
}
