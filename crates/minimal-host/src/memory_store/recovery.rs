//! 復旧コードの消費・所有者の照会・失効・再発行（`AUDB-12`・`AUDB-49`・`SECR-3`・`SECR-4`）。

use fandhe_auth_core::db_contract::{
    ChangeKind, PresentedRecoveryCode, PrincipalId, Recorded, RecoveryCodeId, RecoveryCodeReissue,
    RecoveryCodeRevocation, Rejection, StoreError,
};
use fandhe_auth_secret::SecretString;

use super::digest::{Digest, sha256};
use super::records::{ChangeEntry, Target, check_kinds};
use super::{MemoryStore, State, fail_at, rejected};

#[derive(Clone)]
pub(super) struct RecoveryRow {
    principal: PrincipalId,
    secret: Digest,
    consumed: bool,
    revoked: bool,
}

impl RecoveryRow {
    fn unused(&self) -> bool {
        !self.consumed && !self.revoked
    }
}

/// 再発行の失敗の注入点（試験専用。仮称）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReissueInjection {
    /// 旧いコードの失効の後。
    AfterRevoke,
    /// 新しいコードの保存の後。
    AfterStore,
    /// 記録を書いた後、確定の直前。
    BeforeCommit,
}

/// 本人の未使用の行を失効済みにし、その件数を返す。
fn retire_unused(state: &mut State, principal: &PrincipalId) -> usize {
    let mut n = 0;
    for row in state.recovery.values_mut() {
        if row.unused() && row.principal == *principal {
            row.revoked = true;
            n += 1;
        }
    }
    n
}

impl MemoryStore {
    /// 識別部なし・別の本人・不一致・消費済み・失効済みは同じ拒否（`THRT-25`）。
    pub(super) fn spend_recovery_code(
        &self,
        code: &PresentedRecoveryCode,
    ) -> Result<(), StoreError> {
        let secret = sha256(code.secret());
        self.atomically(|s| {
            let row = s
                .recovery
                .get_mut(code.id())
                .filter(|r| r.unused() && r.principal == *code.principal() && r.secret == secret)
                .ok_or_else(|| rejected(Rejection::AlreadyConsumed))?;
            row.consumed = true;
            Ok(())
        })
    }

    pub(super) fn owner_of_recovery_code(
        &self,
        id: &RecoveryCodeId,
        secret: &SecretString,
    ) -> Result<Option<PrincipalId>, StoreError> {
        let secret = sha256(secret);
        Ok(self
            .lock()?
            .recovery
            .get(id)
            .filter(|r| r.unused() && r.secret == secret)
            .map(|r| r.principal.clone()))
    }

    /// 対象が 0 件のときは記録も足さない。
    pub(super) fn retire_recovery_codes(
        &self,
        revocation: Recorded<RecoveryCodeRevocation>,
    ) -> Result<(), StoreError> {
        let (change, records) = revocation.into_parts();
        check_kinds(&records, &[ChangeKind::Revocation])?;
        self.atomically(|s| {
            if retire_unused(s, change.principal()) > 0 {
                s.changes.push(ChangeEntry {
                    target: Target::RecoveryCodes(change.principal().clone()),
                    kind: ChangeKind::Revocation,
                    at_ms: change.at_ms(),
                });
            }
            Ok(())
        })
    }

    pub(super) fn replace_recovery_codes(
        &self,
        reissue: Recorded<RecoveryCodeReissue>,
        stop: Option<ReissueInjection>,
    ) -> Result<(), StoreError> {
        let (change, records) = reissue.into_parts();
        let kinds = check_kinds(&records, &[ChangeKind::Revocation, ChangeKind::Issuance])?;
        self.atomically(|s| {
            retire_unused(s, change.principal());
            fail_at(stop, ReissueInjection::AfterRevoke)?;
            for code in change.codes() {
                if s.recovery.contains_key(code.id()) {
                    return Err(rejected(Rejection::AlreadyRegistered));
                }
                let row = RecoveryRow {
                    principal: change.principal().clone(),
                    secret: sha256(code.secret()),
                    consumed: false,
                    revoked: false,
                };
                s.recovery.insert(code.id().clone(), row);
            }
            fail_at(stop, ReissueInjection::AfterStore)?;
            for kind in kinds {
                s.changes.push(ChangeEntry {
                    target: Target::RecoveryCodes(change.principal().clone()),
                    kind,
                    at_ms: change.at_ms(),
                });
            }
            fail_at(stop, ReissueInjection::BeforeCommit)
        })
    }

    /// 試験専用: `at` で失敗させる再発行。契約の操作と同じ経路を通る。
    ///
    /// # Errors
    /// 注入点で [`StoreError::Unknown`]。それより前の拒否は契約の操作と同じ。
    pub async fn reissue_recovery_codes_interrupted(
        &self,
        reissue: Recorded<RecoveryCodeReissue>,
        at: ReissueInjection,
    ) -> Result<(), StoreError> {
        self.replace_recovery_codes(reissue, Some(at))
    }
}
