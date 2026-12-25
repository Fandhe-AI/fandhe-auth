//! 復旧コードの消費・所有者の照会・失効・再発行と、復旧の開始（`AUDB-12`・`AUDB-49`・`AUDB-54`・`SECR-3`・`SECR-4`）。

use fandhe_auth_core::db_contract::{
    ChangeKind, PresentedRecoveryCode, PrincipalId, Recorded, RecoveryCodeId, RecoveryCodeReissue,
    RecoveryCodeRevocation, RecoveryStart, Rejection, SessionScope, StoreError,
};
use fandhe_auth_secret::SecretString;

use super::auth_code::RecordCounts;
use super::digest::{Digest, sha256, sha256_session};
use super::records::{ChangeEntry, Target, check_kinds};
use super::session::SessionRow;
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

/// 復旧の開始の失敗の注入点（試験専用。仮称）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryStartInjection {
    /// コードの消費の後。
    AfterConsume,
    /// 復旧セッションの発行の後。
    AfterSession,
    /// 記録を書いた後、確定の直前。
    BeforeCommit,
}

/// 本人の一致する未使用のコードを消費済みにする。不一致の理由は区別しない。
fn consume(state: &mut State, code: &PresentedRecoveryCode) -> Result<(), StoreError> {
    let secret = sha256(code.secret());
    let row = state
        .recovery
        .get_mut(code.id())
        .filter(|r| r.unused() && r.principal == *code.principal() && r.secret == secret)
        .ok_or_else(|| rejected(Rejection::AlreadyConsumed))?;
    row.consumed = true;
    Ok(())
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
    /// 試験の準備専用: 未消費の復旧コードを 1 件置く（契約の操作ではない）。
    #[cfg(test)]
    pub(super) fn put_recovery_code(&self, code: &PresentedRecoveryCode) -> Result<(), StoreError> {
        let row = RecoveryRow {
            principal: code.principal().clone(),
            secret: sha256(code.secret()),
            consumed: false,
            revoked: false,
        };
        self.atomically(|s| {
            s.recovery.insert(code.id().clone(), row);
            Ok(())
        })
    }

    /// 識別部なし・別の本人・不一致・消費済み・失効済みは同じ拒否（`THRT-25`）。
    pub(super) fn spend_recovery_code(
        &self,
        code: &PresentedRecoveryCode,
    ) -> Result<(), StoreError> {
        self.atomically(|s| consume(s, code))
    }

    /// コードの消費と復旧セッションの発行は同じ単位（`AUDB-54`）。
    pub(super) fn begin_recovery(
        &self,
        start: Recorded<RecoveryStart>,
        stop: Option<RecoveryStartInjection>,
    ) -> Result<(), StoreError> {
        let (change, records) = start.into_parts();
        let kinds = check_kinds(&records, &[])?;
        let key = sha256_session(change.session());
        let principal = change.code().principal();
        self.atomically(|s| {
            consume(s, change.code())?;
            fail_at(stop, RecoveryStartInjection::AfterConsume)?;
            if s.sessions.contains_key(&key) {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            let row = SessionRow {
                scope: Some(SessionScope::RecoveryPasskeyRegistration),
                ..SessionRow::new(
                    Some(principal.clone()),
                    change.at_ms(),
                    change.expires_at_ms(),
                )
            };
            s.sessions.insert(key, row);
            fail_at(stop, RecoveryStartInjection::AfterSession)?;
            for kind in kinds {
                s.changes.push(ChangeEntry {
                    target: Target::RecoveryCodes(principal.clone()),
                    kind,
                    at_ms: change.at_ms(),
                });
            }
            fail_at(stop, RecoveryStartInjection::BeforeCommit)
        })
    }

    /// 試験専用: `at` で失敗させる復旧の開始。契約の操作と同じ経路を通る。
    ///
    /// # Errors
    /// 注入点で [`StoreError::Unknown`]。それより前の拒否は契約の操作と同じ。
    pub async fn start_recovery_interrupted(
        &self,
        start: Recorded<RecoveryStart>,
        at: RecoveryStartInjection,
    ) -> Result<(), StoreError> {
        self.begin_recovery(start, Some(at))
    }

    /// 試験の読み返し: 本人の有効な（未失効・期限内の）復旧セッションの件数。
    ///
    /// # Errors
    /// ロックが毒されていれば `Unknown`。
    pub async fn count_recovery_sessions(
        &self,
        principal: &PrincipalId,
        now_ms: i64,
    ) -> Result<usize, StoreError> {
        Ok(self
            .lock()?
            .sessions
            .values()
            .filter(|r| {
                r.scope == Some(SessionScope::RecoveryPasskeyRegistration)
                    && r.principal.as_ref() == Some(principal)
                    && r.valid(now_ms)
            })
            .count())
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

    /// 試験の読み返し: 本人の復旧コードの記録の件数。
    ///
    /// # Errors
    /// ロックが毒されていれば `Unknown`。
    pub async fn count_recovery_records(
        &self,
        principal: &PrincipalId,
    ) -> Result<RecordCounts, StoreError> {
        let target = Target::RecoveryCodes(principal.clone());
        let state = self.lock()?;
        let count = |kind| {
            state
                .changes
                .iter()
                .filter(|c| c.target == target && c.kind == kind)
                .count()
        };
        Ok(RecordCounts {
            issuance: count(ChangeKind::Issuance),
            revocation: count(ChangeKind::Revocation),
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
