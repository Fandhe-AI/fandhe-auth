//! 復旧コードの消費・所有者の照会・失効・再発行と、復旧の開始・完了（`AUDB-12`・`AUDB-49`・`AUDB-54`・`SECR-3`・`SECR-4`）。

use fandhe_auth_core::db_contract::{
    ChangeKind, NewRecoveryCode, PresentedRecoveryCode, PrincipalId, Recorded, RecoveryCodeId,
    RecoveryCodeReissue, RecoveryCodeRevocation, RecoveryCompletion, RecoveryStart, Rejection,
    SessionScope, StoreError,
};
use fandhe_auth_secret::SecretString;

use super::auth_code::RecordCounts;
use super::credential::add_credential;
use super::digest::{Digest, sha256, sha256_session};
use super::own_session::require_acting;
use super::records::{ChangeEntry, Target, check_kinds};
use super::revocation::{apply, plan_of_whole_principal};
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
    /// 復旧セッションの失効の後。
    AfterRevokeSessions,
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

/// 復旧の完了の失敗の注入点（試験専用。仮称）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RecoveryCompleteInjection {
    /// 復旧セッションを使用済みにした後。
    AfterMarkUsed,
    /// 旧い認証手段の失効の後。
    AfterRevokeCredentials,
    /// 新しい認証手段の登録の後。
    AfterRegisterCredential,
    /// 残りのコードの失効の後。
    AfterRevokeCodes,
    /// 新しいコードの保存の後。
    AfterReissueCodes,
    /// セッション等の失効と通知の記録の後。
    AfterRevocation,
    /// 確定の直前。
    BeforeCommit,
}

/// 新しいコードを保存する。同じ識別部があれば拒否する。
fn put_codes(
    state: &mut State,
    principal: &PrincipalId,
    codes: &[NewRecoveryCode],
) -> Result<(), StoreError> {
    for code in codes {
        if state.recovery.contains_key(code.id()) {
            return Err(rejected(Rejection::AlreadyRegistered));
        }
        let row = RecoveryRow {
            principal: principal.clone(),
            secret: sha256(code.secret()),
            consumed: false,
            revoked: false,
        };
        state.recovery.insert(code.id().clone(), row);
    }
    Ok(())
}

/// 試験の準備専用: 提示の形のコードを未使用で置く。
#[cfg(test)]
pub(super) fn seed_code(state: &mut State, code: &PresentedRecoveryCode) {
    let row = RecoveryRow {
        principal: code.principal().clone(),
        secret: sha256(code.secret()),
        consumed: false,
        revoked: false,
    };
    state.recovery.insert(code.id().clone(), row);
}

/// 試験の読み返し: 本人のコードの（未使用, 使用済み, 失効）の件数。
#[cfg(test)]
pub(super) fn code_counts(state: &State, principal: &PrincipalId) -> (usize, usize, usize) {
    let own = || {
        state
            .recovery
            .values()
            .filter(|r| r.principal == *principal)
    };
    (
        own().filter(|r| r.unused()).count(),
        own().filter(|r| r.consumed).count(),
        own().filter(|r| r.revoked).count(),
    )
}

/// 本人の一致する未使用のコードを消費済みにする。不一致の理由は区別しない。
///
/// 停止中・削除済みの本人のコードは、ほかの不一致と同じ拒否で、使用済みにしない
/// （`LIFE-52`・`LIFE-54`・`D-2026-12-12-14`）。復旧の開始と単独の消費の両方がここを通る。
fn consume(state: &mut State, code: &PresentedRecoveryCode) -> Result<(), StoreError> {
    if state.inactive_principals.contains(code.principal()) {
        return Err(rejected(Rejection::AlreadyConsumed));
    }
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

/// 本人の復旧セッションを全て失効させ、その件数を返す。通常のセッションと別の本人の行は変えない。
fn end_recovery_sessions(state: &mut State, principal: &PrincipalId, at_ms: i64) -> usize {
    let mut n = 0;
    for row in state.sessions.values_mut() {
        if row.scope == Some(SessionScope::RecoveryPasskeyRegistration)
            && row.principal.as_ref() == Some(principal)
            && row.revoked_at_ms.is_none()
        {
            row.end(at_ms);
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

    /// 復旧セッションの使用済み化・旧い認証手段の全削除・新しい登録・コードの入れ替え・本人の全セッションと
    /// 全登録の失効と通知を同じ単位で行う（`AUDB-54`）。条件に合わない理由は区別しない（`THRT-25`）。
    pub(super) fn finish_recovery(
        &self,
        completion: Recorded<RecoveryCompletion>,
        stop: Option<RecoveryCompleteInjection>,
    ) -> Result<(), StoreError> {
        use RecoveryCompleteInjection as P;
        let (change, records) = completion.into_parts();
        let kinds = check_kinds(&records, &[])?;
        // 適用済みの番号を持たないので、台帳の記録を伴う呼び出しは何も変えない（黙って無視しない）。
        if change.ledger_records().is_some() {
            return Err(StoreError::Unknown);
        }
        let key = sha256_session(change.session());
        let principal = change.credential().principal();
        let at_ms = change.at_ms();
        self.atomically(|s| {
            // 開始の後に無効になった本人も、完了できない（`LIFE-52`・`LIFE-54`）。復旧セッションは使用済みにしない。
            if s.inactive_principals.contains(principal) {
                return Err(rejected(Rejection::AlreadyConsumed));
            }
            let session = s
                .sessions
                .get_mut(&key)
                .filter(|r| {
                    r.valid(at_ms)
                        && r.scope == Some(SessionScope::RecoveryPasskeyRegistration)
                        && r.principal.as_ref() == Some(principal)
                })
                .ok_or_else(|| rejected(Rejection::AlreadyConsumed))?;
            session.end(at_ms);
            for kind in &kinds {
                s.changes.push(ChangeEntry {
                    target: Target::Session(key),
                    kind: *kind,
                    at_ms,
                });
            }
            fail_at(stop, P::AfterMarkUsed)?;
            for row in &mut s.credentials {
                if row.principal == *principal {
                    row.revoked_at_ms.get_or_insert(at_ms);
                }
            }
            fail_at(stop, P::AfterRevokeCredentials)?;
            add_credential(s, principal, change.credential().credential_id())?;
            fail_at(stop, P::AfterRegisterCredential)?;
            retire_unused(s, principal);
            fail_at(stop, P::AfterRevokeCodes)?;
            put_codes(s, principal, change.codes())?;
            // 再発行と同じく、本人の復旧コードの記録を残す。
            for kind in &kinds {
                s.changes.push(ChangeEntry {
                    target: Target::RecoveryCodes(principal.clone()),
                    kind: *kind,
                    at_ms,
                });
            }
            fail_at(stop, P::AfterReissueCodes)?;
            let plan = plan_of_whole_principal(s, principal);
            let target = Target::Principal(principal.clone());
            apply(s, &plan, &target, &kinds, at_ms, true, None)?;
            fail_at(stop, P::AfterRevocation)?;
            fail_at(stop, P::BeforeCommit)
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

    /// 未使用のコードと復旧セッションを同じ単位で失効させる。どちらも無いときは記録も足さない。
    pub(super) fn retire_recovery_codes(
        &self,
        revocation: Recorded<RecoveryCodeRevocation>,
        stop: Option<ReissueInjection>,
    ) -> Result<(), StoreError> {
        let (change, records) = revocation.into_parts();
        check_kinds(&records, &[ChangeKind::Revocation])?;
        self.atomically(|s| {
            let codes = retire_unused(s, change.principal());
            fail_at(stop, ReissueInjection::AfterRevoke)?;
            let sessions = end_recovery_sessions(s, change.principal(), change.at_ms());
            fail_at(stop, ReissueInjection::AfterRevokeSessions)?;
            if codes > 0 || sessions > 0 {
                s.changes.push(ChangeEntry {
                    target: Target::RecoveryCodes(change.principal().clone()),
                    kind: ChangeKind::Revocation,
                    at_ms: change.at_ms(),
                });
            }
            fail_at(stop, ReissueInjection::BeforeCommit)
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
            require_acting(s, change.acting_session())?;
            retire_unused(s, change.principal());
            fail_at(stop, ReissueInjection::AfterRevoke)?;
            end_recovery_sessions(s, change.principal(), change.at_ms());
            fail_at(stop, ReissueInjection::AfterRevokeSessions)?;
            put_codes(s, change.principal(), change.codes())?;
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
