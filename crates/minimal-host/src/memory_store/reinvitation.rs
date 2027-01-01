//! 再招待の発行・消費と、登録の冪等の記録の書き込み・照合（`AUDB-49`・`LIFE-5`・`LIFE-11`）。

use fandhe_auth_core::db_contract::{
    ChangeKind, PresentedReinvitation, PrincipalId, Recorded, RegistrationAttempt,
    RegistrationReplay, ReinvitationIssuance, ReinvitationRedemption, Rejection, StoreError,
};

use super::credential::add_credential;
use super::digest::{Digest, sha256};
use super::records::{ChangeEntry, Target, check_kinds};
use super::redemption::{AttemptRow, acting_holds, issuer_holds, seed_issuer_row};
use super::{MemoryStore, State, fail_at, rejected};

#[derive(Clone)]
pub(super) struct ReinvitationRow {
    principal: PrincipalId,
    expires_at_ms: i64,
    consumed: bool,
    /// 発行した本人。無い再招待は消費できない。
    issuer: Option<PrincipalId>,
    revoked: bool,
}

/// `issuer` が発行した未消費の再招待を使えなくする（停止・削除・降格と同じ単位で呼ぶ）。
pub(super) fn revoke_issued_reinvitations(state: &mut State, issuer: &PrincipalId) {
    for row in state.reinvitations.values_mut() {
        if !row.consumed && row.issuer.as_ref() == Some(issuer) {
            row.revoked = true;
        }
    }
}

/// 再招待の消費の失敗の注入点（試験専用。仮称）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReinvitationInjection {
    /// 再招待の消費の後。
    AfterConsume,
    /// credential の登録の後。
    AfterCredential,
    /// 記録を書いた後、確定の直前。
    BeforeCommit,
}

impl MemoryStore {
    /// 条件・発行者・対象・値の重複の確認と、旧い再招待の失効・挿入・記録を 1 回のロックで行う
    /// （`SESS-38`・`AUDB-2`）。値はハッシュだけを鍵にする（`SECR-1`）。
    ///
    /// `interrupted` は試験専用の失敗の注入で、行を足した後、記録の前に失敗する。
    pub(super) fn issue_again(
        &self,
        issuance: Recorded<ReinvitationIssuance>,
        interrupted: bool,
    ) -> Result<(), StoreError> {
        let (change, records) = issuance.into_parts();
        let made = ChangeKind::AdministratorReinvitationIssuance;
        if !matches!(records.as_slice(), [one] if one.kind() == made) {
            return Err(StoreError::Unknown);
        }
        let key = sha256(change.reinvitation().secret());
        let acting = change.acting_session();
        let target = change.target();
        self.atomically(|s| {
            acting_holds(s, acting)?;
            if !issuer_holds(s, Some(acting.principal()))
                || !s.principals.contains_key(target)
                || s.inactive_principals.contains(target)
            {
                return Err(rejected(Rejection::AlreadyConsumed));
            }
            if s.reinvitations.contains_key(&key) {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            for row in s.reinvitations.values_mut() {
                if !row.consumed && row.principal == *target {
                    row.revoked = true;
                }
            }
            let row = ReinvitationRow {
                principal: target.clone(),
                expires_at_ms: change.expires_at_ms(),
                consumed: false,
                issuer: Some(acting.principal().clone()),
                revoked: false,
            };
            s.reinvitations.insert(key, row);
            if interrupted {
                return Err(StoreError::Unknown);
            }
            s.changes.push(ChangeEntry {
                target: Target::Principal(acting.principal().clone()),
                kind: made,
                at_ms: acting.at_ms(),
            });
            Ok(())
        })
    }

    /// 本人は作らず、再招待に結び付いた既存の本人へ credential を足す。
    pub(super) fn redeem_again(
        &self,
        redemption: Recorded<ReinvitationRedemption>,
        now_ms: i64,
        stop: Option<ReinvitationInjection>,
    ) -> Result<PrincipalId, StoreError> {
        let (change, records) = redemption.into_parts();
        let kinds = check_kinds(&records, &[])?;
        let key = sha256(change.reinvitation().secret());
        let credential = change.new_credential().clone();
        self.atomically(|s| {
            let row = s
                .reinvitations
                .get(&key)
                // 停止中・削除済みの本人は、ほかの不一致と同じ拒否で、再招待を消費しない（`LIFE-52`・`LIFE-54`）。
                .filter(|r| {
                    !r.consumed
                        && !r.revoked
                        && s.principals.contains_key(&r.principal)
                        && !s.inactive_principals.contains(&r.principal)
                })
                .cloned()
                .ok_or_else(|| rejected(Rejection::AlreadyConsumed))?;
            if now_ms >= row.expires_at_ms {
                return Err(rejected(Rejection::Expired));
            }
            if !issuer_holds(s, row.issuer.as_ref()) {
                return Err(rejected(Rejection::AlreadyConsumed));
            }
            if let Some(one) = s.reinvitations.get_mut(&key) {
                one.consumed = true;
            }
            let principal = row.principal;
            fail_at(stop, ReinvitationInjection::AfterConsume)?;
            add_credential(s, &principal, &credential)?;
            fail_at(stop, ReinvitationInjection::AfterCredential)?;
            for kind in kinds {
                s.changes.push(ChangeEntry {
                    target: Target::Principal(principal.clone()),
                    kind,
                    at_ms: now_ms,
                });
            }
            fail_at(stop, ReinvitationInjection::BeforeCommit)?;
            Ok(principal)
        })
    }

    /// `state` につき 1 件だけ書く。本人が無ければ行を作らない。
    pub(super) fn put_attempt(
        &self,
        attempt: Recorded<RegistrationAttempt>,
    ) -> Result<(), StoreError> {
        let (change, records) = attempt.into_parts();
        let kinds = check_kinds(&records, &[])?;
        let row = AttemptRow {
            invitation: sha256(change.invitation().secret()),
            principal: change.principal().clone(),
            credential: change.credential().clone(),
            binding: sha256(change.binding().secret()),
            at_ms: change.at_ms(),
        };
        self.atomically(|s| {
            if !s.principals.contains_key(change.principal()) {
                return Err(rejected(Rejection::AlreadyConsumed));
            }
            if s.attempts.contains_key(change.state()) {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            s.attempts.insert(change.state().clone(), row);
            for kind in kinds {
                s.changes.push(ChangeEntry {
                    target: Target::Principal(change.principal().clone()),
                    kind,
                    at_ms: change.at_ms(),
                });
            }
            Ok(())
        })
    }

    /// 全て一致したときだけ本人を返し、一部の一致と記録なしは区別しない（`THRT-25`）。
    pub(super) fn find_attempt(
        &self,
        replay: &RegistrationReplay,
    ) -> Result<Option<PrincipalId>, StoreError> {
        let invitation: Digest = sha256(replay.invitation().secret());
        let binding = sha256(replay.binding().secret());
        Ok(self
            .lock()?
            .attempts
            .get(replay.state())
            .filter(|a| {
                a.invitation == invitation
                    && a.binding == binding
                    && a.credential == *replay.credential()
            })
            .map(|a| a.principal.clone()))
    }

    /// 試験の準備専用: 本人に結び付いた未消費の再招待を、有効な管理者を発行者にして置く（契約の操作ではない）。
    ///
    /// # Errors
    /// 同じ再招待があれば `AlreadyRegistered`。
    pub async fn seed_reinvitation(
        &self,
        reinvitation: &PresentedReinvitation,
        principal: &PrincipalId,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        let key = sha256(reinvitation.secret());
        self.atomically(|s| {
            if s.reinvitations.contains_key(&key) {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            let row = ReinvitationRow {
                principal: principal.clone(),
                expires_at_ms,
                consumed: false,
                issuer: Some(seed_issuer_row(s)?),
                revoked: false,
            };
            s.reinvitations.insert(key, row);
            Ok(())
        })
    }

    /// 試験の準備専用: 発行者の無い再招待を置く（契約の操作ではない）。
    ///
    /// # Errors
    /// 同じ再招待があれば `AlreadyRegistered`。
    pub async fn seed_reinvitation_without_issuer(
        &self,
        reinvitation: &PresentedReinvitation,
        principal: &PrincipalId,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        self.seed_reinvitation(reinvitation, principal, expires_at_ms)
            .await?;
        let key = sha256(reinvitation.secret());
        self.atomically(|s| {
            if let Some(row) = s.reinvitations.get_mut(&key) {
                row.issuer = None;
            }
            Ok(())
        })
    }

    /// 試験の読み返し: 指定した値の再招待の行の数。
    ///
    /// # Errors
    /// ロックが毒されていれば `Unknown`。
    pub async fn count_reinvitation_rows(
        &self,
        reinvitation: &PresentedReinvitation,
    ) -> Result<usize, StoreError> {
        let key = sha256(reinvitation.secret());
        Ok(usize::from(self.lock()?.reinvitations.contains_key(&key)))
    }

    /// 試験専用: `at` で失敗させる再招待の消費。契約の操作と同じ経路を通る。
    ///
    /// # Errors
    /// 注入点で [`StoreError::Unknown`]。それより前の拒否は契約の操作と同じ。
    pub async fn redeem_reinvitation_interrupted(
        &self,
        redemption: Recorded<ReinvitationRedemption>,
        now_ms: i64,
        at: ReinvitationInjection,
    ) -> Result<PrincipalId, StoreError> {
        self.redeem_again(redemption, now_ms, Some(at))
    }
}
