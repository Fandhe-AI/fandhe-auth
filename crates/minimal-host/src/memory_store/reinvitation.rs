//! 再招待の消費と、登録の冪等の記録の書き込み・照合（`AUDB-49`・`LIFE-5`・`LIFE-11`）。

use fandhe_auth_core::db_contract::{
    CredentialEnrollment, PresentedReinvitation, PrincipalId, Recorded, RegistrationAttempt,
    RegistrationReplay, ReinvitationRedemption, Rejection, StoreError,
};

use super::digest::{Digest, sha256};
use super::records::{ChangeEntry, Target, check_kinds};
use super::redemption::AttemptRow;
use super::redemption::CredentialRow;
use super::{MemoryStore, fail_at, rejected};

#[derive(Clone)]
pub(super) struct ReinvitationRow {
    principal: PrincipalId,
    expires_at_ms: i64,
    consumed: bool,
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
                .get_mut(&key)
                .filter(|r| !r.consumed && s.principals.contains_key(&r.principal))
                .ok_or_else(|| rejected(Rejection::AlreadyConsumed))?;
            if now_ms >= row.expires_at_ms {
                return Err(rejected(Rejection::Expired));
            }
            row.consumed = true;
            let principal = row.principal.clone();
            fail_at(stop, ReinvitationInjection::AfterConsume)?;
            if s.principals
                .values()
                .any(|p| p.credentials.iter().any(|c| c.id == credential))
            {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            let owner = s
                .principals
                .get_mut(&principal)
                .ok_or(StoreError::Unknown)?;
            owner
                .credentials
                .push(CredentialRow::new(credential.clone()));
            owner.enrollment = CredentialEnrollment::Enrolled;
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

    /// 試験の準備専用: 本人に結び付いた未消費の再招待を置く（契約の操作ではない）。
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
            };
            s.reinvitations.insert(key, row);
            Ok(())
        })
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
