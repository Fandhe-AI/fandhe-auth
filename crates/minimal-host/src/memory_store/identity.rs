//! 本人・登録状態・連結・招待の領域。認証手段は `credential` が持つ。
//! pairwise ID もここに置く（値と鍵の型を名指してよい `minimal-host` のファイルは、core の出口の走査でこれだけ）。
//! 最初の passkey の許可の 3 操作は `grant` へ渡す。
//!
//! 連結は無効な本人を拒否する（`AUDB-74`・`IDLK-20`）。無効化する契約の操作は core に無いので、状態は試験の準備だけが入れる。
//! 本人の行の有無は条件にしない（契約テストは行を置かない本人の連結を成功とする）。

use std::collections::HashMap;

use fandhe_auth_core::db_contract::{
    ChangeKind, ContactRegistration, CredentialEnrollment, EnrollmentStore, ExternalIdentityKey,
    ExternalIdentityLink, ExternalIdentityUnlink, FirstPasskeyGrantRedemption, IdentityLinkOutcome,
    IdentityLinkStore, IdentityUnlinkOutcome, InvitationIssuance, InvitationListLimit,
    InvitationListPosition, InvitationRedemption, InvitationRevocation, InvitationStore,
    NewFirstPasskeyGrant, ObtainOutcome, ObtainedSid, ObtainedSub, OpenInvitationList,
    PairwiseIdStore, PairwiseSector, PairwiseSid, PairwiseSidKey, PairwiseSub, PairwiseSubKey,
    PendingFirstPasskeyGrant, PresentedInvitation, PrincipalId, PrincipalStore, Recorded,
    RegistrationAttempt, RegistrationReplay, ReinvitationIssuance, ReinvitationRedemption,
    Rejection, RoleAssignment, SessionId, SidClientId, SidLineageKind, StoreError,
};
use fandhe_auth_core::invitation::InviteRecord;

use super::credential::enrollment_of;
use super::records::{ChangeEntry, Target, check_kinds};
use super::{MemoryStore, State, fail_at, rejected};

/// pairwise の `sub`・`sid` の行（`AUDB-72`）。更新・削除の操作は置かない。時刻は持たない。
#[derive(Clone, Default)]
pub(super) struct PairwiseRows {
    /// 本人 × sector。
    subs: HashMap<(PrincipalId, PairwiseSector), PairwiseSub>,
    /// エージェントの系譜か × 系譜の ID × `client_id`。
    sids: HashMap<(bool, Vec<u8>, SidClientId), PairwiseSid>,
}

impl PairwiseRows {
    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.subs.is_empty() && self.sids.is_empty()
    }
}

/// 連結・解除の失敗の注入点（試験専用。仮称）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LinkInjection {
    /// 連結の行を変えた（足した・消した）後。
    AfterLink,
    /// 記録を書いた後。
    AfterRecord,
    /// 確定の直前。
    BeforeCommit,
}

/// 本人の保存の失敗の注入点（試験専用。仮称）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PrincipalInjection {
    /// 状態の更新の後。
    AfterState,
    /// 記録の後。
    AfterRecord,
    /// 記録の保存だけが失敗する。追記に誤りの経路が無いので、追記の直前で止める。
    RecordWrite,
}

pub(super) fn record_principal(
    state: &mut State,
    principal: &PrincipalId,
    kinds: &[ChangeKind],
    at_ms: i64,
) {
    for kind in kinds {
        state.changes.push(ChangeEntry {
            target: Target::Principal(principal.clone()),
            kind: *kind,
            at_ms,
        });
    }
}

/// 対象の連結のほかに、ログインできる認証手段が残るか（`IDLK-8`）。
/// 数えるのは、失効していない passkey と、有効と確認済みで無効でない接続の連結だけ。
fn has_other_login_method(
    state: &State,
    principal: &PrincipalId,
    except: &ExternalIdentityKey,
) -> bool {
    let passkey = state
        .credentials
        .iter()
        .any(|c| c.principal == *principal && c.revoked_at_ms.is_none());
    passkey
        || state.links.iter().any(|(k, p)| {
            p == principal
                && k != except
                && state.active_connections.contains(k.connection_id())
                && !state.inactive_connections.contains(k.connection_id())
        })
}

impl MemoryStore {
    /// 本人が無ければ行を作らない。上書きせず、別の本人と同じ連絡先も拒否する（`AUDB-49`・`LIFE-5`）。
    pub(super) fn put_contact(
        &self,
        registration: Recorded<ContactRegistration>,
        stop: Option<PrincipalInjection>,
    ) -> Result<(), StoreError> {
        let (change, records) = registration.into_parts();
        let kinds = check_kinds(&records, &[])?;
        self.atomically(|s| {
            let row = s
                .principals
                .get(change.principal())
                .ok_or_else(|| rejected(Rejection::AlreadyConsumed))?;
            if row.contact.is_some()
                || s.principals
                    .values()
                    .filter_map(|p| p.contact.as_ref())
                    .any(|c| c.comparison_key() == change.contact().comparison_key())
            {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            let row = s
                .principals
                .get_mut(change.principal())
                .ok_or(StoreError::Unknown)?;
            row.contact = Some(change.contact().clone());
            fail_at(stop, PrincipalInjection::AfterState)?;
            fail_at(stop, PrincipalInjection::RecordWrite)?;
            record_principal(s, change.principal(), &kinds, change.at_ms());
            fail_at(stop, PrincipalInjection::AfterRecord)
        })
    }

    /// 本人が無ければ行を作らない。上書きしない（`AUDB-49`・`LIFE-5`）。
    pub(super) fn put_role(
        &self,
        assignment: Recorded<RoleAssignment>,
        stop: Option<PrincipalInjection>,
    ) -> Result<(), StoreError> {
        let (change, records) = assignment.into_parts();
        let kinds = check_kinds(&records, &[])?;
        self.atomically(|s| {
            let row = s
                .principals
                .get_mut(change.principal())
                .ok_or_else(|| rejected(Rejection::AlreadyConsumed))?;
            if row.role.is_some() {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            row.role = Some(change.role());
            fail_at(stop, PrincipalInjection::AfterState)?;
            fail_at(stop, PrincipalInjection::RecordWrite)?;
            record_principal(s, change.principal(), &kinds, change.at_ms());
            fail_at(stop, PrincipalInjection::AfterRecord)
        })
    }

    /// 一意（鍵、本人と接続 ID の組）の確認・追加・記録を 1 回のロックで行う（`IDLK-2`・`IDLK-3`）。
    pub(super) fn add_link(
        &self,
        link: Recorded<ExternalIdentityLink>,
        stop: Option<LinkInjection>,
    ) -> Result<IdentityLinkOutcome, StoreError> {
        let (change, records) = link.into_parts();
        let kinds = check_kinds(&records, &[ChangeKind::Link])?;
        let (principal, key) = (change.principal(), change.key());
        self.atomically(|s| {
            // 本人の有効性は同じロックの中で見る。拒否の種類は `AlreadyLinked` に寄せる（`THRT-25`）。
            if s.inactive_principals.contains(principal) {
                return Err(rejected(Rejection::AlreadyLinked));
            }
            if let Some((_, owner)) = s.links.iter().find(|(k, _)| k == key) {
                return if owner == principal {
                    Ok(IdentityLinkOutcome::Unchanged)
                } else {
                    Err(rejected(Rejection::AlreadyLinked))
                };
            }
            if s.links
                .iter()
                .any(|(k, p)| p == principal && k.connection_id() == key.connection_id())
            {
                return Err(rejected(Rejection::AlreadyLinked));
            }
            s.links.push((key.clone(), principal.clone()));
            fail_at(stop, LinkInjection::AfterLink)?;
            // 連結の入力は時刻を持たないので、記録の時刻は 0（`AUDB-16`。時計を読まない）。
            record_principal(s, principal, &kinds, 0);
            fail_at(stop, LinkInjection::AfterRecord)?;
            fail_at(stop, LinkInjection::BeforeCommit)?;
            Ok(IdentityLinkOutcome::Linked)
        })
    }

    /// 判定・行の削除・記録を 1 回のロックで行う（`IDLK-8`・`AUDB-74`）。
    pub(super) fn remove_link(
        &self,
        unlink: Recorded<ExternalIdentityUnlink>,
        stop: Option<LinkInjection>,
    ) -> Result<IdentityUnlinkOutcome, StoreError> {
        let (change, records) = unlink.into_parts();
        let kinds = check_kinds(&records, &[ChangeKind::Unlink])?;
        let (principal, key) = (change.principal(), change.key());
        self.atomically(|s| {
            // 別の本人の連結は、未連結と区別しない（`THRT-25`）。
            let Some(at) = s.links.iter().position(|(k, p)| k == key && p == principal) else {
                return Ok(IdentityUnlinkOutcome::NotLinked);
            };
            if !has_other_login_method(s, principal, key) {
                return Err(rejected(Rejection::LastLoginMethod));
            }
            s.links.remove(at);
            fail_at(stop, LinkInjection::AfterLink)?;
            // 解除の入力は時刻を持たないので、記録の時刻は 0（`AUDB-16`）。
            record_principal(s, principal, &kinds, 0);
            fail_at(stop, LinkInjection::AfterRecord)?;
            fail_at(stop, LinkInjection::BeforeCommit)?;
            Ok(IdentityUnlinkOutcome::Unlinked)
        })
    }
}

impl PrincipalStore for MemoryStore {
    async fn register_principal_contact(
        &self,
        registration: Recorded<ContactRegistration>,
    ) -> Result<(), StoreError> {
        self.put_contact(registration, None)
    }

    async fn assign_principal_role(
        &self,
        assignment: Recorded<RoleAssignment>,
    ) -> Result<(), StoreError> {
        self.put_role(assignment, None)
    }
}

impl EnrollmentStore for MemoryStore {
    async fn credential_enrollment(
        &self,
        principal: &PrincipalId,
    ) -> Result<Option<CredentialEnrollment>, StoreError> {
        Ok(enrollment_of(&*self.lock()?, principal))
    }

    async fn issue_first_passkey_grant(
        &self,
        grant: Recorded<NewFirstPasskeyGrant>,
    ) -> Result<(), StoreError> {
        self.issue_grant(grant, None)
    }

    async fn consume_first_passkey_grant(
        &self,
        redemption: Recorded<FirstPasskeyGrantRedemption>,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        self.consume_grant(redemption, now_ms, None)
    }

    async fn find_pending_first_passkey_grant(
        &self,
        principal: &PrincipalId,
        sid: &SessionId,
        now_ms: i64,
    ) -> Result<Option<PendingFirstPasskeyGrant>, StoreError> {
        self.find_grant(principal, sid, now_ms)
    }
}

impl IdentityLinkStore for MemoryStore {
    async fn link_external_identity(
        &self,
        link: Recorded<ExternalIdentityLink>,
    ) -> Result<IdentityLinkOutcome, StoreError> {
        self.add_link(link, None)
    }

    async fn find_linked_principal(
        &self,
        key: &ExternalIdentityKey,
    ) -> Result<Option<PrincipalId>, StoreError> {
        let state = self.lock()?;
        let found = state.links.iter().find(|(k, _)| k == key);
        Ok(found.map(|(_, p)| p.clone()))
    }

    async fn list_external_identities(
        &self,
        principal: &PrincipalId,
    ) -> Result<Vec<ExternalIdentityKey>, StoreError> {
        let state = self.lock()?;
        let own = state.links.iter().filter(|(_, p)| p == principal);
        Ok(own.map(|(k, _)| k.clone()).collect())
    }

    async fn unlink_external_identity(
        &self,
        unlink: Recorded<ExternalIdentityUnlink>,
    ) -> Result<IdentityUnlinkOutcome, StoreError> {
        self.remove_link(unlink, None)
    }
}

impl PairwiseIdStore for MemoryStore {
    async fn obtain_pairwise_sub(
        &self,
        key: &PairwiseSubKey,
        candidate: &PairwiseSub,
        _at_ms: i64,
    ) -> Result<ObtainedSub, StoreError> {
        let row = (key.principal().clone(), key.sector().clone());
        self.atomically(|s| {
            Ok(match s.pairwise.subs.get(&row) {
                Some(kept) => ObtainedSub::new(kept.clone(), ObtainOutcome::AlreadyStored),
                None => {
                    s.pairwise.subs.insert(row, candidate.clone());
                    ObtainedSub::new(candidate.clone(), ObtainOutcome::Inserted)
                }
            })
        })
    }

    async fn find_pairwise_sub(
        &self,
        key: &PairwiseSubKey,
    ) -> Result<Option<PairwiseSub>, StoreError> {
        let row = (key.principal().clone(), key.sector().clone());
        Ok(self.lock()?.pairwise.subs.get(&row).cloned())
    }

    async fn obtain_pairwise_sid(
        &self,
        key: &PairwiseSidKey,
        candidate: &PairwiseSid,
        _at_ms: i64,
    ) -> Result<ObtainedSid, StoreError> {
        // 知らない系譜の区分は、別の区分と混ぜずに失敗にする。
        let agent = match key.lineage().kind() {
            SidLineageKind::Session => false,
            SidLineageKind::AgentRegistration => true,
            _ => return Err(StoreError::Unknown),
        };
        let lineage = key.lineage().as_bytes().to_vec();
        let row = (agent, lineage, key.client().clone());
        self.atomically(|s| {
            Ok(match s.pairwise.sids.get(&row) {
                Some(kept) => ObtainedSid::new(kept.clone(), ObtainOutcome::AlreadyStored),
                None => {
                    s.pairwise.sids.insert(row, candidate.clone());
                    ObtainedSid::new(candidate.clone(), ObtainOutcome::Inserted)
                }
            })
        })
    }

    async fn find_pairwise_sid(
        &self,
        key: &PairwiseSidKey,
    ) -> Result<Option<PairwiseSid>, StoreError> {
        let agent = match key.lineage().kind() {
            SidLineageKind::Session => false,
            SidLineageKind::AgentRegistration => true,
            _ => return Err(StoreError::Unknown),
        };
        let lineage = key.lineage().as_bytes().to_vec();
        let row = (agent, lineage, key.client().clone());
        Ok(self.lock()?.pairwise.sids.get(&row).cloned())
    }
}

impl InvitationStore for MemoryStore {
    async fn find_invitation(
        &self,
        invitation: &PresentedInvitation,
    ) -> Result<InviteRecord, StoreError> {
        self.find(invitation)
    }

    async fn issue_invitation(
        &self,
        issuance: Recorded<InvitationIssuance>,
    ) -> Result<(), StoreError> {
        self.issue(issuance, false)
    }

    async fn redeem_invitation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        self.redeem(redemption, now_ms, None)
    }

    async fn revoke_invitation(
        &self,
        revocation: Recorded<InvitationRevocation>,
    ) -> Result<(), StoreError> {
        self.revoke_open_invitation(revocation, false)
    }

    async fn list_open_invitations(
        &self,
        limit: InvitationListLimit,
        position: &InvitationListPosition,
        now_ms: i64,
    ) -> Result<OpenInvitationList, StoreError> {
        self.open_invitations(limit, position, now_ms)
    }

    async fn issue_reinvitation(
        &self,
        issuance: Recorded<ReinvitationIssuance>,
    ) -> Result<(), StoreError> {
        self.issue_again(issuance, false)
    }

    async fn redeem_reinvitation(
        &self,
        redemption: Recorded<ReinvitationRedemption>,
        now_ms: i64,
    ) -> Result<PrincipalId, StoreError> {
        self.redeem_again(redemption, now_ms, None)
    }

    async fn record_registration_attempt(
        &self,
        attempt: Recorded<RegistrationAttempt>,
    ) -> Result<(), StoreError> {
        self.put_attempt(attempt)
    }

    async fn match_registration_attempt(
        &self,
        replay: &RegistrationReplay,
    ) -> Result<Option<PrincipalId>, StoreError> {
        self.find_attempt(replay)
    }
}
