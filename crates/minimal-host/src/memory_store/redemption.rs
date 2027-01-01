//! 招待の消費と、同じ単位で書く本人・credential・連絡先・role・冪等の記録・登録状態
//! （`AUDB-14`・`AUDB-53`・`IDLK-21`・`IDLK-26`・`LIFE-10`）。

use fandhe_auth_core::db_contract::{
    ActingSessionCondition, ChangeKind, Contact, CredentialId, InvitationHandle,
    InvitationIssuance, InvitationListLimit, InvitationListPosition, InvitationRedemption,
    InvitationRevocation, OpenInvitation, OpenInvitationList, PresentedInvitation, PrincipalId,
    PrincipalRole, Recorded, Rejection, StoreError,
};
use fandhe_auth_core::invitation::{InviteRecord, InviteRecordView, InviteUseState};

use super::credential::add_credential;
use super::digest::{Digest, sha256, sha256_session};
use super::records::{ChangeEntry, Target, check_kinds};
use super::reinvitation::revoke_issued_reinvitations;
use super::{MemoryStore, State, fail_at, rejected};

/// 準備専用の招待に結び付ける発行者。
const SEED_ISSUER: &[u8] = b"seed-invitation-issuer";

#[derive(Clone)]
pub(super) struct InvitationRow {
    expires_at_ms: i64,
    consumed: bool,
    contact: Option<Contact>,
    role: PrincipalRole,
    /// 発行した本人。無い招待は消費できない。
    issuer: Option<PrincipalId>,
    handle: Option<InvitationHandle>,
    revoked: bool,
}

/// 発行した本人が、停止・削除されていない管理者のままか（`LIFE-10`）。
pub(super) fn issuer_holds(state: &State, issuer: Option<&PrincipalId>) -> bool {
    issuer.is_some_and(|issuer| {
        !state.inactive_principals.contains(issuer)
            && state.principals.get(issuer).and_then(|p| p.role)
                == Some(PrincipalRole::Administrator)
    })
}

/// 操作中のセッション（同じ本人・未失効・期限内・通常のスコープ）の確認（`SESS-38`）。
///
/// 不成立は理由を区別しない拒否。
pub(super) fn acting_holds(
    state: &State,
    acting: &ActingSessionCondition,
) -> Result<(), StoreError> {
    state
        .sessions
        .get(&sha256_session(acting.session()))
        .filter(|r| {
            r.principal.as_ref() == Some(acting.principal())
                && r.serves_tokens(acting.at_ms())
                && r.within_idle_timeout(acting.at_ms())
        })
        .map(drop)
        .ok_or_else(|| rejected(Rejection::AlreadyConsumed))
}

/// 準備専用の行に付ける、有効な管理者の発行者。
pub(super) fn seed_issuer_row(state: &mut State) -> Result<PrincipalId, StoreError> {
    let issuer = PrincipalId::new(SEED_ISSUER.to_vec()).ok_or(StoreError::Unknown)?;
    state.principals.entry(issuer.clone()).or_default().role = Some(PrincipalRole::Administrator);
    Ok(issuer)
}

/// 本人の行。認証手段と登録状態は別の表（[`super::credential`]）に持つ。
#[derive(Clone, Default)]
pub(super) struct PrincipalRow {
    pub(super) contact: Option<Contact>,
    pub(super) role: Option<PrincipalRole>,
}

/// 登録の冪等の記録。
#[derive(Clone, PartialEq, Eq)]
pub(super) struct AttemptRow {
    pub(super) invitation: Digest,
    pub(super) principal: PrincipalId,
    pub(super) credential: CredentialId,
    pub(super) binding: Digest,
    pub(super) at_ms: i64,
}

/// 招待の消費の失敗の注入点（試験専用。仮称）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedeemInjection {
    /// 招待の消費の後。
    AfterConsume,
    /// 本人の作成の後。
    AfterPrincipal,
    /// 最初の credential の登録の後。
    AfterCredential,
    /// 連絡先の後。
    AfterContact,
    /// role の後。
    AfterRole,
    /// 冪等の記録の後。
    AfterAttempt,
    /// 変更の記録を含む全部を書いた後、確定の直前。
    BeforeCommit,
}

/// 消費で残る行の数（試験の読み返し）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedemptionEffects {
    /// 本人の行。
    pub principals: usize,
    /// 本人が持つ credential の行。
    pub credentials: usize,
    /// 本人に結び付く記録の行。
    pub records: usize,
    /// 本人の連絡先の行。
    pub contacts: usize,
    /// 本人の role の行。
    pub roles: usize,
    /// 本人の登録の冪等の記録の行。
    pub attempts: usize,
}

impl MemoryStore {
    pub(super) fn redeem(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
        stop: Option<RedeemInjection>,
    ) -> Result<(), StoreError> {
        let (change, records) = redemption.into_parts();
        let kinds = check_kinds(&records, &[])?;
        let key = sha256(change.invitation().secret());
        let binding = sha256(change.binding().secret());
        let principal = change.principal();
        let credential = change.first_credential().credential_id().clone();
        self.atomically(|s| {
            let row = s
                .invitations
                .get(&key)
                .filter(|r| !r.consumed && !r.revoked)
                .cloned()
                .ok_or_else(|| rejected(Rejection::AlreadyConsumed))?;
            if now_ms >= row.expires_at_ms {
                return Err(rejected(Rejection::Expired));
            }
            // 連絡先の無い招待は消費しない（IDLK-26）。
            let contact = row
                .contact
                .ok_or_else(|| rejected(Rejection::AlreadyConsumed))?;
            // 発行者の確認は、書き込みと同じロックの中で行う。
            if !issuer_holds(s, row.issuer.as_ref()) {
                return Err(rejected(Rejection::AlreadyConsumed));
            }
            // role は招待の行の値を使う（`LIFE-10`）。
            let role = row.role;
            if let Some(one) = s.invitations.get_mut(&key) {
                one.consumed = true;
            }
            fail_at(stop, RedeemInjection::AfterConsume)?;

            if s.principals.contains_key(principal) {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            let mut created = PrincipalRow::default();
            fail_at(stop, RedeemInjection::AfterPrincipal)?;

            add_credential(s, principal, &credential)?;
            fail_at(stop, RedeemInjection::AfterCredential)?;

            if s.principals
                .values()
                .filter_map(|p| p.contact.as_ref())
                .any(|c| c.comparison_key() == contact.comparison_key())
            {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            created.contact = Some(contact);
            fail_at(stop, RedeemInjection::AfterContact)?;

            created.role = Some(role);
            s.principals.insert(principal.clone(), created);
            fail_at(stop, RedeemInjection::AfterRole)?;

            if s.attempts.contains_key(change.state()) {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            let attempt = AttemptRow {
                invitation: key,
                principal: principal.clone(),
                credential,
                binding,
                at_ms: now_ms,
            };
            s.attempts.insert(change.state().clone(), attempt);
            fail_at(stop, RedeemInjection::AfterAttempt)?;

            for kind in kinds {
                s.changes.push(ChangeEntry {
                    target: Target::Principal(principal.clone()),
                    kind,
                    at_ms: now_ms,
                });
            }
            fail_at(stop, RedeemInjection::BeforeCommit)
        })
    }

    /// 操作中のセッション（同じ本人・未失効・期限内・通常のスコープ）の確認と、招待の行・記録の追加を
    /// 1 回のロックで行う（`SESS-38`・`AUDB-2`）。招待はハッシュだけを鍵にする（`SECR-1`）。
    ///
    /// 条件の不成立は理由を区別せず、重複（登録済みの本人の連絡先の比較用キー・招待の値）より先に拒否する
    /// （`THRT-25`・`LIFE-18`）。
    /// role に対応する発行の種別を含まない記録と、もう一方の発行の種別を含む記録は、状態に触れる前に
    /// 失敗にする（`HOST-11`・`HOST-12`）。
    /// `interrupted` は試験専用の失敗の注入で、招待の行を足した後、記録の前に失敗する。
    pub(super) fn issue(
        &self,
        issuance: Recorded<InvitationIssuance>,
        interrupted: bool,
    ) -> Result<(), StoreError> {
        let (change, records) = issuance.into_parts();
        let role = change.role();
        let (required, other) = match role {
            PrincipalRole::Member => (
                ChangeKind::Issuance,
                ChangeKind::AdministratorInvitationIssuance,
            ),
            PrincipalRole::Administrator => (
                ChangeKind::AdministratorInvitationIssuance,
                ChangeKind::Issuance,
            ),
            // 知らない役割は失敗に倒す。
            _ => return Err(StoreError::Unknown),
        };
        let kinds = check_kinds(&records, &[required])?;
        if kinds.contains(&other) {
            return Err(StoreError::Unknown);
        }
        // 識別子の無い発行は、状態に触れる前に失敗にする。
        let handle = change.handle().cloned().ok_or(StoreError::Unknown)?;
        let key = sha256(change.invitation().secret());
        let acting = change.acting_session();
        self.atomically(|s| {
            acting_holds(s, acting)?;
            // 停止・降格の間に出した招待が、復帰の後に使えないようにする。
            if !issuer_holds(s, Some(acting.principal())) {
                return Err(rejected(Rejection::AlreadyConsumed));
            }
            let taken = s
                .principals
                .values()
                .filter_map(|p| p.contact.as_ref())
                .any(|c| c.comparison_key() == change.contact().comparison_key());
            let handle_taken = s
                .invitations
                .values()
                .any(|r| r.handle.as_ref() == Some(&handle));
            if taken || handle_taken || s.invitations.contains_key(&key) {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            let row = InvitationRow {
                expires_at_ms: change.expires_at_ms(),
                consumed: false,
                contact: Some(change.contact().clone()),
                role,
                issuer: Some(acting.principal().clone()),
                handle: Some(handle),
                revoked: false,
            };
            s.invitations.insert(key, row);
            if interrupted {
                return Err(StoreError::Unknown);
            }
            for kind in kinds {
                s.changes.push(ChangeEntry {
                    target: Target::Principal(acting.principal().clone()),
                    kind,
                    at_ms: acting.at_ms(),
                });
            }
            Ok(())
        })
    }

    /// 未使用の招待の取り消し。条件の確認・更新・記録を 1 回のロックで行う（`HOST-11`・`HOST-12`）。
    /// 条件の不成立・対象なし・消費済み・取り消し済みは区別しない。
    pub(super) fn revoke_open_invitation(
        &self,
        revocation: Recorded<InvitationRevocation>,
        interrupted: bool,
    ) -> Result<(), StoreError> {
        let (change, records) = revocation.into_parts();
        if !matches!(records.as_slice(), [one] if one.kind() == ChangeKind::Revocation) {
            return Err(StoreError::Unknown);
        }
        let acting = change.acting_session();
        self.atomically(|s| {
            acting_holds(s, acting)?;
            if !issuer_holds(s, Some(acting.principal())) {
                return Err(rejected(Rejection::AlreadyConsumed));
            }
            let row = s
                .invitations
                .values_mut()
                .find(|r| r.handle.as_ref() == Some(change.handle()) && !r.consumed && !r.revoked)
                .ok_or_else(|| rejected(Rejection::AlreadyConsumed))?;
            row.revoked = true;
            // 試験専用の失敗の注入。取り消した後、記録の前に失敗する。
            if interrupted {
                return Err(StoreError::Unknown);
            }
            s.changes.push(ChangeEntry {
                target: Target::Principal(acting.principal().clone()),
                kind: ChangeKind::Revocation,
                at_ms: acting.at_ms(),
            });
            Ok(())
        })
    }

    /// 未消費・未取り消し・期限内の招待の一覧の 1 ページ。識別子の昇順。
    pub(super) fn open_invitations(
        &self,
        limit: InvitationListLimit,
        position: &InvitationListPosition,
        now_ms: i64,
    ) -> Result<OpenInvitationList, StoreError> {
        let after = position.handle().map_or("", InvitationHandle::as_str);
        let mut rows: Vec<OpenInvitation> = self
            .lock()?
            .invitations
            .values()
            .filter(|r| !r.consumed && !r.revoked && now_ms < r.expires_at_ms)
            .filter_map(|r| {
                Some(OpenInvitation::new(
                    r.handle.clone()?,
                    r.contact.clone()?,
                    r.role,
                    r.expires_at_ms,
                ))
            })
            .filter(|r| r.handle().as_str() > after)
            .collect();
        rows.sort_by(|a, b| a.handle().as_str().cmp(b.handle().as_str()));
        let has_more = rows.len() > limit.get();
        rows.truncate(limit.get());
        OpenInvitationList::new(rows, has_more).ok_or(StoreError::Unknown)
    }

    /// 招待の照会（読み取りだけ）。連絡先の無い招待は無いと同じ（`IDLK-26`）。
    /// 取り消し済み・発行者が失格した招待は、未使用と返さない。
    pub(super) fn find(
        &self,
        invitation: &PresentedInvitation,
    ) -> Result<InviteRecord, StoreError> {
        let key = sha256(invitation.secret());
        let state = self.lock()?;
        Ok(match state.invitations.get(&key) {
            Some(row) if row.contact.is_some() => {
                let state = if row.consumed {
                    InviteUseState::Consumed
                } else if row.revoked || !issuer_holds(&state, row.issuer.as_ref()) {
                    InviteUseState::Revoked
                } else {
                    InviteUseState::Unused
                };
                InviteRecord::Found(InviteRecordView::new(row.expires_at_ms, state))
            }
            _ => InviteRecord::NotFound,
        })
    }

    fn put_invitation(
        &self,
        invitation: &PresentedInvitation,
        contact: Option<&Contact>,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        let key = sha256(invitation.secret());
        self.atomically(|s| {
            if s.invitations.contains_key(&key) {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            let issuer = seed_issuer_row(s)?;
            let row = InvitationRow {
                expires_at_ms,
                consumed: false,
                contact: contact.cloned(),
                // 準備専用の招待は一般。
                role: PrincipalRole::Member,
                issuer: Some(issuer),
                handle: None,
                revoked: false,
            };
            s.invitations.insert(key, row);
            Ok(())
        })
    }

    /// 試験の準備専用: 発行した本人を、停止・削除されていない管理者にする（契約の操作ではない）。
    ///
    /// # Errors
    /// ロックが毒されていれば `Unknown`。
    pub async fn seed_invitation_issuer(&self, issuer: &PrincipalId) -> Result<(), StoreError> {
        self.atomically(|s| {
            s.principals.entry(issuer.clone()).or_default().role =
                Some(PrincipalRole::Administrator);
            s.inactive_principals.remove(issuer);
            Ok(())
        })
    }

    /// 試験の準備専用: 停止・削除（`active` を偽）と降格・役割の行の削除（`role` が管理者以外）を、その本人の
    /// 未消費の招待の取り消しと 1 回のロックで行う。元へ戻しても取り消しは戻さない（`LIFE-10`）。
    ///
    /// # Errors
    /// ロックが毒されていれば `Unknown`。
    pub fn change_invitation_issuer(
        &self,
        issuer: &PrincipalId,
        active: bool,
        role: Option<PrincipalRole>,
    ) -> Result<(), StoreError> {
        self.atomically(|s| {
            if active {
                s.inactive_principals.remove(issuer);
            } else {
                s.inactive_principals.insert(issuer.clone());
            }
            s.principals.entry(issuer.clone()).or_default().role = role;
            if !issuer_holds(s, Some(issuer)) {
                for row in s.invitations.values_mut() {
                    if !row.consumed && row.issuer.as_ref() == Some(issuer) {
                        row.revoked = true;
                    }
                }
                revoke_issued_reinvitations(s, issuer);
            }
            Ok(())
        })
    }

    /// 試験の準備専用: 発行者の無い招待を置く（契約の操作ではない）。
    ///
    /// # Errors
    /// 同じ招待があれば `AlreadyRegistered`。
    pub async fn seed_invitation_without_issuer(
        &self,
        invitation: &PresentedInvitation,
        contact: &Contact,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        self.put_invitation(invitation, Some(contact), expires_at_ms)?;
        let key = sha256(invitation.secret());
        self.atomically(|s| {
            if let Some(row) = s.invitations.get_mut(&key) {
                row.issuer = None;
            }
            Ok(())
        })
    }

    /// 試験の準備専用: 連絡先の無い未消費の招待を置く（契約の操作ではない）。
    ///
    /// # Errors
    /// 同じ招待があれば `AlreadyRegistered`。
    pub async fn seed_invitation(
        &self,
        invitation: &PresentedInvitation,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        self.put_invitation(invitation, None, expires_at_ms)
    }

    /// 試験の準備専用: 連絡先つきの未消費の招待を置く（契約の操作ではない）。
    ///
    /// # Errors
    /// 同じ招待があれば `AlreadyRegistered`。
    pub async fn seed_invitation_with_contact(
        &self,
        invitation: &PresentedInvitation,
        contact: &Contact,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        self.put_invitation(invitation, Some(contact), expires_at_ms)
    }

    /// 試験専用: `at` で失敗させる消費。契約の操作と同じ経路を通る。
    ///
    /// # Errors
    /// 注入点で [`StoreError::Unknown`]。それより前の拒否は契約の操作と同じ。
    pub async fn redeem_invitation_interrupted(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
        at: RedeemInjection,
    ) -> Result<(), StoreError> {
        self.redeem(redemption, now_ms, Some(at))
    }

    /// 試験の読み返し: 指定した本人に結び付く行の数。
    ///
    /// # Errors
    /// ロックが毒されていれば `Unknown`。
    pub async fn count_redemption_effects(
        &self,
        principals: &[PrincipalId],
    ) -> Result<RedemptionEffects, StoreError> {
        let state = self.lock()?;
        let rows: Vec<&PrincipalRow> = state
            .principals
            .iter()
            .filter(|(id, _)| principals.contains(id))
            .map(|(_, row)| row)
            .collect();
        Ok(RedemptionEffects {
            principals: rows.len(),
            credentials: state
                .credentials
                .iter()
                .filter(|c| principals.contains(&c.principal))
                .count(),
            records: state
                .changes
                .iter()
                .filter(|c| matches!(&c.target, Target::Principal(p) if principals.contains(p)))
                .count(),
            contacts: rows.iter().filter(|r| r.contact.is_some()).count(),
            roles: rows.iter().filter(|r| r.role.is_some()).count(),
            attempts: state
                .attempts
                .values()
                .filter(|a| principals.contains(&a.principal))
                .count(),
        })
    }
}
