//! 招待の消費と、同じ単位で書く本人・credential・連絡先・role・冪等の記録・登録状態
//! （`AUDB-14`・`AUDB-53`・`IDLK-21`・`IDLK-26`・`LIFE-10`）。

use fandhe_auth_core::db_contract::{
    ChangeKind, Contact, CredentialId, InvitationIssuance, InvitationRedemption,
    PresentedInvitation, PrincipalId, PrincipalRole, Recorded, Rejection, StoreError,
};
use fandhe_auth_core::invitation::{InviteRecord, InviteRecordView, InviteUseState};

use super::credential::add_credential;
use super::digest::{Digest, sha256, sha256_session};
use super::records::{ChangeEntry, Target, check_kinds};
use super::{MemoryStore, fail_at, rejected};

#[derive(Clone)]
pub(super) struct InvitationRow {
    expires_at_ms: i64,
    consumed: bool,
    contact: Option<Contact>,
    role: PrincipalRole,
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
                .get_mut(&key)
                .filter(|r| !r.consumed)
                .ok_or_else(|| rejected(Rejection::AlreadyConsumed))?;
            if now_ms >= row.expires_at_ms {
                return Err(rejected(Rejection::Expired));
            }
            // 連絡先の無い招待は消費しない（IDLK-26）。
            let contact = row
                .contact
                .clone()
                .ok_or_else(|| rejected(Rejection::AlreadyConsumed))?;
            // role は招待の行の値を使う（`LIFE-10`）。
            let role = row.role;
            row.consumed = true;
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
        let key = sha256(change.invitation().secret());
        let acting = change.acting_session();
        let current = sha256_session(acting.session());
        self.atomically(|s| {
            s.sessions
                .get(&current)
                .filter(|r| {
                    r.principal.as_ref() == Some(acting.principal())
                        && r.serves_tokens(acting.at_ms())
                })
                .ok_or_else(|| rejected(Rejection::AlreadyConsumed))?;
            let taken = s
                .principals
                .values()
                .filter_map(|p| p.contact.as_ref())
                .any(|c| c.comparison_key() == change.contact().comparison_key());
            if taken || s.invitations.contains_key(&key) {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            let row = InvitationRow {
                expires_at_ms: change.expires_at_ms(),
                consumed: false,
                contact: Some(change.contact().clone()),
                role,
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

    /// 招待の照会（読み取りだけ）。連絡先の無い招待は無いと同じ（`IDLK-26`）。失効の状態は持たない。
    pub(super) fn find(
        &self,
        invitation: &PresentedInvitation,
    ) -> Result<InviteRecord, StoreError> {
        let key = sha256(invitation.secret());
        Ok(match self.lock()?.invitations.get(&key) {
            Some(row) if row.contact.is_some() => {
                let state = if row.consumed {
                    InviteUseState::Consumed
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
            let row = InvitationRow {
                expires_at_ms,
                consumed: false,
                contact: contact.cloned(),
                // 準備専用の招待は一般。
                role: PrincipalRole::Member,
            };
            s.invitations.insert(key, row);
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
