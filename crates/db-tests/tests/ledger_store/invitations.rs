//! 台帳の偽の実装に招待を足した型と、その壊した形（`ledger_invitations` の表に渡す）。
//!
//! 再適用は [`Fake`] に渡し、その後で招待を使えなくする。消費・照会・準備の操作以外は呼ばれない。

use super::{Fake, Mode, YieldOnce};
use fandhe_auth_core::db_contract::LedgerEntryKind as Kind;
use fandhe_auth_core::db_contract::{
    Contact, InvitationRedemption, InvitationStore, LedgerApplicationStore, LedgerApplyError,
    LedgerGapSettlement, LedgerHead, LedgerId, LedgerIdRegistration, LedgerPage,
    LedgerReapplyBatch, LedgerReapplyReport, LedgerReceipt, LedgerRecord, LedgerSeq,
    LedgerSeqMatch, LedgerTarget, LedgerTip, NewLedgerEntry, PresentedInvitation, PrincipalId,
    Recorded, RegistrationAttempt, RegistrationReplay, ReinvitationRedemption, Rejection,
    StoreError, TombstoneLedger,
};
use fandhe_auth_core::invitation::{InviteRecord, InviteRecordView, InviteUseState};
use fandhe_auth_db_tests::contract::ledger_invitations::LedgerInvitationSeed;
use fandhe_auth_secret::SecretString;
use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};

/// 招待を使えなくする範囲の壊した形。
#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum Broken {
    None,
    /// 対照: 正しいが、招待の操作が 1 回おきに `Retryable` を返す。
    BusyEveryOther,
    /// 停止で招待を残す。
    KeepsOnStop,
    /// 並びの後の状態だけを見る（停止と再開を 1 回で受けると残す）。
    FinalStateOnly,
    /// 適用済みの番号より古い停止で残す。
    KeepsOnOlderStop,
    /// 削除で残す。
    KeepsOnDeletion,
    /// 渡し直しで、後から出した招待も使えなくする。
    RevokesAgain,
    /// 停止では残し、再開の適用で使えなくする。
    RevokesOnResume,
}

struct Invitation {
    value: SecretString,
    issuer: PrincipalId,
    expires_at_ms: i64,
    usable: bool,
}

#[derive(Default)]
pub(crate) struct Book {
    invitations: Vec<Invitation>,
    applied: BTreeSet<LedgerSeq>,
    calls: usize,
}

#[derive(Clone)]
pub(crate) struct WithInvitations {
    pub(crate) ledger: Arc<Fake>,
    pub(crate) broken: Broken,
    pub(crate) book: Arc<Mutex<Book>>,
}

impl WithInvitations {
    pub(crate) fn new(broken: Broken) -> Self {
        Self {
            ledger: Arc::new(Fake::new(Mode::Correct)),
            broken,
            book: Arc::default(),
        }
    }

    /// [`Broken::BusyEveryOther`] のとき、奇数回目の呼び出しを `Retryable` にする。
    fn admit(&self) -> Result<(), StoreError> {
        if self.broken != Broken::BusyEveryOther {
            return Ok(());
        }
        let mut book = self.book.lock().expect("lock");
        book.calls += 1;
        if book.calls % 2 == 1 {
            return Err(StoreError::Retryable);
        }
        Ok(())
    }

    /// 発行者の招待を使えなくする（停止の操作と同じ単位で呼ぶ）。
    pub(crate) fn revoke_issuer(&self, issuer: &PrincipalId) {
        let mut book = self.book.lock().expect("lock");
        for invitation in &mut book.invitations {
            invitation.usable &= invitation.issuer != *issuer;
        }
    }

    fn revoke(&self, batch: &LedgerReapplyBatch) {
        let mut book = self.book.lock().expect("lock");
        let newest = book.applied.last().copied();
        let mut revoked = Vec::new();
        for record in batch.records() {
            let LedgerTarget::Principal(issuer) = record.target() else {
                continue;
            };
            let fresh = !book.applied.contains(&record.seq());
            if !fresh && self.broken != Broken::RevokesAgain {
                continue;
            }
            let revokes = match record.kind() {
                Kind::PrincipalSuspension => match self.broken {
                    Broken::KeepsOnStop | Broken::RevokesOnResume => false,
                    Broken::KeepsOnOlderStop => Some(record.seq()) > newest,
                    Broken::FinalStateOnly => !batch.records().iter().any(|later| {
                        later.kind() == Kind::PrincipalReactivation
                            && later.seq() > record.seq()
                            && later.target() == record.target()
                    }),
                    _ => true,
                },
                Kind::PrincipalDeletion => self.broken != Broken::KeepsOnDeletion,
                Kind::PrincipalReactivation => self.broken == Broken::RevokesOnResume,
                _ => false,
            };
            if revokes {
                revoked.push(issuer.clone());
            }
        }
        book.applied
            .extend(batch.records().iter().map(LedgerRecord::seq));
        for invitation in &mut book.invitations {
            invitation.usable &= !revoked.contains(&invitation.issuer);
        }
    }
}

impl LedgerInvitationSeed for WithInvitations {
    async fn seed_ledger_invitation(
        &self,
        issuer: &PrincipalId,
        invitation: &PresentedInvitation,
        _: &Contact,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        YieldOnce(false).await;
        self.admit()?;
        self.book
            .lock()
            .expect("lock")
            .invitations
            .push(Invitation {
                value: SecretString::new(invitation.secret().expose().to_owned()),
                issuer: issuer.clone(),
                expires_at_ms,
                usable: true,
            });
        Ok(())
    }
}

impl InvitationStore for WithInvitations {
    async fn redeem_invitation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        _: i64,
    ) -> Result<(), StoreError> {
        YieldOnce(false).await;
        self.admit()?;
        let (redemption, _) = redemption.into_parts();
        let value = redemption.invitation().secret().expose();
        let mut book = self.book.lock().expect("lock");
        let found = book
            .invitations
            .iter_mut()
            .find(|i| i.value.expose() == value && i.usable)
            .ok_or(StoreError::Rejected(Rejection::AlreadyConsumed))?;
        found.usable = false;
        Ok(())
    }

    async fn redeem_reinvitation(
        &self,
        _: Recorded<ReinvitationRedemption>,
        _: i64,
    ) -> Result<PrincipalId, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn record_registration_attempt(
        &self,
        _: Recorded<RegistrationAttempt>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn match_registration_attempt(
        &self,
        _: &RegistrationReplay,
    ) -> Result<Option<PrincipalId>, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn find_invitation(
        &self,
        invitation: &PresentedInvitation,
    ) -> Result<InviteRecord, StoreError> {
        YieldOnce(false).await;
        self.admit()?;
        let value = invitation.secret().expose();
        let book = self.book.lock().expect("lock");
        Ok(
            match book.invitations.iter().find(|i| i.value.expose() == value) {
                None => InviteRecord::NotFound,
                Some(found) => {
                    let state = if found.usable {
                        InviteUseState::Unused
                    } else {
                        InviteUseState::Revoked
                    };
                    InviteRecord::Found(InviteRecordView::new(found.expires_at_ms, state))
                }
            },
        )
    }
}

impl TombstoneLedger for WithInvitations {
    async fn append_ledger_entry(
        &self,
        entry: &NewLedgerEntry,
    ) -> Result<LedgerReceipt, StoreError> {
        self.ledger.append_ledger_entry(entry).await
    }

    async fn ledger_head(&self) -> Result<LedgerHead, StoreError> {
        self.ledger.ledger_head().await
    }

    async fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> Result<LedgerPage, StoreError> {
        self.ledger.read_ledger_records_after(after, limit).await
    }
}

impl LedgerApplicationStore for WithInvitations {
    async fn register_ledger_id(&self, id: LedgerId) -> Result<LedgerIdRegistration, StoreError> {
        self.ledger.register_ledger_id(id).await
    }

    async fn registered_ledger_id(&self) -> Result<Option<LedgerId>, StoreError> {
        self.ledger.registered_ledger_id().await
    }

    async fn applied_ledger_seq(&self) -> Result<Option<LedgerSeq>, StoreError> {
        self.ledger.applied_ledger_seq().await
    }

    async fn reapply_ledger_records(
        &self,
        batch: &LedgerReapplyBatch,
    ) -> Result<LedgerReapplyReport, LedgerApplyError> {
        let report = self.ledger.reapply_ledger_records(batch).await?;
        self.revoke(batch);
        Ok(report)
    }

    async fn apply_ledger_mark(&self, mark: &LedgerRecord) -> Result<(), LedgerApplyError> {
        self.ledger.apply_ledger_mark(mark).await
    }

    async fn settle_ledger_gaps(
        &self,
        settlement: &LedgerGapSettlement,
    ) -> Result<(), LedgerApplyError> {
        self.ledger.settle_ledger_gaps(settlement).await
    }

    async fn confirmed_ledger_seq(&self) -> Result<Option<LedgerSeq>, StoreError> {
        self.ledger.confirmed_ledger_seq().await
    }

    async fn advance_confirmed_ledger_seq(
        &self,
        tip: LedgerTip,
    ) -> Result<LedgerSeqMatch, StoreError> {
        self.ledger.advance_confirmed_ledger_seq(tip).await
    }
}
