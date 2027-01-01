//! 台帳の偽の実装に本人の状態を足した型と、その壊した形（`principal_state` の表に渡す）。
//!
//! 招待は [`WithInvitations`] に、台帳と適用済みの番号は [`Fake`](crate::ledger_store::Fake) に渡す。

use crate::ledger_store::YieldOnce;
use crate::ledger_store::invitations::{Broken as InvitationBroken, WithInvitations};
use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, ChangeKind, Contact, InvitationRedemption,
    InvitationStore, LedgerApplicationStore, LedgerApplyError, LedgerEntryKind,
    LedgerGapSettlement, LedgerHead, LedgerId, LedgerIdRegistration, LedgerPage,
    LedgerReapplyBatch, LedgerReapplyReport, LedgerReceipt, LedgerRecord, LedgerSeq,
    LedgerSeqMatch, LedgerTarget, LedgerTip, NewLedgerEntry, PresentedInvitation,
    PrincipalDeletion, PrincipalId, PrincipalResumption, PrincipalState, PrincipalStateSnapshot,
    PrincipalStateStore, PrincipalSuspension, Recorded, RegistrationAttempt, RegistrationReplay,
    ReinvitationRedemption, Rejection, SessionId, StoreError, TombstoneLedger,
};
use fandhe_auth_core::invitation::InviteRecord;
use fandhe_auth_db_tests::contract::ledger_invitations::LedgerInvitationSeed;
use fandhe_auth_db_tests::contract::principal_state::PrincipalStateSeed;
use std::collections::BTreeMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};

/// 本人の状態の操作の壊した形。
#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum Broken {
    None,
    /// 対照: 正しいが、状態の操作が 1 回おきに `Retryable` を返す。
    BusyEveryOther,
    /// 記録の台帳の ID を照らさない。
    IgnoresLedgerId,
    /// 台帳の ID を登録した DB でも、記録の無い呼び出しを通す。
    PassesWithoutRecord,
    /// 台帳の ID を登録していない DB で、記録の無い停止を通す。
    SuspendsWithoutLedger,
    /// 拒みながら変更の記録を書く。
    WritesOnRefusal,
    /// 版を比べない。
    IgnoresVersion,
    /// 操作者の状態を見ない。
    IgnoresActorState,
    /// 停止中の操作者だけを拒み、削除済みの操作者を通す。
    AcceptsDeletedActor,
    /// 停止で招待を残す。
    KeepsInvitations,
    /// 停止で API Key・PAT を失効させない（変更の記録は残す）。
    KeepsApiKeys,
    /// API Key・PAT の失効を、本人を絞らずに全員へ書く。
    RevokesEveryonesKeys,
    /// API Key・PAT の失効の番号を、空のときだけ書く。
    FillsKeySeqOnce,
    /// 手前の未適用を見ずに、適用済みの番号を記録の番号まで進める。
    CrossesUnapplied,
    /// 拒みながら API Key・PAT の失効の番号を書く。
    RevokesOnRefusal,
    /// 削除済みの本人も再開する。
    ResumesDeleted,
    /// 記録の番号が保存した版より大きいことを見ない。
    IgnoresRecordOrder,
    /// 状態を読んでから、比べ直さずに書く。
    ReadsThenWrites,
    /// 停止中の本人の削除を拒む。
    RefusesDeletionFromSuspended,
    /// 削除済みの本人をもう一度削除する。
    DeletesDeleted,
    /// 台帳の ID を登録していない DB で、記録の無い削除を通す。
    DeletesWithoutLedger,
}

struct Person {
    state: PrincipalState,
    version: Option<LedgerSeq>,
    records: Vec<ChangeKind>,
    keys_revoked: Option<LedgerSeq>,
}

/// セッションの値の代わりの印。
fn mark(value: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

#[derive(Default)]
struct Book {
    people: BTreeMap<Vec<u8>, Person>,
    sessions: Vec<(u64, Vec<u8>, i64)>,
    serial: u64,
    calls: usize,
}

#[derive(Clone)]
pub(crate) struct WithStates {
    inner: WithInvitations,
    broken: Broken,
    book: Arc<Mutex<Book>>,
}

struct Call<'a> {
    principal: &'a PrincipalId,
    expected_version: Option<LedgerSeq>,
    acting: &'a ActingSessionCondition,
    record: Option<&'a LedgerRecord>,
    from: &'static [PrincipalState],
    to: PrincipalState,
}

impl WithStates {
    pub(crate) fn new(broken: Broken) -> Self {
        Self {
            inner: WithInvitations::new(InvitationBroken::None),
            broken,
            book: Arc::default(),
        }
    }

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

    /// 再適用した本人の記録を状態に反映する。削除は終端で、版より古い記録は効かない。
    fn reflect(&self, batch: &LedgerReapplyBatch) {
        let mut book = self.book.lock().expect("lock");
        for record in batch.records() {
            let LedgerTarget::Principal(id) = record.target() else {
                continue;
            };
            let Some(person) = book.people.get_mut(id.as_bytes()) else {
                continue;
            };
            if person.state == PrincipalState::Deleted || person.version >= Some(record.seq()) {
                continue;
            }
            person.state = match record.kind() {
                LedgerEntryKind::PrincipalSuspension => PrincipalState::Suspended,
                LedgerEntryKind::PrincipalReactivation => PrincipalState::Active,
                LedgerEntryKind::PrincipalDeletion => PrincipalState::Deleted,
                _ => continue,
            };
            person.version = Some(record.seq());
            if person.state != PrincipalState::Active {
                person.keys_revoked = Some(record.seq());
            }
        }
    }

    fn matches(&self, person: &Person, call: &Call<'_>) -> bool {
        let deleted = person.state == PrincipalState::Deleted;
        let listed = call.from.contains(&person.state)
            || (self.broken == Broken::ResumesDeleted
                && call.to == PrincipalState::Active
                && deleted)
            || (self.broken == Broken::DeletesDeleted
                && call.to == PrincipalState::Deleted
                && deleted);
        let from = listed
            && !(self.broken == Broken::RefusesDeletionFromSuspended
                && call.to == PrincipalState::Deleted
                && person.state == PrincipalState::Suspended);
        let newer = match (call.record, person.version) {
            (Some(record), Some(version)) => record.seq() > version,
            _ => true,
        };
        from && (self.broken == Broken::IgnoresVersion || person.version == call.expected_version)
            && (self.broken == Broken::IgnoresRecordOrder || newer)
    }

    fn refusal(
        &self,
        registered: Option<LedgerId>,
        book: &Book,
        call: &Call<'_>,
    ) -> Option<Rejection> {
        match (call.record, registered) {
            (Some(_), _) if self.broken == Broken::IgnoresLedgerId => {}
            (Some(_), None) => return Some(Rejection::UnregisteredLedger),
            (Some(record), Some(id)) if record.ledger() != id => {
                return Some(Rejection::DifferentLedger);
            }
            (None, Some(_)) if self.broken == Broken::PassesWithoutRecord => {}
            (None, None)
                if self.broken == Broken::SuspendsWithoutLedger
                    && call.to == PrincipalState::Suspended => {}
            (None, None)
                if self.broken == Broken::DeletesWithoutLedger
                    && call.to == PrincipalState::Deleted => {}
            (None, Some(_)) => return Some(Rejection::LedgerRecordRequired),
            // 停止と削除は失効を台帳の番号で持つので、記録が無ければ ID の登録によらず拒む（`HOST-11`）。
            (None, None) if call.to != PrincipalState::Active => {
                return Some(Rejection::LedgerRecordRequired);
            }
            _ => {}
        }
        let actor = call.acting.principal().as_bytes();
        let session = mark(call.acting.session().expose());
        let live = book.sessions.iter().any(|(id, owner, expires)| {
            *id == session && owner == actor && call.acting.at_ms() < *expires
        });
        let stopped = book.people.get(actor).is_none_or(|p| match self.broken {
            Broken::AcceptsDeletedActor => p.state == PrincipalState::Suspended,
            _ => p.state != PrincipalState::Active,
        });
        if !live || (stopped && self.broken != Broken::IgnoresActorState) {
            return Some(Rejection::AlreadyConsumed);
        }
        None
    }

    async fn transition(&self, call: Call<'_>, kinds: &[ChangeKind]) -> Result<(), StoreError> {
        YieldOnce(false).await;
        self.admit()?;
        let registered = self.inner.ledger.registered_ledger_id().await?;
        let target = call.principal.as_bytes();
        let early = if self.broken == Broken::ReadsThenWrites {
            let found = self
                .book
                .lock()
                .expect("lock")
                .people
                .get(target)
                .is_some_and(|p| self.matches(p, &call));
            YieldOnce(false).await;
            Some(found)
        } else {
            None
        };
        let mut book = self.book.lock().expect("lock");
        let mut refusal = self.refusal(registered, &book, &call);
        if refusal.is_none() {
            let found = early.unwrap_or_else(|| {
                book.people
                    .get(target)
                    .is_some_and(|p| self.matches(p, &call))
            });
            if !found {
                refusal = Some(Rejection::StateMismatch);
            }
        }
        if let Some(rejection) = refusal {
            if self.broken == Broken::WritesOnRefusal
                && let Some(person) = book.people.get_mut(target)
            {
                person.records.extend_from_slice(kinds);
            }
            if self.broken == Broken::RevokesOnRefusal
                && let Some(person) = book.people.get_mut(target)
            {
                // 準備の値と重ならない番号を書く。
                person.keys_revoked = LedgerSeq::new(9_999);
            }
            return Err(StoreError::Rejected(rejection));
        }
        let person = book.people.get_mut(target).ok_or(StoreError::Unknown)?;
        person.state = call.to;
        person.version = call.record.map(LedgerRecord::seq);
        person.records.extend_from_slice(kinds);
        if call.to != PrincipalState::Active
            && self.broken != Broken::KeepsApiKeys
            && let Some(record) = call.record
        {
            person.keys_revoked = match self.broken {
                Broken::FillsKeySeqOnce => person.keys_revoked.or(Some(record.seq())),
                _ => Some(record.seq()),
            };
        }
        if let Some(record) = call.record {
            let mut state = self.inner.ledger.1.lock().expect("lock");
            state.mark_done(std::slice::from_ref(record));
            if self.broken == Broken::CrossesUnapplied {
                state.move_applied(std::slice::from_ref(record));
            }
        }
        if call.to != PrincipalState::Active
            && self.broken == Broken::RevokesEveryonesKeys
            && let Some(record) = call.record
        {
            for person in book.people.values_mut() {
                person.keys_revoked = Some(record.seq());
            }
        }
        if call.to != PrincipalState::Active && self.broken != Broken::KeepsInvitations {
            self.inner.revoke_issuer(call.principal);
        }
        Ok(())
    }
}

impl PrincipalStateStore for WithStates {
    async fn principal_state(
        &self,
        principal: &PrincipalId,
    ) -> Result<Option<PrincipalStateSnapshot>, StoreError> {
        YieldOnce(false).await;
        let book = self.book.lock().expect("lock");
        Ok(book
            .people
            .get(principal.as_bytes())
            .map(|p| PrincipalStateSnapshot::new(p.state, p.version)))
    }

    async fn suspend_principal(
        &self,
        change: Recorded<PrincipalSuspension>,
    ) -> Result<(), StoreError> {
        let (change, records) = change.into_parts();
        let kinds: Vec<ChangeKind> = records.iter().map(|r| r.kind()).collect();
        let call = Call {
            principal: change.principal(),
            expected_version: change.expected_version(),
            acting: change.acting(),
            record: change.ledger_entry(),
            from: &[PrincipalState::Active],
            to: PrincipalState::Suspended,
        };
        self.transition(call, &kinds).await
    }

    async fn resume_principal(
        &self,
        change: Recorded<PrincipalResumption>,
    ) -> Result<(), StoreError> {
        let (change, records) = change.into_parts();
        let kinds: Vec<ChangeKind> = records.iter().map(|r| r.kind()).collect();
        let call = Call {
            principal: change.principal(),
            expected_version: change.expected_version(),
            acting: change.acting(),
            record: change.ledger_entry(),
            from: &[PrincipalState::Suspended],
            to: PrincipalState::Active,
        };
        self.transition(call, &kinds).await
    }

    async fn delete_principal(
        &self,
        change: Recorded<PrincipalDeletion>,
    ) -> Result<(), StoreError> {
        let (change, records) = change.into_parts();
        let kinds: Vec<ChangeKind> = records.iter().map(|r| r.kind()).collect();
        let call = Call {
            principal: change.principal(),
            expected_version: change.expected_version(),
            acting: change.acting(),
            record: change.ledger_entry(),
            from: &[PrincipalState::Active, PrincipalState::Suspended],
            to: PrincipalState::Deleted,
        };
        self.transition(call, &kinds).await
    }
}

impl PrincipalStateSeed for WithStates {
    async fn seed_state_principal(&self, principal: &PrincipalId) -> Result<(), StoreError> {
        YieldOnce(false).await;
        self.book.lock().expect("lock").people.insert(
            principal.as_bytes().to_vec(),
            Person {
                state: PrincipalState::Active,
                version: None,
                records: Vec::new(),
                keys_revoked: None,
            },
        );
        Ok(())
    }

    async fn seed_state_suspension(&self, principal: &PrincipalId) -> Result<(), StoreError> {
        YieldOnce(false).await;
        let mut book = self.book.lock().expect("lock");
        let person = book
            .people
            .get_mut(principal.as_bytes())
            .ok_or(StoreError::Unknown)?;
        person.state = PrincipalState::Suspended;
        person.version = None;
        Ok(())
    }

    async fn seed_state_session(
        &self,
        principal: &PrincipalId,
        expires_at_ms: i64,
    ) -> Result<AuthenticatedSession, StoreError> {
        YieldOnce(false).await;
        let mut book = self.book.lock().expect("lock");
        book.serial += 1;
        let value = format!("session-{}", book.serial);
        book.sessions
            .push((mark(&value), principal.as_bytes().to_vec(), expires_at_ms));
        let id = SessionId::new(value).ok_or(StoreError::Unknown)?;
        Ok(AuthenticatedSession::new(id, principal.clone()))
    }

    async fn read_state_records(
        &self,
        principal: &PrincipalId,
    ) -> Result<Vec<ChangeKind>, StoreError> {
        YieldOnce(false).await;
        let book = self.book.lock().expect("lock");
        Ok(book
            .people
            .get(principal.as_bytes())
            .map_or_else(Vec::new, |p| p.records.clone()))
    }

    async fn read_state_key_revocation(
        &self,
        principal: &PrincipalId,
    ) -> Result<Option<LedgerSeq>, StoreError> {
        YieldOnce(false).await;
        let book = self.book.lock().expect("lock");
        Ok(book
            .people
            .get(principal.as_bytes())
            .and_then(|p| p.keys_revoked))
    }
}

impl LedgerInvitationSeed for WithStates {
    async fn seed_ledger_invitation(
        &self,
        issuer: &PrincipalId,
        invitation: &PresentedInvitation,
        contact: &Contact,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        self.inner
            .seed_ledger_invitation(issuer, invitation, contact, expires_at_ms)
            .await
    }
}

impl InvitationStore for WithStates {
    async fn redeem_invitation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        self.inner.redeem_invitation(redemption, now_ms).await
    }

    async fn redeem_reinvitation(
        &self,
        redemption: Recorded<ReinvitationRedemption>,
        now_ms: i64,
    ) -> Result<PrincipalId, StoreError> {
        self.inner.redeem_reinvitation(redemption, now_ms).await
    }

    async fn record_registration_attempt(
        &self,
        attempt: Recorded<RegistrationAttempt>,
    ) -> Result<(), StoreError> {
        self.inner.record_registration_attempt(attempt).await
    }

    async fn match_registration_attempt(
        &self,
        replay: &RegistrationReplay,
    ) -> Result<Option<PrincipalId>, StoreError> {
        self.inner.match_registration_attempt(replay).await
    }

    async fn find_invitation(
        &self,
        invitation: &PresentedInvitation,
    ) -> Result<InviteRecord, StoreError> {
        self.inner.find_invitation(invitation).await
    }
}

impl TombstoneLedger for WithStates {
    async fn append_ledger_entry(
        &self,
        entry: &NewLedgerEntry,
    ) -> Result<LedgerReceipt, StoreError> {
        self.inner.append_ledger_entry(entry).await
    }

    async fn ledger_head(&self) -> Result<LedgerHead, StoreError> {
        self.inner.ledger_head().await
    }

    async fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> Result<LedgerPage, StoreError> {
        self.inner.read_ledger_records_after(after, limit).await
    }
}

impl LedgerApplicationStore for WithStates {
    async fn register_ledger_id(&self, id: LedgerId) -> Result<LedgerIdRegistration, StoreError> {
        self.inner.register_ledger_id(id).await
    }

    async fn registered_ledger_id(&self) -> Result<Option<LedgerId>, StoreError> {
        self.inner.registered_ledger_id().await
    }

    async fn applied_ledger_seq(&self) -> Result<Option<LedgerSeq>, StoreError> {
        self.inner.applied_ledger_seq().await
    }

    async fn reapply_ledger_records(
        &self,
        batch: &LedgerReapplyBatch,
    ) -> Result<LedgerReapplyReport, LedgerApplyError> {
        let report = self.inner.reapply_ledger_records(batch).await?;
        self.reflect(batch);
        Ok(report)
    }

    async fn apply_ledger_mark(&self, mark: &LedgerRecord) -> Result<(), LedgerApplyError> {
        self.inner.apply_ledger_mark(mark).await
    }

    async fn settle_ledger_gaps(
        &self,
        settlement: &LedgerGapSettlement,
    ) -> Result<(), LedgerApplyError> {
        self.inner.settle_ledger_gaps(settlement).await
    }

    async fn confirmed_ledger_seq(&self) -> Result<Option<LedgerSeq>, StoreError> {
        self.inner.confirmed_ledger_seq().await
    }

    async fn advance_confirmed_ledger_seq(
        &self,
        tip: LedgerTip,
    ) -> Result<LedgerSeqMatch, StoreError> {
        self.inner.advance_confirmed_ledger_seq(tip).await
    }
}
