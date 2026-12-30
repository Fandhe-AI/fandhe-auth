//! 発行した本人のケース（`issuer_cases`）と取り消し・一覧のケース（`revoke_cases`）を、試験専用の偽の実装で確かめる（#8169）。
//!
//! 陰性対照は、発行者を見ない・停止だけ見る・降格だけ見る・確認と書き込みを分ける（消費と発行）・消費の時点だけ見る・
//! 失格中の発行を通す・発行者なしを通す・発行者を期限より先に見る・取り消しを消費で見ない・取り消しで操作者の資格を見ない（全部・状態だけ・役割だけ）・取り消しの確認と書き込みを分ける・
//! 消費済みを取り消す・自分の招待しか取り消せない・取り消しの記録を落とす・取り消しがセッションの条件を見ない・一覧に取り消し済みを出す実装と、
//! 一覧の続き読みを破る 9 形（件数の無視・続きの欠け・位置の行の重複・余分な続き・件数で飛ばす・位置の行が対象に残る前提・位置の行が存在する前提・
//! 件数で切ってから対象外を除く・続きのページで期限と消費を見ない）。
//! 偽の実装はメモリ実装でも DB の実装でもない。合格は組込み先の合格にも確定にも数えない（`ACPT-7`）。

mod idle_fake;

use fandhe_auth_core::db_contract::{
    AuthenticatedSession, ChangeKind, Contact, InvitationHandle, InvitationIssuance,
    InvitationListLimit, InvitationListPosition, InvitationRedemption, InvitationRevocation,
    InvitationStore, OpenInvitation, OpenInvitationList, PresentedInvitation, PresentedSession,
    PrincipalId, PrincipalRole, PrincipalSessionSummary, Recorded, RegistrationAttempt,
    RegistrationReplay, ReinvitationRedemption, Rejection, SessionAuthentication, SessionId,
    SessionOriginRevocation, SessionReauthentication, SessionRecord, SessionRevocation,
    SessionScope, SessionScopeAssignment, SessionStore, SessionTouchInterval, SessionTouchOutcome,
    SessionValueHash, StoreError,
};
use fandhe_auth_core::invitation::{InviteRecord, InviteRecordView, InviteUseState};
use fandhe_auth_db_tests::contract::invitation::issue::{
    InterleavedWrite, InvitationIssueReadBack,
};
use fandhe_auth_db_tests::contract::invitation::issuer::{
    InvitationInterleavedIssuerChange, InvitationIssuerChange, InvitationIssuerSeed,
    InvitationWithoutIssuerSeed, IssuerChange, issuer_cases,
};
use fandhe_auth_db_tests::contract::invitation::revoke::{
    InterleavedRevocationRace, InvitationInterleavedInvitationRevocation,
    InvitationInterruptedInvitationRevocation, revoke_cases,
};
use fandhe_auth_db_tests::contract::invitation::{InvitationReadBack, RedemptionEffects};
use fandhe_auth_db_tests::contract::session::{SessionRecoveryScopeSeed, SessionValueHashSource};
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_secret::SecretString;
use idle_fake::{IDLE_FAULTS, Idle, IdleClock};
use std::future::{Future, ready};
use std::hash::{BuildHasher, DefaultHasher, Hasher, RandomState};
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

/// 偽の実装の future はすぐに終わるので、上限つきで回して無限待ちにしない。
fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..1_000 {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
    panic!("future did not finish");
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    IgnoresIssuer,
    /// 停止・削除は見るが、役割を見ない。
    IgnoresRole,
    /// 役割は見るが、停止・削除を見ない。
    IgnoresState,
    /// 確認した後に発行者が変わっても、そのまま書く。
    SplitsIssuerCheck,
    /// 発行で発行者を先に読み、後で招待を書く。
    SplitsIssueCheck,
    /// 正しい別の形。発行・取り消しが確定するまで変化を待たせる。
    CorrectChangeWaits,
    /// 正しい別の形。変化と重なった発行・取り消しは何も書かずに負ける。
    CorrectWriteYields,
    /// 取り消しで操作した本人の状態も役割も見ない。
    RevokeIgnoresOperator,
    /// 取り消しで操作した本人の停止・削除だけを見る。
    RevokeIgnoresOperatorRole,
    /// 取り消しで操作した本人の役割だけを見る。
    RevokeIgnoresOperatorState,
    /// 取り消しの確認と書き込みを分ける。
    SplitsRevokeCheck,
    /// 消費の時点の状態と役割だけを見て、失格の時点で招待を使えなくしない。
    ChecksOnlyAtRedeem,
    /// 発行で発行者の状態と役割を見ない。
    IssuesWhileDisqualified,
    AllowsMissingIssuer,
    RedeemsRevoked,
    /// 発行者の確認を期限より先にする。
    ChecksIssuerBeforeExpiry,
    RevokesConsumed,
    /// 発行した本人の招待しか取り消せない。
    RevokesOnlyOwn,
    DropsRevocationRecord,
    /// 取り消しと記録を別々に書く。記録に失敗しても取り消しが残る。
    WritesRevocationRecordSeparately,
    RevokesWithoutCondition,
    ListsRevoked,
    IgnoresLimit,
    /// 上限の件数で切り、続きを返さない。
    CapsWithoutNext,
    IncludesPosition,
    /// ちょうど件数で終わるときも続きありと返す。
    FullPageHasMore,
    /// 位置でなく件数で飛ばす。
    PagesByOffset,
    /// 位置の行が対象に残っていないと続きを返さない。
    NeedsPositionRow,
    /// 位置の行が保存先に無いと続きを返さない（対象外でも行があれば続ける）。
    NeedsStoredPositionRow,
    /// 対象外の行も数えて件数で切り、その後で除く。除いて 0 件なら続きなしにする。
    CutsBeforeFiltering,
    /// 続きのページでは、期限切れと消費済みを除かない。
    LaterPagesSkipState,
    /// 取り消しの無操作の期限の条件を壊す。
    Idle(Idle),
}

struct Session {
    hash: SessionValueHash,
    id: SecretString,
    principal: Vec<u8>,
    expires_at_ms: i64,
    revoked: bool,
    scope: Option<SessionScope>,
    idle: IdleClock,
}

struct Issuer {
    id: Vec<u8>,
    active: bool,
    role: Option<PrincipalRole>,
}

struct Invitation {
    secret: SecretString,
    contact: String,
    expires_at_ms: i64,
    consumed: bool,
    revoked: bool,
    issuer: Option<Vec<u8>>,
    handle: Option<InvitationHandle>,
    role: PrincipalRole,
}

#[derive(Default)]
struct Tables {
    sessions: Vec<Session>,
    issuers: Vec<Issuer>,
    invitations: Vec<Invitation>,
    records: Vec<(Vec<u8>, ChangeKind)>,
    /// 消費で作った本人。
    principals: Vec<Vec<u8>>,
    ids: u64,
    /// 返したページの最後の識別子と、そこまでの件数。
    offsets: Vec<(String, usize)>,
}

struct Fake {
    mode: Mode,
    tables: Mutex<Tables>,
}

fn unknown<T: Send>() -> impl Future<Output = Result<T, StoreError>> + Send {
    ready(Err(StoreError::Unknown))
}

fn rejected(kind: Rejection) -> StoreError {
    StoreError::Rejected(kind)
}

/// 試験専用のハッシュの代わりで、暗号用ではない。
fn fake_hash(presented: &PresentedSession) -> SessionValueHash {
    let mut out = [0u8; 32];
    for (salt, chunk) in (0u8..).zip(out.chunks_mut(8)) {
        let mut h = DefaultHasher::new();
        h.write_u8(salt);
        h.write(presented.secret().expose().as_bytes());
        chunk.copy_from_slice(&h.finish().to_le_bytes());
    }
    SessionValueHash::new(out)
}

fn session_holds(
    t: &mut Tables,
    id: &SessionId,
    who: &PrincipalId,
    at_ms: i64,
    idle: Idle,
) -> bool {
    t.sessions.iter_mut().any(|s| {
        s.id.expose() == id.expose()
            && s.principal == who.as_bytes()
            && !s.revoked
            && at_ms < s.expires_at_ms
            && s.scope == Some(SessionScope::Standard)
            && s.idle.admits(idle, at_ms)
    })
}

/// 条件を見ずに招待と記録を書く。
fn write_issue(
    t: &mut Tables,
    issuance: &InvitationIssuance,
    records: &[ChangeKind],
) -> Result<(), StoreError> {
    let acting = issuance.acting_session();
    let Some(handle) = issuance.handle() else {
        return Err(StoreError::Unknown);
    };
    let secret = issuance.invitation().secret();
    if t.invitations
        .iter()
        .any(|i| i.secret.expose() == secret.expose() || i.handle.as_ref() == Some(handle))
    {
        return Err(rejected(Rejection::AlreadyRegistered));
    }
    t.invitations.push(Invitation {
        secret: secret.clone(),
        contact: issuance.contact().as_str().to_owned(),
        expires_at_ms: issuance.expires_at_ms(),
        consumed: false,
        revoked: false,
        issuer: Some(acting.principal().as_bytes().to_vec()),
        handle: Some(handle.clone()),
        role: issuance.role(),
    });
    for kind in records {
        t.records
            .push((acting.principal().as_bytes().to_vec(), *kind));
    }
    Ok(())
}

impl Fake {
    fn issuer_holds(&self, t: &Tables, issuer: Option<&[u8]>) -> bool {
        if self.mode == Mode::IgnoresIssuer {
            return true;
        }
        let Some(issuer) = issuer else {
            return self.mode == Mode::AllowsMissingIssuer;
        };
        t.issuers.iter().any(|i| {
            i.id == issuer
                && (self.mode == Mode::IgnoresState || i.active)
                && (self.mode == Mode::IgnoresRole || i.role == Some(PrincipalRole::Administrator))
        })
    }

    fn issue(
        &self,
        issuance: &InvitationIssuance,
        records: &[ChangeKind],
    ) -> Result<(), StoreError> {
        let acting = issuance.acting_session();
        let mut t = self.tables.lock().unwrap();
        let (id, who) = (acting.session(), acting.principal());
        if !session_holds(&mut t, id, who, acting.at_ms(), Idle::Checked) {
            return Err(rejected(Rejection::AlreadyConsumed));
        }
        if self.mode != Mode::IssuesWhileDisqualified
            && !self.issuer_holds(&t, Some(acting.principal().as_bytes()))
        {
            return Err(rejected(Rejection::AlreadyConsumed));
        }
        write_issue(&mut t, issuance, records)
    }

    fn redeem(&self, r: &InvitationRedemption, now_ms: i64) -> Result<(), StoreError> {
        let mut t = self.tables.lock().unwrap();
        let secret = r.invitation().secret();
        let revoked_counts = self.mode != Mode::RedeemsRevoked;
        let at = t
            .invitations
            .iter()
            .position(|i| {
                i.secret.expose() == secret.expose()
                    && !i.consumed
                    && !(revoked_counts && i.revoked)
            })
            .ok_or_else(|| rejected(Rejection::AlreadyConsumed))?;
        if self.mode == Mode::ChecksIssuerBeforeExpiry
            && !self.issuer_holds(&t, t.invitations[at].issuer.as_deref())
        {
            return Err(rejected(Rejection::AlreadyConsumed));
        }
        if now_ms >= t.invitations[at].expires_at_ms {
            return Err(rejected(Rejection::Expired));
        }
        if !self.issuer_holds(&t, t.invitations[at].issuer.as_deref()) {
            return Err(rejected(Rejection::AlreadyConsumed));
        }
        t.invitations[at].consumed = true;
        t.principals.push(r.principal().as_bytes().to_vec());
        t.records.push((
            r.principal().as_bytes().to_vec(),
            ChangeKind::PrincipalCreation,
        ));
        Ok(())
    }

    fn revoke(
        &self,
        revocation: &InvitationRevocation,
        records: &[ChangeKind],
    ) -> Result<(), StoreError> {
        if records != [ChangeKind::Revocation] {
            return Err(StoreError::Unknown);
        }
        let mut t = self.tables.lock().unwrap();
        if !self.revoke_allowed(&mut t, revocation) {
            return Err(rejected(Rejection::AlreadyConsumed));
        }
        self.write_revoke(&mut t, revocation)
    }

    fn revoke_allowed(&self, t: &mut Tables, revocation: &InvitationRevocation) -> bool {
        let acting = revocation.acting_session();
        let session = self.mode == Mode::RevokesWithoutCondition
            || session_holds(
                t,
                acting.session(),
                acting.principal(),
                acting.at_ms(),
                match self.mode {
                    Mode::Idle(idle) => idle,
                    _ => Idle::Checked,
                },
            );
        let operator = self.mode == Mode::RevokeIgnoresOperator
            || t.issuers.iter().any(|i| {
                i.id == acting.principal().as_bytes()
                    && (self.mode == Mode::RevokeIgnoresOperatorState || i.active)
                    && (self.mode == Mode::RevokeIgnoresOperatorRole
                        || i.role == Some(PrincipalRole::Administrator))
            });
        session && operator
    }

    /// 条件を見ずに招待を取り消して記録を書く。
    fn write_revoke(
        &self,
        t: &mut Tables,
        revocation: &InvitationRevocation,
    ) -> Result<(), StoreError> {
        let acting = revocation.acting_session();
        let consumed_too = self.mode == Mode::RevokesConsumed;
        let row = t
            .invitations
            .iter_mut()
            .find(|i| {
                i.handle.as_ref() == Some(revocation.handle())
                    && (consumed_too || !i.consumed)
                    && (self.mode != Mode::RevokesOnlyOwn
                        || i.issuer.as_deref() == Some(acting.principal().as_bytes()))
                    && !i.revoked
            })
            .ok_or_else(|| rejected(Rejection::AlreadyConsumed))?;
        row.revoked = true;
        if self.mode != Mode::DropsRevocationRecord {
            t.records.push((
                acting.principal().as_bytes().to_vec(),
                ChangeKind::Revocation,
            ));
        }
        Ok(())
    }

    fn apply_change(&self, issuer: &PrincipalId, change: IssuerChange) -> Result<(), StoreError> {
        let mut t = self.tables.lock().unwrap();
        let row = t
            .issuers
            .iter_mut()
            .find(|i| i.id == issuer.as_bytes())
            .ok_or(StoreError::Unknown)?;
        match change {
            IssuerChange::Suspend | IssuerChange::Delete => row.active = false,
            IssuerChange::Resume => row.active = true,
            IssuerChange::Demote => row.role = Some(PrincipalRole::Member),
            IssuerChange::RemoveRole => row.role = None,
            IssuerChange::Promote => row.role = Some(PrincipalRole::Administrator),
        }
        let disqualifies = match change {
            IssuerChange::Suspend | IssuerChange::Delete => self.mode != Mode::IgnoresState,
            IssuerChange::Demote | IssuerChange::RemoveRole => self.mode != Mode::IgnoresRole,
            IssuerChange::Resume | IssuerChange::Promote => false,
        };
        if disqualifies && !matches!(self.mode, Mode::IgnoresIssuer | Mode::ChecksOnlyAtRedeem) {
            for i in &mut t.invitations {
                if !i.consumed && i.issuer.as_deref() == Some(issuer.as_bytes()) {
                    i.revoked = true;
                }
            }
        }
        Ok(())
    }
}

impl Fake {
    /// 対象の行から 1 ページを切り出す。`offsets` は件数で飛ばす形が使う。
    fn page(
        &self,
        offsets: &mut Vec<(String, usize)>,
        mut rows: Vec<OpenInvitation>,
        limit: InvitationListLimit,
        position: &InvitationListPosition,
    ) -> Result<OpenInvitationList, StoreError> {
        rows.sort_by(|a, b| a.handle().as_str().cmp(b.handle().as_str()));
        let after = position.handle().map(|h| h.as_str().to_owned());
        let limit = match self.mode {
            Mode::IgnoresLimit => InvitationListLimit::MAX.get(),
            _ => limit.get(),
        };
        let mut skipped = 0;
        if let Some(after) = after {
            let found = rows.iter().any(|r| r.handle().as_str() == after);
            let rank = rows
                .iter()
                .filter(|r| r.handle().as_str() <= after.as_str())
                .count();
            skipped = match self.mode {
                Mode::IncludesPosition => rank - usize::from(found),
                Mode::PagesByOffset => offsets
                    .iter()
                    .find(|(h, _)| *h == after)
                    .map_or(rank, |(_, n)| *n),
                Mode::NeedsPositionRow if !found => rows.len(),
                _ => rank,
            };
        }
        rows.drain(..skipped.min(rows.len()));
        let mut has_more = rows.len() > limit;
        rows.truncate(limit);
        match self.mode {
            Mode::CapsWithoutNext if limit == InvitationListLimit::MAX.get() => has_more = false,
            Mode::FullPageHasMore => has_more = rows.len() == limit,
            _ => {}
        }
        if let Some(last) = rows.last() {
            offsets.push((last.handle().as_str().to_owned(), skipped + rows.len()));
        }
        OpenInvitationList::new(rows, has_more).ok_or(StoreError::Unknown)
    }
}

fn kinds(records: &[fandhe_auth_core::db_contract::ChangeRecord]) -> Vec<ChangeKind> {
    records.iter().map(|r| r.kind()).collect()
}

impl InvitationStore for Fake {
    fn issue_invitation(
        &self,
        issuance: Recorded<InvitationIssuance>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, records) = issuance.into_parts();
        ready(self.issue(&change, &kinds(&records)))
    }
    fn redeem_invitation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.redeem(&redemption.into_parts().0, now_ms))
    }
    fn revoke_invitation(
        &self,
        revocation: Recorded<InvitationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, records) = revocation.into_parts();
        ready(self.revoke(&change, &kinds(&records)))
    }
    fn list_open_invitations(
        &self,
        limit: InvitationListLimit,
        position: &InvitationListPosition,
        now_ms: i64,
    ) -> impl Future<Output = Result<OpenInvitationList, StoreError>> + Send {
        let mut t = self.tables.lock().unwrap();
        let later = position.handle().is_some();
        let open = |i: &Invitation| {
            let fresh = !i.consumed && now_ms < i.expires_at_ms;
            (fresh || (self.mode == Mode::LaterPagesSkipState && later))
                && (self.mode == Mode::ListsRevoked || !i.revoked)
        };
        let raw = self.mode == Mode::CutsBeforeFiltering;
        let rows: Vec<OpenInvitation> = t
            .invitations
            .iter()
            .filter(|i| raw || open(i))
            .filter_map(|i| {
                Some(OpenInvitation::new(
                    i.handle.clone()?,
                    Contact::new(i.contact.clone())?,
                    i.role,
                    i.expires_at_ms,
                ))
            })
            .collect();
        let missing = position.handle().is_some_and(|p| {
            !t.invitations
                .iter()
                .any(|i| i.handle.as_ref().map(|h| h.as_str()) == Some(p.as_str()))
        });
        let rows = if self.mode == Mode::NeedsStoredPositionRow && missing {
            Vec::new()
        } else {
            rows
        };
        let page = self.page(&mut t.offsets, rows, limit, position);
        if !raw {
            return ready(page);
        }
        ready(page.and_then(|cut| {
            let more = cut.next().is_some();
            let mut kept = cut.into_rows();
            kept.retain(|r| {
                t.invitations
                    .iter()
                    .any(|i| i.handle.as_ref() == Some(r.handle()) && open(i))
            });
            let more = more && !kept.is_empty();
            OpenInvitationList::new(kept, more).ok_or(StoreError::Unknown)
        }))
    }
    fn find_invitation(
        &self,
        invitation: &PresentedInvitation,
    ) -> impl Future<Output = Result<InviteRecord, StoreError>> + Send {
        let t = self.tables.lock().unwrap();
        let found = t
            .invitations
            .iter()
            .find(|i| i.secret.expose() == invitation.secret().expose())
            .map_or(InviteRecord::NotFound, |i| {
                let state = if i.consumed {
                    InviteUseState::Consumed
                } else if i.revoked || !self.issuer_holds(&t, i.issuer.as_deref()) {
                    InviteUseState::Revoked
                } else {
                    InviteUseState::Unused
                };
                InviteRecord::Found(InviteRecordView::new(i.expires_at_ms, state))
            });
        ready(Ok(found))
    }
    fn redeem_reinvitation(
        &self,
        _: Recorded<ReinvitationRedemption>,
        _: i64,
    ) -> impl Future<Output = Result<PrincipalId, StoreError>> + Send {
        unknown()
    }
    fn record_registration_attempt(
        &self,
        _: Recorded<RegistrationAttempt>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unknown()
    }
    fn match_registration_attempt(
        &self,
        _: &RegistrationReplay,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        unknown()
    }
}

impl InvitationIssuerSeed for Fake {
    fn seed_issuer(
        &self,
        issuer: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut t = self.tables.lock().unwrap();
        if !t.issuers.iter().any(|i| i.id == issuer.as_bytes()) {
            t.issuers.push(Issuer {
                id: issuer.as_bytes().to_vec(),
                active: true,
                role: Some(PrincipalRole::Administrator),
            });
        }
        ready(Ok(()))
    }
}

impl InvitationIssuerChange for Fake {
    fn change_issuer(
        &self,
        issuer: &PrincipalId,
        change: IssuerChange,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.apply_change(issuer, change))
    }
}

impl InvitationInterleavedIssuerChange for Fake {
    fn redeem_invitation_with_interleaved_issuer_change(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
        issuer: &PrincipalId,
        change: IssuerChange,
    ) -> impl Future<Output = Result<InterleavedWrite, StoreError>> + Send {
        let redemption = redemption.into_parts().0;
        let done = if self.mode == Mode::SplitsIssuerCheck {
            // 変化の前の状態で確認と書き込みを終えたのと同じ結果になる。
            let outcome = self.redeem(&redemption, now_ms);
            self.apply_change(issuer, change).map(|()| outcome)
        } else {
            self.apply_change(issuer, change)
                .map(|()| self.redeem(&redemption, now_ms))
        };
        ready(done.map(|outcome| InterleavedWrite {
            revocation_committed_first: true,
            outcome,
        }))
    }

    fn issue_invitation_with_interleaved_issuer_change(
        &self,
        issuance: Recorded<InvitationIssuance>,
        issuer: &PrincipalId,
        change: IssuerChange,
    ) -> impl Future<Output = Result<InterleavedWrite, StoreError>> + Send {
        let (issuance, records) = issuance.into_parts();
        ready(self.interleaved_issue(&issuance, &kinds(&records), issuer, change))
    }
}

impl Fake {
    fn interleaved_issue(
        &self,
        issuance: &InvitationIssuance,
        records: &[ChangeKind],
        issuer: &PrincipalId,
        change: IssuerChange,
    ) -> Result<InterleavedWrite, StoreError> {
        let write = |committed_first, outcome| InterleavedWrite {
            revocation_committed_first: committed_first,
            outcome,
        };
        match self.mode {
            Mode::SplitsIssueCheck => {
                let who = issuance.acting_session().principal();
                let holds = {
                    let t = self.tables.lock().unwrap();
                    self.issuer_holds(&t, Some(who.as_bytes()))
                };
                self.apply_change(issuer, change)?;
                let outcome = if holds {
                    write_issue(&mut self.tables.lock().unwrap(), issuance, records)
                } else {
                    Err(rejected(Rejection::AlreadyConsumed))
                };
                Ok(write(true, outcome))
            }
            Mode::CorrectChangeWaits => {
                let outcome = self.issue(issuance, records);
                self.apply_change(issuer, change)?;
                Ok(write(false, outcome))
            }
            Mode::CorrectWriteYields => {
                self.apply_change(issuer, change)?;
                Ok(write(true, Err(StoreError::Retryable)))
            }
            _ => {
                self.apply_change(issuer, change)?;
                Ok(write(true, self.issue(issuance, records)))
            }
        }
    }
}

impl InvitationWithoutIssuerSeed for Fake {
    fn seed_invitation_without_issuer(
        &self,
        invitation: &PresentedInvitation,
        contact: &Contact,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.tables.lock().unwrap().invitations.push(Invitation {
            secret: invitation.secret().clone(),
            contact: contact.as_str().to_owned(),
            expires_at_ms,
            consumed: false,
            revoked: false,
            issuer: None,
            handle: None,
            role: PrincipalRole::Member,
        });
        ready(Ok(()))
    }
}

impl InvitationInterruptedInvitationRevocation for Fake {
    fn revoke_invitation_interrupted(
        &self,
        revocation: Recorded<InvitationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        if self.mode == Mode::WritesRevocationRecordSeparately {
            let (change, _) = revocation.into_parts();
            let mut t = self.tables.lock().unwrap();
            for i in &mut t.invitations {
                if i.handle.as_ref() == Some(change.handle()) {
                    i.revoked = true;
                }
            }
        }
        unknown()
    }
}

impl Fake {
    /// `change` を割り込ませる取り消し。
    fn interleaved_revoke(
        &self,
        revocation: &InvitationRevocation,
        change: impl FnOnce() -> Result<(), StoreError>,
    ) -> Result<InterleavedWrite, StoreError> {
        let records = [ChangeKind::Revocation];
        let write = |committed_first, outcome| InterleavedWrite {
            revocation_committed_first: committed_first,
            outcome,
        };
        match self.mode {
            Mode::SplitsRevokeCheck => {
                let allowed = self.revoke_allowed(&mut self.tables.lock().unwrap(), revocation);
                change()?;
                let outcome = if allowed {
                    self.write_revoke(&mut self.tables.lock().unwrap(), revocation)
                } else {
                    Err(rejected(Rejection::AlreadyConsumed))
                };
                Ok(write(true, outcome))
            }
            Mode::CorrectChangeWaits => {
                let outcome = self.revoke(revocation, &records);
                change()?;
                Ok(write(false, outcome))
            }
            Mode::CorrectWriteYields => {
                change()?;
                Ok(write(true, Err(StoreError::Retryable)))
            }
            _ => {
                change()?;
                Ok(write(true, self.revoke(revocation, &records)))
            }
        }
    }
}

impl InvitationInterleavedInvitationRevocation for Fake {
    fn revoke_invitation_with_interleaved_session_revocation(
        &self,
        revocation: Recorded<InvitationRevocation>,
    ) -> impl Future<Output = Result<InterleavedWrite, StoreError>> + Send {
        let revocation = revocation.into_parts().0;
        ready(self.interleaved_revoke(&revocation, || {
            let session = revocation.acting_session().session();
            let mut t = self.tables.lock().unwrap();
            for s in &mut t.sessions {
                if s.id.expose() == session.expose() {
                    s.revoked = true;
                }
            }
            Ok(())
        }))
    }
    fn revoke_invitation_with_interleaved_operator_change(
        &self,
        revocation: Recorded<InvitationRevocation>,
        operator: &PrincipalId,
        change: IssuerChange,
    ) -> impl Future<Output = Result<InterleavedWrite, StoreError>> + Send {
        let revocation = revocation.into_parts().0;
        ready(self.interleaved_revoke(&revocation, || self.apply_change(operator, change)))
    }
    fn redeem_invitation_with_interleaved_invitation_revocation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        revocation: Recorded<InvitationRevocation>,
        now_ms: i64,
    ) -> impl Future<Output = Result<InterleavedRevocationRace, StoreError>> + Send {
        let (change, records) = revocation.into_parts();
        let revocation = self.revoke(&change, &kinds(&records));
        ready(Ok(InterleavedRevocationRace {
            injected_committed_first: true,
            redemption: self.redeem(&redemption.into_parts().0, now_ms),
            revocation,
        }))
    }
    fn revoke_invitation_with_interleaved_redemption(
        &self,
        revocation: Recorded<InvitationRevocation>,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> impl Future<Output = Result<InterleavedRevocationRace, StoreError>> + Send {
        let (change, records) = revocation.into_parts();
        let redemption = self.redeem(&redemption.into_parts().0, now_ms);
        ready(Ok(InterleavedRevocationRace {
            injected_committed_first: true,
            redemption,
            revocation: self.revoke(&change, &kinds(&records)),
        }))
    }
}

impl InvitationIssueReadBack for Fake {
    fn count_issuer_records(
        &self,
        issuer: &PrincipalId,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send {
        let t = self.tables.lock().unwrap();
        ready(Ok(t
            .records
            .iter()
            .filter(|(p, _)| p.as_slice() == issuer.as_bytes())
            .count()))
    }
    fn count_invitation_rows(
        &self,
        invitation: &PresentedInvitation,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send {
        let t = self.tables.lock().unwrap();
        ready(Ok(t
            .invitations
            .iter()
            .filter(|i| i.secret.expose() == invitation.secret().expose())
            .count()))
    }
}

impl InvitationReadBack for Fake {
    fn count_redemption_effects(
        &self,
        principals: &[PrincipalId],
    ) -> impl Future<Output = Result<RedemptionEffects, StoreError>> + Send {
        let t = self.tables.lock().unwrap();
        let n = t
            .principals
            .iter()
            .filter(|p| principals.iter().any(|x| x.as_bytes() == p.as_slice()))
            .count();
        ready(Ok(RedemptionEffects {
            principals: n,
            credentials: n,
            records: n,
            contacts: n,
            roles: n,
            attempts: n,
        }))
    }
    fn read_redeemed_contact(
        &self,
        _: &PrincipalId,
    ) -> impl Future<Output = Result<Option<String>, StoreError>> + Send {
        unknown()
    }
}

impl SessionValueHashSource for Fake {
    fn session_value_hash(&self, presented: &PresentedSession) -> SessionValueHash {
        fake_hash(presented)
    }
}

impl SessionRecoveryScopeSeed for Fake {
    fn seed_recovery_scope(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut t = self.tables.lock().unwrap();
        for s in &mut t.sessions {
            if s.id.expose() == session.expose() {
                s.scope = Some(SessionScope::RecoveryPasskeyRegistration);
            }
        }
        ready(Ok(()))
    }
}

impl SessionStore for Fake {
    fn insert_session(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, _) = record.into_parts();
        let mut t = self.tables.lock().unwrap();
        t.ids += 1;
        // 値は実行ごとに変える（SECR-23）。
        let random = RandomState::new().build_hasher().finish();
        let id = SecretString::new(format!("{random:016x}-{}", t.ids));
        t.sessions.push(Session {
            hash: SessionValueHash::new(r.value_hash().expose()),
            id,
            principal: r.principal().as_bytes().to_vec(),
            expires_at_ms: r.expires_at_ms(),
            revoked: false,
            scope: None,
            idle: IdleClock::new(r.idle_timeout_ms(), r.last_active_at_ms()),
        });
        ready(Ok(()))
    }
    fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        let hash = fake_hash(presented).expose();
        let t = self.tables.lock().unwrap();
        let found = t
            .sessions
            .iter()
            .find(|s| s.hash.expose() == hash && !s.revoked && now_ms < s.expires_at_ms)
            .and_then(|s| {
                Some(AuthenticatedSession::new(
                    SessionId::new(s.id.expose().to_owned())?,
                    PrincipalId::new(s.principal.clone())?,
                ))
            });
        ready(Ok(found))
    }
    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        let mut t = self.tables.lock().unwrap();
        for s in &mut t.sessions {
            if s.id.expose() == change.id().expose() {
                s.revoked = true;
            }
        }
        ready(Ok(()))
    }
    fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = assignment.into_parts();
        let mut t = self.tables.lock().unwrap();
        for s in &mut t.sessions {
            if s.id.expose() == change.id().expose() {
                s.scope = Some(change.scope());
            }
        }
        ready(Ok(()))
    }
    fn touch_session(
        &self,
        id: &SessionId,
        now_ms: i64,
        interval: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        let mut t = self.tables.lock().unwrap();
        let row = t
            .sessions
            .iter_mut()
            .find(|s| s.id.expose() == id.expose() && !s.revoked);
        let got = match row {
            Some(s) => Ok(if s.idle.touch(now_ms, interval.as_millis()) {
                SessionTouchOutcome::Recorded
            } else {
                SessionTouchOutcome::Thinned
            }),
            None => Err(StoreError::Unknown),
        };
        ready(got)
    }
    fn revoke_sessions_by_connection(
        &self,
        _: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unknown()
    }
    fn record_session_reauthentication(
        &self,
        _: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unknown()
    }
    fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        let t = self.tables.lock().unwrap();
        let found = t
            .sessions
            .iter()
            .find(|s| s.id.expose() == id.expose() && !s.revoked && now_ms < s.expires_at_ms)
            .map(|s| SessionAuthentication::new(None, s.scope));
        ready(Ok(found))
    }
    fn list_principal_sessions(
        &self,
        _: &PrincipalId,
        _: Option<&SessionId>,
        _: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        unknown()
    }
}

/// 落ちたケースの ID（発行した本人の表と取り消しの表を続けて流す）。
fn failed(mode: Mode) -> Vec<&'static str> {
    let fake = || Fake {
        mode,
        tables: Mutex::default(),
    };
    let mut ids = Vec::new();
    for table in [issuer_cases::<Fake>(), revoke_cases::<Fake>()] {
        let run = block_on(run_cases("fake", fake, &table));
        assert!(run.executed() > 0);
        ids.extend(
            run.outcomes()
                .iter()
                .filter(|o| o.failure().is_some())
                .map(|o| o.id()),
        );
    }
    ids
}

const DISQUALIFIED: &str = "LIFE-10/redeem-issuer-disqualified";
const WITHOUT: &str = "LIFE-10/redeem-without-issuer";
const INTERLEAVED: &str = "LIFE-10/redeem-interleaved-issuer-change";
const ISSUE_INTERLEAVED: &str = "LIFE-10/issue-interleaved-issuer-change";

#[test]
fn correct_fake_passes_all() {
    assert!(
        failed(Mode::Correct).is_empty(),
        "{:?}",
        failed(Mode::Correct)
    );
}

#[test]
fn ignoring_the_issuer_is_detected() {
    let ids = failed(Mode::IgnoresIssuer);
    for id in [DISQUALIFIED, WITHOUT, INTERLEAVED, ISSUE_INTERLEAVED] {
        assert!(ids.contains(&id), "{ids:?}");
    }
}

#[test]
fn checking_only_the_state_is_detected() {
    let ids = failed(Mode::IgnoresRole);
    assert!(
        ids.contains(&DISQUALIFIED) && ids.contains(&INTERLEAVED),
        "{ids:?}"
    );
}

#[test]
fn checking_only_the_role_is_detected() {
    let ids = failed(Mode::IgnoresState);
    assert!(
        ids.contains(&DISQUALIFIED) && ids.contains(&INTERLEAVED),
        "{ids:?}"
    );
}

#[test]
fn splitting_the_issuer_check_is_detected() {
    assert_eq!(failed(Mode::SplitsIssuerCheck), [INTERLEAVED]);
}

#[test]
fn reading_the_issuer_before_writing_the_invitation_is_detected() {
    assert_eq!(failed(Mode::SplitsIssueCheck), [ISSUE_INTERLEAVED]);
}

#[test]
fn other_correct_orderings_of_interleaved_writes_pass() {
    for mode in [Mode::CorrectChangeWaits, Mode::CorrectWriteYields] {
        assert!(failed(mode).is_empty(), "{:?}", failed(mode));
    }
}

#[test]
fn checking_only_at_redemption_is_detected() {
    assert_eq!(failed(Mode::ChecksOnlyAtRedeem), [DISQUALIFIED]);
}

#[test]
fn issuing_while_disqualified_is_detected() {
    assert_eq!(
        failed(Mode::IssuesWhileDisqualified),
        [DISQUALIFIED, ISSUE_INTERLEAVED]
    );
}

#[test]
fn allowing_a_missing_issuer_is_detected() {
    assert_eq!(failed(Mode::AllowsMissingIssuer), [WITHOUT]);
}

#[test]
fn checking_the_issuer_before_expiry_is_detected() {
    assert_eq!(failed(Mode::ChecksIssuerBeforeExpiry), [WITHOUT]);
}

#[test]
fn redeeming_a_revoked_invitation_is_detected() {
    let ids = failed(Mode::RedeemsRevoked);
    assert!(ids.contains(&"HOST-11/revoke-then-redeem"), "{ids:?}");
    assert!(
        ids.contains(&"AUDB-15/revoke-or-redeem-concurrent"),
        "{ids:?}"
    );
}

#[test]
fn revoking_a_consumed_invitation_is_detected() {
    let ids = failed(Mode::RevokesConsumed);
    assert!(
        ids.contains(&"HOST-11/revoke-consumed-or-unknown"),
        "{ids:?}"
    );
}

#[test]
fn revoking_only_own_invitations_is_detected() {
    assert_eq!(
        failed(Mode::RevokesOnlyOwn),
        [
            "HOST-11/revoke-by-another-admin",
            "SESS-19/revoke-acting-idle",
            REVOKE_OPERATOR_CUT
        ]
    );
}

#[test]
fn writing_the_revocation_record_separately_is_detected() {
    assert_eq!(
        failed(Mode::WritesRevocationRecordSeparately),
        ["HOST-11/revoke-record-failure"]
    );
}

#[test]
fn dropping_the_revocation_record_is_detected() {
    let ids = failed(Mode::DropsRevocationRecord);
    assert!(ids.contains(&"HOST-11/revoke-then-redeem"), "{ids:?}");
}

#[test]
fn revoking_without_the_condition_is_detected() {
    assert_eq!(
        failed(Mode::RevokesWithoutCondition),
        [
            REVOKE_CONDITION,
            "SESS-19/revoke-acting-idle",
            REVOKE_SESSION_CUT
        ]
    );
}

const REVOKE_CONDITION: &str = "SESS-38/revoke-condition";
const REVOKE_SESSION_CUT: &str = "SESS-38/revoke-interleaved-session-revocation";
const REVOKE_OPERATOR_CUT: &str = "HOST-11/revoke-interleaved-operator-change";

#[test]
fn revoking_without_looking_at_the_operator_is_detected() {
    for mode in [
        Mode::RevokeIgnoresOperator,
        Mode::RevokeIgnoresOperatorRole,
        Mode::RevokeIgnoresOperatorState,
    ] {
        assert_eq!(failed(mode), [REVOKE_CONDITION, REVOKE_OPERATOR_CUT]);
    }
}

#[test]
fn splitting_the_revocation_check_is_detected() {
    assert_eq!(
        failed(Mode::SplitsRevokeCheck),
        [REVOKE_SESSION_CUT, REVOKE_OPERATOR_CUT]
    );
}

#[test]
fn listing_revoked_invitations_is_detected() {
    let ids = failed(Mode::ListsRevoked);
    assert!(ids.contains(&"HOST-14/list-open-invitations"), "{ids:?}");
}

const PAGES: &str = "HOST-14/list-open-invitations-pages";
const CHANGES: &str = "HOST-14/list-open-invitations-changes";

#[test]
fn breaking_the_page_contract_is_detected() {
    for (mode, want) in [
        (Mode::IgnoresLimit, &[PAGES, CHANGES][..]),
        (Mode::CapsWithoutNext, &[PAGES]),
        (Mode::IncludesPosition, &[PAGES, CHANGES]),
        (Mode::FullPageHasMore, &[PAGES]),
        (Mode::PagesByOffset, &[CHANGES]),
        (Mode::NeedsPositionRow, &[CHANGES]),
        (Mode::NeedsStoredPositionRow, &[CHANGES]),
        (Mode::CutsBeforeFiltering, &[CHANGES]),
        (Mode::LaterPagesSkipState, &[CHANGES]),
    ] {
        assert_eq!(failed(mode), want);
    }
}

// SESS-19: 無操作の期限の条件だけを壊した実装は、取り消しのそのケースだけで落ちる。
#[test]
fn breaking_the_idle_condition_of_the_revocation_is_detected() {
    for idle in IDLE_FAULTS {
        let got = failed(Mode::Idle(idle));
        println!("{idle:?}: {got:?}");
        assert_eq!(got, vec!["SESS-19/revoke-acting-idle"], "{idle:?}");
    }
}
