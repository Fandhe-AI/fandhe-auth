//! 管理者の再招待の発行と消費のケース（`reinvite_cases`）を、試験専用の偽の実装で確かめる（`TASK-263`・`AUDB-6`）。
//!
//! 陰性対照は、発行でセッションの条件・無操作の期限・発行者の資格・対象の有無・対象の状態を見ない、確認と書き込みを分ける、
//! 対象の失敗だけ別の理由を返す、同じ値を上書きする、種別を見ない、行と記録を別々に書く実装と、消費で発行者を見ない・
//! 状態だけ見る・役割だけ見る・消費の時点だけ見る・確認と消費を分ける・発行者なしを通す・発行者を期限より先に見る・
//! 期限ちょうどを通す実装。発行が先に並ぶ形は、正しい実装と、後の失格が取りこぼす実装・順を偽る実装を流す。
//! 値の重複の拒否で別の対象の再招待を失効させる実装も流す。偽の実装はメモリ実装でも DB の実装でもなく、合格は組込み先の合格にも確定にも数えない（`ACPT-7`）。

mod idle_fake;

use fandhe_auth_core::db_contract::{
    AuthenticatedSession, ChangeKind, Contact, InvitationRedemption, InvitationStore,
    PresentedInvitation, PresentedReinvitation, PresentedSession, PrincipalId, PrincipalRole,
    PrincipalSessionSummary, Recorded, RegistrationAttempt, RegistrationReplay,
    ReinvitationIssuance, ReinvitationRedemption, Rejection, SessionAuthentication, SessionId,
    SessionOriginRevocation, SessionReauthentication, SessionRecord, SessionRevocation,
    SessionScope, SessionScopeAssignment, SessionStore, SessionTouchInterval, SessionTouchOutcome,
    SessionValueHash, StoreError,
};
use fandhe_auth_core::invitation::InviteRecord;
use fandhe_auth_db_tests::contract::acting_change::{InterleavedOperation, InterleavedOutcome};
use fandhe_auth_db_tests::contract::invitation::issue::InvitationIssueReadBack;
use fandhe_auth_db_tests::contract::invitation::issuer::{
    InvitationIssuerChange, InvitationIssuerSeed, IssuerChange,
};
use fandhe_auth_db_tests::contract::invitation::reinvite::{
    ReinvitationInterleaved, ReinvitationInterruptedIssue, ReinvitationIssueReadBack,
    ReinvitationWithoutIssuerSeed, reinvite_cases,
};
use fandhe_auth_db_tests::contract::invitation::{
    InvitationContactSeed, InvitationReadBack, RedemptionEffects,
};
use fandhe_auth_db_tests::contract::principal::profile::{
    PrincipalProfileReadBack, PrincipalProfileRows,
};
use fandhe_auth_db_tests::contract::session::{SessionRecoveryScopeSeed, SessionValueHashSource};
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_secret::SecretString;
use idle_fake::{IDLE_FAULTS, Idle, IdleClock};
use std::future::{Future, ready};
use std::hash::{BuildHasher, DefaultHasher, Hasher, RandomState};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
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

#[derive(Debug, Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    IssueIgnoresSession,
    Idle(Idle),
    /// 発行の条件を確かめた後に変化があっても、そのまま書く。
    IssueSplitsCheck,
    IssueIgnoresOperator,
    IssueIgnoresTargetExistence,
    IssueIgnoresTargetState,
    /// 対象の失敗だけ別の理由を返す。
    IssueDistinctTargetReason,
    IssueOverwrites,
    IssueIgnoresKinds,
    /// 行と記録を別々に書く。
    IssueSplitsRecord,
    RedeemIgnoresIssuer,
    /// 停止・削除は見るが、役割を見ない。
    RedeemIgnoresRole,
    /// 役割は見るが、停止・削除を見ない。
    RedeemIgnoresState,
    /// 消費の時点の状態だけを見て、失格の時点で再招待を使えなくしない。
    ChecksOnlyAtRedeem,
    SplitsRedeemCheck,
    AllowsMissingIssuer,
    ChecksIssuerBeforeExpiry,
    PassesAtExpiry,
    /// 発行者の変化の口で発行が先に並ぶ。後の失格は書いた行も使えなくする（正しい実装）。
    IssueFirst,
    /// 発行が先に並び、後の失格が並行して書かれた行を取りこぼす。
    IssueFirstStopMissesNew,
    /// 削除の割り込みだけ、削除の後に書いて「発行が先」と返す。
    LiesOrderOnDelete,
    /// 別の対象との値の重複の拒否で、指定した対象の旧い再招待を失効させる。
    DuplicateRevokesOtherTarget,
}

/// 発行の割り込みの呼び出しは表の順で、発行者の停止・削除・降格・役割なしは 2〜5 回目。
const ISSUER_CUTS: std::ops::RangeInclusive<usize> = 1..=4;
const ISSUER_DELETE_CUT: usize = 2;

struct Session {
    hash: SessionValueHash,
    id: SecretString,
    principal: Vec<u8>,
    expires_at_ms: i64,
    revoked: bool,
    scope: Option<SessionScope>,
    idle: IdleClock,
}

struct Person {
    id: Vec<u8>,
    active: bool,
    role: Option<PrincipalRole>,
    contact: bool,
    attempts: usize,
}

struct Reinvitation {
    secret: SecretString,
    target: Vec<u8>,
    issuer: Option<Vec<u8>>,
    expires_at_ms: i64,
    consumed: bool,
    revoked: bool,
}

#[derive(Default)]
struct Tables {
    sessions: Vec<Session>,
    people: Vec<Person>,
    invitations: Vec<(SecretString, bool)>,
    reinvitations: Vec<Reinvitation>,
    credentials: Vec<(Vec<u8>, Vec<u8>)>,
    records: Vec<(Vec<u8>, ChangeKind)>,
    ids: u64,
}

struct Fake {
    mode: Mode,
    tables: Mutex<Tables>,
    issue_cuts: AtomicUsize,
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

impl Fake {
    fn session_holds(&self, t: &mut Tables, issuance: &ReinvitationIssuance) -> bool {
        if self.mode == Mode::IssueIgnoresSession {
            return true;
        }
        let idle = match self.mode {
            Mode::Idle(idle) => idle,
            _ => Idle::Checked,
        };
        let acting = issuance.acting_session();
        let at_ms = acting.at_ms();
        t.sessions.iter_mut().any(|s| {
            s.id.expose() == acting.session().expose()
                && s.principal == acting.principal().as_bytes()
                && !s.revoked
                && at_ms < s.expires_at_ms
                && s.scope == Some(SessionScope::Standard)
                && s.idle.admits(idle, at_ms)
        })
    }

    fn issuer_holds(&self, t: &Tables, issuer: Option<&[u8]>) -> bool {
        if self.mode == Mode::RedeemIgnoresIssuer {
            return true;
        }
        let Some(issuer) = issuer else {
            return self.mode == Mode::AllowsMissingIssuer;
        };
        t.people.iter().any(|p| {
            p.id == issuer
                && (self.mode == Mode::RedeemIgnoresState || p.active)
                && (self.mode == Mode::RedeemIgnoresRole
                    || p.role == Some(PrincipalRole::Administrator))
        })
    }

    /// 書き込みの前の判定。
    fn check_issue(
        &self,
        t: &mut Tables,
        issuance: &ReinvitationIssuance,
    ) -> Result<(), StoreError> {
        if !self.session_holds(t, issuance) {
            return Err(rejected(Rejection::AlreadyConsumed));
        }
        let who = issuance.acting_session().principal().as_bytes();
        let operator = t
            .people
            .iter()
            .any(|p| p.id == who && p.active && p.role == Some(PrincipalRole::Administrator));
        if !operator && self.mode != Mode::IssueIgnoresOperator {
            return Err(rejected(Rejection::AlreadyConsumed));
        }
        let target = t
            .people
            .iter()
            .find(|p| p.id == issuance.target().as_bytes());
        let target_ok = match target {
            None => self.mode == Mode::IssueIgnoresTargetExistence,
            Some(p) => p.active || self.mode == Mode::IssueIgnoresTargetState,
        };
        if !target_ok {
            return Err(rejected(if self.mode == Mode::IssueDistinctTargetReason {
                Rejection::Expired
            } else {
                Rejection::AlreadyConsumed
            }));
        }
        Ok(())
    }

    fn write_issue(
        &self,
        t: &mut Tables,
        issuance: &ReinvitationIssuance,
        kinds: &[ChangeKind],
    ) -> Result<(), StoreError> {
        let secret = issuance.reinvitation().secret();
        if self.mode == Mode::IssueOverwrites {
            t.reinvitations
                .retain(|r| r.secret.expose() != secret.expose());
        } else if t
            .reinvitations
            .iter()
            .any(|r| r.secret.expose() == secret.expose())
        {
            if self.mode == Mode::DuplicateRevokesOtherTarget {
                let target = issuance.target().as_bytes();
                let elsewhere = t
                    .reinvitations
                    .iter()
                    .any(|r| r.secret.expose() == secret.expose() && r.target != target);
                for r in &mut t.reinvitations {
                    if elsewhere && !r.consumed && r.target == target {
                        r.revoked = true;
                    }
                }
            }
            return Err(rejected(Rejection::AlreadyRegistered));
        }
        let who = issuance.acting_session().principal().as_bytes().to_vec();
        let target = issuance.target().as_bytes().to_vec();
        for r in &mut t.reinvitations {
            if !r.consumed && r.target == target {
                r.revoked = true;
            }
        }
        t.reinvitations.push(Reinvitation {
            secret: secret.clone(),
            target,
            issuer: Some(who.clone()),
            expires_at_ms: issuance.expires_at_ms(),
            consumed: false,
            revoked: false,
        });
        for kind in kinds {
            t.records.push((who.clone(), *kind));
        }
        Ok(())
    }

    fn issue(
        &self,
        issuance: &ReinvitationIssuance,
        kinds: &[ChangeKind],
    ) -> Result<(), StoreError> {
        if kinds != [ChangeKind::AdministratorReinvitationIssuance]
            && self.mode != Mode::IssueIgnoresKinds
        {
            return Err(StoreError::Unknown);
        }
        let mut t = self.tables.lock().unwrap();
        self.check_issue(&mut t, issuance)?;
        self.write_issue(&mut t, issuance, kinds)
    }

    fn redeem_again(
        &self,
        r: &ReinvitationRedemption,
        kinds: &[ChangeKind],
        now_ms: i64,
    ) -> Result<PrincipalId, StoreError> {
        let mut t = self.tables.lock().unwrap();
        let secret = r.reinvitation().secret();
        let at = t
            .reinvitations
            .iter()
            .position(|i| {
                i.secret.expose() == secret.expose()
                    && !i.consumed
                    && !i.revoked
                    && t.people.iter().any(|p| p.id == i.target && p.active)
            })
            .ok_or_else(|| rejected(Rejection::AlreadyConsumed))?;
        let holds = self.issuer_holds(&t, t.reinvitations[at].issuer.as_deref());
        if self.mode == Mode::ChecksIssuerBeforeExpiry && !holds {
            return Err(rejected(Rejection::AlreadyConsumed));
        }
        let expires = t.reinvitations[at].expires_at_ms;
        let expired = if self.mode == Mode::PassesAtExpiry {
            now_ms > expires
        } else {
            now_ms >= expires
        };
        if expired {
            return Err(rejected(Rejection::Expired));
        }
        if !holds {
            return Err(rejected(Rejection::AlreadyConsumed));
        }
        t.reinvitations[at].consumed = true;
        let target = t.reinvitations[at].target.clone();
        t.credentials
            .push((target.clone(), r.new_credential().as_bytes().to_vec()));
        for kind in kinds {
            t.records.push((target.clone(), *kind));
        }
        PrincipalId::new(target).ok_or(StoreError::Unknown)
    }

    fn apply_change(&self, who: &PrincipalId, change: IssuerChange) -> Result<(), StoreError> {
        let mut t = self.tables.lock().unwrap();
        let row = t
            .people
            .iter_mut()
            .find(|p| p.id == who.as_bytes())
            .ok_or(StoreError::Unknown)?;
        match change {
            IssuerChange::Suspend | IssuerChange::Delete => row.active = false,
            IssuerChange::Resume => row.active = true,
            IssuerChange::Demote => row.role = Some(PrincipalRole::Member),
            IssuerChange::RemoveRole => row.role = None,
            IssuerChange::Promote => row.role = Some(PrincipalRole::Administrator),
        }
        let disqualifies = match change {
            IssuerChange::Suspend | IssuerChange::Delete => self.mode != Mode::RedeemIgnoresState,
            IssuerChange::Demote | IssuerChange::RemoveRole => self.mode != Mode::RedeemIgnoresRole,
            IssuerChange::Resume | IssuerChange::Promote => false,
        };
        if disqualifies
            && !matches!(
                self.mode,
                Mode::RedeemIgnoresIssuer | Mode::ChecksOnlyAtRedeem
            )
        {
            for r in &mut t.reinvitations {
                if !r.consumed && r.issuer.as_deref() == Some(who.as_bytes()) {
                    r.revoked = true;
                }
            }
        }
        Ok(())
    }
}

fn kinds(records: &[fandhe_auth_core::db_contract::ChangeRecord]) -> Vec<ChangeKind> {
    records.iter().map(|r| r.kind()).collect()
}

impl InvitationStore for Fake {
    fn issue_reinvitation(
        &self,
        issuance: Recorded<ReinvitationIssuance>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, records) = issuance.into_parts();
        ready(self.issue(&change, &kinds(&records)))
    }
    fn redeem_reinvitation(
        &self,
        redemption: Recorded<ReinvitationRedemption>,
        now_ms: i64,
    ) -> impl Future<Output = Result<PrincipalId, StoreError>> + Send {
        let (change, records) = redemption.into_parts();
        ready(self.redeem_again(&change, &kinds(&records), now_ms))
    }
    fn redeem_invitation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        _: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, records) = redemption.into_parts();
        let mut t = self.tables.lock().unwrap();
        let secret = change.invitation().secret();
        let row = t
            .invitations
            .iter_mut()
            .find(|(s, used)| s.expose() == secret.expose() && !used);
        let Some(row) = row else {
            return ready(Err(rejected(Rejection::AlreadyConsumed)));
        };
        row.1 = true;
        let who = change.principal().as_bytes().to_vec();
        t.people.push(Person {
            id: who.clone(),
            active: true,
            role: Some(PrincipalRole::Member),
            contact: true,
            attempts: 1,
        });
        let first = change
            .first_credential()
            .credential_id()
            .as_bytes()
            .to_vec();
        t.credentials.push((who.clone(), first));
        for kind in kinds(&records) {
            t.records.push((who.clone(), kind));
        }
        ready(Ok(()))
    }
    fn find_invitation(
        &self,
        _: &PresentedInvitation,
    ) -> impl Future<Output = Result<InviteRecord, StoreError>> + Send {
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

impl InvitationContactSeed for Fake {
    fn seed_invitation_with_contact(
        &self,
        invitation: &PresentedInvitation,
        _: &Contact,
        _: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut t = self.tables.lock().unwrap();
        t.invitations.push((invitation.secret().clone(), false));
        ready(Ok(()))
    }
}

impl InvitationReadBack for Fake {
    fn count_redemption_effects(
        &self,
        principals: &[PrincipalId],
    ) -> impl Future<Output = Result<RedemptionEffects, StoreError>> + Send {
        let t = self.tables.lock().unwrap();
        let named = |id: &[u8]| principals.iter().any(|x| x.as_bytes() == id);
        let people: Vec<&Person> = t.people.iter().filter(|p| named(&p.id)).collect();
        ready(Ok(RedemptionEffects {
            principals: people.len(),
            credentials: t.credentials.iter().filter(|(p, _)| named(p)).count(),
            records: t.records.iter().filter(|(p, _)| named(p)).count(),
            contacts: people.iter().filter(|p| p.contact).count(),
            roles: people.iter().filter(|p| p.role.is_some()).count(),
            attempts: people.iter().map(|p| p.attempts).sum(),
        }))
    }
    fn read_redeemed_contact(
        &self,
        _: &PrincipalId,
    ) -> impl Future<Output = Result<Option<String>, StoreError>> + Send {
        unknown()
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
        _: &PresentedInvitation,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send {
        unknown()
    }
}

impl PrincipalProfileReadBack for Fake {
    fn principal_profile(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<PrincipalProfileRows, StoreError>> + Send {
        let t = self.tables.lock().unwrap();
        ready(Ok(PrincipalProfileRows {
            records: t
                .records
                .iter()
                .filter(|(p, _)| p.as_slice() == principal.as_bytes())
                .map(|(_, k)| *k)
                .collect(),
            ..PrincipalProfileRows::default()
        }))
    }
}

impl InvitationIssuerSeed for Fake {
    fn seed_issuer(
        &self,
        issuer: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut t = self.tables.lock().unwrap();
        if !t.people.iter().any(|p| p.id == issuer.as_bytes()) {
            t.people.push(Person {
                id: issuer.as_bytes().to_vec(),
                active: true,
                role: Some(PrincipalRole::Administrator),
                contact: false,
                attempts: 0,
            });
        }
        ready(Ok(()))
    }
}

impl InvitationIssuerChange for Fake {
    async fn change_issuer(
        &self,
        issuer: &PrincipalId,
        change: IssuerChange,
    ) -> Result<(), StoreError> {
        self.apply_change(issuer, change)
    }
}

impl ReinvitationIssueReadBack for Fake {
    fn count_reinvitation_rows(
        &self,
        reinvitation: &PresentedReinvitation,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send {
        let t = self.tables.lock().unwrap();
        ready(Ok(t
            .reinvitations
            .iter()
            .filter(|r| r.secret.expose() == reinvitation.secret().expose())
            .count()))
    }
}

impl ReinvitationInterruptedIssue for Fake {
    fn issue_reinvitation_interrupted(
        &self,
        issuance: Recorded<ReinvitationIssuance>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        if self.mode == Mode::IssueSplitsRecord {
            let change = issuance.into_parts().0;
            let mut t = self.tables.lock().unwrap();
            let _ = self.write_issue(&mut t, &change, &[]);
        }
        unknown()
    }
}

impl ReinvitationInterleaved for Fake {
    async fn issue_reinvitation_with_interleaved_change<'a>(
        &'a self,
        issuance: Recorded<ReinvitationIssuance>,
        change: InterleavedOperation<'a>,
    ) -> Result<InterleavedOutcome<()>, StoreError> {
        let (issuance, records) = issuance.into_parts();
        let call = self.issue_cuts.fetch_add(1, Ordering::Relaxed);
        let issue_first = matches!(self.mode, Mode::IssueFirst | Mode::IssueFirstStopMissesNew)
            && ISSUER_CUTS.contains(&call);
        if issue_first {
            let outcome = self.issue(&issuance, &kinds(&records));
            change.await?;
            if self.mode == Mode::IssueFirstStopMissesNew {
                let secret = issuance.reinvitation().secret();
                for r in &mut self.tables.lock().unwrap().reinvitations {
                    if r.secret.expose() == secret.expose() {
                        r.revoked = false;
                    }
                }
            }
            return Ok(InterleavedOutcome {
                change_committed_first: false,
                outcome,
            });
        }
        let lies = self.mode == Mode::LiesOrderOnDelete && call == ISSUER_DELETE_CUT;
        let outcome = if self.mode == Mode::IssueSplitsCheck || lies {
            let checked = self.check_issue(&mut self.tables.lock().unwrap(), &issuance);
            change.await?;
            checked.and_then(|()| {
                self.write_issue(
                    &mut self.tables.lock().unwrap(),
                    &issuance,
                    &kinds(&records),
                )
            })
        } else {
            change.await?;
            self.issue(&issuance, &kinds(&records))
        };
        Ok(InterleavedOutcome {
            change_committed_first: !lies,
            outcome,
        })
    }

    async fn redeem_reinvitation_with_interleaved_change<'a>(
        &'a self,
        redemption: Recorded<ReinvitationRedemption>,
        now_ms: i64,
        change: InterleavedOperation<'a>,
    ) -> Result<InterleavedOutcome<PrincipalId>, StoreError> {
        let (redemption, records) = redemption.into_parts();
        let outcome = if self.mode == Mode::SplitsRedeemCheck {
            // 変化の前の状態で確認と書き込みを終えたのと同じ結果になる。
            let outcome = self.redeem_again(&redemption, &kinds(&records), now_ms);
            change.await?;
            outcome
        } else {
            change.await?;
            self.redeem_again(&redemption, &kinds(&records), now_ms)
        };
        Ok(InterleavedOutcome {
            change_committed_first: true,
            outcome,
        })
    }
}

impl ReinvitationWithoutIssuerSeed for Fake {
    fn seed_reinvitation_without_issuer(
        &self,
        reinvitation: &PresentedReinvitation,
        principal: &PrincipalId,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.tables
            .lock()
            .unwrap()
            .reinvitations
            .push(Reinvitation {
                secret: reinvitation.secret().clone(),
                target: principal.as_bytes().to_vec(),
                issuer: None,
                expires_at_ms,
                consumed: false,
                revoked: false,
            });
        ready(Ok(()))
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

/// 落ちたケースの ID。
fn failed(mode: Mode) -> Vec<&'static str> {
    let fake = || Fake {
        mode,
        tables: Mutex::default(),
        issue_cuts: AtomicUsize::new(0),
    };
    let table = reinvite_cases::<Fake>();
    let run = block_on(run_cases("fake", fake, &table));
    assert_eq!(run.executed(), table.len());
    run.outcomes()
        .iter()
        .filter(|o| o.failure().is_some())
        .inspect(|o| println!("{mode:?}: {} {:?}", o.id(), o.failure()))
        .map(|o| o.id())
        .collect()
}

const ISSUED: &str = "LIFE-40/reinvite-issue-then-redeem";
const CONDITION: &str = "SESS-38/reinvite-issue-condition";
const IDLE: &str = "SESS-19/reinvite-issue-acting-idle";
const TARGET: &str = "THRT-25/reinvite-issue-target";
const OPERATOR: &str = "LIFE-40/reinvite-issue-operator-disqualified";
const OVERWRITE: &str = "AUDB-15/reinvite-issue-no-overwrite";
const BAD_KINDS: &str = "HOST-12/reinvite-issue-bad-kinds";
const INJECTION: &str = "AUDB-2/reinvite-issue-injection";
const DISQUALIFIED: &str = "LIFE-40/reinvite-redeem-issuer-disqualified";
const WITHOUT: &str = "LIFE-40/reinvite-redeem-without-issuer";
const ISSUE_CUT: &str = "SESS-38/reinvite-issue-interleaved";
const REDEEM_CUT: &str = "LIFE-40/reinvite-redeem-interleaved";

#[test]
fn correct_fake_passes_all() {
    assert_eq!(failed(Mode::Correct), Vec::<&str>::new());
}

#[test]
fn broken_issuance_is_detected() {
    let cases: [(Mode, &[&str]); 9] = [
        (Mode::IssueIgnoresSession, &[CONDITION, IDLE, ISSUE_CUT]),
        (Mode::IssueSplitsCheck, &[ISSUE_CUT]),
        (Mode::IssueIgnoresOperator, &[OPERATOR, ISSUE_CUT]),
        (Mode::IssueIgnoresTargetExistence, &[TARGET]),
        (Mode::IssueIgnoresTargetState, &[TARGET, ISSUE_CUT]),
        (Mode::IssueDistinctTargetReason, &[TARGET, ISSUE_CUT]),
        (Mode::IssueOverwrites, &[OVERWRITE]),
        (Mode::IssueIgnoresKinds, &[BAD_KINDS]),
        (Mode::IssueSplitsRecord, &[INJECTION]),
    ];
    for (mode, want) in cases {
        assert_eq!(failed(mode), want, "{mode:?}");
    }
}

#[test]
fn broken_redemption_is_detected() {
    let cases: [(Mode, &[&str]); 8] = [
        (
            Mode::RedeemIgnoresIssuer,
            &[DISQUALIFIED, WITHOUT, REDEEM_CUT],
        ),
        (Mode::RedeemIgnoresRole, &[DISQUALIFIED, REDEEM_CUT]),
        (Mode::RedeemIgnoresState, &[DISQUALIFIED, REDEEM_CUT]),
        (Mode::ChecksOnlyAtRedeem, &[DISQUALIFIED]),
        (Mode::SplitsRedeemCheck, &[REDEEM_CUT]),
        (Mode::AllowsMissingIssuer, &[WITHOUT]),
        (Mode::ChecksIssuerBeforeExpiry, &[WITHOUT]),
        (Mode::PassesAtExpiry, &[ISSUED, WITHOUT]),
    ];
    for (mode, want) in cases {
        assert_eq!(failed(mode), want, "{mode:?}");
    }
}

#[test]
fn issue_first_order_is_accepted() {
    assert_eq!(failed(Mode::IssueFirst), Vec::<&str>::new());
}

#[test]
fn broken_issue_first_and_duplicate_are_detected() {
    let cases: [(Mode, &[&str]); 3] = [
        (Mode::IssueFirstStopMissesNew, &[ISSUE_CUT]),
        (Mode::LiesOrderOnDelete, &[ISSUE_CUT]),
        (Mode::DuplicateRevokesOtherTarget, &[OVERWRITE]),
    ];
    let got = cases.map(|(mode, _)| (mode, failed(mode)));
    let want = cases.map(|(mode, ids)| (mode, ids.to_vec()));
    assert_eq!(got, want);
}

/// `Saturating` は期限の和を表せない行でだけ違う。その行は再招待の入力が作れないので、この表は見ない。
#[test]
fn broken_idle_condition_is_detected() {
    for idle in IDLE_FAULTS.into_iter().filter(|i| *i != Idle::Saturating) {
        assert_eq!(failed(Mode::Idle(idle)), [IDLE], "{idle:?}");
    }
}
