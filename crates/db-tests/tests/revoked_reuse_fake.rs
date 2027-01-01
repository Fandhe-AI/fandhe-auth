//! `revoked_reuse` の 4 表の検知力を、試験専用の偽の実装で確かめる（TASK-617。AUDB-18・OPRV-44）。
//!
//! 変異は「失効の操作 × {消費済みの行を消す・消費済みの印を失う}」を列挙から作り、壊した操作のケースだけが
//! 再提示の段階で落ちることを見る。対照は、正しい実装と、失効で未消費の行だけを消す正しい実装。
//! 偽の実装は系列・行・失効の範囲だけを持つ。合格は組込み先の合格にも確定にも数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    AgentRegistrationId, AgentRegistrationRevocation, AuthCodeClientId, AuthenticatedSession,
    CredentialAddition, CredentialId, CredentialName, CredentialRevocation, CredentialStore,
    LeasedOutboxNotice, NewCredential, NewRefresh, OutboxEntryId, OutboxSenderId,
    OwnSessionRevocation, OwnSessionRevoked, PresentedSession, PrincipalHandle, PrincipalId,
    PrincipalRevocation, PrincipalSessionSummary, PrincipalSessionsRevocation, Recorded,
    RefreshJti, RefreshLineageRevocation, RefreshRotation, RefreshRotationOutcome, Rejection,
    RevocationStore, SessionAuthentication, SessionId, SessionOrigin, SessionOriginRevocation,
    SessionReauthentication, SessionRecord, SessionRevocation, SessionScopeAssignment,
    SessionStore, SessionTouchInterval, SessionTouchOutcome, SessionValueHash, StoreError,
    StoredCredential, TokenStore,
};
use fandhe_auth_db_tests::contract::ledger_backed::lineages::RefreshLineageNoticeReadBack;
use fandhe_auth_db_tests::contract::revocation::notice::{
    RevocationInterruptedRevoke, RevokeInjection,
};
use fandhe_auth_db_tests::contract::session::{SessionSeed, SessionValueHashSource};
use fandhe_auth_db_tests::contract::token::agent_reuse::AgentLineageSeed;
use fandhe_auth_db_tests::contract::token::revoked_reuse::{
    revoked_lineage_interrupted_cases, revoked_lineage_notice_cases, revoked_reuse_cases,
    revoked_reuse_connection_cases,
};
use fandhe_auth_db_tests::contract::token::session_validity::SessionOwnedRefreshSeed;
use fandhe_auth_db_tests::contract::token::{RefreshReuseEffects, RefreshReuseReadBack};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use fandhe_auth_secret::SecretString;
use std::future::Future;
use std::hash::{DefaultHasher, Hasher};
use std::num::NonZeroU32;
use std::sync::{Mutex, MutexGuard};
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

#[derive(Clone, Copy, PartialEq, Debug)]
enum Op {
    Session,
    OwnSession,
    PrincipalSessions,
    Principal,
    AgentRegistration,
    Credential,
    SessionRotation,
    Connection,
}

const OPS: [(Op, &str); 8] = [
    (Op::Session, "AUDB-18/reuse-after-session"),
    (Op::OwnSession, "AUDB-18/reuse-after-own-session"),
    (
        Op::PrincipalSessions,
        "AUDB-18/reuse-after-principal-sessions",
    ),
    (Op::Principal, "AUDB-18/reuse-after-principal"),
    (
        Op::AgentRegistration,
        "AUDB-18/reuse-after-agent-registration",
    ),
    (Op::Credential, "AUDB-18/reuse-after-credential"),
    (Op::SessionRotation, "AUDB-18/reuse-after-session-rotation"),
    (Op::Connection, "AUDB-18/reuse-after-connection"),
];

#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    Correct,
    /// 正しい実装の別の形: 失効のときに未消費の行だけを消す。
    DeletesUnconsumed,
    /// この操作が失効させた系列の、消費済みの行を消す。
    DeletesConsumed(Op),
    /// この操作が失効させた系列の、消費済みの印を失う。
    LosesConsumedMark(Op),
    /// 失効済みの系列の消費済みの値では、発行先のクライアントを照らさない。
    ReuseForAnyClientWhenRevoked,
    /// この操作は系列の通知を書かない。
    SkipsNotice(Op),
    /// この操作は系列 1 本に通知を 2 件書く。
    DoublesNotice(Op),
    /// この操作は失効済みの系列にも通知を書く。
    NotifiesEnded(Op),
    /// この操作は対象外の系列 1 本にも通知を書く。
    NotifiesUntouched(Op),
    /// この操作は呼び直しでも通知を書く。
    NotifiesAgain(Op),
    /// この操作は系列の数によらず通知を 1 件だけ書く。
    NotifiesOncePerOperation(Op),
    /// この操作は系列の `jti` ごとに通知を書く。
    NotifiesPerJti(Op),
    /// この操作は失効させた系列の `jti` を記録しない。
    SkipsRecords(Op),
    /// 途中で止めると、持ち主の失効だけが確定して系列が残る（別の書き込み）。
    InterruptionCommitsBeforeLineages(Op),
    /// 途中で止めると、系列の失効と通知だけが残る。
    InterruptionRevokesLineages(Op),
    /// 途中で止めると、系列の失効の印だけが残る。
    InterruptionRevokesSilently(Op),
    /// 途中で止めると、系列の通知だけが残る。
    InterruptionKeepsNotices(Op),
    /// 途中で止めると、系列の `jti` の記録だけが残る。
    InterruptionKeepsRecords(Op),
    /// 注入が効かず、操作が成立する。
    InterruptionIneffective(Op),
}

enum Owner {
    Session(SessionId),
    Agent(AgentRegistrationId),
}

impl Owner {
    /// `SessionId` は等値比較を持たないので、比較の直前にだけ取り出す。
    fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Session(a), Self::Session(b)) => a.expose() == b.expose(),
            (Self::Agent(a), Self::Agent(b)) => a == b,
            _ => false,
        }
    }
}

struct Session {
    id: SessionId,
    principal: PrincipalId,
    handle: Option<SecretString>,
    origin: Option<SessionOrigin>,
    revoked: bool,
}

struct Lineage {
    owner: Owner,
    client: AuthCodeClientId,
    revoked: bool,
    /// この系列を宛先とする通知の数。
    notices: usize,
}

struct Token {
    value: SecretString,
    lineage: usize,
    consumed: bool,
    jti: Vec<u8>,
}

#[derive(Default)]
struct State {
    sessions: Vec<Session>,
    /// (登録, 本人, 失効済み, 登録に保存したクライアント)。
    agents: Vec<(AgentRegistrationId, PrincipalId, bool, Vec<u8>)>,
    credentials: Vec<(PrincipalId, CredentialId)>,
    lineages: Vec<Lineage>,
    tokens: Vec<Token>,
    /// 失効を記録した `jti`。
    records: Vec<Vec<u8>>,
}

struct Fake {
    mode: Mode,
    state: Mutex<State>,
}

/// 値の印。同じ値は同じ印になる。
fn hash_of(presented: &PresentedSession) -> SessionValueHash {
    let mut out = [0u8; 32];
    for (salt, chunk) in (0u8..).zip(out.chunks_mut(8)) {
        let mut h = DefaultHasher::new();
        h.write_u8(salt);
        h.write(presented.secret().expose().as_bytes());
        chunk.copy_from_slice(&h.finish().to_le_bytes());
    }
    SessionValueHash::new(out)
}

fn id_of(hash: &SessionValueHash) -> Result<SessionId, StoreError> {
    let text: String = hash.expose().iter().map(|b| format!("{b:02x}")).collect();
    SessionId::new(text).ok_or(StoreError::Unknown)
}

fn refused() -> StoreError {
    StoreError::Rejected(Rejection::AlreadyConsumed)
}

fn unsupported<T: Send>() -> std::future::Ready<Result<T, StoreError>> {
    std::future::ready(Err(StoreError::Unknown))
}

impl State {
    fn add_session(&mut self, record: &SessionRecord) -> Result<(), StoreError> {
        self.sessions.push(Session {
            id: id_of(record.value_hash())?,
            principal: record.principal().clone(),
            handle: record
                .handle()
                .map(|h| SecretString::new(h.as_str().to_owned())),
            origin: None,
            revoked: false,
        });
        Ok(())
    }

    fn add_lineage(&mut self, owner: Owner, client: &AuthCodeClientId, first: &NewRefresh) {
        self.tokens.push(Token {
            value: SecretString::new(first.secret().expose().to_owned()),
            lineage: self.lineages.len(),
            consumed: false,
            jti: first.jti().as_bytes().to_vec(),
        });
        self.lineages.push(Lineage {
            owner,
            client: client.clone(),
            revoked: false,
            notices: 0,
        });
    }

    /// 持ち主の系列の全部に通知を 1 件足す（壊した形）。
    fn notify(&mut self, owner: &Owner) {
        for lineage in self.lineages.iter_mut().filter(|l| l.owner.same(owner)) {
            lineage.notices += 1;
        }
    }

    fn notify_owned_by_session(&mut self, id: &SessionId) {
        self.notify(&Owner::Session(id.clone()));
    }

    /// 条件に合うセッションと登録、それが持ち主の系列を失効させ、`mode` の壊し方を加える。
    fn revoke(
        &mut self,
        mode: Mode,
        op: Op,
        session: impl Fn(&Session) -> bool,
        agent: impl Fn(&AgentRegistrationId, &PrincipalId) -> bool,
    ) {
        let mut owners = Vec::new();
        for s in self.sessions.iter_mut().filter(|s| session(s)) {
            s.revoked = true;
            owners.push(Owner::Session(s.id.clone()));
        }
        for (id, _, revoked, _) in self.agents.iter_mut().filter(|(id, p, ..)| agent(id, p)) {
            *revoked = true;
            owners.push(Owner::Agent(id.clone()));
        }
        let mut ended = Vec::new();
        let mut told = false;
        for (number, lineage) in self.lineages.iter_mut().enumerate() {
            if owners.iter().any(|o| o.same(&lineage.owner)) {
                let written = match mode {
                    Mode::SkipsNotice(broken) if broken == op => 0,
                    Mode::DoublesNotice(broken) if broken == op => 2,
                    Mode::NotifiesOncePerOperation(broken) if broken == op && told => 0,
                    Mode::NotifiesPerJti(broken) if broken == op => {
                        self.tokens.iter().filter(|t| t.lineage == number).count()
                    }
                    _ => 1,
                };
                let write_ended = mode == Mode::NotifiesEnded(op);
                if !lineage.revoked || write_ended {
                    lineage.notices += written;
                    told = true;
                }
                lineage.revoked = true;
                ended.push(number);
            }
        }
        if mode == Mode::NotifiesUntouched(op) {
            let others = self.lineages.iter_mut().enumerate();
            if let Some((_, other)) = others.filter(|(n, _)| !ended.contains(n)).last() {
                other.notices += 1;
            }
        }
        let hit = |t: &Token| ended.contains(&t.lineage);
        let jtis = self.tokens.iter().filter(|t| hit(t)).map(|t| t.jti.clone());
        if mode != Mode::SkipsRecords(op) {
            self.records.extend(jtis);
        }
        match mode {
            Mode::DeletesUnconsumed => self.tokens.retain(|t| !hit(t) || t.consumed),
            Mode::DeletesConsumed(broken) if broken == op => {
                self.tokens.retain(|t| !hit(t) || !t.consumed);
            }
            Mode::LosesConsumedMark(broken) if broken == op => {
                for t in self.tokens.iter_mut().filter(|t| hit(t)) {
                    t.consumed = false;
                }
            }
            _ => {}
        }
    }
}

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            state: Mutex::default(),
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, State>, StoreError> {
        self.state.lock().map_err(|_| StoreError::Unknown)
    }

    fn done<T: Send>(
        &self,
        f: impl FnOnce(&mut State) -> Result<T, StoreError>,
    ) -> std::future::Ready<Result<T, StoreError>> {
        std::future::ready(self.lock().and_then(|mut s| f(&mut s)))
    }
}

impl Fake {
    /// 途中で止めた失効。正しい実装は何も残さず `Unknown` を返す。
    fn interrupted(&self, op: Op, owner: Owner) -> Result<(), StoreError> {
        let mut s = self.lock()?;
        let s = &mut *s;
        let owned: Vec<usize> = (0..s.lineages.len())
            .filter(|&n| s.lineages[n].owner.same(&owner) && !s.lineages[n].revoked)
            .collect();
        let end_owner = |s: &mut State| match &owner {
            Owner::Session(id) => {
                for x in s
                    .sessions
                    .iter_mut()
                    .filter(|x| x.id.expose() == id.expose())
                {
                    x.revoked = true;
                }
            }
            Owner::Agent(id) => {
                for a in s.agents.iter_mut().filter(|a| &a.0 == id) {
                    a.2 = true;
                }
            }
        };
        match self.mode {
            Mode::InterruptionCommitsBeforeLineages(broken) if broken == op => end_owner(s),
            Mode::InterruptionRevokesLineages(broken) if broken == op => {
                for &n in &owned {
                    s.lineages[n].revoked = true;
                    s.lineages[n].notices += 1;
                }
            }
            Mode::InterruptionRevokesSilently(broken) if broken == op => {
                for &n in &owned {
                    s.lineages[n].revoked = true;
                }
            }
            Mode::InterruptionKeepsNotices(broken) if broken == op => {
                for &n in &owned {
                    s.lineages[n].notices += 1;
                }
            }
            Mode::InterruptionKeepsRecords(broken) if broken == op => {
                let jtis = s.tokens.iter().filter(|t| owned.contains(&t.lineage));
                let jtis: Vec<_> = jtis.map(|t| t.jti.clone()).collect();
                s.records.extend(jtis);
            }
            Mode::InterruptionIneffective(broken) if broken == op => {
                end_owner(s);
                for &n in &owned {
                    s.lineages[n].revoked = true;
                    s.lineages[n].notices += 1;
                }
                return Ok(());
            }
            _ => {}
        }
        Err(StoreError::Unknown)
    }
}

impl RevocationInterruptedRevoke for Fake {
    fn revoke_session_with_notice_interrupted(
        &self,
        revocation: Recorded<SessionRevocation>,
        _: RevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        let owner = Owner::Session(change.id().clone());
        std::future::ready(self.interrupted(Op::Session, owner))
    }

    fn revoke_principal_with_notice_interrupted(
        &self,
        _: Recorded<PrincipalRevocation>,
        _: RevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unsupported()
    }

    fn revoke_credential_with_notice_interrupted(
        &self,
        _: Recorded<CredentialRevocation>,
        _: RevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unsupported()
    }

    fn revoke_agent_registration_with_notice_interrupted(
        &self,
        revocation: Recorded<AgentRegistrationRevocation>,
        _: RevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        let owner = Owner::Agent(change.id().clone());
        std::future::ready(self.interrupted(Op::AgentRegistration, owner))
    }
}

impl RefreshReuseReadBack for Fake {
    fn count_refresh_effects(
        &self,
        jtis: &[RefreshJti],
        _now_ms: i64,
    ) -> impl Future<Output = Result<RefreshReuseEffects, StoreError>> + Send {
        self.done(|s| {
            let asked = |j: &&RefreshJti| s.records.iter().any(|r| r == j.as_bytes());
            Ok(RefreshReuseEffects {
                stored: 0,
                active: 0,
                revoked_records: jtis.iter().filter(asked).count(),
            })
        })
    }
}

impl SessionValueHashSource for Fake {
    fn session_value_hash(&self, presented: &PresentedSession) -> SessionValueHash {
        hash_of(presented)
    }
}

impl SessionSeed for Fake {
    fn seed_session(
        &self,
        id: &SessionId,
        principal: &PrincipalId,
        origin: &SessionOrigin,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.done(|s| {
            s.sessions.push(Session {
                id: id.clone(),
                principal: principal.clone(),
                handle: None,
                origin: Some(origin.clone()),
                revoked: false,
            });
            Ok(())
        })
    }
}

impl SessionStore for Fake {
    fn insert_session(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (record, _) = record.into_parts();
        self.done(|s| s.add_session(&record))
    }

    fn rotate_session_with_notice(
        &self,
        presented: &PresentedSession,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let old = id_of(&hash_of(presented));
        let (record, _) = record.into_parts();
        self.done(|s| {
            let old = old?;
            s.revoke(
                self.mode,
                Op::SessionRotation,
                |x| x.id.expose() == old.expose(),
                |_, _| false,
            );
            s.add_session(&record)
        })
    }

    fn authenticate_session(
        &self,
        presented: &PresentedSession,
        _now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        let id = id_of(&hash_of(presented));
        self.done(|s| {
            let id = id?;
            Ok(s.sessions
                .iter()
                .find(|x| x.id.expose() == id.expose() && !x.revoked)
                .map(|x| AuthenticatedSession::new(id.clone(), x.principal.clone())))
        })
    }

    fn assign_session_scope(
        &self,
        _: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Ok(()))
    }

    fn revoke_sessions_by_connection(
        &self,
        revocation: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        self.done(|s| {
            s.revoke(
                self.mode,
                Op::Connection,
                |x| x.origin.as_ref() == Some(change.origin()),
                |_, _| false,
            );
            Ok(())
        })
    }

    fn revoke_session(
        &self,
        _: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unsupported()
    }

    fn touch_session(
        &self,
        _: &SessionId,
        _: i64,
        _: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        unsupported()
    }

    fn record_session_reauthentication(
        &self,
        _: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unsupported()
    }

    fn session_authentication(
        &self,
        _: &SessionId,
        _: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        unsupported()
    }

    fn list_principal_sessions(
        &self,
        _: &PrincipalId,
        _: Option<&SessionId>,
        _: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        unsupported()
    }
}

impl TokenStore for Fake {
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        let (change, _) = rotation.into_parts();
        self.done(|s| {
            let rejected = StoreError::Rejected(Rejection::Expired);
            let value = change.presented().secret().expose();
            let at = s
                .tokens
                .iter()
                .position(|t| t.value.expose() == value)
                .ok_or(rejected)?;
            let number = s.tokens[at].lineage;
            let unbound = self.mode == Mode::ReuseForAnyClientWhenRevoked
                && s.lineages[number].revoked
                && s.tokens[at].consumed;
            if !unbound && s.lineages[number].client != *change.client() {
                return Err(rejected);
            }
            if s.tokens[at].consumed {
                s.lineages[number].revoked = true;
                return Ok(RefreshRotationOutcome::ReuseDetected);
            }
            if s.lineages[number].revoked {
                return Err(rejected);
            }
            s.tokens[at].consumed = true;
            s.tokens.push(Token {
                value: SecretString::new(change.next().secret().expose().to_owned()),
                lineage: number,
                consumed: false,
                jti: change.next().jti().as_bytes().to_vec(),
            });
            Ok(RefreshRotationOutcome::Rotated)
        })
    }

    fn revoke_refresh_lineage(
        &self,
        revocation: Recorded<RefreshLineageRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        self.done(|s| {
            let value = change.presented().secret().expose();
            let token = s.tokens.iter().find(|t| t.value.expose() == value);
            if let Some(number) = token.map(|t| t.lineage) {
                let lineage = &mut s.lineages[number];
                lineage.notices += usize::from(!lineage.revoked);
                lineage.revoked = true;
            }
            Ok(())
        })
    }
}

impl RefreshLineageNoticeReadBack for Fake {
    fn count_lineage_notices(
        &self,
        jtis: &[RefreshJti],
    ) -> impl Future<Output = Result<usize, StoreError>> + Send {
        self.done(|s| {
            let asked = |t: &&Token| jtis.iter().any(|j| j.as_bytes() == t.jti);
            let mut found: Vec<usize> = s.tokens.iter().filter(asked).map(|t| t.lineage).collect();
            found.sort_unstable();
            found.dedup();
            Ok(found.iter().map(|&n| s.lineages[n].notices).sum())
        })
    }
}

impl SessionOwnedRefreshSeed for Fake {
    fn seed_session_refresh(
        &self,
        session: &SessionId,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.done(|s| {
            let owner = Owner::Session(session.clone());
            s.add_lineage(owner, client, first);
            Ok(())
        })
    }
}

impl AgentLineageSeed for Fake {
    fn seed_agent(
        &self,
        registration: &AgentRegistrationId,
        principal: &PrincipalId,
        client_id: &[u8],
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let client = client_id.to_vec();
        self.done(|s| {
            s.agents
                .push((registration.clone(), principal.clone(), false, client));
            Ok(())
        })
    }

    fn seed_agent_lineage(
        &self,
        registration: &AgentRegistrationId,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.done(|s| {
            // 登録が持ち主の系列の発行先は、登録に保存したクライアント（`TokenStore` の説明）。
            let stored = s.agents.iter().find(|(id, ..)| id == registration);
            if stored.is_none_or(|(.., c)| c.as_slice() != client.as_bytes()) {
                return Err(refused());
            }
            s.add_lineage(Owner::Agent(registration.clone()), client, first);
            Ok(())
        })
    }

    fn revoke_lineage_only(
        &self,
        _: &RefreshJti,
        _: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unsupported()
    }
}

impl RevocationStore for Fake {
    fn lease_outbox_notice(
        &self,
        _: &OutboxSenderId,
        _: i64,
        _: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        unsupported()
    }

    fn complete_outbox_notice(
        &self,
        _: &OutboxEntryId,
        _: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        unsupported()
    }

    fn revoke_session_with_notice(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        self.done(|s| {
            let id = change.id().expose();
            if s.sessions.iter().any(|x| x.id.expose() == id && x.revoked) {
                if self.mode == Mode::NotifiesAgain(Op::Session) {
                    s.notify_owned_by_session(change.id());
                }
                return Err(refused());
            }
            s.revoke(
                self.mode,
                Op::Session,
                |x| x.id.expose() == change.id().expose(),
                |_, _| false,
            );
            Ok(())
        })
    }

    fn revoke_own_session_with_notice(
        &self,
        revocation: Recorded<OwnSessionRevocation>,
    ) -> impl Future<Output = Result<OwnSessionRevoked, StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        self.done(|s| {
            let ended = s.sessions.iter().find(|x| {
                x.revoked
                    && x.handle
                        .as_ref()
                        .is_some_and(|h| h.expose() == change.handle().as_str())
            });
            if let Some(id) = ended.map(|x| x.id.clone())
                && self.mode == Mode::NotifiesAgain(Op::OwnSession)
            {
                s.notify_owned_by_session(&id);
            }
            let target = s
                .sessions
                .iter()
                .find(|x| {
                    !x.revoked
                        && x.principal == *change.principal()
                        && x.handle
                            .as_ref()
                            .is_some_and(|h| h.expose() == change.handle().as_str())
                })
                .ok_or_else(refused)?
                .id
                .clone();
            s.revoke(
                self.mode,
                Op::OwnSession,
                |x| x.id.expose() == target.expose(),
                |_, _| false,
            );
            Ok(if target.expose() == change.current().expose() {
                OwnSessionRevoked::Current
            } else {
                OwnSessionRevoked::Other
            })
        })
    }

    fn revoke_principal_sessions_with_notice(
        &self,
        revocation: Recorded<PrincipalSessionsRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        self.done(|s| {
            let keep = change.keep_session();
            s.revoke(
                self.mode,
                Op::PrincipalSessions,
                |x| {
                    x.principal == *change.principal()
                        && keep.is_none_or(|k| k.expose() != x.id.expose())
                },
                |_, _| false,
            );
            Ok(())
        })
    }

    fn revoke_principal_with_notice(
        &self,
        revocation: Recorded<PrincipalRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        self.done(|s| {
            let who = change.principal();
            s.revoke(
                self.mode,
                Op::Principal,
                |x| x.principal == *who,
                |_, p| p == who,
            );
            Ok(())
        })
    }

    fn revoke_credential_with_notice(
        &self,
        revocation: Recorded<CredentialRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        self.done(|s| {
            let at = s
                .credentials
                .iter()
                .position(|(p, c)| p == change.principal() && c == change.credential_id())
                .ok_or_else(refused)?;
            s.credentials.remove(at);
            let keep = change.keep_session();
            s.revoke(
                self.mode,
                Op::Credential,
                |x| {
                    x.principal == *change.principal()
                        && keep.is_none_or(|k| k.expose() != x.id.expose())
                },
                |_, _| false,
            );
            Ok(())
        })
    }

    fn revoke_agent_registration_with_notice(
        &self,
        revocation: Recorded<AgentRegistrationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        self.done(|s| {
            if s.agents.iter().any(|(id, _, r, _)| id == change.id() && *r) {
                if self.mode == Mode::NotifiesAgain(Op::AgentRegistration) {
                    let owner = Owner::Agent(change.id().clone());
                    s.notify(&owner);
                }
                return Err(refused());
            }
            s.revoke(
                self.mode,
                Op::AgentRegistration,
                |_| false,
                |id, _| id == change.id(),
            );
            Ok(())
        })
    }
}

impl CredentialStore for Fake {
    fn register_credential(
        &self,
        credential: &NewCredential,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.done(|s| {
            s.credentials.push((
                credential.principal().clone(),
                credential.credential_id().clone(),
            ));
            Ok(())
        })
    }

    fn register_additional_credential(
        &self,
        _: &CredentialAddition,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unsupported()
    }

    fn list_credentials(
        &self,
        _: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<StoredCredential>, StoreError>> + Send {
        unsupported()
    }

    fn update_sign_count(
        &self,
        _: &PrincipalId,
        _: &CredentialId,
        _: u32,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unsupported()
    }

    fn find_principal_by_handle(
        &self,
        _: &PrincipalHandle,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        unsupported()
    }

    fn rename_credential(
        &self,
        _: &PrincipalId,
        _: &CredentialId,
        _: &CredentialName,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unsupported()
    }
}

/// 2 表を流し、不合格の (id, 理由) と流した件数を返す。
fn run(mode: Mode) -> (usize, Vec<(&'static str, String)>) {
    let main = block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &revoked_reuse_cases(),
    ));
    let connection = block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &revoked_reuse_connection_cases(),
    ));
    let failures = |t: &TableRun| {
        t.outcomes()
            .iter()
            .filter_map(|o| o.failure().map(|f| (o.id(), f.to_owned())))
            .collect::<Vec<_>>()
    };
    let mut all = failures(&main);
    all.extend(failures(&connection));
    (main.executed() + connection.executed(), all)
}

// AUDB-18・OPRV-44: 正しい実装は、行を残す形も未消費の行だけを消す形も合格する。
#[test]
fn correct_stores_pass_all_cases() {
    for mode in [Mode::Correct, Mode::DeletesUnconsumed] {
        assert_eq!(run(mode), (OPS.len(), Vec::new()), "{mode:?}");
    }
}

// AUDB-18・OPRV-44: 失効で消費済みの行か印を失う実装は、その操作のケースだけが再提示の段階で落ちる。
#[test]
fn each_broken_operation_fails_only_its_case() {
    for (op, id) in OPS {
        for mode in [Mode::DeletesConsumed(op), Mode::LosesConsumedMark(op)] {
            let (executed, failures) = run(mode);
            assert_eq!(executed, OPS.len(), "{mode:?}");
            let ids: Vec<_> = failures.iter().map(|(id, _)| *id).collect();
            assert_eq!(ids, [id], "{mode:?}: {failures:?}");
            assert!(
                failures[0]
                    .1
                    .starts_with("attempt 0: replay of consumed values was not ReuseDetected: "),
                "{mode:?}: {failures:?}"
            );
        }
    }
}

// AUDB-18: 失効済みの系列で発行先を照らさない実装は、2 表の全ケースが他クライアントの再提示の段階で落ちる。
#[test]
fn unbound_replay_after_revocation_fails_every_case() {
    let (executed, failures) = run(Mode::ReuseForAnyClientWhenRevoked);
    assert_eq!(executed, OPS.len());
    let ids: Vec<_> = failures.iter().map(|(id, _)| *id).collect();
    assert_eq!(ids, OPS.map(|(_, id)| id), "{failures:?}");
    for (id, reason) in &failures {
        assert_eq!(
            reason, "attempt 0: replay by another client after revocation was not rejected",
            "{id}"
        );
    }
}

const NOTICE_OPS: [(Op, &str); 3] = [
    (Op::Session, "AUDB-47/session-revocation-lineage-notices"),
    (
        Op::OwnSession,
        "AUDB-47/own-session-revocation-lineage-notices",
    ),
    (
        Op::AgentRegistration,
        "AUDB-47/agent-registration-revocation-lineage-notices",
    ),
];

fn run_notices(mode: Mode) -> (usize, Vec<(&'static str, String)>) {
    let table = block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &revoked_lineage_notice_cases(),
    ));
    let failures = table
        .outcomes()
        .iter()
        .filter_map(|o| o.failure().map(|f| (o.id(), f.to_owned())))
        .collect();
    (table.executed(), failures)
}

// AUDB-18・AUDB-47: 通知の数の表は、正しい実装が合格し、壊した操作のケースだけが落ちる。
#[test]
fn lineage_notice_mutants_fail_only_their_case() {
    for mode in [Mode::Correct, Mode::DeletesUnconsumed] {
        assert_eq!(
            run_notices(mode),
            (NOTICE_OPS.len(), Vec::new()),
            "{mode:?}"
        );
    }
    for (op, id) in NOTICE_OPS {
        for (mode, why) in [
            (
                Mode::SkipsNotice(op),
                "first: lineage notices missing 2, extra 0",
            ),
            (
                Mode::DoublesNotice(op),
                "first: lineage notices missing 0, extra 2",
            ),
            (
                Mode::NotifiesEnded(op),
                "first: lineage notices missing 0, extra 1",
            ),
            (
                Mode::NotifiesUntouched(op),
                "first: lineage notices missing 0, extra 1",
            ),
            (
                Mode::NotifiesAgain(op),
                "second: lineage notices missing 0, extra 3",
            ),
            (
                Mode::NotifiesOncePerOperation(op),
                "first: lineage notices missing 1, extra 0",
            ),
            (
                Mode::NotifiesPerJti(op),
                "first: lineage notices missing 0, extra 4",
            ),
        ] {
            let (executed, failures) = run_notices(mode);
            assert_eq!(executed, NOTICE_OPS.len(), "{mode:?}");
            let ids: Vec<_> = failures.iter().map(|(id, _)| *id).collect();
            assert_eq!(ids, [id], "{mode:?}: {failures:?}");
            assert!(failures[0].1.ends_with(why), "{mode:?}: {failures:?}");
        }
    }
}

const INTERRUPTED_OPS: [(Op, &str); 2] = [
    (
        Op::Session,
        "AUDB-18/interrupted-session-revocation-keeps-lineages",
    ),
    (
        Op::AgentRegistration,
        "AUDB-18/interrupted-agent-registration-revocation-keeps-lineages",
    ),
];

fn run_interrupted(mode: Mode) -> (usize, Vec<(&'static str, String)>) {
    let table = block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &revoked_lineage_interrupted_cases(),
    ));
    let failures = table
        .outcomes()
        .iter()
        .filter_map(|o| o.failure().map(|f| (o.id(), f.to_owned())))
        .collect();
    (table.executed(), failures)
}

// AUDB-18: 途中の失敗の表は、全部戻る実装が合格し、系列だけが別に残る実装が落ちる。通知の数の表はこれらを通す。
#[test]
fn lineage_interruption_mutants_fail_only_their_case() {
    assert_eq!(
        run_interrupted(Mode::Correct),
        (INTERRUPTED_OPS.len(), Vec::new())
    );
    for (op, id) in INTERRUPTED_OPS {
        for (mode, why) in [
            (
                Mode::InterruptionCommitsBeforeLineages(op),
                "retry after interruption was not Ok",
            ),
            (
                Mode::InterruptionRevokesLineages(op),
                "interrupted: lineage notices changed",
            ),
            (
                Mode::InterruptionRevokesSilently(op),
                "interrupted: rotation of a lineage was not Rotated",
            ),
            (
                Mode::InterruptionKeepsNotices(op),
                "interrupted: lineage notices changed",
            ),
            (
                Mode::InterruptionKeepsRecords(op),
                "interrupted: jti revocation records remain",
            ),
            (Mode::InterruptionIneffective(op), "injection not effective"),
            (
                Mode::SkipsRecords(op),
                "retry: jti revocation records missing",
            ),
        ] {
            assert_eq!(
                run_notices(mode),
                (NOTICE_OPS.len(), Vec::new()),
                "{mode:?}"
            );
            let (executed, failures) = run_interrupted(mode);
            assert_eq!(executed, INTERRUPTED_OPS.len(), "{mode:?}");
            let ids: Vec<_> = failures.iter().map(|(id, _)| *id).collect();
            assert_eq!(ids, [id], "{mode:?}: {failures:?}");
            assert!(failures[0].1.ends_with(why), "{mode:?}: {failures:?}");
        }
    }
}
