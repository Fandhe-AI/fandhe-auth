//! 入れ替えの後の refresh と発行済みトークンのケース（`session_renewal_token_cases`。TASK-219 3/8。SESS-12）と、
//! 失効の前後を比べるケース（`session_revoked_token_cases`。TASK-232 1/4・2/4・3/4。SESS-30）の検知力と、
//! 持ち主のスコープと回転のケース（`session_scope_cases`）の検知力を、試験専用の偽の実装で確かめる。
//! 値は摘要だけを持つ。合格は組込み先の合格にも `SESS-12`・`SESS-30` の確定にも数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    AuthCodeBinding, AuthCodeGrant, AuthCodeStore, AuthCodeValue, AuthenticatedSession,
    IssuedTokenSet, NewAuthCode, NewRefresh, PresentedSession, PrincipalId,
    PrincipalSessionSummary, Recorded, RefreshJti, RefreshLineageRevocation, RefreshRotation,
    RefreshRotationOutcome, Rejection, SessionAuthentication, SessionId, SessionOriginRevocation,
    SessionReauthentication, SessionRecord, SessionRenewal, SessionRevocation, SessionScope,
    SessionScopeAssignment, SessionStore, SessionValueHash, StoreError, TokenStore,
};
use fandhe_auth_db_tests::contract::auth_code::{AuthCodeIssuedReadBack, IssuedCounts};
use fandhe_auth_db_tests::contract::session::SessionRecoveryScopeSeed;
use fandhe_auth_db_tests::contract::session::SessionValueHashSource;
use fandhe_auth_db_tests::contract::token::session_renewal::session_renewal_token_cases;
use fandhe_auth_db_tests::contract::token::session_revoked_tokens::session_revoked_token_cases;
use fandhe_auth_db_tests::contract::token::session_scope::session_scope_cases;
use fandhe_auth_db_tests::contract::token::session_validity::SessionOwnedRefreshSeed;
use fandhe_auth_db_tests::contract::token::{RefreshReuseEffects, RefreshReuseReadBack};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::collections::{HashMap, HashSet};
use std::future::{Future, ready};
use std::hash::{DefaultHasher, Hasher};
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

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mode {
    Correct,
    /// 系列の持ち主を値から導いた ID で引く（入れ替えで持ち主が見つからなくなる）。
    OwnerKeyedById,
    /// 旧い行を失効させて新しい行を作る。
    RevokeAndCopy,
    /// 入れ替えで系列を失効させる。
    RevokesLineages,
    /// 入れ替えで系列をセッションから切り離す。
    DetachesLineages,
    /// 入れ替えで絶対期限を延ばす。
    ExtendsExpiry,
    /// 入れ替えで発行済みの jti を失効させる。
    RevokesIssued,
    /// 旧い値も通るままにする。
    OldStillValid,
    /// 成否不明を返す。
    Unknown,
    /// セッションの失効が成功を返すだけで何も変えない。
    RevokeDoesNothing,
    /// 失効が全セッションに及ぶ。
    RevokesAllSessions,
    /// 交換が成功を返すが発行物を保存しない。
    DropsIssued,
    /// セッションの読みだけが失効を見ない。
    ReadIgnoresRevocation,
    /// 回転だけがセッションの失効を見ない。
    RotateIgnoresRevocation,
    /// 失効したセッションの回転を成否不明で返す。
    UnknownOnRevoked,
    /// 失効が発行物の印を変え回転を拒否するが、セッションの読みは有効のまま。
    MarksIssuedOnly,
    /// セッションの読みが、失効後の最初の 1 回だけ無効を返す。
    ReadSeesRevocationOnce,
    /// 失効したセッションの回転を、最初の 1 回だけ拒否する。
    RotateSeesRevocationOnce,
    /// 失効したセッションの回転を拒否するが、旧いものを消費済みにする。
    ConsumesOnRejection,
    /// 失効したセッションの回転を拒否するが、新しいものを保存する。
    IssuesOnRejection,
    /// 失効したセッションの回転を、未知の値と別の拒否で返す。
    RejectsDifferently,
    /// 回転がスコープを見ない。
    RotateIgnoresScope,
    /// 回転がスコープ未保存を通常とみなす。
    RotateTreatsUnsavedAsStandard,
    /// 回転が保存済みならどのスコープも通す。
    RotateAcceptsAnySavedScope,
}

struct Session {
    scope: Option<SessionScope>,
    hash: [u8; 32],
    /// 通るままになっている旧い値。
    stale: Option<[u8; 32]>,
    principal: Vec<u8>,
    expires: i64,
    revoked: bool,
    /// 失効した後に読んだ回数。
    revoked_reads: u32,
    /// 失効した後に回転を受けた回数。
    revoked_rotations: u32,
}

impl Session {
    fn live(&self, now_ms: i64) -> bool {
        !self.revoked && now_ms < self.expires
    }

    fn standard(&self) -> bool {
        self.scope == Some(SessionScope::Standard)
    }
}

enum Owner {
    Row(usize),
    ById(SessionId),
    Detached,
}

struct Lineage {
    owner: Owner,
    revoked: bool,
}

struct RefreshRow {
    jti: Vec<u8>,
    lineage: usize,
    expires: i64,
    consumed: bool,
}

struct Code {
    grant: AuthCodeGrant,
    session: SessionId,
    consumed: bool,
    /// 保存した発行物があれば、失効していないか。
    issued_live: Option<bool>,
}

#[derive(Default)]
struct State {
    sessions: Vec<Session>,
    lineages: Vec<Lineage>,
    tokens: HashMap<[u8; 32], RefreshRow>,
    records: HashSet<Vec<u8>>,
    codes: HashMap<[u8; 32], Code>,
}

impl State {
    /// 系列の持ち主のセッションが `now_ms` に有効か。
    fn owner_live(&self, lineage: usize, now_ms: i64) -> bool {
        match &self.lineages[lineage].owner {
            Owner::Row(i) => self.sessions[*i].live(now_ms),
            Owner::ById(id) => self
                .sessions
                .iter()
                .any(|s| id_of(s.hash) == id.expose() && s.live(now_ms)),
            Owner::Detached => true,
        }
    }

    /// 系列の持ち主のスコープが回転を通すか。
    fn owner_scope_allows(&self, lineage: usize, mode: Mode) -> bool {
        let allows = |s: &Session| match mode {
            Mode::RotateIgnoresScope => true,
            Mode::RotateTreatsUnsavedAsStandard => s.scope.is_none() || s.standard(),
            Mode::RotateAcceptsAnySavedScope => s.scope.is_some(),
            _ => s.standard(),
        };
        match &self.lineages[lineage].owner {
            Owner::Row(i) => allows(&self.sessions[*i]),
            Owner::ById(id) => self
                .sessions
                .iter()
                .any(|s| id_of(s.hash) == id.expose() && allows(s)),
            Owner::Detached => true,
        }
    }

    /// 系列の持ち主の行が失効しているか。期限切れは含めない。
    fn owner_revoked(&self, lineage: usize) -> bool {
        matches!(self.lineages[lineage].owner, Owner::Row(i) if self.sessions[i].revoked)
    }

    /// 持ち主のセッションが失効後の回転を受けた回数を足し、2 回目以降かを返す。
    fn already_rejected(&mut self, lineage: usize) -> bool {
        let Owner::Row(i) = self.lineages[lineage].owner else {
            return false;
        };
        self.sessions[i].revoked_rotations += 1;
        self.sessions[i].revoked_rotations > 1
    }

    fn consume(&mut self, key: &[u8; 32]) {
        if let Some(t) = self.tokens.get_mut(key) {
            t.consumed = true;
        }
    }
}

struct Fake {
    mode: Mode,
    state: Mutex<State>,
}

/// 試験専用の摘要で、暗号用ではない。
fn digest(plain: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (salt, chunk) in (0u8..).zip(out.chunks_mut(8)) {
        let mut h = DefaultHasher::new();
        h.write_u8(salt);
        h.write(plain.as_bytes());
        chunk.copy_from_slice(&h.finish().to_le_bytes());
    }
    out
}

/// 行の `SessionId`。参照実装と同じく値から導く。
fn id_of(hash: [u8; 32]) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

fn expired() -> StoreError {
    StoreError::Rejected(Rejection::Expired)
}

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            state: Mutex::default(),
        }
    }

    fn renew(&self, old: [u8; 32], new: [u8; 32], at: i64) -> Result<(), StoreError> {
        if self.mode == Mode::Unknown {
            return Err(StoreError::Unknown);
        }
        let mut guard = self.state.lock().unwrap();
        let st = &mut *guard;
        let i = st
            .sessions
            .iter()
            .position(|s| s.hash == old && s.live(at) && s.standard())
            .ok_or_else(expired)?;
        if self.mode == Mode::RevokeAndCopy {
            let row = &mut st.sessions[i];
            row.revoked = true;
            let copy = Session {
                scope: Some(SessionScope::Standard),
                hash: new,
                stale: None,
                principal: row.principal.clone(),
                expires: row.expires,
                revoked: false,
                revoked_reads: 0,
                revoked_rotations: 0,
            };
            st.sessions.push(copy);
            return Ok(());
        }
        let row = &mut st.sessions[i];
        row.hash = new;
        match self.mode {
            Mode::OldStillValid => row.stale = Some(old),
            Mode::ExtendsExpiry => row.expires += 1_000_000,
            _ => {}
        }
        let owned = st
            .lineages
            .iter_mut()
            .enumerate()
            .filter(|(_, l)| matches!(l.owner, Owner::Row(o) if o == i));
        for (n, lineage) in owned {
            match self.mode {
                Mode::RevokesLineages => {
                    lineage.revoked = true;
                    for t in st.tokens.values().filter(|t| t.lineage == n) {
                        st.records.insert(t.jti.clone());
                    }
                }
                Mode::DetachesLineages => lineage.owner = Owner::Detached,
                _ => {}
            }
        }
        if self.mode == Mode::RevokesIssued {
            let old_id = id_of(old);
            for code in st
                .codes
                .values_mut()
                .filter(|c| c.session.expose() == old_id)
            {
                code.issued_live = code.issued_live.map(|_| false);
            }
        }
        Ok(())
    }

    fn rotate(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> Result<RefreshRotationOutcome, StoreError> {
        let (change, _) = rotation.into_parts();
        let key = digest(change.presented().secret().expose());
        let now = change.now_ms();
        let mut st = self.state.lock().unwrap();
        let (lineage, consumed, expires) = st
            .tokens
            .get(&key)
            .map(|t| (t.lineage, t.consumed, t.expires))
            .ok_or_else(expired)?;
        if consumed {
            return Ok(RefreshRotationOutcome::ReuseDetected);
        }
        let owner_live = self.mode == Mode::RotateIgnoresRevocation || st.owner_live(lineage, now);
        let scope_allows = st.owner_scope_allows(lineage, self.mode);
        if !(owner_live && scope_allows) && self.mode == Mode::UnknownOnRevoked {
            return Err(StoreError::Unknown);
        }
        let next = || {
            let row = RefreshRow {
                jti: change.next().jti().as_bytes().to_vec(),
                lineage,
                expires: change.next().expires_at_ms(),
                consumed: false,
            };
            (digest(change.next().secret().expose()), row)
        };
        let mut seen_once = false;
        if (!owner_live && st.owner_revoked(lineage)) || !scope_allows {
            match self.mode {
                Mode::RotateSeesRevocationOnce => seen_once = st.already_rejected(lineage),
                Mode::ConsumesOnRejection => st.consume(&key),
                Mode::IssuesOnRejection => st.tokens.extend([next()]),
                Mode::RejectsDifferently => {
                    return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
                }
                _ => {}
            }
        }
        let owner_ok = (owner_live || seen_once) && scope_allows;
        if st.lineages[lineage].revoked || !owner_ok || now >= expires {
            return Err(expired());
        }
        st.consume(&key);
        st.tokens.extend([next()]);
        Ok(RefreshRotationOutcome::Rotated)
    }

    fn exchange(&self, code: &AuthCodeValue, now_ms: i64) -> Result<AuthCodeGrant, StoreError> {
        let mut guard = self.state.lock().unwrap();
        let st = &mut *guard;
        let stored = st
            .codes
            .get_mut(&digest(code.secret().expose()))
            .ok_or_else(expired)?;
        if stored.consumed {
            stored.issued_live = stored.issued_live.map(|_| false);
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        }
        if !st
            .sessions
            .iter()
            .any(|s| id_of(s.hash) == stored.session.expose() && s.live(now_ms))
        {
            return Err(expired());
        }
        stored.consumed = true;
        stored.issued_live = (self.mode != Mode::DropsIssued).then_some(true);
        Ok(stored.grant.clone())
    }
}

impl SessionRecoveryScopeSeed for Fake {
    async fn seed_recovery_scope(&self, session: &SessionId) -> Result<(), StoreError> {
        let mut state = self.state.lock().unwrap();
        let row = state
            .sessions
            .iter_mut()
            .find(|s| id_of(s.hash) == session.expose() && !s.revoked && s.scope.is_none())
            .ok_or(StoreError::Unknown)?;
        row.scope = Some(SessionScope::RecoveryPasskeyRegistration);
        Ok(())
    }
}

impl SessionValueHashSource for Fake {
    fn session_value_hash(&self, presented: &PresentedSession) -> SessionValueHash {
        SessionValueHash::new(digest(presented.secret().expose()))
    }
}

impl SessionStore for Fake {
    fn insert_session(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, _) = record.into_parts();
        self.state.lock().unwrap().sessions.push(Session {
            scope: None,
            hash: r.value_hash().expose(),
            stale: None,
            principal: r.principal().as_bytes().to_vec(),
            expires: r.expires_at_ms(),
            revoked: false,
            revoked_reads: 0,
            revoked_rotations: 0,
        });
        ready(Ok(()))
    }

    fn renew_session_value(
        &self,
        presented: &PresentedSession,
        renewal: Recorded<SessionRenewal>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = renewal.into_parts();
        let old = digest(presented.secret().expose());
        ready(self.renew(old, change.value_hash().expose(), change.at_ms()))
    }

    fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        let want = digest(presented.secret().expose());
        let found = self
            .state
            .lock()
            .unwrap()
            .sessions
            .iter()
            .find(|s| (s.hash == want || s.stale == Some(want)) && s.live(now_ms))
            .and_then(|s| {
                Some(AuthenticatedSession::new(
                    SessionId::new(id_of(s.hash))?,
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
        let mut st = self.state.lock().unwrap();
        let found = st
            .sessions
            .iter()
            .position(|s| id_of(s.hash) == change.id().expose() && s.live(change.at_ms()));
        let out = found.ok_or_else(expired).map(|i| match self.mode {
            Mode::RevokeDoesNothing => {}
            Mode::RevokesAllSessions => st.sessions.iter_mut().for_each(|s| s.revoked = true),
            Mode::MarksIssuedOnly => {
                st.sessions[i].revoked = true;
                for code in st
                    .codes
                    .values_mut()
                    .filter(|c| c.session.expose() == change.id().expose())
                {
                    code.issued_live = code.issued_live.map(|_| false);
                }
            }
            _ => st.sessions[i].revoked = true,
        });
        ready(out)
    }

    fn touch_session(
        &self,
        _: &SessionId,
        _: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn record_session_reauthentication(
        &self,
        _: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = assignment.into_parts();
        let out = self
            .state
            .lock()
            .unwrap()
            .sessions
            .iter_mut()
            .find(|r| id_of(r.hash) == change.id().expose())
            .map(|r| r.scope = Some(change.scope()))
            .ok_or_else(expired);
        ready(out)
    }

    fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        let ignores = matches!(
            self.mode,
            Mode::ReadIgnoresRevocation | Mode::MarksIssuedOnly
        );
        let once = self.mode == Mode::ReadSeesRevocationOnce;
        let found = self
            .state
            .lock()
            .unwrap()
            .sessions
            .iter_mut()
            .find(|s| id_of(s.hash) == id.expose())
            .and_then(|s| {
                let seen = if once && s.revoked {
                    s.revoked_reads += 1;
                    s.revoked_reads > 1
                } else {
                    ignores
                };
                (seen || s.live(now_ms)).then(|| SessionAuthentication::new(Some(0), s.scope))
            });
        ready(Ok(found))
    }

    fn revoke_sessions_by_connection(
        &self,
        _: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn list_principal_sessions(
        &self,
        _: &PrincipalId,
        _: Option<&SessionId>,
        _: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}

impl TokenStore for Fake {
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        ready(self.rotate(rotation))
    }

    fn revoke_refresh_lineage(
        &self,
        _: Recorded<RefreshLineageRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}

impl SessionOwnedRefreshSeed for Fake {
    fn seed_session_refresh(
        &self,
        session: &SessionId,
        first: &NewRefresh,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut st = self.state.lock().unwrap();
        let row = st
            .sessions
            .iter()
            .position(|s| id_of(s.hash) == session.expose());
        let out = match row {
            Some(row) => {
                let owner = if self.mode == Mode::OwnerKeyedById {
                    Owner::ById(session.clone())
                } else {
                    Owner::Row(row)
                };
                let lineage = st.lineages.len();
                st.lineages.push(Lineage {
                    owner,
                    revoked: false,
                });
                st.tokens.insert(
                    digest(first.secret().expose()),
                    RefreshRow {
                        jti: first.jti().as_bytes().to_vec(),
                        lineage,
                        expires: first.expires_at_ms(),
                        consumed: false,
                    },
                );
                Ok(())
            }
            None => Err(StoreError::Unknown),
        };
        ready(out)
    }
}

impl RefreshReuseReadBack for Fake {
    fn count_refresh_effects(
        &self,
        jtis: &[RefreshJti],
        now_ms: i64,
    ) -> impl Future<Output = Result<RefreshReuseEffects, StoreError>> + Send {
        let st = self.state.lock().unwrap();
        let mut out = RefreshReuseEffects {
            stored: 0,
            active: 0,
            revoked_records: 0,
        };
        for jti in jtis {
            for t in st.tokens.values().filter(|t| t.jti == jti.as_bytes()) {
                out.stored += 1;
                if !t.consumed && !st.lineages[t.lineage].revoked && now_ms < t.expires {
                    out.active += 1;
                }
            }
            out.revoked_records += usize::from(st.records.contains(jti.as_bytes()));
        }
        ready(Ok(out))
    }
}

impl AuthCodeStore for Fake {
    fn issue_auth_code(
        &self,
        code: &NewAuthCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.state.lock().unwrap().codes.insert(
            digest(code.value().secret().expose()),
            Code {
                grant: code.grant().clone(),
                session: code.session().clone(),
                consumed: false,
                issued_live: None,
            },
        );
        ready(Ok(()))
    }

    fn exchange_auth_code(
        &self,
        code: &AuthCodeValue,
        _: &AuthCodeBinding,
        now_ms: i64,
        _: Recorded<&IssuedTokenSet>,
    ) -> impl Future<Output = Result<AuthCodeGrant, StoreError>> + Send {
        ready(self.exchange(code, now_ms))
    }
}

impl AuthCodeIssuedReadBack for Fake {
    fn count_issued(
        &self,
        code: &AuthCodeValue,
    ) -> impl Future<Output = Result<IssuedCounts, StoreError>> + Send {
        let st = self.state.lock().unwrap();
        let issued = st
            .codes
            .get(&digest(code.secret().expose()))
            .and_then(|c| c.issued_live);
        let live = usize::from(issued == Some(true));
        ready(Ok(IssuedCounts {
            stored: usize::from(issued.is_some()),
            live_refresh: live,
            live_access_jti: live,
        }))
    }
}

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &session_renewal_token_cases(),
    ))
}

fn run_revoked(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &session_revoked_token_cases(),
    ))
}

fn run_scope(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &session_scope_cases(),
    ))
}

/// 不合格になったケースの位置（表の順）。
fn failed_at(r: &TableRun) -> Vec<usize> {
    assert_eq!(r.executed(), 3, "0 件や欠けを合格と読まない（AUDB-6）");
    r.outcomes()
        .iter()
        .enumerate()
        .filter(|(_, o)| o.failure().is_some())
        .map(|(i, _)| i)
        .collect()
}

const EXPECTED: &[(Mode, &[usize])] = &[
    (Mode::Correct, &[]),
    (Mode::OwnerKeyedById, &[0, 1]),
    (Mode::RevokeAndCopy, &[0, 1]),
    (Mode::RevokesLineages, &[0, 1]),
    (Mode::DetachesLineages, &[1]),
    (Mode::ExtendsExpiry, &[1]),
    (Mode::RevokesIssued, &[2]),
    (Mode::OldStillValid, &[0]),
    (Mode::Unknown, &[0, 1, 2]),
    (Mode::RevokeDoesNothing, &[1]),
    (Mode::RevokesAllSessions, &[1]),
    (Mode::DropsIssued, &[2]),
    (Mode::ReadIgnoresRevocation, &[]),
    (Mode::RotateIgnoresRevocation, &[1]),
    (Mode::UnknownOnRevoked, &[1]),
    (Mode::MarksIssuedOnly, &[]),
    (Mode::ReadSeesRevocationOnce, &[]),
    (Mode::RotateSeesRevocationOnce, &[]),
    (Mode::ConsumesOnRejection, &[1]),
    (Mode::IssuesOnRejection, &[1]),
    (Mode::RejectsDifferently, &[1]),
    (Mode::RotateIgnoresScope, &[]),
    (Mode::RotateTreatsUnsavedAsStandard, &[]),
    (Mode::RotateAcceptsAnySavedScope, &[]),
];

/// 失効の前後を比べる表（3 件。表の順）の期待。`None` は合格、`Some` は不合格の理由の段。
const REVOKED_EXPECTED: &[(Mode, [Option<&str>; 3])] = &[
    (Mode::Correct, [None, None, None]),
    (
        Mode::RevokeDoesNothing,
        [Some(AFTER_PAIR), Some(AFTER_EACH), Some(AFTER_ROTATE)],
    ),
    (
        Mode::RevokesAllSessions,
        [
            Some("control session B changed"),
            Some("each read of control session B changed"),
            Some("refresh each of control session B changed"),
        ],
    ),
    (
        Mode::DropsIssued,
        [
            Some("session A before revocation"),
            Some("each read before revocation"),
            None,
        ],
    ),
    (
        Mode::ReadIgnoresRevocation,
        [Some(AFTER_PAIR), Some(AFTER_EACH), None],
    ),
    (
        Mode::RotateIgnoresRevocation,
        [Some(AFTER_PAIR), None, Some(AFTER_ROTATE)],
    ),
    (
        Mode::UnknownOnRevoked,
        [Some("session A lineage 0"), None, Some(FIRST_REFRESH)],
    ),
    (Mode::MarksIssuedOnly, [None, Some(AFTER_EACH), None]),
    (Mode::ReadSeesRevocationOnce, [None, Some(AFTER_EACH), None]),
    (
        Mode::RotateSeesRevocationOnce,
        [None, None, Some(AFTER_ROTATE)],
    ),
    (Mode::ConsumesOnRejection, [None, None, Some(ROWS_CHANGED)]),
    (Mode::IssuesOnRejection, [None, None, Some(ROWS_CHANGED)]),
    (Mode::RejectsDifferently, [None, None, Some(FIRST_REFRESH)]),
];

/// 持ち主のスコープと回転の表（2 件。表の順）の期待。`None` は合格、`Some` は不合格の理由の段。
const SCOPE_EXPECTED: &[(Mode, [Option<&str>; 2])] = &[
    (Mode::Correct, [None, None]),
    (
        Mode::RotateIgnoresScope,
        [Some(NOT_REJECTED), Some(NOT_REJECTED)],
    ),
    (
        Mode::RotateTreatsUnsavedAsStandard,
        [None, Some(NOT_REJECTED)],
    ),
    (Mode::RotateAcceptsAnySavedScope, [Some(NOT_REJECTED), None]),
    (Mode::ConsumesOnRejection, [Some(ROWS_CHANGED_SCOPE); 2]),
    (Mode::IssuesOnRejection, [Some(ROWS_CHANGED_SCOPE); 2]),
    (Mode::RejectsDifferently, [Some(NOT_REJECTED); 2]),
    (Mode::UnknownOnRevoked, [Some(NOT_REJECTED); 2]),
];

const NOT_REJECTED: &str = "rotation without the standard scope was not rejected";
const ROWS_CHANGED_SCOPE: &str = "rejected rotation changed stored rows";
const AFTER_PAIR: &str = "session A after revocation";
const AFTER_EACH: &str = "each read after revocation";
const AFTER_ROTATE: &str = "refresh each after revocation";
const FIRST_REFRESH: &str = "session A refresh 0";
const ROWS_CHANGED: &str = "rejected refresh rotation changed stored rows";

#[test]
fn each_broken_store_is_detected_by_the_revoked_session_cases() {
    for (mode, want) in REVOKED_EXPECTED {
        let r = run_revoked(*mode);
        assert_eq!(r.executed(), 3, "0 件や欠けを合格と読まない（AUDB-6）");
        let stages: Vec<_> = r
            .outcomes()
            .iter()
            .map(|o| o.failure())
            .map(|f| f.map(|f| f.split(':').next().unwrap_or(f)))
            .collect();
        assert_eq!(stages, want, "{mode:?}");
    }
}

/// 1 回の読みを 20 件に数えないので、最初の 1 回だけの無効は 1 件にしかならない。
#[test]
fn a_single_invalid_read_is_counted_once() {
    let r = run_revoked(Mode::ReadSeesRevocationOnce);
    assert_eq!(
        r.outcomes()[1].failure(),
        Some("each read after revocation: session A stored=20 valid=19 invalid=1")
    );
}

/// 20 件中 1 件だけの拒否は合格にならない。
#[test]
fn a_single_rejected_rotation_is_counted_once() {
    let r = run_revoked(Mode::RotateSeesRevocationOnce);
    assert_eq!(
        r.outcomes()[2].failure(),
        Some("refresh each after revocation: session A rotated=19 rejected=1")
    );
}

#[test]
fn each_broken_store_is_detected_by_the_scope_cases() {
    for (mode, want) in SCOPE_EXPECTED {
        let r = run_scope(*mode);
        assert_eq!(r.executed(), 2, "0 件や欠けを合格と読まない（AUDB-6）");
        let stages: Vec<_> = r
            .outcomes()
            .iter()
            .map(|o| o.failure())
            .map(|f| f.map(|f| f.split_once(": ").map_or(f, |(_, stage)| stage)))
            .collect();
        assert_eq!(stages, want, "{mode:?}");
    }
}

#[test]
fn each_broken_store_fails_the_expected_cases() {
    for (mode, want) in EXPECTED {
        assert_eq!(failed_at(&run(*mode)), *want, "{mode:?}");
    }
}

/// 値・ハッシュ・セッション ID はどれも長い 16 進なので、理由に 16 桁以上の 16 進が無いことで確かめる。
#[test]
fn failure_reasons_carry_no_values() {
    let mut seen = 0;
    let revoked = REVOKED_EXPECTED.iter().map(|(mode, _)| run_revoked(*mode));
    let scope = SCOPE_EXPECTED.iter().map(|(mode, _)| run_scope(*mode));
    let renewal = EXPECTED.iter().map(|(mode, _)| run(*mode));
    for r in renewal.chain(revoked).chain(scope) {
        for o in r.outcomes() {
            let Some(reason) = o.failure() else { continue };
            seen += 1;
            let longest = reason
                .split(|c: char| !c.is_ascii_hexdigit())
                .map(str::len)
                .max()
                .unwrap_or(0);
            assert!(longest < 16, "a failure reason carries a long hex run");
        }
    }
    assert!(seen > 0, "no failure reason was checked");
}
