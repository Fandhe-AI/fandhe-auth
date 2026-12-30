//! 回転と無操作の期限のケース（`session_idle_rotation_cases`・`session_idle_exchange_cases`）の検知力を、試験専用の偽の実装で確かめる（TASK-224 4/8）。
//! 壊した形が、流している回転の 5 つの表には全て合格し、足した 2 つの表では固定したケースだけで落ちることを見る。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。合格は組込み先の合格にも行の確定にも数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    AgentRegistrationId, AuthCodeBinding, AuthCodeClientId, AuthCodeGrant, AuthCodeStore,
    AuthCodeValue, AuthenticatedSession, ChangeKind, IssuedTokenSet, NewAuthCode, NewRefresh,
    PresentedSession, PrincipalId, PrincipalSessionSummary, Recorded, RefreshJti,
    RefreshLineageRevocation, RefreshRotation, RefreshRotationOutcome, Rejection,
    SessionAuthentication, SessionHandle, SessionId, SessionOriginRevocation,
    SessionReauthentication, SessionRecord, SessionRevocation, SessionScope,
    SessionScopeAssignment, SessionStore, SessionTouchInterval, SessionTouchOutcome,
    SessionValueHash, StoreError, TokenStore,
};
use fandhe_auth_db_tests::contract::session::{
    SessionExpirySeed, SessionRecoveryScopeSeed, SessionValueHashSource,
};
use fandhe_auth_db_tests::contract::token::agent_reuse::AgentLineageSeed;
use fandhe_auth_db_tests::contract::token::session_validity::SessionOwnedRefreshSeed;
use fandhe_auth_db_tests::contract::token::{
    self, RefreshInterruptedRotate, RefreshReuseEffects, RefreshReuseReadBack, RefreshSeed,
    RotateInjection,
};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::collections::{HashMap, HashSet};
use std::future::{Future, ready};
use std::hash::{DefaultHasher, Hasher};
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..100_000 {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
    panic!("future did not finish");
}

/// 壊し方。`Correct` が対照。
#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    Correct,
    NoIdleCondition,
    AcceptsDeadline,
    TouchesOnReject,
    NeverTouches,
    /// 回転の成否を決める前に、別の書き込みで時刻を進める。
    TouchesSeparately,
    Rewinds,
    TouchesEverySession,
    /// 期限切れを再利用の判定より先に見る。
    IdleBeforeReuse,
    /// 回転にも延長の間引きを当てる。
    Thins,
    TouchesOnReuse,
    /// 登録が持ち主の系列にも期限を当てる。
    IdleOnAgent,
    ExtendsAbsolute,
    /// 同じ本人の全セッションの時刻を進める。
    TouchesPrincipalSessions,
    /// 登録の系列の回転で、その本人のセッションの時刻を進める。
    AgentTouchesPrincipalSessions,
    RenewsAuthTime,
    ChangesPrincipal,
    ShortensIdle,
    LengthensIdle,
    ShortensAbsolute,
    DropsScope,
    MovesCreation,
    DropsHandle,
    RevokesSiblingSessions,
    RevokesSiblingLineages,
    ExtendsSiblingRefresh,
    ShortensSiblingRefresh,
    ConsumesSibling,
    ExtendsIssuedRefresh,
    /// 行の長さでなく固定の 30 分で判定する。
    FixedThirtyMinutes,
    TouchesOnOtherClient,
    TouchesOnExpiredRefresh,
    TouchesOnRevokedLineage,
    TouchesOnUnsavedScope,
    TouchesOnAbsoluteExpiry,
    TouchesEveryOnUnknown,
    TouchesOnCollision,
    /// 交換で始めた系列だけ、期限を見ない。
    ExchangedNoIdle,
    /// 交換で始めた系列だけ、時刻を進めない。
    ExchangedNeverTouches,
    /// 延長を無視し、作成か最後の回転の時刻だけで期限を判定する。
    JudgesByLastRotation,
    /// 期限の和を飽和加算で取る。
    SaturatingDeadline,
    /// 延長の間引きの間隔との和だけを飽和加算で取り、表せない行を間引きとして成功にする。
    SaturatingTouchInterval,
    /// 回転がセッションの失効を見ない。
    RotateIgnoresRevocation,
    ReuseTouchesPrincipalSessions,
    /// 交換で始めた系列だけ、期限の長さを 30 分に固定する。
    ExchangedFixedThirtyMinutes,
    /// 交換で始めた系列だけ、期限切れを再利用の判定より先に見る。
    ExchangedIdleBeforeReuse,
    /// 正しい実装で、より厳しい: 再利用で、持ち主のセッションの系列を全部失効させる。
    ReuseRevokesSiblingLineages,
    InterruptedTouchesPrincipalSessions,
    AgentRejectTouchesPrincipalSessions,
    AgentReuseTouchesPrincipalSessions,
    /// 拒否で期限の長さを縮める。
    RejectShortensIdle,
    /// 交換が持ち主の無操作の期限を見ない。
    ExchangeNoIdle,
    /// 交換が期限ちょうどを通す。
    ExchangeAcceptsDeadline,
    /// 交換が期限の長さを 30 分に固定する。
    ExchangeFixedThirtyMinutes,
    /// 交換が期限の和を飽和加算で取る。
    ExchangeSaturatingDeadline,
    /// 期限切れの拒否で、持ち主の時刻を進める。
    ExchangeAdvancesOnReject,
    /// 交換が作成時刻を起点にする。
    ExchangeFromCreation,
    /// 交換が認証時刻を起点にする。
    ExchangeFromAuthentication,
    /// 期限切れでも提示の不一致はコードを消費する（拒否の値は同じ）。
    ExchangeMismatchBeforeIdle,
    /// 期限より先にスコープを見て、消費済みと返す。
    ExchangeScopeBeforeIdle,
    /// 期限の後の再提示を拒むが、系列を失効させない。
    ExchangeLateReplayKeepsLineage,
    /// 消費済みの再提示より先に期限を見て、再利用の失効を落とす。
    ExchangeIdleBeforeConsumed,
    TouchesOnRecoveryScope,
    RevokedRejectTouchesPrincipalSessions,
    /// 正しい実装だが、同時の試行の行では 2 回まで `Retryable` を返す。
    Contended,
}

/// 同時の試行の行の印（本人の先頭のバイト）。
const CONCURRENT_TAG: u8 = 0xFC;

const IDLE_LIMIT_MS: i64 = 60 * 60 * 1_000;

struct Session {
    /// セッション値は持たず照合用の摘要だけを持つ（SECR-30・SECR-33）。
    key: u64,
    /// 認証が返す識別子（値の摘要の 16 進）。契約の操作で置いた行だけが持つ。
    id: Option<SessionId>,
    principal: Vec<u8>,
    created: i64,
    auth_time: Option<i64>,
    expires: i64,
    active: i64,
    /// 作成か最後の回転の時刻。
    rotated: i64,
    idle: i64,
    scope: Option<SessionScope>,
    handle: Option<SessionHandle>,
    revoked: bool,
    /// 契約の操作で置いた行。追加の壊し方はこの行だけに当て、以前の表の準備は変えない。
    inserted: bool,
}

#[derive(Clone, PartialEq)]
enum Owner {
    Session(u64),
    Agent(Vec<u8>),
}

struct Row {
    jti: Vec<u8>,
    lineage: u64,
    owner: Owner,
    client: Vec<u8>,
    exp: i64,
    consumed: bool,
    exchanged: bool,
}

struct Code {
    session: u64,
    grant: AuthCodeGrant,
    consumed: bool,
    /// 交換で始めた系列。
    lineage: u64,
}

#[derive(Default)]
struct State {
    sessions: Vec<Session>,
    rows: HashMap<u64, Row>,
    revoked: HashSet<u64>,
    records: HashSet<Vec<u8>>,
    lineages: u64,
    agents: HashMap<Vec<u8>, Vec<u8>>,
    contention: HashMap<(u8, u64), u32>,
    codes: HashMap<u64, Code>,
}

impl State {
    fn add(&mut self, owner: Owner, first: &NewRefresh, client: &AuthCodeClientId) {
        self.lineages += 1;
        let row = Row {
            jti: first.jti().as_bytes().to_vec(),
            lineage: self.lineages,
            owner,
            client: client.as_bytes().to_vec(),
            exp: first.expires_at_ms(),
            consumed: false,
            exchanged: false,
        };
        self.rows.insert(digest(first.secret().expose()), row);
    }

    fn add_session(&mut self, key: u64, created: i64, expires: i64) {
        self.sessions.push(Session {
            key,
            id: None,
            principal: Vec::new(),
            created,
            auth_time: Some(created),
            expires,
            active: created,
            rotated: created,
            idle: IDLE_LIMIT_MS,
            scope: Some(SessionScope::Standard),
            handle: None,
            revoked: false,
            inserted: false,
        });
    }

    fn touch(&mut self, index: Option<usize>, now: i64) {
        if let Some(i) = index {
            self.sessions[i].active = self.sessions[i].active.max(now);
        }
    }

    fn touch_principal(&mut self, principal: &[u8], now: i64) {
        for s in &mut self.sessions {
            if s.inserted && s.principal == principal {
                s.active = s.active.max(now);
            }
        }
    }

    /// 同時の試行の行なら、操作ごとに 2 回まで競合を返す。
    fn contended(&mut self, op: u8, key: u64, session: Option<usize>) -> bool {
        let mine =
            session.is_some_and(|i| self.sessions[i].principal.first() == Some(&CONCURRENT_TAG));
        if !mine {
            return false;
        }
        let n = self.contention.entry((op, key)).or_default();
        *n += 1;
        *n <= 2
    }

    fn session_index(&self, key: u64) -> Option<usize> {
        self.sessions.iter().position(|s| s.key == key)
    }

    /// 成功した回転の後の、持ち主の行と兄弟への壊し方。
    fn break_after_success(&mut self, mode: Mode, i: usize, lineage: u64, next_key: u64, now: i64) {
        if !self.sessions[i].inserted {
            return;
        }
        let principal = self.sessions[i].principal.clone();
        let key = self.sessions[i].key;
        let siblings = |r: &Row| r.lineage != lineage && r.owner == Owner::Session(key);
        match mode {
            Mode::TouchesPrincipalSessions => self.touch_principal(&principal, now),
            Mode::RenewsAuthTime => self.sessions[i].auth_time = Some(now),
            Mode::ChangesPrincipal => self.sessions[i].principal.push(0),
            Mode::ShortensIdle => self.sessions[i].idle -= 60_000,
            Mode::LengthensIdle => self.sessions[i].idle += 60_000,
            Mode::ShortensAbsolute => self.sessions[i].expires -= 60_000,
            Mode::DropsScope => self.sessions[i].scope = None,
            Mode::MovesCreation => self.sessions[i].created -= 1,
            Mode::DropsHandle => self.sessions[i].handle = None,
            Mode::RevokesSiblingSessions => {
                for s in &mut self.sessions {
                    s.revoked |= s.key != key && s.principal == principal;
                }
            }
            Mode::RevokesSiblingLineages => {
                let found = self
                    .rows
                    .values()
                    .filter(|r| siblings(r))
                    .map(|r| r.lineage);
                let found: Vec<u64> = found.collect();
                self.revoked.extend(found);
            }
            Mode::ExtendsSiblingRefresh => {
                for r in self.rows.values_mut().filter(|r| siblings(r)) {
                    r.exp += 1;
                }
            }
            Mode::ShortensSiblingRefresh => {
                for r in self.rows.values_mut().filter(|r| siblings(r)) {
                    r.exp -= 1;
                }
            }
            Mode::ConsumesSibling => {
                for r in self.rows.values_mut().filter(|r| siblings(r)) {
                    r.consumed = true;
                }
            }
            Mode::ExtendsIssuedRefresh => {
                if let Some(r) = self.rows.get_mut(&next_key) {
                    r.exp = r.exp.saturating_add(1);
                }
            }
            _ => {}
        }
    }
}

struct Fake {
    mode: Mode,
    state: Mutex<State>,
}

fn digest(plain: &str) -> u64 {
    let mut h = DefaultHasher::new();
    h.write(plain.as_bytes());
    h.finish()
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

fn id_of(hash: &[u8]) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

fn uniform() -> StoreError {
    StoreError::Rejected(Rejection::Expired)
}

/// `now` が `from` から行の長さの内か。和を表せなければ内にしない。
fn within(from: i64, s: &Session, now: i64) -> bool {
    from.checked_add(s.idle).is_some_and(|end| now < end)
}

fn idle_ok(mode: Mode, s: &Session, now: i64) -> bool {
    match mode {
        Mode::AcceptsDeadline => s.active.checked_add(s.idle).is_some_and(|end| now <= end),
        Mode::SaturatingDeadline => now < s.active.saturating_add(s.idle),
        Mode::FixedThirtyMinutes if s.inserted => s
            .active
            .checked_add(30 * 60_000)
            .is_some_and(|end| now < end),
        Mode::JudgesByLastRotation if s.inserted => within(s.rotated, s, now),
        _ => within(s.active, s, now),
    }
}

/// 交換が見る、持ち主のセッションの無操作の期限。
fn exchange_idle_ok(mode: Mode, s: &Session, now: i64) -> bool {
    match mode {
        Mode::ExchangeNoIdle => true,
        Mode::ExchangeAcceptsDeadline => s.active.checked_add(s.idle).is_some_and(|end| now <= end),
        Mode::ExchangeFixedThirtyMinutes => s
            .active
            .checked_add(30 * 60_000)
            .is_some_and(|end| now < end),
        Mode::ExchangeSaturatingDeadline => now < s.active.saturating_add(s.idle),
        Mode::ExchangeFromCreation => within(s.created, s, now),
        Mode::ExchangeFromAuthentication => s.auth_time.is_some_and(|t| within(t, s, now)),
        _ => within(s.active, s, now),
    }
}

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            state: Mutex::default(),
        }
    }

    fn rotate(
        &self,
        rotation: Recorded<RefreshRotation>,
        stop: bool,
    ) -> Result<RefreshRotationOutcome, StoreError> {
        let mode = self.mode;
        let (change, _) = rotation.into_parts();
        let key = digest(change.presented().secret().expose());
        let next = change.next();
        let next_key = digest(next.secret().expose());
        let now = change.now_ms();
        let mut guard = self.state.lock().expect("lock");
        let st = &mut *guard;
        let Some(row) = st.rows.get(&key) else {
            if mode == Mode::TouchesEveryOnUnknown {
                for i in 0..st.sessions.len() {
                    if st.sessions[i].inserted {
                        st.touch(Some(i), now);
                    }
                }
            }
            return Err(uniform());
        };
        let (lineage, owner, consumed, exp) =
            (row.lineage, row.owner.clone(), row.consumed, row.exp);
        let exchanged = row.exchanged;
        let agent = match &owner {
            Owner::Agent(p) => Some(p.clone()),
            Owner::Session(_) => None,
        };
        let other_client = row.client != change.client().as_bytes();
        let session = match owner {
            Owner::Session(k) => st.session_index(k),
            Owner::Agent(_) => None,
        };
        let inserted = session.filter(|i| st.sessions[*i].inserted);
        if other_client {
            if mode == Mode::TouchesOnOtherClient {
                st.touch(inserted, now);
            }
            if let (Mode::AgentRejectTouchesPrincipalSessions, Some(p)) = (mode, &agent) {
                st.touch_principal(p, now);
            }
            return Err(uniform());
        }
        if mode == Mode::Contended && st.contended(0, key, session) {
            return Err(StoreError::Retryable);
        }
        let idle_fresh = session.is_some_and(|i| {
            let s = &st.sessions[i];
            if mode == Mode::ExchangedFixedThirtyMinutes && exchanged {
                s.active
                    .checked_add(30 * 60_000)
                    .is_some_and(|end| now < end)
            } else {
                idle_ok(mode, s, now)
            }
        });
        let idle_first = mode == Mode::IdleBeforeReuse
            || (mode == Mode::ExchangedIdleBeforeReuse && exchanged && consumed);
        if idle_first && session.is_some() && !idle_fresh {
            return Err(uniform());
        }
        if consumed {
            st.revoked.insert(lineage);
            for row in st.rows.values().filter(|r| r.lineage == lineage) {
                st.records.insert(row.jti.clone());
            }
            if mode == Mode::TouchesOnReuse {
                st.touch(session, now);
            }
            if let (Mode::AgentReuseTouchesPrincipalSessions, Some(p)) = (mode, &agent) {
                st.touch_principal(p, now);
            }
            if let Some(i) = inserted {
                let (key, principal) = (st.sessions[i].key, st.sessions[i].principal.clone());
                if mode == Mode::ReuseTouchesPrincipalSessions {
                    for s in &mut st.sessions {
                        if s.key != key && s.principal == principal {
                            s.active = s.active.max(now);
                        }
                    }
                }
                if mode == Mode::ReuseRevokesSiblingLineages {
                    let owned = st.rows.values().filter(|r| r.owner == Owner::Session(key));
                    let found: Vec<u64> = owned.map(|r| r.lineage).collect();
                    st.revoked.extend(found);
                }
            }
            return Ok(RefreshRotationOutcome::ReuseDetected);
        }
        let owner_ok = match (&owner, session) {
            (Owner::Session(_), Some(i)) => {
                let s = &st.sessions[i];
                (!s.revoked || (mode == Mode::RotateIgnoresRevocation && s.inserted))
                    && s.scope == Some(SessionScope::Standard)
                    && now < s.expires
                    && (mode == Mode::NoIdleCondition
                        || (mode == Mode::ExchangedNoIdle && exchanged)
                        || idle_fresh)
            }
            // 登録の系列に、試験の時刻の起点から 30 分の期限を当てる壊し方。
            (Owner::Agent(_), _) => mode != Mode::IdleOnAgent || now < 1_000_000 + 30 * 60_000,
            (Owner::Session(_), None) => false,
        };
        let revoked = st.revoked.contains(&lineage);
        let valid = owner_ok && !revoked && now < exp;
        if mode == Mode::TouchesSeparately && valid {
            st.touch(session, now);
        }
        if !valid {
            let narrow = inserted.is_some_and(|i| {
                let s = &st.sessions[i];
                match mode {
                    Mode::TouchesOnExpiredRefresh => now >= exp,
                    Mode::TouchesOnRevokedLineage => revoked,
                    Mode::TouchesOnUnsavedScope => s.scope.is_none(),
                    Mode::TouchesOnAbsoluteExpiry => now >= s.expires,
                    _ => false,
                }
            });
            if narrow || mode == Mode::TouchesOnReject {
                st.touch(session, now);
            }
            if let (Mode::AgentRejectTouchesPrincipalSessions, Some(p)) = (mode, &agent) {
                st.touch_principal(p, now);
            }
            if let Some(i) = inserted {
                let s = &st.sessions[i];
                let (revoked_session, principal) = (s.revoked, s.principal.clone());
                let recovery = s.scope == Some(SessionScope::RecoveryPasskeyRegistration);
                if mode == Mode::RejectShortensIdle {
                    st.sessions[i].idle -= 60_000;
                }
                if mode == Mode::TouchesOnRecoveryScope && recovery {
                    st.touch(Some(i), now);
                }
                if mode == Mode::RevokedRejectTouchesPrincipalSessions && revoked_session {
                    st.touch_principal(&principal, now);
                }
            }
            return Err(uniform());
        }
        let next_jti = next.jti().as_bytes();
        if st.rows.contains_key(&next_key) || st.rows.values().any(|r| r.jti == next_jti) {
            if mode == Mode::TouchesOnCollision {
                st.touch(inserted, now);
            }
            return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        }
        if stop {
            if let (Mode::InterruptedTouchesPrincipalSessions, Some(i)) = (mode, inserted) {
                let (key, principal) = (st.sessions[i].key, st.sessions[i].principal.clone());
                for s in &mut st.sessions {
                    if s.key != key && s.principal == principal {
                        s.active = s.active.max(now);
                    }
                }
            }
            return Err(StoreError::Unknown);
        }
        let row = st.rows.get_mut(&key).ok_or(StoreError::Unknown)?;
        row.consumed = true;
        let issued = Row {
            jti: next_jti.to_vec(),
            lineage,
            owner: row.owner.clone(),
            client: row.client.clone(),
            exp: next.expires_at_ms(),
            consumed: false,
            exchanged,
        };
        st.rows.insert(next_key, issued);
        if let (Mode::AgentTouchesPrincipalSessions, Owner::Agent(p)) = (mode, &owner) {
            st.touch_principal(p, now);
        }
        let Some(i) = session else {
            return Ok(RefreshRotationOutcome::Rotated);
        };
        st.sessions[i].rotated = now;
        match mode {
            Mode::NeverTouches => {}
            Mode::ExchangedNeverTouches if exchanged => {}
            Mode::Rewinds => st.sessions[i].active = now,
            Mode::Thins if now < st.sessions[i].active + 60_000 => {}
            Mode::TouchesEverySession => {
                for s in &mut st.sessions {
                    s.active = s.active.max(now);
                }
            }
            _ => st.touch(Some(i), now),
        }
        if mode == Mode::ExtendsAbsolute {
            st.sessions[i].expires = st.sessions[i].expires.saturating_add(60_000);
        }
        st.break_after_success(mode, i, lineage, next_key, now);
        Ok(RefreshRotationOutcome::Rotated)
    }
}

impl TokenStore for Fake {
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        ready(self.rotate(rotation, false))
    }

    fn revoke_refresh_lineage(
        &self,
        revocation: Recorded<RefreshLineageRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, kinds) = revocation.into_parts();
        let key = digest(change.presented().secret().expose());
        let mut guard = self.state.lock().expect("lock");
        let st = &mut *guard;
        let lineage = st
            .rows
            .get(&key)
            .filter(|r| r.client == change.client().as_bytes())
            .map(|r| r.lineage)
            .filter(|l| !st.revoked.contains(l));
        let out = if !kinds.iter().any(|r| r.kind() == ChangeKind::Revocation) {
            Err(StoreError::Unknown)
        } else if let Some(lineage) = lineage {
            st.revoked.insert(lineage);
            for row in st.rows.values().filter(|r| r.lineage == lineage) {
                st.records.insert(row.jti.clone());
            }
            Ok(())
        } else {
            Err(uniform())
        };
        ready(out)
    }
}

impl RefreshInterruptedRotate for Fake {
    fn rotate_refresh_interrupted(
        &self,
        rotation: Recorded<RefreshRotation>,
        _: RotateInjection,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        ready(self.rotate(rotation, true))
    }
}

impl RefreshSeed for Fake {
    fn seed_refresh(
        &self,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut st = self.state.lock().expect("lock");
        let key = digest(first.secret().expose());
        st.add_session(key, 0, i64::MAX);
        if let Some(s) = st.sessions.last_mut() {
            s.active = first.expires_at_ms();
        }
        st.add(Owner::Session(key), first, client);
        ready(Ok(()))
    }
}

impl SessionExpirySeed for Fake {
    fn seed_session_with_expiry(
        &self,
        id: &SessionId,
        created_at_ms: i64,
        _: i64,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut st = self.state.lock().expect("lock");
        st.add_session(digest(id.expose()), created_at_ms, expires_at_ms);
        ready(Ok(()))
    }
}

impl SessionOwnedRefreshSeed for Fake {
    fn seed_session_refresh(
        &self,
        session: &SessionId,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut st = self.state.lock().expect("lock");
        st.add(Owner::Session(digest(session.expose())), first, client);
        ready(Ok(()))
    }
}

impl AgentLineageSeed for Fake {
    fn seed_agent(
        &self,
        registration: &AgentRegistrationId,
        principal: &PrincipalId,
        _: &[u8],
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.state.lock().expect("lock").agents.insert(
            registration.as_bytes().to_vec(),
            principal.as_bytes().to_vec(),
        );
        ready(Ok(()))
    }

    fn seed_agent_lineage(
        &self,
        registration: &AgentRegistrationId,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut st = self.state.lock().expect("lock");
        let principal = st.agents.get(registration.as_bytes()).cloned();
        st.add(Owner::Agent(principal.unwrap_or_default()), first, client);
        ready(Ok(()))
    }

    fn revoke_lineage_only(
        &self,
        _: &RefreshJti,
        _: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}

impl RefreshReuseReadBack for Fake {
    fn count_refresh_effects(
        &self,
        jtis: &[RefreshJti],
        now_ms: i64,
    ) -> impl Future<Output = Result<RefreshReuseEffects, StoreError>> + Send {
        let st = self.state.lock().expect("lock");
        let mut out = RefreshReuseEffects {
            stored: 0,
            active: 0,
            revoked_records: 0,
        };
        for j in jtis {
            if let Some(row) = st.rows.values().find(|r| r.jti == j.as_bytes()) {
                out.stored += 1;
                if !row.consumed && !st.revoked.contains(&row.lineage) && now_ms < row.exp {
                    out.active += 1;
                }
            }
            if st.records.contains(j.as_bytes()) {
                out.revoked_records += 1;
            }
        }
        ready(Ok(out))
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
        let key = digest(session.expose());
        let mut st = self.state.lock().expect("lock");
        let row = st
            .sessions
            .iter_mut()
            .find(|s| s.key == key && !s.revoked && s.scope.is_none());
        ready(match row {
            Some(s) => {
                s.scope = Some(SessionScope::RecoveryPasskeyRegistration);
                Ok(())
            }
            None => Err(StoreError::Unknown),
        })
    }
}

/// 交換は、期限の内の正しい提示だけを受ける最小の形。
impl AuthCodeStore for Fake {
    fn issue_auth_code(
        &self,
        code: &NewAuthCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let stored = Code {
            session: digest(code.session().expose()),
            grant: code.grant().clone(),
            consumed: false,
            lineage: 0,
        };
        let key = digest(code.value().secret().expose());
        self.state.lock().expect("lock").codes.insert(key, stored);
        ready(Ok(()))
    }

    fn exchange_auth_code(
        &self,
        code: &AuthCodeValue,
        binding: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
    ) -> impl Future<Output = Result<AuthCodeGrant, StoreError>> + Send {
        let (set, _) = issued.into_parts();
        let key = digest(code.secret().expose());
        let mut guard = self.state.lock().expect("lock");
        let st = &mut *guard;
        let Some(c) = st.codes.get(&key) else {
            return ready(Err(uniform()));
        };
        let (session, grant) = (c.session, c.grant.clone());
        let (consumed, lineage) = (c.consumed, c.lineage);
        let owner = st.session_index(session);
        let live = owner.is_some_and(|i| {
            let s = &st.sessions[i];
            !s.revoked && now_ms < s.expires && exchange_idle_ok(self.mode, s, now_ms)
        });
        let scoped = owner.is_some_and(|i| st.sessions[i].scope == Some(SessionScope::Standard));
        let matches = grant.matches(binding);
        if self.mode == Mode::ExchangeScopeBeforeIdle && !scoped {
            return ready(Err(StoreError::Rejected(Rejection::AlreadyConsumed)));
        }
        if consumed && (live || self.mode != Mode::ExchangeIdleBeforeConsumed) {
            if live || self.mode != Mode::ExchangeLateReplayKeepsLineage {
                st.revoked.insert(lineage);
            }
            return ready(Err(StoreError::Rejected(Rejection::AlreadyConsumed)));
        }
        if !live {
            if self.mode == Mode::ExchangeAdvancesOnReject {
                st.touch(owner, now_ms);
            }
            if self.mode == Mode::ExchangeMismatchBeforeIdle
                && !matches
                && let Some(c) = st.codes.get_mut(&key)
            {
                c.consumed = true;
            }
            return ready(Err(uniform()));
        }
        if !scoped {
            return ready(Err(uniform()));
        }
        if !matches {
            if let Some(c) = st.codes.get_mut(&key) {
                c.consumed = true;
            }
            return ready(Err(StoreError::Rejected(Rejection::AlreadyConsumed)));
        }
        st.add(Owner::Session(session), set.refresh(), grant.client());
        let started = st.lineages;
        if let Some(c) = st.codes.get_mut(&key) {
            c.consumed = true;
            c.lineage = started;
        }
        let row = st.rows.get_mut(&digest(set.refresh().secret().expose()));
        row.expect("row").exchanged = true;
        ready(Ok(grant))
    }
}

impl SessionStore for Fake {
    fn insert_session(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, _) = record.into_parts();
        let id = id_of(&r.value_hash().expose());
        self.state.lock().expect("lock").sessions.push(Session {
            key: digest(&id),
            id: SessionId::new(id),
            principal: r.principal().as_bytes().to_vec(),
            created: r.created_at_ms(),
            auth_time: r.auth_time_ms(),
            expires: r.expires_at_ms(),
            active: r.last_active_at_ms(),
            rotated: r.created_at_ms(),
            idle: r.idle_timeout_ms(),
            scope: None,
            handle: r.handle().cloned(),
            revoked: false,
            inserted: true,
        });
        ready(Ok(()))
    }

    fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        let key = digest(&id_of(&fake_hash(presented).expose()));
        let found = self
            .state
            .lock()
            .expect("lock")
            .sessions
            .iter()
            .find(|s| {
                s.key == key && !s.revoked && now_ms < s.expires && within(s.active, s, now_ms)
            })
            .and_then(|s| {
                Some(AuthenticatedSession::new(
                    s.id.clone()?,
                    PrincipalId::new(s.principal.clone())?,
                ))
            });
        ready(Ok(found))
    }

    fn touch_session(
        &self,
        id: &SessionId,
        now_ms: i64,
        interval: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        let key = digest(id.expose());
        let mut guard = self.state.lock().expect("lock");
        let st = &mut *guard;
        let index = st.session_index(key);
        if self.mode == Mode::Contended && st.contended(1, key, index) {
            return ready(Err(StoreError::Retryable));
        }
        let out = match st.sessions.iter_mut().find(|s| {
            s.key == key && !s.revoked && now_ms < s.expires && within(s.active, s, now_ms)
        }) {
            None => Err(uniform()),
            Some(s)
                if self.mode != Mode::SaturatingTouchInterval
                    && s.active.checked_add(interval.as_millis()).is_none() =>
            {
                Err(uniform())
            }
            Some(s) if now_ms < s.active.saturating_add(interval.as_millis()) => {
                Ok(SessionTouchOutcome::Thinned)
            }
            Some(s) => {
                s.active = now_ms;
                Ok(SessionTouchOutcome::Recorded)
            }
        };
        ready(out)
    }

    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        let key = digest(change.id().expose());
        let mut guard = self.state.lock().expect("lock");
        let st = &mut *guard;
        let index = st.session_index(key);
        if self.mode == Mode::Contended && st.contended(2, key, index) {
            return ready(Err(StoreError::Retryable));
        }
        for s in &mut st.sessions {
            if s.key == key {
                s.revoked = true;
            }
        }
        ready(Ok(()))
    }

    fn list_principal_sessions(
        &self,
        principal: &PrincipalId,
        _: Option<&SessionId>,
        now_ms: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        let rows = self
            .state
            .lock()
            .expect("lock")
            .sessions
            .iter()
            .filter(|s| s.principal == principal.as_bytes() && !s.revoked && now_ms < s.expires)
            .map(|s| {
                let row = PrincipalSessionSummary::new(
                    s.created,
                    s.auth_time,
                    s.active,
                    s.expires,
                    false,
                );
                match &s.handle {
                    Some(h) => row.with_handle(h.clone()),
                    None => row,
                }
            })
            .collect();
        ready(Ok(rows))
    }

    fn revoke_sessions_by_connection(
        &self,
        _: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn record_session_reauthentication(
        &self,
        _: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        let key = digest(id.expose());
        let found = self
            .state
            .lock()
            .expect("lock")
            .sessions
            .iter()
            .find(|s| s.key == key && !s.revoked && now_ms < s.expires)
            .map(|s| SessionAuthentication::new(s.auth_time, s.scope));
        ready(Ok(found))
    }

    fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = assignment.into_parts();
        let key = digest(change.id().expose());
        for s in &mut self.state.lock().expect("lock").sessions {
            if s.key == key {
                s.scope = Some(SessionScope::Standard);
            }
        }
        ready(Ok(()))
    }
}

/// この PR より前からある回転の 5 つの表。壊した形はどれも全て合格する。
fn earlier_tables(mode: Mode) -> Vec<TableRun> {
    let new = || Fake::new(mode);
    vec![
        block_on(run_cases("fake", new, &token::rotation_cases())),
        block_on(run_cases("fake", new, &token::reuse_cases())),
        block_on(run_cases("fake", new, &token::lineage_revocation_cases())),
        block_on(run_cases("fake", new, &token::injection_cases())),
        block_on(run_cases(
            "fake",
            new,
            &token::session_validity::session_validity_cases(),
        )),
    ]
}

fn idle_table(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &token::session_idle::session_idle_rotation_cases(),
    ))
}

fn exchange_table(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &token::session_idle::session_idle_exchange_cases(),
    ))
}

fn failed(run: &TableRun) -> Vec<(&str, &str)> {
    run.outcomes()
        .iter()
        .filter_map(|o| o.failure().map(|f| (o.id(), f)))
        .collect()
}

const BOUNDARY: &str = "SESS-19/rotate-idle-boundary";
const STAYS_DEAD: &str = "SESS-21/rotate-idle-stays-dead";
const EVERY_TIME: &str = "SESS-20/rotate-records-every-time";
const EXTENDS: &str = "SESS-19/rotate-extends-idle";
const ABSOLUTE: &str = "SESS-18/rotate-keeps-absolute-expiry";
const REWIND: &str = "SESS-19/rotate-never-rewinds";
const FAILURE: &str = "AUDB-2/rotate-failure-keeps-activity";
const REUSE: &str = "AUDB-18/reuse-under-idle-expiry";
const CONCURRENT: &str = "SESS-19/rotate-concurrent-activity";
const AGENT: &str = "SESS-19/agent-lineage-has-no-idle";
const CHANGES: &str = "SESS-18/rotate-changes-only-activity";
const REJECTS: &str = "SESS-19/rotate-rejections-keep-rows";
const UNREPRESENTABLE: &str = "SESS-19/rotate-unrepresentable-deadline";
const EXCHANGED: &str = "SESS-19/rotate-exchanged-lineage-idle";
const EX_BOUNDARY: &str = "SESS-19/exchange-idle-boundary";
const EX_UNREPRESENTABLE: &str = "SESS-19/exchange-idle-unrepresentable";
const EX_REPLAY: &str = "SESS-19/exchange-idle-keeps-replay-revocation";
const EX_PRECEDES: &str = "SESS-19/exchange-idle-precedes-binding-and-scope";
const EX_EXTENDED: &str = "SESS-19/exchange-idle-after-extension";
/// 行の欄を回転で崩すと、行の全欄を比べるケースがそろって落ちる。
const ANY_ROW: &[&str] = &[
    BOUNDARY, EVERY_TIME, EXTENDS, ABSOLUTE, REWIND, CHANGES, FAILURE, CONCURRENT,
];

/// 交換で始まる系列の表でも落ちる壊し方。
const EXCHANGE_FAILS: &[Mode] = &[
    Mode::NoIdleCondition,
    Mode::AcceptsDeadline,
    Mode::TouchesOnReject,
    Mode::NeverTouches,
    Mode::ExtendsAbsolute,
    Mode::RenewsAuthTime,
    Mode::ChangesPrincipal,
    Mode::ShortensIdle,
    Mode::LengthensIdle,
    Mode::ShortensAbsolute,
    Mode::MovesCreation,
    Mode::DropsHandle,
    Mode::ExchangedNoIdle,
    Mode::ExchangedNeverTouches,
    Mode::FixedThirtyMinutes,
    Mode::IdleBeforeReuse,
    Mode::ExchangedFixedThirtyMinutes,
    Mode::ExchangedIdleBeforeReuse,
    Mode::RejectShortensIdle,
];

#[test]
fn correct_stores_pass_the_earlier_and_idle_tables() {
    // `Contended` は、同時の操作に `Retryable` を返す正しい保存先（`AUDB-29`・`AUDB-30`）。
    for mode in [
        Mode::Correct,
        Mode::Contended,
        Mode::ReuseRevokesSiblingLineages,
    ] {
        for r in earlier_tables(mode) {
            assert!(r.executed() > 0);
            assert_eq!(failed(&r), Vec::<(&str, &str)>::new(), "{mode:?}");
        }
        let r = idle_table(mode);
        assert_eq!(r.executed(), 13);
        assert_eq!(failed(&r), Vec::<(&str, &str)>::new(), "{mode:?}");
        let r = exchange_table(mode);
        assert_eq!(r.executed(), 6);
        assert_eq!(failed(&r), Vec::<(&str, &str)>::new(), "{mode:?}");
    }
}

#[test]
fn broken_stores_pass_the_earlier_tables_and_fail_exactly_the_targeted_cases() {
    let table: [(Mode, &[&str]); 51] = [
        (
            Mode::NoIdleCondition,
            &[BOUNDARY, STAYS_DEAD, REJECTS, UNREPRESENTABLE, REUSE],
        ),
        (
            Mode::AcceptsDeadline,
            &[BOUNDARY, STAYS_DEAD, REJECTS, REUSE],
        ),
        (
            Mode::TouchesOnReject,
            &[BOUNDARY, STAYS_DEAD, ABSOLUTE, REJECTS, REUSE],
        ),
        (
            Mode::NeverTouches,
            &[
                BOUNDARY,
                EVERY_TIME,
                EXTENDS,
                ABSOLUTE,
                CHANGES,
                UNREPRESENTABLE,
                FAILURE,
                REUSE,
                CONCURRENT,
            ],
        ),
        (Mode::TouchesSeparately, &[REJECTS, FAILURE]),
        (Mode::Rewinds, &[REWIND, CONCURRENT]),
        (Mode::TouchesEverySession, &[EVERY_TIME, CHANGES, REUSE]),
        (Mode::IdleBeforeReuse, &[REUSE]),
        (Mode::Thins, &[EVERY_TIME]),
        (Mode::TouchesOnReuse, &[REUSE]),
        (Mode::IdleOnAgent, &[AGENT]),
        (Mode::ExtendsAbsolute, ANY_ROW),
        (Mode::TouchesPrincipalSessions, &[CHANGES, REUSE]),
        (Mode::AgentTouchesPrincipalSessions, &[AGENT]),
        (Mode::RenewsAuthTime, ANY_ROW),
        (Mode::ChangesPrincipal, ANY_ROW),
        (Mode::ShortensIdle, &[BOUNDARY, EXTENDS, CHANGES, REUSE]),
        (Mode::LengthensIdle, &[BOUNDARY, EXTENDS, CHANGES, REUSE]),
        (Mode::ShortensAbsolute, ANY_ROW),
        (
            Mode::DropsScope,
            &[EVERY_TIME, EXTENDS, ABSOLUTE, CHANGES, UNREPRESENTABLE],
        ),
        (Mode::MovesCreation, ANY_ROW),
        (Mode::DropsHandle, ANY_ROW),
        (Mode::RevokesSiblingSessions, &[CHANGES, REUSE]),
        (Mode::RevokesSiblingLineages, &[CHANGES]),
        (Mode::ExtendsSiblingRefresh, &[CHANGES]),
        (Mode::ShortensSiblingRefresh, &[CHANGES]),
        (Mode::ConsumesSibling, &[CHANGES]),
        (Mode::ExtendsIssuedRefresh, &[CHANGES]),
        (Mode::FixedThirtyMinutes, &[BOUNDARY]),
        (Mode::TouchesOnOtherClient, &[REJECTS, REUSE]),
        (Mode::TouchesOnExpiredRefresh, &[REJECTS]),
        (Mode::TouchesOnRevokedLineage, &[REJECTS]),
        (Mode::TouchesOnUnsavedScope, &[REJECTS]),
        (Mode::TouchesOnAbsoluteExpiry, &[ABSOLUTE, REJECTS]),
        (Mode::TouchesEveryOnUnknown, &[REJECTS]),
        (Mode::TouchesOnCollision, &[REJECTS, FAILURE]),
        (Mode::ExchangedNoIdle, &[]),
        (Mode::ExchangedNeverTouches, &[]),
        (Mode::JudgesByLastRotation, &[EXTENDS]),
        (Mode::SaturatingDeadline, &[UNREPRESENTABLE]),
        (Mode::SaturatingTouchInterval, &[UNREPRESENTABLE]),
        (Mode::RotateIgnoresRevocation, &[REJECTS, CONCURRENT]),
        (Mode::ReuseTouchesPrincipalSessions, &[REUSE]),
        (Mode::ExchangedFixedThirtyMinutes, &[]),
        (Mode::ExchangedIdleBeforeReuse, &[]),
        (Mode::InterruptedTouchesPrincipalSessions, &[FAILURE]),
        (Mode::AgentRejectTouchesPrincipalSessions, &[AGENT]),
        (Mode::AgentReuseTouchesPrincipalSessions, &[AGENT]),
        (Mode::RejectShortensIdle, &[BOUNDARY, REJECTS, REUSE]),
        (Mode::TouchesOnRecoveryScope, &[REJECTS]),
        (Mode::RevokedRejectTouchesPrincipalSessions, &[REJECTS]),
    ];
    for (mode, want) in table {
        for r in earlier_tables(mode) {
            assert!(r.executed() > 0);
            assert_eq!(failed(&r), Vec::<(&str, &str)>::new(), "{mode:?}");
        }
        let r = idle_table(mode);
        let got: Vec<&str> = failed(&r).iter().map(|(id, _)| *id).collect();
        assert_eq!(got, want, "{mode:?}: {:?}", failed(&r));
        let r = exchange_table(mode);
        let want: &[&str] = if EXCHANGE_FAILS.contains(&mode) {
            &[EXCHANGED]
        } else {
            &[]
        };
        let got: Vec<&str> = failed(&r).iter().map(|(id, _)| *id).collect();
        assert_eq!(got, want, "{mode:?}: {:?}", failed(&r));
    }
}

// SESS-19・AUDB-2: 交換の無操作の期限だけを壊した形は、前からある表と回転の表に合格し、交換のケースで落ちる。
#[test]
fn stores_that_break_the_idle_condition_of_the_exchange_are_caught() {
    let table: [(Mode, &[&str]); 11] = [
        (
            Mode::ExchangeNoIdle,
            &[EX_BOUNDARY, EX_UNREPRESENTABLE, EX_PRECEDES, EX_EXTENDED],
        ),
        (
            Mode::ExchangeAcceptsDeadline,
            &[EX_BOUNDARY, EX_PRECEDES, EX_EXTENDED],
        ),
        (
            Mode::ExchangeFixedThirtyMinutes,
            &[EX_BOUNDARY, EX_EXTENDED],
        ),
        (Mode::ExchangeSaturatingDeadline, &[EX_UNREPRESENTABLE]),
        (Mode::ExchangeAdvancesOnReject, &[EX_BOUNDARY, EX_EXTENDED]),
        (Mode::ExchangeIdleBeforeConsumed, &[EX_REPLAY]),
        (Mode::ExchangeFromCreation, &[EX_EXTENDED]),
        (Mode::ExchangeFromAuthentication, &[EX_EXTENDED]),
        (Mode::ExchangeMismatchBeforeIdle, &[EX_PRECEDES]),
        (Mode::ExchangeScopeBeforeIdle, &[EX_PRECEDES]),
        (Mode::ExchangeLateReplayKeepsLineage, &[EX_REPLAY]),
    ];
    for (mode, want) in table {
        for r in earlier_tables(mode) {
            assert_eq!(failed(&r), Vec::<(&str, &str)>::new(), "{mode:?}");
        }
        assert_eq!(failed(&idle_table(mode)), Vec::<(&str, &str)>::new());
        let r = exchange_table(mode);
        let got: Vec<&str> = failed(&r).iter().map(|(id, _)| *id).collect();
        assert_eq!(got, want, "{mode:?}: {:?}", failed(&r));
    }
}
