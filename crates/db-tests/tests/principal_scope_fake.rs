//! 本人単位の失効の範囲（系列・登録・他の本人。AUDB-47）の契約ケースを、試験専用の偽の実装で確かめる（TASK-608 3/8）。
//! 偽の実装はプロセス内の状態だけで、原子性の証拠にならない（〔モック〕。ACPT-7・AUDB-15）。
//! 陰性対照（系列を失効させない・他の本人の系列も失効させる・`keep_session` の系列も失効させる・失効済みの持ち主の系列を飛ばす）で、
//! 当たるケースが不合格になることを確かめる。セッション値は保持せず、値から作った整数の印だけで引く（SECR-23）。
//! 8/8: 5 つの表を一式で流す入口（`run_suite`。RVPG-1〜6 への対応づけは記録に置く）。

use fandhe_auth_core::db_contract::{
    AgentRegistrationRevocation, CredentialRevocation, LeasedOutboxNotice, OutboxEntryId,
    OutboxSenderId, PrincipalRevocation, PrincipalSessionsRevocation, Recorded, Rejection,
    RevocationStore, SessionId, SessionRevocation, StoreError,
};
use fandhe_auth_db_tests::contract::revocation::credential_delete::{
    CredentialDeleteReadBack, CredentialDeleteSessionTimes, CredentialDeleteSessionTimesReadBack,
    credential_delete_cases,
};
use fandhe_auth_db_tests::contract::revocation::principal_injection::{
    PrincipalInterruptedRevoke, PrincipalRevokeInjection, principal_injection_cases,
};
use fandhe_auth_db_tests::contract::revocation::principal_notice::{
    PrincipalNoticeCounts, PrincipalNoticeMarks, PrincipalNoticeReadBack, PrincipalNoticeSeed,
    principal_notice_cases,
};
use fandhe_auth_db_tests::contract::revocation::principal_notice_only::principal_notice_only_cases;
use fandhe_auth_db_tests::contract::revocation::principal_scope::{
    PrincipalScopeFixture, PrincipalScopeMarks, PrincipalScopeReadBack, PrincipalScopeSeed,
    PrincipalScopeState, principal_scope_cases,
};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::future::{Future, ready};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::num::NonZeroU32;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn key(id: &SessionId) -> u64 {
    let mut h = DefaultHasher::new();
    id.expose().hash(&mut h);
    h.finish()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Correct,
    /// (n1) 系列を失効させない。
    NoLineages,
    /// (n2) 他の本人の系列も失効させる。
    OtherPrincipalLineages,
    /// (n3) `keep_session` の系列も失効させる。
    KeepLineage,
    /// (n4) 失効済みの持ち主の系列を飛ばす。
    SkipRevokedOwner,
    /// (n5) 失効済みの `keep_session` の系列を残す。
    KeepRevokedLineage,
    /// (n6) 登録の失効が、その登録の系列を失効させない。
    AgentKeepsLineage,
    /// (n7) セッション 1 件の失効が、そのセッションの系列を失効させない。
    SessionKeepsLineage,
    /// (n8) 認証手段の失効が、失効させたセッションの系列を失効させない。
    CredentialKeepsLineage,
    /// 認証手段の失効が、`keep_session` でない失効済みのセッションの系列を残す。
    CredentialSkipsRevokedSession,
    /// (n9) 系列を失効させても通知を積まない。
    NoLineageNotices,
    /// (n10) 失効させたセッションの通知を積まない。
    NoSessionNotices,
    /// (n11) `keep_session` にも通知を積む。
    KeepNotice,
    /// (n12) 2 回目の呼び出しで、失効済みの対象に通知を積み直す。
    RepeatNotices,
    /// (n13) 失効の記録を積まない。
    NoRecord,
    /// (n14) 他の本人にも通知を積む。
    OtherPrincipalNotices,
    /// (n15) 先に印だけで失効していたセッションにも通知を積む（1 回だけ）。
    MarkedSessionNotice,
    /// (n16) 認証手段の印だけを立て、セッション・系列を失効させない。
    CredentialMarkOnly,
    /// (n17) セッション・系列は失効させるが、認証手段の印を立てない。
    CredentialSkipsMark,
    /// (n18) 本人に属さない・未知の認証手段でも、本人のセッションを失効させてから拒否する。
    RejectedStillRevokes,
    /// (n19) 認証手段の失効が、登録とその系列も失効させる。
    CredentialRevokesAgent,
    /// (n20) 失効済みの認証手段への 2 回目が `Ok` で、通知と記録を積み直す。
    CredentialRepeat,
    /// (n21) 注入で止めた点までの書き込みを戻さず `Unknown` を返す（原子的でない実装）。
    PartialAt(P),
    /// (n22) 注入つきの口が止まらずに完走して `Ok` を返す。
    IgnoresStop,
    /// (n23) 止めたとき、書き込みは戻すが `Rejected` を返す。
    StopAsRejected,
    /// (n24) 止めたとき、状態は戻すが積んだ通知だけを残す。
    NoticeSurvivesStop,
    /// (n25) (n24) の系列の通知だけ。
    LineageNoticeSurvivesStop,
    /// (n26) 止めたとき、記録だけを残す。
    RecordSurvivesStop,
    /// (n27) 認証手段の拒否の経路で、A の通知を積んでから拒否する。
    RejectedStillNotices,
    /// (n28) 拒否の経路で記録を積む。
    RejectedStillRecords,
    /// (n29) 認証手段の失効が、残したセッションの作成時刻を変える。
    KeptCreatedChanged,
    /// (n30) 認証手段の失効が、残したセッションの絶対期限を変える。
    KeptExpiryChanged,
    /// (n31) 残す行の無操作の期限切れを拒否する前に、系列の失効だけを確定する。
    RefusedAfterLineages,
    /// (n32) 残す行の無操作の期限を識別子だけで引き、他の本人や失効済みの行でも拒否する。
    KeepIdleByIdOnly,
    /// (n33) 残す行が無い呼び出しでも、本人の行が期限切れなら拒否する。
    RefusesWithoutKeep,
    /// (n34) 残す行が本人の未失効のセッションのとき、他人の認証手段の削除を受け付ける。
    KeptAcceptsOtherCredential,
    /// (n35) 同じ条件で、未知の認証手段の削除を受け付ける。
    KeptAcceptsUnknownCredential,
    /// (n36) 同じ条件で、失効済みの認証手段への 2 回目を受け付ける。
    KeptAcceptsRevokedCredential,
    /// (n37) 同じ条件で、拒否しながら本人のほかのセッションを失効させる。
    KeptRejectionRevokes,
    /// (n38) 残す行が保存先に無い値のとき、本人の未失効でない認証手段の削除を受け付ける。
    UnstoredKeepAccepts,
    /// (n39) 残す行が保存先に無い値のとき、失効済みの認証手段への 2 回目だけを受け付ける。
    UnstoredKeepAcceptsRevoked,
    /// (n40) 残す行が認証手段の持ち主の未失効のセッションのとき、他人の認証手段の削除を受け付ける。
    OwnerKeepAcceptsOtherCredential,
    /// (n41) 残す行が別の本人の未失効のセッションのとき、失効済みの認証手段への 2 回目を受け付ける。
    ForeignKeepAcceptsRevoked,
    /// (n42) 同じ条件で、未知の認証手段の削除を受け付ける。
    ForeignKeepAcceptsUnknown,
    /// (n43) 認証手段の失効が、操作中のセッションの条件を見ない。
    ActingIgnored,
    /// (n44) 保存先に無い操作中のセッションを通す。
    ActingUnstoredPasses,
    /// (n45) 別の本人の有効なセッションを通す。
    ActingForeignPasses,
    /// (n46) 失効済みの本人のセッションを通す。
    ActingRevokedPasses,
    /// (n47) 絶対期限の切れた本人のセッションを通す。
    ActingExpiredPasses,
    /// (n48) 操作中のセッションで拒みながら、本人のセッションを失効させる。
    ActingRefusalRevokes,
}

/// 準備で置くセッションの、操作の時刻から無操作の期限までの残り（試験の値。1 時間の 1 分前）。
const SEEDED_IDLE_LEFT_MS: i64 = 3_540_000;

/// 準備で置く時刻（試験の値）。
const SEEDED_TIMES: CredentialDeleteSessionTimes = CredentialDeleteSessionTimes {
    created_at_ms: 1,
    expires_at_ms: 4_000_000_000_000,
};

type P = PrincipalRevokeInjection;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Notice {
    Session(u64),
    Agent(u64),
    SessionLineage(u64),
    AgentLineage(u64),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Owner {
    Session(u64),
    Agent(u64),
}

#[derive(Clone)]
struct Lineage {
    principal: Vec<u8>,
    owner: Owner,
    revoked: bool,
}

#[derive(Default, Clone)]
struct State {
    /// (本人, 印, 失効済みか)。
    sessions: Vec<(Vec<u8>, u64, bool)>,
    /// (印, 作成時刻と絶対期限)。
    times: Vec<(u64, CredentialDeleteSessionTimes)>,
    agents: Vec<(Vec<u8>, u64, bool)>,
    /// (本人, 認証手段, 失効済みか)。
    credentials: Vec<(Vec<u8>, u64, bool)>,
    lineages: Vec<Lineage>,
    /// トークンを交換したクライアントを結び付けたセッションの印。
    clients: Vec<u64>,
    notices: Vec<Notice>,
    /// 失効の記録の時刻。
    records: Vec<i64>,
    /// (印, 無操作の期限が切れる時刻)。
    idle_until: Vec<(u64, i64)>,
}

impl State {
    /// `keep` が本人の未失効のセッションか。
    fn is_live(&self, principal: &[u8], keep: Option<u64>) -> bool {
        self.sessions
            .iter()
            .any(|e| e.0 == principal && Some(e.1) == keep && !e.2)
    }
}

struct Fake {
    state: Mutex<State>,
    mode: Mode,
}

fn agent_key(b: &[u8]) -> u64 {
    let mut h = DefaultHasher::new();
    b.hash(&mut h);
    h.finish()
}

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            state: Mutex::default(),
            mode,
        }
    }

    /// 他の端末の失効の、操作している側の無操作の期限（`SESS-19`）。
    fn check_keep_idle(
        &self,
        principal: &[u8],
        keep: Option<u64>,
        at_ms: i64,
    ) -> Result<(), StoreError> {
        let mut s = self.state.lock().map_err(|_| StoreError::Unknown)?;
        let expired: Vec<u64> = s
            .idle_until
            .iter()
            .filter(|e| at_ms >= e.1)
            .map(|e| e.0)
            .collect();
        let refused = match keep {
            Some(k) => {
                expired.contains(&k)
                    && (self.mode == Mode::KeepIdleByIdOnly
                        || s.sessions
                            .iter()
                            .any(|e| e.0 == principal && e.1 == k && !e.2))
            }
            None => {
                self.mode == Mode::RefusesWithoutKeep
                    && s.sessions
                        .iter()
                        .any(|e| e.0 == principal && expired.contains(&e.1))
            }
        };
        if !refused {
            return Ok(());
        }
        if self.mode == Mode::RefusedAfterLineages {
            for l in s.lineages.iter_mut() {
                if l.principal == principal
                    && matches!(l.owner, Owner::Session(k) if Some(k) != keep)
                {
                    l.revoked = true;
                }
            }
        }
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    }

    fn revoke(
        &self,
        principal: &[u8],
        keep: Option<u64>,
        with_agents: bool,
        with_lineages: bool,
        at_ms: i64,
        stop: Option<P>,
    ) -> Result<(), StoreError> {
        let halt = |at: P| (stop == Some(at)).then_some(StoreError::Unknown);
        let mut s = self.state.lock().map_err(|_| StoreError::Unknown)?;
        let known = s.sessions.iter().any(|e| e.0 == principal)
            || s.agents.iter().any(|e| e.0 == principal);
        if !known {
            if self.mode == Mode::RejectedStillRecords {
                s.records.push(at_ms);
            }
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        }
        let mode = self.mode;
        let was_revoked: Vec<u64> = s.sessions.iter().filter(|e| e.2).map(|e| e.1).collect();
        let mut notices = Vec::new();
        let mut newly_sessions = Vec::new();
        for e in s.sessions.iter_mut() {
            if e.0 == principal && Some(e.1) != keep {
                if !e.2 {
                    newly_sessions.push(e.1);
                }
                e.2 = true;
            }
        }
        if let Some(e) = halt(P::AfterSessions) {
            return Err(e);
        }
        notices.extend(newly_sessions.iter().map(|k| Notice::Session(*k)));
        if mode == Mode::KeepNotice {
            notices.extend(keep.map(Notice::Session));
        }
        if mode == Mode::RepeatNotices {
            notices.extend(
                s.sessions
                    .iter()
                    .filter(|e| e.0 == principal && Some(e.1) != keep && was_revoked.contains(&e.1))
                    .map(|e| Notice::Session(e.1)),
            );
        }
        if mode == Mode::MarkedSessionNotice {
            for e in s.sessions.iter().filter(|e| e.0 == principal) {
                let marked = was_revoked.contains(&e.1) && Some(e.1) != keep;
                if marked && !s.notices.contains(&Notice::Session(e.1)) {
                    notices.push(Notice::Session(e.1));
                }
            }
        }
        if mode == Mode::OtherPrincipalNotices {
            notices.extend(
                s.sessions
                    .iter()
                    .filter(|e| e.0 != principal)
                    .map(|e| Notice::Session(e.1)),
            );
            notices.extend(
                s.agents
                    .iter()
                    .filter(|e| e.0 != principal)
                    .map(|e| Notice::Agent(e.1)),
            );
        }
        if with_agents {
            let mut newly = Vec::new();
            for e in s.agents.iter_mut().filter(|e| e.0 == principal) {
                if !e.2 {
                    newly.push(e.1);
                }
                e.2 = true;
            }
            notices.extend(newly.into_iter().map(Notice::Agent));
        }
        if let Some(e) = halt(P::AfterAgents) {
            return Err(e);
        }
        if mode != Mode::NoLineages && with_lineages {
            let mut lineage_notices = Vec::new();
            for l in s.lineages.iter_mut() {
                let mine = l.principal == principal;
                if !mine && mode != Mode::OtherPrincipalLineages {
                    continue;
                }
                let hit = match l.owner {
                    Owner::Session(k) => {
                        if (mode == Mode::SkipRevokedOwner && was_revoked.contains(&k))
                            || (mode == Mode::CredentialSkipsRevokedSession
                                && was_revoked.contains(&k)
                                && Some(k) != keep)
                        {
                            false
                        } else {
                            mode == Mode::KeepLineage
                                || Some(k) != keep
                                || (mode != Mode::KeepRevokedLineage && was_revoked.contains(&k))
                        }
                    }
                    Owner::Agent(_) => with_agents,
                };
                if hit {
                    if !l.revoked || (mode == Mode::RepeatNotices && mine) {
                        lineage_notices.push(match l.owner {
                            Owner::Session(k) => Notice::SessionLineage(k),
                            Owner::Agent(a) => Notice::AgentLineage(a),
                        });
                    }
                    l.revoked = true;
                }
            }
            if mode != Mode::NoLineageNotices {
                notices.extend(lineage_notices);
            }
        }
        // 偽の実装には系列の `jti` の記録が無いので、2 つの点は同じ位置。
        for at in [P::AfterLineages, P::AfterLineageRecords] {
            if let Some(e) = halt(at) {
                return Err(e);
            }
        }
        // 通知は、クライアントを結び付けたセッションの分だけ（クライアントの無い `sid` 行は 0 件）。
        let clients = s.clients.clone();
        notices.retain(|n| match n {
            Notice::Session(k) => clients.contains(k) && mode != Mode::NoSessionNotices,
            _ => true,
        });
        if mode != Mode::NoRecord {
            s.records.push(at_ms);
        }
        if let Some(e) = halt(P::AfterRecord) {
            return Err(e);
        }
        s.notices.extend(notices);
        for at in [P::AfterNotice, P::BeforeCommit] {
            if let Some(e) = halt(at) {
                return Err(e);
            }
        }
        Ok(())
    }
}

impl RevocationStore for Fake {
    fn lease_outbox_notice(
        &self,
        _: &OutboxSenderId,
        _: i64,
        _: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        ready(Ok(None))
    }
    fn complete_outbox_notice(
        &self,
        _: &OutboxEntryId,
        _: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        ready(Ok(false))
    }
    fn revoke_session_with_notice(
        &self,
        r: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (c, _) = r.into_parts();
        let k = key(c.id());
        let res = (|| {
            let mut s = self.state.lock().map_err(|_| StoreError::Unknown)?;
            match s.sessions.iter_mut().find(|e| e.1 == k && !e.2) {
                Some(e) => e.2 = true,
                None => return Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
            }
            // 失効させたセッションの系列も同じ操作で失効させる。(n4)(n5) は旧い形（系列を残す）の模型。
            let leaves = matches!(
                self.mode,
                Mode::NoLineages
                    | Mode::SessionKeepsLineage
                    | Mode::SkipRevokedOwner
                    | Mode::KeepRevokedLineage
            );
            if !leaves {
                for l in s.lineages.iter_mut() {
                    if l.owner == Owner::Session(k) {
                        l.revoked = true;
                    }
                }
            }
            Ok(())
        })();
        ready(res)
    }
    fn revoke_principal_with_notice(
        &self,
        r: Recorded<PrincipalRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (c, _) = r.into_parts();
        ready(self.revoke(c.principal().as_bytes(), None, true, true, c.at_ms(), None))
    }
    fn revoke_principal_sessions_with_notice(
        &self,
        r: Recorded<PrincipalSessionsRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (c, _) = r.into_parts();
        let keep = c.keep_session().map(key);
        let p = c.principal().as_bytes();
        ready(
            self.check_keep_idle(p, keep, c.at_ms())
                .and_then(|()| self.revoke(p, keep, false, true, c.at_ms(), None)),
        )
    }
    fn revoke_credential_with_notice(
        &self,
        r: Recorded<CredentialRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (c, _) = r.into_parts();
        ready(self.credential_op(&c, None))
    }
    fn revoke_agent_registration_with_notice(
        &self,
        r: Recorded<AgentRegistrationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (c, _) = r.into_parts();
        let a = agent_key(c.id().as_bytes());
        let res = (|| {
            let mut s = self.state.lock().map_err(|_| StoreError::Unknown)?;
            match s.agents.iter_mut().find(|e| e.1 == a && !e.2) {
                Some(e) => e.2 = true,
                None => return Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
            }
            if self.mode != Mode::NoLineages {
                for l in s.lineages.iter_mut() {
                    // (n6) 登録の失効が系列を失効させない。
                    if l.owner == Owner::Agent(a) && self.mode != Mode::AgentKeepsLineage {
                        l.revoked = true;
                    }
                }
            }
            Ok(())
        })();
        ready(res)
    }
}

impl Fake {
    fn credential_op(&self, c: &CredentialRevocation, stop: Option<P>) -> Result<(), StoreError> {
        let cred = agent_key(c.credential_id().as_bytes());
        let keep = c.keep_session().map(key);
        {
            let p = c.principal().as_bytes();
            if self.accepts_despite_keep(p, cred, keep)? {
                return Ok(());
            }
            self.check_acting(p, key(c.acting().session()), c.at_ms())?;
            let found = {
                let mut s = self.state.lock().map_err(|_| StoreError::Unknown)?;
                match s.credentials.iter_mut().find(|e| e.0 == p && e.1 == cred) {
                    Some(e) if !e.2 => {
                        e.2 = self.mode != Mode::CredentialSkipsMark;
                        Some(false)
                    }
                    Some(_) => Some(true),
                    None => None,
                }
            };
            if found == Some(false) && stop == Some(P::AfterCredentialMark) {
                return Err(StoreError::Unknown);
            }
            let with_agents = self.mode == Mode::CredentialRevokesAgent;
            let revoke_all = |this: &Self| {
                this.revoke(
                    p,
                    keep,
                    with_agents,
                    this.mode != Mode::CredentialKeepsLineage,
                    c.at_ms(),
                    stop,
                )
            };
            match found {
                Some(false) if self.mode == Mode::CredentialMarkOnly => Ok(()),
                Some(false) => revoke_all(self).and_then(|()| self.disturb_times(keep)),
                Some(true) if self.mode == Mode::CredentialRepeat => revoke_all(self),
                _ => {
                    if self.mode == Mode::RejectedStillRevokes {
                        let _ = revoke_all(self);
                    }
                    if let Ok(mut s) = self.state.lock() {
                        if self.mode == Mode::KeptRejectionRevokes && s.is_live(p, keep) {
                            for e in s.sessions.iter_mut() {
                                if e.0 == p && Some(e.1) != keep {
                                    e.2 = true;
                                }
                            }
                        }
                        if self.mode == Mode::RejectedStillRecords {
                            s.records.push(c.at_ms());
                        }
                        if self.mode == Mode::RejectedStillNotices {
                            let extra: Vec<Notice> = s
                                .sessions
                                .iter()
                                .filter(|e| e.0 == p && !e.2 && s.clients.contains(&e.1))
                                .map(|e| Notice::Session(e.1))
                                .collect();
                            s.notices.extend(extra);
                        }
                    }
                    Err(StoreError::Rejected(Rejection::AlreadyConsumed))
                }
            }
        }
    }

    /// 操作中のセッションの条件（本人・未失効・絶対期限の内。`SESS-38`）。
    fn check_acting(&self, principal: &[u8], acting: u64, at_ms: i64) -> Result<(), StoreError> {
        let mut s = self.state.lock().map_err(|_| StoreError::Unknown)?;
        let stored = s.sessions.iter().find(|e| e.1 == acting);
        let own = stored.is_some_and(|e| e.0 == principal);
        let revoked = stored.is_some_and(|e| e.2);
        let known = stored.is_some();
        let expired = s
            .times
            .iter()
            .any(|e| e.0 == acting && at_ms >= e.1.expires_at_ms);
        let passes = match self.mode {
            Mode::ActingIgnored => true,
            Mode::ActingUnstoredPasses => !known || (own && !revoked && !expired),
            Mode::ActingForeignPasses => known && !revoked && !expired,
            // 失効済みの `keep_session` の系列を残す形は、そのセッションの削除を受け付ける所でだけ現れる。
            Mode::ActingRevokedPasses | Mode::KeepRevokedLineage => own && !expired,
            Mode::ActingExpiredPasses => own && !revoked,
            _ => own && !revoked && !expired,
        };
        if passes {
            return Ok(());
        }
        if self.mode == Mode::ActingRefusalRevokes {
            for e in s.sessions.iter_mut().filter(|e| e.0 == principal) {
                e.2 = true;
            }
        }
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    }

    /// (n34)(n35)(n36)(n38)(n39)(n40)(n41)(n42) 状態を変えずに受け付ける形かどうか。
    fn accepts_despite_keep(
        &self,
        principal: &[u8],
        cred: u64,
        keep: Option<u64>,
    ) -> Result<bool, StoreError> {
        let s = self.state.lock().map_err(|_| StoreError::Unknown)?;
        let own = s
            .credentials
            .iter()
            .find(|e| e.0 == principal && e.1 == cred);
        let stored = s.credentials.iter().any(|e| e.1 == cred);
        let live = s.is_live(principal, keep);
        let unstored = keep.is_some_and(|k| !s.sessions.iter().any(|e| e.1 == k));
        let foreign = s
            .sessions
            .iter()
            .any(|e| e.0 != principal && Some(e.1) == keep && !e.2);
        Ok(match self.mode {
            Mode::KeptAcceptsOtherCredential => live && own.is_none() && stored,
            Mode::KeptAcceptsUnknownCredential => live && !stored,
            Mode::KeptAcceptsRevokedCredential => live && own.is_some_and(|e| e.2),
            Mode::UnstoredKeepAccepts => unstored && !own.is_some_and(|e| !e.2),
            Mode::UnstoredKeepAcceptsRevoked => unstored && own.is_some_and(|e| e.2),
            Mode::ForeignKeepAcceptsRevoked => foreign && own.is_some_and(|e| e.2),
            Mode::ForeignKeepAcceptsUnknown => foreign && !stored,
            Mode::OwnerKeepAcceptsOtherCredential => {
                own.is_none()
                    && s.credentials
                        .iter()
                        .any(|e| e.1 == cred && s.is_live(&e.0, keep))
            }
            _ => false,
        })
    }

    /// (n29)(n30) 残したセッションの時刻だけを変える。
    fn disturb_times(&self, keep: Option<u64>) -> Result<(), StoreError> {
        let mut s = self.state.lock().map_err(|_| StoreError::Unknown)?;
        for (_, t) in s.times.iter_mut().filter(|e| Some(e.0) == keep) {
            match self.mode {
                Mode::KeptCreatedChanged => t.created_at_ms += 1,
                Mode::KeptExpiryChanged => t.expires_at_ms += 1,
                _ => {}
            }
        }
        Ok(())
    }

    /// 注入つきの操作。止めた点で、正しい形は書き込みを戻して `Unknown`、陰性対照は壊れた形を返す。
    fn interrupted(
        &self,
        at: P,
        run: impl FnOnce(Option<P>) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let before = self.state.lock().map_err(|_| StoreError::Unknown)?.clone();
        let stop = (self.mode != Mode::IgnoresStop).then_some(at);
        let res = run(stop);
        if res.is_ok() || matches!(self.mode, Mode::PartialAt(p) if p == at) {
            return res;
        }
        let mut s = self.state.lock().map_err(|_| StoreError::Unknown)?;
        let failed = s.clone();
        let (n0, r0) = (before.notices.len(), before.records.len());
        *s = before;
        match self.mode {
            Mode::NoticeSurvivesStop => s.notices.extend(failed.notices[n0..].iter().copied()),
            Mode::LineageNoticeSurvivesStop => s.notices.extend(
                failed.notices[n0..]
                    .iter()
                    .copied()
                    .filter(|n| matches!(n, Notice::SessionLineage(_) | Notice::AgentLineage(_))),
            ),
            Mode::RecordSurvivesStop => s.records.extend(failed.records[r0..].iter().copied()),
            _ => {}
        }
        drop(s);
        match self.mode {
            Mode::StopAsRejected => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
            _ => res,
        }
    }
}

impl PrincipalInterruptedRevoke for Fake {
    fn revoke_principal_interrupted(
        &self,
        r: Recorded<PrincipalRevocation>,
        at: P,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (c, _) = r.into_parts();
        ready(self.interrupted(at, |stop| {
            self.revoke(c.principal().as_bytes(), None, true, true, c.at_ms(), stop)
        }))
    }
    fn revoke_principal_sessions_interrupted(
        &self,
        r: Recorded<PrincipalSessionsRevocation>,
        at: P,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (c, _) = r.into_parts();
        let keep = c.keep_session().map(key);
        ready(self.interrupted(at, |stop| {
            let p = c.principal().as_bytes();
            self.check_keep_idle(p, keep, c.at_ms())?;
            self.revoke(p, keep, false, true, c.at_ms(), stop)
        }))
    }
    fn revoke_credential_interrupted(
        &self,
        r: Recorded<CredentialRevocation>,
        at: P,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (c, _) = r.into_parts();
        ready(self.interrupted(at, |stop| self.credential_op(&c, stop)))
    }
}

impl PrincipalScopeSeed for Fake {
    fn seed_principal_scope(
        &self,
        fx: &PrincipalScopeFixture,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let res = (|| {
            let mut s = self.state.lock().map_err(|_| StoreError::Unknown)?;
            for who in 0..2 {
                let p = fx.principal(who).as_bytes().to_vec();
                for sid in fx.sessions(who).iter() {
                    let k = key(sid);
                    s.sessions.push((p.clone(), k, false));
                    s.times.push((k, SEEDED_TIMES));
                    s.idle_until.push((k, fx.at_ms() + SEEDED_IDLE_LEFT_MS));
                    s.lineages.push(Lineage {
                        principal: p.clone(),
                        owner: Owner::Session(k),
                        revoked: false,
                    });
                }
                let c = agent_key(fx.credential(who).as_bytes());
                s.credentials.push((p.clone(), c, false));
                let a = agent_key(fx.agent(who).as_bytes());
                s.agents.push((p.clone(), a, false));
                s.lineages.push(Lineage {
                    principal: p,
                    owner: Owner::Agent(a),
                    revoked: false,
                });
            }
            Ok(())
        })();
        ready(res)
    }
    fn revoke_session_mark_only(
        &self,
        fx: &PrincipalScopeFixture,
        who: usize,
        slot: usize,
        _at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.mark_session_only(&fx.sessions(who)[slot]))
    }
}

impl Fake {
    fn mark_session_only(&self, id: &SessionId) -> Result<(), StoreError> {
        let k = key(id);
        let mut s = self.state.lock().map_err(|_| StoreError::Unknown)?;
        match s.sessions.iter_mut().find(|e| e.1 == k) {
            Some(e) => {
                e.2 = true;
                Ok(())
            }
            None => Err(StoreError::Unknown),
        }
    }
}

impl PrincipalScopeReadBack for Fake {
    fn read_principal_scope(
        &self,
        fx: &PrincipalScopeFixture,
    ) -> impl Future<Output = Result<PrincipalScopeState, StoreError>> + Send {
        let res = (|| {
            let s = self.state.lock().map_err(|_| StoreError::Unknown)?;
            let mut out = PrincipalScopeState::default();
            for (who, slot_out) in out.who.iter_mut().enumerate() {
                let mut m = PrincipalScopeMarks::default();
                for (i, sid) in fx.sessions(who).iter().enumerate() {
                    let k = key(sid);
                    m.sessions[i] = s.sessions.iter().any(|e| e.1 == k && e.2);
                    m.session_lineages[i] = s
                        .lineages
                        .iter()
                        .any(|l| l.owner == Owner::Session(k) && l.revoked);
                }
                let a = agent_key(fx.agent(who).as_bytes());
                m.agent = s.agents.iter().any(|e| e.1 == a && e.2);
                m.agent_lineage = s
                    .lineages
                    .iter()
                    .any(|l| l.owner == Owner::Agent(a) && l.revoked);
                *slot_out = m;
            }
            Ok(out)
        })();
        ready(res)
    }
}

impl PrincipalNoticeSeed for Fake {
    fn seed_session_clients(
        &self,
        fx: &PrincipalScopeFixture,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let res = (|| {
            let mut s = self.state.lock().map_err(|_| StoreError::Unknown)?;
            for who in 0..2 {
                s.clients.extend(fx.sessions(who).iter().map(key));
            }
            Ok(())
        })();
        ready(res)
    }
}

impl PrincipalNoticeReadBack for Fake {
    fn count_principal_notices(
        &self,
        fx: &PrincipalScopeFixture,
        op_at_ms: i64,
    ) -> impl Future<Output = Result<PrincipalNoticeCounts, StoreError>> + Send {
        let res = (|| {
            let s = self.state.lock().map_err(|_| StoreError::Unknown)?;
            let n = |x: Notice| s.notices.iter().filter(|e| **e == x).count();
            let mut out = PrincipalNoticeCounts::default();
            for (who, slot_out) in out.who.iter_mut().enumerate() {
                let mut m = PrincipalNoticeMarks::default();
                for (i, sid) in fx.sessions(who).iter().enumerate() {
                    m.sessions[i] = n(Notice::Session(key(sid)));
                    m.session_lineages[i] = n(Notice::SessionLineage(key(sid)));
                }
                let a = agent_key(fx.agent(who).as_bytes());
                m.agent = n(Notice::Agent(a));
                m.agent_lineage = n(Notice::AgentLineage(a));
                *slot_out = m;
            }
            out.records = s.records.iter().filter(|t| **t == op_at_ms).count();
            Ok(out)
        })();
        ready(res)
    }
}

impl CredentialDeleteReadBack for Fake {
    fn read_credential_marks(
        &self,
        fx: &PrincipalScopeFixture,
    ) -> impl Future<Output = Result<[bool; 2], StoreError>> + Send {
        let res = (|| {
            let s = self.state.lock().map_err(|_| StoreError::Unknown)?;
            Ok([0, 1].map(|who| {
                let c = agent_key(fx.credential(who).as_bytes());
                s.credentials.iter().any(|e| e.1 == c && e.2)
            }))
        })();
        ready(res)
    }
}

impl CredentialDeleteSessionTimesReadBack for Fake {
    fn read_session_times(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<CredentialDeleteSessionTimes, StoreError>> + Send {
        let k = key(session);
        let res = (|| {
            let s = self.state.lock().map_err(|_| StoreError::Unknown)?;
            let found = s.times.iter().find(|e| e.0 == k);
            found.map(|e| e.1).ok_or(StoreError::Unknown)
        })();
        ready(res)
    }
}

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &principal_scope_cases(),
    ))
}

fn failed_ids(r: &TableRun) -> Vec<&'static str> {
    r.outcomes()
        .iter()
        .filter(|o| o.failure().is_some())
        .map(|o| o.id())
        .collect()
}

#[test]
fn correct_fake_passes_every_case() {
    let r = run(Mode::Correct);
    assert_eq!((r.executed(), r.failed()), (8, 0));
}

#[test]
fn no_lineages_is_caught() {
    let r = run(Mode::NoLineages);
    assert_eq!(r.failed(), 8);
}

#[test]
fn other_principal_lineages_are_caught() {
    let r = run(Mode::OtherPrincipalLineages);
    assert!(failed_ids(&r).contains(&"AUDB-47/principal-lineages"));
    assert!(failed_ids(&r).contains(&"AUDB-47/principal-sessions-lineages"));
}

#[test]
fn keep_session_lineage_is_caught() {
    let r = run(Mode::KeepLineage);
    assert_eq!(
        failed_ids(&r),
        vec![
            "AUDB-47/principal-sessions-lineages",
            "AUDB-47/credential-lineages"
        ]
    );
}

#[test]
fn skipped_revoked_owner_lineage_is_caught() {
    let r = run(Mode::SkipRevokedOwner);
    let failed = failed_ids(&r);
    assert!(failed.contains(&"AUDB-47/revoked-owner-lineage"));
    assert!(!failed.contains(&"AUDB-47/principal-sessions-lineages"));
}

#[test]
fn revoked_keep_session_lineage_is_caught() {
    let r = run(Mode::KeepRevokedLineage);
    assert!(failed_ids(&r).contains(&"AUDB-47/revoked-keep-lineage"));
}

#[test]
fn agent_registration_lineage_left_alone_is_caught() {
    let r = run(Mode::AgentKeepsLineage);
    assert_eq!(failed_ids(&r), vec!["AUDB-47/agent-lineage"]);
}

#[test]
fn session_revocation_leaving_lineage_is_caught() {
    let r = run(Mode::SessionKeepsLineage);
    assert_eq!(failed_ids(&r), vec!["AUDB-47/session-lineage"]);
}

#[test]
fn keep_idle_negative_controls_are_caught() {
    for mode in [
        Mode::RefusedAfterLineages,
        Mode::KeepIdleByIdOnly,
        Mode::RefusesWithoutKeep,
    ] {
        assert_eq!(
            failed_ids(&run(mode)),
            vec!["SESS-19/expired-keep-lineages"]
        );
    }
}

#[test]
fn credential_revocation_leaving_lineage_is_caught() {
    let r = run(Mode::CredentialKeepsLineage);
    assert_eq!(failed_ids(&r), vec!["AUDB-47/credential-lineages"]);
}

fn run_notice(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &principal_notice_cases(),
    ))
}

#[test]
fn correct_fake_passes_every_notice_case() {
    let r = run_notice(Mode::Correct);
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((r.executed(), r.failed()), (4, 0));
}

#[test]
fn missing_lineage_notices_are_caught() {
    let r = run_notice(Mode::NoLineageNotices);
    assert_eq!(
        failed_ids(&r),
        vec![
            "AUDB-47/principal-notices",
            "AUDB-47/principal-sessions-notices",
            "AUDB-47/revoked-owner-notices",
            "AUDB-47/revoked-keep-notices"
        ]
    );
}

#[test]
fn missing_session_notices_are_caught() {
    let r = run_notice(Mode::NoSessionNotices);
    assert!(failed_ids(&r).contains(&"AUDB-47/principal-sessions-notices"));
}

#[test]
fn keep_session_notice_is_caught() {
    let r = run_notice(Mode::KeepNotice);
    assert!(failed_ids(&r).contains(&"AUDB-47/principal-sessions-notices"));
}

#[test]
fn repeated_notices_on_second_call_are_caught() {
    let r = run_notice(Mode::RepeatNotices);
    assert!(failed_ids(&r).contains(&"AUDB-47/principal-notices"));
}

#[test]
fn missing_record_is_caught() {
    let r = run_notice(Mode::NoRecord);
    assert_eq!(r.failed(), 4);
}

#[test]
fn other_principal_notices_are_caught() {
    let r = run_notice(Mode::OtherPrincipalNotices);
    assert!(failed_ids(&r).contains(&"AUDB-47/principal-notices"));
}

#[test]
fn notice_for_already_revoked_session_is_caught() {
    let r = run_notice(Mode::MarkedSessionNotice);
    let failed = failed_ids(&r);
    assert!(failed.contains(&"AUDB-47/revoked-owner-notices"));
    assert!(!failed.contains(&"AUDB-47/principal-notices"));
}

fn run_delete(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &credential_delete_cases(),
    ))
}

#[test]
fn correct_fake_passes_every_credential_delete_case() {
    let r = run_delete(Mode::Correct);
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((r.executed(), r.failed()), (7, 0));
}

#[test]
fn credential_delete_negative_controls_are_caught() {
    let all = "AUDB-47/credential-delete-all-sessions";
    let twice = "AUDB-47/credential-delete-twice";
    let rejected = "AUDB-47/credential-delete-rejected";
    let keep = "AUDB-47/credential-delete-keep-session";
    let revoked = "AUDB-47/credential-delete-revoked-keep";
    let ended = "AUDB-47/credential-delete-revoked-session";
    let acting = "AUDB-47/credential-delete-acting-invalid";
    for (mode, must_fail, must_pass) in [
        (Mode::CredentialMarkOnly, vec![all], vec![rejected]),
        (Mode::CredentialSkipsMark, vec![all], vec![rejected]),
        (Mode::CredentialKeepsLineage, vec![all], vec![rejected]),
        (Mode::CredentialRevokesAgent, vec![all], vec![rejected]),
        (Mode::RejectedStillRevokes, vec![rejected], vec![all]),
        (Mode::CredentialRepeat, vec![twice], vec![all, rejected]),
        // 残す行があるときだけの拒否の欠けは、残す形を流す拒否と 2 回目が見つける。
        (
            Mode::KeptAcceptsOtherCredential,
            vec![rejected],
            vec![all, twice, keep],
        ),
        (
            Mode::KeptAcceptsUnknownCredential,
            vec![rejected],
            vec![all, twice, keep],
        ),
        (
            Mode::KeptAcceptsRevokedCredential,
            vec![twice],
            vec![all, rejected, keep],
        ),
        (
            Mode::OwnerKeepAcceptsOtherCredential,
            vec![rejected],
            vec![all, twice, keep],
        ),
        (
            Mode::KeptRejectionRevokes,
            vec![rejected],
            vec![all, twice, keep],
        ),
        (Mode::UnstoredKeepAccepts, vec![rejected, twice], vec![all]),
        (
            Mode::UnstoredKeepAcceptsRevoked,
            vec![twice],
            vec![all, rejected, keep, revoked],
        ),
        (
            Mode::ForeignKeepAcceptsRevoked,
            vec![twice],
            vec![all, rejected, keep, revoked],
        ),
        (
            Mode::ForeignKeepAcceptsUnknown,
            vec![rejected],
            vec![all, twice, keep, revoked],
        ),
        // 失効済みのセッションの系列を残す形。渡していない分だけ残すと、新しいケースだけが落ちる。
        (
            Mode::CredentialSkipsRevokedSession,
            vec![ended],
            vec![all, twice, rejected, keep, revoked],
        ),
        (Mode::SkipRevokedOwner, vec![ended], vec![all]),
        // 操作中への通知は、残す形を流すケースが見つける。
        (Mode::KeepNotice, vec![keep, twice], vec![all, rejected]),
        (Mode::KeepLineage, vec![keep], vec![all, rejected]),
        (Mode::NoSessionNotices, vec![all, keep], vec![rejected]),
        (Mode::NoLineageNotices, vec![all, keep], vec![rejected]),
        (Mode::NoRecord, vec![all, keep], vec![rejected]),
        // 時刻の変化は、残す形のケースだけが見つける。
        (
            Mode::KeptCreatedChanged,
            vec![keep],
            vec![all, twice, rejected, revoked],
        ),
        (
            Mode::KeptExpiryChanged,
            vec![keep],
            vec![all, twice, rejected, revoked],
        ),
        (
            Mode::KeepRevokedLineage,
            vec![revoked],
            vec![all, keep, rejected],
        ),
        // 操作中のセッションの条件を見ない・一部だけ見る・拒否して一部を書く形。
        (Mode::ActingIgnored, vec![acting], vec![all, keep]),
        (Mode::ActingUnstoredPasses, vec![acting], vec![all, keep]),
        (Mode::ActingForeignPasses, vec![acting], vec![all, keep]),
        (Mode::ActingRevokedPasses, vec![acting], vec![all, keep]),
        (Mode::ActingExpiredPasses, vec![acting], vec![all, keep]),
        (Mode::ActingRefusalRevokes, vec![acting], vec![all, keep]),
    ] {
        let r = run_delete(mode);
        let failed = failed_ids(&r);
        for id in must_fail {
            assert!(failed.contains(&id), "negative control missed");
        }
        for id in must_pass {
            assert!(!failed.contains(&id), "negative control hit wrong case");
        }
    }
}

fn run_injection(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &principal_injection_cases(),
    ))
}

const INJ_PRINCIPAL: &str = "AUDB-47/principal-injection";
const INJ_SESSIONS: &str = "AUDB-47/principal-sessions-injection";
const INJ_CREDENTIAL: &str = "AUDB-47/credential-delete-injection";

#[test]
fn correct_fake_passes_every_injection_case() {
    let r = run_injection(Mode::Correct);
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((r.executed(), r.failed()), (3, 0));
}

#[test]
fn partial_writes_at_each_stage_are_caught() {
    for (at, want) in [
        (P::AfterCredentialMark, vec![INJ_CREDENTIAL]),
        (
            P::AfterSessions,
            vec![INJ_PRINCIPAL, INJ_SESSIONS, INJ_CREDENTIAL],
        ),
        (P::AfterAgents, vec![INJ_PRINCIPAL]),
        (
            P::AfterLineages,
            vec![INJ_PRINCIPAL, INJ_SESSIONS, INJ_CREDENTIAL],
        ),
        (
            P::AfterRecord,
            vec![INJ_PRINCIPAL, INJ_SESSIONS, INJ_CREDENTIAL],
        ),
        (
            P::AfterNotice,
            vec![INJ_PRINCIPAL, INJ_SESSIONS, INJ_CREDENTIAL],
        ),
    ] {
        let r = run_injection(Mode::PartialAt(at));
        assert_eq!(failed_ids(&r), want, "partial point not caught");
    }
}

#[test]
fn ignored_stop_is_caught() {
    assert_eq!(run_injection(Mode::IgnoresStop).failed(), 3);
}

#[test]
fn stop_reported_as_rejection_is_caught() {
    assert_eq!(run_injection(Mode::StopAsRejected).failed(), 3);
}

fn run_notice_only(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &principal_notice_only_cases(),
    ))
}

fn failure_of<'a>(r: &'a TableRun, id: &str) -> Option<&'a str> {
    r.outcomes()
        .iter()
        .find(|o| o.id() == id)
        .and_then(|o| o.failure())
}

const NO_PRINCIPAL: &str = "AUDB-47/notice-only-principal";
const NO_SESSIONS: &str = "AUDB-47/notice-only-principal-sessions";
const NO_CREDENTIAL: &str = "AUDB-47/notice-only-credential-delete";
const NO_REJECTED: &str = "AUDB-47/notice-only-rejected";

#[test]
fn correct_fake_passes_every_notice_only_case() {
    let r = run_notice_only(Mode::Correct);
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((r.executed(), r.failed()), (4, 0));
}

#[test]
fn notice_surviving_a_stop_is_caught_on_every_operation() {
    for (mode, what) in [
        (Mode::NoticeSurvivesStop, "notice without revoke"),
        (Mode::LineageNoticeSurvivesStop, "notice without revoke"),
        (Mode::RecordSurvivesStop, "record without revoke"),
    ] {
        let r = run_notice_only(mode);
        for id in [NO_PRINCIPAL, NO_SESSIONS, NO_CREDENTIAL] {
            let f = failure_of(&r, id);
            assert!(f.is_some_and(|m| m.contains(what)), "survivor not caught");
        }
        assert_eq!(failure_of(&r, NO_REJECTED), None);
    }
}

#[test]
fn notices_on_rejected_calls_are_caught() {
    for mode in [Mode::RejectedStillNotices, Mode::RejectedStillRecords] {
        let r = run_notice_only(mode);
        assert_eq!(failed_ids(&r), vec![NO_REJECTED]);
    }
}

#[test]
fn notice_to_unrevoked_target_is_caught_on_redo() {
    for mode in [
        Mode::KeepNotice,
        Mode::OtherPrincipalNotices,
        Mode::MarkedSessionNotice,
    ] {
        let r = run_notice_only(mode);
        assert!(r.failed() > 0, "notice to unrevoked target not caught");
    }
}

#[test]
fn partial_revoke_is_not_misread_as_notice_only() {
    // 失効だけが残る形は 6/8 の担当。通知だけとは分類しない。
    // 認証手段の口は印が残り呼び直しが拒否される（6/8 の表でも同じ）ので、理由が「失効の失敗」であることだけを見る。
    let r = run_notice_only(Mode::PartialAt(P::AfterSessions));
    assert_eq!(failed_ids(&r), vec![NO_CREDENTIAL]);
    let f = failure_of(&r, NO_CREDENTIAL).unwrap_or_default();
    assert!(f.ends_with("revoke failed"), "misread as notice-only");
}

// 8/8: 5 つの表を一式で流す。
const SUITE_IDS: [&str; 26] = [
    "AUDB-47/principal-lineages",
    "AUDB-47/principal-sessions-lineages",
    "AUDB-47/revoked-owner-lineage",
    "AUDB-47/revoked-keep-lineage",
    "AUDB-47/agent-lineage",
    "AUDB-47/session-lineage",
    "AUDB-47/credential-lineages",
    "SESS-19/expired-keep-lineages",
    "AUDB-47/principal-notices",
    "AUDB-47/principal-sessions-notices",
    "AUDB-47/revoked-owner-notices",
    "AUDB-47/revoked-keep-notices",
    "AUDB-47/credential-delete-all-sessions",
    "AUDB-47/credential-delete-twice",
    "AUDB-47/credential-delete-rejected",
    "AUDB-47/credential-delete-keep-session",
    "AUDB-47/credential-delete-revoked-keep",
    "AUDB-47/credential-delete-revoked-session",
    "AUDB-47/credential-delete-acting-invalid",
    "AUDB-47/principal-injection",
    "AUDB-47/principal-sessions-injection",
    "AUDB-47/credential-delete-injection",
    "AUDB-47/notice-only-principal",
    "AUDB-47/notice-only-principal-sessions",
    "AUDB-47/notice-only-credential-delete",
    "AUDB-47/notice-only-rejected",
];

/// 5 つの表を順に流し、ケースごとの不合格 ID を集める。各 ID がちょうど 1 回流れたことを確かめる（AUDB-6）。
fn run_suite(mode: Mode) -> Vec<&'static str> {
    let reports = [
        run(mode),
        run_notice(mode),
        run_delete(mode),
        run_injection(mode),
        run_notice_only(mode),
    ];
    for id in SUITE_IDS {
        let n = reports
            .iter()
            .flat_map(|r| r.outcomes().iter())
            .filter(|o| o.id() == id)
            .count();
        assert_eq!(n, 1, "case {id} not executed exactly once");
    }
    let executed: usize = reports.iter().map(TableRun::executed).sum();
    assert_eq!(executed, SUITE_IDS.len(), "unexpected extra cases");
    reports.iter().flat_map(failed_ids).collect()
}

#[test]
fn principal_revocation_suite_runs_every_case_and_passes() {
    assert_eq!(run_suite(Mode::Correct), Vec::<&str>::new());
}

#[test]
fn principal_revocation_suite_reports_failures() {
    // 一式の入口が不合格を握りつぶさない。
    let failed = run_suite(Mode::NoticeSurvivesStop);
    assert!(failed.contains(&NO_PRINCIPAL), "suite hid a failure");
}
