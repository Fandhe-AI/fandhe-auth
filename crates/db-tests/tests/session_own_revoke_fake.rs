//! 個別失効のケース（`own_session_revocation_cases` と件数の `own_session_revocation_effect_cases`）を、
//! 試験専用の偽の実装で確かめる（TASK-231。SESS-29・LIFE-29）。
//! 陰性対照は、本人を見ない・操作中のセッションを見ない・識別子を捨てる・重複を受ける・未対応・確認と失効を分けた実装・
//! `Retryable` を返して反映する実装・負けた側が記録や通知を残す実装と、件数の欠け・余分（通知・記録・系列・拒否での
//! 書き込み・負けた側の書き込み）。
//! 競合の負けた側に何も書かず `Retryable` を返す原子的な実装と、値の入れ替えで `SessionId` が変わらない実装は、
//! 陽性対照として全ケースを通る。
//! 偽の実装はメモリ実装でも DB の実装でもない。合格は組込み先の合格にも確定にも数えない（ACPT-7）。

mod idle_fake;

use fandhe_auth_core::db_contract::{
    AgentRegistrationRevocation, AuthenticatedSession, CredentialRevocation, LeasedOutboxNotice,
    OutboxEntryId, OutboxSenderId, OwnSessionRevocation, OwnSessionRevoked, PresentedSession,
    PrincipalId, PrincipalRevocation, PrincipalSessionSummary, PrincipalSessionsRevocation,
    Recorded, Rejection, RevocationStore, SessionAuthentication, SessionId,
    SessionOriginRevocation, SessionReauthentication, SessionRecord, SessionRenewal,
    SessionRevocation, SessionScope, SessionScopeAssignment, SessionStore, SessionTouchInterval,
    SessionTouchOutcome, SessionValueHash, StoreError,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::contract::acting_change::{InterleavedOperation, InterleavedOutcome};
use fandhe_auth_db_tests::contract::session::{
    OwnRevocationInterleavedChange, SessionLineageSeed, SessionNoticeTargetSeed,
    SessionRecoveryScopeSeed, SessionRevocationEffects, SessionRevocationReadBack,
    SessionValueHashSource,
};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use fandhe_auth_secret::SecretString;
use idle_fake::{IDLE_FAULTS, Idle, IdleClock};
use std::future::{Future, ready};
use std::hash::{DefaultHasher, Hasher};
use std::num::NonZeroU32;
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

#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    Correct,
    IgnoresOwner,
    IgnoresCurrent,
    DropsHandle,
    AcceptsDuplicateHandle,
    Unsupported,
    /// 操作中の条件を読んでから、別の操作で失効させる。
    SplitsCheckAndRevoke,
    /// 原子的だが、競合で条件が崩れた側には何も書かず `Retryable` を返す。
    RetryableOnConflict,
    /// 競合で条件が崩れた側も失効させてから `Retryable` を返す。
    AppliesThenRetryable,
    /// 値の入れ替えをまたいで `SessionId` を変えない（陽性対照）。
    StableIdAcrossRenewal,
    /// 競合で負けた側が、失効させず記録だけを書いて `Retryable` を返す。
    RecordsThenRetryable,
    /// 競合で負けた側が、失効させず通知だけを書いて `Retryable` を返す。
    NotifiesThenRetryable,
    /// 競合で負けた側が、失効させず通知だけを書いて拒否を返す。
    NotifiesThenRefuses,
    /// 通知を書かない。
    NoNotice,
    /// 失効の記録を書かない。
    NoRecord,
    /// 系列を失効させない。
    KeepsLineage,
    /// 本人の全行の系列を失効させる。
    RevokesAllLineages,
    /// 通知を 2 件書く。
    DoubleNotice,
    /// 拒否でも記録を書く。
    RecordsRefusal,
    /// 拒否でも通知を積む。
    NoticesRefusal,
    /// 対象が失効済みで負けた呼び出しも、記録と通知を書く。
    LoserWrites,
    /// 1 件の失効の、操作中のセッションの無操作の期限だけを壊す。
    Idle(Idle),
    /// 1 件の失効で、失効させられる側にも無操作の期限を求める。
    TargetIdle,
    /// 1 件の失効が、無操作の期限の拒否をしつつ対象を失効させる。
    RevokesOnIdleRefusal,
    /// 他の端末の失効の、操作中のセッションの無操作の期限だけを壊す。
    OthersIdle(Idle),
    /// 他の端末の失効が、無操作の期限が切れた対象を残す。
    OthersTargetIdle,
    /// 他の端末の失効が、拒否しつつ 1 件を失効させる。
    OthersRevokesOnRefusal,
    /// 他の端末の失効が、拒否しつつ記録を書く。
    OthersRecordsRefusal,
    /// 他の端末の失効が、拒否しつつ通知を積む。
    OthersNoticesRefusal,
    /// 他の端末の失効が、残す行の絶対期限を見ない。
    OthersIgnoresAbsolute,
    /// 他の端末の失効が、残す行の絶対期限のちょうどを通す。
    OthersAcceptsExactDeadline,
    /// 他の端末の失効が、復旧用のスコープの残す行を通す。
    OthersAcceptsRecovery,
    /// 他の端末の失効が、スコープ未保存の残す行を通す。
    OthersAcceptsUnassigned,
    /// 残す行を識別子だけで引き、失効済みや他の本人の行でも拒否する。
    OthersRefusesDeadOrForeignKeep,
    /// 絶対期限かスコープで拒否しつつ、対象を 1 件失効させる。
    OthersRevokesOnValidityRefusal,
    /// 絶対期限かスコープで拒否しつつ、記録を書く。
    OthersRecordsValidityRefusal,
    /// 残す行が無い呼び出しにも条件を当てる。
    OthersAppliesToNone,
    /// 失効させられる側にも絶対期限とスコープの条件を足す。
    OthersTargetValidity,
}

struct Row {
    id: SessionId,
    hash: SessionValueHash,
    principal: Vec<u8>,
    expires: i64,
    revoked: bool,
    scope: Option<SessionScope>,
    handle: Option<SecretString>,
    revoked_at: Option<i64>,
    idle: IdleClock,
    /// 通知の宛先の件数と、書いた通知の件数。
    targets: usize,
    notices: usize,
    /// 系列の失効の印（系列が無ければ `None`）。
    lineage: Option<bool>,
}

struct Fake {
    mode: Mode,
    rows: Mutex<Vec<Row>>,
    /// 失効の記録の時刻。
    records: Mutex<Vec<i64>>,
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

/// 値に対応する `SessionId`（偽の実装の中の対応づけ）。
fn id_of(hash: &SessionValueHash) -> SessionId {
    SessionId::new(
        hash.expose()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
    )
    .expect("id")
}

fn unknown<T: Send>() -> impl Future<Output = Result<T, StoreError>> + Send {
    ready(Err(StoreError::Unknown))
}

fn same(stored: Option<&SecretString>, text: &str) -> bool {
    stored.is_some_and(|h| h.expose() == text)
}

fn refused() -> StoreError {
    StoreError::Rejected(Rejection::AlreadyConsumed)
}

impl Fake {
    /// 識別子の重複を見て行を足す。
    fn add(&self, rows: &mut Vec<Row>, r: &SessionRecord) -> Result<(), StoreError> {
        let handle = r
            .handle()
            .filter(|_| self.mode != Mode::DropsHandle)
            .map(|h| SecretString::new(h.as_str().to_owned()));
        let duplicate = handle
            .as_ref()
            .is_some_and(|h| rows.iter().any(|x| same(x.handle.as_ref(), h.expose())));
        if duplicate && self.mode != Mode::AcceptsDuplicateHandle {
            return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        }
        rows.push(Row {
            id: id_of(&SessionValueHash::new(r.value_hash().expose())),
            hash: SessionValueHash::new(r.value_hash().expose()),
            principal: r.principal().as_bytes().to_vec(),
            expires: r.expires_at_ms(),
            revoked: false,
            scope: None,
            handle,
            revoked_at: None,
            idle: IdleClock::new(r.idle_timeout_ms(), r.last_active_at_ms()),
            targets: 0,
            notices: 0,
            lineage: None,
        });
        Ok(())
    }

    /// 操作中のセッションの条件（本人・未失効・期限内・通常のスコープ）。
    fn current_holds(&self, rows: &[Row], change: &OwnSessionRevocation) -> bool {
        rows.iter().any(|x| {
            x.id.expose() == change.current().expose()
                && x.principal == change.principal().as_bytes()
                && !x.revoked
                && change.at_ms() < x.expires
                && x.scope == Some(SessionScope::Standard)
                && x.idle.clone().admits(self.acting_fault(), change.at_ms())
        })
    }

    fn acting_fault(&self) -> Idle {
        match self.mode {
            Mode::Idle(idle) => idle,
            _ => Idle::Checked,
        }
    }

    /// 他の端末の失効の、残す行の絶対期限とスコープの条件を満たさないか。
    fn keep_invalid(&self, x: &Row, at_ms: i64) -> bool {
        let expired = match self.mode {
            Mode::OthersIgnoresAbsolute => false,
            Mode::OthersAcceptsExactDeadline => at_ms > x.expires,
            _ => at_ms >= x.expires,
        };
        let scope = match x.scope {
            Some(SessionScope::Standard) => false,
            Some(SessionScope::RecoveryPasskeyRegistration) => {
                self.mode != Mode::OthersAcceptsRecovery
            }
            None => self.mode != Mode::OthersAcceptsUnassigned,
            Some(_) => true,
        };
        expired || scope
    }

    /// 本人の他の全行の失効。残す行が未失効で、無操作の期限切れ・絶対期限切れ・通常でないスコープなら拒否する。
    fn revoke_others(&self, change: &PrincipalSessionsRevocation) -> Result<(), StoreError> {
        let principal = change.principal().as_bytes();
        let at_ms = change.at_ms();
        let keep = change.keep_session().map(SessionId::expose);
        let fault = match self.mode {
            Mode::OthersIdle(idle) => idle,
            _ => Idle::Checked,
        };
        let mut rows = self.rows.lock().unwrap();
        if !rows.iter().any(|x| x.principal == principal) {
            return Err(refused());
        }
        let by_id_only = self.mode == Mode::OthersRefusesDeadOrForeignKeep;
        let invalid = match keep {
            Some(_) => rows.iter().any(|x| {
                Some(x.id.expose()) == keep
                    && (by_id_only || (x.principal == principal && !x.revoked))
                    && self.keep_invalid(x, at_ms)
            }),
            None => {
                self.mode == Mode::OthersAppliesToNone
                    && rows.iter().any(|x| {
                        x.principal == principal && !x.revoked && self.keep_invalid(x, at_ms)
                    })
            }
        };
        let expired = rows
            .iter_mut()
            .find(|x| Some(x.id.expose()) == keep && x.principal == principal && !x.revoked)
            .is_some_and(|x| !x.idle.admits(fault, at_ms));
        let others: Vec<usize> = (0..rows.len())
            .filter(|&i| {
                let x = &rows[i];
                x.principal == principal && !x.revoked && Some(x.id.expose()) != keep
            })
            .collect();
        if expired {
            match self.mode {
                Mode::OthersRevokesOnRefusal => {
                    if let Some(&i) = others.first() {
                        rows[i].revoked = true;
                        rows[i].revoked_at = Some(at_ms);
                    }
                }
                Mode::OthersRecordsRefusal => self.records.lock().unwrap().push(at_ms),
                Mode::OthersNoticesRefusal => {
                    for &i in &others {
                        rows[i].notices += rows[i].targets;
                    }
                }
                _ => {}
            }
            return Err(refused());
        }
        if invalid {
            match self.mode {
                Mode::OthersRevokesOnValidityRefusal => {
                    if let Some(&i) = others.first() {
                        rows[i].revoked = true;
                        rows[i].revoked_at = Some(at_ms);
                    }
                }
                Mode::OthersRecordsValidityRefusal => self.records.lock().unwrap().push(at_ms),
                _ => {}
            }
            return Err(refused());
        }
        for i in others {
            // スコープ未保存の対象は前からのケースが見るので、期限切れと復旧用だけを飛ばす。
            if self.mode == Mode::OthersTargetValidity
                && (at_ms >= rows[i].expires
                    || rows[i].scope == Some(SessionScope::RecoveryPasskeyRegistration))
            {
                continue;
            }
            if self.mode == Mode::OthersTargetIdle
                && !rows[i].idle.clone().admits(Idle::Checked, at_ms)
            {
                continue;
            }
            rows[i].revoked = true;
            rows[i].revoked_at = Some(at_ms);
            self.write_effects(&mut rows, i, at_ms);
        }
        Ok(())
    }

    /// 失効した行の記録・通知・系列の失効を書く。
    fn write_effects(&self, rows: &mut [Row], index: usize, at_ms: i64) {
        if self.mode != Mode::NoRecord {
            self.records.lock().unwrap().push(at_ms);
        }
        let principal = rows[index].principal.clone();
        for (i, x) in rows.iter_mut().enumerate() {
            let all = self.mode == Mode::RevokesAllLineages && x.principal == principal;
            if (i == index && self.mode != Mode::KeepsLineage) || all {
                x.lineage = x.lineage.map(|_| true);
            }
        }
        rows[index].notices += match self.mode {
            Mode::NoNotice => 0,
            Mode::DoubleNotice => 2 * rows[index].targets,
            _ => rows[index].targets,
        };
    }

    /// 拒否した呼び出しで書いてしまう陰性対照。
    fn write_on_refusal(&self, rows: &mut [Row], change: &OwnSessionRevocation) {
        let at_ms = change.at_ms();
        let target = rows
            .iter_mut()
            .find(|x| same(x.handle.as_ref(), change.handle().as_str()));
        match (self.mode, target) {
            (Mode::RecordsRefusal, _) => self.records.lock().unwrap().push(at_ms),
            (Mode::NoticesRefusal, Some(x)) => x.notices += x.targets,
            (Mode::LoserWrites, Some(x)) if x.revoked => {
                x.notices += x.targets;
                self.records.lock().unwrap().push(at_ms);
            }
            _ => {}
        }
    }

    /// 対象を失効させる。操作中の条件は見ない。
    fn revoke_target(
        &self,
        rows: &mut [Row],
        change: &OwnSessionRevocation,
    ) -> Result<OwnSessionRevoked, StoreError> {
        let principal = change.principal().as_bytes();
        let current = change.current().expose();
        let index = rows
            .iter()
            .position(|x| {
                (x.principal == principal || self.mode == Mode::IgnoresOwner)
                    && !x.revoked
                    && same(x.handle.as_ref(), change.handle().as_str())
            })
            .ok_or_else(refused)?;
        if self.mode == Mode::TargetIdle
            && !rows[index]
                .idle
                .clone()
                .admits(Idle::Checked, change.at_ms())
        {
            return Err(refused());
        }
        rows[index].revoked = true;
        rows[index].revoked_at = Some(change.at_ms());
        self.write_effects(rows, index, change.at_ms());
        Ok(if rows[index].id.expose() == current {
            OwnSessionRevoked::Current
        } else {
            OwnSessionRevoked::Other
        })
    }

    /// 条件の確認と失効を 1 回のロックで行う。
    fn revoke_own(&self, change: &OwnSessionRevocation) -> Result<OwnSessionRevoked, StoreError> {
        if self.mode == Mode::Unsupported {
            return Err(StoreError::Unknown);
        }
        let mut rows = self.rows.lock().unwrap();
        let out = if !self.current_holds(&rows, change) && self.mode != Mode::IgnoresCurrent {
            Err(refused())
        } else {
            self.revoke_target(&mut rows, change)
        };
        if out.is_err() {
            let current = change.current().expose();
            let mut idle_refusal = false;
            if let Some(x) = rows.iter_mut().find(|x| x.id.expose() == current) {
                idle_refusal = !x.idle.admits(self.acting_fault(), change.at_ms());
            }
            if idle_refusal && self.mode == Mode::RevokesOnIdleRefusal {
                let _ = self.revoke_target(&mut rows, change);
            }
            self.write_on_refusal(&mut rows, change);
        }
        out
    }

    /// 失効させずに、記録か通知だけを書く（`Mode` による）。
    fn leak(&self, rows: &mut [Row], change: &OwnSessionRevocation) {
        if self.mode == Mode::RecordsThenRetryable {
            self.records.lock().unwrap().push(change.at_ms());
        }
        if matches!(
            self.mode,
            Mode::NotifiesThenRetryable | Mode::NotifiesThenRefuses
        ) && let Some(x) = rows
            .iter_mut()
            .find(|x| same(x.handle.as_ref(), change.handle().as_str()))
        {
            x.notices += 1;
        }
    }

    /// 条件を読み、順を譲ってから、条件を見直さずに失効させる。
    async fn revoke_own_split(
        &self,
        change: &OwnSessionRevocation,
    ) -> Result<OwnSessionRevoked, StoreError> {
        let holds = self.current_holds(&self.rows.lock().unwrap(), change);
        yield_once().await;
        if !holds {
            return Err(refused());
        }
        self.revoke_target(&mut self.rows.lock().unwrap(), change)
    }

    /// 条件の読み取りと失効の間に `change` を挟む。分けた実装は見直さず、ほかは 1 回のロックで見直して失効させる。
    async fn revoke_own_interleaved(
        &self,
        change: &OwnSessionRevocation,
        interleaved: InterleavedOperation<'_>,
    ) -> Result<InterleavedOutcome<OwnSessionRevoked>, StoreError> {
        let held = self.current_holds(&self.rows.lock().unwrap(), change);
        interleaved.await?;
        let outcome = match self.mode {
            Mode::SplitsCheckAndRevoke if !held => Err(refused()),
            Mode::SplitsCheckAndRevoke => {
                self.revoke_target(&mut self.rows.lock().unwrap(), change)
            }
            Mode::RetryableOnConflict
            | Mode::AppliesThenRetryable
            | Mode::RecordsThenRetryable
            | Mode::NotifiesThenRetryable
            | Mode::NotifiesThenRefuses => {
                let mut rows = self.rows.lock().unwrap();
                if !held {
                    Err(refused())
                } else if self.current_holds(&rows, change) {
                    self.revoke_target(&mut rows, change)
                } else {
                    if self.mode == Mode::AppliesThenRetryable {
                        self.revoke_target(&mut rows, change)?;
                    }
                    self.leak(&mut rows, change);
                    if self.mode == Mode::NotifiesThenRefuses {
                        Err(refused())
                    } else {
                        Err(StoreError::Retryable)
                    }
                }
            }
            _ => self.revoke_own(change),
        };
        Ok(InterleavedOutcome {
            change_committed_first: true,
            outcome,
        })
    }

    /// 条件を読み、順を譲ってから、失効と同じロックの中で条件を見直す。崩れていれば競合として `Retryable`。
    async fn revoke_own_conflicting(
        &self,
        change: &OwnSessionRevocation,
    ) -> Result<OwnSessionRevoked, StoreError> {
        let held = self.current_holds(&self.rows.lock().unwrap(), change);
        yield_once().await;
        if !held {
            return Err(refused());
        }
        let mut rows = self.rows.lock().unwrap();
        if self.current_holds(&rows, change) {
            return self.revoke_target(&mut rows, change);
        }
        if self.mode == Mode::AppliesThenRetryable {
            self.revoke_target(&mut rows, change)?;
        }
        Err(StoreError::Retryable)
    }
}

/// 1 回だけ順を譲る。
fn yield_once() -> impl Future<Output = ()> + Send {
    let mut yielded = false;
    std::future::poll_fn(move |cx| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
}

impl SessionRecoveryScopeSeed for Fake {
    async fn seed_recovery_scope(&self, session: &SessionId) -> Result<(), StoreError> {
        let mut rows = self.rows.lock().unwrap();
        let row = rows
            .iter_mut()
            .find(|x| x.id.expose() == session.expose() && !x.revoked && x.scope.is_none())
            .ok_or(StoreError::Unknown)?;
        row.scope = Some(SessionScope::RecoveryPasskeyRegistration);
        Ok(())
    }
}

impl SessionValueHashSource for Fake {
    fn session_value_hash(&self, presented: &PresentedSession) -> SessionValueHash {
        fake_hash(presented)
    }
}

impl SessionStore for Fake {
    fn insert_session(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, _) = record.into_parts();
        ready(self.add(&mut self.rows.lock().unwrap(), &r))
    }

    fn rotate_session_with_notice(
        &self,
        presented: &PresentedSession,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let old = fake_hash(presented).expose();
        let (r, _) = record.into_parts();
        let mut rows = self.rows.lock().unwrap();
        let added = self.add(&mut rows, &r);
        if added.is_ok() {
            for x in rows.iter_mut().filter(|x| x.hash.expose() == old) {
                x.revoked = true;
            }
        }
        ready(added)
    }

    fn renew_session_value(
        &self,
        presented: &PresentedSession,
        renewal: Recorded<SessionRenewal>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let old = fake_hash(presented).expose();
        let (change, _) = renewal.into_parts();
        let mut rows = self.rows.lock().unwrap();
        let out = match rows
            .iter_mut()
            .find(|x| x.hash.expose() == old && !x.revoked)
        {
            Some(x) => {
                x.hash = SessionValueHash::new(change.value_hash().expose());
                if self.mode != Mode::StableIdAcrossRenewal {
                    x.id = id_of(&x.hash);
                }
                Ok(())
            }
            None => Err(StoreError::Rejected(Rejection::Expired)),
        };
        ready(out)
    }

    fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        let want = fake_hash(presented).expose();
        let found = self
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|x| x.hash.expose() == want && !x.revoked && now_ms < x.expires)
            .and_then(|x| {
                Some(AuthenticatedSession::new(
                    x.id.clone(),
                    PrincipalId::new(x.principal.clone())?,
                ))
            });
        ready(Ok(found))
    }

    fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (a, _) = assignment.into_parts();
        for x in self.rows.lock().unwrap().iter_mut() {
            if x.id.expose() == a.id().expose() {
                x.scope = Some(a.scope());
            }
        }
        ready(Ok(()))
    }

    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        for x in self.rows.lock().unwrap().iter_mut() {
            if x.id.expose() == change.id().expose() {
                x.revoked = true;
                x.revoked_at = Some(change.at_ms());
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
        let got = self.with_row(id, |x| {
            if x.idle.touch(now_ms, interval.as_millis()) {
                SessionTouchOutcome::Recorded
            } else {
                SessionTouchOutcome::Thinned
            }
        });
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
        let rows = self.rows.lock().unwrap();
        let found = rows
            .iter()
            .find(|x| x.id.expose() == id.expose() && !x.revoked && now_ms < x.expires)
            .map(|x| SessionAuthentication::new(None, x.scope));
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

impl RevocationStore for Fake {
    fn revoke_own_session_with_notice(
        &self,
        revocation: Recorded<OwnSessionRevocation>,
    ) -> impl Future<Output = Result<OwnSessionRevoked, StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        async move {
            match self.mode {
                Mode::SplitsCheckAndRevoke => self.revoke_own_split(&change).await,
                Mode::RetryableOnConflict
                | Mode::AppliesThenRetryable
                | Mode::RecordsThenRetryable
                | Mode::NotifiesThenRetryable => self.revoke_own_conflicting(&change).await,
                _ => self.revoke_own(&change),
            }
        }
    }

    fn lease_outbox_notice(
        &self,
        _: &OutboxSenderId,
        _: i64,
        _: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        unknown()
    }
    fn complete_outbox_notice(
        &self,
        _: &OutboxEntryId,
        _: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        unknown()
    }
    fn revoke_session_with_notice(
        &self,
        _: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unknown()
    }
    fn revoke_principal_with_notice(
        &self,
        _: Recorded<PrincipalRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unknown()
    }
    fn revoke_principal_sessions_with_notice(
        &self,
        revocation: Recorded<PrincipalSessionsRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        let out = if self.mode == Mode::Unsupported {
            Err(StoreError::Unknown)
        } else {
            self.revoke_others(&change)
        };
        ready(out)
    }
    fn revoke_credential_with_notice(
        &self,
        _: Recorded<CredentialRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unknown()
    }
    fn revoke_agent_registration_with_notice(
        &self,
        _: Recorded<AgentRegistrationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unknown()
    }
}

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            rows: Mutex::default(),
            records: Mutex::default(),
        }
    }

    /// `id` の行を変える。無ければ `Unknown`。
    fn with_row<T>(&self, id: &SessionId, f: impl FnOnce(&mut Row) -> T) -> Result<T, StoreError> {
        let mut rows = self.rows.lock().unwrap();
        let row = rows.iter_mut().find(|x| x.id.expose() == id.expose());
        row.map(f).ok_or(StoreError::Unknown)
    }
}

impl SessionNoticeTargetSeed for Fake {
    fn seed_notice_target(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.with_row(session, |x| x.targets += 1))
    }
}

impl SessionLineageSeed for Fake {
    fn seed_lineage_credential(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.with_row(session, |x| x.lineage = Some(false)))
    }

    fn lineage_credential_revoked(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        ready(
            self.with_row(session, |x| x.lineage)
                .and_then(|l| l.ok_or(StoreError::Unknown)),
        )
    }
}

impl SessionRevocationReadBack for Fake {
    fn revocation_effects(
        &self,
        sessions: &[SessionId],
        at_ms: i64,
    ) -> impl Future<Output = Result<SessionRevocationEffects, StoreError>> + Send {
        let mut notices = 0;
        let mut revoked_at = Vec::new();
        for id in sessions {
            let row = self.with_row(id, |x| (x.notices, x.revoked_at));
            let (n, at) = row.expect("seeded row");
            notices += n;
            revoked_at.push(at);
        }
        let records = self.records.lock().unwrap();
        ready(Ok(SessionRevocationEffects {
            records: records.iter().filter(|&&t| t == at_ms).count(),
            notices,
            revoked_at,
        }))
    }
}

impl OwnRevocationInterleavedChange for Fake {
    async fn revoke_own_session_with_interleaved_change<'a>(
        &'a self,
        revocation: Recorded<OwnSessionRevocation>,
        change: InterleavedOperation<'a>,
    ) -> Result<InterleavedOutcome<OwnSessionRevoked>, StoreError> {
        let (target, _) = revocation.into_parts();
        self.revoke_own_interleaved(&target, change).await
    }
}

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &contract::session::own_session_revocation_cases(),
    ))
}

/// 件数の表で不合格になったケースの位置（表の順）。
fn effects_failed_at(mode: Mode) -> Vec<usize> {
    let r = block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &contract::session::own_session_revocation_effect_cases(),
    ));
    assert_eq!(r.executed(), 3, "0 件や欠けを合格と読まない（AUDB-6）");
    r.outcomes()
        .iter()
        .enumerate()
        .filter(|(_, o)| o.failure().is_some())
        .map(|(i, _)| i)
        .collect()
}

/// 不合格になったケースの位置（表の順）。
fn failed_at(mode: Mode) -> Vec<usize> {
    let r = run(mode);
    assert_eq!(r.executed(), 12, "0 件や欠けを合格と読まない（AUDB-6）");
    r.outcomes()
        .iter()
        .enumerate()
        .filter(|(_, o)| o.failure().is_some())
        .map(|(i, _)| i)
        .collect()
}

#[test]
fn correct_store_passes_all_cases() {
    assert_eq!(failed_at(Mode::Correct), Vec::<usize>::new());
}

#[test]
fn ignoring_the_owner_is_detected() {
    assert_eq!(failed_at(Mode::IgnoresOwner), vec![3]);
}

#[test]
fn ignoring_the_current_session_is_detected() {
    assert_eq!(failed_at(Mode::IgnoresCurrent), vec![4, 5, 6, 7, 8, 9]);
}

#[test]
fn dropping_the_handle_is_detected() {
    assert_eq!(failed_at(Mode::DropsHandle), vec![0, 1, 2, 4, 6, 7, 8, 9]);
}

#[test]
fn accepting_a_duplicate_handle_is_detected() {
    assert_eq!(failed_at(Mode::AcceptsDuplicateHandle), vec![1, 2]);
}

// 失効させずに記録・通知だけを残す `Retryable`・拒否は、挟むケースの読み返しで落ちる。
#[test]
fn a_refusal_that_leaves_records_or_notices_is_detected() {
    assert_eq!(failed_at(Mode::RecordsThenRetryable), vec![7, 8]);
    assert_eq!(failed_at(Mode::NotifiesThenRetryable), vec![7, 8]);
    assert_eq!(failed_at(Mode::NotifiesThenRefuses), vec![7, 8]);
}

#[test]
fn an_unsupported_store_fails() {
    assert_eq!(
        failed_at(Mode::Unsupported),
        vec![0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
    );
}

// AUDB-2: 確認と失効を分けた実装は、順に呼ぶケースを通り、同時と割り込みのケースで落ちる。
#[test]
fn splitting_the_check_from_the_revocation_is_detected() {
    assert_eq!(failed_at(Mode::SplitsCheckAndRevoke), vec![6, 7, 8]);
}

// AUDB-30: 競合の負けた側が何も反映せず `Retryable` を返す実装は、不合格にしない。
#[test]
fn a_retryable_loser_that_applies_nothing_passes() {
    assert_eq!(failed_at(Mode::RetryableOnConflict), Vec::<usize>::new());
}

// 値の入れ替えで `SessionId` が変わらない実装は、不合格にしない。
#[test]
fn a_stable_session_id_passes() {
    assert_eq!(failed_at(Mode::StableIdAcrossRenewal), Vec::<usize>::new());
    assert_eq!(
        effects_failed_at(Mode::StableIdAcrossRenewal),
        Vec::<usize>::new()
    );
}

// AUDB-2: `Retryable` を返しても反映していれば、最終状態の確認で落ちる。
#[test]
fn a_retryable_loser_that_applies_is_detected() {
    assert_eq!(failed_at(Mode::AppliesThenRetryable), vec![6, 7, 8]);
}

#[test]
fn correct_and_retryable_stores_write_exactly_one_revocation() {
    assert_eq!(effects_failed_at(Mode::Correct), Vec::<usize>::new());
    assert_eq!(
        effects_failed_at(Mode::RetryableOnConflict),
        Vec::<usize>::new()
    );
}

#[test]
fn missing_or_extra_effects_are_detected() {
    for (mode, want) in [
        (Mode::NoNotice, vec![0, 2]),
        (Mode::NoRecord, vec![0, 2]),
        (Mode::KeepsLineage, vec![0, 2]),
        (Mode::RevokesAllLineages, vec![0, 2]),
        (Mode::DoubleNotice, vec![0, 2]),
        (Mode::RecordsRefusal, vec![1, 2]),
        (Mode::NoticesRefusal, vec![1, 2]),
        (Mode::LoserWrites, vec![1, 2]),
    ] {
        assert_eq!(effects_failed_at(mode), want, "mode {mode:?}");
    }
}

const OWN_IDLE: usize = 9;
const OTHERS_IDLE: usize = 10;
const OTHERS_VALIDITY: usize = 11;

// SESS-19: 操作している側の無操作の期限の条件を壊した実装は、その操作のケースだけで落ちる。
#[test]
fn breaking_the_idle_condition_of_the_revocations_is_detected() {
    for idle in IDLE_FAULTS {
        assert_eq!(failed_at(Mode::Idle(idle)), vec![OWN_IDLE], "{idle:?}");
        let got = failed_at(Mode::OthersIdle(idle));
        assert_eq!(got, vec![OTHERS_IDLE], "{idle:?}");
    }
    for (mode, want) in [
        (Mode::TargetIdle, OWN_IDLE),
        (Mode::RevokesOnIdleRefusal, OWN_IDLE),
        (Mode::OthersTargetIdle, OTHERS_IDLE),
        (Mode::OthersRevokesOnRefusal, OTHERS_IDLE),
        (Mode::OthersRecordsRefusal, OTHERS_IDLE),
        (Mode::OthersNoticesRefusal, OTHERS_IDLE),
    ] {
        assert_eq!(failed_at(mode), vec![want], "{mode:?}");
    }
}

// `D-2026-12-30-6` の (3)(i): 残す行の絶対期限とスコープの条件の壊し方。
#[test]
fn others_keep_validity_negative_controls_are_caught() {
    for mode in VALIDITY_FAULTS {
        assert_eq!(failed_at(mode), vec![OTHERS_VALIDITY], "{mode:?}");
    }
}

const VALIDITY_FAULTS: [Mode; 9] = [
    Mode::OthersIgnoresAbsolute,
    Mode::OthersAcceptsExactDeadline,
    Mode::OthersAcceptsRecovery,
    Mode::OthersAcceptsUnassigned,
    Mode::OthersRefusesDeadOrForeignKeep,
    Mode::OthersRevokesOnValidityRefusal,
    Mode::OthersRecordsValidityRefusal,
    Mode::OthersAppliesToNone,
    Mode::OthersTargetValidity,
];
