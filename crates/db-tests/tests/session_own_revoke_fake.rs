//! 個別失効のケース（`own_session_revocation_cases`）を、試験専用の偽の実装で確かめる（TASK-231 5/8。SESS-29・LIFE-29）。
//! 陰性対照は、本人を見ない・操作中のセッションを見ない・識別子を捨てる・重複を受ける・未対応・確認と失効を分けた実装・`Retryable` を返して反映する実装。
//! 競合の負けた側に何も書かず `Retryable` を返す原子的な実装と、値の入れ替えで `SessionId` が変わらない実装は、陽性対照として全ケースを通る。
//! 偽の実装はメモリ実装でも DB の実装でもない。合格は組込み先の合格にも確定にも数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    AgentRegistrationRevocation, AuthenticatedSession, CredentialRevocation, LeasedOutboxNotice,
    OutboxEntryId, OutboxSenderId, OwnSessionRevocation, OwnSessionRevoked, PresentedSession,
    PrincipalId, PrincipalRevocation, PrincipalSessionSummary, PrincipalSessionsRevocation,
    Recorded, Rejection, RevocationStore, SessionAuthentication, SessionId,
    SessionOriginRevocation, SessionReauthentication, SessionRecord, SessionRenewal,
    SessionRevocation, SessionScope, SessionScopeAssignment, SessionStore, SessionValueHash,
    StoreError,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::contract::acting_change::{InterleavedOperation, InterleavedOutcome};
use fandhe_auth_db_tests::contract::session::{
    OwnRevocationInterleavedChange, SessionNoticeTargetSeed, SessionRevocationEffects,
    SessionRevocationReadBack, SessionValueHashSource,
};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use fandhe_auth_secret::SecretString;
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

#[derive(Clone, Copy, PartialEq)]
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
}

struct Row {
    id: SessionId,
    hash: SessionValueHash,
    principal: Vec<u8>,
    expires: i64,
    revoked: bool,
    scope: Option<SessionScope>,
    handle: Option<SecretString>,
}

struct Fake {
    mode: Mode,
    rows: Mutex<Vec<Row>>,
    /// 個別失効の記録の時刻。
    records: Mutex<Vec<i64>>,
    /// 通知の宛先のセッション。
    notices: Mutex<Vec<SessionId>>,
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
        })
    }

    /// 対象を失効させる。操作中の条件は見ない。
    fn revoke_target(
        &self,
        rows: &mut [Row],
        change: &OwnSessionRevocation,
    ) -> Result<OwnSessionRevoked, StoreError> {
        let principal = change.principal().as_bytes();
        let current = change.current().expose();
        let target = rows
            .iter_mut()
            .find(|x| {
                (x.principal == principal || self.mode == Mode::IgnoresOwner)
                    && !x.revoked
                    && same(x.handle.as_ref(), change.handle().as_str())
            })
            .ok_or_else(refused)?;
        target.revoked = true;
        self.records.lock().unwrap().push(change.at_ms());
        Ok(if target.id.expose() == current {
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
        if !self.current_holds(&rows, change) && self.mode != Mode::IgnoresCurrent {
            return Err(refused());
        }
        self.revoke_target(&mut rows, change)
    }

    /// 失効させずに、記録か通知だけを書く（`Mode` による）。
    fn leak(&self, rows: &[Row], change: &OwnSessionRevocation) {
        if self.mode == Mode::RecordsThenRetryable {
            self.records.lock().unwrap().push(change.at_ms());
        }
        if matches!(
            self.mode,
            Mode::NotifiesThenRetryable | Mode::NotifiesThenRefuses
        ) && let Some(x) = rows
            .iter()
            .find(|x| same(x.handle.as_ref(), change.handle().as_str()))
        {
            self.notices.lock().unwrap().push(x.id.clone());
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
                    self.leak(&rows, change);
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
            }
        }
        ready(Ok(()))
    }

    fn touch_session(
        &self,
        _: &SessionId,
        _: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unknown()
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
        _: &SessionId,
        _: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        unknown()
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
        _: Recorded<PrincipalSessionsRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unknown()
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

impl SessionRevocationReadBack for Fake {
    fn revocation_effects(
        &self,
        sessions: &[SessionId],
        at_ms: i64,
    ) -> impl Future<Output = Result<SessionRevocationEffects, StoreError>> + Send {
        let records = self.records.lock().unwrap();
        let notices = self.notices.lock().unwrap();
        ready(Ok(SessionRevocationEffects {
            records: records.iter().filter(|r| **r == at_ms).count(),
            notices: notices
                .iter()
                .filter(|n| sessions.iter().any(|s| s.expose() == n.expose()))
                .count(),
            revoked_at: Vec::new(),
        }))
    }
}

impl SessionNoticeTargetSeed for Fake {
    fn seed_notice_target(
        &self,
        _: &SessionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Ok(()))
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
        || Fake {
            mode,
            rows: Mutex::default(),
            records: Mutex::default(),
            notices: Mutex::default(),
        },
        &contract::session::own_session_revocation_cases(),
    ))
}

/// 不合格になったケースの位置（表の順）。
fn failed_at(mode: Mode) -> Vec<usize> {
    let r = run(mode);
    assert_eq!(r.executed(), 9, "0 件や欠けを合格と読まない（AUDB-6）");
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
    assert_eq!(failed_at(Mode::IgnoresCurrent), vec![4, 5, 6, 7, 8]);
}

#[test]
fn dropping_the_handle_is_detected() {
    assert_eq!(failed_at(Mode::DropsHandle), vec![0, 1, 2, 4, 6, 7, 8]);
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
    assert_eq!(failed_at(Mode::Unsupported), vec![0, 2, 3, 4, 5, 6, 7, 8]);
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
}

// AUDB-2: `Retryable` を返しても反映していれば、最終状態の確認で落ちる。
#[test]
fn a_retryable_loser_that_applies_is_detected() {
    assert_eq!(failed_at(Mode::AppliesThenRetryable), vec![6, 7, 8]);
}
