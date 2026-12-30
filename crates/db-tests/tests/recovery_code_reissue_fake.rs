//! AUDB-49 の再発行・失効・書き込みの条件のケースを、試験専用の偽の実装で確かめる（TASK-610 6/8・TASK-236）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。合格は組込み先の合格にも `AUDB-49` の確定にも数えない（ACPT-7）。

mod idle_fake;

use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, PresentedRecoveryCode, PresentedSession,
    PrincipalId, PrincipalSessionSummary, Recorded, RecoveryCodeId, RecoveryCodeReissue,
    RecoveryCodeRevocation, RecoveryCodeStore, Rejection, SessionAuthentication, SessionId,
    SessionOriginRevocation, SessionReauthentication, SessionRecord, SessionRenewal,
    SessionRevocation, SessionScope, SessionScopeAssignment, SessionStore, SessionTouchInterval,
    SessionTouchOutcome, SessionValueHash, StoreError,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::contract::acting_change::{InterleavedOperation, InterleavedOutcome};
use fandhe_auth_db_tests::contract::recovery_code::{
    RecoveryCodeInterleavedReissue, RecoveryCodeRecordCounts, RecoveryCodeRecordReadBack,
};
use fandhe_auth_db_tests::contract::session::SessionRecoveryScopeSeed;
use fandhe_auth_db_tests::contract::session::SessionValueHashSource;
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use fandhe_auth_secret::SecretString;
use idle_fake::{IDLE_FAULTS, Idle, IdleClock};
use std::future::{Future, ready};
use std::hash::{DefaultHasher, Hasher};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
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

/// 1 回だけ `Pending` を返し、同時の呼び出しに割り込ませる。
async fn yield_once() {
    let mut yielded = false;
    std::future::poll_fn(|cx| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    /// 再発行で旧いコードを失効させない。
    NoRevoke,
    /// 再発行が本人を問わず失効させる。
    RevokeEveryone,
    /// 再発行が消費済みを未使用に戻す。
    ReviveConsumed,
    /// 衝突を見つける前に旧いコードを失効させ、戻さない。
    PartialOnCollision,
    /// 失効と保存の間で順を譲り、同じ本人の再発行を直列にしない。
    UnserializedReissue,
    /// 衝突を別の拒否で返す。
    WrongRejection,
    /// 再発行が成否不明を返す。
    ReissueUnknown,
    /// 操作中のセッションの条件を見ない。
    IgnoresCondition,
    /// 失効だけを見ない。
    IgnoresRevoked,
    /// 期限だけを見ない。
    IgnoresExpiry,
    /// スコープだけを見ない。
    IgnoresScope,
    /// セッションの本人だけを見ない。
    IgnoresOwner,
    /// 条件で拒否するが旧いコードを失効させる。
    RevokesOnRefusal,
    /// 条件で拒否するが記録を書く。
    RecordsOnRefusal,
    /// 条件より先に識別部の衝突を判定する。
    CollisionFirst,
    /// 条件を読んでから割り込みを挟み、見直さずに書く（割り込みの口でだけ違いが出る）。
    SplitsCheckAndWrite,
    /// 値の入れ替えをまたいで `SessionId` を変えない（陽性対照）。
    StableIdAcrossRenewal,
    /// 挟んだ発行は何も書かず `Retryable`（陽性対照）。
    RetryableAfterChange,
    /// [`Mode::RetryableAfterChange`] で `SessionId` を変えない（陽性対照）。
    StableIdRetryableAfterChange,
    /// 挟んだ発行が、書いてから `Retryable` を返す。
    RetryableAfterWrite,
    /// 挟んだ発行の後は、拒否するべき発行も `Retryable` を返し続ける。
    StaysRetryable,
    /// `SessionId` を変えず、値の入れ替えの後の発行は書かずに成功を返す。
    DropsWriteAfterRenewal,
    /// 再発行の無操作の期限の条件を壊す。
    Idle(Idle),
    /// 無操作の期限より先にコードの衝突を見る。
    CollisionBeforeIdle,
}

struct Session {
    id: SessionId,
    hash: SessionValueHash,
    principal: Vec<u8>,
    expires: i64,
    revoked: bool,
    scope: Option<SessionScope>,
    idle: IdleClock,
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

#[derive(Clone, Copy, PartialEq)]
enum State {
    Unused,
    Consumed,
    Revoked,
}

struct Row {
    principal: Vec<u8>,
    id: Vec<u8>,
    secret: SecretString,
    state: State,
}

struct Fake {
    mode: Mode,
    rows: Mutex<Vec<Row>>,
    sessions: Mutex<Vec<Session>>,
    /// 記録を書いた回数（本人ごと。1 回につき発行と失効が 1 件ずつ）。
    records: Mutex<Vec<Vec<u8>>>,
    /// 値の入れ替えがあった。
    renewed: AtomicBool,
    /// [`Mode::StaysRetryable`] で、挟んだ発行があった。
    conflicted: AtomicBool,
}

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            rows: Mutex::default(),
            sessions: Mutex::default(),
            records: Mutex::default(),
            renewed: AtomicBool::new(false),
            conflicted: AtomicBool::new(false),
        }
    }

    fn holds(&self, acting: &ActingSessionCondition) -> bool {
        if self.mode == Mode::IgnoresCondition {
            return true;
        }
        let mode = self.mode;
        let idle = match mode {
            Mode::Idle(idle) => idle,
            _ => Idle::Checked,
        };
        self.sessions.lock().unwrap().iter_mut().any(|s| {
            s.id.expose() == acting.session().expose()
                && (mode == Mode::IgnoresOwner || s.principal == acting.principal().as_bytes())
                && (mode == Mode::IgnoresRevoked || !s.revoked)
                && (mode == Mode::IgnoresExpiry || acting.at_ms() < s.expires)
                && (mode == Mode::IgnoresScope || s.scope == Some(SessionScope::Standard))
                && s.idle.admits(idle, acting.at_ms())
        })
    }

    fn revoke(&self, principal: Option<&[u8]>) {
        let mut rows = self.rows.lock().unwrap();
        for r in rows.iter_mut() {
            let mine = principal.is_none_or(|p| p == r.principal.as_slice());
            if mine && r.state == State::Unused {
                r.state = State::Revoked;
            }
        }
    }
}

impl RecoveryCodeStore for Fake {
    async fn consume_recovery_code(&self, code: &PresentedRecoveryCode) -> Result<(), StoreError> {
        yield_once().await;
        let mut rows = self.rows.lock().unwrap();
        let hit = rows.iter_mut().find(|r| {
            r.id == code.id().as_bytes()
                && r.principal == code.principal().as_bytes()
                && r.secret.expose() == code.secret().expose()
                && r.state == State::Unused
        });
        match hit {
            Some(r) => {
                r.state = State::Consumed;
                Ok(())
            }
            None => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
        }
    }

    async fn find_recovery_code_owner(
        &self,
        id: &RecoveryCodeId,
        secret: &SecretString,
    ) -> Result<Option<PrincipalId>, StoreError> {
        yield_once().await;
        let rows = self.rows.lock().unwrap();
        Ok(rows
            .iter()
            .find(|r| {
                r.id == id.as_bytes()
                    && r.secret.expose() == secret.expose()
                    && r.state == State::Unused
            })
            .and_then(|r| PrincipalId::new(r.principal.clone())))
    }

    async fn revoke_unused_recovery_codes(
        &self,
        revocation: Recorded<RecoveryCodeRevocation>,
    ) -> Result<(), StoreError> {
        yield_once().await;
        let (r, _records) = revocation.into_parts();
        self.revoke(Some(r.principal().as_bytes()));
        Ok(())
    }

    async fn reissue_recovery_codes(
        &self,
        reissue: Recorded<RecoveryCodeReissue>,
    ) -> Result<(), StoreError> {
        yield_once().await;
        self.reissue(reissue, None).await
    }
}

impl Fake {
    /// `held` があれば、条件を見直さずにその値を使う。
    async fn reissue(
        &self,
        reissue: Recorded<RecoveryCodeReissue>,
        held: Option<bool>,
    ) -> Result<(), StoreError> {
        if self.mode == Mode::ReissueUnknown {
            return Err(StoreError::Unknown);
        }
        let (r, _records) = reissue.into_parts();
        let who = r.principal().as_bytes().to_vec();
        let clash = |this: &Self| {
            let rows = this.rows.lock().unwrap();
            r.codes()
                .iter()
                .any(|c| rows.iter().any(|row| row.id == c.id().as_bytes()))
        };
        let reject = if self.mode == Mode::WrongRejection {
            Rejection::AlreadyConsumed
        } else {
            Rejection::AlreadyRegistered
        };
        if self.mode == Mode::PartialOnCollision {
            self.revoke(Some(&who));
        }
        let idle_expired = self.sessions.lock().unwrap().iter_mut().any(|s| {
            s.id.expose() == r.acting_session().session().expose()
                && !s.idle.admits(Idle::Checked, r.acting_session().at_ms())
        });
        if self.mode == Mode::CollisionBeforeIdle && idle_expired && clash(self) {
            return Err(StoreError::Rejected(reject));
        }
        if self.mode == Mode::CollisionFirst && clash(self) {
            return Err(StoreError::Rejected(reject));
        }
        if !held.unwrap_or_else(|| self.holds(r.acting_session())) {
            if self.mode == Mode::RevokesOnRefusal {
                self.revoke(Some(&who));
            }
            if self.mode == Mode::RecordsOnRefusal {
                self.records.lock().unwrap().push(who);
            }
            if self.conflicted.load(Ordering::Relaxed) {
                return Err(StoreError::Retryable);
            }
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        }
        if clash(self) {
            return Err(StoreError::Rejected(reject));
        }
        if self.mode == Mode::DropsWriteAfterRenewal && self.renewed.load(Ordering::Relaxed) {
            return Ok(());
        }
        match self.mode {
            Mode::NoRevoke => {}
            Mode::RevokeEveryone => self.revoke(None),
            Mode::PartialOnCollision => {}
            _ => self.revoke(Some(&who)),
        }
        if self.mode == Mode::ReviveConsumed {
            for row in self.rows.lock().unwrap().iter_mut() {
                if row.principal == who && row.state == State::Consumed {
                    row.state = State::Unused;
                }
            }
        }
        if self.mode == Mode::UnserializedReissue {
            yield_once().await;
        }
        let mut rows = self.rows.lock().unwrap();
        for c in r.codes() {
            rows.push(Row {
                principal: who.clone(),
                id: c.id().as_bytes().to_vec(),
                secret: SecretString::new(c.secret().expose().to_owned()),
                state: State::Unused,
            });
        }
        self.records.lock().unwrap().push(who);
        Ok(())
    }
}

impl RecoveryCodeInterleavedReissue for Fake {
    async fn reissue_recovery_codes_with_interleaved_change<'a>(
        &'a self,
        reissue: Recorded<RecoveryCodeReissue>,
        change: InterleavedOperation<'a>,
    ) -> Result<InterleavedOutcome<()>, StoreError> {
        let (r, records) = reissue.into_parts();
        let held = (self.mode == Mode::SplitsCheckAndWrite).then(|| self.holds(r.acting_session()));
        change.await?;
        let mut kinds = records.iter().map(|r| r.kind());
        let first = kinds.next().ok_or(StoreError::Unknown)?;
        let reissue = kinds.fold(Recorded::new(r, first), Recorded::with_kind);
        let outcome = match self.mode {
            Mode::RetryableAfterChange | Mode::StableIdRetryableAfterChange => {
                Err(StoreError::Retryable)
            }
            Mode::StaysRetryable => {
                self.conflicted.store(true, Ordering::Relaxed);
                Err(StoreError::Retryable)
            }
            Mode::RetryableAfterWrite => {
                self.reissue(reissue, Some(true)).await?;
                Err(StoreError::Retryable)
            }
            _ => self.reissue(reissue, held).await,
        };
        Ok(InterleavedOutcome {
            change_committed_first: true,
            outcome,
        })
    }
}

impl RecoveryCodeRecordReadBack for Fake {
    async fn recovery_code_record_counts(
        &self,
        principal: &PrincipalId,
    ) -> Result<RecoveryCodeRecordCounts, StoreError> {
        let records = self.records.lock().unwrap();
        let n = records
            .iter()
            .filter(|p| *p == principal.as_bytes())
            .count();
        Ok(RecoveryCodeRecordCounts {
            issuance: n,
            revocation: n,
        })
    }
}

impl SessionRecoveryScopeSeed for Fake {
    async fn seed_recovery_scope(&self, session: &SessionId) -> Result<(), StoreError> {
        let mut sessions = self.sessions.lock().unwrap();
        let row = sessions
            .iter_mut()
            .find(|s| s.id.expose() == session.expose() && !s.revoked && s.scope.is_none())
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

fn unused<T: Send>() -> impl Future<Output = Result<T, StoreError>> + Send {
    ready(Err(StoreError::Unknown))
}

impl SessionStore for Fake {
    async fn insert_session(&self, record: Recorded<SessionRecord>) -> Result<(), StoreError> {
        let (r, _) = record.into_parts();
        self.sessions.lock().unwrap().push(Session {
            id: id_of(&SessionValueHash::new(r.value_hash().expose())),
            hash: SessionValueHash::new(r.value_hash().expose()),
            principal: r.principal().as_bytes().to_vec(),
            expires: r.expires_at_ms(),
            revoked: false,
            scope: None,
            idle: IdleClock::new(r.idle_timeout_ms(), r.last_active_at_ms()),
        });
        Ok(())
    }

    async fn renew_session_value(
        &self,
        presented: &PresentedSession,
        renewal: Recorded<SessionRenewal>,
    ) -> Result<(), StoreError> {
        let old = fake_hash(presented).expose();
        let (change, _) = renewal.into_parts();
        let mut sessions = self.sessions.lock().unwrap();
        let row = sessions
            .iter_mut()
            .find(|s| s.hash.expose() == old && !s.revoked)
            .ok_or(StoreError::Rejected(Rejection::AlreadyConsumed))?;
        row.hash = SessionValueHash::new(change.value_hash().expose());
        self.renewed.store(true, Ordering::Relaxed);
        let stable = matches!(
            self.mode,
            Mode::StableIdAcrossRenewal
                | Mode::StableIdRetryableAfterChange
                | Mode::DropsWriteAfterRenewal
        );
        if !stable {
            row.id = id_of(&row.hash);
        }
        Ok(())
    }

    async fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> Result<Option<AuthenticatedSession>, StoreError> {
        let hash = fake_hash(presented).expose();
        let sessions = self.sessions.lock().unwrap();
        Ok(sessions
            .iter()
            .find(|s| s.hash.expose() == hash && !s.revoked && now_ms < s.expires)
            .and_then(|s| {
                Some(AuthenticatedSession::new(
                    s.id.clone(),
                    PrincipalId::new(s.principal.clone())?,
                ))
            }))
    }

    fn touch_session(
        &self,
        id: &SessionId,
        now_ms: i64,
        interval: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        let mut sessions = self.sessions.lock().unwrap();
        let row = sessions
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

    async fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> Result<(), StoreError> {
        let (change, _) = revocation.into_parts();
        let mut sessions = self.sessions.lock().unwrap();
        let row = sessions
            .iter_mut()
            .find(|s| s.id.expose() == change.id().expose() && !s.revoked)
            .ok_or(StoreError::Rejected(Rejection::AlreadyConsumed))?;
        row.revoked = true;
        Ok(())
    }

    fn revoke_sessions_by_connection(
        &self,
        _: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unused()
    }

    fn record_session_reauthentication(
        &self,
        _: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unused()
    }

    fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        let sessions = self.sessions.lock().unwrap();
        let found = sessions
            .iter()
            .find(|s| s.id.expose() == id.expose() && !s.revoked && now_ms < s.expires)
            .map(|s| SessionAuthentication::new(None, s.scope));
        ready(Ok(found))
    }

    async fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> Result<(), StoreError> {
        let (change, _) = assignment.into_parts();
        let mut sessions = self.sessions.lock().unwrap();
        let row = sessions
            .iter_mut()
            .find(|s| s.id.expose() == change.id().expose() && s.scope.is_none())
            .ok_or(StoreError::Rejected(Rejection::AlreadyConsumed))?;
        row.scope = Some(change.scope());
        Ok(())
    }

    fn list_principal_sessions(
        &self,
        _: &PrincipalId,
        _: Option<&SessionId>,
        _: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        unused()
    }
}

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &contract::recovery_code::reissue_cases(),
    ))
}

/// 不合格になったケースの位置（表の順）。
fn failed_at(r: &TableRun) -> Vec<usize> {
    assert_eq!(r.executed(), 4, "0 件や欠けを合格と読まない（AUDB-6）");
    r.outcomes()
        .iter()
        .enumerate()
        .filter(|(_, o)| o.failure().is_some())
        .map(|(i, _)| i)
        .collect()
}

#[test]
fn correct_store_passes_all_cases() {
    assert_eq!(failed_at(&run(Mode::Correct)), Vec::<usize>::new());
}

#[test]
fn no_revoke_is_detected() {
    assert_eq!(failed_at(&run(Mode::NoRevoke)), vec![0, 3]);
}

#[test]
fn revoking_other_principals_is_detected() {
    // 別の本人の組を失効させるので、別の本人を準備する 3 ケースが不合格になる。
    assert_eq!(failed_at(&run(Mode::RevokeEveryone)), vec![0, 1, 2]);
}

#[test]
fn reviving_consumed_codes_is_detected() {
    assert!(failed_at(&run(Mode::ReviveConsumed)).contains(&0));
}

#[test]
fn partial_change_on_collision_is_detected() {
    assert_eq!(failed_at(&run(Mode::PartialOnCollision)), vec![1]);
}

#[test]
fn unserialized_reissue_is_detected_by_the_concurrent_case() {
    assert_eq!(failed_at(&run(Mode::UnserializedReissue)), vec![3]);
}

#[test]
fn wrong_rejection_is_detected() {
    assert_eq!(failed_at(&run(Mode::WrongRejection)), vec![1]);
}

#[test]
fn unknown_reissue_fails_every_case() {
    assert_eq!(failed_at(&run(Mode::ReissueUnknown)), vec![0, 1, 2, 3]);
}

fn condition_failed_at(mode: Mode) -> Vec<usize> {
    let r = block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &contract::recovery_code::reissue_condition_cases(),
    ));
    assert_eq!(r.executed(), 6, "0 件や欠けを合格と読まない（AUDB-6）");
    r.outcomes()
        .iter()
        .enumerate()
        .filter(|(_, o)| o.failure().is_some())
        .map(|(i, _)| i)
        .collect()
}

#[test]
fn condition_cases_pass_on_the_correct_store() {
    assert_eq!(condition_failed_at(Mode::Correct), Vec::<usize>::new());
}

// 値の入れ替えで `SessionId` が変わらない実装は、不合格にしない。
#[test]
fn condition_cases_pass_with_a_stable_session_id() {
    assert_eq!(
        condition_failed_at(Mode::StableIdAcrossRenewal),
        Vec::<usize>::new()
    );
}

#[test]
fn ignoring_the_acting_session_is_detected() {
    assert_eq!(
        condition_failed_at(Mode::IgnoresCondition),
        vec![0, 1, 2, 3, 4, 5]
    );
    assert_eq!(condition_failed_at(Mode::IgnoresRevoked), vec![0, 1, 3]);
    assert_eq!(condition_failed_at(Mode::IgnoresExpiry), vec![0]);
    assert_eq!(condition_failed_at(Mode::IgnoresScope), vec![0]);
    assert_eq!(condition_failed_at(Mode::IgnoresOwner), vec![0]);
}

#[test]
fn changes_on_refusal_are_detected() {
    assert_eq!(
        condition_failed_at(Mode::RevokesOnRefusal),
        vec![0, 1, 2, 3, 4, 5]
    );
    assert_eq!(
        condition_failed_at(Mode::RecordsOnRefusal),
        vec![0, 1, 2, 3, 4, 5]
    );
}

#[test]
fn judging_the_collision_first_is_detected() {
    assert_eq!(condition_failed_at(Mode::CollisionFirst), vec![1, 5]);
}

// 挟んだ発行の `Retryable` は、何も反映しなければ、呼び直した普通の発行の結果で判定する。
#[test]
fn a_retryable_interleaved_reissue_that_writes_nothing_passes() {
    for mode in [
        Mode::RetryableAfterChange,
        Mode::StableIdRetryableAfterChange,
    ] {
        assert_eq!(condition_failed_at(mode), Vec::<usize>::new());
    }
}

#[test]
fn a_retryable_that_writes_or_never_settles_is_detected() {
    assert_eq!(condition_failed_at(Mode::RetryableAfterWrite), vec![3, 4]);
    assert_eq!(condition_failed_at(Mode::StaysRetryable), vec![3, 4]);
}

#[test]
fn a_success_without_a_write_is_detected() {
    assert_eq!(
        condition_failed_at(Mode::DropsWriteAfterRenewal),
        vec![2, 4]
    );
}

// AUDB-2: 確認と書き込みを分けた実装は、順に呼ぶケースを通り、挟むケースだけで落ちる。
#[test]
fn splitting_the_check_from_the_reissue_is_detected() {
    assert_eq!(condition_failed_at(Mode::SplitsCheckAndWrite), vec![3, 4]);
}

// SESS-19: 無操作の期限の条件だけを壊した実装は、そのケースだけで落ちる。
#[test]
fn breaking_the_idle_condition_is_detected() {
    for idle in IDLE_FAULTS {
        let got = condition_failed_at(Mode::Idle(idle));
        println!("{idle:?}: {got:?}");
        assert_eq!(got, vec![5], "{idle:?}");
    }
}

// THRT-25: 切れたセッションの重複は、条件の不成立より先に見ない。
#[test]
fn judging_the_collision_before_the_idle_condition_is_detected() {
    assert_eq!(condition_failed_at(Mode::CollisionBeforeIdle), vec![5]);
}
