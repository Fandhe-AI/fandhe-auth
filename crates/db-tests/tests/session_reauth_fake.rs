//! AUDB-49 の再認証・スコープのケースを、試験専用の偽の実装で確かめる（TASK-610 7/8）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。合格は組込み先の合格にも `AUDB-49` の確定にも数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    AuthenticatedSession, PresentedSession, PrincipalId, PrincipalSessionSummary, Recorded,
    Rejection, SessionAuthentication, SessionId, SessionOriginRevocation, SessionReauthentication,
    SessionRevocation, SessionScope, SessionScopeAssignment, SessionStore, SessionTouchInterval,
    SessionTouchOutcome, StoreError,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::contract::session::{SessionExpirySeed, SessionRecoveryScopeSeed};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::future::Future;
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
    /// 最大でなく、渡された時刻で上書きする。
    Overwrites,
    /// 再認証で絶対期限を延ばす。
    ExtendsExpiry,
    /// 期限ちょうどの再認証を受ける。
    AcceptsBoundary,
    /// 失効済みの再認証を受ける。
    AcceptsRevoked,
    /// スコープを上書きする。
    ScopeOverwrite,
    /// 再認証でスコープを消す。
    ReauthClearsScope,
    /// 復旧と未保存のスコープの行も再認証する。
    ReauthIgnoresScope,
    /// スコープの判定と保存の間で順を譲る。
    UnserializedScope,
    /// スコープの保存で、失効・未知・期限切れに別の拒否種別を返す（THRT-25）。
    ScopeDeadOtherRejection,
    /// 拒否を返しながらスコープを上書きする。
    RejectsButOverwrites,
    /// 復旧のスコープの準備の口が何もしない。
    SeedDoesNothing,
    /// 成否不明を返す。
    Unknown,
}

struct Row {
    id: SessionId,
    auth_time_ms: i64,
    expires_at_ms: i64,
    revoked: bool,
    scope: Option<SessionScope>,
}

struct Fake {
    mode: Mode,
    rows: Mutex<Vec<Row>>,
}

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            rows: Mutex::default(),
        }
    }

    /// 期限と失効の判定（`at < expires` で未失効のときだけ生きている）。
    fn live(&self, r: &Row, at_ms: i64) -> bool {
        let revoked = r.revoked && self.mode != Mode::AcceptsRevoked;
        let before = if self.mode == Mode::AcceptsBoundary {
            at_ms <= r.expires_at_ms
        } else {
            at_ms < r.expires_at_ms
        };
        !revoked && before
    }
}

const DEAD: StoreError = StoreError::Rejected(Rejection::Expired);

impl SessionStore for Fake {
    fn insert_session(
        &self,
        _record: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::SessionRecord,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    async fn authenticate_session(
        &self,
        _presented: &PresentedSession,
        _now_ms: i64,
    ) -> Result<Option<AuthenticatedSession>, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn touch_session(
        &self,
        _id: &SessionId,
        _now_ms: i64,
        _interval: SessionTouchInterval,
    ) -> Result<SessionTouchOutcome, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> Result<(), StoreError> {
        let (r, _records) = revocation.into_parts();
        let mut rows = self.rows.lock().unwrap();
        match rows
            .iter_mut()
            .find(|x| x.id.expose() == r.id().expose() && !x.revoked)
        {
            Some(x) => {
                x.revoked = true;
                Ok(())
            }
            None => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
        }
    }

    async fn revoke_sessions_by_connection(
        &self,
        _revocation: Recorded<SessionOriginRevocation>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn record_session_reauthentication(
        &self,
        reauthentication: Recorded<SessionReauthentication>,
    ) -> Result<(), StoreError> {
        if self.mode == Mode::Unknown {
            return Err(StoreError::Unknown);
        }
        yield_once().await;
        let (r, _records) = reauthentication.into_parts();
        let mut rows = self.rows.lock().unwrap();
        let Some(i) = rows.iter().position(|x| x.id.expose() == r.id().expose()) else {
            return Err(DEAD);
        };
        if !self.live(&rows[i], r.at_ms()) {
            return Err(DEAD);
        }
        if rows[i].scope != Some(SessionScope::Standard) && self.mode != Mode::ReauthIgnoresScope {
            return Err(DEAD);
        }
        let row = &mut rows[i];
        row.auth_time_ms = if self.mode == Mode::Overwrites {
            r.at_ms()
        } else {
            row.auth_time_ms.max(r.at_ms())
        };
        if self.mode == Mode::ExtendsExpiry {
            row.expires_at_ms += 1_000;
        }
        if self.mode == Mode::ReauthClearsScope {
            row.scope = None;
        }
        Ok(())
    }

    async fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> Result<Option<SessionAuthentication>, StoreError> {
        yield_once().await;
        let rows = self.rows.lock().unwrap();
        Ok(rows
            .iter()
            .find(|x| x.id.expose() == id.expose() && !x.revoked && now_ms < x.expires_at_ms)
            .map(|x| SessionAuthentication::new(Some(x.auth_time_ms), x.scope)))
    }

    async fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> Result<(), StoreError> {
        yield_once().await;
        let (a, _records) = assignment.into_parts();
        let taken = {
            let rows = self.rows.lock().unwrap();
            let dead = if self.mode == Mode::ScopeDeadOtherRejection {
                StoreError::Rejected(Rejection::AlreadyConsumed)
            } else {
                DEAD
            };
            let Some(row) = rows.iter().find(|x| x.id.expose() == a.id().expose()) else {
                return Err(dead);
            };
            if !self.live(row, a.at_ms()) {
                return Err(dead);
            }
            row.scope.is_some()
        };
        if self.mode == Mode::UnserializedScope {
            yield_once().await;
        }
        if taken && !matches!(self.mode, Mode::ScopeOverwrite | Mode::RejectsButOverwrites) {
            return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        }
        let mut rows = self.rows.lock().unwrap();
        if let Some(row) = rows.iter_mut().find(|x| x.id.expose() == a.id().expose()) {
            row.scope = Some(a.scope());
        }
        if taken && self.mode == Mode::RejectsButOverwrites {
            return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        }
        Ok(())
    }

    async fn list_principal_sessions(
        &self,
        _principal: &PrincipalId,
        _current: Option<&SessionId>,
        _now_ms: i64,
    ) -> Result<Vec<PrincipalSessionSummary>, StoreError> {
        Err(StoreError::Unknown)
    }
}

impl SessionExpirySeed for Fake {
    async fn seed_session_with_expiry(
        &self,
        id: &SessionId,
        _created_at_ms: i64,
        auth_time_ms: i64,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        self.rows.lock().unwrap().push(Row {
            id: id.clone(),
            auth_time_ms,
            expires_at_ms,
            revoked: false,
            scope: None,
        });
        Ok(())
    }
}

impl SessionRecoveryScopeSeed for Fake {
    async fn seed_recovery_scope(&self, session: &SessionId) -> Result<(), StoreError> {
        if self.mode == Mode::SeedDoesNothing {
            return Ok(());
        }
        let mut rows = self.rows.lock().unwrap();
        let row = rows
            .iter_mut()
            .find(|x| x.id.expose() == session.expose() && !x.revoked && x.scope.is_none())
            .ok_or(StoreError::Unknown)?;
        row.scope = Some(SessionScope::RecoveryPasskeyRegistration);
        Ok(())
    }
}

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &contract::session::reauthentication_cases(),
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
fn overwriting_the_auth_time_is_detected() {
    assert_eq!(failed_at(&run(Mode::Overwrites)), vec![0, 3]);
}

#[test]
fn extending_the_expiry_is_detected() {
    assert_eq!(failed_at(&run(Mode::ExtendsExpiry)), vec![0]);
}

#[test]
fn accepting_the_boundary_is_detected() {
    assert_eq!(failed_at(&run(Mode::AcceptsBoundary)), vec![0, 1]);
}

#[test]
fn accepting_revoked_sessions_is_detected() {
    assert_eq!(failed_at(&run(Mode::AcceptsRevoked)), vec![1]);
}

#[test]
fn overwriting_the_scope_is_detected() {
    assert_eq!(failed_at(&run(Mode::ScopeOverwrite)), vec![2, 3]);
}

#[test]
fn overwriting_the_scope_while_rejecting_is_detected() {
    assert_eq!(failed_at(&run(Mode::RejectsButOverwrites)), vec![2, 3]);
}

#[test]
fn a_seed_that_does_nothing_is_detected() {
    assert_eq!(failed_at(&run(Mode::SeedDoesNothing)), vec![2, 3]);
}

#[test]
fn clearing_the_scope_on_reauth_is_detected() {
    assert_eq!(failed_at(&run(Mode::ReauthClearsScope)), vec![0, 3]);
}

#[test]
fn ignoring_the_scope_on_reauth_is_detected() {
    assert_eq!(failed_at(&run(Mode::ReauthIgnoresScope)), vec![2]);
}

#[test]
fn unserialized_scope_is_detected_by_the_concurrent_case() {
    assert_eq!(failed_at(&run(Mode::UnserializedScope)), vec![3]);
}

#[test]
fn dead_scope_with_another_rejection_kind_is_detected() {
    assert_eq!(failed_at(&run(Mode::ScopeDeadOtherRejection)), vec![1]);
}

#[test]
fn unknown_reauth_fails_every_case() {
    // 再認証が成否不明なので、全 4 ケースが不合格になる。
    assert_eq!(failed_at(&run(Mode::Unknown)), vec![0, 1, 2, 3]);
}
