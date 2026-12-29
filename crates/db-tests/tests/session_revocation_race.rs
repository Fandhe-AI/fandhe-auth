//! ADB-12（AUDB-21）の失効と延長の競合のケースを、試験専用の偽の実装で確かめる（TASK-598 3/4）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。この合格は〔モック〕の確認で、AUDB-21 の充足の根拠にしない（ACPT-7）。
//! 変異 M12-1 は `tests/mutation/session_m12_1.rs`（4/4）。

use fandhe_auth_core::db_contract::{
    Recorded, Rejection, SessionId, SessionOriginRevocation, SessionRevocation, SessionStore,
    SessionTouchInterval, SessionTouchOutcome, StoreError,
};
use fandhe_auth_db_tests::contract::{
    self,
    session::{SessionExpirySeed, SessionPausedTouch, TouchPause},
};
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

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    /// 延長が失効を見ない。
    TouchIgnoresRevocation,
    /// 止めた延長の最後の書き込みが失効を消す。
    PausedTouchRevives,
    /// 失効が `Ok` を返すが何も変えない。
    RevokeNoop,
    /// 延長が常に拒否。
    NeverOk,
    /// 失効の後の延長が成否不明。
    LoserUnknown,
    /// 止めの合図を呼ばない。
    PauseNeverArrives,
}

struct Row {
    id: SessionId,
    expires: i64,
    last_active: i64,
    revoked: Option<i64>,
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

    fn touch(&self, id: &SessionId, now: i64) -> Result<(), StoreError> {
        let mut rows = self.rows.lock().expect("lock");
        let Some(r) = rows.iter_mut().find(|r| r.id.expose() == id.expose()) else {
            return Err(StoreError::Rejected(Rejection::Expired));
        };
        let revoked = r.revoked.is_some() && self.mode != Mode::TouchIgnoresRevocation;
        if self.mode == Mode::NeverOk || now >= r.expires {
            return Err(StoreError::Rejected(Rejection::Expired));
        }
        if revoked {
            return Err(if self.mode == Mode::LoserUnknown {
                StoreError::Unknown
            } else {
                StoreError::Rejected(Rejection::Expired)
            });
        }
        r.last_active = r.last_active.max(now);
        Ok(())
    }
}

impl SessionExpirySeed for Fake {
    fn seed_session_with_expiry(
        &self,
        id: &SessionId,
        _created_at_ms: i64,
        _auth_time_ms: i64,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.rows.lock().expect("lock").push(Row {
            id: id.clone(),
            expires: expires_at_ms,
            last_active: 0,
            revoked: None,
        });
        std::future::ready(Ok(()))
    }
}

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
    fn authenticate_session(
        &self,
        _presented: &fandhe_auth_core::db_contract::PresentedSession,
        _now_ms: i64,
    ) -> impl std::future::Future<
        Output = Result<
            Option<fandhe_auth_core::db_contract::AuthenticatedSession>,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn list_principal_sessions(
        &self,
        _: &fandhe_auth_core::db_contract::PrincipalId,
        _: Option<&fandhe_auth_core::db_contract::SessionId>,
        _: i64,
    ) -> impl std::future::Future<
        Output = Result<
            Vec<fandhe_auth_core::db_contract::PrincipalSessionSummary>,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn touch_session(
        &self,
        id: &SessionId,
        now_ms: i64,
        _: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        std::future::ready(
            self.touch(id, now_ms)
                .map(|()| SessionTouchOutcome::Recorded),
        )
    }

    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (rev, _) = revocation.into_parts();
        let mut rows = self.rows.lock().expect("lock");
        let r = match rows
            .iter_mut()
            .find(|r| r.id.expose() == rev.id().expose() && r.revoked.is_none())
        {
            Some(row) => {
                if self.mode != Mode::RevokeNoop {
                    row.revoked = Some(rev.at_ms());
                }
                Ok(())
            }
            None => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
        };
        std::future::ready(r)
    }

    fn revoke_sessions_by_connection(
        &self,
        _revocation: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn record_session_reauthentication(
        &self,
        _reauthentication: Recorded<fandhe_auth_core::db_contract::SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn session_authentication(
        &self,
        _id: &SessionId,
        _now_ms: i64,
    ) -> impl Future<
        Output = Result<Option<fandhe_auth_core::db_contract::SessionAuthentication>, StoreError>,
    > + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn assign_session_scope(
        &self,
        _assignment: Recorded<fandhe_auth_core::db_contract::SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl SessionPausedTouch for Fake {
    fn touch_session_paused(
        &self,
        id: &SessionId,
        now_ms: i64,
        _: SessionTouchInterval,
        pause: &TouchPause,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        // 判定の読み（1 回目のロック）。
        let live = {
            let rows = self.rows.lock().expect("lock");
            rows.iter().any(|r| {
                r.id.expose() == id.expose()
                    && now_ms < r.expires
                    && (r.revoked.is_none() || self.mode == Mode::TouchIgnoresRevocation)
            })
        };
        let id = id.clone();
        async move {
            if self.mode != Mode::PauseNeverArrives {
                pause.arrive();
                pause.released().await;
            }
            if !live {
                return Err(StoreError::Rejected(Rejection::Expired));
            }
            if self.mode == Mode::PausedTouchRevives {
                let mut rows = self.rows.lock().expect("lock");
                if let Some(r) = rows.iter_mut().find(|r| r.id.expose() == id.expose()) {
                    r.revoked = None;
                }
                return Ok(SessionTouchOutcome::Recorded);
            }
            // 更新（2 回目のロック）。正しい実装は条件を付けて更新する。
            self.touch(&id, now_ms)
                .map(|()| SessionTouchOutcome::Recorded)
        }
    }
}

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &contract::session::revocation_race_cases(),
    ))
}

fn failed(r: &TableRun) -> Vec<usize> {
    (0..r.executed())
        .filter(|i| r.outcomes()[*i].failure().is_some())
        .collect()
}

#[test]
fn correct_store_passes_all_three_cases() {
    let r = run(Mode::Correct);
    assert_eq!((r.executed(), r.failed()), (3, 0));
}

#[test]
fn defects_that_let_a_touch_win_fail() {
    for mode in [
        Mode::TouchIgnoresRevocation,
        Mode::RevokeNoop,
        Mode::LoserUnknown,
    ] {
        assert_eq!(failed(&run(mode)), vec![0, 1, 2]);
    }
}

#[test]
fn revived_by_paused_touch_fails_only_the_paused_case() {
    assert_eq!(failed(&run(Mode::PausedTouchRevives)), vec![1]);
}

#[test]
fn pause_that_never_arrives_fails_without_hanging() {
    assert_eq!(failed(&run(Mode::PauseNeverArrives)), vec![1]);
}

#[test]
fn control_touch_failure_fails_every_case() {
    // 何でも拒否する実装を合格させない（陽性対照）。
    assert_eq!(failed(&run(Mode::NeverOk)), vec![0, 1, 2]);
}

#[test]
fn failure_reasons_do_not_contain_session_values() {
    for mode in [
        Mode::TouchIgnoresRevocation,
        Mode::NeverOk,
        Mode::PauseNeverArrives,
    ] {
        let r = run(mode);
        for o in r.outcomes() {
            let msg = o.failure().unwrap_or("");
            let longest = msg
                .split(|c: char| !c.is_ascii_hexdigit())
                .map(str::len)
                .max()
                .unwrap_or(0);
            assert!(longest < 32);
        }
    }
}
