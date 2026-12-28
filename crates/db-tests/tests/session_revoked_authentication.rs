//! AUDB-59（AUDB-21）の失効したセッションの値の認証のケースを、試験専用の偽の実装で確かめる（TASK-625 4/6）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。この合格は〔モック〕の確認で、AUDB-59・AUDB-21 の充足の根拠にしない（ACPT-7）。
//! 偽の実装の内部だけで提示値を `SessionId` に写す。組込み先への要求ではない（TASK-213・TASK-504 で未決）。

use fandhe_auth_core::db_contract::{
    AuthenticatedSession, PresentedSession, PrincipalId, Recorded, Rejection, SessionId,
    SessionOriginRevocation, SessionRevocation, SessionStore, SessionTouchInterval,
    SessionTouchOutcome, StoreError,
};
use fandhe_auth_db_tests::contract::{self, session::SessionPresentedSeed};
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
    /// 認証が失効を見ない。
    AuthIgnoresRevocation,
    /// 認証が常に拒否。
    AuthAlwaysNone,
    /// 失効の後の認証が成否不明。
    AuthUnknownAfterRevoke,
    /// 失効が `Ok` を返すが何も変えない。
    RevokeNoop,
    /// 最初の成功を覚えて返す（失効の後も成功する）。
    AuthCachesFirstSuccess,
    /// 認証が期限の境界（`now == expires`）で成功する。
    AuthIgnoresExpiry,
}

struct Row {
    id: SessionId,
    principal: PrincipalId,
    expires: i64,
    revoked: Option<i64>,
    cached: bool,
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
}

fn id_of(p: &PresentedSession) -> SessionId {
    SessionId::new(p.secret().expose().to_owned()).expect("id")
}

impl SessionPresentedSeed for Fake {
    fn seed_presented_session(
        &self,
        presented: &PresentedSession,
        principal: &PrincipalId,
        _created_at_ms: i64,
        _auth_time_ms: i64,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.rows.lock().expect("lock").push(Row {
            id: id_of(presented),
            principal: principal.clone(),
            expires: expires_at_ms,
            revoked: None,
            cached: false,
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
        presented: &PresentedSession,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        let id = id_of(presented);
        let mut rows = self.rows.lock().expect("lock");
        let r = match rows.iter_mut().find(|r| r.id.expose() == id.expose()) {
            None => Ok(None),
            Some(_) if self.mode == Mode::AuthAlwaysNone => Ok(None),
            Some(row) => {
                let expired = if self.mode == Mode::AuthIgnoresExpiry {
                    now_ms > row.expires
                } else {
                    now_ms >= row.expires
                };
                let revoked = row.revoked.is_some();
                if self.mode == Mode::AuthCachesFirstSuccess && row.cached {
                    Ok(Some(AuthenticatedSession::new(
                        row.id.clone(),
                        row.principal.clone(),
                    )))
                } else if revoked && self.mode == Mode::AuthUnknownAfterRevoke {
                    Err(StoreError::Unknown)
                } else if expired || (revoked && self.mode != Mode::AuthIgnoresRevocation) {
                    Ok(None)
                } else {
                    row.cached = true;
                    Ok(Some(AuthenticatedSession::new(
                        row.id.clone(),
                        row.principal.clone(),
                    )))
                }
            }
        };
        std::future::ready(r)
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
        let mut rows = self.rows.lock().expect("lock");
        let r = match rows.iter_mut().find(|r| r.id.expose() == id.expose()) {
            Some(row) if row.revoked.is_none() && now_ms < row.expires => Ok(()),
            _ => Err(StoreError::Rejected(Rejection::Expired)),
        };
        std::future::ready(r.map(|()| SessionTouchOutcome::Recorded))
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

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &contract::session::revoked_authentication_cases(),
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
fn defects_that_let_an_auth_win_after_revoke_fail() {
    for mode in [
        Mode::AuthIgnoresRevocation,
        Mode::AuthUnknownAfterRevoke,
        Mode::AuthCachesFirstSuccess,
        Mode::RevokeNoop,
    ] {
        assert_eq!(failed(&run(mode)), vec![0, 1, 2]);
    }
}

#[test]
fn always_denying_store_fails_every_case_at_the_control() {
    // 何でも拒否する実装を合格させない（陽性対照）。
    assert_eq!(failed(&run(Mode::AuthAlwaysNone)), vec![0, 1, 2]);
}

#[test]
fn auth_ignoring_expiry_fails_only_the_agreement_case() {
    assert_eq!(failed(&run(Mode::AuthIgnoresExpiry)), vec![2]);
}

#[test]
fn failure_reasons_do_not_contain_session_values() {
    for mode in [
        Mode::AuthIgnoresRevocation,
        Mode::AuthAlwaysNone,
        Mode::AuthIgnoresExpiry,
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
