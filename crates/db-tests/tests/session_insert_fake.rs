//! 作成・保存のケース（`insertion_cases`）を、試験専用の偽の実装で確かめる（TASK-213 3/8。SESS-2）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。合格は組込み先の合格にも `SESS-2` の確定にも数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    AuthenticatedSession, PresentedSession, PrincipalId, PrincipalSessionSummary, Recorded,
    Rejection, SessionAuthentication, SessionId, SessionOriginRevocation, SessionReauthentication,
    SessionRecord, SessionRevocation, SessionScopeAssignment, SessionStore, SessionTouchInterval,
    SessionTouchOutcome, SessionValueHash, StoreError,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::future::{Future, ready};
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
    /// 重なりを見ずに保存する。
    NoDuplicateCheck,
    /// 系譜の重なりだけ見ない。
    NoLineageCheck,
    /// 本人を結び付けない（一覧に出ない）。
    DropsPrincipal,
    /// 期限ちょうども有効と読む。
    AcceptsBoundary,
    /// 別の本人にも見せる。
    ShowsToAll,
    /// 無い `auth_time` を作成時刻で埋める。
    FillsAbsentAuthTime,
}

struct Row {
    hash: SessionValueHash,
    lineage: Vec<u8>,
    principal: Vec<u8>,
    created: i64,
    auth: Option<i64>,
    active: i64,
    expires: i64,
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

impl SessionStore for Fake {
    fn insert_session(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, _) = record.into_parts();
        let mut rows = self.rows.lock().unwrap();
        let dup_hash = rows
            .iter()
            .any(|x| x.hash.expose() == r.value_hash().expose());
        let dup_lineage = rows.iter().any(|x| x.lineage == r.lineage().as_bytes());
        let reject = match self.mode {
            Mode::NoDuplicateCheck => false,
            Mode::NoLineageCheck => dup_hash,
            _ => dup_hash || dup_lineage,
        };
        if reject {
            return ready(Err(StoreError::Rejected(Rejection::AlreadyRegistered)));
        }
        let principal = if self.mode == Mode::DropsPrincipal {
            Vec::new()
        } else {
            r.principal().as_bytes().to_vec()
        };
        rows.push(Row {
            hash: SessionValueHash::new(r.value_hash().expose()),
            lineage: r.lineage().as_bytes().to_vec(),
            principal,
            created: r.created_at_ms(),
            auth: match self.mode {
                Mode::FillsAbsentAuthTime => r.auth_time_ms().or(Some(r.created_at_ms())),
                _ => r.auth_time_ms(),
            },
            active: r.last_active_at_ms(),
            expires: r.expires_at_ms(),
        });
        ready(Ok(()))
    }

    fn list_principal_sessions(
        &self,
        principal: &PrincipalId,
        _current: Option<&SessionId>,
        now_ms: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        let rows = self.rows.lock().unwrap();
        let out = rows
            .iter()
            .filter(|x| self.mode == Mode::ShowsToAll || x.principal == principal.as_bytes())
            .filter(|x| {
                if self.mode == Mode::AcceptsBoundary {
                    now_ms <= x.expires
                } else {
                    now_ms < x.expires
                }
            })
            .map(|x| PrincipalSessionSummary::new(x.created, x.auth, x.active, x.expires, false))
            .collect();
        ready(Ok(out))
    }

    fn authenticate_session(
        &self,
        _: &PresentedSession,
        _: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
    fn touch_session(
        &self,
        _: &SessionId,
        _: i64,
        _: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
    fn revoke_session(
        &self,
        _: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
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
        _: &SessionId,
        _: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
    fn assign_session_scope(
        &self,
        _: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &contract::session::insertion_cases(),
    ))
}

/// 不合格になったケースの位置（表の順）。
fn failed_at(r: &TableRun) -> Vec<usize> {
    assert_eq!(r.executed(), 6, "0 件や欠けを合格と読まない（AUDB-6）");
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
fn missing_duplicate_check_is_detected() {
    assert_eq!(failed_at(&run(Mode::NoDuplicateCheck)), vec![1, 2]);
}

#[test]
fn missing_lineage_check_is_detected() {
    assert_eq!(failed_at(&run(Mode::NoLineageCheck)), vec![2]);
}

#[test]
fn dropping_the_principal_is_detected() {
    assert_eq!(failed_at(&run(Mode::DropsPrincipal)), vec![0, 1, 2, 3, 5]);
}

#[test]
fn accepting_the_boundary_is_detected() {
    assert_eq!(failed_at(&run(Mode::AcceptsBoundary)), vec![3]);
}

#[test]
fn showing_rows_to_other_principals_is_detected() {
    assert_eq!(failed_at(&run(Mode::ShowsToAll)), vec![4]);
}

#[test]
fn filling_an_absent_auth_time_is_detected() {
    assert_eq!(failed_at(&run(Mode::FillsAbsentAuthTime)), vec![5]);
}
