//! 期限の範囲のケース（`session_lifetime_cases`）を、試験専用の偽の実装で確かめる（TASK-223。SESS-18）。
//! 偽の実装の合格は、組込み先の合格にも `SESS-18` の確定にも数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    AuthenticatedSession, PresentedSession, PrincipalId, PrincipalSessionSummary, Recorded,
    Rejection, SessionAuthentication, SessionId, SessionOriginRevocation, SessionReauthentication,
    SessionRecord, SessionRevocation, SessionScopeAssignment, SessionStore, SessionTouchInterval,
    SessionTouchOutcome, StoreError,
};
use fandhe_auth_db_tests::contract::session::{SessionPresentedSeed, session_lifetime_cases};
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_secret::SecretString;
use std::future::{Future, ready};
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

/// 正しい偽の実装が使う上限（24 時間）。
const LIMIT_MS: i64 = 86_400_000;
/// 準備の口が置く行の無操作の期限の長さの上限（1 時間。`SESS-19`）。
const IDLE_MS: i64 = 3_600_000;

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
    NoCheck,
    NoLowerCheck,
    NoUpperCheck,
    /// 期限 = 作成時刻を通す。
    AcceptsExpiryAtCreation,
    /// 上限 + 1ms を通す。
    AcceptsOneOverLimit,
    /// 上限ちょうどを拒む。
    RejectsExactLimit,
    /// 拒否を返すが行を残す。
    KeepsRejectedRow,
    /// 拒否を成否不明で返す。
    RejectsAsUnknown,
}

impl Mode {
    fn refuses(self, created: i64, expires: i64) -> bool {
        let length = expires.saturating_sub(created);
        let lower = match self {
            Self::NoCheck | Self::NoLowerCheck => false,
            Self::AcceptsExpiryAtCreation => expires < created,
            _ => expires <= created,
        };
        let upper = match self {
            Self::NoCheck | Self::NoUpperCheck => false,
            Self::AcceptsOneOverLimit => length > LIMIT_MS + 1,
            Self::RejectsExactLimit => length >= LIMIT_MS,
            _ => length > LIMIT_MS,
        };
        lower || upper
    }
}

/// 提示された値は秘密値の型で持つ（SECR-10・SECR-29・SECR-30）。`Debug` は実装しない。
struct Row {
    value: Option<SecretString>,
    principal: Vec<u8>,
    created: i64,
    auth: Option<i64>,
    expires: i64,
    idle: i64,
}

struct Fake {
    mode: Mode,
    rows: Mutex<Vec<Row>>,
}

impl Fake {
    fn save(&self, row: Row) -> Result<(), StoreError> {
        let refused = self.mode.refuses(row.created, row.expires);
        if !refused || self.mode == Mode::KeepsRejectedRow {
            self.rows.lock().unwrap().push(row);
        }
        match (refused, self.mode) {
            (false, _) => Ok(()),
            (true, Mode::RejectsAsUnknown) => Err(StoreError::Unknown),
            (true, _) => Err(StoreError::Rejected(Rejection::Expired)),
        }
    }
}

impl SessionPresentedSeed for Fake {
    fn seed_presented_session(
        &self,
        presented: &PresentedSession,
        principal: &PrincipalId,
        created_at_ms: i64,
        auth_time_ms: i64,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(
            self.save(Row {
                value: Some(presented.secret().clone()),
                principal: principal.as_bytes().to_vec(),
                created: created_at_ms,
                auth: Some(auth_time_ms),
                expires: expires_at_ms,
                idle: expires_at_ms
                    .saturating_sub(created_at_ms)
                    .clamp(1, IDLE_MS),
            }),
        )
    }
}

impl SessionStore for Fake {
    fn insert_session(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, _) = record.into_parts();
        ready(self.save(Row {
            value: None,
            principal: r.principal().as_bytes().to_vec(),
            created: r.created_at_ms(),
            auth: r.auth_time_ms(),
            expires: r.expires_at_ms(),
            idle: r.idle_timeout_ms(),
        }))
    }

    fn list_principal_sessions(
        &self,
        principal: &PrincipalId,
        _: Option<&SessionId>,
        now_ms: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        let rows = self.rows.lock().unwrap();
        let out = rows
            .iter()
            .filter(|x| x.principal == principal.as_bytes() && now_ms < x.expires)
            .map(|x| PrincipalSessionSummary::new(x.created, x.auth, x.created, x.expires, false))
            .collect();
        ready(Ok(out))
    }

    fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        let rows = self.rows.lock().unwrap();
        let found = rows
            .iter()
            .find(|x| {
                x.value
                    .as_ref()
                    .is_some_and(|v| v.expose() == presented.secret().expose())
                    && now_ms < x.expires
                    && now_ms < x.created.saturating_add(x.idle)
            })
            .and_then(|x| {
                Some(AuthenticatedSession::new(
                    SessionId::new("fake".to_owned())?,
                    PrincipalId::new(x.principal.clone())?,
                ))
            });
        ready(Ok(found))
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

/// 不合格になったケースの位置（表の順）。
fn failed_at(mode: Mode) -> Vec<usize> {
    let report = block_on(run_cases(
        "fake",
        || Fake {
            mode,
            rows: Mutex::default(),
        },
        &session_lifetime_cases(),
    ));
    assert_eq!(report.executed(), 3, "0 件や欠けを合格と読まない（AUDB-6）");
    report
        .outcomes()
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
fn missing_checks_are_detected() {
    assert_eq!(failed_at(Mode::NoCheck), vec![0, 1]);
    assert_eq!(failed_at(Mode::NoLowerCheck), vec![0]);
    assert_eq!(failed_at(Mode::NoUpperCheck), vec![1]);
}

#[test]
fn off_by_one_boundaries_are_detected() {
    assert_eq!(failed_at(Mode::AcceptsExpiryAtCreation), vec![0]);
    assert_eq!(failed_at(Mode::AcceptsOneOverLimit), vec![1]);
    assert_eq!(failed_at(Mode::RejectsExactLimit), vec![2]);
}

#[test]
fn a_rejection_that_keeps_the_row_is_detected() {
    assert_eq!(failed_at(Mode::KeepsRejectedRow), vec![0, 1]);
}

#[test]
fn an_indeterminate_answer_is_not_a_rejection() {
    assert_eq!(failed_at(Mode::RejectsAsUnknown), vec![0, 1]);
}
