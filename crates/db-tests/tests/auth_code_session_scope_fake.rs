//! 持ち主のスコープと交換のケース（`session_scope_cases`。#8059）の検知力を、試験専用の偽の実装で確かめる。
//! 値は摘要だけを持つ。合格は〔モック〕の確認で、`LIFE-29`・`AUDB-48` の確定に数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    AuthCodeBinding, AuthCodeGrant, AuthCodeStore, AuthCodeValue, AuthenticatedSession,
    IssuedTokenSet, NewAuthCode, PresentedSession, PrincipalId, PrincipalSessionSummary, Recorded,
    Rejection, SessionAuthentication, SessionId, SessionOriginRevocation, SessionReauthentication,
    SessionRecord, SessionRevocation, SessionScope, SessionScopeAssignment, SessionStore,
    SessionTouchInterval, SessionTouchOutcome, SessionValueHash, StoreError,
};
use fandhe_auth_db_tests::contract::auth_code::injection::{AuthCodeRecordReadBack, RecordCounts};
use fandhe_auth_db_tests::contract::auth_code::{
    AuthCodeIssuedReadBack, IssuedCounts, session_scope_cases,
};
use fandhe_auth_db_tests::contract::session::{SessionRecoveryScopeSeed, SessionValueHashSource};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::collections::HashSet;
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

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mode {
    Correct,
    /// 交換がスコープを見ない（条件を省く対照）。
    IgnoresScope,
    /// 復旧のスコープだけを拒否し、未保存を通す。
    RejectsRecoveryOnly,
    /// 未保存だけを拒否し、復旧のスコープを通す。
    RejectsUnsavedOnly,
    /// 拒否を返すがコードを消費する。
    ConsumesOnReject,
    /// 通常のスコープでないと、不一致の提示でも消費しない（`OPRV-32` を破る）。
    KeepsOnMismatch,
    /// 同じく、`redirect_uri` か PKCE を省いた提示のときだけ消費しない。
    KeepsOnOmission,
    /// 同じく、PKCE だけが違う提示のときだけ消費しない。
    KeepsOnPkceMismatch,
    /// 同じく、`redirect_uri` だけが違う提示のときだけ消費しない。
    KeepsOnRedirectMismatch,
    /// クライアントだけが違うときに消費しない。
    KeepsOnClientMismatch,
    /// セッションが無効でも、不一致の提示ならコードを消費する（条件の OR の括弧落ち）。
    ConsumesMismatchOnInvalidSession,
    /// 不一致の提示の拒否で記録を書く。
    RecordsOnMismatch,
    /// 拒否のときにセッションを失効させる。
    RevokesSessionOnReject,
    /// 拒否を返すが系列（refresh）を残す。
    LeavesLineageOnReject,
    /// 拒否を返すが発行物を残す。
    LeavesIssuedOnReject,
    /// 拒否を返すが記録を書く。
    RecordsOnReject,
    /// 保存されていない値と別の拒否で返す。
    RejectsDifferently,
    /// 通常のスコープでも拒否する。
    NeverOk,
}

struct Session {
    hash: [u8; 32],
    principal: Vec<u8>,
    scope: Option<SessionScope>,
    revoked: bool,
    expires: i64,
}

struct Code {
    value: [u8; 32],
    grant: AuthCodeGrant,
    session: String,
    expires: i64,
    consumed: bool,
    stored: usize,
    records: RecordCounts,
}

#[derive(Default)]
struct State {
    sessions: Vec<Session>,
    codes: Vec<Code>,
    /// 保存済みの refresh の jti。
    refresh: HashSet<Vec<u8>>,
}

struct Fake {
    mode: Mode,
    state: Mutex<State>,
}

/// 試験専用の摘要で、暗号用ではない。
fn digest(plain: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (salt, chunk) in (0u8..).zip(out.chunks_mut(8)) {
        let mut h = DefaultHasher::new();
        h.write_u8(salt);
        h.write(plain.as_bytes());
        chunk.copy_from_slice(&h.finish().to_le_bytes());
    }
    out
}

fn id_of(hash: [u8; 32]) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

fn used() -> StoreError {
    StoreError::Rejected(Rejection::AlreadyConsumed)
}

fn expired() -> StoreError {
    StoreError::Rejected(Rejection::Expired)
}

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            state: Mutex::default(),
        }
    }

    fn exchange(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
    ) -> Result<AuthCodeGrant, StoreError> {
        let (set, _) = issued.into_parts();
        let jti = set.refresh().jti().as_bytes().to_vec();
        let key = digest(code.secret().expose());
        let mut guard = self.state.lock().unwrap();
        let State {
            sessions,
            codes,
            refresh,
        } = &mut *guard;
        let c = codes.iter_mut().find(|c| c.value == key).ok_or_else(used)?;
        if c.consumed {
            return Err(used());
        }
        if now_ms >= c.expires {
            return Err(expired());
        }
        let session = sessions.iter_mut().find(|s| id_of(s.hash) == c.session);
        let session = session.ok_or_else(expired)?;
        if session.revoked || now_ms >= session.expires {
            if self.mode == Mode::ConsumesMismatchOnInvalidSession && !c.grant.matches(presented) {
                c.consumed = true;
            }
            return Err(expired());
        }
        let scope = session.scope;
        let allowed = match self.mode {
            Mode::IgnoresScope => true,
            Mode::RejectsRecoveryOnly => scope != Some(SessionScope::RecoveryPasskeyRegistration),
            Mode::RejectsUnsavedOnly => scope.is_some(),
            _ => scope == Some(SessionScope::Standard),
        };
        let matches = c.grant.matches(presented);
        // 省略の無い提示のうち、違う欄がその 1 つだけかを見る。
        let same_client = presented.client() == c.grant.client();
        let uri = presented
            .redirect_uri()
            .map(|u| u == c.grant.redirect_uri());
        let pkce = presented.pkce().map(|p| p == c.grant.pkce());
        let keeps = match self.mode {
            Mode::KeepsOnMismatch => true,
            Mode::KeepsOnOmission => uri.is_none() || pkce.is_none(),
            Mode::KeepsOnPkceMismatch => same_client && uri == Some(true) && pkce == Some(false),
            Mode::KeepsOnRedirectMismatch => {
                same_client && uri == Some(false) && pkce == Some(true)
            }
            Mode::KeepsOnClientMismatch => !same_client && uri == Some(true) && pkce == Some(true),
            _ => false,
        };
        if !allowed && (matches || keeps) {
            match self.mode {
                Mode::ConsumesOnReject => c.consumed = true,
                Mode::LeavesLineageOnReject => {
                    refresh.insert(jti);
                }
                Mode::LeavesIssuedOnReject => c.stored = 1,
                Mode::RecordsOnReject => c.records.revocation = 1,
                Mode::RevokesSessionOnReject => session.revoked = true,
                Mode::RejectsDifferently => return Err(expired()),
                _ => {}
            }
            return Err(used());
        }
        if !allowed && self.mode == Mode::RecordsOnMismatch {
            c.records.revocation = 1;
        }
        if self.mode == Mode::NeverOk && matches {
            return Err(expired());
        }
        c.consumed = true;
        if !matches {
            return Err(used());
        }
        if !refresh.insert(jti) {
            return Err(StoreError::Unknown);
        }
        c.stored = 1;
        c.records.issuance = 1;
        Ok(c.grant.clone())
    }
}

impl SessionValueHashSource for Fake {
    fn session_value_hash(&self, presented: &PresentedSession) -> SessionValueHash {
        SessionValueHash::new(digest(presented.secret().expose()))
    }
}

impl SessionRecoveryScopeSeed for Fake {
    async fn seed_recovery_scope(&self, session: &SessionId) -> Result<(), StoreError> {
        let mut st = self.state.lock().unwrap();
        let row = st
            .sessions
            .iter_mut()
            .find(|s| id_of(s.hash) == session.expose() && s.scope.is_none())
            .ok_or(StoreError::Unknown)?;
        row.scope = Some(SessionScope::RecoveryPasskeyRegistration);
        Ok(())
    }
}

impl SessionStore for Fake {
    fn insert_session(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, _) = record.into_parts();
        self.state.lock().unwrap().sessions.push(Session {
            hash: r.value_hash().expose(),
            principal: r.principal().as_bytes().to_vec(),
            scope: None,
            revoked: false,
            expires: r.expires_at_ms(),
        });
        ready(Ok(()))
    }

    fn authenticate_session(
        &self,
        presented: &PresentedSession,
        _now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        let want = digest(presented.secret().expose());
        let found = self
            .state
            .lock()
            .unwrap()
            .sessions
            .iter()
            .find(|s| s.hash == want)
            .and_then(|s| {
                Some(AuthenticatedSession::new(
                    SessionId::new(id_of(s.hash))?,
                    PrincipalId::new(s.principal.clone())?,
                ))
            });
        ready(Ok(found))
    }

    fn session_authentication(
        &self,
        id: &SessionId,
        _now_ms: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        let found = self
            .state
            .lock()
            .unwrap()
            .sessions
            .iter()
            .find(|s| id_of(s.hash) == id.expose() && !s.revoked)
            .map(|s| SessionAuthentication::new(None, s.scope));
        ready(Ok(found))
    }

    fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = assignment.into_parts();
        let out = self
            .state
            .lock()
            .unwrap()
            .sessions
            .iter_mut()
            .find(|s| id_of(s.hash) == change.id().expose() && s.scope.is_none())
            .map(|s| s.scope = Some(change.scope()))
            .ok_or_else(expired);
        ready(out)
    }

    fn list_principal_sessions(
        &self,
        _: &PrincipalId,
        _: Option<&SessionId>,
        _: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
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
}

impl AuthCodeStore for Fake {
    fn issue_auth_code(
        &self,
        code: &NewAuthCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.state.lock().unwrap().codes.push(Code {
            value: digest(code.value().secret().expose()),
            grant: code.grant().clone(),
            session: code.session().expose().to_owned(),
            expires: code.expires_at_ms(),
            consumed: false,
            stored: 0,
            records: RecordCounts {
                issuance: 0,
                revocation: 0,
            },
        });
        ready(Ok(()))
    }

    fn exchange_auth_code(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
    ) -> impl Future<Output = Result<AuthCodeGrant, StoreError>> + Send {
        ready(self.exchange(code, presented, now_ms, issued))
    }
}

impl AuthCodeIssuedReadBack for Fake {
    fn count_issued(
        &self,
        code: &AuthCodeValue,
    ) -> impl Future<Output = Result<IssuedCounts, StoreError>> + Send {
        let key = digest(code.secret().expose());
        let st = self.state.lock().unwrap();
        let stored = st
            .codes
            .iter()
            .find(|c| c.value == key)
            .map_or(0, |c| c.stored);
        ready(Ok(IssuedCounts {
            stored,
            live_refresh: stored,
            live_access_jti: stored,
        }))
    }
}

impl AuthCodeRecordReadBack for Fake {
    fn count_records(
        &self,
        code: &AuthCodeValue,
    ) -> impl Future<Output = Result<RecordCounts, StoreError>> + Send {
        let key = digest(code.secret().expose());
        let st = self.state.lock().unwrap();
        let found = st.codes.iter().find(|c| c.value == key).map(|c| c.records);
        ready(Ok(found.unwrap_or(RecordCounts {
            issuance: 0,
            revocation: 0,
        })))
    }
}

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &session_scope_cases(),
    ))
}

#[test]
fn correct_store_passes_both_cases() {
    let r = run(Mode::Correct);
    assert_eq!((r.executed(), r.failed()), (2, 0));
}

#[test]
fn broken_stores_fail_for_the_expected_reason() {
    const NOT_UNKNOWN: &str = "rejected: not rejected as an unknown code";
    const CONSUMED: &str = "rejected code is not left unconsumed";
    const CONTROL: &str = "control: exchange not ok";
    const KEPT: &str = "mismatched code is not left consumed";
    // (壊し方, [復旧のスコープ, 未保存] の不合格の理由。`None` は合格)
    let table: [(Mode, [Option<&str>; 2]); 17] = [
        (Mode::IgnoresScope, [Some(NOT_UNKNOWN); 2]),
        (Mode::RejectsRecoveryOnly, [None, Some(NOT_UNKNOWN)]),
        (Mode::RejectsUnsavedOnly, [Some(NOT_UNKNOWN), None]),
        (Mode::ConsumesOnReject, [Some(CONSUMED); 2]),
        (Mode::KeepsOnMismatch, [Some(KEPT); 2]),
        (Mode::KeepsOnOmission, [Some(KEPT); 2]),
        (Mode::KeepsOnPkceMismatch, [Some(KEPT); 2]),
        (Mode::KeepsOnRedirectMismatch, [Some(KEPT); 2]),
        (Mode::KeepsOnClientMismatch, [Some(KEPT); 2]),
        (
            Mode::ConsumesMismatchOnInvalidSession,
            [Some("expired session: exchange not ok"); 2],
        ),
        (
            Mode::RecordsOnMismatch,
            [Some("mismatch: records not empty"); 2],
        ),
        (
            Mode::RevokesSessionOnReject,
            [Some("rejected: session changed"); 2],
        ),
        (Mode::LeavesLineageOnReject, [Some(CONTROL); 2]),
        (Mode::LeavesIssuedOnReject, [Some("rejected: stored=1"); 2]),
        (
            Mode::RecordsOnReject,
            [Some("rejected: records not empty"); 2],
        ),
        (Mode::RejectsDifferently, [Some(NOT_UNKNOWN); 2]),
        (Mode::NeverOk, [Some(CONTROL); 2]),
    ];
    for (mode, expected) in table {
        let r = run(mode);
        assert_eq!(r.executed(), 2, "{mode:?}");
        for (i, want) in expected.iter().enumerate() {
            let got = r.outcomes()[i].failure();
            match want {
                Some(reason) => assert!(
                    got.is_some_and(|m| m.contains(reason)),
                    "{mode:?} case {i}: {got:?}"
                ),
                None => assert_eq!(got, None, "{mode:?} case {i}"),
            }
        }
    }
}
