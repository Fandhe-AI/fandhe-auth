//! ADB-3（AUDB-11）のセッション有効性のケースを、試験専用の偽の実装で確かめる（TASK-589 6/8）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。この合格は〔モック〕の確認で、AUDB-11 の充足・確定の根拠にしない（ACPT-7）。
//! 正式な変異（M3-x）は `tests/mutation/auth_code_m3.rs`。

use fandhe_auth_core::db_contract::{
    AuthCodeBinding, AuthCodeGrant, AuthCodeStore, AuthCodeValue, IssuedTokenSet, NewAuthCode,
    Recorded, Rejection, SessionId, SessionOriginRevocation, SessionRevocation, SessionStore,
    SessionTouchInterval, SessionTouchOutcome, StoreError,
};
use fandhe_auth_db_tests::contract::{
    self,
    auth_code::{AuthCodeIssuedReadBack, AuthCodePausedExchange, ExchangePause, IssuedCounts},
    session::SessionExpirySeed,
};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use fandhe_auth_secret::SecretString;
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

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &contract::auth_code::session_validity_cases(),
    ))
}

/// 壊し方。
#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    Correct,
    /// 交換がセッションを見ない。
    IgnoresSession,
    /// 止める前の読みの有効性を持ち越し、書き込みではセッションを見ない。
    StalePreRead,
    /// 失効が成功を返すが何も変えない。
    RevokeNoop,
    /// 交換がいつも拒否。
    NeverOk,
    /// 止める口が到達を知らせない。
    NeverArrives,
    /// セッション無効のとき成否不明を返す。
    RejectUnknown,
    /// 拒否しつつ発行物を保存する。
    StoresOnReject,
}

struct Session {
    key: SecretString,
    revoked: bool,
}

struct Code {
    value: SecretString,
    grant: AuthCodeGrant,
    session: SecretString,
    consumed: bool,
    stored: usize,
}

#[derive(Default)]
struct State {
    sessions: Vec<Session>,
    codes: Vec<Code>,
}

/// セッションとコードを 1 回のロックの中で扱う。
struct Fake {
    mode: Mode,
    state: Mutex<State>,
}

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            state: Mutex::default(),
        }
    }

    /// 交換の条件の読み。コードが未消費で、セッションが未失効なら `true`。
    fn live(&self, code: &AuthCodeValue) -> bool {
        let st = self.state.lock().expect("lock");
        st.codes
            .iter()
            .find(|c| c.value.expose() == code.secret().expose())
            .is_some_and(|c| {
                !c.consumed
                    && st
                        .sessions
                        .iter()
                        .any(|s| s.key.expose() == c.session.expose() && !s.revoked)
            })
    }

    /// 書き込み。`check_session` が偽ならセッションを見ない。
    fn write(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        check_session: bool,
    ) -> Result<AuthCodeGrant, StoreError> {
        let mut st = self.state.lock().expect("lock");
        let State { sessions, codes } = &mut *st;
        let Some(c) = codes
            .iter_mut()
            .find(|c| c.value.expose() == code.secret().expose())
        else {
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        };
        if self.mode == Mode::NeverOk {
            return Err(StoreError::Rejected(Rejection::Expired));
        }
        let session_live = sessions
            .iter()
            .any(|s| s.key.expose() == c.session.expose() && !s.revoked);
        if c.consumed {
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        }
        if check_session && !session_live {
            if self.mode == Mode::StoresOnReject {
                c.stored += 1;
            }
            return Err(if self.mode == Mode::RejectUnknown {
                StoreError::Unknown
            } else {
                StoreError::Rejected(Rejection::Expired)
            });
        }
        c.consumed = true;
        if !c.grant.matches(presented) {
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        }
        c.stored += 1;
        Ok(c.grant.clone())
    }
}

impl SessionExpirySeed for Fake {
    fn seed_session_with_expiry(
        &self,
        id: &SessionId,
        _created_at_ms: i64,
        _auth_time_ms: i64,
        _expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.state.lock().expect("lock").sessions.push(Session {
            key: SecretString::new(id.expose().to_owned()),
            revoked: false,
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
        _id: &SessionId,
        _now_ms: i64,
        _interval: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (rev, _) = revocation.into_parts();
        if self.mode != Mode::RevokeNoop {
            for s in &mut self.state.lock().expect("lock").sessions {
                if s.key.expose() == rev.id().expose() {
                    s.revoked = true;
                }
            }
        }
        std::future::ready(Ok(()))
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

impl AuthCodeStore for Fake {
    fn issue_auth_code(
        &self,
        code: &NewAuthCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.state.lock().expect("lock").codes.push(Code {
            value: SecretString::new(code.value().secret().expose().to_owned()),
            grant: code.grant().clone(),
            session: SecretString::new(code.session().expose().to_owned()),
            consumed: false,
            stored: 0,
        });
        std::future::ready(Ok(()))
    }

    fn exchange_auth_code(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        _now_ms: i64,
        _issued: Recorded<&IssuedTokenSet>,
    ) -> impl Future<Output = Result<AuthCodeGrant, StoreError>> + Send {
        std::future::ready(self.write(code, presented, self.mode != Mode::IgnoresSession))
    }
}

impl AuthCodePausedExchange for Fake {
    fn exchange_auth_code_paused(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        _now_ms: i64,
        _issued: Recorded<&IssuedTokenSet>,
        pause: &ExchangePause,
    ) -> impl Future<Output = Result<AuthCodeGrant, StoreError>> + Send {
        let live = self.live(code);
        async move {
            if self.mode != Mode::NeverArrives {
                pause.arrive();
                pause.released().await;
            }
            let check = !matches!(self.mode, Mode::IgnoresSession | Mode::StalePreRead);
            // 持ち越しの実装は、止める前の読みが有効なら書き込みでセッションを見ない。
            if self.mode == Mode::StalePreRead && !live {
                return Err(StoreError::Rejected(Rejection::Expired));
            }
            self.write(code, presented, check)
        }
    }
}

impl AuthCodeIssuedReadBack for Fake {
    fn count_issued(
        &self,
        code: &AuthCodeValue,
    ) -> impl Future<Output = Result<IssuedCounts, StoreError>> + Send {
        let st = self.state.lock().expect("lock");
        let stored = st
            .codes
            .iter()
            .find(|c| c.value.expose() == code.secret().expose())
            .map_or(0, |c| c.stored);
        std::future::ready(Ok(IssuedCounts {
            stored,
            live_refresh: stored.min(1),
            live_access_jti: stored.min(1),
        }))
    }
}

#[test]
fn correct_store_passes_both_cases() {
    let r = run(Mode::Correct);
    assert_eq!((r.executed(), r.failed()), (2, 0));
}

#[test]
fn broken_stores_fail_where_expected() {
    // (壊し方, 不合格になるケースの番号, 合格するケースの番号)
    let table: [(Mode, &[usize], &[usize]); 7] = [
        (Mode::IgnoresSession, &[0, 1], &[]),
        (Mode::StalePreRead, &[1], &[0]),
        (Mode::RevokeNoop, &[0, 1], &[]),
        (Mode::NeverOk, &[0, 1], &[]),
        (Mode::NeverArrives, &[1], &[0]),
        (Mode::RejectUnknown, &[0, 1], &[]),
        (Mode::StoresOnReject, &[0, 1], &[]),
    ];
    for (mode, fails, passes) in table {
        let r = run(mode);
        assert_eq!(r.executed(), 2, "{mode:?}");
        for i in fails {
            assert!(r.outcomes()[*i].failure().is_some(), "{mode:?} case {i}");
        }
        for i in passes {
            assert!(r.outcomes()[*i].failure().is_none(), "{mode:?} case {i}");
        }
    }
}

#[test]
fn failure_reasons_do_not_contain_secret_parts() {
    for mode in [
        Mode::IgnoresSession,
        Mode::StalePreRead,
        Mode::NeverOk,
        Mode::NeverArrives,
    ] {
        let r = run(mode);
        for o in r.outcomes() {
            let msg = o.failure().unwrap_or("");
            // 失敗の理由は段の名前・試行の番号・件数だけ。32 桁以上の 16 進の連なり（値）を含まない。
            let longest = msg
                .split(|c: char| !c.is_ascii_hexdigit())
                .map(str::len)
                .max()
                .unwrap_or(0);
            assert!(longest < 32);
        }
    }
}
