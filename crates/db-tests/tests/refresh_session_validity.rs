//! 失効・期限切れのセッションの refresh の回転の拒否（AUDB-48。TASK-609 7/8）を、試験専用の偽の実装で確かめる。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもなく、合格は〔モック〕の確認で AUDB-48 の根拠にしない（ACPT-7）。
//! 正式な変異への追加は 8/8（#1529）。

use fandhe_auth_core::db_contract::{
    NewRefresh, Recorded, RefreshJti, RefreshLineageRevocation, RefreshRotation,
    RefreshRotationOutcome, Rejection, SessionId, SessionOriginRevocation, SessionRevocation,
    SessionStore, SessionTouchInterval, SessionTouchOutcome, StoreError, TokenStore,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::contract::session::SessionExpirySeed;
use fandhe_auth_db_tests::contract::token::session_validity::SessionOwnedRefreshSeed;
use fandhe_auth_db_tests::contract::token::{RefreshReuseEffects, RefreshReuseReadBack};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::future::Future;
use std::hash::{Hash, Hasher};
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

fn digest(plain: &str) -> u64 {
    let mut h = DefaultHasher::new();
    plain.hash(&mut h);
    h.finish()
}

/// 壊し方。`Correct` が対照。
#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    Correct,
    /// セッションの失効を見ない。
    IgnoresRevocation,
    /// セッションの期限を見ない。
    IgnoresExpiry,
    /// 期限の判定が `now <= E`。
    InclusiveExpiry,
    /// 拒否の前に旧いものを消費する。
    ConsumesOnReject,
    /// 拒否でも新しいものを発行する。
    IssuesOnReject,
    /// セッションが無効のとき成否不明を返す。
    ReturnsUnknown,
    /// 常に拒否する。
    NeverRotates,
    /// 失効の口が全セッションを失効させる。
    RevokesEverySession,
}

struct Session {
    expires_at_ms: i64,
    revoked: bool,
}

struct Row {
    jti: Vec<u8>,
    /// セッション値は平文で持たず照合用の摘要だけを持つ（SECR-30・SECR-33）。
    session: u64,
    exp: i64,
    consumed: bool,
}

#[derive(Default)]
struct State {
    sessions: HashMap<u64, Session>,
    rows: HashMap<u64, Row>,
}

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
}

impl SessionExpirySeed for Fake {
    fn seed_session_with_expiry(
        &self,
        id: &SessionId,
        _created_at_ms: i64,
        _auth_time_ms: i64,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.state.lock().expect("lock").sessions.insert(
            digest(id.expose()),
            Session {
                expires_at_ms,
                revoked: false,
            },
        );
        std::future::ready(Ok(()))
    }
}

impl SessionOwnedRefreshSeed for Fake {
    fn seed_session_refresh(
        &self,
        session: &SessionId,
        first: &NewRefresh,
        _: &fandhe_auth_core::db_contract::AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.state.lock().expect("lock").rows.insert(
            digest(first.secret().expose()),
            Row {
                jti: first.jti().as_bytes().to_vec(),
                session: digest(session.expose()),
                exp: first.expires_at_ms(),
                consumed: false,
            },
        );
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
        _: &fandhe_auth_core::db_contract::PresentedSession,
        _: i64,
    ) -> impl Future<
        Output = Result<Option<fandhe_auth_core::db_contract::AuthenticatedSession>, StoreError>,
    > + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn list_principal_sessions(
        &self,
        _: &fandhe_auth_core::db_contract::PrincipalId,
        _: Option<&SessionId>,
        _: i64,
    ) -> impl Future<
        Output = Result<Vec<fandhe_auth_core::db_contract::PrincipalSessionSummary>, StoreError>,
    > + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn touch_session(
        &self,
        _: &SessionId,
        _: i64,
        _: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (rev, _) = revocation.into_parts();
        for (id, s) in &mut self.state.lock().expect("lock").sessions {
            if *id == digest(rev.id().expose()) || self.mode == Mode::RevokesEverySession {
                s.revoked = true;
            }
        }
        std::future::ready(Ok(()))
    }

    fn revoke_sessions_by_connection(
        &self,
        _: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn record_session_reauthentication(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn session_authentication(
        &self,
        _: &SessionId,
        _: i64,
    ) -> impl Future<
        Output = Result<Option<fandhe_auth_core::db_contract::SessionAuthentication>, StoreError>,
    > + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn assign_session_scope(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl TokenStore for Fake {
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        std::future::ready(self.rotate(rotation))
    }

    fn revoke_refresh_lineage(
        &self,
        _: Recorded<RefreshLineageRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl Fake {
    fn rotate(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> Result<RefreshRotationOutcome, StoreError> {
        let (change, _) = rotation.into_parts();
        let key = digest(change.presented().secret().expose());
        let next = change.next();
        let now = change.now_ms();
        let uniform = StoreError::Rejected(Rejection::Expired);
        let mut guard = self.state.lock().expect("lock");
        let st = &mut *guard;
        let new_row = |session: u64| Row {
            jti: next.jti().as_bytes().to_vec(),
            session,
            exp: next.expires_at_ms(),
            consumed: false,
        };
        let Some((session, consumed, exp)) =
            st.rows.get(&key).map(|r| (r.session, r.consumed, r.exp))
        else {
            return Err(uniform);
        };
        if consumed {
            return Ok(RefreshRotationOutcome::ReuseDetected);
        }
        let session_ok = st.sessions.get(&session).is_some_and(|s| {
            let fresh = if self.mode == Mode::InclusiveExpiry {
                now <= s.expires_at_ms
            } else {
                now < s.expires_at_ms
            };
            (self.mode == Mode::IgnoresRevocation || !s.revoked)
                && (self.mode == Mode::IgnoresExpiry || fresh)
        });
        if self.mode == Mode::NeverRotates || now >= exp || !session_ok {
            if self.mode == Mode::ConsumesOnReject {
                st.rows.get_mut(&key).expect("row").consumed = true;
            }
            if self.mode == Mode::IssuesOnReject {
                st.rows
                    .insert(digest(next.secret().expose()), new_row(session));
            }
            return Err(if self.mode == Mode::ReturnsUnknown && !session_ok {
                StoreError::Unknown
            } else {
                uniform
            });
        }
        st.rows.get_mut(&key).expect("row").consumed = true;
        st.rows
            .insert(digest(next.secret().expose()), new_row(session));
        Ok(RefreshRotationOutcome::Rotated)
    }
}

impl RefreshReuseReadBack for Fake {
    fn count_refresh_effects(
        &self,
        jtis: &[RefreshJti],
        now_ms: i64,
    ) -> impl Future<Output = Result<RefreshReuseEffects, StoreError>> + Send {
        let st = self.state.lock().expect("lock");
        let mut out = RefreshReuseEffects {
            stored: 0,
            active: 0,
            revoked_records: 0,
        };
        for j in jtis {
            if let Some(row) = st.rows.values().find(|r| r.jti == j.as_bytes()) {
                out.stored += 1;
                if !row.consumed && now_ms < row.exp {
                    out.active += 1;
                }
            }
        }
        std::future::ready(Ok(out))
    }
}

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &contract::token::session_validity::session_validity_cases(),
    ))
}

#[test]
fn correct_store_passes_both_cases() {
    let r = run(Mode::Correct);
    assert_eq!((r.executed(), r.failed()), (2, 0));
}

#[test]
fn broken_stores_fail_where_expected() {
    // (壊し方, 不合格になるケースの番号, 合格するケースの番号)
    let table: [(Mode, &[usize], &[usize]); 8] = [
        (Mode::IgnoresRevocation, &[0], &[1]),
        (Mode::IgnoresExpiry, &[1], &[0]),
        (Mode::InclusiveExpiry, &[1], &[0]),
        (Mode::ConsumesOnReject, &[0, 1], &[]),
        (Mode::IssuesOnReject, &[0, 1], &[]),
        (Mode::ReturnsUnknown, &[0, 1], &[]),
        (Mode::NeverRotates, &[0, 1], &[]),
        (Mode::RevokesEverySession, &[0], &[1]),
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
        Mode::IgnoresRevocation,
        Mode::IgnoresExpiry,
        Mode::NeverRotates,
    ] {
        for o in run(mode).outcomes() {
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

#[test]
fn suite_ids_match_the_grant_suite_table() {
    // TASK-609 8/8: 流したケースの ID が一式の対応表と過不足なく一致する（AUDB-48）。
    let r = run(Mode::Correct);
    assert_eq!(r.failed(), 0);
    contract::grant_suite::assert_table_matches(
        "token::session_validity::session_validity_cases",
        r.outcomes().iter().map(|o| o.id()).collect(),
    );
}
