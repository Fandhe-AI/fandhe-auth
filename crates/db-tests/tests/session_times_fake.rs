//! 4 つの時刻のケース（`session_times_cases`）を、試験専用の偽の実装で確かめる（TASK-213 6/8。SESS-13）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。合格は組込み先の合格にも `SESS-13` の確定にも数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    AuthenticatedSession, PresentedSession, PrincipalId, PrincipalSessionSummary, Recorded,
    Rejection, SessionAuthentication, SessionId, SessionOriginRevocation, SessionReauthentication,
    SessionRecord, SessionRevocation, SessionScope, SessionScopeAssignment, SessionStore,
    SessionTouchInterval, SessionTouchOutcome, SessionValueHash, StoreError,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::contract::session::SessionValueHashSource;
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::future::{Future, ready};
use std::hash::{DefaultHasher, Hasher};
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
    /// ログイン直後の `auth_time` を作成時刻からずらす。
    LoginAuthTimeDiffers,
    /// 再認証が成功を返すが何も変えない。
    ReauthNoop,
    /// 再認証で作成時刻も書く。
    ReauthMovesCreated,
    /// 再認証で絶対期限を延ばす。
    ReauthExtendsExpiry,
    /// 再認証で最後の操作の時刻も書く。
    ReauthMovesLastActive,
    /// 再認証が同じ本人の全行を更新する。
    ReauthUpdatesAllOfPrincipal,
    /// 拒否を返しつつ書く。
    RejectedReauthWrites,
    /// 再認証が成否不明。
    Unknown,
    /// 無い `auth_time` を作成時刻で埋める。
    FillsAbsentAuthTime,
}

struct Row {
    hash: SessionValueHash,
    principal: Vec<u8>,
    created: i64,
    auth: Option<i64>,
    active: i64,
    expires: i64,
    standard: bool,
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

/// 行の `SessionId`（偽の実装の中の対応づけ）。
fn id_of(hash: &SessionValueHash) -> String {
    hash.expose().iter().map(|b| format!("{b:02x}")).collect()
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
        let shift = i64::from(self.mode == Mode::LoginAuthTimeDiffers);
        self.rows.lock().unwrap().push(Row {
            hash: SessionValueHash::new(r.value_hash().expose()),
            principal: r.principal().as_bytes().to_vec(),
            created: r.created_at_ms(),
            auth: match self.mode {
                Mode::FillsAbsentAuthTime => r.auth_time_ms().or(Some(r.created_at_ms())),
                _ => r.auth_time_ms().map(|t| t + shift),
            },
            active: r.last_active_at_ms(),
            expires: r.expires_at_ms(),
            standard: false,
        });
        ready(Ok(()))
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
            .find(|x| x.hash.expose() == want && now_ms < x.expires)
            .and_then(|x| {
                Some(AuthenticatedSession::new(
                    SessionId::new(id_of(&x.hash))?,
                    PrincipalId::new(x.principal.clone())?,
                ))
            });
        ready(Ok(found))
    }

    fn touch_session(
        &self,
        id: &SessionId,
        now_ms: i64,
        _: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        let mut rows = self.rows.lock().unwrap();
        let out = match rows
            .iter_mut()
            .find(|x| id_of(&x.hash) == id.expose() && now_ms < x.expires)
        {
            Some(x) => {
                x.active = x.active.max(now_ms);
                Ok(())
            }
            None => Err(StoreError::Rejected(Rejection::Expired)),
        };
        ready(out.map(|()| SessionTouchOutcome::Recorded))
    }

    fn record_session_reauthentication(
        &self,
        reauthentication: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = reauthentication.into_parts();
        let at = change.at_ms();
        let mut rows = self.rows.lock().unwrap();
        let target = rows
            .iter()
            .position(|x| id_of(&x.hash) == change.id().expose());
        let out = match target {
            _ if self.mode == Mode::Unknown => Err(StoreError::Unknown),
            Some(i) if at < rows[i].expires && rows[i].standard => {
                let who = rows[i].principal.clone();
                for (j, x) in rows.iter_mut().enumerate() {
                    let all = self.mode == Mode::ReauthUpdatesAllOfPrincipal && x.principal == who;
                    if (j != i && !all) || self.mode == Mode::ReauthNoop {
                        continue;
                    }
                    x.auth = x.auth.max(Some(at));
                    match self.mode {
                        Mode::ReauthMovesCreated => x.created = at,
                        Mode::ReauthExtendsExpiry => x.expires += 1,
                        Mode::ReauthMovesLastActive => x.active = at,
                        _ => {}
                    }
                }
                Ok(())
            }
            found => {
                if let Some(i) = found
                    && self.mode == Mode::RejectedReauthWrites
                {
                    rows[i].auth = Some(at);
                }
                Err(StoreError::Rejected(Rejection::Expired))
            }
        };
        ready(out)
    }

    fn list_principal_sessions(
        &self,
        principal: &PrincipalId,
        _current: Option<&SessionId>,
        now_ms: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        let out = self
            .rows
            .lock()
            .unwrap()
            .iter()
            .filter(|x| x.principal == principal.as_bytes() && now_ms < x.expires)
            .map(|x| PrincipalSessionSummary::new(x.created, x.auth, x.active, x.expires, false))
            .collect();
        ready(Ok(out))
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
    fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        let found = self
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|x| id_of(&x.hash) == id.expose() && now_ms < x.expires)
            .map(|x| {
                SessionAuthentication::new(x.auth, x.standard.then_some(SessionScope::Standard))
            });
        ready(Ok(found))
    }
    fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = assignment.into_parts();
        let mut rows = self.rows.lock().unwrap();
        let out = rows
            .iter_mut()
            .find(|x| id_of(&x.hash) == change.id().expose())
            .map(|x| x.standard = change.scope() == SessionScope::Standard)
            .ok_or(StoreError::Rejected(Rejection::Expired));
        ready(out)
    }
}

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &contract::session::session_times_cases(),
    ))
}

/// 不合格になったケースの位置（表の順）。
fn failed_at(r: &TableRun) -> Vec<usize> {
    assert_eq!(r.executed(), 3, "0 件や欠けを合格と読まない（AUDB-6）");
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
fn differing_login_auth_time_is_detected() {
    assert_eq!(failed_at(&run(Mode::LoginAuthTimeDiffers)), vec![0, 1]);
}

#[test]
fn reauth_that_changes_nothing_is_detected() {
    assert_eq!(failed_at(&run(Mode::ReauthNoop)), vec![0, 1, 2]);
}

#[test]
fn reauth_moving_the_created_time_is_detected() {
    assert_eq!(failed_at(&run(Mode::ReauthMovesCreated)), vec![0, 1, 2]);
}

#[test]
fn reauth_extending_the_expiry_is_detected() {
    assert_eq!(failed_at(&run(Mode::ReauthExtendsExpiry)), vec![0, 1, 2]);
}

#[test]
fn reauth_moving_the_last_activity_is_detected() {
    assert_eq!(failed_at(&run(Mode::ReauthMovesLastActive)), vec![0, 1, 2]);
}

#[test]
fn reauth_updating_other_sessions_is_detected() {
    assert_eq!(failed_at(&run(Mode::ReauthUpdatesAllOfPrincipal)), vec![1]);
}

#[test]
fn rejected_reauth_that_writes_is_detected() {
    assert_eq!(failed_at(&run(Mode::RejectedReauthWrites)), vec![0]);
}

#[test]
fn filling_an_absent_auth_time_is_detected() {
    assert_eq!(failed_at(&run(Mode::FillsAbsentAuthTime)), vec![2]);
}

#[test]
fn indeterminate_reauth_is_a_failure() {
    assert_eq!(failed_at(&run(Mode::Unknown)), vec![0, 1, 2]);
}

/// 提示値・ハッシュ・セッション ID はどれも長い 16 進なので、理由に 16 桁以上の 16 進が無いことで確かめる。
#[test]
fn failure_reasons_carry_no_values() {
    let modes = [
        Mode::LoginAuthTimeDiffers,
        Mode::ReauthNoop,
        Mode::ReauthMovesCreated,
        Mode::ReauthUpdatesAllOfPrincipal,
        Mode::RejectedReauthWrites,
        Mode::Unknown,
    ];
    let mut seen = 0;
    for mode in modes {
        for o in run(mode).outcomes() {
            let Some(reason) = o.failure() else { continue };
            seen += 1;
            let longest = reason
                .split(|c: char| !c.is_ascii_hexdigit())
                .map(str::len)
                .max()
                .unwrap_or(0);
            assert!(longest < 16, "a failure reason carries a long hex run");
        }
    }
    assert!(seen > 0, "no failure reason was checked");
}
