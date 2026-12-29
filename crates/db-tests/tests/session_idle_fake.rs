//! 無操作の期限のケース（`session_idle_cases`）の検知力を、試験専用の偽の実装で確かめる（TASK-224 1/8。SESS-19）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。合格は組込み先の合格にも `SESS-19` の確定にも数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    AuthenticatedSession, PresentedSession, PrincipalId, PrincipalSessionSummary, Recorded,
    Rejection, SessionAuthentication, SessionId, SessionOriginRevocation, SessionReauthentication,
    SessionRecord, SessionRenewal, SessionRevocation, SessionScopeAssignment, SessionStore,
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

#[derive(Clone, Copy)]
enum Mode {
    Correct,
    /// 無操作の期限を見ない。
    IgnoresIdle,
    /// 無操作の期限ちょうどを通す。
    IncludesBoundary,
    /// 行の値でなく固定の 1 時間を使う。
    FixedHour,
    /// 起点を最後の操作でなく作成時刻にする。
    FromCreation,
    /// 絶対期限を見ない。
    IgnoresAbsolute,
    /// 入れ替えで作る行だけ、渡された長さを捨てて固定の 1 時間を書く。
    RotateDropsIdle,
    /// 値の入れ替えで、行の長さを固定の 1 時間に付け直す。
    RenewResetsIdle,
    /// 値の入れ替えで、長さを「絶対期限 − 作成時刻」に付け直す。
    RenewRecomputesIdle,
    /// 値の入れ替えで、最後の操作の時刻を進める。
    RenewMovesActive,
}

struct Row {
    hash: SessionValueHash,
    principal: Vec<u8>,
    created: i64,
    active: i64,
    expires: i64,
    idle: i64,
}

impl Row {
    fn live(&self, mode: Mode, now: i64) -> bool {
        let absolute = matches!(mode, Mode::IgnoresAbsolute) || now < self.expires;
        let base = match mode {
            Mode::FromCreation => self.created,
            _ => self.active,
        };
        let idle = match mode {
            Mode::IgnoresIdle => true,
            Mode::IncludesBoundary => now <= base + self.idle,
            Mode::FixedHour => now < base + 3_600_000,
            _ => now < base + self.idle,
        };
        absolute && idle
    }
}

struct Fake {
    mode: Mode,
    rows: Mutex<Vec<Row>>,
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

fn row_of(r: &SessionRecord) -> Row {
    Row {
        hash: SessionValueHash::new(r.value_hash().expose()),
        principal: r.principal().as_bytes().to_vec(),
        created: r.created_at_ms(),
        active: r.last_active_at_ms(),
        expires: r.expires_at_ms(),
        idle: r.idle_timeout_ms(),
    }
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
        self.rows.lock().unwrap().push(row_of(&r));
        ready(Ok(()))
    }

    /// 旧い行を消して新しい行を置く。失効の記録と通知は持たない。
    fn rotate_session_with_notice(
        &self,
        presented: &PresentedSession,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, _) = record.into_parts();
        let old = fake_hash(presented).expose();
        let mut row = row_of(&r);
        if matches!(self.mode, Mode::RotateDropsIdle) {
            row.idle = 3_600_000;
        }
        let mut rows = self.rows.lock().unwrap();
        rows.retain(|x| x.hash.expose() != old);
        rows.push(row);
        ready(Ok(()))
    }

    /// ハッシュだけを替える（スコープ・失効・記録は持たない）。
    fn renew_session_value(
        &self,
        presented: &PresentedSession,
        renewal: Recorded<SessionRenewal>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = renewal.into_parts();
        let old = fake_hash(presented).expose();
        let mut rows = self.rows.lock().unwrap();
        let out = match rows.iter_mut().find(|x| x.hash.expose() == old) {
            Some(x) => {
                x.hash = SessionValueHash::new(change.value_hash().expose());
                match self.mode {
                    Mode::RenewResetsIdle => x.idle = 3_600_000,
                    Mode::RenewRecomputesIdle => x.idle = x.expires - x.created,
                    Mode::RenewMovesActive => x.active = change.at_ms(),
                    _ => {}
                }
                Ok(())
            }
            None => Err(StoreError::Rejected(Rejection::Expired)),
        };
        ready(out)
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
            .find(|x| x.hash.expose() == want && x.live(self.mode, now_ms))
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
    /// スコープは持たず、準備の保存だけを通す。
    fn assign_session_scope(
        &self,
        _: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Ok(()))
    }
    fn list_principal_sessions(
        &self,
        _: &PrincipalId,
        _: Option<&SessionId>,
        _: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake {
            mode,
            rows: Mutex::default(),
        },
        &contract::session::session_idle_cases(),
    ))
}

/// 不合格になったケースの位置（表の順）。
fn failed_at(r: &TableRun) -> Vec<usize> {
    assert_eq!(r.executed(), 5, "0 件や欠けを合格と読まない（AUDB-6）");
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
fn ignoring_the_idle_timeout_is_detected() {
    assert_eq!(failed_at(&run(Mode::IgnoresIdle)), vec![0, 1, 3, 4]);
}

#[test]
fn accepting_the_idle_boundary_is_detected() {
    assert_eq!(failed_at(&run(Mode::IncludesBoundary)), vec![0, 1, 3, 4]);
}

#[test]
fn a_fixed_one_hour_timeout_is_detected() {
    assert_eq!(failed_at(&run(Mode::FixedHour)), vec![0, 3, 4]);
}

#[test]
fn measuring_from_the_creation_time_is_detected() {
    assert_eq!(failed_at(&run(Mode::FromCreation)), vec![1]);
}

#[test]
fn ignoring_the_absolute_expiry_is_detected() {
    assert_eq!(failed_at(&run(Mode::IgnoresAbsolute)), vec![2]);
}

#[test]
fn dropping_the_idle_timeout_on_rotate_is_detected() {
    assert_eq!(failed_at(&run(Mode::RotateDropsIdle)), vec![3]);
}

#[test]
fn reassigning_the_idle_timeout_on_value_renewal_is_detected() {
    assert_eq!(failed_at(&run(Mode::RenewResetsIdle)), vec![4]);
    assert_eq!(failed_at(&run(Mode::RenewRecomputesIdle)), vec![4]);
}

#[test]
fn moving_the_last_activity_on_value_renewal_is_detected() {
    assert_eq!(failed_at(&run(Mode::RenewMovesActive)), vec![4]);
}
