//! 延長のケース（`session_touch_cases`）の検知力を、試験専用の偽の実装で確かめる（TASK-224 3/8。SESS-19・SESS-20）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。合格は組込み先の合格にも `SESS-19` の確定にも数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    AuthenticatedSession, PresentedSession, PrincipalId, PrincipalSessionSummary, Recorded,
    Rejection, SessionAuthentication, SessionId, SessionOriginRevocation, SessionReauthentication,
    SessionRecord, SessionRevocation, SessionScopeAssignment, SessionStore, SessionTouchInterval,
    SessionTouchOutcome, SessionValueHash, StoreError,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::contract::session::SessionValueHashSource;
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::future::{Future, poll_fn, ready};
use std::hash::{DefaultHasher, Hasher};
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

/// 偽の実装の future はすぐに終わるので、上限つきで回して無限待ちにしない。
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

/// 1 回だけ譲り、同時の呼び出しを交互に進める。
async fn yield_once() {
    let mut yielded = false;
    poll_fn(|cx| {
        if yielded {
            return Poll::Ready(());
        }
        yielded = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Correct,
    /// 無操作の期限を見ない。
    IgnoresIdle,
    /// 無操作の期限ちょうどを通す。
    IncludesIdleBoundary,
    /// 有効の判定より先に間引き、切れた行も成功にする。
    ThinsBeforeValidity,
    /// 間引かない。
    NeverThins,
    /// 間隔ちょうども間引く。
    ThinsAtInterval,
    /// 読んでから、別の操作で書く。
    ReadThenWrite,
    /// 記録より前の時刻で巻き戻す。
    Rewinds,
    /// 未知の ID を別の拒否にする。
    SplitsRejection,
    /// 間引いたと答えて記録を変える。
    ThinnedStillWrites,
    /// 拒否と答えて記録を変える（拒否の理由ごと）。
    RejectedStillWrites(Side),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Side {
    Absolute,
    Idle,
    Revoked,
}

struct Row {
    hash: SessionValueHash,
    principal: Vec<u8>,
    created: i64,
    active: i64,
    expires: i64,
    idle: i64,
    revoked: bool,
}

impl Row {
    fn live(&self, mode: Mode, now: i64) -> bool {
        let idle = match mode {
            Mode::IgnoresIdle => true,
            Mode::IncludesIdleBoundary => now <= self.active + self.idle,
            _ => now < self.active + self.idle,
        };
        !self.revoked && now < self.expires && idle
    }

    /// 間引くか（`true` なら書かない）。
    fn thins(&self, mode: Mode, now: i64, interval: i64) -> bool {
        match mode {
            Mode::NeverThins => false,
            Mode::ThinsAtInterval => now <= self.active + interval,
            Mode::Rewinds => now >= self.active && now < self.active + interval,
            _ => now < self.active + interval,
        }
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

/// 行の `SessionId`（偽の実装の中の対応づけ）。
fn id_of(hash: &SessionValueHash) -> String {
    hash.expose().iter().map(|b| format!("{b:02x}")).collect()
}

fn expired() -> StoreError {
    StoreError::Rejected(Rejection::Expired)
}

impl Fake {
    /// 判定と書き込みを 1 回のロックで行う。
    fn touch(
        &self,
        id: &SessionId,
        now: i64,
        interval: i64,
    ) -> Result<SessionTouchOutcome, StoreError> {
        let mut rows = self.rows.lock().expect("lock");
        let Some(row) = rows.iter_mut().find(|x| id_of(&x.hash) == id.expose()) else {
            return Err(if self.mode == Mode::SplitsRejection {
                StoreError::Rejected(Rejection::AlreadyConsumed)
            } else {
                expired()
            });
        };
        if self.mode == Mode::ThinsBeforeValidity && row.thins(self.mode, now, interval) {
            return Ok(SessionTouchOutcome::Thinned);
        }
        if !row.live(self.mode, now) {
            let side = if row.revoked {
                Side::Revoked
            } else if now >= row.expires {
                Side::Absolute
            } else {
                Side::Idle
            };
            if self.mode == Mode::RejectedStillWrites(side) {
                row.active = now;
            }
            return Err(expired());
        }
        if row.thins(self.mode, now, interval) {
            if self.mode == Mode::ThinnedStillWrites {
                row.active = now;
            }
            return Ok(SessionTouchOutcome::Thinned);
        }
        row.active = now;
        Ok(SessionTouchOutcome::Recorded)
    }

    /// 判定を読んだ後で譲り、判定を見直さずに書く。
    async fn read_then_write(
        &self,
        id: &SessionId,
        now: i64,
        interval: i64,
    ) -> Result<SessionTouchOutcome, StoreError> {
        let read = {
            let rows = self.rows.lock().expect("lock");
            rows.iter()
                .find(|x| id_of(&x.hash) == id.expose())
                .filter(|x| x.live(self.mode, now))
                .map(|x| x.thins(self.mode, now, interval))
        };
        yield_once().await;
        match read {
            None => Err(expired()),
            Some(true) => Ok(SessionTouchOutcome::Thinned),
            Some(false) => {
                let mut rows = self.rows.lock().expect("lock");
                if let Some(row) = rows.iter_mut().find(|x| id_of(&x.hash) == id.expose()) {
                    row.active = now;
                }
                Ok(SessionTouchOutcome::Recorded)
            }
        }
    }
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
        self.rows.lock().expect("lock").push(Row {
            hash: SessionValueHash::new(r.value_hash().expose()),
            principal: r.principal().as_bytes().to_vec(),
            created: r.created_at_ms(),
            active: r.last_active_at_ms(),
            expires: r.expires_at_ms(),
            idle: r.idle_timeout_ms(),
            revoked: false,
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
            .expect("lock")
            .iter()
            .find(|x| x.hash.expose() == want && x.live(Mode::Correct, now_ms))
            .and_then(|x| {
                Some(AuthenticatedSession::new(
                    SessionId::new(id_of(&x.hash))?,
                    PrincipalId::new(x.principal.clone())?,
                ))
            });
        ready(Ok(found))
    }

    async fn touch_session(
        &self,
        id: &SessionId,
        now_ms: i64,
        interval: SessionTouchInterval,
    ) -> Result<SessionTouchOutcome, StoreError> {
        yield_once().await;
        if self.mode == Mode::ReadThenWrite {
            self.read_then_write(id, now_ms, interval.as_millis()).await
        } else {
            self.touch(id, now_ms, interval.as_millis())
        }
    }

    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        let mut rows = self.rows.lock().expect("lock");
        let out = match rows
            .iter_mut()
            .find(|x| id_of(&x.hash) == change.id().expose())
        {
            Some(x) => {
                x.revoked = true;
                Ok(())
            }
            None => Err(expired()),
        };
        ready(out)
    }

    fn list_principal_sessions(
        &self,
        principal: &PrincipalId,
        _: Option<&SessionId>,
        now_ms: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        let rows = self
            .rows
            .lock()
            .expect("lock")
            .iter()
            .filter(|x| x.principal == principal.as_bytes() && !x.revoked && now_ms < x.expires)
            .map(|x| {
                PrincipalSessionSummary::new(x.created, Some(x.created), x.active, x.expires, false)
            })
            .collect();
        ready(Ok(rows))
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
}

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake {
            mode,
            rows: Mutex::default(),
        },
        &contract::session::session_touch_cases(),
    ))
}

/// 不合格になったケースの位置（表の順）。
fn failed_at(mode: Mode) -> Vec<usize> {
    let r = run(mode);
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
    assert_eq!(failed_at(Mode::Correct), Vec::<usize>::new());
}

#[test]
fn ignoring_the_idle_timeout_is_detected() {
    assert_eq!(failed_at(Mode::IgnoresIdle), vec![0, 1, 2, 5]);
}

#[test]
fn accepting_the_idle_boundary_is_detected() {
    assert_eq!(failed_at(Mode::IncludesIdleBoundary), vec![0, 1, 2]);
}

#[test]
fn thinning_before_validity_is_detected() {
    assert_eq!(failed_at(Mode::ThinsBeforeValidity), vec![2]);
}

#[test]
fn never_thinning_is_detected() {
    assert_eq!(failed_at(Mode::NeverThins), vec![2, 3, 4]);
}

#[test]
fn thinning_at_the_interval_is_detected() {
    assert_eq!(failed_at(Mode::ThinsAtInterval), vec![3]);
}

#[test]
fn writing_after_a_separate_read_is_detected() {
    assert_eq!(failed_at(Mode::ReadThenWrite), vec![4]);
}

#[test]
fn rewinding_the_record_is_detected() {
    assert_eq!(failed_at(Mode::Rewinds), vec![3]);
}

#[test]
fn splitting_the_rejection_is_detected() {
    assert_eq!(failed_at(Mode::SplitsRejection), vec![5]);
}

#[test]
fn writing_while_reporting_thinned_is_detected() {
    assert_eq!(failed_at(Mode::ThinnedStillWrites), vec![2, 3, 4]);
}

#[test]
fn writing_while_rejecting_is_detected_where_the_list_shows_the_row() {
    // 失効済みの行は本人の一覧に出ないので、契約の口では時刻を読めず、落ちない。
    for (side, want) in [
        (Side::Absolute, vec![2, 5]),
        (Side::Idle, vec![0, 1]),
        (Side::Revoked, vec![]),
    ] {
        assert_eq!(failed_at(Mode::RejectedStillWrites(side)), want, "{side:?}");
    }
}
