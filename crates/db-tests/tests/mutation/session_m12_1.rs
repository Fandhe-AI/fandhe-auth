//! 変異 M12-1: 延長を「行を読み、期限を延ばした行全体を書き戻す」形にした実装（TASK-598 4/4。ADB-12・AUDB-21）。
//!
//! 読んだ時点の失効の状態を書き戻すので、間に入った失効を消して蘇らせる。対照は 1 往復の条件付き更新。
//! 間引き（T_touch。SESS-20）を保存先が判定する形の確認もここに置く。
//! 〔モック〕の確認で、AUDB-21・SESS-20 の確定にも組込み先の合格にも数えない（ACPT-7）。名前は仮称で人の確認待ち。
//! 不合格の理由に段の名前・試行の番号だけを入れ、セッション値を出さない（SECR-23〜27）。

use super::frame::{Detection, Mutant, MutationSummary, Shape, run_mutant};
use super::{block_on, join_all, yield_once};
use fandhe_auth_core::auth_config::AuthConfig;
use fandhe_auth_core::db_contract::{
    ChangeKind, Recorded, Rejection, SessionId, SessionOriginRevocation, SessionRevocation,
    SessionStore, SessionTouchInterval, SessionTouchOutcome, StoreError,
};
use fandhe_auth_db_tests::contract::{
    self,
    session::{SessionExpirySeed, SessionPausedTouch, TouchPause},
};
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_secret::SecretString;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// 対照: 1 往復の条件付き更新。
    Conditional,
    /// 変異 M12-1: 読んで、行全体を書き戻す。
    RewriteWholeRow,
}

#[derive(Clone, Copy)]
struct Snap {
    expires: i64,
    last_active: i64,
    revoked: Option<i64>,
}

impl Snap {
    fn live(&self, now: i64) -> bool {
        self.revoked.is_none() && now < self.expires
    }
}

/// セッション値は `SecretString` で持ち、比較の直前だけ `expose` する（SECR-16）。
struct Row {
    key: SecretString,
    snap: Snap,
}

struct SimSessions {
    mode: Mode,
    rows: Mutex<Vec<Row>>,
    trips: AtomicUsize,
    writes: AtomicUsize,
}

fn expired() -> StoreError {
    StoreError::Rejected(Rejection::Expired)
}

fn key(id: &SessionId) -> SecretString {
    SecretString::new(id.expose().to_owned())
}

impl SimSessions {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            rows: Mutex::default(),
            trips: AtomicUsize::new(0),
            writes: AtomicUsize::new(0),
        }
    }

    /// 往復 1 回。lock は await の向こうへ持ち越さない。
    async fn round_trip<R>(&self, f: impl FnOnce(&mut Vec<Row>) -> R + Send) -> R {
        yield_once().await;
        self.trips.fetch_add(1, Ordering::SeqCst);
        f(&mut self.rows.lock().unwrap())
    }

    fn writes(&self) -> usize {
        self.writes.load(Ordering::SeqCst)
    }

    /// 対照の延長。有効と間引きの判定と更新を 1 往復で行う。
    async fn conditional_touch(
        &self,
        k: SecretString,
        now: i64,
        interval: SessionTouchInterval,
    ) -> Result<SessionTouchOutcome, StoreError> {
        let done = self
            .round_trip(move |rows| {
                let r = rows
                    .iter_mut()
                    .find(|r| r.key.expose() == k.expose() && r.snap.live(now))
                    .ok_or_else(expired)?;
                if now < r.snap.last_active + interval.as_millis() {
                    return Ok(SessionTouchOutcome::Thinned);
                }
                r.snap.last_active = now;
                Ok(SessionTouchOutcome::Recorded)
            })
            .await;
        if done == Ok(SessionTouchOutcome::Recorded) {
            self.writes.fetch_add(1, Ordering::SeqCst);
        }
        done
    }

    /// 変異の書き込み。読んだ写しの行全体を書き戻すので、写しより後の失効を消す。
    async fn rewrite_whole_row(
        &self,
        k: SecretString,
        snap: Option<Snap>,
        now: i64,
        interval: SessionTouchInterval,
    ) -> Result<SessionTouchOutcome, StoreError> {
        let Some(s) = snap.filter(|s| s.live(now)) else {
            return Err(expired());
        };
        if now < s.last_active + interval.as_millis() {
            return Ok(SessionTouchOutcome::Thinned);
        }
        self.round_trip(move |rows| {
            if let Some(r) = rows.iter_mut().find(|r| r.key.expose() == k.expose()) {
                r.snap = Snap {
                    last_active: now,
                    ..s
                };
            }
        })
        .await;
        self.writes.fetch_add(1, Ordering::SeqCst);
        Ok(SessionTouchOutcome::Recorded)
    }
}

impl SessionExpirySeed for SimSessions {
    fn seed_session_with_expiry(
        &self,
        id: &SessionId,
        created_at_ms: i64,
        _auth_time_ms: i64,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let row = Row {
            key: key(id),
            snap: Snap {
                expires: expires_at_ms,
                last_active: created_at_ms,
                revoked: None,
            },
        };
        async move {
            self.round_trip(move |rows| rows.push(row)).await;
            Ok(())
        }
    }
}

impl SessionStore for SimSessions {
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
        interval: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        let k = key(id);
        async move {
            match self.mode {
                Mode::Conditional => self.conditional_touch(k, now_ms, interval).await,
                Mode::RewriteWholeRow => {
                    let k2 = key_copy(&k);
                    let snap = self.round_trip(move |rows| find(rows, &k2)).await;
                    self.rewrite_whole_row(k, snap, now_ms, interval).await
                }
            }
        }
    }

    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (rev, _) = revocation.into_parts();
        let (k, at) = (key(rev.id()), rev.at_ms());
        async move {
            let done = self
                .round_trip(move |rows| {
                    match rows
                        .iter_mut()
                        .find(|r| r.key.expose() == k.expose() && r.snap.revoked.is_none())
                    {
                        Some(r) => {
                            r.snap.revoked = Some(at);
                            true
                        }
                        None => false,
                    }
                })
                .await;
            self.writes.fetch_add(usize::from(done), Ordering::SeqCst);
            if done {
                Ok(())
            } else {
                Err(StoreError::Rejected(Rejection::AlreadyConsumed))
            }
        }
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

impl SessionPausedTouch for SimSessions {
    fn touch_session_paused(
        &self,
        id: &SessionId,
        now_ms: i64,
        interval: SessionTouchInterval,
        pause: &TouchPause,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        let k = key(id);
        async move {
            // 判定の読み（1 往復）。変異はこの写しを持ち越す。
            let k2 = key_copy(&k);
            let snap = self.round_trip(move |rows| find(rows, &k2)).await;
            pause.arrive();
            pause.released().await;
            match self.mode {
                Mode::Conditional => {
                    if snap.is_some_and(|s| s.live(now_ms)) {
                        self.conditional_touch(k, now_ms, interval).await
                    } else {
                        Err(expired())
                    }
                }
                Mode::RewriteWholeRow => self.rewrite_whole_row(k, snap, now_ms, interval).await,
            }
        }
    }
}

fn key_copy(k: &SecretString) -> SecretString {
    SecretString::new(k.expose().to_owned())
}

fn find(rows: &mut [Row], k: &SecretString) -> Option<Snap> {
    rows.iter()
        .find(|r| r.key.expose() == k.expose())
        .map(|r| r.snap)
}

const M12_1: Mutant = Mutant {
    id: "M12-1",
    shape: Shape::RewritesWholeRow,
    targets: &["ADB-12"],
};

fn conditional() -> SimSessions {
    SimSessions::new(Mode::Conditional)
}

fn m12_1() -> SimSessions {
    SimSessions::new(Mode::RewriteWholeRow)
}

const NOW: i64 = 1_700_000_000_000;
const EXPIRES: i64 = NOW + 3_600_000;

/// 実行時に作るセッション値（SECR-26・SECR-27）。暗号用の乱数ではない（試験専用）。
fn runtime_id(tag: u8, attempt: usize) -> SessionId {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let part = |salt: u64| {
        let mut h = RandomState::new().build_hasher();
        h.write_u8(tag);
        h.write_usize(attempt);
        h.write_u64(salt);
        h.finish()
    };
    SessionId::new(format!("{:016x}{:016x}{:016x}", part(1), part(2), part(3))).unwrap()
}

fn revocation(id: &SessionId) -> Recorded<SessionRevocation> {
    Recorded::new(
        SessionRevocation::new(id.clone(), NOW),
        ChangeKind::Revocation,
    )
}

fn failed_positions(r: &fandhe_auth_db_tests::runner::TableRun) -> Vec<usize> {
    (0..r.executed())
        .filter(|i| r.outcomes()[*i].failure().is_some())
        .collect()
}

#[test]
fn m12_1_is_detected_by_the_race_cases() {
    let d = block_on(run_mutant(
        (
            "conditional",
            conditional,
            &contract::session::revocation_race_cases(),
        ),
        (&M12_1, m12_1, &contract::session::revocation_race_cases()),
    ));
    assert!(matches!(d, Detection::Detected { .. }));
    // 失効の後に延長が行を書き戻す [0] と、止めた延長の [1] が落ち、失効の commit の後の [2] は合格する。
    let r = block_on(run_cases(
        "m12-1",
        m12_1,
        &contract::session::revocation_race_cases(),
    ));
    assert_eq!((r.executed(), failed_positions(&r)), (3, vec![0, 1]));
}

#[test]
fn conditional_store_passes_and_is_undetected_as_mutant() {
    let r = block_on(run_cases(
        "conditional",
        conditional,
        &contract::session::revocation_race_cases(),
    ));
    assert_eq!((r.executed(), r.failed()), (3, 0));
    let d = block_on(run_mutant(
        (
            "conditional",
            conditional,
            &contract::session::revocation_race_cases(),
        ),
        (
            &M12_1,
            conditional,
            &contract::session::revocation_race_cases(),
        ),
    ));
    assert_eq!(d, Detection::Undetected { failed: vec![] });
}

#[test]
fn m12_1_is_correct_without_a_race_and_summary_records_it() {
    // 往復を割らない直列の延長・失効は正しく動く（競合の経路だけが壊れる）。
    let s = m12_1();
    let id = runtime_id(0xD0, 0);
    assert_eq!(
        block_on(s.seed_session_with_expiry(&id, NOW - 1_000, NOW - 1_000, EXPIRES)),
        Ok(())
    );
    let shortest = interval(1);
    assert_eq!(
        block_on(s.touch_session(&id, NOW, shortest)),
        Ok(SessionTouchOutcome::Recorded)
    );
    assert_eq!(block_on(s.revoke_session(revocation(&id))), Ok(()));
    assert_eq!(
        block_on(s.touch_session(&id, NOW, shortest)),
        Err(expired())
    );
    let mut summary = MutationSummary::default();
    summary.push(
        &M12_1,
        Detection::Detected {
            failed: vec!["ADB-12"],
        },
    );
    assert_eq!((summary.executed(), summary.undetected()), (1, 0));
}

/// 間引きを重ねた競合の、呼び出し 1 本の結果。
enum Done {
    Revoke(Result<(), StoreError>),
    Touch(Result<SessionTouchOutcome, StoreError>),
}

/// 間引きの間隔。試験の値で、要件の値ではない（T_touch の値は SESS-20 が持つ）。
const THIN_INTERVAL_MS: i64 = 60_000;
const ATTEMPTS: usize = 100;
const RACE_TOUCHES: usize = 8;
const TAG_THIN: u8 = 0xD1;

type ThinFuture<'a> = Pin<Box<dyn Future<Output = Done> + Send + 'a>>;

fn interval(millis: u64) -> SessionTouchInterval {
    let config = AuthConfig::new().with_session_touch_interval(Duration::from_millis(millis));
    SessionTouchInterval::from_config(&config).expect("interval")
}

fn thinned_touch<'a, S: SessionStore>(store: &'a S, id: &'a SessionId, now: i64) -> ThinFuture<'a> {
    let interval = interval(THIN_INTERVAL_MS as u64);
    Box::pin(async move { Done::Touch(store.touch_session(id, now, interval).await) })
}

fn thinned_revoke<'a>(store: &'a SimSessions, id: &'a SessionId) -> ThinFuture<'a> {
    let fut = store.revoke_session(revocation(id));
    Box::pin(async move { Done::Revoke(fut.await) })
}

fn is_rejected<T>(r: &Result<T, StoreError>) -> bool {
    matches!(r, Err(StoreError::Rejected(_)))
}

/// 間引きを重ねた競合の試行。成功なら（間引いた件数, 出した件数）。失敗の理由は段の名前と試行の番号だけ。
fn thinned_race(make: fn() -> SimSessions) -> Result<(usize, usize), String> {
    block_on(async {
        let (mut skipped, mut issued) = (0, 0);
        for attempt in 0..ATTEMPTS {
            let s = make();
            let id = runtime_id(TAG_THIN, attempt);
            let seeded = s
                .seed_session_with_expiry(&id, NOW - 1_000, NOW - 1_000, EXPIRES)
                .await;
            if seeded.is_err() {
                return Err(format!("attempt {attempt}: seed failed"));
            }
            // 窓の内は間引かれ、書き込みも増えない。
            let before = s.writes();
            if !matches!(
                thinned_touch(&s, &id, NOW).await,
                Done::Touch(Ok(SessionTouchOutcome::Thinned))
            ) || s.writes() != before
            {
                return Err(format!("attempt {attempt}: inside window not thinned"));
            }
            // 窓の外は書き込む（陽性対照）。
            let outside = NOW + THIN_INTERVAL_MS;
            if !matches!(
                thinned_touch(&s, &id, outside).await,
                Done::Touch(Ok(SessionTouchOutcome::Recorded))
            ) || s.writes() != before + 1
            {
                return Err(format!("attempt {attempt}: outside window not recorded"));
            }
            let (inside, far) = (outside + 1_000, outside + THIN_INTERVAL_MS);
            let revoke_first = attempt % 2 == 0;
            let mut futs: Vec<ThinFuture<'_>> = Vec::new();
            if revoke_first {
                futs.push(thinned_revoke(&s, &id));
            }
            for i in 0..RACE_TOUCHES {
                let now = if i % 2 == 0 { inside } else { far };
                futs.push(thinned_touch(&s, &id, now));
            }
            if !revoke_first {
                futs.push(thinned_revoke(&s, &id));
            }
            let revoke_at = if revoke_first { 0 } else { RACE_TOUCHES };
            for (i, r) in join_all(futs).await.iter().enumerate() {
                match r {
                    Done::Revoke(Ok(())) if i == revoke_at => {}
                    Done::Touch(Ok(SessionTouchOutcome::Thinned)) if i != revoke_at => {
                        skipped += 1;
                    }
                    Done::Touch(res) if i != revoke_at && (res.is_ok() || is_rejected(res)) => {
                        issued += 1;
                    }
                    _ => return Err(format!("attempt {attempt}: racing call {i} bad result")),
                }
            }
            // 有効なまま残る件数 0。
            if !is_rejected(&s.touch_session(&id, far, interval(1)).await) {
                return Err(format!(
                    "attempt {attempt}: session still live after revoke"
                ));
            }
        }
        Ok((skipped, issued))
    })
}

#[test]
fn thinning_in_store_keeps_the_conditional_update_shape() {
    let (skipped, issued) = thinned_race(conditional).expect("conditional passes with thinning");
    assert!(skipped > 0 && issued > 0);
}

#[test]
fn thinning_does_not_hide_m12_1() {
    let msg = thinned_race(m12_1).expect_err("M12-1 still detected under thinning");
    assert!(msg.contains("still live after revoke"));
    let longest = msg
        .split(|c: char| !c.is_ascii_hexdigit())
        .map(str::len)
        .max()
        .unwrap_or(0);
    assert!(longest < 32);
}
