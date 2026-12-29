//! セッションの入れ替えの変異（TASK-218。SESS-10・AUDB-2・AUDB-62）。spec の変異 ID は無いので仮称。
//!
//! 本物のケース表 `session_rotation_cases()` を対照と壊した実装に流して検知を確かめる。
//! 保存の模擬は値もハッシュも持たず、値から作った整数の印だけで引く（SECR-23〜27）。
//! 模擬での検知は `AUDB-2` の確定にも組込み先の合格にも数えない（ACPT-7）。

use super::frame::{Detection, Mutant, Shape, assess, report_line};
use super::{block_on, yield_once};
use fandhe_auth_core::db_contract::{
    AuthenticatedSession, PresentedSession, PrincipalId, PrincipalSessionSummary, Recorded,
    Rejection, SessionAuthentication, SessionId, SessionOriginRevocation, SessionReauthentication,
    SessionRecord, SessionRevocation, SessionScopeAssignment, SessionStore, SessionTouchInterval,
    SessionTouchOutcome, SessionValueHash, StoreError,
};
use fandhe_auth_db_tests::contract::session::{
    SessionInterruptedRotate, SessionIssuanceReadBack, SessionLineageSeed, SessionNoticeTargetSeed,
    SessionRevocationEffects, SessionRevocationReadBack, SessionRotateInjection,
    SessionValueHashSource, session_rotation_cases,
};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::future::{Future, ready};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::{Mutex, OnceLock};

#[derive(Clone)]
struct Row {
    /// 値のハッシュの印。セッション ID もこの印から作る。
    mark: u64,
    principal: Vec<u8>,
    lineage: Vec<u8>,
    expires: i64,
    auth_time: Option<i64>,
    revoked_at: Option<i64>,
    lineage_revoked: Option<bool>,
    has_target: bool,
}

#[derive(Clone, Default)]
struct State {
    rows: Vec<Row>,
    /// 失効の記録の時刻。
    records: Vec<i64>,
    /// 通知の宛先の行の印。
    notices: Vec<u64>,
    /// 発行の記録の時刻。
    issuances: Vec<i64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Control,
    SaveAfterRevokeCommit,
    RevokeAfterSaveCommit,
    NoticeAfterCommit,
    ReadThenRevoke,
    InclusiveExpiry,
    KeepsLineage,
    DropsIssuance,
    IssuanceBeforeCommit,
    RejectsExtraRecord,
    FillsAbsentAuthTime,
}

fn mark_of(bytes: &[u8]) -> u64 {
    let mut h = DefaultHasher::new();
    bytes.hash(&mut h);
    h.finish()
}

fn session_id(mark: u64) -> Result<SessionId, StoreError> {
    SessionId::new(format!("mock-{mark:016x}")).ok_or(StoreError::Unknown)
}

fn stop_at(
    stop: Option<SessionRotateInjection>,
    at: SessionRotateInjection,
) -> Result<(), StoreError> {
    if stop == Some(at) {
        Err(StoreError::Unknown)
    } else {
        Ok(())
    }
}

impl State {
    fn by_id(&self, id: &SessionId) -> Option<&Row> {
        self.rows
            .iter()
            .find(|r| session_id(r.mark).is_ok_and(|s| s.expose() == id.expose()))
    }

    fn live(&self, mark: u64, now_ms: i64, mode: Mode) -> Option<usize> {
        self.rows.iter().position(|r| {
            r.mark == mark
                && r.revoked_at.is_none()
                && (now_ms < r.expires || (mode == Mode::InclusiveExpiry && now_ms == r.expires))
        })
    }

    /// 旧い行の失効と失効の記録。
    fn revoke(&mut self, at: usize, at_ms: i64, mode: Mode) {
        let row = &mut self.rows[at];
        row.revoked_at = Some(at_ms);
        if mode != Mode::KeepsLineage {
            row.lineage_revoked = row.lineage_revoked.map(|_| true);
        }
        self.records.push(at_ms);
    }

    fn notify(&mut self, at: usize) {
        if self.rows[at].has_target {
            self.notices.push(self.rows[at].mark);
        }
    }

    /// `auth_time` の無い新しい行を、旧い行の時刻（無ければ作成時刻）で埋める変異。
    fn fill_auth_time(&mut self, old: Option<usize>, new: u64, at_ms: i64) {
        let old_time = old.and_then(|i| self.rows[i].auth_time);
        for r in self.rows.iter_mut().filter(|r| r.mark == new) {
            r.auth_time = r.auth_time.or(old_time).or(Some(at_ms));
        }
    }

    /// 行と発行の記録。発行の記録の変異では `mode` に応じて記録を書かない。
    fn save(&mut self, record: &SessionRecord, mark: u64, mode: Mode) -> Result<(), StoreError> {
        let lineage = record.lineage().as_bytes().to_vec();
        if self
            .rows
            .iter()
            .any(|r| r.mark == mark || r.lineage == lineage)
        {
            return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        }
        self.rows.push(Row {
            mark,
            principal: record.principal().as_bytes().to_vec(),
            lineage,
            expires: record.expires_at_ms(),
            auth_time: record.auth_time_ms(),
            revoked_at: record.revoked_at_ms(),
            lineage_revoked: None,
            has_target: false,
        });
        if !matches!(mode, Mode::DropsIssuance | Mode::IssuanceBeforeCommit) {
            self.issuances.push(record.created_at_ms());
        }
        Ok(())
    }
}

/// トランザクションは作業用の写しに書き、成功したら本体へ戻す。対照と変異の差は `mode` だけ。
struct Rotations {
    state: Mutex<State>,
    mode: Mode,
}

impl Rotations {
    fn new(mode: Mode) -> Self {
        Self {
            state: Mutex::default(),
            mode,
        }
    }

    fn tx<T>(&self, f: impl FnOnce(&mut State) -> Result<T, StoreError>) -> Result<T, StoreError> {
        let mut g = self.state.lock().map_err(|_| StoreError::Unknown)?;
        let mut work = g.clone();
        let out = f(&mut work)?;
        *g = work;
        Ok(out)
    }

    async fn run(
        &self,
        old: u64,
        new: u64,
        record: SessionRecord,
        kinds: usize,
        stop: Option<SessionRotateInjection>,
    ) -> Result<(), StoreError> {
        use SessionRotateInjection::{AfterNotice, AfterRevoke, AfterSave};
        let (mode, at_ms) = (self.mode, record.created_at_ms());
        yield_once().await;
        if mode == Mode::RejectsExtraRecord && kinds > 2 {
            return Err(StoreError::Unknown);
        }
        match mode {
            Mode::Control
            | Mode::InclusiveExpiry
            | Mode::KeepsLineage
            | Mode::DropsIssuance
            | Mode::RejectsExtraRecord
            | Mode::FillsAbsentAuthTime => self.tx(|s| {
                let found = s.live(old, at_ms, mode);
                if let Some(i) = found {
                    s.revoke(i, at_ms, mode);
                }
                stop_at(stop, AfterRevoke)?;
                if let Some(i) = found {
                    s.notify(i);
                }
                stop_at(stop, AfterNotice)?;
                s.save(&record, new, mode)?;
                if mode == Mode::FillsAbsentAuthTime {
                    s.fill_auth_time(found, new, at_ms);
                }
                stop_at(stop, AfterSave)
            }),
            Mode::SaveAfterRevokeCommit => {
                self.tx(|s| {
                    let found = s.live(old, at_ms, mode);
                    if let Some(i) = found {
                        s.revoke(i, at_ms, mode);
                    }
                    stop_at(stop, AfterRevoke)?;
                    if let Some(i) = found {
                        s.notify(i);
                    }
                    Ok(())
                })?;
                stop_at(stop, AfterNotice)?;
                yield_once().await;
                self.tx(|s| {
                    s.save(&record, new, mode)?;
                    stop_at(stop, AfterSave)
                })
            }
            Mode::RevokeAfterSaveCommit => {
                self.tx(|s| {
                    s.save(&record, new, mode)?;
                    stop_at(stop, AfterSave)
                })?;
                yield_once().await;
                self.tx(|s| {
                    let found = s.live(old, at_ms, mode);
                    if let Some(i) = found {
                        s.revoke(i, at_ms, mode);
                    }
                    stop_at(stop, AfterRevoke)?;
                    if let Some(i) = found {
                        s.notify(i);
                    }
                    stop_at(stop, AfterNotice)
                })
            }
            Mode::NoticeAfterCommit => {
                let found = self.tx(|s| {
                    let found = s.live(old, at_ms, mode);
                    if let Some(i) = found {
                        s.revoke(i, at_ms, mode);
                    }
                    stop_at(stop, AfterRevoke)?;
                    s.save(&record, new, mode)?;
                    stop_at(stop, AfterSave)?;
                    Ok(found)
                })?;
                yield_once().await;
                self.tx(|s| {
                    if let Some(i) = found {
                        s.notify(i);
                    }
                    stop_at(stop, AfterNotice)
                })
            }
            Mode::IssuanceBeforeCommit => {
                self.tx(|s| {
                    s.issuances.push(at_ms);
                    Ok(())
                })?;
                yield_once().await;
                self.tx(|s| {
                    let found = s.live(old, at_ms, mode);
                    if let Some(i) = found {
                        s.revoke(i, at_ms, mode);
                    }
                    stop_at(stop, AfterRevoke)?;
                    if let Some(i) = found {
                        s.notify(i);
                    }
                    stop_at(stop, AfterNotice)?;
                    s.save(&record, new, mode)?;
                    stop_at(stop, AfterSave)
                })
            }
            Mode::ReadThenRevoke => {
                let found = self.tx(|s| Ok(s.live(old, at_ms, mode)))?;
                yield_once().await;
                self.tx(|s| {
                    if let Some(i) = found {
                        s.revoke(i, at_ms, mode);
                    }
                    stop_at(stop, AfterRevoke)?;
                    if let Some(i) = found {
                        s.notify(i);
                    }
                    stop_at(stop, AfterNotice)?;
                    s.save(&record, new, mode)?;
                    stop_at(stop, AfterSave)
                })
            }
        }
    }

    fn start(
        &self,
        presented: &PresentedSession,
        record: Recorded<SessionRecord>,
        stop: Option<SessionRotateInjection>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let old = mark_of(&self.session_value_hash(presented).expose()[..]);
        let (record, records) = record.into_parts();
        let new = mark_of(&record.value_hash().expose()[..]);
        self.run(old, new, record, records.len(), stop)
    }
}

impl SessionValueHashSource for Rotations {
    fn session_value_hash(&self, presented: &PresentedSession) -> SessionValueHash {
        let mut out = [0u8; 32];
        for (i, chunk) in (0u8..).zip(out.chunks_mut(8)) {
            let mut h = DefaultHasher::new();
            i.hash(&mut h);
            presented.secret().expose().hash(&mut h);
            chunk.copy_from_slice(&h.finish().to_be_bytes());
        }
        SessionValueHash::new(out)
    }
}

impl SessionStore for Rotations {
    fn insert_session(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (record, _) = record.into_parts();
        let mark = mark_of(&record.value_hash().expose()[..]);
        ready(self.tx(|s| s.save(&record, mark, Mode::Control)))
    }

    fn rotate_session_with_notice(
        &self,
        presented: &PresentedSession,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.start(presented, record, None)
    }

    fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        let mark = mark_of(&self.session_value_hash(presented).expose()[..]);
        ready(self.tx(|s| {
            let Some(i) = s.live(mark, now_ms, Mode::Control) else {
                return Ok(None);
            };
            let who = PrincipalId::new(s.rows[i].principal.clone()).ok_or(StoreError::Unknown)?;
            Ok(Some(AuthenticatedSession::new(session_id(mark)?, who)))
        }))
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
        id: &SessionId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        ready(self.tx(|s| {
            Ok(s.by_id(id)
                .filter(|r| r.revoked_at.is_none() && now_ms < r.expires)
                .map(|r| SessionAuthentication::new(r.auth_time, None)))
        }))
    }

    fn assign_session_scope(
        &self,
        _: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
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

impl SessionInterruptedRotate for Rotations {
    fn rotate_session_with_notice_interrupted(
        &self,
        presented: &PresentedSession,
        record: Recorded<SessionRecord>,
        at: SessionRotateInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.start(presented, record, Some(at))
    }
}

impl SessionLineageSeed for Rotations {
    fn seed_lineage_credential(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.tx(|s| {
            let mark = s.by_id(session).ok_or(StoreError::Unknown)?.mark;
            for r in s.rows.iter_mut().filter(|r| r.mark == mark) {
                r.lineage_revoked = Some(false);
            }
            Ok(())
        }))
    }

    fn lineage_credential_revoked(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        ready(self.tx(|s| {
            s.by_id(session)
                .and_then(|r| r.lineage_revoked)
                .ok_or(StoreError::Unknown)
        }))
    }
}

impl SessionNoticeTargetSeed for Rotations {
    fn seed_notice_target(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.tx(|s| {
            let mark = s.by_id(session).ok_or(StoreError::Unknown)?.mark;
            for r in s.rows.iter_mut().filter(|r| r.mark == mark) {
                r.has_target = true;
            }
            Ok(())
        }))
    }
}

impl SessionIssuanceReadBack for Rotations {
    fn issuance_records(
        &self,
        at_ms: i64,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send {
        ready(self.tx(|s| Ok(s.issuances.iter().filter(|&&t| t == at_ms).count())))
    }
}

impl SessionRevocationReadBack for Rotations {
    fn revocation_effects(
        &self,
        sessions: &[SessionId],
        at_ms: i64,
    ) -> impl Future<Output = Result<SessionRevocationEffects, StoreError>> + Send {
        ready(self.tx(|s| {
            let rows = sessions
                .iter()
                .map(|id| s.by_id(id).ok_or(StoreError::Unknown))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(SessionRevocationEffects {
                records: s.records.iter().filter(|&&t| t == at_ms).count(),
                notices: s
                    .notices
                    .iter()
                    .filter(|m| rows.iter().any(|r| r.mark == **m))
                    .count(),
                revoked_at: rows.iter().map(|r| r.revoked_at).collect(),
            })
        }))
    }
}

struct Spec {
    mutant: Mutant,
    mode: Mode,
    make: fn() -> Rotations,
    failed: &'static [&'static str],
}

const C0: &str = "SESS-10/rotate-old-rejected-new-accepted";
const C1: &str = "SESS-10/rotate-without-live-match";
const C2: &str = "SESS-10/rotate-duplicate-keeps-old";
const C3: &str = "AUDB-2/rotate-injection";
const C4: &str = "SESS-10/rotate-concurrent";
const C5: &str = "HOST-11/rotate-extra-record";
const C6: &str = "SESS-10/rotate-absent-auth-time-stays-absent";

macro_rules! spec {
    ($id:literal, $shape:ident, $mode:ident, $targets:expr, $failed:expr) => {
        Spec {
            mutant: Mutant {
                id: $id,
                shape: Shape::$shape,
                targets: $targets,
            },
            mode: Mode::$mode,
            make: || Rotations::new(Mode::$mode),
            failed: $failed,
        }
    };
}

const SPECS: [Spec; 10] = [
    spec!(
        "rotate-save-after-revoke-commit",
        SeparateAutocommit,
        SaveAfterRevokeCommit,
        &[C3],
        &[C2, C3]
    ),
    spec!(
        "rotate-revoke-after-save-commit",
        SeparateAutocommit,
        RevokeAfterSaveCommit,
        &[C3],
        &[C3]
    ),
    spec!(
        "rotate-notice-after-commit",
        SeparateAutocommit,
        NoticeAfterCommit,
        &[C3],
        &[C3]
    ),
    spec!(
        "rotate-read-then-revoke",
        SplitReadThenWrite,
        ReadThenRevoke,
        &[C4],
        &[C4]
    ),
    spec!(
        "rotate-inclusive-expiry",
        InclusiveExpiry,
        InclusiveExpiry,
        &[C1],
        &[C1]
    ),
    spec!(
        "rotate-keeps-lineage",
        SkipsLineageRevocation,
        KeepsLineage,
        &[C0],
        &[C0, C1, C3, C4, C5]
    ),
    spec!(
        "rotate-drops-issuance",
        SkipsIssuanceRecord,
        DropsIssuance,
        &[C0],
        &[C0, C1, C3, C4, C5]
    ),
    spec!(
        "rotate-issuance-before-commit",
        SeparateAutocommit,
        IssuanceBeforeCommit,
        &[C2, C3],
        &[C2, C3, C4]
    ),
    spec!(
        "rotate-rejects-extra-record",
        RejectsExtraRecord,
        RejectsExtraRecord,
        &[C5],
        &[C5]
    ),
    spec!(
        "rotate-fills-absent-auth-time",
        FillsAbsentAuthTime,
        FillsAbsentAuthTime,
        &[C6],
        &[C6]
    ),
];

fn control() -> Rotations {
    Rotations::new(Mode::Control)
}

/// 対照の報告。どの変異にも同じ表を当てるので、1 回だけ流して分け合う。
fn control_run() -> &'static TableRun {
    static RUN: OnceLock<TableRun> = OnceLock::new();
    RUN.get_or_init(|| block_on(run_cases("control", control, &session_rotation_cases())))
}

#[test]
fn control_passes_rotation_table() {
    let r = control_run();
    let failures: Vec<_> = r
        .outcomes()
        .iter()
        .filter_map(|o| o.failure().map(str::to_string))
        .collect();
    assert_eq!((r.executed(), r.failed()), (7, 0), "{failures:?}");
    assert_eq!(
        r.outcomes().iter().map(|o| o.id()).collect::<Vec<_>>(),
        [C0, C1, C2, C3, C4, C5, C6]
    );
}

#[test]
fn rotation_mutants_are_detected() {
    for spec in &SPECS {
        assert!(spec.mode != Mode::Control);
        let mutated = block_on(run_cases(
            spec.mutant.id,
            spec.make,
            &session_rotation_cases(),
        ));
        let detection = assess(control_run(), &mutated, spec.mutant.targets);
        report_line(&spec.mutant, &detection);
        assert_eq!(
            detection,
            Detection::Detected {
                failed: spec.failed.to_vec()
            },
            "{}",
            spec.mutant.id
        );
    }
}

#[test]
fn control_as_mutant_is_undetected() {
    // 変異の側には、新しく流した対照を置く（2 回とも通ることも見る）。
    let again = block_on(run_cases("control", control, &session_rotation_cases()));
    let d = assess(control_run(), &again, SPECS[0].mutant.targets);
    assert_eq!(d, Detection::Undetected { failed: vec![] });
}
