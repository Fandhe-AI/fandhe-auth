//! 状態の観測の契約テストと変異（TASK-786 9/10。`RVPG-62`・`AVLB-39`・`HOST-24`）。
//!
//! 検査関数 `check` を本物（代替アダプターの上の `SnapshotObserver`）と変異に当て、本物は違反 0、変異は出るべき違反だけを出すことを見る
//! （空の検査にしない。`HOST-24`）。期待は本番の実装から導かず、リテラルで持つ。
//! 待たないことは保存のポートの呼び出し回数で見て、時間の数値で合否を決めない。遅延・遮断は段の門と future の drop で表す。
//! 違反は場合の名前だけを持ち、値（件数・世代・ID）を持たない（`SECR-23`）。
//! 範囲外: 古さ（6/10）・設定の検査（7/10）の試験、停止を作る判定（1/10 の 5 章 5）、`NoticeOutbox` の件数。
//! 限界: 〔モック〕の単体試験で、`RVPG-62`・`AVLB-39` を満たした根拠にも確定にもしない（`ACPT-7`）。名前・置き場は〔提案〕。

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, ThreadId};
use std::time::Duration;

use super::fake::{ALL_STAGES, MemoryStatusSource, Stage, StepClock, SwitchSink};
use super::probe::{HaltReport, ProbeOutcome, SnapshotObserver, StatusSource, StatusSourceError};
use super::timing::test_timing;
use super::{
    AppliedVersion, AuthStatus, AuthStatusObserver, DbState, HaltReason, HaltedOperation,
    HaltedOperations, InstanceId, IssuanceHalt, PendingNotices, RevocationGeneration,
    RevocationState, SnapshotAge,
};
use crate::auth_event_sink::fake::{ALL_FAILURES, Injected};
use crate::auth_event_sink::{AuthEvent, AuthEventSink, SinkError};
use crate::ports::fixed::FixedRng;

/// 試験用の周期と有効期間。要件の値ではない。
const TEST_INTERVAL: Duration = Duration::from_millis(1_000);
const TEST_MAX_AGE: Duration = Duration::from_millis(3_000);
/// 試験の時計の初期値。
const START_MS: i64 = 1_000;
const OBSERVES: usize = 100;
const POLLS: usize = 16;
const MIN_MUTANTS: usize = 15;

type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// 契約テストが見る窓。`probe`・遷移の口は trait に無いので、試験の中だけで束ねる。
trait Subject: Send + Sync {
    fn observe(&self) -> AuthStatus;
    fn probe(&self) -> BoxFut<'_, ProbeOutcome>;
    fn report_halted(&self, reason: HaltReason, ops: HaltedOperations) -> BoxFut<'_, HaltReport>;
    fn report_running(&self) -> BoxFut<'_, HaltReport>;
}

/// 1 つのインスタンスの外側（状態の口・時計・sink）。
struct Rig {
    source: MemoryStatusSource,
    clock: StepClock,
    sink: SwitchSink,
    seed: u64,
}

impl Rig {
    fn new(seed: u64) -> Self {
        Self {
            source: MemoryStatusSource::new(),
            clock: StepClock::new(START_MS),
            sink: SwitchSink::new(Injected::Accept),
            seed,
        }
    }

    /// 同じ外側で、別のインスタンス ID の観測器を作り直す（落ちた後の新しいインスタンス）。
    fn restarted(&self, seed: u64) -> Self {
        Self {
            source: self.source.clone(),
            clock: self.clock.clone(),
            sink: self.sink.clone(),
            seed,
        }
    }
}

type MakeBox = Box<dyn Fn(&Rig) -> Arc<dyn Subject>>;
type Make<'a> = &'a dyn Fn(&Rig) -> Arc<dyn Subject>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Why {
    ObserveCalledPort,
    WrongDbState,
    WrongPending,
    WrongRevocation,
    StaleValueReturned,
    ConcurrentProbe,
    ObserveDidNotReturn,
    HaltMismatch,
    HaltDroppedOnSendFailure,
    EventLost,
    RepeatedEvent,
    InstanceCoupled,
    SameInstanceId,
}

const ALL_WHYS: [Why; 13] = [
    Why::ObserveCalledPort,
    Why::WrongDbState,
    Why::WrongPending,
    Why::WrongRevocation,
    Why::StaleValueReturned,
    Why::ConcurrentProbe,
    Why::ObserveDidNotReturn,
    Why::HaltMismatch,
    Why::HaltDroppedOnSendFailure,
    Why::EventLost,
    Why::RepeatedEvent,
    Why::InstanceCoupled,
    Why::SameInstanceId,
];

/// 違反の種別と場合の名前。
type Violation = (Why, String);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn poll_once<T>(f: &mut BoxFut<'_, T>) -> Option<T> {
    let mut cx = Context::from_waker(Waker::noop());
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

/// 門が全て開いている future を有限回の poll で終える。
fn finish<T>(mut f: BoxFut<'_, T>) -> T {
    (0..POLLS)
        .find_map(|_| poll_once(&mut f))
        .expect("future completes when no gate is held")
}

fn stage_name(s: Stage) -> &'static str {
    match s {
        Stage::Db => "db",
        Stage::Pending => "pending",
        Stage::Revocation => "revocation",
    }
}

const ERRS: [(StatusSourceError, &str); 2] = [
    (StatusSourceError::Error, "error"),
    (StatusSourceError::Timeout, "timeout"),
];

const REASONS: [(HaltReason, &str); 6] = [
    (HaltReason::GenerationMismatch, "generation-mismatch"),
    (HaltReason::GenerationUnreadable, "generation-unreadable"),
    (
        HaltReason::ExternalStoreUnreachable,
        "external-store-unreachable",
    ),
    (HaltReason::LedgerAhead, "ledger-ahead"),
    (HaltReason::LedgerIdMismatch, "ledger-id-mismatch"),
    (HaltReason::LedgerIdUnregistered, "ledger-id-unregistered"),
];

// 列挙子が増えたらここで落ち、上の表の見直しを強いる。
fn enums_covered(stage: Stage, err: StatusSourceError, reason: HaltReason, e: SinkError) -> bool {
    let stage_ok = match stage {
        Stage::Db | Stage::Pending | Stage::Revocation => ALL_STAGES.contains(&stage),
    };
    let err_ok = match err {
        StatusSourceError::Error | StatusSourceError::Timeout => {
            ERRS.iter().any(|(x, _)| *x == err)
        }
    };
    let reason_ok = match reason {
        HaltReason::GenerationMismatch
        | HaltReason::GenerationUnreadable
        | HaltReason::ExternalStoreUnreachable
        | HaltReason::LedgerAhead
        | HaltReason::LedgerIdMismatch
        | HaltReason::LedgerIdUnregistered => REASONS.iter().any(|(x, _)| *x == reason),
    };
    let sink_ok = match e {
        SinkError::Retryable | SinkError::Unknown | SinkError::Timeout => {
            ALL_FAILURES.contains(&Injected::Fail(e))
        }
    };
    stage_ok && err_ok && reason_ok && sink_ok
}

fn sink_err_name(e: SinkError) -> &'static str {
    match e {
        SinkError::Retryable => "retryable",
        SinkError::Unknown => "unknown",
        SinkError::Timeout => "timeout",
    }
}

fn ops() -> HaltedOperations {
    HaltedOperations::new(vec![HaltedOperation::Login, HaltedOperation::Refresh])
        .expect("two operations are not empty")
}

/// 受け手の重複除去（インスタンス ID・連番）の後の（開始の件数, 終了の件数）。
fn dedup_counts(events: &[AuthEvent]) -> (usize, usize) {
    let mut starts = BTreeSet::new();
    let mut ends = BTreeSet::new();
    for e in events {
        match e {
            AuthEvent::IssuanceHaltStarted { detail } => {
                starts.insert((detail.instance_id().to_string(), detail.sequence()));
            }
            AuthEvent::IssuanceHaltEnded { detail } => {
                ends.insert((detail.instance_id().to_string(), detail.sequence()));
            }
            _ => {}
        }
    }
    (starts.len(), ends.len())
}

struct Report(BTreeSet<Violation>);

impl Report {
    fn flag(&mut self, why: Why, case: &str) {
        self.0.insert((why, case.to_owned()));
    }
}

/// `observe` を繰り返しても保存のポートが呼ばれない。
fn no_port_calls(r: &mut Report, rig: &Rig, s: &Arc<dyn Subject>, case: &str) {
    let before = rig.source.calls();
    for _ in 0..OBSERVES {
        let _ = s.observe();
    }
    if rig.source.calls() != before {
        r.flag(Why::ObserveCalledPort, case);
    }
}

fn check_port_not_called(r: &mut Report, make: Make<'_>) {
    for stage in ALL_STAGES {
        for (err, err_name) in ERRS {
            let case = format!("a-fail-{}-{err_name}", stage_name(stage));
            let rig = Rig::new(1);
            let s = make(&rig);
            finish(s.probe());
            rig.source.fail(stage, err);
            finish(s.probe());
            no_port_calls(r, &rig, &s, &case);
        }
        let case = format!("a-delay-{}", stage_name(stage));
        let rig = Rig::new(1);
        let s = make(&rig);
        finish(s.probe());
        rig.source.hold(stage, true);
        let mut p = s.probe();
        let _ = poll_once(&mut p);
        no_port_calls(r, &rig, &s, &case);
        rig.source.hold(stage, false);
        finish(p);
        no_port_calls(r, &rig, &s, &case);

        let case = format!("a-block-{}", stage_name(stage));
        let rig = Rig::new(1);
        let s = make(&rig);
        finish(s.probe());
        rig.source.hold(stage, true);
        let mut p = s.probe();
        let _ = poll_once(&mut p);
        drop(p);
        no_port_calls(r, &rig, &s, &case);
    }
    let rig = Rig::new(1);
    let s = make(&rig);
    no_port_calls(r, &rig, &s, "a-before-first-probe");
}

fn check_values(r: &mut Report, make: Make<'_>) {
    let dbs = [
        ("b-db-ok", Ok(()), DbState::Ok),
        ("b-db-error", Err(StatusSourceError::Error), DbState::Error),
        (
            "b-db-timeout",
            Err(StatusSourceError::Timeout),
            DbState::Timeout,
        ),
    ];
    for (case, db, expected) in dbs {
        let rig = Rig::new(1);
        let s = make(&rig);
        rig.source.set_db(db);
        finish(s.probe());
        if s.observe().db_state() != expected {
            r.flag(Why::WrongDbState, case);
        }
    }
    let rig = Rig::new(1);
    if make(&rig).observe().db_state() != DbState::Unknown {
        r.flag(Why::WrongDbState, "b-db-unknown");
    }

    for n in [0, 1, u64::MAX] {
        let rig = Rig::new(1);
        let s = make(&rig);
        rig.source.set_pending(Ok(n));
        finish(s.probe());
        if s.observe().pending() != PendingNotices::Count(n) {
            r.flag(Why::WrongPending, "c-pending");
        }
    }

    for (g, v) in [(7, 5), (0, 0), (u64::MAX, u64::MAX), (3, 6)] {
        let rig = Rig::new(1);
        let s = make(&rig);
        rig.source.set_revocation(Ok((g, v)));
        finish(s.probe());
        let expected = RevocationState::Known {
            generation: RevocationGeneration::new(g),
            last_applied_version: AppliedVersion::new(v),
        };
        if s.observe().revocation() != expected {
            r.flag(Why::WrongRevocation, "i-revocation");
        }
    }

    for (err, err_name) in ERRS {
        let rig = Rig::new(1);
        let s = make(&rig);
        finish(s.probe());
        let _ = s.observe();
        rig.source.fail(Stage::Db, err);
        finish(s.probe());
        let st = s.observe();
        if st.pending() != PendingNotices::Unknown || st.revocation() != RevocationState::Unknown {
            r.flag(
                Why::StaleValueReturned,
                &format!("d-unreachable-{err_name}"),
            );
        }
    }
}

fn check_concurrency(r: &mut Report, make: Make<'_>) {
    let rig = Rig::new(1);
    let s = make(&rig);
    rig.source.hold(Stage::Db, true);
    let mut a = s.probe();
    let _ = poll_once(&mut a);
    let mut b = s.probe();
    if poll_once(&mut b) != Some(ProbeOutcome::Skipped) || rig.source.max_in_flight() > 1 {
        r.flag(Why::ConcurrentProbe, "h-probe-concurrency");
    }
    drop(b);
    rig.source.hold(Stage::Db, false);
    finish(a);

    let rig = Rig::new(1);
    let s = make(&rig);
    rig.source.hold(Stage::Db, true);
    let mut a = s.probe();
    let _ = poll_once(&mut a);
    let returned = thread::scope(|sc| {
        let hs: Vec<_> = (0..8)
            .map(|_| {
                sc.spawn(|| {
                    for _ in 0..OBSERVES {
                        let _ = s.observe();
                    }
                })
            })
            .collect();
        hs.into_iter()
            .map(|h| h.join().is_ok())
            .filter(|ok| *ok)
            .count()
    });
    if returned != 8 {
        r.flag(Why::ObserveDidNotReturn, "h-observe-many");
    }
    rig.source.hold(Stage::Db, false);
    finish(a);
}

fn is_halted_with(s: &AuthStatus, reason: HaltReason, ops: &HaltedOperations) -> bool {
    matches!(s.halt(), IssuanceHalt::Halted { started_at_ms, reason: r, operations }
        if *started_at_ms == START_MS && *r == reason && operations == ops)
}

fn check_halt(r: &mut Report, make: Make<'_>) {
    for (reason, name) in REASONS {
        let case = format!("e-halt-{name}");
        let rig = Rig::new(1);
        let s = make(&rig);
        finish(s.probe());
        let _ = finish(s.report_halted(reason, ops()));
        let st = s.observe();
        if !is_halted_with(&st, reason, &ops()) || st.db_state() != DbState::Ok {
            r.flag(Why::HaltMismatch, &case);
        }
        let _ = finish(s.report_running());
        if s.observe().halt() != &IssuanceHalt::Running {
            r.flag(Why::HaltMismatch, &case);
        }
    }

    for failure in ALL_FAILURES {
        let Injected::Fail(e) = failure else { continue };
        let case = format!("avlb-c-resend-{}", sink_err_name(e));
        let rig = Rig::new(1);
        let s = make(&rig);
        rig.sink.set(failure);
        let reason = HaltReason::GenerationMismatch;
        let _ = finish(s.report_halted(reason, ops()));
        if !is_halted_with(&s.observe(), reason, &ops()) {
            r.flag(Why::HaltDroppedOnSendFailure, &case);
        }
        rig.sink.set(Injected::Accept);
        finish(s.probe());
        match dedup_counts(&rig.sink.stored()).0 {
            0 => r.flag(Why::EventLost, &case),
            1 => {}
            _ => r.flag(Why::RepeatedEvent, &case),
        }
    }

    let rig = Rig::new(1);
    let s = make(&rig);
    for _ in 0..5 {
        let _ = finish(s.report_halted(HaltReason::LedgerAhead, ops()));
    }
    for _ in 0..2 {
        let _ = finish(s.report_running());
    }
    finish(s.probe());
    if dedup_counts(&rig.sink.stored()) != (1, 1) {
        r.flag(Why::RepeatedEvent, "avlb-d-repeat");
    }
}

fn check_instances(r: &mut Report, make: Make<'_>) {
    let (ra, rb) = (Rig::new(1), Rig::new(2));
    let (a, b) = (make(&ra), make(&rb));
    ra.source.fail(Stage::Db, StatusSourceError::Error);
    finish(a.probe());
    finish(b.probe());
    let _ = finish(a.report_halted(HaltReason::GenerationUnreadable, ops()));
    let sb = b.observe();
    if sb.db_state() != DbState::Ok || sb.halt() != &IssuanceHalt::Running {
        r.flag(Why::InstanceCoupled, "f-instances");
    }
    if a.observe().db_state() != DbState::Error {
        r.flag(Why::WrongDbState, "f-instances");
    }
    let id = |s: &Arc<dyn Subject>| -> InstanceId { s.observe().instance_id() };
    if id(&a) == id(&b) {
        r.flag(Why::SameInstanceId, "f-instances");
    }

    let rc = ra.restarted(3);
    let c = make(&rc);
    if id(&c) == id(&a) {
        r.flag(Why::SameInstanceId, "f-restart");
    }
    if c.observe().halt() != &IssuanceHalt::Running {
        r.flag(Why::InstanceCoupled, "f-restart");
    }
}

/// 契約をまとめた検査関数。違反の集合を返し、空なら契約を満たす。
fn check(make: Make<'_>) -> BTreeSet<Violation> {
    let mut r = Report(BTreeSet::new());
    check_port_not_called(&mut r, make);
    check_values(&mut r, make);
    check_concurrency(&mut r, make);
    check_halt(&mut r, make);
    check_instances(&mut r, make);
    r.0
}

// ---- 本物と変異 ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    /// 本物と同じ。
    Honest,
    CallPort,
    CallPortIfDbNotOk,
    CallPortBeforeFirst,
    CarryPending,
    AllowConcurrentProbe,
    HideHalt,
    RepeatAsNew,
    RollbackOnFailure,
    CoupleHalt,
    PanicOnConcurrentObserve,
    WrongDb,
    WrongPending,
    SwapRevocation,
}

/// 送出の失敗を成功とみなして捨てる包み。
struct MaskErr(SwitchSink);

impl AuthEventSink for MaskErr {
    fn record(&self, ev: AuthEvent) -> impl Future<Output = Result<(), SinkError>> + Send {
        let f = self.0.record(ev);
        async move {
            let _ = f.await;
            Ok(())
        }
    }
}

type Observer<K> = SnapshotObserver<MemoryStatusSource, StepClock, K>;

fn observer<K: AuthEventSink>(rig: &Rig, seed: u64, sink: K) -> Observer<K> {
    SnapshotObserver::new(
        rig.source.clone(),
        rig.clock.clone(),
        &FixedRng::new(seed),
        IssuanceHalt::Running,
        sink,
        test_timing(TEST_INTERVAL, TEST_MAX_AGE),
    )
    .expect("fixed rng does not fail")
}

type SharedHalt = Arc<Mutex<Option<IssuanceHalt>>>;

/// 本物の `SnapshotObserver` を包み、`op` の欠けを 1 つ入れる。
struct Mutated<K: AuthEventSink + 'static> {
    op: Op,
    inner: Observer<K>,
    second: Observer<K>,
    last_pending: Mutex<Option<u64>>,
    last_halt: Mutex<Option<(HaltReason, HaltedOperations)>>,
    shared_halt: SharedHalt,
    probing: AtomicBool,
    owner: ThreadId,
}

impl<K: AuthEventSink + 'static> Mutated<K> {
    fn build(
        op: Op,
        rig: &Rig,
        seed: u64,
        sink: &dyn Fn() -> K,
        shared_halt: SharedHalt,
    ) -> Arc<dyn Subject> {
        Arc::new(Self {
            op,
            inner: observer(rig, seed, sink()),
            second: observer(rig, seed, sink()),
            last_pending: Mutex::new(None),
            last_halt: Mutex::new(None),
            shared_halt,
            probing: AtomicBool::new(false),
            owner: thread::current().id(),
        })
    }
}

fn with_halt(s: &AuthStatus, halt: IssuanceHalt) -> AuthStatus {
    AuthStatus::new(
        s.db_state(),
        s.pending(),
        s.revocation(),
        s.age(),
        halt,
        s.instance_id(),
    )
}

impl<K: AuthEventSink + 'static> Subject for Mutated<K> {
    fn observe(&self) -> AuthStatus {
        let s = AuthStatusObserver::observe(&self.inner);
        let source = self.inner.source();
        match self.op {
            Op::CallPort => {
                drop(source.check_db());
                s
            }
            Op::CallPortIfDbNotOk => {
                if s.db_state() != DbState::Ok {
                    drop(source.check_db());
                }
                s
            }
            Op::CallPortBeforeFirst => {
                if s.age() == SnapshotAge::NoSnapshot {
                    drop(source.check_db());
                }
                s
            }
            Op::CarryPending => {
                let mut last = lock(&self.last_pending);
                match (s.pending(), *last) {
                    (PendingNotices::Count(n), _) => {
                        *last = Some(n);
                        s
                    }
                    (_, Some(n)) => AuthStatus::new(
                        s.db_state(),
                        PendingNotices::Count(n),
                        s.revocation(),
                        s.age(),
                        s.halt().clone(),
                        s.instance_id(),
                    ),
                    _ => s,
                }
            }
            Op::HideHalt => with_halt(&s, IssuanceHalt::Running),
            Op::CoupleHalt => {
                let shared = lock(&self.shared_halt).clone();
                match shared {
                    Some(h) => with_halt(&s, h),
                    None => s,
                }
            }
            Op::PanicOnConcurrentObserve => {
                assert!(
                    !(self.probing.load(Ordering::SeqCst) && thread::current().id() != self.owner),
                    "mutant: observe stops while a probe is running"
                );
                s
            }
            Op::WrongDb => {
                let db = if s.db_state() == DbState::Error {
                    DbState::Timeout
                } else {
                    s.db_state()
                };
                AuthStatus::new(
                    db,
                    s.pending(),
                    s.revocation(),
                    s.age(),
                    s.halt().clone(),
                    s.instance_id(),
                )
            }
            Op::WrongPending => {
                let pending = match s.pending() {
                    PendingNotices::Count(n) => PendingNotices::Count(n.wrapping_add(1)),
                    other => other,
                };
                AuthStatus::new(
                    s.db_state(),
                    pending,
                    s.revocation(),
                    s.age(),
                    s.halt().clone(),
                    s.instance_id(),
                )
            }
            Op::SwapRevocation => {
                let revocation = match s.revocation() {
                    RevocationState::Known {
                        generation,
                        last_applied_version,
                    } => RevocationState::Known {
                        generation: RevocationGeneration::new(last_applied_version.0),
                        last_applied_version: AppliedVersion::new(generation.0),
                    },
                    other => other,
                };
                AuthStatus::new(
                    s.db_state(),
                    s.pending(),
                    revocation,
                    s.age(),
                    s.halt().clone(),
                    s.instance_id(),
                )
            }
            Op::Honest | Op::AllowConcurrentProbe | Op::RepeatAsNew | Op::RollbackOnFailure => s,
        }
    }

    fn probe(&self) -> BoxFut<'_, ProbeOutcome> {
        match self.op {
            Op::AllowConcurrentProbe => Box::pin(async move {
                match self.inner.probe().await {
                    ProbeOutcome::Skipped => self.second.probe().await,
                    ran => ran,
                }
            }),
            Op::PanicOnConcurrentObserve => Box::pin(async move {
                self.probing.store(true, Ordering::SeqCst);
                let out = self.inner.probe().await;
                self.probing.store(false, Ordering::SeqCst);
                out
            }),
            _ => Box::pin(self.inner.probe()),
        }
    }

    fn report_halted(&self, reason: HaltReason, ops: HaltedOperations) -> BoxFut<'_, HaltReport> {
        match self.op {
            Op::RepeatAsNew => Box::pin(async move {
                let same = {
                    let mut last = lock(&self.last_halt);
                    let same = last.as_ref() == Some(&(reason, ops.clone()));
                    *last = Some((reason, ops.clone()));
                    same
                };
                if same {
                    let _ = self.inner.report_running().await;
                }
                self.inner.report_halted(reason, ops).await
            }),
            Op::RollbackOnFailure => Box::pin(async move {
                let report = self.inner.report_halted(reason, ops).await;
                if report.delivery().is_err() {
                    let _ = self.inner.report_running().await;
                }
                report
            }),
            Op::CoupleHalt => Box::pin(async move {
                let report = self.inner.report_halted(reason, ops).await;
                let halt = AuthStatusObserver::observe(&self.inner).halt().clone();
                *lock(&self.shared_halt) = Some(halt);
                report
            }),
            _ => Box::pin(self.inner.report_halted(reason, ops)),
        }
    }

    fn report_running(&self) -> BoxFut<'_, HaltReport> {
        Box::pin(async move {
            *lock(&self.last_halt) = None;
            *lock(&self.shared_halt) = None;
            self.inner.report_running().await
        })
    }
}

fn real(rig: &Rig) -> Arc<dyn Subject> {
    Mutated::build(
        Op::Honest,
        rig,
        rig.seed,
        &|| rig.sink.clone(),
        SharedHalt::default(),
    )
}

fn violations(make: Make<'_>) -> BTreeSet<Violation> {
    check(make)
}

fn whys(v: &BTreeSet<Violation>) -> BTreeSet<Why> {
    v.iter().map(|(w, _)| *w).collect()
}

fn lit(why: Why, cases: &[&str]) -> BTreeSet<Violation> {
    cases.iter().map(|c| (why, (*c).to_owned())).collect()
}

struct MutantSpec {
    name: &'static str,
    build: MakeBox,
    expect: &'static [Why],
}

fn simple(op: Op) -> MakeBox {
    Box::new(move |rig| {
        Mutated::build(
            op,
            rig,
            rig.seed,
            &|| rig.sink.clone(),
            SharedHalt::default(),
        )
    })
}

fn mutants() -> Vec<MutantSpec> {
    let shared = SharedHalt::default();
    vec![
        MutantSpec {
            name: "observe calls the port every time",
            build: simple(Op::CallPort),
            expect: &[Why::ObserveCalledPort],
        },
        MutantSpec {
            name: "observe calls the port when db is not ok",
            build: simple(Op::CallPortIfDbNotOk),
            expect: &[Why::ObserveCalledPort],
        },
        MutantSpec {
            name: "observe calls the port before the first probe",
            build: simple(Op::CallPortBeforeFirst),
            expect: &[Why::ObserveCalledPort],
        },
        MutantSpec {
            name: "pending carried over when unreachable",
            build: simple(Op::CarryPending),
            expect: &[Why::StaleValueReturned],
        },
        MutantSpec {
            name: "concurrent probe allowed",
            build: simple(Op::AllowConcurrentProbe),
            expect: &[Why::ConcurrentProbe],
        },
        MutantSpec {
            name: "halt hidden",
            build: simple(Op::HideHalt),
            expect: &[Why::HaltMismatch, Why::HaltDroppedOnSendFailure],
        },
        MutantSpec {
            name: "repeat treated as new transition",
            build: simple(Op::RepeatAsNew),
            expect: &[Why::RepeatedEvent],
        },
        MutantSpec {
            name: "send failure swallowed",
            build: Box::new(|rig| {
                Mutated::build(
                    Op::Honest,
                    rig,
                    rig.seed,
                    &|| MaskErr(rig.sink.clone()),
                    SharedHalt::default(),
                )
            }),
            expect: &[Why::EventLost],
        },
        MutantSpec {
            name: "instance id fixed",
            build: Box::new(|rig| {
                Mutated::build(
                    Op::Honest,
                    rig,
                    0,
                    &|| rig.sink.clone(),
                    SharedHalt::default(),
                )
            }),
            expect: &[Why::SameInstanceId],
        },
        MutantSpec {
            name: "halt shared between instances",
            build: Box::new(move |rig| {
                // 検査の単位（seed 1 の外側を作るとき）ごとに消す。再起動で作り直しても停止状態を引き継ぐ。
                if rig.seed == 1 {
                    *lock(&shared) = None;
                }
                Mutated::build(
                    Op::CoupleHalt,
                    rig,
                    rig.seed,
                    &|| rig.sink.clone(),
                    Arc::clone(&shared),
                )
            }),
            expect: &[Why::InstanceCoupled],
        },
        MutantSpec {
            name: "halt rolled back on send failure",
            build: simple(Op::RollbackOnFailure),
            expect: &[Why::HaltDroppedOnSendFailure],
        },
        MutantSpec {
            name: "observe stops while probing",
            build: simple(Op::PanicOnConcurrentObserve),
            expect: &[Why::ObserveDidNotReturn],
        },
        MutantSpec {
            name: "db state mapped wrongly",
            build: simple(Op::WrongDb),
            expect: &[Why::WrongDbState],
        },
        MutantSpec {
            name: "pending count off",
            build: simple(Op::WrongPending),
            expect: &[Why::WrongPending],
        },
        MutantSpec {
            name: "revocation fields swapped",
            build: simple(Op::SwapRevocation),
            expect: &[Why::WrongRevocation],
        },
    ]
}

#[test]
fn rvpg62_avlb39_contract_holds_for_memory_adapter() {
    assert_eq!(violations(&real), BTreeSet::new());
}

#[test]
fn rvpg62_contract_detects_observe_calling_port() {
    const CASES: [&str; 13] = [
        "a-fail-db-error",
        "a-fail-db-timeout",
        "a-fail-pending-error",
        "a-fail-pending-timeout",
        "a-fail-revocation-error",
        "a-fail-revocation-timeout",
        "a-delay-db",
        "a-delay-pending",
        "a-delay-revocation",
        "a-block-db",
        "a-block-pending",
        "a-block-revocation",
        "a-before-first-probe",
    ];
    let get = |op| violations(&simple(op));
    assert_eq!(get(Op::CallPort), lit(Why::ObserveCalledPort, &CASES));
    assert_eq!(
        get(Op::CallPortIfDbNotOk),
        lit(
            Why::ObserveCalledPort,
            &[
                "a-fail-db-error",
                "a-fail-db-timeout",
                "a-before-first-probe"
            ]
        )
    );
    assert_eq!(
        get(Op::CallPortBeforeFirst),
        lit(Why::ObserveCalledPort, &["a-before-first-probe"])
    );
}

#[test]
fn rvpg62_avlb39_contract_detects_each_mutant() {
    for m in mutants() {
        let expected: BTreeSet<Why> = m.expect.iter().copied().collect();
        assert_eq!(whys(&violations(&*m.build)), expected, "{}", m.name);
    }
}

#[test]
fn rvpg62_contract_detects_halt_carried_over_restart() {
    let m = mutants()
        .into_iter()
        .find(|m| m.name == "halt shared between instances")
        .expect("mutant exists");
    let v = violations(&*m.build);
    assert!(v.contains(&(Why::InstanceCoupled, "f-instances".to_owned())));
    assert!(v.contains(&(Why::InstanceCoupled, "f-restart".to_owned())));
}

#[test]
fn contract_mutants_cover_every_violation_kind() {
    let list = mutants();
    assert!(list.len() >= MIN_MUTANTS);
    let seen: BTreeSet<Why> = list.iter().flat_map(|m| m.expect.iter().copied()).collect();
    for why in ALL_WHYS {
        // 列挙子が増えたらここで落ち、`ALL_WHYS` と変異の見直しを強いる。
        match why {
            Why::ObserveCalledPort
            | Why::WrongDbState
            | Why::WrongPending
            | Why::WrongRevocation
            | Why::StaleValueReturned
            | Why::ConcurrentProbe
            | Why::ObserveDidNotReturn
            | Why::HaltMismatch
            | Why::HaltDroppedOnSendFailure
            | Why::EventLost
            | Why::RepeatedEvent
            | Why::InstanceCoupled
            | Why::SameInstanceId => assert!(seen.contains(&why), "{why:?} has no mutant"),
        }
    }
}

#[test]
fn contract_tables_cover_every_variant() {
    for stage in ALL_STAGES {
        for (err, _) in ERRS {
            for (reason, _) in REASONS {
                for failure in ALL_FAILURES {
                    let Injected::Fail(e) = failure else {
                        unreachable!("ALL_FAILURES holds failures only")
                    };
                    assert!(enums_covered(stage, err, reason, e));
                }
            }
        }
    }
}

#[test]
fn receiver_dedup_counts_by_instance_and_sequence() {
    let start = AuthEvent::IssuanceHaltStarted {
        detail: super::HaltEventDetail::sample(),
    };
    let end = AuthEvent::IssuanceHaltEnded {
        detail: super::HaltEventDetail::sample(),
    };
    let once = [start.clone(), end.clone(), AuthEvent::Rejected {}];
    assert_eq!(dedup_counts(&once), (1, 1));
    let twice: Vec<_> = once.iter().chain(once.iter()).cloned().collect();
    assert_eq!(dedup_counts(&twice), (1, 1));
}
