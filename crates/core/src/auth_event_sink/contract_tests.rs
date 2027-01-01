//! `AuthEventSink` の契約テストと記録の欠けの変異（TASK-724 9/10。HOST-10・HOST-11・HOST-12・HOST-24・LIB-13）。
//!
//! 検査関数を代替アダプター・独立の実装・変異のそれぞれに当て、本物は違反 0、変異は出るべき違反だけを出すことを見る
//! （空の検査にしない。HOST-24）。期待は本番の実装から導かず、リテラルで持つ。
//! 応答なしは有限回の poll で観測する（ランタイムを足さない。DPOL-1）。
//! 範囲外: 組込み先が流せる提供形（TASK-718）、並行呼び出し（TASK-727）、欄の走査（AAUD-30）、
//! ストレージ側の ROLLBACK 後の監査（AUDB-26。TASK-601）、`Recorded` の実ストレージへの結線。
//! 限界: 〔モック〕の単体試験で、HOST-10〜HOST-13 を満たした根拠にも確定にもしない（ACPT-7）。
//! 同じ単位の節（`MemStore`）は参照モデルの確認にとどまり、実ストレージで同じ単位になることの根拠にならない。名前・置き場は〔提案〕。

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::collections::BTreeSet;
use std::sync::Mutex;

use super::fake::{ALL_FAILURES, FakeAuthEventSink, Injected};
use super::{
    AdminActionEventDetail, ApiKeyEventDetail, AuthEvent, AuthEventSink, HaltEventDetail,
    SinkError, record_attempt,
};
use crate::db_contract::{ChangeKind, ChangeRecord, Recorded};
use crate::uniform_failure::UniformFailure;

const POLLS: usize = 8;
const ATTEMPTS: usize = 100;
const MIN_SINK_MUTANTS: usize = 11;
const MIN_CALLER_MUTANTS: usize = 6;
const MIN_UNIT_MUTANTS: usize = 3;

/// 有限回 poll し、解決しなければ `None`（応答なし）。
fn poll_n<T>(f: impl Future<Output = T>) -> Option<T> {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    (0..POLLS).find_map(|_| match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Why {
    FailedOnAccept,
    OkWithoutRecord,
    DuplicatedRecord,
    AlteredRecord,
    SwallowedFailure,
    WrongFailureKind,
    StoredOnFailure,
    ResolvedOnNoResponse,
    Unresolved,
    NotCalled,
    CalledMoreThanOnce,
    WrongEvent,
    OutwardDistinguishable,
    BusinessLeft,
    AuditLost,
    StateMissing,
    RefusedWithoutFailure,
    OkOnFailure,
    StateWithoutRecord,
    RecordWithoutState,
    BothLeft,
    RecordsDropped,
}

/// 違反。値（識別子・本文）は持たず、場合の名前だけを持つ（SECR-23）。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Violation {
    why: Why,
    case: String,
}

fn whys(v: &BTreeSet<Violation>) -> BTreeSet<Why> {
    v.iter().map(|x| x.why).collect()
}

fn cases_of(v: &BTreeSet<Violation>, why: Why) -> BTreeSet<String> {
    v.iter()
        .filter(|x| x.why == why)
        .map(|x| x.case.clone())
        .collect()
}

fn set<T: Ord + Clone>(v: &[T]) -> BTreeSet<T> {
    v.iter().cloned().collect()
}

fn strs(v: &[&str]) -> BTreeSet<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

/// 種別名。列挙子を足すとここがコンパイルで落ち、一覧の見直しを強いる。
fn name(e: &AuthEvent) -> &'static str {
    match e {
        AuthEvent::Rejected {} => "Rejected",
        AuthEvent::CounterRegression {} => "CounterRegression",
        AuthEvent::NoticeDestinationUnresolved {} => "NoticeDestinationUnresolved",
        AuthEvent::LedgerRecordWithoutActor {} => "LedgerRecordWithoutActor",
        AuthEvent::IssuanceHaltStarted { .. } => "IssuanceHaltStarted",
        AuthEvent::IssuanceHaltEnded { .. } => "IssuanceHaltEnded",
        AuthEvent::ExternalLoginStarted {} => "ExternalLoginStarted",
        AuthEvent::ExternalLoginBeginRejected {} => "ExternalLoginBeginRejected",
        AuthEvent::ExternalLoginSucceeded {} => "ExternalLoginSucceeded",
        AuthEvent::ExternalLoginCompletionRejected {} => "ExternalLoginCompletionRejected",
        AuthEvent::ExternalIdentityLinkRejected {} => "ExternalIdentityLinkRejected",
        AuthEvent::ExternalIdentityUnlinkRejected {} => "ExternalIdentityUnlinkRejected",
        AuthEvent::ApiKeyRejected { .. } => "ApiKeyRejected",
        AuthEvent::ApiKeyAccepted { .. } => "ApiKeyAccepted",
        AuthEvent::TotpRejected {} => "TotpRejected",
        AuthEvent::DeliveredCodeSendRequested {} => "DeliveredCodeSendRequested",
        AuthEvent::DeliveredCodeRejected {} => "DeliveredCodeRejected",
        AuthEvent::AdminActionRejected { .. } => "AdminActionRejected",
    }
}

fn all_events() -> [AuthEvent; 18] {
    [
        AuthEvent::Rejected {},
        AuthEvent::CounterRegression {},
        AuthEvent::NoticeDestinationUnresolved {},
        AuthEvent::LedgerRecordWithoutActor {},
        AuthEvent::IssuanceHaltStarted {
            detail: HaltEventDetail::sample(),
        },
        AuthEvent::IssuanceHaltEnded {
            detail: HaltEventDetail::sample(),
        },
        AuthEvent::ExternalLoginStarted {},
        AuthEvent::ExternalLoginBeginRejected {},
        AuthEvent::ExternalLoginSucceeded {},
        AuthEvent::ExternalLoginCompletionRejected {},
        AuthEvent::ExternalIdentityLinkRejected {},
        AuthEvent::ExternalIdentityUnlinkRejected {},
        AuthEvent::ApiKeyRejected {
            detail: ApiKeyEventDetail::sample(),
        },
        AuthEvent::TotpRejected {},
        AuthEvent::DeliveredCodeSendRequested {},
        AuthEvent::DeliveredCodeRejected {},
        AuthEvent::ApiKeyAccepted {
            detail: ApiKeyEventDetail::sample(),
        },
        AuthEvent::AdminActionRejected {
            detail: AdminActionEventDetail::sample(),
        },
    ]
}

/// 注入の全部。列挙子を足すとここが落ちる。
fn injections() -> Vec<Injected> {
    let all: Vec<Injected> = std::iter::once(Injected::Accept)
        .chain(ALL_FAILURES)
        .chain(std::iter::once(Injected::NoResponse))
        .collect();
    for i in &all {
        match i {
            Injected::Accept | Injected::Fail(_) | Injected::NoResponse => {}
        }
    }
    all
}

#[test]
fn event_list_is_complete_and_distinct() {
    let all = all_events();
    let names: BTreeSet<_> = all.iter().map(name).collect();
    assert_eq!(names.len(), 18);
    for e in &all {
        assert_eq!(format!("{e:?}"), name(e));
    }
    assert_eq!(injections().len(), 5);
}

// ---------------------------------------------------------------------------
// 実装側の契約（HOST-10・HOST-12・HOST-24）
// ---------------------------------------------------------------------------

/// 実装側の検査。`make` は注入を受けて 1 回分の sink を作り、`stored` は残った記録を読み戻す。
fn check_sink<S: AuthEventSink>(
    make: &dyn Fn(Injected) -> S,
    stored: &dyn Fn(&S) -> Vec<AuthEvent>,
) -> BTreeSet<Violation> {
    let mut out = BTreeSet::new();
    for inj in injections() {
        for ev in all_events() {
            let sink = make(inj);
            let r = poll_n(sink.record(ev.clone()));
            let st = stored(&sink);
            let mut add = |why: Why| {
                out.insert(Violation {
                    why,
                    case: format!("{inj:?}"),
                });
            };
            match inj {
                Injected::Accept => match r {
                    None => add(Why::Unresolved),
                    Some(Err(_)) => add(Why::FailedOnAccept),
                    Some(Ok(())) => match st.len() {
                        0 => add(Why::OkWithoutRecord),
                        1 => {
                            if st[0] != ev {
                                add(Why::AlteredRecord);
                            }
                        }
                        _ => add(Why::DuplicatedRecord),
                    },
                },
                Injected::Fail(e) => {
                    match r {
                        None => add(Why::Unresolved),
                        Some(Ok(())) => add(Why::SwallowedFailure),
                        Some(Err(x)) if x != e => add(Why::WrongFailureKind),
                        Some(Err(_)) => {}
                    }
                    if !st.is_empty() {
                        add(Why::StoredOnFailure);
                    }
                }
                Injected::NoResponse => {
                    if r.is_some() {
                        add(Why::ResolvedOnNoResponse);
                    }
                }
            }
        }
    }
    out
}

/// fake に依らない独立の実装。結果を 1 つに固定する。
struct VecSink {
    out: Injected,
    v: Mutex<Vec<AuthEvent>>,
}

impl VecSink {
    fn new(out: Injected) -> Self {
        Self {
            out,
            v: Mutex::new(Vec::new()),
        }
    }

    fn stored(&self) -> Vec<AuthEvent> {
        self.v.lock().map(|v| v.clone()).unwrap_or_default()
    }
}

impl AuthEventSink for VecSink {
    fn record(&self, ev: AuthEvent) -> impl Future<Output = Result<(), SinkError>> + Send {
        let out = self.out;
        let booked = match out {
            Injected::Accept => self
                .v
                .lock()
                .map(|mut v| v.push(ev))
                .map_err(|_| SinkError::Unknown),
            _ => Ok(()),
        };
        async move {
            booked?;
            match out {
                Injected::Accept => Ok(()),
                Injected::Fail(e) => Err(e),
                Injected::NoResponse => core::future::pending().await,
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// 捨てて `Ok`（S1）。
    DropOk,
    /// 指定の失敗を `Ok` に（S2〜S4）。
    Swallow(SinkError),
    /// 失敗を全部 `Unknown` に畳む（S5）。
    FoldUnknown,
    /// `Timeout` を `Retryable` に（S6）。
    TimeoutAsRetryable,
    /// `Timeout` を解決しない future に（S7）。
    TimeoutNeverResolves,
    /// `Err` でも別帳簿に残す（S8）。
    StoreOnErr,
    /// 別の種別にすり替えて保管（S9）。
    Substitute,
    /// 2 回送る（S10）。
    Twice,
    /// 応答なしを `Ok` に（S11）。
    NoResponseAsOk,
}

/// fake の上に掛ける変異。
struct SinkMutant {
    inner: FakeAuthEventSink,
    mode: Mode,
    extra: Mutex<Vec<AuthEvent>>,
}

impl SinkMutant {
    fn new(mode: Mode, inj: Injected) -> Self {
        Self {
            inner: FakeAuthEventSink::always(inj),
            mode,
            extra: Mutex::new(Vec::new()),
        }
    }

    fn stored(&self) -> Vec<AuthEvent> {
        let mut v = self.inner.stored();
        v.extend(self.extra.lock().map(|e| e.clone()).unwrap_or_default());
        v
    }
}

impl AuthEventSink for SinkMutant {
    fn record(&self, ev: AuthEvent) -> impl Future<Output = Result<(), SinkError>> + Send {
        let mode = self.mode;
        let sent = if mode == Mode::Substitute {
            AuthEvent::Rejected {}
        } else {
            ev.clone()
        };
        let first = (mode != Mode::DropOk).then(|| self.inner.record(sent.clone()));
        let second = (mode == Mode::Twice).then(|| self.inner.record(sent));
        async move {
            let r = if mode == Mode::NoResponseAsOk {
                first.map_or(Ok(()), |f| poll_n(f).unwrap_or(Ok(())))
            } else {
                let mut r = Ok(());
                if let Some(f) = first {
                    r = f.await;
                }
                if let Some(g) = second {
                    r = g.await;
                }
                r
            };
            match (mode, r) {
                (Mode::Swallow(e), Err(x)) if x == e => Ok(()),
                (Mode::FoldUnknown, Err(_)) => Err(SinkError::Unknown),
                (Mode::TimeoutAsRetryable, Err(SinkError::Timeout)) => Err(SinkError::Retryable),
                (Mode::TimeoutNeverResolves, Err(SinkError::Timeout)) => {
                    core::future::pending::<Result<(), SinkError>>().await
                }
                (Mode::StoreOnErr, Err(x)) => {
                    if let Ok(mut e) = self.extra.lock() {
                        e.push(ev);
                    }
                    Err(x)
                }
                (_, r) => r,
            }
        }
    }
}

fn check_mutant(mode: Mode) -> BTreeSet<Violation> {
    check_sink(&|inj| SinkMutant::new(mode, inj), &SinkMutant::stored)
}

#[test]
fn host_24_fake_passes_in_every_mode() {
    let v = check_sink(&FakeAuthEventSink::always, &FakeAuthEventSink::stored);
    assert!(v.is_empty(), "{v:?}");
    let v = check_sink(
        &|inj| FakeAuthEventSink::scripted([inj]),
        &FakeAuthEventSink::stored,
    );
    assert!(v.is_empty(), "{v:?}");
}

#[test]
fn host_12_exhausted_script_fails_closed() {
    let s = FakeAuthEventSink::scripted([]);
    assert_eq!(
        poll_n(s.record(AuthEvent::Rejected {})),
        Some(Err(SinkError::Unknown))
    );
    assert!(s.stored().is_empty());
}

#[test]
fn host_24_independent_sink_passes() {
    // 独立の実装は、期待と同じ結果を返す注入のときだけ返す形に作る。
    let v = check_sink(&|inj| VecSink::new(inj), &VecSink::stored);
    assert!(v.is_empty(), "{v:?}");
}

#[test]
fn host_24_check_is_not_vacuous_for_fixed_sink() {
    // 陽性対照: 結果を Fail(Retryable) に固定した sink は、ほかの注入で違反が出る。
    let v = check_sink(
        &|_| VecSink::new(Injected::Fail(SinkError::Retryable)),
        &VecSink::stored,
    );
    assert_eq!(
        whys(&v),
        set(&[
            Why::FailedOnAccept,
            Why::WrongFailureKind,
            Why::ResolvedOnNoResponse
        ])
    );
}

#[test]
fn lib_13_sink_mutants_are_detected() {
    use Why::*;
    let all_fail = ["Fail(Retryable)", "Fail(Unknown)", "Fail(Timeout)"];
    let table: Vec<(&str, Mode, BTreeSet<Why>)> = vec![
        (
            "S1 drop and Ok",
            Mode::DropOk,
            set(&[OkWithoutRecord, SwallowedFailure, ResolvedOnNoResponse]),
        ),
        (
            "S2 swallow Retryable",
            Mode::Swallow(SinkError::Retryable),
            set(&[SwallowedFailure]),
        ),
        (
            "S3 swallow Unknown",
            Mode::Swallow(SinkError::Unknown),
            set(&[SwallowedFailure]),
        ),
        (
            "S4 swallow Timeout",
            Mode::Swallow(SinkError::Timeout),
            set(&[SwallowedFailure]),
        ),
        (
            "S5 fold to Unknown",
            Mode::FoldUnknown,
            set(&[WrongFailureKind]),
        ),
        (
            "S6 Timeout as Retryable",
            Mode::TimeoutAsRetryable,
            set(&[WrongFailureKind]),
        ),
        (
            "S7 Timeout never resolves",
            Mode::TimeoutNeverResolves,
            set(&[Unresolved]),
        ),
        ("S8 store on Err", Mode::StoreOnErr, set(&[StoredOnFailure])),
        (
            "S9 substitute event",
            Mode::Substitute,
            set(&[AlteredRecord]),
        ),
        ("S10 twice", Mode::Twice, set(&[DuplicatedRecord])),
        (
            "S11 no response as Ok",
            Mode::NoResponseAsOk,
            set(&[ResolvedOnNoResponse]),
        ),
    ];
    assert!(table.len() >= MIN_SINK_MUTANTS);
    for (n, mode, expected) in &table {
        assert_eq!(&whys(&check_mutant(*mode)), expected, "{n}");
    }
    // 場合の絞り込み。
    let c = |m| check_mutant(m);
    assert_eq!(
        cases_of(&c(Mode::Swallow(SinkError::Timeout)), SwallowedFailure),
        strs(&["Fail(Timeout)"])
    );
    assert_eq!(
        cases_of(&c(Mode::FoldUnknown), WrongFailureKind),
        strs(&["Fail(Retryable)", "Fail(Timeout)"])
    );
    assert_eq!(
        cases_of(&c(Mode::TimeoutAsRetryable), WrongFailureKind),
        strs(&["Fail(Timeout)"])
    );
    assert_eq!(
        cases_of(&c(Mode::TimeoutNeverResolves), Unresolved),
        strs(&["Fail(Timeout)"])
    );
    assert_eq!(
        cases_of(&c(Mode::StoreOnErr), StoredOnFailure),
        strs(&all_fail)
    );
    assert_eq!(
        cases_of(&c(Mode::Twice), DuplicatedRecord),
        strs(&["Accept"])
    );
}

// ---------------------------------------------------------------------------
// 呼ぶ側の契約（HOST-12・THRT-25）
// ---------------------------------------------------------------------------

type Observed = Option<(String, Result<(), SinkError>)>;
type Caller = dyn Fn(&FakeAuthEventSink, AuthEvent) -> Observed;

fn caller(f: impl Fn(&FakeAuthEventSink, AuthEvent) -> Observed + 'static) -> Box<Caller> {
    Box::new(f)
}

fn base_view() -> String {
    format!("{:?}", UniformFailure::new())
}

fn check_caller(f: &Caller) -> BTreeSet<Violation> {
    let base = base_view();
    let mut out = BTreeSet::new();
    for inj in injections() {
        for ev in all_events() {
            let sink = FakeAuthEventSink::always(inj);
            let r = f(&sink, ev.clone());
            let mut add = |why: Why| {
                out.insert(Violation {
                    why,
                    case: format!("{inj:?}"),
                });
            };
            match sink.calls() {
                0 => add(Why::NotCalled),
                1 => {
                    if sink.received() != [ev.clone()] {
                        add(Why::WrongEvent);
                    }
                }
                _ => add(Why::CalledMoreThanOnce),
            }
            if let Some((shown, _)) = &r
                && *shown != base
            {
                add(Why::OutwardDistinguishable);
            }
            match (inj, r) {
                (Injected::Accept, None) | (Injected::Fail(_), None) => add(Why::Unresolved),
                (Injected::Accept, Some((_, Err(_)))) => add(Why::WrongFailureKind),
                (Injected::Fail(_), Some((_, Ok(())))) => add(Why::SwallowedFailure),
                (Injected::Fail(e), Some((_, Err(x)))) if x != e => add(Why::WrongFailureKind),
                (Injected::NoResponse, Some(_)) => add(Why::ResolvedOnNoResponse),
                _ => {}
            }
        }
    }
    out
}

fn production() -> Box<Caller> {
    caller(|s, ev| {
        poll_n(async {
            let (r, rec) = record_attempt(s, ev, UniformFailure::new())
                .await
                .into_parts();
            (format!("{r:?}"), rec)
        })
    })
}

fn reference() -> Box<Caller> {
    caller(|s, ev| {
        poll_n(async {
            let rec = s.record(ev).await;
            (base_view(), rec)
        })
    })
}

#[test]
fn host_12_record_attempt_calls_sink_once_and_keeps_kind() {
    let v = check_caller(&*production());
    assert!(v.is_empty(), "{v:?}");
    let v = check_caller(&*reference());
    assert!(v.is_empty(), "{v:?}");
}

#[test]
fn lib_13_caller_mutants_are_detected() {
    use Why::*;
    let table: Vec<(&str, Box<Caller>, BTreeSet<Why>)> = vec![
        (
            "A1 not called",
            caller(|_, _| Some((base_view(), Ok(())))),
            set(&[NotCalled, SwallowedFailure, ResolvedOnNoResponse]),
        ),
        (
            "A2 called twice",
            caller(|s, ev| {
                poll_n(async {
                    let _ = s.record(ev.clone()).await;
                    (base_view(), s.record(ev).await)
                })
            }),
            set(&[CalledMoreThanOnce]),
        ),
        (
            "A3 Err as Ok",
            caller(|s, ev| poll_n(async { (base_view(), s.record(ev).await.or(Ok(()))) })),
            set(&[SwallowedFailure]),
        ),
        (
            "A4 outward changes on failure",
            caller(|s, ev| {
                poll_n(async {
                    let r = s.record(ev).await;
                    let shown = if r.is_err() {
                        "failed".to_owned()
                    } else {
                        base_view()
                    };
                    (shown, r)
                })
            }),
            set(&[OutwardDistinguishable]),
        ),
        (
            "A5 substitute event",
            caller(|s, _| poll_n(async { (base_view(), s.record(AuthEvent::Rejected {}).await) })),
            set(&[WrongEvent]),
        ),
        (
            "A6 no response as Ok",
            caller(|s, ev| {
                Some(poll_n(s.record(ev)).map_or((base_view(), Ok(())), |r| (base_view(), r)))
            }),
            set(&[ResolvedOnNoResponse]),
        ),
    ];
    assert!(table.len() >= MIN_CALLER_MUTANTS);
    for (n, f, expected) in &table {
        assert_eq!(&whys(&check_caller(&**f)), expected, "{n}");
    }
}

// ---------------------------------------------------------------------------
// 巻き戻しの後も失敗の監査が残る（HOST-11 の後半。ストレージ側は AUDB-26・TASK-601）
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Db {
    committed: Vec<u8>,
}

#[derive(Default)]
struct Txn {
    writes: Vec<u8>,
}

impl Txn {
    fn commit(self, db: &mut Db) {
        db.committed.extend(self.writes);
    }
    fn rollback(self, _: &mut Db) {}
}

type Record = dyn Fn(&FakeAuthEventSink, &mut Txn, AuthEvent);
type Finish = dyn Fn(Txn, &mut Db);

fn check_rollback(record: &Record, finish: &Finish) -> BTreeSet<Violation> {
    let sink = FakeAuthEventSink::always(Injected::Accept);
    let mut db = Db::default();
    let events: Vec<AuthEvent> = all_events().into_iter().cycle().take(ATTEMPTS).collect();
    for ev in &events {
        let mut txn = Txn::default();
        txn.writes.push(1);
        record(&sink, &mut txn, ev.clone());
        finish(txn, &mut db);
    }
    let mut out = BTreeSet::new();
    let mut add = |why| {
        out.insert(Violation {
            why,
            case: "rollback".to_owned(),
        });
    };
    if !db.committed.is_empty() {
        add(Why::BusinessLeft);
    }
    if sink.stored() != events {
        add(Why::AuditLost);
    }
    out
}

#[test]
fn host_11_failed_attempt_audit_survives_rollback() {
    let record = |s: &FakeAuthEventSink, _: &mut Txn, ev| {
        let _ = poll_n(record_attempt(s, ev, UniformFailure::new()));
    };
    let v = check_rollback(&record, &Txn::rollback);
    assert!(v.is_empty(), "{v:?}");
    // R1: 監査を業務の書き込みに相乗りさせる（巻き戻しで消える）。
    let r1 = |_: &FakeAuthEventSink, t: &mut Txn, _| t.writes.push(2);
    assert_eq!(
        whys(&check_rollback(&r1, &Txn::rollback)),
        set(&[Why::AuditLost])
    );
    // R2: 巻き戻さずに確定する（検査が業務の側も見ていることの陽性対照）。
    assert_eq!(
        whys(&check_rollback(&record, &Txn::commit)),
        set(&[Why::BusinessLeft])
    );
}

// ---------------------------------------------------------------------------
// 同じ単位（HOST-11 の前半）。〔モック〕の参照モデルの確認まで
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct MemStore {
    state: Vec<u8>,
    records: Vec<ChangeKind>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fail {
    Never,
    /// 2 つの書き込みの間。
    Mid,
    /// 両方の書き込みの後、確定の前。
    End,
}

type Apply = dyn Fn(&mut MemStore, Recorded<u8>, Fail) -> Result<(), ()>;

fn kinds_of(recs: &[ChangeRecord]) -> Vec<ChangeKind> {
    recs.iter().map(ChangeRecord::kind).collect()
}

/// 状態と記録を 1 つの単位で書く参照の実装。
fn apply_atomic(m: &mut MemStore, r: Recorded<u8>, f: Fail) -> Result<(), ()> {
    let (c, recs) = r.into_parts();
    let mut staged = m.clone();
    staged.state.push(c);
    if f == Fail::Mid {
        return Err(());
    }
    staged.records.extend(kinds_of(&recs));
    if f == Fail::End {
        return Err(());
    }
    *m = staged;
    Ok(())
}

/// 列挙子を足すとここが落ち、一覧の見直しを強いる。
fn all_kinds() -> [ChangeKind; 13] {
    let all = [
        ChangeKind::Issuance,
        ChangeKind::Revocation,
        ChangeKind::Link,
        ChangeKind::Unlink,
        ChangeKind::PrincipalCreation,
        ChangeKind::FirstPasskeyGrantIssuance,
        ChangeKind::FirstPasskeyGrantConsumption,
        ChangeKind::Reauthentication,
        ChangeKind::AdministratorInvitationIssuance,
        ChangeKind::AdministratorReinvitationIssuance,
        ChangeKind::Suspension,
        ChangeKind::Resumption,
        ChangeKind::Deletion,
    ];
    for k in all {
        match k {
            ChangeKind::Issuance
            | ChangeKind::Revocation
            | ChangeKind::Link
            | ChangeKind::Unlink
            | ChangeKind::PrincipalCreation
            | ChangeKind::FirstPasskeyGrantIssuance
            | ChangeKind::FirstPasskeyGrantConsumption
            | ChangeKind::Reauthentication
            | ChangeKind::AdministratorInvitationIssuance
            | ChangeKind::AdministratorReinvitationIssuance
            | ChangeKind::Suspension
            | ChangeKind::Resumption
            | ChangeKind::Deletion => {}
        }
    }
    all
}

fn check_unit(apply: &Apply) -> BTreeSet<Violation> {
    let mut out = BTreeSet::new();
    for (i, k) in all_kinds().into_iter().enumerate() {
        let other = all_kinds()[(i + 1) % all_kinds().len()];
        for multi in [false, true] {
            for f in [Fail::Never, Fail::Mid, Fail::End] {
                let (rec, want) = if multi {
                    (Recorded::new(7u8, k).with_kind(other), vec![k, other])
                } else {
                    (Recorded::new(7u8, k), vec![k])
                };
                let mut m = MemStore::default();
                let r = apply(&mut m, rec, f);
                let mut add = |why| {
                    out.insert(Violation {
                        why,
                        case: format!("{k:?}/{multi}/{f:?}"),
                    });
                };
                match (f, r) {
                    (Fail::Never, Ok(())) => {
                        if m.state != [7] {
                            add(Why::StateMissing);
                        }
                        if m.records != want {
                            add(Why::RecordsDropped);
                        }
                    }
                    (Fail::Never, Err(())) => add(Why::RefusedWithoutFailure),
                    (_, Ok(())) => add(Why::OkOnFailure),
                    (_, Err(())) => match (!m.state.is_empty(), !m.records.is_empty()) {
                        (true, false) => add(Why::StateWithoutRecord),
                        (false, true) => add(Why::RecordWithoutState),
                        (true, true) => add(Why::BothLeft),
                        (false, false) => {}
                    },
                }
            }
        }
    }
    out
}

#[test]
fn host_11_reference_store_writes_one_unit() {
    let v = check_unit(&apply_atomic);
    assert!(v.is_empty(), "{v:?}");
}

#[test]
fn lib_13_unit_mutants_are_detected() {
    use Why::*;
    // U1: 状態を先に直接書く。
    let u1 = |m: &mut MemStore, r: Recorded<u8>, f: Fail| {
        let (c, recs) = r.into_parts();
        m.state.push(c);
        if f == Fail::Mid {
            return Err(());
        }
        m.records.extend(kinds_of(&recs));
        if f == Fail::End {
            return Err(());
        }
        Ok(())
    };
    // U2: 記録を先に直接書く。
    let u2 = |m: &mut MemStore, r: Recorded<u8>, f: Fail| {
        let (c, recs) = r.into_parts();
        m.records.extend(kinds_of(&recs));
        if f == Fail::Mid {
            return Err(());
        }
        m.state.push(c);
        if f == Fail::End {
            return Err(());
        }
        Ok(())
    };
    // U3: 2 件目以降の記録を落とす。
    let u3 = |m: &mut MemStore, r: Recorded<u8>, f: Fail| {
        let (c, recs) = r.into_parts();
        apply_atomic(m, Recorded::new(c, recs[0].kind()), f)
    };
    let table: Vec<(&str, Box<Apply>, BTreeSet<Why>)> = vec![
        (
            "U1 state first",
            Box::new(u1),
            set(&[StateWithoutRecord, BothLeft]),
        ),
        (
            "U2 record first",
            Box::new(u2),
            set(&[RecordWithoutState, BothLeft]),
        ),
        ("U3 drop rest", Box::new(u3), set(&[RecordsDropped])),
    ];
    assert!(table.len() >= MIN_UNIT_MUTANTS);
    for (n, f, expected) in &table {
        assert_eq!(&whys(&check_unit(&**f)), expected, "{n}");
    }
}
