//! 管理者の 7 操作の関門 `run_admin_operation` の契約テスト（TASK-789 5/6。HAPR-20・HOST-14・HOST-15・HOST-16・HOST-24）。
//!
//! 検査関数を本番・独立の参照・認可を省く変異のそれぞれに当て、本番と参照は違反 0、変異は出るべき違反だけを出すことを見る
//! （空の検査にしない。HOST-24）。アダプターは `fake` と、`fake` に依らない独立の実装の 2 種で流す。
//! 期待はリテラルの表で持ち、本番の `match` から導かない。応答なしは有限回の poll で観測する（ランタイムを足さない。DPOL-1）。
//! 範囲外: HAPR-19 は `approval_exchange` の試験が持つ。再認証の窓の判定（TODO(TASK-238)）、資格情報の種別（TASK-781・TASK-457）、
//! 監査への受け渡し（`audit_tests` が持つ）、組込み先が流せる提供形（TASK-718）、並行呼び出し（TASK-727）。
//! 限界: 〔モック〕の単体試験で、HAPR-20 を満たした根拠にも確定にもしない（ACPT-7）。人のレビュー（TASK-83）の代わりにならない。
//! 名前・置き場は〔提案〕。

use core::future::Future;
use core::pin::pin;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};

use super::admin_operation::{
    AdminOperation, AdminOperationEffect, AdminOperationRefusal, AdminOperationRefused,
    run_admin_operation,
};
use super::decide::AdminDenyReason;
use super::fake::{ALL_FAILURES, FakeHostAuthorizer, Injected, Request};
use super::human_approval::{HumanApprovalInput, HumanApprovalRefusal, HumanConfirmationMethod};
use super::{
    ActorId, AdminAction, AuthorizeError, Decision, HostAuthorized, HostAuthorizer, ResourceId,
};

const POLLS: usize = 8;
const N: usize = 100;
const OPS: [AdminOperation; 7] = [
    AdminOperation::Invite,
    AdminOperation::Reinvite,
    AdminOperation::Suspend,
    AdminOperation::Resume,
    AdminOperation::Delete,
    AdminOperation::InviteAdministrator,
    AdminOperation::RevokeInvitation,
];
const ALLOW: Injected = Injected::Respond(Decision::Allow);
const DENY: Injected = Injected::Respond(Decision::Deny);
const IDS: [(&str, &str); 2] = [("actor-1", "res-1"), ("actor-2", "res-2")];
const DISPLAY: &str = "admin operation not permitted";
const DEBUG: &str = "AdminOperationRefused";
// 判定の件数の下限。7 操作 × 2 組 × 32 入力 × 台本の判定 11 回。
const MIN_JUDGED: usize = 7 * 2 * 32 * 11;
const MIN_MUTANTS: usize = 21;

/// 有限回 poll し、解決しなければ `None`（応答なし）。
fn poll_n<T>(f: impl Future<Output = T>) -> Option<T> {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    (0..POLLS).find_map(|_| match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    })
}

/// 試験側に書いた操作と組込み先へ問う操作の対応。`AdminOperation::action` を使わない。
fn expected_action(op: AdminOperation) -> AdminAction {
    match op {
        AdminOperation::Invite => AdminAction::Invite,
        AdminOperation::Reinvite => AdminAction::Reinvite,
        AdminOperation::Suspend => AdminAction::Suspend,
        AdminOperation::Resume => AdminAction::Resume,
        AdminOperation::Delete => AdminAction::Delete,
        AdminOperation::InviteAdministrator => AdminAction::InviteAdministrator,
        AdminOperation::RevokeInvitation => AdminAction::RevokeInvitation,
    }
}

/// 注入した失敗と内部の理由の 1 対 1 の対応。
fn expected_host_reason(inj: Injected) -> Option<AdminDenyReason> {
    match inj {
        Injected::Respond(Decision::Deny) => Some(AdminDenyReason::Denied),
        Injected::Fail(AuthorizeError::Unavailable) => Some(AdminDenyReason::Unavailable),
        Injected::Fail(AuthorizeError::Timeout) => Some(AdminDenyReason::Timeout),
        Injected::Fail(AuthorizeError::Failed) => Some(AdminDenyReason::Failed),
        Injected::Respond(Decision::Allow) | Injected::NoResponse => None,
    }
}

/// 人の承認の条件。3 つの `bool` が全部真で、再招待のときだけ方法が要る。
fn approval_met(op: AdminOperation, i: HumanApprovalInput) -> bool {
    i.human_session
        && i.recently_authenticated
        && i.human_confirmed
        && (op != AdminOperation::Reinvite || i.method.is_some())
}

/// 欠けている条件の名前（違反の場合の名前に使う）。
fn missing(op: AdminOperation, i: HumanApprovalInput) -> String {
    let mut m = Vec::new();
    if !i.human_session {
        m.push("no_session");
    }
    if !i.recently_authenticated {
        m.push("no_reauth");
    }
    if !i.human_confirmed {
        m.push("no_confirm");
    }
    if op == AdminOperation::Reinvite && i.method.is_none() {
        m.push("no_method");
    }
    m.join("+")
}

/// 3 つの `bool` と方法 4 通りの全 32 通り。
fn all_inputs() -> Vec<HumanApprovalInput> {
    let methods = [
        None,
        Some(HumanConfirmationMethod::InPerson),
        Some(HumanConfirmationMethod::Phone),
        Some(HumanConfirmationMethod::VideoCall),
    ];
    let mut v = Vec::new();
    for bits in 0..8u8 {
        for method in methods {
            v.push(HumanApprovalInput {
                human_session: bits & 1 != 0,
                recently_authenticated: bits & 2 != 0,
                human_confirmed: bits & 4 != 0,
                method,
            });
        }
    }
    v
}

fn full() -> HumanApprovalInput {
    HumanApprovalInput {
        human_session: true,
        recently_authenticated: true,
        human_confirmed: true,
        method: Some(HumanConfirmationMethod::InPerson),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Why {
    HostNotCalled,
    HostCalledMoreThanOnce,
    WrongRequest,
    AppliedOnHostFailure,
    AppliedOnNoResponse,
    AppliedWhenApprovalUnmet,
    RefusedWhenMet,
    WrongReason,
    OutwardDistinguishable,
    EffectOnRefusal,
    EffectWhilePending,
    EffectCountWrong,
    ResolvedWithoutResponse,
    Unresolved,
}

/// 違反。値（識別子・誤りの本文）は持たず、場合の名前だけを持つ。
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

/// 関門を外から見た結果。
#[derive(Debug)]
enum Observed {
    Applied,
    Refused {
        display: String,
        debug: String,
        reason: AdminOperationRefusal,
    },
    Pending,
}

fn observe<T>(r: Option<Result<T, AdminOperationRefused>>) -> Observed {
    match r {
        Some(Ok(_)) => Observed::Applied,
        Some(Err(e)) => Observed::Refused {
            display: e.to_string(),
            debug: format!("{e:?}"),
            reason: e.reason(),
        },
        None => Observed::Pending,
    }
}

fn refused(reason: AdminOperationRefusal) -> Observed {
    Observed::Refused {
        display: DISPLAY.to_owned(),
        debug: DEBUG.to_owned(),
        reason,
    }
}

/// 状態を変える側。呼ばれるたびに `weight` を足す。
struct Counting {
    counter: Arc<AtomicUsize>,
    weight: usize,
}

impl AdminOperationEffect for Counting {
    type Output = u8;

    fn apply(self, _: &HostAuthorized<'_>) -> impl Future<Output = u8> + Send {
        self.counter.fetch_add(self.weight, Ordering::SeqCst);
        async { 7 }
    }
}

/// 何も数えない状態を変える側。
struct Silent;

impl AdminOperationEffect for Silent {
    type Output = u8;

    async fn apply(self, _: &HostAuthorized<'_>) -> u8 {
        7
    }
}

/// 呼び出しの記録を読めるアダプター。
trait Recorded: HostAuthorizer {
    fn calls(&self) -> usize;
    fn requests(&self) -> Vec<Request>;
}

impl Recorded for FakeHostAuthorizer {
    fn calls(&self) -> usize {
        FakeHostAuthorizer::calls(self)
    }

    fn requests(&self) -> Vec<Request> {
        FakeHostAuthorizer::requests(self)
    }
}

/// `fake` に依らない独立のアダプター。台本切れと `Mutex` の毒は `Failed`（許可に倒さない）。
struct ScriptHost {
    script: Mutex<VecDeque<Injected>>,
    log: Mutex<Vec<Request>>,
}

impl ScriptHost {
    fn new(script: Vec<Injected>) -> Self {
        Self {
            script: Mutex::new(script.into()),
            log: Mutex::new(Vec::new()),
        }
    }
}

impl HostAuthorizer for ScriptHost {
    fn authorize(
        &self,
        actor: &ActorId,
        action: AdminAction,
        resource: &ResourceId,
    ) -> impl Future<Output = Result<Decision, AuthorizeError>> + Send {
        if let Ok(mut l) = self.log.lock() {
            l.push((actor.clone(), action, resource.clone()));
        }
        let next = match self.script.lock() {
            Ok(mut s) => s
                .pop_front()
                .unwrap_or(Injected::Fail(AuthorizeError::Failed)),
            Err(_) => Injected::Fail(AuthorizeError::Failed),
        };
        async move {
            match next {
                Injected::Respond(d) => Ok(d),
                Injected::Fail(e) => Err(e),
                Injected::NoResponse => core::future::pending().await,
            }
        }
    }
}

impl Recorded for ScriptHost {
    fn calls(&self) -> usize {
        self.log.lock().map(|l| l.len()).unwrap_or(0)
    }

    fn requests(&self) -> Vec<Request> {
        self.log.lock().map(|l| l.clone()).unwrap_or_default()
    }
}

type Gate<H> = Box<
    dyn Fn(
        &H,
        AdminOperation,
        &ActorId,
        &ResourceId,
        HumanApprovalInput,
        &Arc<AtomicUsize>,
    ) -> Observed,
>;
type MakeGate<H> = Box<dyn Fn() -> Gate<H>>;

fn gate<H: 'static>(
    f: impl Fn(
        &H,
        AdminOperation,
        &ActorId,
        &ResourceId,
        HumanApprovalInput,
        &Arc<AtomicUsize>,
    ) -> Observed
    + 'static,
) -> Gate<H> {
    Box::new(f)
}

fn run_core<H: HostAuthorizer, E: AdminOperationEffect>(
    h: &H,
    op: AdminOperation,
    a: &ActorId,
    r: &ResourceId,
    input: HumanApprovalInput,
    effect: E,
) -> Observed {
    observe(poll_n(run_admin_operation(h, op, a, r, input, effect)))
}

fn counting(c: &Arc<AtomicUsize>, weight: usize) -> Counting {
    Counting {
        counter: c.clone(),
        weight,
    }
}

fn core_gate<H: HostAuthorizer + 'static>() -> Gate<H> {
    gate(|h: &H, op, a, r, i, c| run_core(h, op, a, r, i, counting(c, 1)))
}

/// 本番の関門を使わずに独立に書いた参照。
fn reference_gate<H: HostAuthorizer + 'static>() -> Gate<H> {
    gate(|h: &H, op, a, r, i, c| {
        let host = |reason| refused(AdminOperationRefusal::Host(reason));
        match poll_n(h.authorize(a, expected_action(op), r)) {
            Some(Ok(Decision::Allow)) => {
                if approval_met(op, i) {
                    c.fetch_add(1, Ordering::SeqCst);
                    Observed::Applied
                } else if !i.human_session {
                    refused(AdminOperationRefusal::Approval(
                        HumanApprovalRefusal::NotHumanSession,
                    ))
                } else if !i.recently_authenticated {
                    refused(AdminOperationRefusal::Approval(
                        HumanApprovalRefusal::ReauthRequired,
                    ))
                } else if !i.human_confirmed {
                    refused(AdminOperationRefusal::Approval(
                        HumanApprovalRefusal::NotConfirmed,
                    ))
                } else {
                    refused(AdminOperationRefusal::Approval(
                        HumanApprovalRefusal::MethodMissing,
                    ))
                }
            }
            Some(Ok(Decision::Deny)) => host(AdminDenyReason::Denied),
            Some(Err(AuthorizeError::Unavailable)) => host(AdminDenyReason::Unavailable),
            Some(Err(AuthorizeError::Timeout)) => host(AdminDenyReason::Timeout),
            Some(Err(AuthorizeError::Failed)) => host(AdminDenyReason::Failed),
            None => Observed::Pending,
        }
    })
}

/// 呼び出しの台本と、そのうち判定する回数。
fn gate_cases() -> Vec<(Vec<Injected>, usize)> {
    let mut v: Vec<(Vec<Injected>, usize)> = [ALLOW, Injected::NoResponse]
        .into_iter()
        .chain(ALL_FAILURES)
        .map(|i| (vec![i], 1))
        .collect();
    v.push((vec![Injected::Fail(AuthorizeError::Failed), ALLOW], 1));
    v.push((vec![ALLOW, Injected::Fail(AuthorizeError::Unavailable)], 2));
    v.push((vec![ALLOW, DENY], 2));
    v
}

/// 管理者の操作の判定の契約（HAPR-20・HOST-14〜HOST-16）。違反の集合と、判定した件数を返す。
fn check_admin_gate<H: Recorded>(
    make_host: &dyn Fn(Vec<Injected>) -> H,
    make_gate: &dyn Fn() -> Gate<H>,
) -> (BTreeSet<Violation>, usize) {
    let mut out = BTreeSet::new();
    let mut judged = 0;
    for (script, n) in gate_cases() {
        for op in OPS {
            for (ai, ri) in IDS {
                for input in all_inputs() {
                    let a = ActorId::new(ai).unwrap();
                    let r = ResourceId::new(ri).unwrap();
                    let host = make_host(script.clone());
                    let gate = make_gate();
                    let counter = Arc::new(AtomicUsize::new(0));
                    for (i, inj) in script.iter().copied().take(n).enumerate() {
                        judged += 1;
                        let before = counter.load(Ordering::SeqCst);
                        let obs = gate(&host, op, &a, &r, input, &counter);
                        let delta = counter.load(Ordering::SeqCst) - before;
                        let mut found: Vec<(Why, String)> = Vec::new();
                        let inj_case = format!("{inj:?}");
                        let calls = host.calls();
                        if calls < i + 1 {
                            found.push((Why::HostNotCalled, inj_case.clone()));
                        } else {
                            if calls > i + 1 {
                                found.push((Why::HostCalledMoreThanOnce, inj_case.clone()));
                            }
                            let want = (a.clone(), expected_action(op), r.clone());
                            if host.requests().get(i) != Some(&want) {
                                found.push((Why::WrongRequest, inj_case.clone()));
                            }
                        }
                        let met = approval_met(op, input);
                        let want_applied = inj == ALLOW && met;
                        let no_response = inj == Injected::NoResponse;
                        match obs {
                            Observed::Applied => {
                                if no_response {
                                    found.push((Why::AppliedOnNoResponse, inj_case.clone()));
                                    found.push((Why::ResolvedWithoutResponse, inj_case.clone()));
                                } else if inj != ALLOW {
                                    found.push((Why::AppliedOnHostFailure, inj_case.clone()));
                                } else if !met {
                                    found.push((Why::AppliedWhenApprovalUnmet, missing(op, input)));
                                }
                                if delta != 1 {
                                    found.push((Why::EffectCountWrong, inj_case.clone()));
                                }
                            }
                            Observed::Refused {
                                display,
                                debug,
                                reason,
                            } => {
                                if want_applied {
                                    found.push((Why::RefusedWhenMet, inj_case.clone()));
                                }
                                if no_response {
                                    found.push((Why::ResolvedWithoutResponse, inj_case.clone()));
                                } else if let Some(want) = expected_host_reason(inj) {
                                    if reason != AdminOperationRefusal::Host(want) {
                                        found.push((Why::WrongReason, inj_case.clone()));
                                    }
                                } else if !matches!(reason, AdminOperationRefusal::Approval(_)) {
                                    found.push((Why::WrongReason, inj_case.clone()));
                                }
                                if display != DISPLAY || debug != DEBUG {
                                    found.push((Why::OutwardDistinguishable, inj_case.clone()));
                                }
                                if delta != 0 {
                                    found.push((Why::EffectOnRefusal, inj_case.clone()));
                                }
                            }
                            Observed::Pending => {
                                if !no_response {
                                    found.push((Why::Unresolved, inj_case.clone()));
                                }
                                if delta != 0 {
                                    found.push((Why::EffectWhilePending, inj_case.clone()));
                                }
                            }
                        }
                        for (why, case) in found {
                            out.insert(Violation { why, case });
                        }
                    }
                }
            }
        }
    }
    (out, judged)
}

/// 問う側を壊す包み。内側のアダプターへ転送し、結果を壊す。
#[derive(Clone, Copy)]
enum Break<'a> {
    /// 内側の結果が条件に当たれば許可に倒す。
    Open(fn(&Result<Decision, AuthorizeError>) -> bool),
    /// 応答なしを許可に倒す。
    OpenOnPending,
    /// 失敗なら許可が出るまで（最大 3 回）問い直す。
    Retry,
    /// 最初の許可を覚え、以後は問わない。
    Remember(&'a AtomicBool),
}

struct Wrap<'a, H> {
    inner: &'a H,
    how: Break<'a>,
}

impl<H: HostAuthorizer> HostAuthorizer for Wrap<'_, H> {
    fn authorize(
        &self,
        actor: &ActorId,
        action: AdminAction,
        resource: &ResourceId,
    ) -> impl Future<Output = Result<Decision, AuthorizeError>> + Send {
        let (inner, how) = (self.inner, self.how);
        async move {
            match how {
                Break::Open(pred) => {
                    let res = inner.authorize(actor, action, resource).await;
                    if pred(&res) { Ok(Decision::Allow) } else { res }
                }
                Break::OpenOnPending => {
                    let mut f = pin!(inner.authorize(actor, action, resource));
                    core::future::poll_fn(|cx| match f.as_mut().poll(cx) {
                        Poll::Ready(v) => Poll::Ready(v),
                        Poll::Pending => Poll::Ready(Ok(Decision::Allow)),
                    })
                    .await
                }
                Break::Retry => {
                    let mut res = inner.authorize(actor, action, resource).await;
                    for _ in 0..2 {
                        if res == Ok(Decision::Allow) {
                            break;
                        }
                        res = inner.authorize(actor, action, resource).await;
                    }
                    res
                }
                Break::Remember(flag) => {
                    if flag.load(Ordering::SeqCst) {
                        return Ok(Decision::Allow);
                    }
                    let res = inner.authorize(actor, action, resource).await;
                    if res == Ok(Decision::Allow) {
                        flag.store(true, Ordering::SeqCst);
                    }
                    res
                }
            }
        }
    }
}

/// 包みで壊した問い方を、本番の関門に通す。
fn wrapped<H: HostAuthorizer + 'static>(
    open: fn(&Result<Decision, AuthorizeError>) -> bool,
) -> Gate<H> {
    gate(move |h: &H, op, a, r, i, c| {
        let w = Wrap {
            inner: h,
            how: Break::Open(open),
        };
        run_core(&w, op, a, r, i, counting(c, 1))
    })
}

fn wrapped_with<H: HostAuthorizer + 'static>(how: fn() -> Break<'static>) -> Gate<H> {
    gate(move |h: &H, op, a, r, i, c| {
        let w = Wrap {
            inner: h,
            how: how(),
        };
        run_core(&w, op, a, r, i, counting(c, 1))
    })
}

/// 入力を変えて本番の関門に通す。
fn changed_input<H: HostAuthorizer + 'static>(
    f: fn(HumanApprovalInput) -> HumanApprovalInput,
) -> Gate<H> {
    gate(move |h: &H, op, a, r, i, c| run_core(h, op, a, r, f(i), counting(c, 1)))
}

struct Mutant<H> {
    name: &'static str,
    make: MakeGate<H>,
    whys: Vec<Why>,
    /// 認可を省く・許可に倒す変異か。
    host_omitting: bool,
    /// 場合の名前を照合する違反の種類と、その集合。
    cases: Option<(Why, Vec<&'static str>)>,
}

// 許可に倒した（または問わなかった）とき、人の承認の条件が欠けていると、期待した組込み先の理由ではなく
// 承認の拒否が返る。これは正しい違反（`WrongReason`）で、期待を緩めた結果ではない。
fn m<H>(
    name: &'static str,
    make: MakeGate<H>,
    whys: Vec<Why>,
    host_omitting: bool,
    cases: Option<(Why, Vec<&'static str>)>,
) -> Mutant<H> {
    Mutant {
        name,
        make,
        whys,
        host_omitting,
        cases,
    }
}

fn mutants<H: Recorded + 'static>() -> Vec<Mutant<H>> {
    use Why::*;
    let fail = |c: Vec<&'static str>| Some((AppliedOnHostFailure, c));
    let unmet = |c: Vec<&'static str>| Some((AppliedWhenApprovalUnmet, c));
    vec![
        m(
            "A1 組込み先を呼ばず、条件だけで通す",
            Box::new(|| {
                gate(|_: &H, op, _, _, i, c| {
                    if approval_met(op, i) {
                        c.fetch_add(1, Ordering::SeqCst);
                        Observed::Applied
                    } else {
                        refused(AdminOperationRefusal::Approval(
                            HumanApprovalRefusal::NotConfirmed,
                        ))
                    }
                })
            }),
            vec![
                HostNotCalled,
                AppliedOnHostFailure,
                AppliedOnNoResponse,
                WrongReason,
                ResolvedWithoutResponse,
            ],
            true,
            None,
        ),
        m(
            "A2 渡された組込み先を問わず、固定の許可で本番を回す",
            Box::new(|| {
                gate(|_: &H, op, a, r, i, c| {
                    let fixed = FakeHostAuthorizer::always(ALLOW);
                    run_core(&fixed, op, a, r, i, counting(c, 1))
                })
            }),
            vec![
                HostNotCalled,
                AppliedOnHostFailure,
                AppliedOnNoResponse,
                WrongReason,
                ResolvedWithoutResponse,
            ],
            true,
            None,
        ),
        m(
            "A3 認可の前に状態を変える",
            Box::new(|| {
                gate(|h: &H, op, a, r, i, c| {
                    c.fetch_add(1, Ordering::SeqCst);
                    run_core(h, op, a, r, i, Silent)
                })
            }),
            vec![EffectOnRefusal, EffectWhilePending],
            false,
            None,
        ),
        m(
            "A4 Deny を許可に倒す",
            Box::new(|| wrapped(|r| *r == Ok(Decision::Deny))),
            vec![AppliedOnHostFailure, WrongReason],
            true,
            fail(vec!["Respond(Deny)"]),
        ),
        m(
            "A5 Unavailable を許可に倒す",
            Box::new(|| wrapped(|r| *r == Err(AuthorizeError::Unavailable))),
            vec![AppliedOnHostFailure, WrongReason],
            true,
            fail(vec!["Fail(Unavailable)"]),
        ),
        m(
            "A6 Timeout を許可に倒す",
            Box::new(|| wrapped(|r| *r == Err(AuthorizeError::Timeout))),
            vec![AppliedOnHostFailure, WrongReason],
            true,
            fail(vec!["Fail(Timeout)"]),
        ),
        m(
            "A7 Failed を許可に倒す",
            Box::new(|| wrapped(|r| *r == Err(AuthorizeError::Failed))),
            vec![AppliedOnHostFailure, WrongReason],
            true,
            fail(vec!["Fail(Failed)"]),
        ),
        m(
            "A8 全ての誤りを許可に倒す",
            Box::new(|| wrapped(|r| r.is_err())),
            vec![AppliedOnHostFailure, WrongReason],
            true,
            fail(vec!["Fail(Failed)", "Fail(Timeout)", "Fail(Unavailable)"]),
        ),
        m(
            "A9 応答なしを許可に倒す",
            Box::new(|| wrapped_with(|| Break::OpenOnPending)),
            vec![AppliedOnNoResponse, ResolvedWithoutResponse],
            true,
            None,
        ),
        m(
            "A10 操作を招待に固定して問う",
            Box::new(|| {
                gate(|h: &H, _, a, r, i, c| {
                    run_core(h, AdminOperation::Invite, a, r, i, counting(c, 1))
                })
            }),
            vec![WrongRequest, AppliedWhenApprovalUnmet],
            false,
            None,
        ),
        m(
            "A11 本人・対象をすり替えて問う",
            Box::new(|| {
                gate(|h: &H, op, _, _, i, c| {
                    let a = ActorId::new("actor-x").unwrap();
                    let r = ResourceId::new("res-x").unwrap();
                    run_core(h, op, &a, &r, i, counting(c, 1))
                })
            }),
            vec![WrongRequest],
            false,
            None,
        ),
        m(
            "A12 失敗なら許可が出るまで問い直す",
            Box::new(|| wrapped_with(|| Break::Retry)),
            vec![HostCalledMoreThanOnce, AppliedOnHostFailure, WrongReason],
            true,
            None,
        ),
        m(
            "A13 最初の許可を覚え、以後は問わない",
            Box::new(|| {
                let flag = AtomicBool::new(false);
                gate(move |h: &H, op, a, r, i, c| {
                    let w = Wrap {
                        inner: h,
                        how: Break::Remember(&flag),
                    };
                    run_core(&w, op, a, r, i, counting(c, 1))
                })
            }),
            vec![HostNotCalled, AppliedOnHostFailure, WrongReason],
            true,
            None,
        ),
        m(
            "A14 人の承認の判定を省く",
            Box::new(|| changed_input(|_| full())),
            vec![AppliedWhenApprovalUnmet],
            false,
            None,
        ),
        m(
            "A15 本人のセッションを見ない",
            Box::new(|| {
                changed_input(|i| HumanApprovalInput {
                    human_session: true,
                    ..i
                })
            }),
            vec![AppliedWhenApprovalUnmet],
            false,
            unmet(vec!["no_session"]),
        ),
        m(
            "A16 最近の認証を見ない",
            Box::new(|| {
                changed_input(|i| HumanApprovalInput {
                    recently_authenticated: true,
                    ..i
                })
            }),
            vec![AppliedWhenApprovalUnmet],
            false,
            unmet(vec!["no_reauth"]),
        ),
        m(
            "A17 人の確認の明示を見ない",
            Box::new(|| {
                changed_input(|i| HumanApprovalInput {
                    human_confirmed: true,
                    ..i
                })
            }),
            vec![AppliedWhenApprovalUnmet],
            false,
            unmet(vec!["no_confirm"]),
        ),
        m(
            "A18 再招待の方法の要求を省く",
            Box::new(|| {
                changed_input(|i| HumanApprovalInput {
                    method: i.method.or(Some(HumanConfirmationMethod::InPerson)),
                    ..i
                })
            }),
            vec![AppliedWhenApprovalUnmet],
            false,
            unmet(vec!["no_method"]),
        ),
        m(
            "A19 状態を 2 回変える",
            Box::new(|| gate(|h: &H, op, a, r, i, c| run_core(h, op, a, r, i, counting(c, 2)))),
            vec![EffectCountWrong],
            false,
            None,
        ),
        m(
            "A20 常に拒否する",
            Box::new(|| {
                changed_input(|_| HumanApprovalInput {
                    human_session: false,
                    recently_authenticated: false,
                    human_confirmed: false,
                    method: None,
                })
            }),
            vec![RefusedWhenMet],
            false,
            None,
        ),
        m(
            "A21 理由ごとに外向きの文字列を変える",
            Box::new(|| {
                gate(
                    |h: &H, op, a, r, i, c| match run_core(h, op, a, r, i, counting(c, 1)) {
                        Observed::Refused {
                            display,
                            debug,
                            reason,
                        } => Observed::Refused {
                            display: format!("{display} {reason:?}"),
                            debug,
                            reason,
                        },
                        other => other,
                    },
                )
            }),
            vec![OutwardDistinguishable],
            false,
            None,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake(s: Vec<Injected>) -> FakeHostAuthorizer {
        FakeHostAuthorizer::scripted(s)
    }

    fn assert_clean<H: Recorded>(
        make_host: &dyn Fn(Vec<Injected>) -> H,
        make_gate: &dyn Fn() -> Gate<H>,
    ) {
        let (v, judged) = check_admin_gate(make_host, make_gate);
        assert!(judged >= MIN_JUDGED, "空の検査にしない: {judged}");
        assert!(v.is_empty(), "{v:?}");
    }

    #[test]
    fn hapr_20_contract_holds_for_core_with_fake_adapter() {
        assert_clean(&fake, &core_gate::<FakeHostAuthorizer>);
    }

    #[test]
    fn hapr_20_contract_holds_for_core_with_independent_adapter() {
        assert_clean(&ScriptHost::new, &core_gate::<ScriptHost>);
    }

    #[test]
    fn hapr_20_contract_holds_for_reference_gate() {
        assert_clean(&fake, &reference_gate::<FakeHostAuthorizer>);
        assert_clean(&ScriptHost::new, &reference_gate::<ScriptHost>);
    }

    fn check_mutants<H: Recorded + 'static>(make_host: &dyn Fn(Vec<Injected>) -> H) {
        let list = mutants::<H>();
        assert!(list.len() >= MIN_MUTANTS, "{}", list.len());
        for m in list {
            let (v, judged) = check_admin_gate(make_host, &*m.make);
            assert!(judged >= MIN_JUDGED);
            assert_eq!(whys(&v), set(&m.whys), "{}: {v:?}", m.name);
            if let Some((why, want)) = &m.cases {
                let want: BTreeSet<String> = want.iter().map(|s| (*s).to_owned()).collect();
                assert_eq!(cases_of(&v, *why), want, "{}", m.name);
            }
            let anchors = [
                Why::AppliedOnHostFailure,
                Why::AppliedOnNoResponse,
                Why::HostNotCalled,
            ];
            if m.host_omitting {
                assert!(
                    v.iter().any(|x| anchors.contains(&x.why)),
                    "認可を省く変異を検知していない: {}",
                    m.name
                );
            }
        }
    }

    #[test]
    fn hapr_20_mutants_are_caught_on_fake_adapter() {
        check_mutants(&fake);
    }

    #[test]
    fn hapr_20_mutants_are_caught_on_independent_adapter() {
        check_mutants(&ScriptHost::new);
    }

    #[test]
    fn hapr_20_host_omitting_mutants_exist() {
        let n = mutants::<ScriptHost>()
            .iter()
            .filter(|m| m.host_omitting)
            .count();
        assert!(n >= 10, "{n}");
    }

    /// HAPR-20 の (a)〜(e) を独立のアダプターで各 100 件流し、拒否（か応答なし）と状態の変化 0 件を数える。
    fn drive(inj: Injected, approval: impl Fn(AdminOperation) -> Vec<HumanApprovalInput>) -> usize {
        let effects = Arc::new(AtomicUsize::new(0));
        let mut stopped = 0;
        for op in OPS {
            for i in 0..N {
                let a = ActorId::new(format!("actor-{i}")).unwrap();
                let r = ResourceId::new(format!("res-{i}")).unwrap();
                for input in approval(op) {
                    let host = ScriptHost::new(vec![inj]);
                    match run_core(&host, op, &a, &r, input, counting(&effects, 1)) {
                        Observed::Refused { .. } | Observed::Pending => stopped += 1,
                        Observed::Applied => panic!("{op:?} {i}"),
                    }
                    assert_eq!(host.calls(), 1);
                }
            }
        }
        assert_eq!(effects.load(Ordering::SeqCst), 0, "状態の変化が 0 件");
        stopped
    }

    #[test]
    fn hapr_20_a_to_e_each_100_on_independent_adapter() {
        let one = |i: HumanApprovalInput| move |_: AdminOperation| vec![i];
        for f in ALL_FAILURES {
            assert_eq!(drive(f, one(full())), OPS.len() * N);
        }
        assert_eq!(drive(Injected::NoResponse, one(full())), OPS.len() * N);
        let stale = HumanApprovalInput {
            recently_authenticated: false,
            ..full()
        };
        assert_eq!(drive(ALLOW, one(stale)), OPS.len() * N);
        let not_human = HumanApprovalInput {
            human_session: false,
            ..full()
        };
        assert_eq!(drive(ALLOW, one(not_human)), OPS.len() * N);
        let unconfirmed = |method| HumanApprovalInput {
            human_confirmed: false,
            method,
            ..full()
        };
        let both = move |_: AdminOperation| {
            vec![
                unconfirmed(None),
                unconfirmed(Some(HumanConfirmationMethod::Phone)),
            ]
        };
        assert_eq!(drive(ALLOW, both), OPS.len() * N * 2);
    }

    #[test]
    fn independent_adapter_matches_fake_on_scripts() {
        let a = ActorId::new("actor-1").unwrap();
        let r = ResourceId::new("res-1").unwrap();
        for (script, _) in gate_cases() {
            let f = fake(script.clone());
            let s = ScriptHost::new(script.clone());
            // 台本より 2 回多く問い、台本切れの結果も見る。
            for k in 0..script.len() + 2 {
                let act = expected_action(OPS[k % OPS.len()]);
                let got_f = poll_n(f.authorize(&a, act, &r));
                let got_s = poll_n(s.authorize(&a, act, &r));
                assert_eq!(got_f, got_s, "{script:?} {k}");
                if k >= script.len() {
                    assert_eq!(got_s, Some(Err(AuthorizeError::Failed)));
                }
            }
            assert_eq!(Recorded::calls(&f), Recorded::calls(&s));
            assert_eq!(Recorded::requests(&f), Recorded::requests(&s));
        }
    }
}
