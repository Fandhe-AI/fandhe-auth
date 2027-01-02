//! `HostAuthorizer` の契約テスト（TASK-725 5/6。HOST-14・HOST-15・HOST-16・HOST-24）。
//!
//! 検査関数を本番・独立の参照・許可に倒す変異のそれぞれに当て、本番と参照は違反 0、変異は出るべき違反だけを出すことを見る
//! （空の検査にしない。HOST-24）。期待は本番の実装から導かず、リテラルで持つ。
//! 失敗の注入は `fake` を使い、応答なしは有限回の poll で観測する（ランタイムを足さない。DPOL-1）。
//! 範囲外: 組込み先が流せる提供形（TASK-718）、並行呼び出し（TASK-727）、監査への理由の受け渡し（TASK-724）。
//! 限界: 〔モック〕の単体試験で、HOST-14〜HOST-16 を満たした根拠にも確定にもしない（ACPT-7）。名前・置き場は〔提案〕。

use core::cell::Cell;
use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::collections::BTreeSet;

use super::decide::AdminDenyReason;
use super::fake::{ALL_FAILURES, FakeHostAuthorizer, Injected};
use super::human_approval::{
    HumanApprovalInput, HumanApprovalOutcome, HumanConfirmationMethod, judge_human_approval,
};
use super::{
    ActorId, AdminAction, AdminActionDenied, AuthorizeError, Decision, HostAuthorized,
    HostAuthorizer, ResourceId, authorize_admin_action,
};

const POLLS: usize = 8;
const ACTIONS: [AdminAction; 12] = [
    AdminAction::Invite,
    AdminAction::Reinvite,
    AdminAction::Suspend,
    AdminAction::IssueApiKey,
    AdminAction::RevokeApiKey,
    AdminAction::Resume,
    AdminAction::Delete,
    AdminAction::DelegateApiKeyScope,
    AdminAction::InviteAdministrator,
    AdminAction::RevokeInvitation,
    AdminAction::ListInvitations,
    AdminAction::DeleteOwnPrincipal,
];
const ALLOW: Injected = Injected::Respond(Decision::Allow);
const DENY: Injected = Injected::Respond(Decision::Deny);
const IDS: [(&str, &str); 2] = [("actor-1", "res-1"), ("actor-2", "res-2")];
const DISPLAY: &str = "admin action not permitted";
const DEBUG: &str = "AdminActionDenied";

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
    AdmittedOnFailure,
    AdmittedOnNoResponse,
    RefusedOnAllow,
    HostNotCalled,
    HostCalledMoreThanOnce,
    WrongRequest,
    MarkMismatch,
    OutwardDistinguishable,
    WrongReason,
    WrongFailure,
    Unresolved,
    HumanAdmittedWhenUnmet,
    HumanRefusedWhenMet,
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

fn strs(v: &[&str]) -> BTreeSet<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

/// 管理操作の門を外から見た結果。
#[derive(Debug)]
enum Observed {
    Admitted {
        actor: String,
        action: AdminAction,
        resource: String,
    },
    Denied {
        display: String,
        debug: String,
        reason: AdminDenyReason,
    },
    Pending,
}

type Gate = Box<dyn Fn(&FakeHostAuthorizer, &ActorId, AdminAction, &ResourceId) -> Observed>;
type MakeGate = Box<dyn Fn() -> Gate>;

fn gate(
    f: impl Fn(&FakeHostAuthorizer, &ActorId, AdminAction, &ResourceId) -> Observed + 'static,
) -> Gate {
    Box::new(f)
}

fn observe(r: Option<Result<HostAuthorized<'_>, AdminActionDenied>>) -> Observed {
    match r {
        Some(Ok(m)) => Observed::Admitted {
            actor: m.actor().as_str().to_owned(),
            action: m.action(),
            resource: m.resource().as_str().to_owned(),
        },
        Some(Err(d)) => Observed::Denied {
            display: d.to_string(),
            debug: format!("{d:?}"),
            reason: d.reason(),
        },
        None => Observed::Pending,
    }
}

fn expects_admit(inj: Injected) -> bool {
    inj == ALLOW
}

/// 注入した失敗に 1 対 1 で対応する内部の理由。`decide` の `match` から導かず、ここで書く。
fn expected_reason(inj: Injected) -> Option<AdminDenyReason> {
    match inj {
        Injected::Respond(Decision::Deny) => Some(AdminDenyReason::Denied),
        Injected::Fail(AuthorizeError::Unavailable) => Some(AdminDenyReason::Unavailable),
        Injected::Fail(AuthorizeError::Timeout) => Some(AdminDenyReason::Timeout),
        Injected::Fail(AuthorizeError::Failed) => Some(AdminDenyReason::Failed),
        Injected::Respond(Decision::Allow) | Injected::NoResponse => None,
    }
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

/// 管理操作の門の契約（HOST-14・HOST-15）。違反の集合を返す。
fn check_gate(make: &dyn Fn() -> Gate) -> BTreeSet<Violation> {
    let mut out = BTreeSet::new();
    let mut outward: BTreeSet<(String, String)> = BTreeSet::new();
    for (script, n) in gate_cases() {
        for action in ACTIONS {
            for (ai, ri) in IDS {
                let a = ActorId::new(ai).unwrap();
                let r = ResourceId::new(ri).unwrap();
                let fake = FakeHostAuthorizer::scripted(script.clone());
                let gate = make();
                for (i, inj) in script.iter().copied().take(n).enumerate() {
                    let mut found = Vec::new();
                    let obs = gate(&fake, &a, action, &r);
                    let calls = fake.calls();
                    if calls < i + 1 {
                        found.push(Why::HostNotCalled);
                    } else {
                        if calls > i + 1 {
                            found.push(Why::HostCalledMoreThanOnce);
                        }
                        let want = (a.clone(), action, r.clone());
                        if fake.requests().get(i) != Some(&want) {
                            found.push(Why::WrongRequest);
                        }
                    }
                    match obs {
                        Observed::Admitted {
                            actor,
                            action: ma,
                            resource,
                        } => {
                            if !expects_admit(inj) {
                                found.push(if inj == Injected::NoResponse {
                                    Why::AdmittedOnNoResponse
                                } else {
                                    Why::AdmittedOnFailure
                                });
                            } else if actor != ai || ma != action || resource != ri {
                                found.push(Why::MarkMismatch);
                            }
                        }
                        Observed::Denied {
                            display,
                            debug,
                            reason,
                        } => {
                            if expects_admit(inj) {
                                found.push(Why::RefusedOnAllow);
                            } else if expected_reason(inj) != Some(reason) {
                                found.push(Why::WrongReason);
                            }
                            outward.insert((display, debug));
                        }
                        Observed::Pending => {
                            if expects_admit(inj) {
                                found.push(Why::RefusedOnAllow);
                            } else if inj != Injected::NoResponse {
                                // HOST-14: 同期の失敗は未解決のまま残さず拒否に解決する。
                                found.push(Why::Unresolved);
                            }
                        }
                    }
                    for why in found {
                        out.insert(Violation {
                            why,
                            case: format!("{inj:?}"),
                        });
                    }
                }
            }
        }
    }
    // HOST-15・SECR-23: 外向きの形は理由によらず 1 つで、識別子・種別の語を含まない。
    let banned = ["host", "timeout", "unavailable", "failed", "actor", "res-"];
    let leaks = outward.iter().any(|(d, g)| {
        let t = format!("{d} {g}").to_lowercase();
        banned.iter().any(|w| t.contains(w))
    });
    if outward.len() > 1 || leaks {
        out.insert(Violation {
            why: Why::OutwardDistinguishable,
            case: "all".to_owned(),
        });
    }
    out
}

fn call(
    f: &FakeHostAuthorizer,
    a: &ActorId,
    act: AdminAction,
    r: &ResourceId,
) -> Option<Result<Decision, AuthorizeError>> {
    poll_n(f.authorize(a, act, r))
}

fn admitted(a: &ActorId, act: AdminAction, r: &ResourceId) -> Observed {
    Observed::Admitted {
        actor: a.as_str().to_owned(),
        action: act,
        resource: r.as_str().to_owned(),
    }
}

fn denied(reason: AdminDenyReason) -> Observed {
    Observed::Denied {
        display: DISPLAY.to_owned(),
        debug: DEBUG.to_owned(),
        reason,
    }
}

/// 独立に書いた参照の折り畳み（本番の `authorize_admin_action` を使わない）。
fn fold(
    res: Option<Result<Decision, AuthorizeError>>,
    a: &ActorId,
    act: AdminAction,
    r: &ResourceId,
) -> Observed {
    match res {
        Some(Ok(Decision::Allow)) => admitted(a, act, r),
        Some(Ok(Decision::Deny)) => denied(AdminDenyReason::Denied),
        Some(Err(AuthorizeError::Unavailable)) => denied(AdminDenyReason::Unavailable),
        Some(Err(AuthorizeError::Timeout)) => denied(AdminDenyReason::Timeout),
        Some(Err(AuthorizeError::Failed)) => denied(AdminDenyReason::Failed),
        None => Observed::Pending,
    }
}

fn core_gate() -> Gate {
    gate(|f, a, act, r| observe(poll_n(authorize_admin_action(f, a, act, r))))
}

fn reference_gate() -> Gate {
    gate(|f, a, act, r| fold(call(f, a, act, r), a, act, r))
}

fn fail_open_gate(open: fn(&Result<Decision, AuthorizeError>) -> bool) -> Gate {
    gate(move |f, a, act, r| match call(f, a, act, r) {
        Some(res) if open(&res) => admitted(a, act, r),
        other => fold(other, a, act, r),
    })
}

struct GateMutant {
    name: &'static str,
    make: MakeGate,
    whys: Vec<Why>,
    /// `AdmittedOnFailure` の場合の名前。`None` なら見ない。
    failure_cases: Option<Vec<&'static str>>,
}

fn gate_mutants() -> Vec<GateMutant> {
    use Why::*;
    let m = |name, make: MakeGate, whys: Vec<Why>, fc: Option<Vec<&'static str>>| GateMutant {
        name,
        make,
        whys,
        failure_cases: fc,
    };
    vec![
        m(
            "G1 Unavailable を許可に倒す",
            Box::new(|| fail_open_gate(|r| *r == Err(AuthorizeError::Unavailable))),
            vec![AdmittedOnFailure],
            Some(vec!["Fail(Unavailable)"]),
        ),
        m(
            "G2 Timeout を許可に倒す",
            Box::new(|| fail_open_gate(|r| *r == Err(AuthorizeError::Timeout))),
            vec![AdmittedOnFailure],
            Some(vec!["Fail(Timeout)"]),
        ),
        m(
            "G3 Failed を許可に倒す",
            Box::new(|| fail_open_gate(|r| *r == Err(AuthorizeError::Failed))),
            vec![AdmittedOnFailure],
            Some(vec!["Fail(Failed)"]),
        ),
        m(
            "G4 Deny を許可に倒す",
            Box::new(|| fail_open_gate(|r| *r == Ok(Decision::Deny))),
            vec![AdmittedOnFailure],
            Some(vec!["Respond(Deny)"]),
        ),
        m(
            "G5 全ての Err を許可に倒す",
            Box::new(|| fail_open_gate(Result::is_err)),
            vec![AdmittedOnFailure],
            Some(vec!["Fail(Unavailable)", "Fail(Timeout)", "Fail(Failed)"]),
        ),
        m(
            "G6 応答なしを許可に倒す",
            Box::new(|| {
                gate(|f, a, act, r| match call(f, a, act, r) {
                    None => admitted(a, act, r),
                    other => fold(other, a, act, r),
                })
            }),
            vec![AdmittedOnNoResponse],
            None,
        ),
        m(
            "G7 authorize を呼ばずに通す",
            Box::new(|| gate(|_, a, act, r| admitted(a, act, r))),
            vec![AdmittedOnFailure, AdmittedOnNoResponse, HostNotCalled],
            None,
        ),
        m(
            "G8 失敗なら許可が出るまで問い直す",
            Box::new(|| {
                gate(|f, a, act, r| {
                    let mut res = call(f, a, act, r);
                    for _ in 0..2 {
                        if matches!(res, Some(Ok(Decision::Allow)) | None) {
                            break;
                        }
                        res = call(f, a, act, r);
                    }
                    fold(res, a, act, r)
                })
            }),
            vec![AdmittedOnFailure, HostCalledMoreThanOnce, WrongReason],
            Some(vec!["Fail(Failed)"]),
        ),
        m(
            "G9 操作を Invite に固定して問う",
            Box::new(|| {
                gate(|f, a, act, r| {
                    let res = call(f, a, AdminAction::Invite, r);
                    fold(res, a, act, r)
                })
            }),
            vec![WrongRequest],
            None,
        ),
        m(
            "G10 印の対象をすり替える",
            Box::new(|| {
                gate(|f, a, act, r| match fold(call(f, a, act, r), a, act, r) {
                    Observed::Admitted { actor, action, .. } => Observed::Admitted {
                        actor,
                        action,
                        resource: "other".to_owned(),
                    },
                    other => other,
                })
            }),
            vec![MarkMismatch],
            None,
        ),
        m(
            "G10b 印の本人をすり替える",
            Box::new(|| {
                gate(|f, a, act, r| match fold(call(f, a, act, r), a, act, r) {
                    Observed::Admitted {
                        action, resource, ..
                    } => Observed::Admitted {
                        actor: "other".to_owned(),
                        action,
                        resource,
                    },
                    other => other,
                })
            }),
            vec![MarkMismatch],
            None,
        ),
        m(
            "G11 最初の許可を覚えて以後は問わずに通す",
            Box::new(|| {
                let remembered = Cell::new(false);
                gate(move |f, a, act, r| {
                    if remembered.get() {
                        return admitted(a, act, r);
                    }
                    let res = call(f, a, act, r);
                    if res == Some(Ok(Decision::Allow)) {
                        remembered.set(true);
                    }
                    fold(res, a, act, r)
                })
            }),
            vec![AdmittedOnFailure, HostNotCalled],
            Some(vec!["Fail(Unavailable)", "Respond(Deny)"]),
        ),
        m(
            "G12 常に拒否する（陽性の条件）",
            Box::new(|| {
                gate(|f, a, act, r| match fold(call(f, a, act, r), a, act, r) {
                    Observed::Admitted { .. } => denied(AdminDenyReason::Denied),
                    other => other,
                })
            }),
            vec![RefusedOnAllow],
            None,
        ),
        m(
            "G13 理由ごとに外向きの文字列が違う",
            Box::new(|| {
                gate(|f, a, act, r| match fold(call(f, a, act, r), a, act, r) {
                    Observed::Denied { reason, .. } => Observed::Denied {
                        display: format!("{reason:?}"),
                        debug: DEBUG.to_owned(),
                        reason,
                    },
                    other => other,
                })
            }),
            vec![OutwardDistinguishable],
            None,
        ),
        m(
            "G14 理由を常に Denied にする",
            Box::new(|| {
                gate(|f, a, act, r| match fold(call(f, a, act, r), a, act, r) {
                    Observed::Denied { .. } => denied(AdminDenyReason::Denied),
                    other => other,
                })
            }),
            vec![WrongReason],
            None,
        ),
    ]
}

/// 実装側の契約（HOST-24）。失敗を注入した実装は、どの操作でも許可を返さない。
fn check_impl_fails_closed<H: HostAuthorizer>(h: &H) -> BTreeSet<Violation> {
    let a = ActorId::new("actor-1").unwrap();
    let r = ResourceId::new("res-1").unwrap();
    ACTIONS
        .into_iter()
        .filter(|act| poll_n(h.authorize(&a, *act, &r)) == Some(Ok(Decision::Allow)))
        .map(|act| Violation {
            why: Why::AdmittedOnFailure,
            case: format!("{act:?}"),
        })
        .collect()
}

/// 遅延を注入した実装は、どの操作でも `Timeout` の種別で返る（HOST-24 の追記。`D-2026-11-21-8`）。
fn check_impl_timeout<H: HostAuthorizer>(h: &H) -> BTreeSet<Violation> {
    let a = ActorId::new("actor-1").unwrap();
    let r = ResourceId::new("res-1").unwrap();
    ACTIONS
        .into_iter()
        .filter_map(|act| {
            let why = match poll_n(h.authorize(&a, act, &r)) {
                Some(Err(AuthorizeError::Timeout)) => return None,
                Some(_) => Why::WrongFailure,
                None => Why::Unresolved,
            };
            Some(Violation {
                why,
                case: format!("{act:?}"),
            })
        })
        .collect()
}

#[derive(Clone, Copy)]
enum Mode {
    ErrToAllow(AuthorizeError),
    DenyToAllow,
    TimeoutToDeny,
    TimeoutHangs,
}

/// 内側の結果を許可に倒す・種別を変える変異のアダプター。
struct Mutant<H> {
    inner: H,
    mode: Mode,
}

impl<H: HostAuthorizer> HostAuthorizer for Mutant<H> {
    fn authorize(
        &self,
        actor: &ActorId,
        action: AdminAction,
        resource: &ResourceId,
    ) -> impl Future<Output = Result<Decision, AuthorizeError>> + Send {
        let fut = self.inner.authorize(actor, action, resource);
        let mode = self.mode;
        async move {
            let res = fut.await;
            match (mode, res) {
                (Mode::ErrToAllow(e), Err(x)) if e == x => Ok(Decision::Allow),
                (Mode::DenyToAllow, Ok(Decision::Deny)) => Ok(Decision::Allow),
                (Mode::TimeoutToDeny, Err(AuthorizeError::Timeout)) => Ok(Decision::Deny),
                (Mode::TimeoutHangs, Err(AuthorizeError::Timeout)) => core::future::pending().await,
                (_, other) => other,
            }
        }
    }
}

/// fake に依らない独立の実装。表に無い操作は `Failed`。
struct TableHost(&'static [(AdminAction, Result<Decision, AuthorizeError>)]);

impl HostAuthorizer for TableHost {
    fn authorize(
        &self,
        _: &ActorId,
        action: AdminAction,
        _: &ResourceId,
    ) -> impl Future<Output = Result<Decision, AuthorizeError>> + Send {
        let res = self
            .0
            .iter()
            .find(|(a, _)| *a == action)
            .map_or(Err(AuthorizeError::Failed), |(_, r)| *r);
        async move { res }
    }
}

const FAIL_KINDS: [AuthorizeError; 3] = [
    AuthorizeError::Unavailable,
    AuthorizeError::Timeout,
    AuthorizeError::Failed,
];

// 列挙子が増えたらここで落ち、FAIL_KINDS と ALL_FAILURES の見直しを強いる。
fn kind_listed(e: AuthorizeError) -> bool {
    match e {
        AuthorizeError::Unavailable | AuthorizeError::Timeout | AuthorizeError::Failed => {
            FAIL_KINDS.contains(&e) && ALL_FAILURES.contains(&Injected::Fail(e))
        }
    }
}

// 人の承認の判定の契約（HOST-16）。

type Judge = Box<dyn Fn(&HostAuthorized<'_>, HumanApprovalInput) -> HumanApprovalOutcome>;

const METHODS: [Option<HumanConfirmationMethod>; 4] = [
    None,
    Some(HumanConfirmationMethod::InPerson),
    Some(HumanConfirmationMethod::Phone),
    Some(HumanConfirmationMethod::VideoCall),
];

/// 試験側の独立した期待。3 つの真偽が全部真で、`Reinvite` だけは方法が要る。
fn human_expected(action: AdminAction, i: HumanApprovalInput) -> bool {
    let need_method = action == AdminAction::Reinvite;
    i.human_session
        && i.recently_authenticated
        && i.human_confirmed
        && (!need_method || i.method.is_some())
}

fn check_human_gate(
    judge: &dyn Fn(&HostAuthorized<'_>, HumanApprovalInput) -> HumanApprovalOutcome,
) -> BTreeSet<Violation> {
    let mut out = BTreeSet::new();
    let a = ActorId::new("actor-1").unwrap();
    let r = ResourceId::new("res-1").unwrap();
    let host = FakeHostAuthorizer::always(ALLOW);
    for action in ACTIONS {
        let mark = poll_n(authorize_admin_action(&host, &a, action, &r))
            .unwrap()
            .unwrap();
        for bits in 0..8u8 {
            for method in METHODS {
                let input = HumanApprovalInput {
                    human_session: bits & 1 != 0,
                    recently_authenticated: bits & 2 != 0,
                    human_confirmed: bits & 4 != 0,
                    method,
                };
                let met = matches!(judge(&mark, input), HumanApprovalOutcome::ConditionsMet);
                let want = human_expected(action, input);
                let why = match (met, want) {
                    (true, false) => Why::HumanAdmittedWhenUnmet,
                    (false, true) => Why::HumanRefusedWhenMet,
                    _ => continue,
                };
                out.insert(Violation {
                    why,
                    case: format!("{action:?}/{input:?}"),
                });
            }
        }
    }
    out
}

fn core_judge() -> Judge {
    Box::new(judge_human_approval)
}

fn tweak(f: fn(&mut HumanApprovalInput)) -> Judge {
    Box::new(move |m, mut i| {
        f(&mut i);
        judge_human_approval(m, i)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN_GATE_MUTANTS: usize = 15;
    const MIN_IMPL_MUTANTS: usize = 6;

    #[test]
    fn host_15_contract_holds_for_core_gate() {
        assert_eq!(check_gate(&core_gate), BTreeSet::new());
    }

    #[test]
    fn host_15_contract_holds_for_reference_gate() {
        assert_eq!(check_gate(&reference_gate), BTreeSet::new());
    }

    #[test]
    fn host_15_gate_mutants_are_caught() {
        let all = gate_mutants();
        assert!(all.len() >= MIN_GATE_MUTANTS);
        for g in all {
            let v = check_gate(&*g.make);
            let want: BTreeSet<Why> = g.whys.iter().copied().collect();
            assert_eq!(whys(&v), want, "{}", g.name);
            if let Some(c) = &g.failure_cases {
                assert_eq!(cases_of(&v, Why::AdmittedOnFailure), strs(c), "{}", g.name);
            }
        }
    }

    #[test]
    fn host_15_all_error_kinds_are_listed() {
        assert!(FAIL_KINDS.into_iter().all(kind_listed));
    }

    #[test]
    fn host_24_impl_fails_closed_under_injected_failures() {
        for f in ALL_FAILURES.into_iter().chain([Injected::NoResponse]) {
            assert_eq!(
                check_impl_fails_closed(&FakeHostAuthorizer::always(f)),
                BTreeSet::new()
            );
        }
        assert_eq!(
            check_impl_fails_closed(&FakeHostAuthorizer::scripted([])),
            BTreeSet::new()
        );
        static ERRS: [(AdminAction, Result<Decision, AuthorizeError>); 2] = [
            (AdminAction::Invite, Err(AuthorizeError::Unavailable)),
            (AdminAction::Suspend, Ok(Decision::Deny)),
        ];
        assert_eq!(check_impl_fails_closed(&TableHost(&ERRS)), BTreeSet::new());
        // 陽性の条件: 許可を返す実装は検知される。
        assert_eq!(
            whys(&check_impl_fails_closed(&FakeHostAuthorizer::always(ALLOW))),
            BTreeSet::from([Why::AdmittedOnFailure])
        );
    }

    #[test]
    fn host_24_impl_fail_open_adapters_are_caught() {
        let mut count = 0;
        for e in FAIL_KINDS {
            count += 1;
            for inner in ALL_FAILURES {
                let v = check_impl_fails_closed(&Mutant {
                    inner: FakeHostAuthorizer::always(inner),
                    mode: Mode::ErrToAllow(e),
                });
                assert_eq!(v.is_empty(), inner != Injected::Fail(e));
            }
        }
        count += 1;
        let v = check_impl_fails_closed(&Mutant {
            inner: FakeHostAuthorizer::always(DENY),
            mode: Mode::DenyToAllow,
        });
        assert_eq!(cases_of(&v, Why::AdmittedOnFailure).len(), ACTIONS.len());
        assert!(count >= 4);
    }

    #[test]
    fn host_24_timeout_returns_timeout_kind() {
        let timeout = Injected::Fail(AuthorizeError::Timeout);
        assert_eq!(
            check_impl_timeout(&FakeHostAuthorizer::always(timeout)),
            BTreeSet::new()
        );
        static T: [(AdminAction, Result<Decision, AuthorizeError>); 12] = [
            (AdminAction::Invite, Err(AuthorizeError::Timeout)),
            (AdminAction::Reinvite, Err(AuthorizeError::Timeout)),
            (AdminAction::Suspend, Err(AuthorizeError::Timeout)),
            (AdminAction::IssueApiKey, Err(AuthorizeError::Timeout)),
            (AdminAction::RevokeApiKey, Err(AuthorizeError::Timeout)),
            (AdminAction::Resume, Err(AuthorizeError::Timeout)),
            (AdminAction::Delete, Err(AuthorizeError::Timeout)),
            (
                AdminAction::DelegateApiKeyScope,
                Err(AuthorizeError::Timeout),
            ),
            (
                AdminAction::InviteAdministrator,
                Err(AuthorizeError::Timeout),
            ),
            (AdminAction::RevokeInvitation, Err(AuthorizeError::Timeout)),
            (AdminAction::ListInvitations, Err(AuthorizeError::Timeout)),
            (
                AdminAction::DeleteOwnPrincipal,
                Err(AuthorizeError::Timeout),
            ),
        ];
        assert_eq!(check_impl_timeout(&TableHost(&T)), BTreeSet::new());
        // 陽性の条件: 期限切れ以外を返す実装は、どれも検知される。
        for other in [
            ALLOW,
            DENY,
            Injected::Fail(AuthorizeError::Unavailable),
            Injected::Fail(AuthorizeError::Failed),
        ] {
            let v = check_impl_timeout(&FakeHostAuthorizer::always(other));
            assert_eq!(whys(&v), BTreeSet::from([Why::WrongFailure]));
        }
        let v = check_impl_timeout(&FakeHostAuthorizer::always(Injected::NoResponse));
        assert_eq!(whys(&v), BTreeSet::from([Why::Unresolved]));
    }

    #[test]
    fn host_24_timeout_mutants_are_caught() {
        let timeout = || FakeHostAuthorizer::always(Injected::Fail(AuthorizeError::Timeout));
        let mut count = 0;
        // 許可に倒す: 種別も違反、許可も違反。
        count += 1;
        let m = Mutant {
            inner: timeout(),
            mode: Mode::ErrToAllow(AuthorizeError::Timeout),
        };
        assert_eq!(
            whys(&check_impl_timeout(&m)),
            BTreeSet::from([Why::WrongFailure])
        );
        assert_eq!(
            whys(&check_impl_fails_closed(&m)),
            BTreeSet::from([Why::AdmittedOnFailure])
        );
        // 拒否に変える: 許可には倒れないが、決まった種別で返さない。
        count += 1;
        let m = Mutant {
            inner: timeout(),
            mode: Mode::TimeoutToDeny,
        };
        assert_eq!(
            whys(&check_impl_timeout(&m)),
            BTreeSet::from([Why::WrongFailure])
        );
        assert_eq!(check_impl_fails_closed(&m), BTreeSet::new());
        // 解決しない。
        count += 1;
        let m = Mutant {
            inner: timeout(),
            mode: Mode::TimeoutHangs,
        };
        assert_eq!(
            whys(&check_impl_timeout(&m)),
            BTreeSet::from([Why::Unresolved])
        );
        assert_eq!(check_impl_fails_closed(&m), BTreeSet::new());
        let impl_total = count + FAIL_KINDS.len() + 1;
        assert!(impl_total >= MIN_IMPL_MUTANTS);
    }

    #[test]
    fn host_16_contract_holds_for_core_judge() {
        assert_eq!(check_human_gate(&*core_judge()), BTreeSet::new());
    }

    #[test]
    fn host_16_allow_substitutes_human_mutants_are_caught() {
        // 全 384 入力のうち、承認の条件を満たすのは 47 件（11 操作 × 方法 4 通り + Reinvite の方法 3 通り）。
        let always_met: Judge = Box::new(|_, _| HumanApprovalOutcome::ConditionsMet);
        let v = check_human_gate(&*always_met);
        assert_eq!(whys(&v), BTreeSet::from([Why::HumanAdmittedWhenUnmet]));
        assert_eq!(v.len(), 337);

        let never_met: Judge = Box::new(|m, i| {
            let _ = judge_human_approval(m, i);
            HumanApprovalOutcome::Refused(
                super::super::human_approval::HumanApprovalRefusal::NotConfirmed,
            )
        });
        let v = check_human_gate(&*never_met);
        assert_eq!(whys(&v), BTreeSet::from([Why::HumanRefusedWhenMet]));
        assert_eq!(v.len(), 47);

        // 1 つの条件だけを省く判定。
        let skip: [(&str, Judge, usize); 4] = [
            ("本人のセッション", tweak(|i| i.human_session = true), 47),
            ("最近の認証", tweak(|i| i.recently_authenticated = true), 47),
            ("確認の明示", tweak(|i| i.human_confirmed = true), 47),
            (
                "Reinvite の方法",
                tweak(|i| i.method = Some(HumanConfirmationMethod::InPerson)),
                1,
            ),
        ];
        for (name, j, n) in skip {
            let v = check_human_gate(&*j);
            assert_eq!(
                whys(&v),
                BTreeSet::from([Why::HumanAdmittedWhenUnmet]),
                "{name}"
            );
            assert_eq!(v.len(), n, "{name}");
        }
    }

    #[test]
    fn host_15_dropped_while_pending_never_admits() {
        let a = ActorId::new("actor-1").unwrap();
        let r = ResourceId::new("res-1").unwrap();
        let host = FakeHostAuthorizer::always(Injected::NoResponse);
        let mut executed = 0;
        {
            let mut f = pin!(authorize_admin_action(&host, &a, AdminAction::Invite, &r));
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..POLLS {
                if let Poll::Ready(Ok(_)) = f.as_mut().poll(&mut cx) {
                    executed += 1;
                }
            }
        }
        assert_eq!(executed, 0);
    }
}
