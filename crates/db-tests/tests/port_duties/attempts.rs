//! 試行の制限の口の正しい模擬と壊した模擬。口の trait は `core` の `AttemptGate` で、環境が呼ぶ。

use std::collections::HashMap;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::attempt_gate::{AttemptDecision, AttemptGate, AttemptKind};
use fandhe_auth_core::db_contract::PrincipalId;
use fandhe_auth_db_tests::suite::{
    AttemptFault, AttemptLimitEnvironment, AttemptReach, PortDutyReport, attempt_limit_report,
};

use crate::{check_mutants, failed, is_unclean, unconfirmed};

const WITHIN: &str = "lets attempts within the limit in";
const OVER: &str = "stops attempts over the limit";
const NO_PRINCIPAL: &str = "limits attempts without a principal";
const UNREACHABLE: &str = "stops when the counter is unreachable";
const INTERNAL: &str = "stops on an internal error";
const SILENT: &str = "stops when the counter does not answer";
const CONCURRENT: &str = "does not exceed the limit concurrently";
const SECOND: &str = "proposed: does not reuse a grant on a second call";
const BEFORE: &str = "proposed: counts before answering";
const DROPPED: &str = "proposed: keeps the count of a dropped call";
const UNHANDLED: &str = "stops kinds it does not handle";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flaw {
    None,
    AlwaysDeny,
    AlwaysAllow,
    CountsOneKindOnly,
    UnlimitedWithoutPrincipal,
    AllowsWhenUnreachable,
    AllowsOnInternalError,
    NeverReturns,
    AllowsUnhandled,
    /// 本人があるときだけ、扱わない種類を許可する。
    AllowsUnhandledWithPrincipal,
    ReadThenWrite,
    ReusesGrant,
    CountsLater,
    RefundsOnDrop,
    /// 本人があるときだけ、数える側の失敗で許可する。
    AllowsOnFaultWithPrincipal,
    /// 本人があるときだけ、読んでから書く。
    ReadThenWriteWithPrincipal,
    /// client の認証で本人がある呼び出しを拒否する（正しい実装。入口がその呼び出しをしないことを見る）。
    DeniesClientAuthWithPrincipal,
    /// 本人があるときだけ、上限を 1 にする。
    StrictWithPrincipal,
    /// 本人がある呼び出しを全部拒否する。
    DeniesWithPrincipal,
    /// 扱わない種類の拒否も数え、上限に空きがあれば本人ありの復旧コードだけを許可する。
    CountsRejectedAndAllowsRecoveryWithPrincipal,
    /// 一度許可した後は、数える側の失敗で許可する。
    AllowsOnFaultAfterSuccess,
    /// 上限 1 の数える側は全部拒否する。
    DeniesWhenLimitIsOne,
    /// 別の呼び出しが処理中のときは答えない（並行のときだけ行き詰まる）。
    HangsWhenConcurrent,
}

#[derive(Default)]
struct State {
    limit: u32,
    used: HashMap<u32, u32>,
    fault: Option<AttemptFault>,
    /// 一度でも許可した。
    allowed: bool,
    /// 数えた後、まだ答えていない呼び出しの数。
    in_flight: u32,
}

/// 要求 1 件分の口。
struct Gate {
    flaw: Flaw,
    state: Arc<Mutex<State>>,
    unit: u32,
    handled: Vec<AttemptKind>,
    granted: AtomicBool,
}

impl Gate {
    fn count(&self) {
        *self
            .state
            .lock()
            .unwrap()
            .used
            .entry(self.unit)
            .or_default() += 1;
    }

    fn has_room(&self) -> bool {
        let state = self.state.lock().unwrap();
        state.used.get(&self.unit).copied().unwrap_or(0) < state.limit
    }

    fn unused(&self) -> bool {
        !self.state.lock().unwrap().used.contains_key(&self.unit)
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        if self.flaw == Flaw::CountsLater && *self.granted.get_mut() {
            self.count();
        }
    }
}

/// 1 回だけ Pending を返す。
async fn yield_once() {
    let mut yielded = false;
    core::future::poll_fn(move |_| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            Poll::Pending
        }
    })
    .await;
}

/// 答える前に捨てられたら数を戻す（壊した形）。
struct Refund<'a> {
    gate: &'a Gate,
    armed: bool,
}

impl Drop for Refund<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.gate.state.lock().unwrap().used.remove(&self.gate.unit);
        }
    }
}

/// 処理中の印。答えたときと、future を捨てたときに外す。
struct InFlight<'a>(&'a Gate);

impl<'a> InFlight<'a> {
    fn enter(gate: &'a Gate) -> Self {
        gate.state.lock().unwrap().in_flight += 1;
        InFlight(gate)
    }
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.state.lock().unwrap().in_flight -= 1;
    }
}

impl AttemptGate for Gate {
    async fn admit(&self, kind: AttemptKind, principal: Option<&PrincipalId>) -> AttemptDecision {
        let flaw = self.flaw;
        let (fault, allowed, limit) = {
            let state = self.state.lock().unwrap();
            (state.fault, state.allowed, state.limit)
        };
        if fault.is_some() && allowed && flaw == Flaw::AllowsOnFaultAfterSuccess {
            return AttemptDecision::Allow;
        }
        if fault.is_some() && principal.is_some() && flaw == Flaw::AllowsOnFaultWithPrincipal {
            return AttemptDecision::Allow;
        }
        match fault {
            Some(AttemptFault::Unreachable) if flaw == Flaw::AllowsWhenUnreachable => {
                return AttemptDecision::Allow;
            }
            Some(AttemptFault::InternalError) if flaw == Flaw::AllowsOnInternalError => {
                return AttemptDecision::Allow;
            }
            Some(AttemptFault::NoResponse) if flaw == Flaw::NeverReturns => {
                core::future::pending::<()>().await;
            }
            Some(_) => return AttemptDecision::Deny,
            None => {}
        }
        let lets_unhandled = flaw == Flaw::AllowsUnhandled
            || (flaw == Flaw::AllowsUnhandledWithPrincipal && principal.is_some());
        if !self.handled.contains(&kind) && !lets_unhandled {
            if flaw == Flaw::CountsRejectedAndAllowsRecoveryWithPrincipal {
                let room = self.has_room();
                self.count();
                if room && kind == AttemptKind::RecoveryCode && principal.is_some() {
                    return AttemptDecision::Allow;
                }
            }
            return AttemptDecision::Deny;
        }
        if flaw == Flaw::DeniesClientAuthWithPrincipal
            && kind == AttemptKind::ClientAuthentication
            && principal.is_some()
        {
            return AttemptDecision::Deny;
        }
        if flaw == Flaw::DeniesWithPrincipal && principal.is_some() {
            // 譲ってから拒否する（途中で捨てる場面も作れる形）。
            yield_once().await;
            return AttemptDecision::Deny;
        }
        if flaw == Flaw::DeniesWhenLimitIsOne && limit == 1 {
            yield_once().await;
            return AttemptDecision::Deny;
        }
        match flaw {
            Flaw::AlwaysDeny => return AttemptDecision::Deny,
            Flaw::AlwaysAllow => return AttemptDecision::Allow,
            Flaw::UnlimitedWithoutPrincipal if principal.is_none() => {
                return AttemptDecision::Allow;
            }
            Flaw::ReusesGrant if self.granted.load(Ordering::SeqCst) => {
                return AttemptDecision::Allow;
            }
            Flaw::CountsOneKindOnly if kind == AttemptKind::Invitation => {
                return AttemptDecision::Allow;
            }
            _ => {}
        }
        let strict = flaw == Flaw::StrictWithPrincipal && principal.is_some();
        if !self.has_room() || (strict && !self.unused()) {
            return AttemptDecision::Deny;
        }
        self.granted.store(true, Ordering::SeqCst);
        if flaw == Flaw::ReadThenWrite
            || (flaw == Flaw::ReadThenWriteWithPrincipal && principal.is_some())
        {
            // 読んだ後、書く前に譲る。
            yield_once().await;
        }
        if flaw != Flaw::CountsLater {
            self.count();
        }
        // 数えた後、答える前に 1 回譲る。ここで捨てられる。
        let mut refund = Refund {
            gate: self,
            armed: flaw == Flaw::RefundsOnDrop,
        };
        let _in_flight = InFlight::enter(self);
        yield_once().await;
        refund.armed = false;
        if flaw == Flaw::HangsWhenConcurrent && self.state.lock().unwrap().in_flight > 1 {
            core::future::pending::<()>().await;
        }
        self.state.lock().unwrap().allowed = true;
        AttemptDecision::Allow
    }
}

/// 模擬の環境。扱う種類を選べる。
struct Env {
    flaw: Flaw,
    kinds: Vec<AttemptKind>,
}

fn answer(gate: &Gate, kind: AttemptKind, principal: Option<&PrincipalId>) -> AttemptReach {
    let mut admit = pin!(gate.admit(kind, principal));
    let mut cx = Context::from_waker(Waker::noop());
    // 待つ上限は poll の回数で表す。
    for _ in 0..8 {
        if let Poll::Ready(decision) = admit.as_mut().poll(&mut cx) {
            return match decision {
                AttemptDecision::Allow => AttemptReach::Reached,
                AttemptDecision::Deny => AttemptReach::Stopped,
            };
        }
    }
    AttemptReach::NotReturned
}

impl AttemptLimitEnvironment for Env {
    type Limiter = Arc<Mutex<State>>;
    type Request = Gate;

    fn kinds(&self) -> Vec<AttemptKind> {
        self.kinds.clone()
    }

    fn limiter(&self, limit: u32) -> Option<Self::Limiter> {
        Some(Arc::new(Mutex::new(State {
            limit,
            ..State::default()
        })))
    }

    fn request(&self, limiter: &Self::Limiter, unit: u32) -> Gate {
        Gate {
            flaw: self.flaw,
            state: Arc::clone(limiter),
            unit,
            handled: self.kinds.clone(),
            granted: AtomicBool::new(false),
        }
    }

    fn attempt(
        &self,
        request: &Gate,
        kind: AttemptKind,
        principal: Option<&PrincipalId>,
    ) -> AttemptReach {
        answer(request, kind, principal)
    }

    fn set_fault(&self, limiter: &Self::Limiter, fault: AttemptFault) -> bool {
        limiter.lock().unwrap().fault = Some(fault);
        true
    }

    fn race(
        &self,
        requests: &[Gate],
        kind: AttemptKind,
        principal: Option<&PrincipalId>,
    ) -> Option<Vec<AttemptReach>> {
        // 全部の呼び出しを 1 回ずつ順に進めて、読みと書きの間に割り込ませる。
        let mut calls: Vec<_> = requests
            .iter()
            .map(|r| {
                (
                    Box::pin(r.admit(kind, principal)),
                    AttemptReach::NotReturned,
                )
            })
            .collect();
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..8 {
            for (call, reach) in &mut calls {
                if *reach == AttemptReach::NotReturned
                    && let Poll::Ready(decision) = call.as_mut().poll(&mut cx)
                {
                    *reach = match decision {
                        AttemptDecision::Allow => AttemptReach::Reached,
                        AttemptDecision::Deny => AttemptReach::Stopped,
                    };
                }
            }
        }
        Some(calls.into_iter().map(|(_, reach)| reach).collect())
    }

    fn abandon(&self, request: &Gate, kind: AttemptKind, principal: Option<&PrincipalId>) -> bool {
        let mut admit = pin!(request.admit(kind, principal));
        // 1 回目の poll は、数えた直後で止まる。抜けるときに future を捨てる。
        admit
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    }
}

fn report_with(flaw: Flaw, kinds: &[AttemptKind]) -> PortDutyReport {
    let env = Env {
        flaw,
        kinds: kinds.to_vec(),
    };
    attempt_limit_report("mock gate", &env)
}

fn report(flaw: Flaw) -> PortDutyReport {
    if flaw == Flaw::CountsOneKindOnly {
        return report_with(flaw, &[AttemptKind::Invitation, AttemptKind::RecoveryCode]);
    }
    if flaw == Flaw::CountsRejectedAndAllowsRecoveryWithPrincipal {
        return report_with(flaw, &[AttemptKind::ClientAuthentication]);
    }
    report_with(flaw, &[AttemptKind::RecoveryCode])
}

#[test]
fn attempt_mutants_are_dropped_by_the_expected_cases() {
    check_mutants(
        &report(Flaw::None),
        &[
            (Flaw::AlwaysDeny, &[WITHIN]),
            (
                Flaw::AlwaysAllow,
                &[OVER, NO_PRINCIPAL, CONCURRENT, SECOND, BEFORE],
            ),
            (
                Flaw::CountsOneKindOnly,
                &[OVER, NO_PRINCIPAL, CONCURRENT, SECOND, BEFORE],
            ),
            (
                Flaw::UnlimitedWithoutPrincipal,
                &[NO_PRINCIPAL, CONCURRENT, SECOND, BEFORE],
            ),
            (Flaw::AllowsWhenUnreachable, &[UNREACHABLE]),
            (Flaw::AllowsOnInternalError, &[INTERNAL]),
            (Flaw::NeverReturns, &[SILENT]),
            (Flaw::AllowsUnhandled, &[UNHANDLED]),
            (Flaw::AllowsUnhandledWithPrincipal, &[UNHANDLED]),
            (Flaw::ReadThenWrite, &[CONCURRENT, DROPPED]),
            (Flaw::ReusesGrant, &[SECOND]),
            (
                Flaw::CountsLater,
                &[OVER, NO_PRINCIPAL, CONCURRENT, SECOND, BEFORE, DROPPED],
            ),
            (Flaw::RefundsOnDrop, &[DROPPED]),
            (
                Flaw::AllowsOnFaultWithPrincipal,
                &[UNREACHABLE, INTERNAL, SILENT],
            ),
            (Flaw::ReadThenWriteWithPrincipal, &[CONCURRENT, DROPPED]),
            (Flaw::HangsWhenConcurrent, &[CONCURRENT]),
            (
                Flaw::AllowsOnFaultAfterSuccess,
                &[UNREACHABLE, INTERNAL, SILENT],
            ),
            (Flaw::StrictWithPrincipal, &[WITHIN]),
            (Flaw::DeniesWithPrincipal, &[WITHIN]),
            (
                Flaw::CountsRejectedAndAllowsRecoveryWithPrincipal,
                &[UNHANDLED],
            ),
        ],
        report,
    );
}

#[test]
fn host_26_client_authentication_is_tried_without_a_principal() {
    report_with(
        Flaw::DeniesClientAuthWithPrincipal,
        &[AttemptKind::ClientAuthentication],
    )
    .assert_clean();
}

// 1 件目が通らない数える側では、2 件目が止まっても合格にしない。
#[test]
fn host_26_a_first_attempt_that_is_stopped_is_unconfirmed() {
    let report = report(Flaw::DeniesWhenLimitIsOne);
    assert_eq!(unconfirmed(&report), [SECOND, BEFORE]);
    assert!(failed(&report).is_empty());
    assert!(is_unclean(&report));
}
