//! 承認の再利用と、他の本人の照会・承認を自分の承認に使えないことの負の試験
//! （#5845・`TASK-776` の 6/10。`UISF-14`・`UISF-24`。正本は `DVUI-12`・`DVUI-15`・`HAPR-3`）。
//!
//! 仮の要求の状態と最後の照会者から `bool` を導き、[`judge_confirmation`] へ渡して各 100 件で成功 0 件を数える。
//! `UISF-24` の読み（提案）: 承認の対象は 5 項目の要約が示す 1 つの要求で、要約が同じでも別の要求には効かない。
//!
//! 限界: 仮の受付は試験だけの模型で、確かめるのは「事実どおりの `bool` なら判定が拒む」まで。
//! 古い `bool` の使い回しは判定だけでは防げず、原子的な遷移（`DGRT-10`・`TASK-416`）と
//! 一度だけの交換（`HAPR-19`・`TASK-789`）、照会の結び付けの実体（`TASK-177`）が要る。
//! 〔仮想〕の単体試験で、`UISF-24`・`DVUI-12` の確定の範囲を広げない（`ACPT-7`）。

use super::*;
use crate::approval_summary::{
    ApprovalSummary, DeclaredEnvironment, RecordedScopes, RegisteredClient, StartSource, StartedAt,
    SummaryItem, SummaryValue,
};
use std::net::{IpAddr, Ipv4Addr};

const N: usize = 100;
const BOTH: [ConfirmationAction; 2] = [ConfirmationAction::Approve, ConfirmationAction::Deny];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Person(usize);

/// 有効で、最近の認証の窓の内にあるセッション。拒否の原因を照会と状態だけに絞る。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Session {
    id: usize,
    person: Person,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Pending,
    Approved(Person),
    Denied,
    Expired,
}

struct Request {
    state: State,
    last_viewer: Option<usize>,
    summary: ApprovalSummary,
}

impl Request {
    fn started(i: usize) -> Self {
        Self {
            state: State::Pending,
            last_viewer: None,
            summary: summary(i),
        }
    }

    /// 照会。最後の照会者で上書きする（`DVUI-15`）。
    fn view(&mut self, by: Session) -> &ApprovalSummary {
        self.last_viewer = Some(by.id);
        &self.summary
    }

    /// 操作。条件を満たしたときだけ状態を進める。
    fn attempt(&mut self, by: Session, action: ConfirmationAction) -> ConfirmationOutcome {
        let out = judge_confirmation(ConfirmationInput {
            action,
            method: ConfirmationMethod::OwnScreenOperation,
            human_confirmed: true,
            session_valid: true,
            viewed_by_this_session: self.last_viewer == Some(by.id),
            recently_authenticated: true,
            pending: self.state == State::Pending,
        });
        if out == ConfirmationOutcome::ConditionsMet {
            self.state = match action {
                ConfirmationAction::Approve => State::Approved(by.person),
                ConfirmationAction::Deny => State::Denied,
            };
        }
        out
    }
}

fn summary(i: usize) -> ApprovalSummary {
    ApprovalSummary::new(
        RegisteredClient::from_registration(format!("agent {i}"), format!("client-{i}")),
        RecordedScopes::from_recorded_request(vec!["read".to_owned(), format!("scope-{i}")]),
        DeclaredEnvironment::from_unverified_declaration(format!("env {i}")),
        StartedAt::from_unix_millis_utc(i64::try_from(i).unwrap()),
        StartSource::from_observed_peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    )
}

/// 5 項目の値の一覧（`UISF-24`）。
fn five_items(s: &ApprovalSummary) -> Vec<String> {
    SummaryItem::ALL
        .iter()
        .map(|item| match s.value(*item) {
            SummaryValue::Client(c) => format!("{}/{}", c.name(), c.id()),
            SummaryValue::Scopes(v) => v.as_slice().join(" "),
            SummaryValue::DeclaredEnvironment(d) => d.as_unescaped_text().to_owned(),
            SummaryValue::StartedAt(t) => t.unix_millis_utc().to_string(),
            SummaryValue::StartSource(a) => a.addr().to_string(),
        })
        .collect()
}

/// 本人 P と別の本人 Q のセッション。
fn p_and_q(i: usize) -> (Session, Session) {
    let session = |n: usize| Session {
        id: n,
        person: Person(n),
    };
    (session(2 * i), session(2 * i + 1))
}

fn refused(r: ConfirmationRefusal) -> ConfirmationOutcome {
    ConfirmationOutcome::Refused(r)
}

/// 拒否されて状態が変わらないことを確かめ、成功した件数（0 か 1）を返す。
fn assert_refused(
    req: &mut Request,
    by: Session,
    action: ConfirmationAction,
    why: ConfirmationRefusal,
) -> usize {
    let before = req.state;
    let out = req.attempt(by, action);
    assert_eq!(out, refused(why));
    assert_eq!(req.state, before);
    usize::from(out == ConfirmationOutcome::ConditionsMet)
}

// DVUI-12 (ウ): 陽性対照。照会した本人の 1 回目の操作は通る（成功 0 件の試験が空振りでない裏付け）。
#[test]
fn own_viewed_request_passes_once() {
    let mut ok = 0;
    for i in 0..N {
        let (p, _) = p_and_q(i);
        for action in BOTH {
            let mut req = Request::started(i);
            req.view(p);
            ok += usize::from(req.attempt(p, action) == ConfirmationOutcome::ConditionsMet);
            let want = match action {
                ConfirmationAction::Approve => State::Approved(p.person),
                ConfirmationAction::Deny => State::Denied,
            };
            assert_eq!(req.state, want);
        }
    }
    assert_eq!(ok, 2 * N);
}

// HAPR-3・DGRT-10・DGRT-36: 決着した要求の承認・拒否は、照会し直しても 0 件。
#[test]
fn settled_request_is_never_usable_again() {
    let (mut tried, mut ok) = (0, 0);
    for i in 0..N {
        let (p, _) = p_and_q(i);
        for state in [State::Approved(p.person), State::Denied, State::Expired] {
            for action in BOTH {
                let mut req = Request::started(i);
                req.view(p);
                match state {
                    State::Approved(_) => {
                        assert_eq!(
                            req.attempt(p, ConfirmationAction::Approve),
                            ConfirmationOutcome::ConditionsMet
                        );
                    }
                    State::Denied => {
                        assert_eq!(
                            req.attempt(p, ConfirmationAction::Deny),
                            ConfirmationOutcome::ConditionsMet
                        );
                    }
                    State::Expired | State::Pending => req.state = state,
                }
                assert_eq!(req.state, state);
                ok += assert_refused(&mut req, p, action, ConfirmationRefusal::NotPending);
                req.view(p);
                ok += assert_refused(&mut req, p, action, ConfirmationRefusal::NotPending);
                tried += 2;
            }
        }
    }
    assert_eq!((tried, ok), (12 * N, 0));
}

// UISF-24・DVUI-12 (イ): 5 項目が同じ別の要求に、照会も承認も持ち越せない。
#[test]
fn approval_does_not_carry_over_to_another_request() {
    let (mut tried, mut ok) = (0, 0);
    for i in 0..N {
        let (p, _) = p_and_q(i);
        for action in BOTH {
            let (mut a, mut b) = (Request::started(i), Request::started(i));
            let shown = five_items(a.view(p));
            assert_eq!(shown.len(), 5);
            assert_eq!(shown, five_items(&b.summary));
            // A の照会だけでは B は動かない。A を承認した後も同じ。
            ok += assert_refused(&mut b, p, action, ConfirmationRefusal::NotViewed);
            assert_eq!(
                a.attempt(p, ConfirmationAction::Approve),
                ConfirmationOutcome::ConditionsMet
            );
            ok += assert_refused(&mut b, p, action, ConfirmationRefusal::NotViewed);
            tried += 2;
        }
    }
    assert_eq!((tried, ok), (4 * N, 0));
}

// DVUI-12 (イ): 本人 P の照会を、別の本人 Q も P の別のセッションも使えない。
#[test]
fn view_by_another_session_is_not_usable() {
    let (mut tried, mut ok) = (0, 0);
    for i in 0..N {
        let (p, q) = p_and_q(i);
        let p_other = Session {
            id: 2 * N + i,
            person: p.person,
        };
        for action in BOTH {
            for by in [q, p_other] {
                let mut req = Request::started(i);
                req.view(p);
                ok += assert_refused(&mut req, by, action, ConfirmationRefusal::NotViewed);
                tried += 1;
            }
        }
    }
    assert_eq!((tried, ok), (4 * N, 0));
}

// DVUI-15: Q の照会の後の P の操作は拒否され、P が照会し直せば P の承認になる。
#[test]
fn last_viewer_wins_and_owner_is_the_approver() {
    let (mut tried, mut ok) = (0, 0);
    for i in 0..N {
        let (p, q) = p_and_q(i);
        for action in BOTH {
            let mut req = Request::started(i);
            req.view(p);
            req.view(q);
            ok += assert_refused(&mut req, p, action, ConfirmationRefusal::NotViewed);
            tried += 1;
            req.view(p);
            assert_eq!(
                req.attempt(p, ConfirmationAction::Approve),
                ConfirmationOutcome::ConditionsMet
            );
            assert_eq!(req.state, State::Approved(p.person));
        }
    }
    assert_eq!((tried, ok), (2 * N, 0));
}

// DVUI-15・HAPR-3: Q が承認した要求を、P が照会し直しても P の承認にも拒否にもできない。
#[test]
fn approval_by_another_person_is_not_usable() {
    let (mut tried, mut ok) = (0, 0);
    for i in 0..N {
        let (p, q) = p_and_q(i);
        for action in BOTH {
            let mut req = Request::started(i);
            req.view(q);
            assert_eq!(
                req.attempt(q, ConfirmationAction::Approve),
                ConfirmationOutcome::ConditionsMet
            );
            let shown = five_items(req.view(p));
            ok += assert_refused(&mut req, p, action, ConfirmationRefusal::NotPending);
            tried += 1;
            assert_eq!(req.state, State::Approved(q.person));
            assert_eq!(shown, five_items(&req.summary));
        }
    }
    assert_eq!((tried, ok), (2 * N, 0));
}
