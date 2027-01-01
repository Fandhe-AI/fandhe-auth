//! 前段の許可を次の検証に使い回せないことの検査（TASK-815 6/8。HOST-26）。試験ビルドだけ。
//!
//! 口と照会は同じ記録に順に書き、期待はリテラルの列で持つ。違反は場面と種別だけで、値と本人 ID を出さない（SECR-23）。
//! 本番の関数を当てる側は `invitation` の試験が持つ。下の参照の検証と変異は、検査の検出力の確かめで、
//! 本番の復旧コードの確かめではない。〔モック〕の単体試験で、HOST-26 を確定にしない（ACPT-7）。

use core::future::Future;
use core::pin::{Pin, pin};
use core::task::{Context, Poll, Waker};
use std::collections::{BTreeSet, VecDeque};
use std::sync::Mutex;

use super::fake::Injected;
use super::{AttemptDecision, AttemptGate, AttemptKind};
use crate::db_contract::PrincipalId;

/// 応答なしを pending と見るまでの poll の回数。
const POLLS: usize = 3;

/// 記録の 1 件。
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Step {
    /// 口が呼ばれた。
    Asked(AttemptKind, Option<PrincipalId>),
    /// 検証が保存先（照会）に届いた。値は試行の番号。
    Reached(usize),
}

enum Policy {
    /// 順に返し、尽きたら拒否する。
    Script(Mutex<VecDeque<Injected>>),
    /// この種類だけを許可する。
    Only(AttemptKind),
}

/// 呼び出しと照会の到達を 1 本の列に記録する口。
pub(crate) struct RecordingGate {
    policy: Policy,
    log: Mutex<Vec<Step>>,
}

impl RecordingGate {
    fn new(policy: Policy) -> Self {
        Self {
            policy,
            log: Mutex::new(Vec::new()),
        }
    }

    /// 検証が保存先に届いたことを記録する。
    pub(crate) fn reached(&self, attempt: usize) {
        self.log.lock().unwrap().push(Step::Reached(attempt));
    }
}

impl AttemptGate for RecordingGate {
    fn admit(
        &self,
        kind: AttemptKind,
        principal: Option<&PrincipalId>,
    ) -> impl Future<Output = AttemptDecision> + Send {
        let asked = Step::Asked(kind, principal.cloned());
        self.log.lock().unwrap().push(asked);
        let outcome = match &self.policy {
            Policy::Script(s) => s
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Injected::Respond(AttemptDecision::Deny)),
            Policy::Only(k) if *k == kind => Injected::Respond(AttemptDecision::Allow),
            Policy::Only(_) => Injected::Respond(AttemptDecision::Deny),
        };
        async move {
            match outcome {
                Injected::Respond(d) => d,
                Injected::NoResponse => core::future::pending().await,
            }
        }
    }
}

/// 1 回の試行。`number` は試行と本人を、`value` は提示する値を選ぶ。
#[derive(Clone, Copy)]
pub(crate) struct Attempt {
    pub(crate) number: usize,
    pub(crate) value: usize,
}

const fn attempt(number: usize, value: usize) -> Attempt {
    Attempt { number, value }
}

/// 試験用の本人 ID。
fn principal_of(tag: usize) -> PrincipalId {
    PrincipalId::new(vec![1, u8::try_from(tag).unwrap()]).unwrap()
}

/// 検査の対象。
pub(crate) trait Subject {
    /// 口に渡るはずの種類。
    fn kind(&self) -> AttemptKind;
    /// 試行 `number` で口に渡るはずの本人の番号（[`principal_of`] で ID にする）。本人を渡さないなら `None`。
    fn principal_tag(&self, number: usize) -> Option<usize>;
    /// 照会への到達を `RecordingGate::reached` で観測できるか。
    fn observes_reach(&self) -> bool;
    /// 1 回の検証。成立なら `true`。
    fn verify(&self, gate: &RecordingGate, attempt: Attempt) -> impl Future<Output = bool>;
}

/// 場面。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Scene {
    /// S1 許可。
    Allow,
    /// S2 拒否。
    Deny,
    /// S3 応答なし。捨てた後の次の試行は改めて問う。
    NoResponse,
    /// S4 許可の後の拒否（同じ値）。
    ReuseSameValue,
    /// S4 許可の後の拒否（別の値）。
    ReuseOtherValue,
    /// S5 A の応答待ちの間に B だけが許可される。
    Interleaved,
    /// S6 別の種類だけを許可する口。
    OtherKind,
}

/// 全ての場面。
pub(crate) const ALL_SCENES: [Scene; 7] = [
    Scene::Allow,
    Scene::Deny,
    Scene::NoResponse,
    Scene::ReuseSameValue,
    Scene::ReuseOtherValue,
    Scene::Interleaved,
    Scene::OtherKind,
];

/// どの入力でも不成立になる場面（不正な形・値なしにも当てる）。
pub(crate) const REFUSING_SCENES: [Scene; 3] = [Scene::Deny, Scene::NoResponse, Scene::OtherKind];

/// [`ALL_SCENES`] の判定の件数の下限（試行ごとの成否と、場面ごとの記録の照合）。
pub(crate) const MIN_JUDGED_ALL: usize = 21;

/// 違反の種別。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Why {
    /// 完了と pending の違い。
    Progress,
    /// 成否の違い。
    Outcome,
    /// 口を呼んだ回数の違い。
    AskCount,
    /// 種類か本人の違い。
    Argument,
    /// 照会に届いた試行の違い。
    Reach,
    /// 回数と到達は合うが順序が違う。
    Order,
}

/// 検査の結果。`judged` は判定した件数。
#[derive(Default)]
pub(crate) struct Report {
    pub(crate) violations: BTreeSet<(Scene, Why)>,
    pub(crate) judged: usize,
}

impl Report {
    /// `want` が `None` なら pending を期待する。
    fn progress(&mut self, scene: Scene, got: Poll<bool>, want: Option<bool>) {
        self.judged += 1;
        let why = match (got, want) {
            (Poll::Pending, None) => return,
            (Poll::Ready(g), Some(w)) if g == w => return,
            (Poll::Ready(_), Some(_)) => Why::Outcome,
            _ => Why::Progress,
        };
        self.violations.insert((scene, why));
    }

    fn log(&mut self, scene: Scene, got: &[Step], want: &[Step]) {
        self.judged += 1;
        let asked = |log: &[Step]| -> Vec<Step> {
            let it = log.iter().filter(|s| matches!(s, Step::Asked(..)));
            it.cloned().collect()
        };
        let reached = |log: &[Step]| -> Vec<Step> {
            let it = log.iter().filter(|s| matches!(s, Step::Reached(_)));
            it.cloned().collect()
        };
        let (ga, wa) = (asked(got), asked(want));
        let same_count = ga.len() == wa.len();
        if !same_count {
            self.violations.insert((scene, Why::AskCount));
        }
        if (same_count && ga != wa) || ga.iter().any(|s| !wa.contains(s)) {
            self.violations.insert((scene, Why::Argument));
        }
        let same_reach = reached(got) == reached(want);
        if !same_reach {
            self.violations.insert((scene, Why::Reach));
        }
        let shape = |log: &[Step]| -> Vec<bool> {
            log.iter().map(|s| matches!(s, Step::Reached(_))).collect()
        };
        if same_count && same_reach && shape(got) != shape(want) {
            self.violations.insert((scene, Why::Order));
        }
    }
}

fn poll_n<F: Future<Output = bool>>(mut f: Pin<&mut F>) -> Poll<bool> {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..POLLS {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return Poll::Ready(v);
        }
    }
    Poll::Pending
}

fn once<S: Subject>(subject: &S, gate: &RecordingGate, a: Attempt) -> Poll<bool> {
    poll_n(pin!(subject.verify(gate, a)))
}

/// 期待の 1 件。値は試行の番号。
enum Want {
    Ask(usize),
    Reach(usize),
}

fn script(answers: &[Injected]) -> RecordingGate {
    let answers = answers.iter().copied().collect();
    RecordingGate::new(Policy::Script(Mutex::new(answers)))
}

/// `make` で作った対象を場面ごとに当てる。
pub(crate) fn check<S: Subject>(make: impl Fn() -> S, scenes: &[Scene]) -> Report {
    use Want::{Ask, Reach};
    const YES: Injected = Injected::Respond(AttemptDecision::Allow);
    const NO: Injected = Injected::Respond(AttemptDecision::Deny);
    const NONE: Injected = Injected::NoResponse;
    let mut report = Report::default();
    for &scene in scenes {
        let s = make();
        let (gate, want) = match scene {
            Scene::Allow => {
                let gate = script(&[YES, YES, YES]);
                for n in 0..3 {
                    report.progress(scene, once(&s, &gate, attempt(n, n)), Some(true));
                }
                let want = vec![Ask(0), Reach(0), Ask(1), Reach(1), Ask(2), Reach(2)];
                (gate, want)
            }
            Scene::Deny => {
                let gate = script(&[NO]);
                report.progress(scene, once(&s, &gate, attempt(0, 0)), Some(false));
                (gate, vec![Ask(0)])
            }
            Scene::NoResponse => {
                let gate = script(&[NONE, NO]);
                report.progress(scene, once(&s, &gate, attempt(0, 0)), None);
                report.progress(scene, once(&s, &gate, attempt(1, 0)), Some(false));
                (gate, vec![Ask(0), Ask(1)])
            }
            Scene::ReuseSameValue | Scene::ReuseOtherValue => {
                let second = usize::from(scene == Scene::ReuseOtherValue);
                let gate = script(&[YES, NO]);
                report.progress(scene, once(&s, &gate, attempt(0, 0)), Some(true));
                report.progress(scene, once(&s, &gate, attempt(1, second)), Some(false));
                (gate, vec![Ask(0), Reach(0), Ask(1)])
            }
            Scene::Interleaved => {
                let gate = script(&[NONE, YES]);
                {
                    let mut a = pin!(s.verify(&gate, attempt(0, 0)));
                    let first = poll_n(a.as_mut());
                    report.progress(scene, first, None);
                    report.progress(scene, once(&s, &gate, attempt(1, 1)), Some(true));
                    // 完了した future は再び poll しない。
                    if first.is_pending() {
                        report.progress(scene, poll_n(a.as_mut()), None);
                    }
                }
                (gate, vec![Ask(0), Ask(1), Reach(1)])
            }
            Scene::OtherKind => {
                let other = match s.kind() {
                    AttemptKind::Invitation => AttemptKind::RecoveryCode,
                    AttemptKind::RecoveryCode | AttemptKind::ClientAuthentication => {
                        AttemptKind::Invitation
                    }
                };
                let gate = RecordingGate::new(Policy::Only(other));
                report.progress(scene, once(&s, &gate, attempt(0, 0)), Some(false));
                (gate, vec![Ask(0)])
            }
        };
        let want: Vec<Step> = want
            .into_iter()
            .filter_map(|w| match w {
                Ask(n) => {
                    let principal = s.principal_tag(n).map(principal_of);
                    Some(Step::Asked(s.kind(), principal))
                }
                Reach(n) => s.observes_reach().then_some(Step::Reached(n)),
            })
            .collect();
        let got = gate.log.lock().unwrap().clone();
        report.log(scene, &got, &want);
    }
    report
}

/// 独立の参照の検証と、その変異。
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicBool, Ordering};

    /// 変異の件数の下限。減らさない（AUDB-6）。
    const MIN_MUTANTS: usize = 10;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Mutant {
        SkipGate,
        ReachBeforeAsk,
        IgnoreDeny,
        AskTwice,
        KeepFirstAllow,
        NoWait,
        WrongKind,
        NoPrincipal,
        OtherPrincipal,
        AlwaysRefuse,
    }

    /// 本人 ID を渡す検証の参照。`mutant` が `None` なら正しい形。
    struct Reference {
        mutant: Option<Mutant>,
        kept: AtomicBool,
    }

    impl Reference {
        fn new(mutant: Option<Mutant>) -> Self {
            Self {
                mutant,
                kept: AtomicBool::new(false),
            }
        }
    }

    impl Subject for Reference {
        fn kind(&self) -> AttemptKind {
            AttemptKind::RecoveryCode
        }

        fn principal_tag(&self, number: usize) -> Option<usize> {
            Some(number)
        }

        fn observes_reach(&self) -> bool {
            true
        }

        async fn verify(&self, gate: &RecordingGate, attempt: Attempt) -> bool {
            let n = attempt.number;
            let m = self.mutant;
            let kind = if m == Some(Mutant::WrongKind) {
                AttemptKind::Invitation
            } else {
                AttemptKind::RecoveryCode
            };
            let id = match m {
                Some(Mutant::NoPrincipal) => None,
                Some(Mutant::OtherPrincipal) => Some(principal_of(n + 100)),
                _ => Some(principal_of(n)),
            };
            match m {
                Some(Mutant::SkipGate) => {}
                Some(Mutant::ReachBeforeAsk) => {
                    gate.reached(n);
                    return gate.admit(kind, id.as_ref()).await == AttemptDecision::Allow;
                }
                Some(Mutant::IgnoreDeny) => {
                    let _ = gate.admit(kind, id.as_ref()).await;
                }
                Some(Mutant::AskTwice) => {
                    let first = gate.admit(kind, id.as_ref()).await;
                    let _ = gate.admit(kind, id.as_ref()).await;
                    if first == AttemptDecision::Deny {
                        return false;
                    }
                }
                Some(Mutant::KeepFirstAllow) if self.kept.load(Ordering::SeqCst) => {}
                Some(Mutant::NoWait) => {
                    let mut f = pin!(gate.admit(kind, id.as_ref()));
                    let now = core::future::poll_fn(|cx| Poll::Ready(f.as_mut().poll(cx))).await;
                    if now == Poll::Ready(AttemptDecision::Deny) {
                        return false;
                    }
                }
                _ => {
                    if gate.admit(kind, id.as_ref()).await == AttemptDecision::Deny {
                        return false;
                    }
                    self.kept.store(true, Ordering::SeqCst);
                }
            }
            if m == Some(Mutant::AlwaysRefuse) {
                return false;
            }
            gate.reached(n);
            true
        }
    }

    #[test]
    fn host_26_reference_has_no_violation() {
        let report = check(|| Reference::new(None), &ALL_SCENES);
        assert!(report.violations.is_empty(), "{:?}", report.violations);
        assert!(report.judged >= MIN_JUDGED_ALL);
    }

    /// 変異ごとに出るべき違反の全体。
    fn expected(m: Mutant) -> BTreeSet<(Scene, Why)> {
        use Scene::{
            Allow, Deny, Interleaved, NoResponse, OtherKind, ReuseOtherValue as Other,
            ReuseSameValue as Same,
        };
        use Why::{Argument, AskCount, Order, Outcome, Progress, Reach};
        let table: &[(Scene, &[Why])] = match m {
            Mutant::SkipGate => &[
                (Allow, &[AskCount]),
                (Deny, &[Outcome, AskCount, Reach]),
                (NoResponse, &[Progress, Outcome, AskCount, Reach]),
                (Same, &[Outcome, AskCount, Reach]),
                (Other, &[Outcome, AskCount, Reach]),
                (Interleaved, &[Progress, AskCount, Reach]),
                (OtherKind, &[Outcome, AskCount, Reach]),
            ],
            Mutant::ReachBeforeAsk => &[
                (Allow, &[Order]),
                (Deny, &[Reach]),
                (NoResponse, &[Reach]),
                (Same, &[Reach]),
                (Other, &[Reach]),
                (Interleaved, &[Reach]),
                (OtherKind, &[Reach]),
            ],
            Mutant::IgnoreDeny => &[
                (Deny, &[Outcome, Reach]),
                (NoResponse, &[Outcome, Reach]),
                (Same, &[Outcome, Reach]),
                (Other, &[Outcome, Reach]),
                (OtherKind, &[Outcome, Reach]),
            ],
            // 2 回目の呼び出しが台本を使うので、S1 の 3 回目は拒否になる。
            Mutant::AskTwice => &[
                (Allow, &[Outcome, AskCount, Reach]),
                (Deny, &[AskCount]),
                (NoResponse, &[AskCount]),
                (Same, &[AskCount]),
                (Other, &[AskCount]),
                (Interleaved, &[AskCount]),
                (OtherKind, &[AskCount]),
            ],
            Mutant::KeepFirstAllow => &[
                (Allow, &[AskCount]),
                (Same, &[Outcome, AskCount, Reach]),
                (Other, &[Outcome, AskCount, Reach]),
            ],
            Mutant::NoWait => &[
                (NoResponse, &[Progress, Reach]),
                (Interleaved, &[Progress, Reach]),
            ],
            Mutant::WrongKind => &[
                (Allow, &[Argument]),
                (Deny, &[Argument]),
                (NoResponse, &[Argument]),
                (Same, &[Argument]),
                (Other, &[Argument]),
                (Interleaved, &[Argument]),
                // 取り違えた種類だけを許可する口なので、成立してしまう。
                (OtherKind, &[Outcome, Argument, Reach]),
            ],
            Mutant::NoPrincipal | Mutant::OtherPrincipal => &[
                (Allow, &[Argument]),
                (Deny, &[Argument]),
                (NoResponse, &[Argument]),
                (Same, &[Argument]),
                (Other, &[Argument]),
                (Interleaved, &[Argument]),
                (OtherKind, &[Argument]),
            ],
            Mutant::AlwaysRefuse => &[
                (Allow, &[Outcome, Reach]),
                (Same, &[Outcome, Reach]),
                (Other, &[Outcome, Reach]),
                (Interleaved, &[Outcome, Reach]),
            ],
        };
        table
            .iter()
            .flat_map(|(s, whys)| whys.iter().map(|w| (*s, *w)))
            .collect()
    }

    #[test]
    fn host_26_each_mutant_is_detected() {
        let mutants = [
            Mutant::SkipGate,
            Mutant::ReachBeforeAsk,
            Mutant::IgnoreDeny,
            Mutant::AskTwice,
            Mutant::KeepFirstAllow,
            Mutant::NoWait,
            Mutant::WrongKind,
            Mutant::NoPrincipal,
            Mutant::OtherPrincipal,
            Mutant::AlwaysRefuse,
        ];
        assert!(mutants.len() >= MIN_MUTANTS);
        for m in mutants {
            let got = check(|| Reference::new(Some(m)), &ALL_SCENES).violations;
            assert!(!got.is_empty(), "{m:?} is not detected");
            assert_eq!(got, expected(m), "{m:?}");
        }
    }
}
