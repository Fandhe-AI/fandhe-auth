//! 完了の後に、旧い値と攻撃者が決めた値で認証できないことの試験（`SESS-10`・`SESS-11`・`THRT-25`）。
//! 値は実行時に作る。保存先は〔モック〕で、合格を充足や確定の根拠にしない（`ACPT-7`）。

use fandhe_auth_secret::SecretString;

use super::SessionAuthError;
use super::completion_tests::{
    Model, Request, authenticated_at, foreign_value, grant_standard, lifetime_until_expiry, person,
    run,
};
use crate::ports::fixed::FixedRng;

/// 完了の時刻と、その後の時刻。
pub(super) const DONE: i64 = 100;
pub(super) const LATER: i64 = 9_000;
/// 送る値の seed の始まり。完了の seed と重ねない。
const SENT_SEED: u64 = 10_000;
/// 1 分類あたりの試行回数。復旧・固定化・状態を変える要求の試験も同じ件数で流す。
pub(crate) const TRIALS: u64 = 100;

/// 送る値の分類。失敗の表示にはこの名前だけを出し、値は出さない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sent {
    Previous,
    TwoGenerationsAgo,
    UnregisteredShape,
    Arbitrary(usize),
    AttackerSession,
}

pub(crate) const ALL_SENT: [Sent; 7] = [
    Sent::Previous,
    Sent::TwoGenerationsAgo,
    Sent::UnregisteredShape,
    Sent::Arbitrary(1),
    Sent::Arbitrary(43),
    Sent::Arbitrary(200),
    Sent::AttackerSession,
];

/// 完了を 1 件行う。`n` は乱数の seed で、系譜 ID は本体の中で一意にする。
pub(crate) fn finish(
    model: &Model,
    old: Option<&SecretString>,
    n: u64,
    lineage: u8,
    principal: u8,
) -> SecretString {
    run(
        model,
        old,
        Request {
            rng: &FixedRng::new(n),
            lineage,
            principal,
            at_ms: DONE,
            lifetime: lifetime_until_expiry(DONE),
        },
    )
    .expect("completed")
}

/// 分類に応じた送る値を作る。実在するセッションの値には通常のスコープを保存しておく。
pub(crate) fn prepare(model: &Model, kind: Sent, trial: u64) -> SecretString {
    let n = trial * 4;
    match kind {
        Sent::Previous => {
            let v = finish(model, None, n + 1, 1, 1);
            grant_standard(model, &v, DONE);
            v
        }
        Sent::TwoGenerationsAgo => {
            let v = finish(model, None, n + 1, 1, 1);
            grant_standard(model, &v, DONE);
            finish(model, Some(&v), n + 2, 2, 1);
            v
        }
        Sent::UnregisteredShape => foreign_value(SENT_SEED + trial),
        // 2 文字目に `trial` の上の桁を置き、長さ 2 以上は試行ごとに異なる値にする（長さ 1 は 26 通りまで）。
        Sent::Arbitrary(len) => SecretString::new(
            (0..len as u64)
                .map(|i| if i == 1 { trial / 26 } else { i + trial })
                .map(|n| char::from(b'a' + (n % 26) as u8))
                .collect::<String>(),
        ),
        Sent::AttackerSession => {
            let v = finish(model, None, SENT_SEED + trial, 9, 2);
            grant_standard(model, &v, DONE);
            v
        }
    }
}

/// 送った値を提示する完了（本人 1）。
pub(crate) fn complete_presenting(model: &Model, sent: &SecretString, trial: u64) -> SecretString {
    finish(model, Some(sent), trial * 4 + 3, 3, 1)
}

/// 分類ごとの集計。件数は試行の単位。
#[derive(Default, PartialEq, Eq, Debug)]
pub(super) struct Tally {
    pub(super) sent_succeeded: u64,
    pub(super) current_succeeded: u64,
    pub(super) issued_differs: u64,
    pub(super) other_refusals: u64,
}

impl Tally {
    /// 1 試行分を数える。`sent` は完了の後に提示する値、`current` は発行値。
    pub(super) fn count(&mut self, model: &Model, sent: &SecretString, current: &SecretString) {
        let results = [DONE, LATER].map(|at| authenticated_at(model, sent, at));
        // どの本人として通っても成功と数える。
        self.sent_succeeded += u64::from(results.iter().any(Result::is_ok));
        self.other_refusals += u64::from(
            results
                .iter()
                .any(|r| matches!(r, Err(e) if *e != SessionAuthError::Invalid)),
        );
        self.current_succeeded += u64::from(
            [DONE, LATER]
                .iter()
                .all(|at| authenticated_at(model, current, *at) == Ok(person(1))),
        );
        self.issued_differs += u64::from(current.expose() != sent.expose());
    }
}

fn tally(kind: Sent, trials: u64, make: impl Fn() -> Model) -> Tally {
    let mut t = Tally::default();
    for trial in 0..trials {
        let model = make();
        let sent = prepare(&model, kind, trial);
        let current = complete_presenting(&model, &sent, trial);
        t.count(&model, &sent, &current);
    }
    t
}

// SESS-10・SESS-11: 送った値の成功は 0 件で、現在の値は成功する。拒否は 1 種類（THRT-25）。
#[test]
fn stale_and_attacker_chosen_values_never_authenticate() {
    let want = Tally {
        sent_succeeded: 0,
        current_succeeded: TRIALS,
        issued_differs: TRIALS,
        other_refusals: 0,
    };
    for kind in ALL_SENT {
        assert!(tally(kind, TRIALS, Model::default) == want, "{kind:?}");
    }
}

// 拒否の原因が完了であることを示す前提。
#[test]
fn live_values_authenticate_before_the_completion() {
    for (kind, owner) in [(Sent::Previous, 1), (Sent::AttackerSession, 2)] {
        let model = Model::default();
        let sent = prepare(&model, kind, 0);
        assert!(
            authenticated_at(&model, &sent, DONE) == Ok(person(owner)),
            "{kind:?}"
        );
    }
}

#[test]
fn a_rejected_value_presented_again_revives_nothing() {
    for kind in ALL_SENT {
        let model = Model::default();
        let sent = prepare(&model, kind, 0);
        let current = complete_presenting(&model, &sent, 0);
        let next = finish(&model, Some(&sent), 100, 4, 1);
        assert!(
            authenticated_at(&model, &sent, LATER) == Err(SessionAuthError::Invalid),
            "{kind:?}: not revived"
        );
        for v in [&current, &next] {
            assert!(
                authenticated_at(&model, v, LATER) == Ok(person(1)),
                "{kind:?}: still valid"
            );
        }
    }
}

// 陰性対照: 失効を無視する保存先と、提示値を採用する保存先を集計が検知する。
#[test]
fn broken_stores_are_detected() {
    for kind in [Sent::Previous, Sent::AttackerSession] {
        assert!(
            tally(kind, TRIALS, Model::ignoring_revocation).sent_succeeded == TRIALS,
            "{kind:?}"
        );
    }
    for kind in [Sent::UnregisteredShape, Sent::Arbitrary(43)] {
        assert!(
            tally(kind, TRIALS, Model::adopting_presented).sent_succeeded == TRIALS,
            "{kind:?}"
        );
    }
}
