//! 確認の手順の契約テスト（#5848・`TASK-776` の 9/10。`UISF-14`。正本は `DVUI-12`・`DVUI-13`・`DVUI-15`・`HAPR-3`）。
//!
//! [`check_contract`] は特定の実装に縛られず、関数を受けて違反の一覧を返す。本番の [`judge_confirmation`]・
//! 試験の中で独立に書いた参照実装・確認を省いた変異の全部に同じ検査を通す。
//! 期待はリテラルの表と欠けた条件の一覧で持ち、本番の判定から導かない。
//! 「代替実装」は試験の中の参照実装と読む（提案。公開の契約部品にするかは #5839 で人が決める）。
//! 2 つ以上欠けたときの理由の順は契約にせず、「拒否で、理由は実際に欠けた条件のどれか」までを見る（`DPOL-1` の決定性は別に見る）。
//!
//! 限界: 〔仮想〕の単体試験で、`UISF-14` を満たした根拠にも確定にもならず（`ACPT-7`）、人のレビュー（`TASK-83`）の代わりにならない。
//! 渡された `bool` が事実どおりかは見ない（原子的な遷移は `DGRT-10`、照会の結び付けは `TASK-177`）。

use super::*;
use std::cell::Cell;

type Flags = [bool; 5];
type Rule<'a> = &'a dyn Fn(ConfirmationInput) -> ConfirmationOutcome;

use ConfirmationAction::{Approve, Deny};
use ConfirmationRefusal as R;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Why {
    MetWithMissing,
    RefusedWhenComplete,
    WrongReason,
    Nondeterministic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Violation {
    action: ConfirmationAction,
    flags: Flags,
    why: Why,
}

fn v(action: ConfirmationAction, flags: Flags, why: Why) -> Violation {
    Violation { action, flags, why }
}

/// 全部そろった入力（flag は `[確認の明示, セッション, 照会, 最近の認証, 保留中]`）。
fn expected_met(action: ConfirmationAction, f: Flags) -> bool {
    match action {
        Approve => f == [true; 5],
        Deny => f == [true, true, true, true, true] || f == [true, true, true, false, true],
    }
}

/// 欠けた必要条件（承認は 5 つ、拒否は最近の認証を除く 4 つ）。
fn missing(action: ConfirmationAction, f: Flags) -> Vec<ConfirmationRefusal> {
    let mut out = Vec::new();
    for (ok, reason, applies) in [
        (f[0], R::NotConfirmed, true),
        (f[1], R::SessionInvalid, true),
        (f[2], R::NotViewed, true),
        (f[3], R::ReauthRequired, action == Approve),
        (f[4], R::NotPending, true),
    ] {
        if applies && !ok {
            out.push(reason);
        }
    }
    out
}

/// 欠けが 1 つのときの理由の表（リテラル）。拒否は最近の認証の真偽の両方で見る。
fn single_missing_table() -> Vec<(ConfirmationAction, Flags, ConfirmationRefusal)> {
    let mut t = vec![
        (Approve, [false, true, true, true, true], R::NotConfirmed),
        (Approve, [true, false, true, true, true], R::SessionInvalid),
        (Approve, [true, true, false, true, true], R::NotViewed),
        (Approve, [true, true, true, false, true], R::ReauthRequired),
        (Approve, [true, true, true, true, false], R::NotPending),
    ];
    for recent in [true, false] {
        t.push((Deny, [false, true, true, recent, true], R::NotConfirmed));
        t.push((Deny, [true, false, true, recent, true], R::SessionInvalid));
        t.push((Deny, [true, true, false, recent, true], R::NotViewed));
        t.push((Deny, [true, true, true, recent, false], R::NotPending));
    }
    t
}

fn inputs() -> Vec<(ConfirmationAction, Flags)> {
    let mut all = Vec::new();
    for action in [Approve, Deny] {
        for f in all_flags() {
            all.push((action, f));
        }
    }
    all
}

fn check_one(
    action: ConfirmationAction,
    f: Flags,
    out: ConfirmationOutcome,
    found: &mut Vec<Violation>,
) {
    let met = out == ConfirmationOutcome::ConditionsMet;
    let lacking = missing(action, f);
    // C1: 通るのは全部そろったときだけ。
    if met && !expected_met(action, f) {
        found.push(v(action, f, Why::MetWithMissing));
    }
    if !met && expected_met(action, f) {
        found.push(v(action, f, Why::RefusedWhenComplete));
    }
    if let ConfirmationOutcome::Refused(reason) = out {
        // C2: 欠けが 1 つなら対応する理由。
        let single = single_missing_table()
            .into_iter()
            .find(|(a, g, _)| *a == action && *g == f);
        if let Some((_, _, want)) = single {
            if reason != want {
                found.push(v(action, f, Why::WrongReason));
            }
        } else if !lacking.is_empty() && !lacking.contains(&reason) {
            // C3: 2 つ以上欠けたら、欠けた条件のどれか（順は契約にしない）。
            found.push(v(action, f, Why::WrongReason));
        }
    }
}

/// 契約の検査。違反の一覧（重複なし）を返す。空なら合格。
fn check_contract(rule: Rule<'_>) -> Vec<Violation> {
    let all = inputs();
    let mut found = Vec::new();
    let first: Vec<_> = all.iter().map(|(a, f)| rule(input(*a, *f))).collect();
    for ((a, f), out) in all.iter().zip(&first) {
        check_one(*a, *f, *out, &mut found);
    }
    // C4: 逆順で呼び直しても同じ結果。2 回目にも C1〜C3 を当てる。
    let mut second = Vec::new();
    for (a, f) in all.iter().rev() {
        second.push(rule(input(*a, *f)));
    }
    second.reverse();
    for (((a, f), out1), out2) in all.iter().zip(&first).zip(&second) {
        check_one(*a, *f, *out2, &mut found);
        if out1 != out2 {
            found.push(v(*a, *f, Why::Nondeterministic));
        }
    }
    let mut unique: Vec<Violation> = Vec::new();
    for x in found {
        if !unique.contains(&x) {
            unique.push(x);
        }
    }
    unique
}

fn same_set(a: &[Violation], b: &[Violation]) -> bool {
    a.len() == b.len() && a.iter().all(|x| b.contains(x)) && b.iter().all(|x| a.contains(x))
}

fn refused(r: ConfirmationRefusal) -> ConfirmationOutcome {
    ConfirmationOutcome::Refused(r)
}

fn args(i: ConfirmationInput) -> (ConfirmationAction, Flags) {
    (
        i.action,
        [
            i.human_confirmed,
            i.session_valid,
            i.viewed_by_this_session,
            i.recently_authenticated,
            i.pending,
        ],
    )
}

/// 参照実装 1: 本番と違う順（確認・保留・照会・最近の認証・セッション）で理由を返す。
fn reference_other_order(i: ConfirmationInput) -> ConfirmationOutcome {
    let (action, f) = args(i);
    let order = [
        (f[0], R::NotConfirmed, true),
        (f[4], R::NotPending, true),
        (f[2], R::NotViewed, true),
        (f[3], R::ReauthRequired, action == Approve),
        (f[1], R::SessionInvalid, true),
    ];
    for (ok, reason, applies) in order {
        if applies && !ok {
            return refused(reason);
        }
    }
    ConfirmationOutcome::ConditionsMet
}

/// 参照実装 2: 許す組だけを表で通し、ほかは欠けた条件の最後の 1 つで拒む。
fn reference_table(i: ConfirmationInput) -> ConfirmationOutcome {
    let (action, f) = args(i);
    match (action, f) {
        (Approve, [true, true, true, true, true]) | (Deny, [true, true, true, _, true]) => {
            ConfirmationOutcome::ConditionsMet
        }
        _ => refused(
            missing(action, f)
                .last()
                .copied()
                .unwrap_or(R::NotConfirmed),
        ),
    }
}

fn with_flags(i: ConfirmationInput, f: Flags) -> ConfirmationInput {
    input(i.action, f)
}

/// 変異の基になる参照実装に、確認の条件の 1 つを真に固定して渡す。
fn skipping(action: ConfirmationAction, idx: usize, i: ConfirmationInput) -> ConfirmationOutcome {
    let (a, mut f) = args(i);
    if a == action {
        f[idx] = true;
    }
    reference_other_order(with_flags(i, f))
}

fn all_true_except(idx: usize) -> Flags {
    let mut f = [true; 5];
    f[idx] = false;
    f
}

/// UISF-14・HAPR-3: 本番の判定は契約を満たす。
#[test]
fn uisf_14_contract_holds_for_core() {
    assert_eq!(check_contract(&judge_confirmation), Vec::new());
}

/// UISF-14: 本番と別に書いた実装も同じ検査に合格する。
#[test]
fn uisf_14_contract_holds_for_reference_impls() {
    let a: ConfirmationRule = reference_other_order;
    let b: ConfirmationRule = reference_table;
    assert_eq!(check_contract(&a), Vec::new());
    assert_eq!(check_contract(&b), Vec::new());
}

/// 参照実装が別の実装であること（理由の順が本番と違う）と、順が契約でないこと。
#[test]
fn reference_impls_differ_from_core_in_reason_order() {
    let i = input(Approve, [false, false, true, true, true]);
    assert_eq!(judge_confirmation(i), refused(R::SessionInvalid));
    assert_eq!(reference_other_order(i), refused(R::NotConfirmed));
}

/// DVUI-12・DVUI-13・HAPR-3: 確認の条件を 1 つ省く実装は、その条件だけが偽の入力を通す違反になる。
#[test]
fn uisf_14_mutants_skipping_one_condition_are_caught() {
    let mut mutants = 0;
    for idx in 0..5 {
        let rule = |i| skipping(Approve, idx, i);
        let want = [v(Approve, all_true_except(idx), Why::MetWithMissing)];
        assert!(
            same_set(&check_contract(&rule), &want),
            "approve skip {idx}"
        );
        mutants += 1;
    }
    for idx in [0, 1, 2, 4] {
        let rule = |i| skipping(Deny, idx, i);
        let want = [true, false].map(|recent| {
            let mut f = all_true_except(idx);
            f[3] = recent;
            v(Deny, f, Why::MetWithMissing)
        });
        assert!(same_set(&check_contract(&rule), &want), "deny skip {idx}");
        mutants += 1;
    }
    // DVUI-13: 再認証の後の再照会を省く（最近の認証があれば照会を要らないとする）。
    let rule = |i: ConfirmationInput| {
        let (a, mut f) = args(i);
        f[2] |= f[3];
        reference_other_order(input(a, f))
    };
    let want = [
        v(Approve, all_true_except(2), Why::MetWithMissing),
        v(Deny, all_true_except(2), Why::MetWithMissing),
    ];
    assert!(same_set(&check_contract(&rule), &want), "skip requery");
    mutants += 1;
    // 常に通す。必要条件が欠けた 61 通り（承認 31・拒否 30）全部。
    let found = check_contract(&|_| ConfirmationOutcome::ConditionsMet);
    assert_eq!(found.len(), 61);
    assert!(found.iter().all(|x| x.why == Why::MetWithMissing));
    mutants += 1;
    // 変異の件数の下限。緩めない。
    assert!(mutants >= 11, "mutants: {mutants}");
}

/// 検査が空振りしないこと: 契約のほかの破り方も種類ごとに見つかる。
#[test]
fn uisf_14_other_violations_are_detected() {
    let has = |found: &[Violation], x: Violation| found.contains(&x);
    let found = check_contract(&|_| refused(R::NotConfirmed));
    assert!(has(&found, v(Approve, [true; 5], Why::RefusedWhenComplete)));

    // 拒否にも最近の認証を求める。
    let strict = |i: ConfirmationInput| {
        let (a, f) = args(i);
        if a == Deny && !f[3] {
            return refused(R::ReauthRequired);
        }
        reference_other_order(i)
    };
    let found = check_contract(&strict);
    assert!(has(
        &found,
        v(
            Deny,
            [true, true, true, false, true],
            Why::RefusedWhenComplete
        )
    ));

    // 理由が常に NotConfirmed。
    let found = check_contract(&|i| match reference_other_order(i) {
        ConfirmationOutcome::ConditionsMet => ConfirmationOutcome::ConditionsMet,
        ConfirmationOutcome::Refused(_) => refused(R::NotConfirmed),
    });
    assert!(has(
        &found,
        v(Approve, all_true_except(1), Why::WrongReason)
    ));

    // 呼ぶたびに結果が変わる。
    let flip = Cell::new(false);
    let found = check_contract(&|i| {
        flip.set(!flip.get());
        if flip.get() {
            reference_other_order(i)
        } else {
            refused(R::NotConfirmed)
        }
    });
    assert!(found.iter().any(|x| x.why == Why::Nondeterministic));

    // 一度通ると以後は常に通す。
    let passed = Cell::new(false);
    let found = check_contract(&|i| {
        if passed.get() {
            return ConfirmationOutcome::ConditionsMet;
        }
        let out = reference_other_order(i);
        passed.set(out == ConfirmationOutcome::ConditionsMet);
        out
    });
    assert!(found.iter().any(|x| x.why == Why::MetWithMissing));
}
