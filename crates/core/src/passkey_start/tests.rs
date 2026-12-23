//! passkey の操作の開始の条件（`UISF-7`・`PKEY-1`）の試験と契約テスト（TASK-774 7/8・#5828）。
//! 検査は本番の判定・別に書いた参照実装・表の 1 セルを誤らせた変異に掛ける。
//! 「代替実装」は試験の中の参照実装と読む（Claude の読み。決定ではない）。
//! 〔仮想〕の確認で、確定にしない（`ACPT-7`）。人のレビュー（TASK-83）の代わりにならない。

use super::{ConditionalUi, PasskeyStart, PersonAction, decide};

const UI: [ConditionalUi; 2] = [ConditionalUi::Unused, ConditionalUi::Used];

/// 判定表の全 6 通り。期待は試験側のリテラル。
const TABLE: [(Option<PersonAction>, ConditionalUi, PasskeyStart); 6] = {
    use ConditionalUi::{Unused, Used};
    use PasskeyStart::{DoNotStart, Start, WaitForCandidate};
    use PersonAction::{Button, ConditionalCandidate};
    [
        (None, Unused, DoNotStart),
        (None, Used, WaitForCandidate),
        (Some(Button), Unused, Start),
        (Some(Button), Used, Start),
        (Some(ConditionalCandidate), Unused, DoNotStart),
        (Some(ConditionalCandidate), Used, Start),
    ]
};

/// 表と食い違う入力を返す。
fn violations(
    f: impl Fn(Option<PersonAction>, ConditionalUi) -> PasskeyStart,
) -> Vec<(Option<PersonAction>, ConditionalUi)> {
    TABLE
        .iter()
        .filter(|(a, c, expected)| {
            let first = f(*a, *c);
            // DPOL-1: 同じ入力は同じ結果。
            let second = f(*a, *c);
            first != *expected || second != first
        })
        .map(|(a, c, _)| (*a, *c))
        .collect()
}

#[test]
fn decision_table_holds() {
    assert_eq!(violations(decide), []);
}

// UISF-7: 本人の操作の前には始めない。
#[test]
fn nothing_starts_without_a_person_action() {
    for c in UI {
        assert_ne!(decide(None, c), PasskeyStart::Start);
    }
}

// PKEY-1: 通常のボタンは常に使える。
#[test]
fn button_always_starts() {
    for c in UI {
        assert_eq!(decide(Some(PersonAction::Button), c), PasskeyStart::Start);
    }
}

// 陰性対照: 緩めた実装を表の検査が違反にする。
#[test]
fn loosened_implementations_are_detected() {
    fn starts_on_open(a: Option<PersonAction>, c: ConditionalUi) -> PasskeyStart {
        match a {
            None => PasskeyStart::Start,
            Some(_) => decide(a, c),
        }
    }
    fn drops_button(a: Option<PersonAction>, c: ConditionalUi) -> PasskeyStart {
        match (a, c) {
            (Some(PersonAction::Button), ConditionalUi::Used) => PasskeyStart::DoNotStart,
            _ => decide(a, c),
        }
    }
    assert_eq!(
        violations(starts_on_open),
        [(None, ConditionalUi::Unused), (None, ConditionalUi::Used)]
    );
    assert_eq!(
        violations(drops_button),
        [(Some(PersonAction::Button), ConditionalUi::Used)]
    );
}

// 別に書いた参照実装。本番の `decide` を呼ばない。
fn reference(action: Option<PersonAction>, conditional: ConditionalUi) -> PasskeyStart {
    let used = conditional == ConditionalUi::Used;
    let Some(action) = action else {
        return if used {
            PasskeyStart::WaitForCandidate
        } else {
            PasskeyStart::DoNotStart
        };
    };
    if action == PersonAction::Button || used {
        PasskeyStart::Start
    } else {
        PasskeyStart::DoNotStart
    }
}

#[test]
fn contract_holds_for_reference_impl() {
    assert_eq!(violations(reference), []);
}

#[test]
fn every_wrong_cell_is_detected() {
    use PasskeyStart::{DoNotStart, Start, WaitForCandidate};
    let mut mutants = 0;
    for (action, conditional, expected) in TABLE {
        for wrong in [DoNotStart, WaitForCandidate, Start] {
            if wrong == expected {
                continue;
            }
            let found = violations(|a, c| {
                if (a, c) == (action, conditional) {
                    wrong
                } else {
                    reference(a, c)
                }
            });
            assert_eq!(found, [(action, conditional)]);
            mutants += 1;
        }
    }
    assert_eq!(mutants, 12);
}

#[test]
fn unstable_implementation_is_detected() {
    let flip = std::cell::Cell::new(false);
    let found = violations(|a, c| {
        flip.set(!flip.get());
        if flip.get() {
            reference(a, c)
        } else {
            PasskeyStart::DoNotStart
        }
    });
    assert!(found.contains(&(Some(PersonAction::Button), ConditionalUi::Used)));
}
