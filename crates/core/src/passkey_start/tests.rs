//! passkey の操作の開始の条件（`UISF-7`・`PKEY-1`）の試験。

use super::{ConditionalUi, PasskeyStart, PersonAction, decide};

type Decide = fn(Option<PersonAction>, ConditionalUi) -> PasskeyStart;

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
fn violations(f: Decide) -> Vec<(Option<PersonAction>, ConditionalUi)> {
    TABLE
        .iter()
        .filter(|(a, c, expected)| f(*a, *c) != *expected)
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
