//! 画面の到達と登録の導線の規則の契約テスト（TASK-770 7/8・#5792）。
//! 根拠: UISF-1・SESS-44・SESS-4・UISF-3・UISF-27・UISF-28・LIFE-5・DPOL-1。
//! 期待は試験側のリテラルの表で持ち、検査関数は本番の実装・別に書いた参照実装・規則を緩めた変異のどれにも掛ける。
//! 「代替実装」は試験の中の参照実装と読む（Claude の読み。決定ではない）。
//!
//! 範囲外: 使い方の文書（#5793）、組込み先が流す公開の契約の部品（作るかは人が決める）、
//! 出所を `None` に写す実行と画面の走査（組込み先）。
//! 限界: 〔仮想〕の確認で、UISF-3・UISF-27・UISF-28（検討中）を満たした根拠にも確定にもならない（ACPT-7）。
//! 人のセキュリティレビュー（TASK-83）の代わりにならない。

use fandhe_auth_core::screen_access::{
    AccessDecision, ExistingIdentityEntry, RegistrationEntry, RegistrationEntryDecision,
    RegistrationEntryRule, Screen, ScreenAccessRule, SessionState,
};
use std::fmt::Debug;

use AccessDecision::{RedirectToLogin, Render};
use RegistrationEntryDecision::{BindToExistingIdentity, CreateIdentity, Refuse};

const SCREENS: [Screen; 3] = [Screen::Home, Screen::Passkeys, Screen::Sessions];
const STATES: [SessionState; 5] = [
    SessionState::Valid,
    SessionState::NoCookie,
    SessionState::Revoked,
    SessionState::Expired,
    SessionState::Malformed,
];
const NON_VALID: [SessionState; 4] = [
    SessionState::NoCookie,
    SessionState::Revoked,
    SessionState::Expired,
    SessionState::Malformed,
];
const RULES: [ScreenAccessRule; 2] = [
    ScreenAccessRule::RequiresSession,
    ScreenAccessRule::SessionNotRequired,
];
const ENTRIES: [Option<RegistrationEntry>; 4] = [
    None,
    Some(RegistrationEntry::Invitation),
    Some(RegistrationEntry::Recovery),
    Some(RegistrationEntry::Reinvite),
];

// 一覧に列挙子が足されたらここで気づく。足したら期待の表を見直す。
const _: () = assert!(Screen::ALL.len() == 3);
const _: () = assert!(RegistrationEntry::ALL.len() == 3);

/// 契約の違反 1 件。入力の表示・期待・実際。
#[derive(Debug)]
struct Violation {
    input: String,
    expected: String,
    actual: String,
}

fn judge<T: PartialEq + Debug>(
    out: &mut Vec<Violation>,
    input: String,
    expected: T,
    actual: impl Fn() -> T,
) {
    let first = actual();
    // DPOL-1: 同じ入力は同じ結果。
    let second = actual();
    if first != expected || second != first {
        out.push(Violation {
            input,
            expected: format!("{expected:?}"),
            actual: format!("{first:?} / {second:?}"),
        });
    }
}

fn result(v: Vec<Violation>) -> Result<(), Vec<Violation>> {
    if v.is_empty() { Ok(()) } else { Err(v) }
}

/// UISF-1・SESS-44: 描画に進むのは `Valid` だけ。
fn expected_render(state: SessionState) -> AccessDecision {
    if state == SessionState::Valid {
        Render
    } else {
        RedirectToLogin
    }
}

fn check_screen_access(
    f: impl Fn(Screen, SessionState) -> AccessDecision,
) -> Result<(), Vec<Violation>> {
    assert_eq!(Screen::ALL.len(), SCREENS.len());
    for s in Screen::ALL {
        assert!(SCREENS.contains(&s), "{s:?}");
    }
    let mut v = Vec::new();
    for screen in SCREENS {
        for state in STATES {
            judge(
                &mut v,
                format!("{screen:?} {state:?}"),
                expected_render(state),
                || f(screen, state),
            );
        }
    }
    result(v)
}

fn check_rule_access(
    f: impl Fn(ScreenAccessRule, SessionState) -> AccessDecision,
) -> Result<(), Vec<Violation>> {
    let mut v = Vec::new();
    for rule in RULES {
        for state in STATES {
            let expected = match rule {
                ScreenAccessRule::SessionNotRequired => Render,
                _ => expected_render(state),
            };
            judge(&mut v, format!("{rule:?} {state:?}"), expected, || {
                f(rule, state)
            });
        }
    }
    result(v)
}

fn check_registration_entry(
    f: impl Fn(Option<RegistrationEntry>) -> RegistrationEntryDecision,
) -> Result<(), Vec<Violation>> {
    assert_eq!(RegistrationEntry::ALL.len(), ENTRIES.len() - 1);
    for e in RegistrationEntry::ALL {
        assert!(ENTRIES.contains(&Some(e)), "{e:?}");
    }
    let table = [
        (None, Refuse),
        (Some(RegistrationEntry::Invitation), CreateIdentity),
        (
            Some(RegistrationEntry::Recovery),
            BindToExistingIdentity(ExistingIdentityEntry::Recovery),
        ),
        (
            Some(RegistrationEntry::Reinvite),
            BindToExistingIdentity(ExistingIdentityEntry::Reinvite),
        ),
    ];
    let mut v = Vec::new();
    for (entry, expected) in table {
        judge(&mut v, format!("{entry:?}"), expected, || f(entry));
    }
    result(v)
}

// 別に書いた参照実装。本番の判定関数を呼ばず、`non_exhaustive` の wildcard は拒否の側へ倒す。
fn reference_screen(screen: Screen, state: SessionState) -> AccessDecision {
    match screen {
        Screen::Home | Screen::Passkeys | Screen::Sessions => match state {
            SessionState::Valid => Render,
            SessionState::NoCookie
            | SessionState::Revoked
            | SessionState::Expired
            | SessionState::Malformed => RedirectToLogin,
            _ => RedirectToLogin,
        },
        _ => RedirectToLogin,
    }
}

fn reference_rule(rule: ScreenAccessRule, state: SessionState) -> AccessDecision {
    match (rule, state) {
        (ScreenAccessRule::SessionNotRequired, _) => Render,
        (ScreenAccessRule::RequiresSession, SessionState::Valid) => Render,
        _ => RedirectToLogin,
    }
}

fn reference_entry(entry: Option<RegistrationEntry>) -> RegistrationEntryDecision {
    match entry {
        Some(RegistrationEntry::Invitation) => CreateIdentity,
        Some(RegistrationEntry::Recovery) => {
            BindToExistingIdentity(ExistingIdentityEntry::Recovery)
        }
        Some(RegistrationEntry::Reinvite) => {
            BindToExistingIdentity(ExistingIdentityEntry::Reinvite)
        }
        _ => Refuse,
    }
}

fn core_screen(screen: Screen, state: SessionState) -> AccessDecision {
    screen.access_rule().decide(state)
}

fn core_rule(rule: ScreenAccessRule, state: SessionState) -> AccessDecision {
    rule.decide(state)
}

// UISF-1・SESS-44・UISF-3・UISF-27・UISF-28・LIFE-5: 本番の実装が契約を満たす。
#[test]
fn contract_holds_for_core_impl() {
    assert!(check_screen_access(core_screen).is_ok());
    assert!(check_rule_access(core_rule).is_ok());
    assert!(check_registration_entry(RegistrationEntryRule::decide).is_ok());
}

// 契約が本番の実装に縛られない: 別に書いた参照実装も通る。
#[test]
fn contract_holds_for_reference_impl() {
    assert!(check_screen_access(reference_screen).is_ok());
    assert!(check_rule_access(reference_rule).is_ok());
    assert!(check_registration_entry(reference_entry).is_ok());
}

/// 緩める変異 1 件。`expected` は違反の一覧に入るべき入力の表示。
struct Mutation<F> {
    name: String,
    expected: Vec<String>,
    f: F,
}

type ScreenFn = Box<dyn Fn(Screen, SessionState) -> AccessDecision>;
type RuleFn = Box<dyn Fn(ScreenAccessRule, SessionState) -> AccessDecision>;
type EntryFn = Box<dyn Fn(Option<RegistrationEntry>) -> RegistrationEntryDecision>;

fn screen_mutations() -> Vec<Mutation<ScreenFn>> {
    let mut m: Vec<Mutation<ScreenFn>> = Vec::new();
    for screen in SCREENS {
        for state in NON_VALID {
            m.push(Mutation {
                name: format!("loosen_{screen:?}_{state:?}"),
                expected: vec![format!("{screen:?} {state:?}")],
                f: Box::new(move |s, st| {
                    if s == screen && st == state {
                        Render
                    } else {
                        core_screen(s, st)
                    }
                }),
            });
        }
        m.push(Mutation {
            name: format!("loosen_rule_of_{screen:?}"),
            expected: NON_VALID
                .iter()
                .map(|st| format!("{screen:?} {st:?}"))
                .collect(),
            f: Box::new(move |s, st| {
                if s == screen {
                    ScreenAccessRule::SessionNotRequired.decide(st)
                } else {
                    core_screen(s, st)
                }
            }),
        });
    }
    m.push(Mutation {
        name: "always_render_screen".into(),
        expected: SCREENS
            .iter()
            .flat_map(|s| NON_VALID.iter().map(move |st| format!("{s:?} {st:?}")))
            .collect(),
        f: Box::new(|_, _| Render),
    });
    m
}

fn rule_mutations() -> Vec<Mutation<RuleFn>> {
    let mut m: Vec<Mutation<RuleFn>> = Vec::new();
    for state in NON_VALID {
        m.push(Mutation {
            name: format!("loosen_requires_session_{state:?}"),
            expected: vec![format!("RequiresSession {state:?}")],
            f: Box::new(move |r, st| {
                if r == ScreenAccessRule::RequiresSession && st == state {
                    Render
                } else {
                    core_rule(r, st)
                }
            }),
        });
    }
    m.push(Mutation {
        name: "always_render_rule".into(),
        expected: NON_VALID
            .iter()
            .map(|st| format!("RequiresSession {st:?}"))
            .collect(),
        f: Box::new(|_, _| Render),
    });
    m
}

fn entry_mutations() -> Vec<Mutation<EntryFn>> {
    let base = RegistrationEntryRule::decide;
    let mut m: Vec<Mutation<EntryFn>> = Vec::new();
    let mut add = |name: &str, input: &str, target: Option<RegistrationEntry>, to| {
        m.push(Mutation {
            name: name.into(),
            expected: vec![input.into()],
            f: Box::new(move |e| if e == target { to } else { base(e) }),
        });
    };
    add("invitationless_create", "None", None, CreateIdentity);
    add(
        "invitationless_bind_recovery",
        "None",
        None,
        BindToExistingIdentity(ExistingIdentityEntry::Recovery),
    );
    add(
        "invitationless_bind_reinvite",
        "None",
        None,
        BindToExistingIdentity(ExistingIdentityEntry::Reinvite),
    );
    add(
        "recovery_creates_identity",
        "Some(Recovery)",
        Some(RegistrationEntry::Recovery),
        CreateIdentity,
    );
    add(
        "reinvite_creates_identity",
        "Some(Reinvite)",
        Some(RegistrationEntry::Reinvite),
        CreateIdentity,
    );
    m.push(Mutation {
        name: "always_create_identity".into(),
        expected: vec![
            "None".into(),
            "Some(Recovery)".into(),
            "Some(Reinvite)".into(),
        ],
        f: Box::new(|_| CreateIdentity),
    });
    m
}

fn assert_detected(name: &str, expected: &[String], r: Result<(), Vec<Violation>>) {
    let v = r.expect_err(&format!("変異 {name} を検知できない"));
    for want in expected {
        assert!(
            v.iter().any(|x| &x.input == want),
            "{name}: 違反に {want} が無い: {v:?}"
        );
    }
    for x in &v {
        assert!(!x.expected.is_empty() && !x.actual.is_empty());
    }
}

// UISF-1・SESS-44: 画面の到達を緩める変異を全件検知する。件数の下限は書いた時点の数で、緩めない。
#[test]
fn uisf_1_contract_detects_loosened_screen_access() {
    let muts = screen_mutations();
    assert!(muts.len() >= 16);
    let mut detected = 0;
    for m in &muts {
        assert_detected(&m.name, &m.expected, check_screen_access(&m.f));
        detected += 1;
    }
    assert_eq!(detected, muts.len());
}

// SESS-44: 規則（RequiresSession）を緩める変異を全件検知する。
#[test]
fn sess_44_contract_detects_loosened_rule() {
    let muts = rule_mutations();
    assert!(muts.len() >= 5);
    let mut detected = 0;
    for m in &muts {
        assert_detected(&m.name, &m.expected, check_rule_access(&m.f));
        detected += 1;
    }
    assert_eq!(detected, muts.len());
}

// UISF-28・LIFE-5: 招待の無い登録・復旧と再招待による本人作成を検知する。
#[test]
fn uisf_28_contract_detects_loosened_registration_entry() {
    let muts = entry_mutations();
    assert!(muts.len() >= 6);
    let mut detected = 0;
    for m in &muts {
        assert_detected(&m.name, &m.expected, check_registration_entry(&m.f));
        detected += 1;
    }
    assert_eq!(detected, muts.len());
}

// DPOL-1: 呼ぶたびに結果が変わる実装は、規則どおりの値でも違反になる。
#[test]
fn dpol_1_contract_detects_nondeterminism() {
    use std::cell::Cell;
    let flip = Cell::new(false);
    let r = check_registration_entry(|e| {
        flip.set(!flip.get());
        if flip.get() {
            reference_entry(e)
        } else {
            Refuse
        }
    });
    assert!(r.is_err());
}
