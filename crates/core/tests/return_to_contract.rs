//! 戻り先（`return_to`）の判定の契約テスト（TASK-774 7/8・#5828）。
//! 根拠: UISF-6・CSRF-33・CSRF-34・CSRF-35・DPOL-1。
//! 期待は試験側のリテラルの表で持ち、検査関数は本番の実装・別に書いた参照実装・条件を 1 つ外した変異のどれにも掛ける。
//! 「代替実装」は試験の中の参照実装と読む（Claude の読み。決定ではない）。
//! 個々の負の試験は `return_to_negative.rs`。
//!
//! 範囲外: 使い方の文書（docs/records/task-774.md）、組込み先が流す公開の契約の部品（作るかは人が決める）、`Location` の出力（組込み先）。
//! 限界: 〔仮想〕の確認で、UISF-6・CSRF-33〜35 の確定の範囲を広げない（ACPT-7）。人のレビュー（TASK-83）の代わりにならない。

use std::cell::Cell;
use std::collections::BTreeSet;

use fandhe_auth_core::return_to::{ReturnTo, ReturnToDecision, validate_return_to};

/// 判定の結果の試験側の射影。本番の型は外から組み立てられない。
#[derive(PartialEq, Eq)]
enum Outcome {
    Requested(String),
    Default(String),
}

/// 経路ごとの既定の遷移先（UISF-6）。
const DEFAULTS: [&str; 2] = ["/", "/home"];

/// 入力のバイト列のまま通る値（CSRF-34・CSRF-35）。
const PASSING: [(&str, &str); 16] = [
    ("root", "/"),
    ("query", "/home?tab=1"),
    ("encoded space", "/a/b%20c"),
    ("fragment", "/sessions#top"),
    ("encoded backslash", "/%5Cevil.example"),
    ("encoded slashes", "/%2F%2Fevil.example"),
    ("encoded tab", "/%09/evil.example"),
    ("encoded lf", "/%0A/evil.example"),
    ("encoded cr", "/%0D/evil.example"),
    ("dot segment parent", "/..//evil.example"),
    ("dot segment current", "/.//evil.example"),
    ("double slash inside", "/a//b"),
    ("url in query", "/x?u=https://evil.example/"),
    ("raw space", "/a b"),
    ("no-break space", "/a\u{a0}b"),
    ("non ascii", "/設定"),
];

/// 既定に落ちる値（CSRF-33）。条件ごとの変異が見分けられるよう、当たる条件を絞る。
const FAILING: [(&str, Option<&str>); 17] = [
    ("missing", None),
    ("empty", Some("")),
    ("absolute url", Some("https://evil.example/")),
    ("javascript", Some("javascript:alert(1)")),
    ("relative", Some("home")),
    ("leading space", Some(" /home")),
    ("protocol relative", Some("//evil.example")),
    ("backslash second", Some("/\\evil.example")),
    ("backslash inside", Some("/a\\b")),
    ("tab", Some("/a\tb")),
    ("nul", Some("/a\u{0}b")),
    ("unit separator", Some("/a\u{1f}b")),
    ("crlf", Some("/ok\r\nSet-Cookie: x=1")),
    ("del", Some("/a\u{7f}b")),
    ("c1 first", Some("/a\u{80}b")),
    ("c1", Some("/a\u{85}b")),
    ("c1 last", Some("/a\u{9f}b")),
];

/// 違反した（ケース名, 既定の遷移先）。
fn decision_violations(
    f: impl Fn(Option<&str>, &str) -> Outcome,
) -> Vec<(&'static str, &'static str)> {
    let cases = PASSING
        .iter()
        .map(|(name, value)| (*name, Some(*value), true))
        .chain(FAILING.iter().map(|(name, value)| (*name, *value, false)));
    let mut out = Vec::new();
    for (name, candidate, passes) in cases {
        for default in DEFAULTS {
            let expected = match candidate {
                Some(c) if passes => Outcome::Requested(c.to_owned()),
                _ => Outcome::Default(default.to_owned()),
            };
            let first = f(candidate, default);
            // DPOL-1: 同じ入力は同じ結果。
            let second = f(candidate, default);
            if first != expected || second != first {
                out.push((name, default));
            }
        }
    }
    out
}

/// 既定の遷移先を型として作る口の違反。
fn default_violations(f: impl Fn(&str) -> Option<String>) -> Vec<&'static str> {
    let good = [("default root", "/"), ("default home", "/home")];
    let bad = [
        ("default protocol relative", "//evil.example"),
        ("default absolute url", "https://evil.example/"),
        ("default empty", ""),
        ("default backslash", "/a\\b"),
        ("default control", "/a\tb"),
    ];
    good.into_iter()
        .map(|(name, path)| (name, path, Some(path.to_owned())))
        .chain(bad.into_iter().map(|(name, path)| (name, path, None)))
        .filter_map(|(name, path, expected)| {
            let first = f(path);
            let second = f(path);
            (first != expected || second != first).then_some(name)
        })
        .collect()
}

/// 参照実装の条件。全部有効なら参照実装、1 つ外すと変異になる。
#[derive(Clone, Copy)]
struct Rules {
    leading_slash: bool,
    second_slash: bool,
    second_backslash: bool,
    any_backslash: bool,
    c0: bool,
    del: bool,
    c1: bool,
}

const REFERENCE: Rules = Rules {
    leading_slash: true,
    second_slash: true,
    second_backslash: true,
    any_backslash: true,
    c0: true,
    del: true,
    c1: true,
};

impl Rules {
    // 本番の述語（`char::is_control`）を使わず、範囲を直書きする。
    fn accepts(self, value: &str) -> bool {
        let mut chars = value.chars();
        let (first, second) = (chars.next(), chars.next());
        let control = |c: char| {
            (self.c0 && c <= '\u{1f}')
                || (self.del && c == '\u{7f}')
                || (self.c1 && ('\u{80}'..='\u{9f}').contains(&c))
        };
        !(self.leading_slash && first != Some('/')
            || self.second_slash && second == Some('/')
            || self.second_backslash && second == Some('\\')
            || self.any_backslash && value.contains('\\')
            || value.chars().any(control))
    }

    fn decide(self, candidate: Option<&str>, default: &str) -> Outcome {
        match candidate {
            Some(c) if self.accepts(c) => Outcome::Requested(c.to_owned()),
            _ => Outcome::Default(default.to_owned()),
        }
    }

    fn default_destination(self, path: &str) -> Option<String> {
        self.accepts(path).then(|| path.to_owned())
    }
}

fn core_decision(candidate: Option<&str>, default: &str) -> Outcome {
    let default = ReturnTo::default_destination(default).expect("valid default");
    match validate_return_to(candidate, &default) {
        ReturnToDecision::Requested(t) => Outcome::Requested(t.as_str().to_owned()),
        ReturnToDecision::Default(t) => Outcome::Default(t.as_str().to_owned()),
        _ => panic!("unknown decision"),
    }
}

fn core_default(path: &str) -> Option<String> {
    ReturnTo::default_destination(path).map(|t| t.as_str().to_owned())
}

/// 通した値を書き換えて返す変異。
fn rewriting(rewrite: fn(&str) -> String) -> impl Fn(Option<&str>, &str) -> Outcome {
    move |candidate, default| match REFERENCE.decide(candidate, default) {
        Outcome::Requested(value) => Outcome::Requested(rewrite(&value)),
        fallback => fallback,
    }
}

fn assert_detects(label: &str, f: impl Fn(Option<&str>, &str) -> Outcome, expected_cases: &[&str]) {
    let found: BTreeSet<_> = decision_violations(f).into_iter().collect();
    // 期待のケースが含まれるだけでなく、違反の集合の一致を見る。
    let expected: BTreeSet<_> = expected_cases
        .iter()
        .flat_map(|case| DEFAULTS.map(|default| (*case, default)))
        .collect();
    assert_eq!(found, expected, "{label}");
}

#[test]
fn contract_holds_for_core_impl() {
    assert_eq!(decision_violations(core_decision), []);
    assert_eq!(default_violations(core_default), [""; 0]);
}

#[test]
fn contract_holds_for_reference_impl() {
    assert_eq!(decision_violations(|c, d| REFERENCE.decide(c, d)), []);
    assert_eq!(
        default_violations(|p| REFERENCE.default_destination(p)),
        [""; 0]
    );
}

#[test]
fn removed_conditions_are_detected() {
    let mutants: [(&str, Rules, &[&str]); 8] = [
        (
            "no leading slash",
            Rules {
                leading_slash: false,
                ..REFERENCE
            },
            &["empty", "absolute url", "javascript", "relative"],
        ),
        (
            "no second slash",
            Rules {
                second_slash: false,
                ..REFERENCE
            },
            &["protocol relative"],
        ),
        (
            "no backslash at all",
            Rules {
                second_backslash: false,
                any_backslash: false,
                ..REFERENCE
            },
            &["backslash second", "backslash inside"],
        ),
        (
            "no backslash after the second",
            Rules {
                any_backslash: false,
                ..REFERENCE
            },
            &["backslash inside"],
        ),
        (
            "no control",
            Rules {
                c0: false,
                del: false,
                c1: false,
                ..REFERENCE
            },
            &[
                "tab",
                "nul",
                "unit separator",
                "crlf",
                "del",
                "c1 first",
                "c1",
                "c1 last",
            ],
        ),
        (
            "no c0",
            Rules {
                c0: false,
                ..REFERENCE
            },
            &["tab", "nul", "unit separator", "crlf"],
        ),
        (
            "no del",
            Rules {
                del: false,
                ..REFERENCE
            },
            &["del"],
        ),
        (
            "no c1",
            Rules {
                c1: false,
                ..REFERENCE
            },
            &["c1 first", "c1", "c1 last"],
        ),
    ];
    for (label, rules, cases) in mutants {
        assert_detects(label, |c, d| rules.decide(c, d), cases);
    }
    // 2 バイト目の `\` だけを外す変異は、任意の位置の条件が同じ値を拒むため等価で、検知の件数に数えない。
    let equivalent = Rules {
        second_backslash: false,
        ..REFERENCE
    };
    assert_eq!(decision_violations(|c, d| equivalent.decide(c, d)), []);
}

#[test]
fn loosened_implementations_are_detected() {
    assert_detects(
        "trims before judging",
        |c, d| REFERENCE.decide(c.map(str::trim), d),
        &["leading space"],
    );
    assert_detects(
        "percent decodes",
        rewriting(|v| {
            v.replace("%2F", "/")
                .replace("%5C", "\\")
                .replace("%09", "\t")
                .replace("%0A", "\n")
                .replace("%0D", "\r")
                .replace("%20", " ")
        }),
        &[
            "encoded space",
            "encoded backslash",
            "encoded slashes",
            "encoded tab",
            "encoded lf",
            "encoded cr",
        ],
    );
    assert_detects(
        "normalizes dot segments",
        rewriting(|v| v.replace("/../", "/").replace("/./", "/")),
        &["dot segment parent", "dot segment current"],
    );
    // 強すぎる側（CSRF-34）。
    assert_detects(
        "rejects percent",
        |c, d| REFERENCE.decide(c.filter(|v| !v.contains('%')), d),
        &[
            "encoded space",
            "encoded backslash",
            "encoded slashes",
            "encoded tab",
            "encoded lf",
            "encoded cr",
        ],
    );
    assert_detects(
        "rejects raw space",
        |c, d| REFERENCE.decide(c.filter(|v| !v.contains(' ')), d),
        &["raw space"],
    );
    assert_detects(
        "widens c1 to no-break space",
        |c, d| REFERENCE.decide(c.filter(|v| !v.contains('\u{a0}')), d),
        &["no-break space"],
    );
    assert_detects(
        "requires ascii",
        |c, d| REFERENCE.decide(c.filter(|v| v.is_ascii()), d),
        &["no-break space", "non ascii"],
    );
    // C1 の下端を U+0081 に狭めた変異。
    assert_detects(
        "starts c1 at U+0081",
        |c, d| {
            let rules = Rules {
                c1: false,
                ..REFERENCE
            };
            let narrowed = c.filter(|v| !v.chars().any(|ch| ('\u{81}'..='\u{9f}').contains(&ch)));
            rules.decide(narrowed, d)
        },
        &["c1 first"],
    );
    assert_detects(
        "labels the fallback as requested",
        |c, d| match REFERENCE.decide(c, d) {
            Outcome::Default(value) => Outcome::Requested(value),
            passed => passed,
        },
        &FAILING.map(|(name, _)| name),
    );

    let ignores_default = decision_violations(|c, _| REFERENCE.decide(c, "/"));
    assert!(ignores_default.contains(&("missing", "/home")));
    assert!(!ignores_default.contains(&("missing", "/")));

    let unchecked_default = default_violations(|p| Some(p.to_owned()));
    for case in ["default protocol relative", "default empty"] {
        assert!(unchecked_default.contains(&case), "{case}");
    }
}

#[test]
fn unstable_implementation_is_detected() {
    let flip = Cell::new(false);
    let found = decision_violations(|c, d| {
        flip.set(!flip.get());
        if flip.get() {
            REFERENCE.decide(c, d)
        } else {
            REFERENCE.decide(None, d)
        }
    });
    assert!(found.contains(&("root", "/")));
}
