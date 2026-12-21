//! `CSRF-1` の組み合わせ表の期待値。判定の実装を足す段で `mismatches` に渡して全件を通す。
//! 表を緩める変更（行を減らす・期待を `Allow` にする）はしない。

use super::{CsrfGateDecision, CsrfGatePolicy, CsrfGateRequest};

const SELF_ORIGIN: &str = "https://auth.example.test";
const OTHER_HOST: &str = "https://evil.example.test";
const OTHER_PORT: &str = "https://auth.example.test:8443";
const OTHER_SCHEME: &str = "http://auth.example.test";
const EXCLUDED: &str = "/token";
const OTHER_PATH: &str = "/x";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Category {
    A,
    B,
    C,
    D,
    E,
    Safe,
    Excluded,
}

struct Case {
    name: &'static str,
    category: Category,
    request: CsrfGateRequest<'static>,
    expected: CsrfGateDecision,
}

fn policy() -> CsrfGatePolicy {
    CsrfGatePolicy::new(vec![SELF_ORIGIN.to_owned()], vec![EXCLUDED.to_owned()])
        .expect("valid exclusion entries")
}

fn case(
    name: &'static str,
    category: Category,
    method: &'static str,
    path: &'static str,
    sec_fetch_site: Option<&'static str>,
    origin: Option<&'static str>,
    expected: CsrfGateDecision,
) -> Case {
    Case {
        name,
        category,
        request: CsrfGateRequest {
            method,
            path,
            sec_fetch_site,
            origin,
        },
        expected,
    }
}

fn table() -> Vec<Case> {
    use CsrfGateDecision::{Allow, NotChecked, Reject};
    let p = OTHER_PATH;
    vec![
        case(
            "a_same_origin",
            Category::A,
            "POST",
            p,
            Some("same-origin"),
            None,
            Allow,
        ),
        case("a_none", Category::A, "POST", p, Some("none"), None, Allow),
        case(
            "b_same_site",
            Category::B,
            "POST",
            p,
            Some("same-site"),
            Some(SELF_ORIGIN),
            Reject,
        ),
        case(
            "b_cross_site",
            Category::B,
            "POST",
            p,
            Some("cross-site"),
            Some(SELF_ORIGIN),
            Reject,
        ),
        case(
            "c_exact_origin",
            Category::C,
            "POST",
            p,
            None,
            Some(SELF_ORIGIN),
            Allow,
        ),
        case(
            "d_other_host",
            Category::D,
            "POST",
            p,
            None,
            Some(OTHER_HOST),
            Reject,
        ),
        case(
            "d_other_port",
            Category::D,
            "POST",
            p,
            None,
            Some(OTHER_PORT),
            Reject,
        ),
        case(
            "d_other_scheme",
            Category::D,
            "POST",
            p,
            None,
            Some(OTHER_SCHEME),
            Reject,
        ),
        case(
            "d_null_origin",
            Category::D,
            "POST",
            p,
            None,
            Some("null"),
            Reject,
        ),
        case("e_post_none", Category::E, "POST", p, None, None, Reject),
        case("e_put_none", Category::E, "PUT", p, None, None, Reject),
        case("e_patch_none", Category::E, "PATCH", p, None, None, Reject),
        case(
            "e_delete_none",
            Category::E,
            "DELETE",
            p,
            None,
            None,
            Reject,
        ),
        case(
            "safe_get_cross_site",
            Category::Safe,
            "GET",
            p,
            Some("cross-site"),
            None,
            NotChecked,
        ),
        case(
            "safe_head",
            Category::Safe,
            "HEAD",
            p,
            None,
            None,
            NotChecked,
        ),
        case(
            "safe_options",
            Category::Safe,
            "OPTIONS",
            p,
            None,
            None,
            NotChecked,
        ),
        case(
            "excluded_exact",
            Category::Excluded,
            "POST",
            EXCLUDED,
            None,
            None,
            NotChecked,
        ),
        // CSRF-22: 除外のパスにブラウザ由来のヘッダが付いても、今は NotChecked（拒否しない）。
        // CSRF-22 は TASK-529 で拒否する（未実装）。置き場（Gate の中か BackchannelGuard か）は TASK-529 で決める。
        // 後で期待を Reject に変えるのは、厳しくする向きなので許される。
        case(
            "excluded_with_cross_site_is_not_checked_until_task_529",
            Category::Excluded,
            "POST",
            EXCLUDED,
            Some("cross-site"),
            None,
            NotChecked,
        ),
        case(
            "excluded_with_foreign_origin_is_not_checked_until_task_529",
            Category::Excluded,
            "POST",
            EXCLUDED,
            None,
            Some(OTHER_HOST),
            NotChecked,
        ),
        case(
            "e_exclusion_prefix_is_checked",
            Category::E,
            "POST",
            "/token/x",
            None,
            None,
            Reject,
        ),
        case(
            "e_exclusion_trailing_slash_is_checked",
            Category::E,
            "POST",
            "/token/",
            None,
            None,
            Reject,
        ),
    ]
}

/// 判定関数を全行に流し、期待と違った行の名前を返す。
fn mismatches(
    decide: impl Fn(&CsrfGatePolicy, &CsrfGateRequest<'_>) -> CsrfGateDecision,
) -> Vec<&'static str> {
    let policy = policy();
    table()
        .iter()
        .filter(|c| decide(&policy, &c.request) != c.expected)
        .map(|c| c.name)
        .collect()
}

#[test]
fn table_covers_csrf_1_combinations() {
    let rows = table();
    assert!(rows.len() >= 14);
    for cat in [
        Category::A,
        Category::B,
        Category::C,
        Category::D,
        Category::E,
        Category::Safe,
        Category::Excluded,
    ] {
        assert!(rows.iter().any(|c| c.category == cat), "missing {cat:?}");
    }
}

#[test]
fn table_expectations_follow_csrf_1() {
    for c in table() {
        let want = match c.category {
            Category::A | Category::C => CsrfGateDecision::Allow,
            Category::B | Category::D | Category::E => CsrfGateDecision::Reject,
            Category::Safe | Category::Excluded => CsrfGateDecision::NotChecked,
        };
        // 完全一致でない除外の行は E に置き、Reject を期待する。
        assert_eq!(c.expected, want, "{}", c.name);
    }
}

#[test]
fn table_rows_are_consistent() {
    let policy = policy();
    let is_self =
        |o: Option<&str>| o.is_some_and(|v| policy.allowed_origins.iter().any(|a| a == v));
    for c in table() {
        let r = &c.request;
        let unsafe_method = !matches!(r.method, "GET" | "HEAD" | "OPTIONS");
        let excluded = policy.excluded_paths.iter().any(|p| p == r.path);
        match c.category {
            Category::A => {
                assert!(
                    matches!(r.sec_fetch_site, Some("same-origin" | "none")),
                    "{}",
                    c.name
                );
                assert!(unsafe_method && !excluded, "{}", c.name);
            }
            Category::B => {
                assert!(
                    matches!(r.sec_fetch_site, Some("same-site" | "cross-site")),
                    "{}",
                    c.name
                );
                assert!(
                    is_self(r.origin) && unsafe_method && !excluded,
                    "{}",
                    c.name
                );
            }
            Category::C => {
                assert!(
                    r.sec_fetch_site.is_none() && is_self(r.origin),
                    "{}",
                    c.name
                );
                assert!(unsafe_method && !excluded, "{}", c.name);
            }
            Category::D => {
                assert!(r.sec_fetch_site.is_none(), "{}", c.name);
                assert!(r.origin.is_some() && !is_self(r.origin), "{}", c.name);
                assert!(unsafe_method && !excluded, "{}", c.name);
            }
            Category::E => {
                assert!(
                    r.sec_fetch_site.is_none() && r.origin.is_none(),
                    "{}",
                    c.name
                );
                assert!(unsafe_method && !excluded, "{}", c.name);
            }
            Category::Safe => assert!(!unsafe_method, "{}", c.name),
            Category::Excluded => {
                assert!(excluded && unsafe_method, "{}", c.name);
                assert_eq!(c.expected, CsrfGateDecision::NotChecked, "{}", c.name);
            }
        }
        // NotChecked は安全なメソッドか除外の完全一致の行だけ（CSRF-20）。
        if c.expected == CsrfGateDecision::NotChecked {
            assert!(!unsafe_method || excluded, "{}", c.name);
        }
    }
}

#[test]
fn runner_detects_always_allow() {
    assert!(!mismatches(|_, _| CsrfGateDecision::Allow).is_empty());
}

#[test]
fn runner_detects_always_reject() {
    assert!(!mismatches(|_, _| CsrfGateDecision::Reject).is_empty());
}

/// 全行が期待どおり。#611（5/8）が最終の確認を持つ。
#[test]
fn decide_matches_table() {
    assert_eq!(mismatches(super::decide), Vec::<&str>::new());
}

/// 検出力の対照: 除外を前方一致で判定する緩んだ実装を表が見つける（CSRF-20）。
#[test]
fn runner_detects_prefix_exclusion() {
    let found = mismatches(|policy, request| {
        if !matches!(request.method, "GET" | "HEAD" | "OPTIONS")
            && policy
                .excluded_paths
                .iter()
                .any(|p| request.path.starts_with(p.as_str()))
        {
            return CsrfGateDecision::NotChecked;
        }
        super::decide(policy, request)
    });
    assert!(found.contains(&"e_exclusion_prefix_is_checked"));
    assert!(found.contains(&"e_exclusion_trailing_slash_is_checked"));
}

/// 検出力の対照: 除外を見ない実装を表が見つける。
#[test]
fn runner_detects_missing_exclusion() {
    let found = mismatches(|policy, request| {
        let no_exclusion = CsrfGatePolicy::new(policy.allowed_origins.clone(), vec![])
            .expect("empty exclusion list");
        super::decide(&no_exclusion, request)
    });
    assert!(found.contains(&"excluded_exact"));
}
